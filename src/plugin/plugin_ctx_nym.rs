use crate::core::core_bbs_nizk::{
    IssuanceNizkPublicInputs, PresentationNizkPublicInputs, PresentationNizkWitnessBundle,
};
use crate::core::nizk::{DlSubclause, MergedAndPredicate, MergedAndWitness, PedersenSubclause};
use crate::core::{BbsNizkIssuanceHooks, CoreBase, PublicParams, BbsNIZK};
use crate::helper::unsafe_helpers::{
    blst_fr_to_bytes, bytes_to_blst_fr, fr_mul, g1_add, g1_mul_scalar, hash_to_fr, hash_to_g1,
};
use crate::plugin::{Plugin, PluginPubAttrIss, PluginStateVerifierEntry, TwoUserStateRow, TwoWitness};
use crate::predicate::{
    ConfigurableClause, ConfigurableConjunction, ConfigurablePredicate, OperandKind, ParametricClause,
    ParametricConjunction, ParametricPredicate, ParametricTerm, SlotId, TermOperand, TermValue,
};
use blst::{blst_fr, blst_p1, blst_p1_affine};
use rand_core::RngCore;

// --- Domain separation (hash-to-G1 preimages; v1 = format version) ---

/// Domain tag for the $G_i$ base in $Y_i = r_i G_i + \texttt{usk} H_i$.
pub const CTXNYM_HASH_DOMAIN_G_V1: &[u8] = b"PACMAN/CtxNym/G/v1";
/// Domain tag for the $H_i$ base in $Y_i = r_i G_i + \texttt{usk} H_i$.
pub const CTXNYM_HASH_DOMAIN_H_V1: &[u8] = b"PACMAN/CtxNym/H/v1";

const CTXNYM_AUX_MAGIC: &[u8; 4] = b"CYM1";

/// Per-credential G1 bases for the presentation-time Pedersen layer (hash-to-curve, no PP indices).
pub fn ctxnym_pedersen_bases_v1(ctx: &[u8], cred_index: u64) -> (blst_p1, blst_p1) {
    let mut buf_g = Vec::with_capacity(CTXNYM_HASH_DOMAIN_G_V1.len() + 4 + ctx.len() + 8);
    buf_g.extend_from_slice(CTXNYM_HASH_DOMAIN_G_V1);
    buf_g.extend_from_slice(&(ctx.len() as u32).to_le_bytes());
    buf_g.extend_from_slice(ctx);
    buf_g.extend_from_slice(&cred_index.to_le_bytes());
    let g_i = hash_to_g1(&buf_g);

    let mut buf_h = Vec::with_capacity(CTXNYM_HASH_DOMAIN_H_V1.len() + 4 + ctx.len() + 8);
    buf_h.extend_from_slice(CTXNYM_HASH_DOMAIN_H_V1);
    buf_h.extend_from_slice(&(ctx.len() as u32).to_le_bytes());
    buf_h.extend_from_slice(ctx);
    buf_h.extend_from_slice(&cred_index.to_le_bytes());
    let h_i = hash_to_g1(&buf_h);
    (g_i, h_i)
}

fn g1_compress(p: &blst_p1) -> [u8; 48] {
    let mut o = [0u8; 48];
    unsafe {
        blst::blst_p1_compress(o.as_mut_ptr(), p);
    }
    o
}

fn g1_decompress(buf: &[u8]) -> Result<blst_p1, &'static str> {
    if buf.len() != 48 {
        return Err("PluginCtxNym: invalid G1 compressed length");
    }
    let mut aff = blst_p1_affine::default();
    let mut p = blst_p1::default();
    let st = unsafe { blst::blst_p1_uncompress(&mut aff, buf.as_ptr()) };
    if st != blst::BLST_ERROR::BLST_SUCCESS {
        return Err("PluginCtxNym: G1 uncompress failed");
    }
    unsafe {
        blst::blst_p1_from_affine(&mut p, &aff);
    }
    Ok(p)
}

/// Auxiliary data for CtxNym: context bytes, nym, and presentation-time Pedersen points $Y'_i$.
#[derive(Clone, Debug)]
pub struct CtxNymAux {
    pub ctx: Vec<u8>,
    pub nym: blst_p1,
    pub pedersen_y: Vec<blst_p1>,
    /// Issuance-only: $Y_{\mathrm{req}} = r_{\mathrm{req}} G_k + \texttt{usk} H_k$,
    /// where `k = pedersen_y.len()` (number of endorsement credentials).
    ///
    /// - `gen_req`: **always `Some`** (user must prove knowledge of `usk` for the requested credential)
    /// - `present`: `None` (not part of the presentation payload)
    pub req_y: Option<blst_p1>,
}

/// Witness for presentation: fresh $r_i$ per credential row and shared $\texttt{usk}$.
#[derive(Clone, Debug)]
pub struct CtxNymWitness {
    pub r_per_cred: Vec<blst_fr>,
    pub usk: blst_fr,
    /// Issuance-only: randomness for [`CtxNymAux::req_y`].
    ///
    /// - `gen_req`: **always `Some`**
    /// - `present`: `None`
    pub r_req: Option<blst_fr>,
}

fn encode_ctxnym_aux(aux: &CtxNymAux) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(CTXNYM_AUX_MAGIC);
    out.extend_from_slice(&(aux.ctx.len() as u32).to_le_bytes());
    out.extend_from_slice(&aux.ctx);
    out.extend_from_slice(&g1_compress(&aux.nym));
    out.extend_from_slice(&(aux.pedersen_y.len() as u32).to_le_bytes());
    for y in &aux.pedersen_y {
        out.extend_from_slice(&g1_compress(y));
    }
    // Keep a flag for forward/backward compat.
    match &aux.req_y {
        Some(y) => {
            out.push(1u8);
            out.extend_from_slice(&g1_compress(y));
        }
        None => out.push(0u8),
    }
    out
}

fn decode_ctxnym_aux(bytes: &[u8]) -> Result<CtxNymAux, &'static str> {
    if bytes.len() < 4 + 4 + 48 + 4 {
        return Err("PluginCtxNym: truncated CtxNymAux wire");
    }
    if &bytes[..4] != CTXNYM_AUX_MAGIC {
        return Err("PluginCtxNym: unknown CtxNymAux magic");
    }
    let mut off = 4usize;
    let ctx_len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
    off += 4;
    if bytes.len() < off + ctx_len + 48 + 4 {
        return Err("PluginCtxNym: truncated CtxNymAux (ctx)");
    }
    let ctx = bytes[off..off + ctx_len].to_vec();
    off += ctx_len;
    let nym = g1_decompress(&bytes[off..off + 48])?;
    off += 48;
    let k = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
    off += 4;
    if bytes.len() < off + k * 48 {
        return Err("PluginCtxNym: truncated CtxNymAux (Y list)");
    }
    let mut pedersen_y = Vec::with_capacity(k);
    for _ in 0..k {
        pedersen_y.push(g1_decompress(&bytes[off..off + 48])?);
        off += 48;
    }
    // Accept both:
    // - v1/v2(flagged): 1-byte flag then optional 48-byte req_y
    // - v2(unflagged legacy from earlier refactor): trailing 48-byte req_y (always present)
    let req_y = match bytes.len().saturating_sub(off) {
        0 => None,
        1 => {
            let flag = bytes[off];
            off += 1;
            match flag {
                0u8 => None,
                1u8 => {
                    if bytes.len() < off + 48 {
                        return Err("PluginCtxNym: truncated CtxNymAux (req_y)");
                    }
                    let y = g1_decompress(&bytes[off..off + 48])?;
                    off += 48;
                    Some(y)
                }
                _ => return Err("PluginCtxNym: invalid CtxNymAux req_y flag"),
            }
        }
        49 => {
            let flag = bytes[off];
            off += 1;
            match flag {
                0u8 => None,
                1u8 => {
                    let y = g1_decompress(&bytes[off..off + 48])?;
                    off += 48;
                    Some(y)
                }
                _ => return Err("PluginCtxNym: invalid CtxNymAux req_y flag"),
            }
        }
        48 => {
            // unflagged legacy: req_y always present
            let y = g1_decompress(&bytes[off..off + 48])?;
            off += 48;
            Some(y)
        }
        _ => return Err("PluginCtxNym: truncated CtxNymAux (req_y)"),
    };
    let _ = off;
    Ok(CtxNymAux {
        ctx,
        nym,
        pedersen_y,
        req_y,
    })
}

impl PluginCtxNym {
    /// Scalar wired into the BBS+ issuance / presentation opening for a 32-byte blind message
    /// after `CU` (see [`crate::core::core_bbs_nizk::materialized_bbs_commitment_opening_subpredicate`]):
    /// `hash_to_fr(msg_bytes)`, where `msg_bytes` are the committed payload bytes (canonical
    /// `blst_fr` encoding when we emit them from `gen_req`).
    fn usk_fr_for_bbs_blind_message(usk_core: &blst_fr) -> blst_fr {
        hash_to_fr(blst_fr_to_bytes(usk_core).as_slice())
    }

    fn ctxnym_nym_g1(ctx: &[u8], usk_u: &blst_fr) -> blst_p1 {
        let h = hash_to_fr(ctx);
        let scalar_nym = fr_mul(&h, usk_u);
        let g1 = unsafe { *blst::blst_p1_generator() };
        g1_mul_scalar(&g1, &scalar_nym)
    }

    /// Fresh random scalar in Fr (same construction as the previous `present` fallback).
    fn random_usk_fr() -> blst_fr {
        let mut rng_bytes = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut rng_bytes);
        hash_to_fr(&rng_bytes)
    }

    /// Resolve `usk` from optional 32-byte sources; if several are present they must agree.
    /// Order: `state_user` (32 B) → `priv_plugin[0]` (32 B) → `cred_usk` (32 B) → fresh random.
    fn resolve_usk_fr(
        state_user: &[u8],
        priv_plugin: &[Vec<u8>],
        cred_usk: Option<&[u8]>,
    ) -> Result<blst_fr, &'static str> {
        let mut frs: Vec<blst_fr> = Vec::new();
        if state_user.len() == 32 {
            let f = bytes_to_blst_fr(state_user)
                .map_err(|_| "CtxNym: invalid usk bytes in state_user")?;
            frs.push(f);
        }
        if let Some(v) = priv_plugin.first() {
            if v.len() == 32 {
                let f = bytes_to_blst_fr(v.as_slice())
                    .map_err(|_| "CtxNym: invalid usk bytes in priv_plugin")?;
                frs.push(f);
            }
        }
        if let Some(b) = cred_usk {
            if b.len() == 32 {
                let f = bytes_to_blst_fr(b)
                    .map_err(|_| "CtxNym: invalid usk bytes from credential")?;
                frs.push(f);
            }
        }
        if frs.is_empty() {
            return Ok(Self::random_usk_fr());
        }
        let expect = blst_fr_to_bytes(&frs[0]);
        for f in &frs[1..] {
            if blst_fr_to_bytes(f) != expect {
                return Err(
                    "CtxNym: conflicting usk inputs (state_user / priv_plugin / credential)",
                );
            }
        }
        Ok(frs[0])
    }

    fn pedersen_r_and_y(ctx: &[u8], usk_u: &blst_fr, k: usize) -> (Vec<blst_fr>, Vec<blst_p1>) {
        let mut r_per_cred = Vec::with_capacity(k);
        let mut pedersen_y = Vec::with_capacity(k);
        for i in 0..k {
            let mut rnd = [0u8; 32];
            rand_core::OsRng.fill_bytes(&mut rnd);
            let r_i = hash_to_fr(&rnd);
            let (g_i, h_i) = ctxnym_pedersen_bases_v1(ctx, i as u64);
            let t0 = g1_mul_scalar(&g_i, &r_i);
            let t1 = g1_mul_scalar(&h_i, usk_u);
            let y_i = g1_add(&t0, &t1);
            r_per_cred.push(r_i);
            pedersen_y.push(y_i);
        }
        (r_per_cred, pedersen_y)
    }
}

/// Plugin that maintains a per-user secret scalar (`usk_u`) and derives a context-dependent nym.
pub struct PluginCtxNym;

type CtxNymCore<PP> = BbsNIZK<PP, (PluginCtxNym,)>;
type CtxNymPubAttrCore<PP> = BbsNIZK<PP, (PluginCtxNym, PluginPubAttrIss)>;

// Presentation-time DL slots:
//   nym = usk_u * (hash_to_fr(ctx) * G1)
const CTXNYM_PRES_NYM_SLOT: SlotId = SlotId(0x7084_0000);
const CTXNYM_PRES_USK_SLOT: SlotId = SlotId(0x7084_0001);
/// Issuance-time placeholder for $r_{\mathrm{req}}$ in
/// $Y_{\mathrm{req}} = r_{\mathrm{req}} G_{\mathrm{req}} + \texttt{usk} H_{\mathrm{req}}$.
const CTXNYM_ISS_R_REQ_SLOT: SlotId = SlotId(0x7084_0002);

impl PluginStateVerifierEntry for PluginCtxNym {
    type StateVerifierEntry = ();
}

impl crate::plugin::PluginStateUserEntry for PluginCtxNym {
    type StateUserEntry = Vec<u8>;
}

impl<PP: PublicParams> Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)> for PluginCtxNym {
    type InputPlugin = Vec<Vec<u8>>;
    type PrivPlugin = Vec<Vec<u8>>;
    type AuxPlugin = CtxNymAux;
    type OutputUserPlugin = blst_p1;
    type StateReqPlugin = ();
    type OutputIssuerPlugin = blst_p1;
    type OutputVerifierPlugin = blst_p1;
    type StateVerifierEntry = ();
    type CheckPredicate = ParametricPredicate;
    type WitnessPlugin = CtxNymWitness;
    type Attribute = blst_p1;
    type CredentialId = ();
    type CredentialView = (
        <CtxNymCore<PP> as CoreBase<PP>>::PublicKey,
        [u8; 32],
        Self::PrivPlugin,
        Self::Attribute,
        <CtxNymCore<PP> as CoreBase<PP>>::Signature,
    );

    fn derive_req_check(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        let mut p = <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::derive_presentation_check(
            in_plugin,
            aux_plugin,
        )?;
        // Always require proof of knowledge of `usk` for the requested credential.
        // Additionally, when endorsement credentials are present (k = pedersen_y.len() > 0),
        // `CTXNYM_PRES_USK_SLOT` is shared across these rows and the endorsement-linking rows.
        let ctx = in_plugin
            .first()
            .ok_or("derive_req_check: in_plugin is empty")?
            .as_slice();
        let idx = aux_plugin.pedersen_y.len() as u64;
        let (g_req, h_req) = ctxnym_pedersen_bases_v1(ctx, idx);
        let y_req = aux_plugin
            .req_y
            .ok_or("derive_req_check: missing req_y (issuance requires it)")?;
        let term = ParametricTerm::configure_eq_g1_lincomb(
            TermOperand::Value(TermValue::G1(y_req)),
            vec![
                (
                    g_req,
                    TermOperand::placeholder(CTXNYM_ISS_R_REQ_SLOT, OperandKind::Fr),
                ),
                (
                    h_req,
                    TermOperand::placeholder(CTXNYM_PRES_USK_SLOT, OperandKind::Fr),
                ),
            ],
        );
        p.append_conjuncts_from(ParametricPredicate::configure(ParametricConjunction::configure(
            vec![ParametricClause::configure(vec![term])],
        )));
        Ok(p)
    }

    fn derive_presentation_check(
        in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        let ctx = in_plugin
            .first()
            .ok_or("derive_presentation_check: in_plugin is empty")?;
        let h = hash_to_fr(ctx.as_slice());
        let g1 = unsafe { *blst::blst_p1_generator() };
        let base = g1_mul_scalar(&g1, &h);

        let term = ParametricTerm::configure_eq_g1_lincomb(
            TermOperand::placeholder(CTXNYM_PRES_NYM_SLOT, OperandKind::G1),
            vec![(
                base,
                TermOperand::placeholder(CTXNYM_PRES_USK_SLOT, OperandKind::Fr),
            )],
        );
        Ok(ParametricPredicate::configure(ParametricConjunction::configure(
            vec![ParametricClause::configure(vec![term])],
        )))
    }

    fn presentation_parametric_assignments(
        _in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Vec<(SlotId, TermValue)>, &'static str> {
        Ok(vec![(CTXNYM_PRES_NYM_SLOT, TermValue::G1(aux_plugin.nym))])
    }

    fn derive_attributes(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Self::Attribute>, &'static str> {
        if priv_plugin.len() != 1 {
            return Err("derive_attributes: CtxNym PrivPlugin must contain exactly one element (usk bytes)");
        }
        let priv_data = priv_plugin[0].as_slice();
        let usk = hash_to_fr(priv_data);
        let g1 = unsafe { *blst::blst_p1_generator() };
        let upk = g1_mul_scalar(&g1, &usk);
        Ok(vec![upk])
    }

    fn gen_req(
        creds: Vec<Self::CredentialView>,
        _issuer_pk: &<CtxNymCore<PP> as CoreBase<PP>>::PublicKey,
        _attr_dependencies: Vec<Self::Attribute>,
        in_plugin: &Self::InputPlugin,
        priv_plugin: &Self::PrivPlugin,
        state_user: &<CtxNymCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::PrivPlugin,
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Vec<Self::OutputUserPlugin>,
        Self::StateReqPlugin,
        <CtxNymCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        let ctx = in_plugin.first().ok_or("gen_req: in_plugin is empty")?.clone();
        let ctx_slice = ctx.as_slice();
        let cred_usk = creds.first().and_then(|c| c.2.first()).map(|v| v.as_slice());
        let usk_u = PluginCtxNym::resolve_usk_fr(
            state_user.as_slice(),
            priv_plugin.as_slice(),
            cred_usk,
        )?;
        let usk = Self::usk_fr_for_bbs_blind_message(&usk_u);
        let k = creds.len();
        if k > 0 {
            let expect = blst_fr_to_bytes(&usk_u);
            for c in &creds {
                let b = c
                    .2
                    .first()
                    .filter(|v| v.len() == 32)
                    .ok_or("gen_req: credential missing 32-byte usk (data_plugins[0])")?;
                if b.as_slice() != expect.as_slice() {
                    return Err(
                        "gen_req: all credentials must carry the same usk (PrivPlugin bytes)",
                    );
                }
            }
        }
        let (r_per_cred, pedersen_y) = PluginCtxNym::pedersen_r_and_y(ctx_slice, &usk, k);
        let nym = PluginCtxNym::ctxnym_nym_g1(ctx_slice, &usk);
        // Always sample `r_req` and publish `req_y` for the requested credential.
        // Use index `k` so the "requested-credential" bases are disjoint from endorsement bases.
        let mut rnd = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut rnd);
        let r_req = hash_to_fr(&rnd);
        let (g_req, h_req) = ctxnym_pedersen_bases_v1(ctx_slice, k as u64);
        let t0 = g1_mul_scalar(&g_req, &r_req);
        let t1 = g1_mul_scalar(&h_req, &usk);
        let req_y = g1_add(&t0, &t1);

        Ok((
            vec![blst_fr_to_bytes(&usk_u).to_vec()], // data_p (PrivPlugin): committed blind message payload (usk_u bytes)
            CtxNymAux { // aux_p (AuxPlugin): public aux for issuance/presentation hooks
                ctx: ctx.clone(),
                nym,
                pedersen_y,
                req_y: Some(req_y), // issuance-only: Y_req for requested credential
            },
            CtxNymWitness { // wit_p (WitnessPlugin): secret witness values for merged issuance NIZK
                r_per_cred,
                usk,
                r_req: Some(r_req), // issuance-only: r_req opening for requested credential
            },
            vec![nym],                    // output_user_p: plugin output for user (nym)
            (),                           // state_req_p: per-plugin request state (unused)
            blst_fr_to_bytes(&usk_u).to_vec(), // state_user_entry': persist usk_u bytes for future requests/presentations
        ))
    }

    fn issue(
        _in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
        _states_i: Vec<<CtxNymCore<PP> as crate::core::CoreState<PP>>::StateIssuer>,
    ) -> Result<(
        Vec<Self::OutputIssuerPlugin>,
        Vec<<CtxNymCore<PP> as crate::core::CoreState<PP>>::StateIssuer>,
    ), &'static str> {
        Ok((vec![aux_plugin.nym], vec![()]))
    }

    fn gen_cred(
        _cred_id: &Self::CredentialId,
        _state_req_plugin: &Self::StateReqPlugin,
        _state_user_entry: &<CtxNymCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::OutputUserPlugin,
        <CtxNymCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        Ok((blst_p1::default(), vec![]))
    }

    fn present(
        _m: &<CtxNymCore<PP> as CoreBase<PP>>::Message,
        creds: Vec<Self::CredentialView>,
        in_plugin: &Self::InputPlugin,
        priv_plugin: &Self::PrivPlugin,
        state_user_entry: &<CtxNymCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Self::OutputUserPlugin,
        <CtxNymCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        if creds.is_empty() {
            return Err("present: at least one credential required");
        }

        let ctx = in_plugin.first().ok_or("present: in_plugin is empty")?.clone();
        let ctx_slice = ctx.as_slice();
        let cred_usk = creds.first().and_then(|c| c.2.first()).map(|v| v.as_slice());
        let usk_u = PluginCtxNym::resolve_usk_fr(
            state_user_entry.as_slice(),
            priv_plugin.as_slice(),
            cred_usk,
        )?;
        let usk = Self::usk_fr_for_bbs_blind_message(&usk_u);

        let expect = blst_fr_to_bytes(&usk_u);
        for c in &creds {
            let b = c
                .2
                .first()
                .filter(|v| v.len() == 32)
                .ok_or("present: credential missing 32-byte usk (data_plugins[0])")?;
            if b.as_slice() != expect.as_slice() {
                return Err("present: all credentials must carry the same usk (PrivPlugin bytes)");
            }
        }

        let k = creds.len();
        let (r_per_cred, pedersen_y) = PluginCtxNym::pedersen_r_and_y(ctx_slice, &usk, k);
        let nym = PluginCtxNym::ctxnym_nym_g1(ctx_slice, &usk);

        Ok((
            CtxNymAux {
                ctx,
                nym,
                pedersen_y,
                req_y: None,
            },
            CtxNymWitness {
                r_per_cred,
                usk,
                r_req: None,
            },
            nym,
            blst_fr_to_bytes(&usk_u).to_vec(),
        ))
    }

    fn verify(
        _m: &<CtxNymCore<PP> as CoreBase<PP>>::Message,
        _in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
        _state_v_entry: &<CtxNymCore<PP> as crate::core::CoreState<PP>>::StateVerifierEntry,
    ) -> Result<(
        Self::OutputVerifierPlugin,
        <CtxNymCore<PP> as crate::core::CoreState<PP>>::StateVerifierEntry,
    ), &'static str> {
        Ok((aux_plugin.nym, ()))
    }

    fn proc_user(
        _in_plugin: &Self::InputPlugin,
        state_u: &<CtxNymCore<PP> as crate::core::CoreState<PP>>::StateUser,
    ) -> Result<(Self::OutputUserPlugin, <CtxNymCore<PP> as crate::core::CoreState<PP>>::StateUser), &'static str> {
        Ok((blst_p1::default(), state_u.clone()))
    }

    fn proc_issuer(
        _in_plugin: &Self::InputPlugin,
        _state_i: &<CtxNymCore<PP> as crate::core::CoreState<PP>>::StateIssuer,
    ) -> Result<(Self::OutputIssuerPlugin, <CtxNymCore<PP> as crate::core::CoreState<PP>>::StateIssuer), &'static str> {
        Ok((blst_p1::default(), ()))
    }

    fn proc_verifier(
        _in_plugin: &Self::InputPlugin,
        _state_v: &<CtxNymCore<PP> as crate::core::CoreState<PP>>::StateVerifier,
    ) -> Result<(Self::OutputVerifierPlugin, <CtxNymCore<PP> as crate::core::CoreState<PP>>::StateVerifier), &'static str> {
        Ok((blst_p1::default(), vec![]))
    }
}

// Two-plugin core: (CtxNym, PubAttrIss) where CtxNym is plugin-0.
impl<PP: PublicParams> Plugin<CtxNymPubAttrCore<PP>, PP, (PluginCtxNym, PluginPubAttrIss)> for PluginCtxNym {
    type InputPlugin = Vec<Vec<u8>>;
    type PrivPlugin = Vec<Vec<u8>>;
    type AuxPlugin = CtxNymAux;
    type OutputUserPlugin = blst_p1;
    type StateReqPlugin = ();
    type OutputIssuerPlugin = blst_p1;
    type OutputVerifierPlugin = blst_p1;
    type StateVerifierEntry = ();
    type CheckPredicate = ParametricPredicate;
    type WitnessPlugin = CtxNymWitness;
    type Attribute = blst_p1;
    type CredentialId = ();
    // For the 2-plugin core, the projected CredentialView uses a unit in the signature slot.
    type CredentialView = (
        <CtxNymPubAttrCore<PP> as CoreBase<PP>>::PublicKey,
        [u8; 32],
        Self::PrivPlugin,
        Self::Attribute,
        (),
    );

    fn derive_req_check(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::derive_req_check(in_plugin, aux_plugin)
    }

    fn derive_presentation_check(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::derive_presentation_check(in_plugin, aux_plugin)
    }

    fn presentation_parametric_assignments(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Vec<(SlotId, TermValue)>, &'static str> {
        <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::presentation_parametric_assignments(in_plugin, aux_plugin)
    }

    fn derive_attributes(priv_plugin: &Self::PrivPlugin) -> Result<Vec<Self::Attribute>, &'static str> {
        <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::derive_attributes(priv_plugin)
    }

    fn gen_req(
        creds: Vec<Self::CredentialView>,
        issuer_pk: &<CtxNymPubAttrCore<PP> as CoreBase<PP>>::PublicKey,
        attr_dependencies: Vec<Self::Attribute>,
        in_plugin: &Self::InputPlugin,
        priv_plugin: &Self::PrivPlugin,
        state_user: &<CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::PrivPlugin,
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Vec<Self::OutputUserPlugin>,
        Self::StateReqPlugin,
        <CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        let state_bytes = match state_user {
            TwoUserStateRow::Plugin0(v) => v,
            TwoUserStateRow::Plugin1(_) => return Err("PluginCtxNym(two): gen_req expects Plugin0 user state row"),
        };
        let (data, aux, wit, out_u, st_req, st_u_bytes) =
            <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::gen_req(
                creds,
                issuer_pk,
                attr_dependencies,
                in_plugin,
                priv_plugin,
                state_bytes,
            )?;
        Ok((data, aux, wit, out_u, st_req, TwoUserStateRow::Plugin0(st_u_bytes)))
    }

    fn issue(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
        states_i: Vec<<CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateIssuer>,
    ) -> Result<(
        Vec<Self::OutputIssuerPlugin>,
        Vec<<CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateIssuer>,
    ), &'static str> {
        <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::issue(in_plugin, aux_plugin, states_i)
    }

    fn gen_cred(
        cred_id: &Self::CredentialId,
        state_req_plugin: &Self::StateReqPlugin,
        state_user_entry: &<CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::OutputUserPlugin,
        <CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        let st_bytes = match state_user_entry {
            TwoUserStateRow::Plugin0(v) => v,
            TwoUserStateRow::Plugin1(_) => return Err("PluginCtxNym(two): gen_cred expects Plugin0 user state row"),
        };
        let (ou, st_u_bytes) =
            <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::gen_cred(cred_id, state_req_plugin, st_bytes)?;
        Ok((ou, TwoUserStateRow::Plugin0(st_u_bytes)))
    }

    fn present(
        m: &<CtxNymPubAttrCore<PP> as CoreBase<PP>>::Message,
        creds: Vec<Self::CredentialView>,
        in_plugin: &Self::InputPlugin,
        priv_plugin: &Self::PrivPlugin,
        state_user_entry: &<CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Self::OutputUserPlugin,
        <CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        let st_bytes = match state_user_entry {
            TwoUserStateRow::Plugin0(v) => v,
            TwoUserStateRow::Plugin1(_) => return Err("PluginCtxNym(two): present expects Plugin0 user state row"),
        };
        let (aux, wit, out_u, st_u_bytes) =
            <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::present(m, creds, in_plugin, priv_plugin, st_bytes)?;
        Ok((aux, wit, out_u, TwoUserStateRow::Plugin0(st_u_bytes)))
    }

    fn verify(
        m: &<CtxNymPubAttrCore<PP> as CoreBase<PP>>::Message,
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
        state_v_entry: &<CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateVerifierEntry,
    ) -> Result<(
        Self::OutputVerifierPlugin,
        <CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateVerifierEntry,
    ), &'static str> {
        let st_v = match state_v_entry {
            TwoUserStateRow::Plugin0(v) => v,
            TwoUserStateRow::Plugin1(_) => return Err("PluginCtxNym(two): verify expects Plugin0 verifier state row"),
        };
        let (out_v, st_v2) =
            <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::verify(m, in_plugin, aux_plugin, st_v)?;
        Ok((out_v, TwoUserStateRow::Plugin0(st_v2)))
    }

    fn proc_user(
        in_plugin: &Self::InputPlugin,
        state_u: &<CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateUser,
    ) -> Result<(
        Self::OutputUserPlugin,
        <CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateUser,
    ), &'static str> {
        let _ = in_plugin;
        Ok((blst_p1::default(), state_u.clone()))
    }

    fn proc_issuer(
        in_plugin: &Self::InputPlugin,
        state_i: &<CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateIssuer,
    ) -> Result<(
        Self::OutputIssuerPlugin,
        <CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateIssuer,
    ), &'static str> {
        let (oi, st_i) =
            <PluginCtxNym as Plugin<CtxNymCore<PP>, PP, (PluginCtxNym,)>>::proc_issuer(in_plugin, state_i)?;
        Ok((oi, st_i))
    }

    fn proc_verifier(
        in_plugin: &Self::InputPlugin,
        state_v: &<CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateVerifier,
    ) -> Result<(
        Self::OutputVerifierPlugin,
        <CtxNymPubAttrCore<PP> as crate::core::CoreState<PP>>::StateVerifier,
    ), &'static str> {
        let _ = (in_plugin, state_v);
        Ok((blst_p1::default(), vec![]))
    }
}

impl<PP: PublicParams> BbsNizkIssuanceHooks<PP, (PluginCtxNym, PluginPubAttrIss)> for PluginCtxNym {
    fn encode_aux_for_presentation_hook(aux: &Self::AuxPlugin) -> Vec<u8> {
        encode_ctxnym_aux(aux)
    }

    fn bbs_blind_committed_messages_from_priv(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        <PluginCtxNym as BbsNizkIssuanceHooks<PP, (PluginCtxNym,)>>::bbs_blind_committed_messages_from_priv(priv_plugin)
    }

    fn bbs_committed_message_slots_for_issue_row(
        in_plugin: &Self::InputPlugin,
    ) -> Result<usize, &'static str> {
        <PluginCtxNym as BbsNizkIssuanceHooks<PP, (PluginCtxNym,)>>::bbs_committed_message_slots_for_issue_row(in_plugin)
    }

    fn issuance_nizk_merge_extras(
        merged_pred: &mut MergedAndPredicate,
        merged_wit: &mut MergedAndWitness,
        public_inputs: &IssuanceNizkPublicInputs,
        witness_plugins: &[<(PluginCtxNym, PluginPubAttrIss) as crate::plugin::PluginList<BbsNIZK<PP, (PluginCtxNym, PluginPubAttrIss)>, PP>>::WitnessPlugin],
    ) -> Result<(), &'static str> {
        let opaque = public_inputs
            .aux_hook_opaque_rows
            .iter()
            .find_map(|v| decode_ctxnym_aux(v.as_slice()).ok().map(|_| v.as_slice()))
            .unwrap_or(&[]);
        // The BBS opening witness indices may be offset by other merged scalars (e.g. DL terms).
        // Derive the global witness index for this row’s `usk` from the BBS opening pedersen clause.
        let bbs_w0 = merged_pred
            .pedersen
            .first()
            .and_then(|p| p.witness_indices.first())
            .copied()
            .unwrap_or(0);
        let _ = public_inputs; // keep for future extensions
        let usk_i = bbs_w0.saturating_add(2);
        let w = witness_plugins
            .iter()
            .find_map(|tw| match tw {
                TwoWitness::_0(w) => Some(w),
                _ => None,
            })
            .ok_or("PluginCtxNym(two): issuance missing witness row")?;
        ctxnym_issuance_merge_row(merged_pred, Some(merged_wit), Some(w), opaque, usk_i)
    }

    fn issuance_verify_merge_merged_extras(
        merged: &mut MergedAndPredicate,
        _pk: &<crate::core::sigc::BBSPlus as crate::core::sigc::SigC<crate::core::PairingPublicParams>>::SigCPublicKey,
        _com: &blst_p1,
        _in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
        bbs_blind_message_witness_start: usize,
    ) -> Result<(), &'static str> {
        let opaque = encode_ctxnym_aux(aux_plugin);
        ctxnym_issuance_merge_row(
            merged,
            None,
            None,
            opaque.as_slice(),
            bbs_blind_message_witness_start,
        )
    }
}

fn find_ctxnym_nym_dl_term(final_predicate: &ParametricPredicate) -> Result<(blst_p1, blst_p1), &'static str> {
    for clause in final_predicate.conjunction().clauses() {
        for term in clause.terms() {
            let Some((lhs, pairs)) = term.as_eq_lhs_and_g1_lincomb() else {
                continue;
            };
            if pairs.len() != 1 {
                continue;
            }
            let (base, s_op) = &pairs[0];
            let TermOperand::Placeholder { slot, expected } = s_op else {
                continue;
            };
            if *slot != CTXNYM_PRES_USK_SLOT || *expected != OperandKind::Fr {
                continue;
            }
            let nym = match lhs {
                TermOperand::Value(TermValue::G1(p)) => *p,
                _ => continue,
            };
            return Ok((*base, nym));
        }
    }
    Err("PluginCtxNym: missing CtxNym DL term in final predicate")
}

/// Append CtxNym DL + Pedersen rows to the merged issuance Riss predicate (and witness on prove).
fn ctxnym_issuance_merge_row(
    merged_pred: &mut MergedAndPredicate,
    merged_wit: Option<&mut MergedAndWitness>,
    witness: Option<&CtxNymWitness>,
    opaque_row: &[u8],
    usk_witness_idx: usize,
) -> Result<(), &'static str> {
    if opaque_row.len() < 4 || opaque_row[..4].as_ref() != CTXNYM_AUX_MAGIC.as_slice() {
        return Ok(());
    }
    let meta = decode_ctxnym_aux(opaque_row)?;
    let k = meta.pedersen_y.len();
    if let Some(w) = witness {
        if w.r_per_cred.len() != k {
            return Err("PluginCtxNym: issuance witness r_per_cred length mismatch");
        }
    }
    let r_start = match merged_wit.as_ref() {
        Some(w) => w.scalars.len(),
        // Verify path: existing witness slots include *all* prior merged clauses (DL + BBS opening).
        None => crate::core::nizk::merged_num_witness_slots(merged_pred),
    };
    if let (Some(w), Some(wit)) = (witness, merged_wit) {
        for r in &w.r_per_cred {
            wit.scalars.push(*r);
        }
        wit.scalars.push(w.r_req.ok_or("PluginCtxNym: issuance missing r_req")?);
    }
    let ctxs = meta.ctx.as_slice();
    let h = hash_to_fr(ctxs);
    let g1 = unsafe { *blst::blst_p1_generator() };
    let g = g1_mul_scalar(&g1, &h);
    // Use witness-derived nym for prove (exact point); aux wire uses G1 compression which can
    // differ in representation from the original `nym` used when building the witness scalars.
    let p_nym = match witness {
        Some(w) => PluginCtxNym::ctxnym_nym_g1(ctxs, &w.usk),
        None => meta.nym,
    };
    merged_pred.dl.push(DlSubclause {
        g,
        p: p_nym,
        witness_idx: usk_witness_idx,
    });
    let ctx = meta.ctx.as_slice();
    for i in 0..k {
        let (gi, hi) = ctxnym_pedersen_bases_v1(ctx, i as u64);
        merged_pred.pedersen.push(PedersenSubclause {
            bases: vec![gi, hi],
            public: meta.pedersen_y[i],
            witness_indices: vec![r_start + i, usk_witness_idx],
        });
    }
    // Always include the requested-credential row at index `k`.
    let y_req = meta
        .req_y
        .ok_or("PluginCtxNym: issuance missing req_y in aux")?;
    let (g_req, h_req) = ctxnym_pedersen_bases_v1(ctx, k as u64);
    merged_pred.pedersen.push(PedersenSubclause {
        bases: vec![g_req, h_req],
        public: y_req,
        witness_indices: vec![r_start + k, usk_witness_idx],
    });
    Ok(())
}

impl<PP: PublicParams> BbsNizkIssuanceHooks<PP, (PluginCtxNym,)> for PluginCtxNym {
    fn encode_aux_for_presentation_hook(aux: &Self::AuxPlugin) -> Vec<u8> {
        encode_ctxnym_aux(aux)
    }

    fn presentation_nizk_clause(
        final_predicate: &ParametricPredicate,
        public_inputs: &PresentationNizkPublicInputs,
        witnesses: &PresentationNizkWitnessBundle<
            <(PluginCtxNym,) as crate::plugin::PluginList<CtxNymCore<PP>, PP>>::WitnessPlugin,
        >,
    ) -> Result<(MergedAndPredicate, MergedAndWitness), &'static str> {
        let (mut pred, mut wit) =
            crate::core::core_bbs_nizk::compile_parametric_predicate_to_merged_presentation_nizk(
                final_predicate,
                public_inputs.bbs_first_clause_index,
            )?;

        let opaque = public_inputs
            .aux_hook_opaque_rows
            .first()
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let meta = decode_ctxnym_aux(opaque).ok();

        let (g, p_nym) = find_ctxnym_nym_dl_term(final_predicate)?;
        let k = meta.as_ref().map(|m| m.pedersen_y.len()).unwrap_or(0);

        let is_prove = witnesses.witness_plugins.first().is_some();
        if is_prove {
            let w = witnesses
                .witness_plugins
                .first()
                .ok_or("PluginCtxNym: missing witness")?;
            if w.r_per_cred.len() != k {
                return Err("PluginCtxNym: witness r_per_cred length does not match Pedersen row count");
            }
        }

        let base_len = wit.scalars.len();

        if is_prove {
            let w = witnesses.witness_plugins.first().unwrap();
            for r in &w.r_per_cred {
                wit.scalars.push(*r);
            }
        }

        let usk_witness_idx = base_len + k;
        if is_prove {
            let w = witnesses.witness_plugins.first().unwrap();
            wit.scalars.push(w.usk);
        }

        pred.dl.push(DlSubclause {
            g,
            p: p_nym,
            witness_idx: usk_witness_idx,
        });

        if let Some(m) = meta {
            let ctx = m.ctx.as_slice();
            if m.pedersen_y.len() != k {
                return Err("PluginCtxNym: aux / meta Pedersen length mismatch");
            }
            for i in 0..k {
                let (gi, hi) = ctxnym_pedersen_bases_v1(ctx, i as u64);
                pred.pedersen.push(PedersenSubclause {
                    bases: vec![gi, hi],
                    public: m.pedersen_y[i],
                    witness_indices: vec![base_len + i, usk_witness_idx],
                });
            }
        }

        Ok((pred, wit))
    }

    fn bbs_blind_committed_messages_from_priv(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        if priv_plugin.len() != 1 || priv_plugin[0].len() != 32 {
            return Err("PluginCtxNym: PrivPlugin must be exactly one 32-byte usk payload");
        }
        Ok(vec![priv_plugin[0].clone()])
    }

    fn bbs_committed_message_slots_for_issue_row(
        _in_plugin: &Self::InputPlugin,
    ) -> Result<usize, &'static str> {
        Ok(1)
    }

    fn issuance_nizk_merge_extras(
        merged_pred: &mut MergedAndPredicate,
        merged_wit: &mut MergedAndWitness,
        public_inputs: &IssuanceNizkPublicInputs,
        witness_plugins: &[<(PluginCtxNym,) as crate::plugin::PluginList<BbsNIZK<PP, (PluginCtxNym,)>, PP>>::WitnessPlugin],
    ) -> Result<(), &'static str> {
        let opaque = public_inputs
            .aux_hook_opaque_rows
            .first()
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        // The BBS opening witness indices may be offset by other merged scalars (e.g. DL terms).
        // Derive the global witness index for this row’s `usk` from the BBS opening pedersen clause.
        let bbs_w0 = merged_pred
            .pedersen
            .first()
            .and_then(|p| p.witness_indices.first())
            .copied()
            .unwrap_or(0);
        let _ = public_inputs; // keep for future extensions
        let usk_i = bbs_w0.saturating_add(2);
        let w = witness_plugins
            .first()
            .ok_or("PluginCtxNym: issuance missing witness row")?;
        ctxnym_issuance_merge_row(merged_pred, Some(merged_wit), Some(w), opaque, usk_i)
    }

    fn issuance_verify_merge_merged_extras(
        merged: &mut MergedAndPredicate,
        _pk: &<crate::core::sigc::BBSPlus as crate::core::sigc::SigC<crate::core::PairingPublicParams>>::SigCPublicKey,
        _com: &blst_p1,
        _in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
        bbs_blind_message_witness_start: usize,
    ) -> Result<(), &'static str> {
        let opaque = encode_ctxnym_aux(aux_plugin);
        ctxnym_issuance_merge_row(merged, None, None, opaque.as_slice(), bbs_blind_message_witness_start)
    }
}

