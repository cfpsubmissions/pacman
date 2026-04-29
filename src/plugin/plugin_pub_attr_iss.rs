//! Plugin for public attributes: request-time checks bind committed G1 points to
//! scalar multiples of per-index G1 bases; with BBS+ blind issuance, bases align with message `H_i`.

use crate::core::{BbsNizkIssuanceHooks, CoreBase, CoreState, PublicParams, BbsNIZK};
use crate::helper::unsafe_helpers::{bytes_to_blst_fr, hash_to_fr, hash_to_g1};
#[cfg(test)]
use crate::helper::unsafe_helpers::g1_mul_scalar;
use crate::plugin::{Plugin, PluginCtxNym, PluginSelDis, PluginStateVerifierEntry, TwoUserStateRow};
use crate::predicate::{
    ConfigurableClause, ConfigurableConjunction, ConfigurablePredicate, OperandKind,
    ParametricClause, ParametricConjunction, ParametricPredicate, ParametricTerm, SlotId, TermOperand,
    TermValue,
};

/// Plugin for public attributes.
pub struct PluginPubAttrIss;

/// Issuance-time public-attribute input: literal attribute blobs, or indices into prior credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PubAttrIssInputPlugin {
    /// Holder-supplied attribute payloads for this request row (legacy).
    Raw(Vec<Vec<u8>>),
    /// Re-prove attributes already present on credentials: `(credential_index, attribute_index)` into
    /// each view's private payload (`CredentialView` field at index 2, same layout as [`PluginPubAttrIss::PrivPlugin`]).
    Indexed(Vec<(usize, usize)>),
}

impl From<Vec<Vec<u8>>> for PubAttrIssInputPlugin {
    fn from(v: Vec<Vec<u8>>) -> Self {
        Self::Raw(v)
    }
}

/// Auxiliary data for issuance: optional G1 bases matching BBS+ `H` for each public attribute
/// (`g1_bases[i]` = generator for attribute `i` in the Pedersen commitment). Filled by the core
/// before [`PluginPubAttrIss::derive_req_check`].
#[derive(Clone)]
pub struct PubAttrIssAux {
    pub g1_bases: Option<Vec<blst::blst_p1>>,
    /// Populated by [`PluginPubAttrIss::gen_req`] for [`PubAttrIssInputPlugin::Indexed`]; aligns with pairs.
    pub attr_bytes: Option<Vec<Vec<u8>>>,
}

impl Default for PubAttrIssAux {
    fn default() -> Self {
        Self {
            g1_bases: None,
            attr_bytes: None,
        }
    }
}

type PubAttrCore<PP> = BbsNIZK<PP, (PluginPubAttrIss,)>;
type PubAttrSelCore<PP> = BbsNIZK<PP, (PluginPubAttrIss, PluginSelDis)>;
type CtxNymPubAttrCore<PP> = BbsNIZK<PP, (PluginCtxNym, PluginPubAttrIss)>;

/// Base [`SlotId`] for the G1 point `X_i` in `X_i = x_i * G_i` from
/// [`PluginPubAttrIss::derive_req_check`] only ([`PluginPubAttrIss::derive_presentation_check`]
/// contributes no conjuncts). The RHS is encoded structurally as [`ParametricTermRhs::G1LinComb`]
/// with base `G_i` and scalar `x_i` (see [`ParametricTerm::configure_eq_g1_lincomb`]).
///
/// Slots used are `pub_attr_iss_x_slot(i)` for `i in 0..raw_row_len`. Pick disjoint slot ranges
/// when composing predicates so placeholders do not accidentally unify.
pub const PUB_ATTR_ISS_X_SLOT_BASE: u32 = 0x7081_0000;

/// Base [`SlotId`] for `X_{credential, attribute}` when [`PubAttrIssInputPlugin::Indexed`] is used
/// (disjoint from [`PUB_ATTR_ISS_X_SLOT_BASE`] and selective-disclosure presentation slots).
pub const PUB_ATTR_ISS_REQ_X_SLOT_BASE: u32 = 0x7085_0000;
const PUB_ATTR_ISS_REQ_ATTR_STRIDE: u32 = 4096;

#[inline]
pub fn pub_attr_iss_x_slot(i: usize) -> SlotId {
    SlotId(PUB_ATTR_ISS_X_SLOT_BASE.wrapping_add(i as u32))
}

#[inline]
pub fn pub_attr_iss_req_x_slot(cred_idx: usize, attr_idx: usize) -> SlotId {
    let o = (cred_idx as u32)
        .saturating_mul(PUB_ATTR_ISS_REQ_ATTR_STRIDE)
        .saturating_add(attr_idx as u32);
    SlotId(PUB_ATTR_ISS_REQ_X_SLOT_BASE.wrapping_add(o))
}

/// Per-attribute G1 generator `G_i` used in `X_i = x_i · G_i` (domain-separated `hash_to_g1`).
///
/// This is intentionally `pub` so other plugins (e.g. selective disclosure) can build predicates
/// that refer to the same base points.
pub fn pub_attr_iss_g1_base(i: usize) -> blst::blst_p1 {
    let mut dom = b"pacman::plugin_pub_attr_iss::Gi".to_vec();
    dom.extend_from_slice(&(i as u64).to_le_bytes());
    hash_to_g1(&dom)
}

/// Map one `Vec<u8>` blob to an `Fr` (32-byte LE field encoding, else `hash_to_fr`).
fn fr_from_input_bytes(x: &[u8]) -> Result<blst::blst_fr, &'static str> {
    if x.len() == 32 {
        bytes_to_blst_fr(x)
    } else {
        Ok(hash_to_fr(x))
    }
}

/// Scalar map for attribute bytes: matches BBS+ Pedersen [`hash_to_fr`] when using bound `H` bases;
/// otherwise 32-byte LE `Fr` or [`hash_to_fr`] (standalone).
fn attr_scalar_for_req(x_bytes: &[u8], aux: &PubAttrIssAux) -> Result<blst::blst_fr, &'static str> {
    if aux.g1_bases.is_some() {
        Ok(hash_to_fr(x_bytes))
    } else {
        fr_from_input_bytes(x_bytes)
    }
}

fn g1_base_for_attr(i: usize, aux: &PubAttrIssAux) -> blst::blst_p1 {
    aux.g1_bases
        .as_ref()
        .and_then(|v| v.get(i))
        .copied()
        .unwrap_or_else(|| pub_attr_iss_g1_base(i))
}

fn public_point_predicates(
    in_plugin: &PubAttrIssInputPlugin,
    aux: &PubAttrIssAux,
) -> Result<ParametricPredicate, &'static str> {
    match in_plugin {
        PubAttrIssInputPlugin::Raw(rows) => {
            let mut clauses = Vec::with_capacity(rows.len());
            for (i, x_bytes) in rows.iter().enumerate() {
                let x_fr = attr_scalar_for_req(x_bytes.as_slice(), aux)?;
                let g_i = g1_base_for_attr(i, aux);
                let term = ParametricTerm::configure_eq_g1_lincomb(
                    TermOperand::placeholder(pub_attr_iss_x_slot(i), OperandKind::G1),
                    vec![(g_i, TermOperand::Value(TermValue::Fr(x_fr)))],
                );
                clauses.push(ParametricClause::configure(vec![term]));
            }
            Ok(ParametricPredicate::configure(ParametricConjunction::configure(clauses)))
        }
        PubAttrIssInputPlugin::Indexed(pairs) => {
            let bytes = aux
                .attr_bytes
                .as_ref()
                .ok_or("PluginPubAttrIss: Indexed input requires aux.attr_bytes from gen_req")?;
            if bytes.len() != pairs.len() {
                return Err("PluginPubAttrIss: Indexed input length mismatch vs aux.attr_bytes");
            }
            let mut clauses = Vec::with_capacity(pairs.len());
            for (k, (&(cred_idx, attr_idx), x_bytes)) in pairs.iter().zip(bytes.iter()).enumerate() {
                let x_fr = attr_scalar_for_req(x_bytes.as_slice(), aux)?;
                let g_i = g1_base_for_attr(k, aux);
                let term = ParametricTerm::configure_eq_g1_lincomb(
                    TermOperand::placeholder(pub_attr_iss_req_x_slot(cred_idx, attr_idx), OperandKind::G1),
                    vec![(g_i, TermOperand::Value(TermValue::Fr(x_fr)))],
                );
                clauses.push(ParametricClause::configure(vec![term]));
            }
            Ok(ParametricPredicate::configure(ParametricConjunction::configure(clauses)))
        }
    }
}

impl PluginStateVerifierEntry for PluginPubAttrIss {
    type StateVerifierEntry = ();
}

impl crate::plugin::PluginStateUserEntry for PluginPubAttrIss {
    type StateUserEntry = Vec<()>;
}

impl<PP: PublicParams> Plugin<PubAttrCore<PP>, PP, (PluginPubAttrIss,)> for PluginPubAttrIss {
    type InputPlugin = PubAttrIssInputPlugin;
    type PrivPlugin = Vec<Vec<u8>>;
    type AuxPlugin = PubAttrIssAux;
    type OutputUserPlugin = ();
    type OutputIssuerPlugin = ();
    type OutputVerifierPlugin = ();
    type StateReqPlugin = ();
    type StateVerifierEntry = ();
    type CheckPredicate = ParametricPredicate;
    type WitnessPlugin = ();
    type Attribute = Vec<u8>;
    type CredentialId = ();
    type CredentialView = (
        <PubAttrCore<PP> as CoreBase<PP>>::PublicKey,
        [u8; 32],
        Self::PrivPlugin,
        Self::Attribute,
        <PubAttrCore<PP> as CoreBase<PP>>::Signature,
    );

    fn derive_req_check(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        public_point_predicates(in_plugin, aux_plugin)
    }

    fn derive_presentation_check(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        Ok(ParametricPredicate::configure(ParametricConjunction::default()))
    }

    fn derive_attributes(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Self::Attribute>, &'static str> {
        Ok(priv_plugin.iter().cloned().collect())
    }

    fn gen_req(
        creds: Vec<Self::CredentialView>,
        _issuer_pk: &<PubAttrCore<PP> as CoreBase<PP>>::PublicKey,
        _attr_dependencies: Vec<Self::Attribute>,
        in_plugin: &Self::InputPlugin,
        _priv_plugin: &Self::PrivPlugin,
        _state_user: &<PubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::PrivPlugin,
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Vec<Self::OutputUserPlugin>,
        Self::StateReqPlugin,
        <PubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        let (priv_p, aux_p) = match in_plugin {
            PubAttrIssInputPlugin::Raw(v) => (v.clone(), PubAttrIssAux::default()),
            PubAttrIssInputPlugin::Indexed(pairs) => {
                let mut rows = Vec::with_capacity(pairs.len());
                for &(ci, ai) in pairs {
                    let c = creds
                        .get(ci)
                        .ok_or("PluginPubAttrIss: credential index out of range")?;
                    let b = c
                        .2
                        .get(ai)
                        .cloned()
                        .ok_or("PluginPubAttrIss: attribute index out of range for credential")?;
                    rows.push(b);
                }
                let aux = PubAttrIssAux {
                    g1_bases: None,
                    attr_bytes: Some(rows.clone()),
                };
                (rows, aux)
            }
        };
        Ok((
            priv_p,
            aux_p,
            Default::default(),
            vec![()],
            Default::default(),
            Default::default(),
        ))
    }

    fn issue(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
        _states_i: Vec<<PubAttrCore<PP> as CoreState<PP>>::StateIssuer>,
    ) -> Result<(
        Vec<Self::OutputIssuerPlugin>,
        Vec<<PubAttrCore<PP> as CoreState<PP>>::StateIssuer>,
    ), &'static str> {
        Ok((vec![()], vec![]))
    }

    fn gen_cred(
        _cred_id: &Self::CredentialId,
        _state_req_plugin: &Self::StateReqPlugin,
        _state_user_entry: &<PubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::OutputUserPlugin,
        <PubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        Ok(((), vec![]))
    }

    fn present(
        _m: &<PubAttrCore<PP> as CoreBase<PP>>::Message,
        _creds: Vec<Self::CredentialView>,
        _in_plugin: &Self::InputPlugin,
        _priv_plugin: &Self::PrivPlugin,
        _state_user_entry: &<PubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Self::OutputUserPlugin,
        <PubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        Ok((PubAttrIssAux::default(), (), (), vec![]))
    }

    fn verify(
        _m: &<PubAttrCore<PP> as CoreBase<PP>>::Message,
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
        _state_v_entry: &<PubAttrCore<PP> as CoreState<PP>>::StateVerifierEntry,
    ) -> Result<(
        Self::OutputVerifierPlugin,
        <PubAttrCore<PP> as CoreState<PP>>::StateVerifierEntry,
    ), &'static str> {
        Ok(((), ()))
    }

    fn proc_user(
        _in_plugin: &Self::InputPlugin,
        state_u: &<PubAttrCore<PP> as CoreState<PP>>::StateUser,
    ) -> Result<(Self::OutputUserPlugin, <PubAttrCore<PP> as CoreState<PP>>::StateUser), &'static str> {
        Ok(((), state_u.clone()))
    }

    fn proc_issuer(
        _in_plugin: &Self::InputPlugin,
        _state_i: &<PubAttrCore<PP> as CoreState<PP>>::StateIssuer,
    ) -> Result<(Self::OutputIssuerPlugin, <PubAttrCore<PP> as CoreState<PP>>::StateIssuer), &'static str> {
        Ok(((), ()))
    }

    fn proc_verifier(
        _in_plugin: &Self::InputPlugin,
        _state_v: &<PubAttrCore<PP> as CoreState<PP>>::StateVerifier,
    ) -> Result<(Self::OutputVerifierPlugin, <PubAttrCore<PP> as CoreState<PP>>::StateVerifier), &'static str> {
        Ok(((), vec![]))
    }
}

// Two-plugin core: (CtxNym, PubAttrIss) where PubAttrIss is plugin-1.
impl<PP: PublicParams> Plugin<CtxNymPubAttrCore<PP>, PP, (PluginCtxNym, PluginPubAttrIss)> for PluginPubAttrIss {
    type InputPlugin = PubAttrIssInputPlugin;
    type PrivPlugin = Vec<Vec<u8>>;
    type AuxPlugin = PubAttrIssAux;
    type OutputUserPlugin = ();
    type OutputIssuerPlugin = ();
    type OutputVerifierPlugin = ();
    type StateReqPlugin = ();
    type StateVerifierEntry = ();
    type CheckPredicate = ParametricPredicate;
    type WitnessPlugin = ();
    type Attribute = Vec<u8>;
    type CredentialId = ();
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
        public_point_predicates(in_plugin, aux_plugin)
    }

    fn derive_presentation_check(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        Ok(ParametricPredicate::configure(ParametricConjunction::default()))
    }

    fn derive_attributes(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Self::Attribute>, &'static str> {
        Ok(priv_plugin.iter().cloned().collect())
    }

    fn gen_req(
        creds: Vec<Self::CredentialView>,
        _issuer_pk: &<CtxNymPubAttrCore<PP> as CoreBase<PP>>::PublicKey,
        _attr_dependencies: Vec<Self::Attribute>,
        in_plugin: &Self::InputPlugin,
        _priv_plugin: &Self::PrivPlugin,
        state_user: &<CtxNymPubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::PrivPlugin,
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Vec<Self::OutputUserPlugin>,
        Self::StateReqPlugin,
        <CtxNymPubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        let _ = match state_user {
            TwoUserStateRow::Plugin1(_) => {}
            TwoUserStateRow::Plugin0(_) => {
                return Err("PluginPubAttrIss(two): gen_req expects Plugin1 user state row");
            }
        };
        let (priv_p, aux_p) = match in_plugin {
            PubAttrIssInputPlugin::Raw(v) => (v.clone(), PubAttrIssAux::default()),
            PubAttrIssInputPlugin::Indexed(pairs) => {
                let mut rows = Vec::with_capacity(pairs.len());
                for &(ci, ai) in pairs {
                    let c = creds
                        .get(ci)
                        .ok_or("PluginPubAttrIss(two): credential index out of range")?;
                    let b = c
                        .2
                        .get(ai)
                        .cloned()
                        .ok_or("PluginPubAttrIss(two): attribute index out of range for credential")?;
                    rows.push(b);
                }
                let aux = PubAttrIssAux {
                    g1_bases: None,
                    attr_bytes: Some(rows.clone()),
                };
                (rows, aux)
            }
        };
        Ok((
            priv_p,
            aux_p,
            Default::default(),
            vec![()],
            Default::default(),
            TwoUserStateRow::Plugin1(vec![]),
        ))
    }

    fn issue(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
        _states_i: Vec<<CtxNymPubAttrCore<PP> as CoreState<PP>>::StateIssuer>,
    ) -> Result<(
        Vec<Self::OutputIssuerPlugin>,
        Vec<<CtxNymPubAttrCore<PP> as CoreState<PP>>::StateIssuer>,
    ), &'static str> {
        Ok((vec![()], vec![]))
    }

    fn gen_cred(
        _cred_id: &Self::CredentialId,
        _state_req_plugin: &Self::StateReqPlugin,
        state_user_entry: &<CtxNymPubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::OutputUserPlugin,
        <CtxNymPubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        let _ = match state_user_entry {
            TwoUserStateRow::Plugin1(_) => {}
            TwoUserStateRow::Plugin0(_) => {
                return Err("PluginPubAttrIss(two): gen_cred expects Plugin1 user state row");
            }
        };
        Ok(((), TwoUserStateRow::Plugin1(vec![])))
    }

    fn present(
        _m: &<CtxNymPubAttrCore<PP> as CoreBase<PP>>::Message,
        _creds: Vec<Self::CredentialView>,
        _in_plugin: &Self::InputPlugin,
        _priv_plugin: &Self::PrivPlugin,
        state_user_entry: &<CtxNymPubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Self::OutputUserPlugin,
        <CtxNymPubAttrCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        let _ = match state_user_entry {
            TwoUserStateRow::Plugin1(_) => {}
            TwoUserStateRow::Plugin0(_) => {
                return Err("PluginPubAttrIss(two): present expects Plugin1 user state row");
            }
        };
        Ok((PubAttrIssAux::default(), (), (), TwoUserStateRow::Plugin1(vec![])))
    }

    fn verify(
        _m: &<CtxNymPubAttrCore<PP> as CoreBase<PP>>::Message,
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
        state_v_entry: &<CtxNymPubAttrCore<PP> as CoreState<PP>>::StateVerifierEntry,
    ) -> Result<(
        Self::OutputVerifierPlugin,
        <CtxNymPubAttrCore<PP> as CoreState<PP>>::StateVerifierEntry,
    ), &'static str> {
        let _ = match state_v_entry {
            TwoUserStateRow::Plugin1(_) => {}
            TwoUserStateRow::Plugin0(_) => {
                return Err("PluginPubAttrIss(two): verify expects Plugin1 verifier state row");
            }
        };
        Ok(((), TwoUserStateRow::Plugin1(())))
    }

    fn proc_user(
        _in_plugin: &Self::InputPlugin,
        state_u: &<CtxNymPubAttrCore<PP> as CoreState<PP>>::StateUser,
    ) -> Result<(Self::OutputUserPlugin, <CtxNymPubAttrCore<PP> as CoreState<PP>>::StateUser), &'static str> {
        Ok(((), state_u.clone()))
    }

    fn proc_issuer(
        _in_plugin: &Self::InputPlugin,
        _state_i: &<CtxNymPubAttrCore<PP> as CoreState<PP>>::StateIssuer,
    ) -> Result<(Self::OutputIssuerPlugin, <CtxNymPubAttrCore<PP> as CoreState<PP>>::StateIssuer), &'static str> {
        Ok(((), ()))
    }

    fn proc_verifier(
        _in_plugin: &Self::InputPlugin,
        _state_v: &<CtxNymPubAttrCore<PP> as CoreState<PP>>::StateVerifier,
    ) -> Result<(Self::OutputVerifierPlugin, <CtxNymPubAttrCore<PP> as CoreState<PP>>::StateVerifier), &'static str> {
        Ok(((), vec![]))
    }
}

impl<PP: PublicParams> BbsNizkIssuanceHooks<PP, (PluginPubAttrIss,)> for PluginPubAttrIss {
    fn bbs_blind_committed_messages_from_priv(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        <PluginPubAttrIss as Plugin<PubAttrCore<PP>, PP, (PluginPubAttrIss,)>>::derive_attributes(
            priv_plugin,
        )
    }

    fn bbs_committed_message_slots_for_issue_row(
        in_plugin: &Self::InputPlugin,
    ) -> Result<usize, &'static str> {
        Ok(match in_plugin {
            PubAttrIssInputPlugin::Raw(v) => {
                if v.len() == 1 && v[0].len() == 32 {
                    1
                } else {
                    v.len()
                }
            }
            PubAttrIssInputPlugin::Indexed(p) => p.len(),
        })
    }

    fn bind_aux_to_bbs_h_generators(
        in_plugin: &Self::InputPlugin,
        aux: &mut Self::AuxPlugin,
        h_generators_prefix: &[blst::blst_p1],
    ) -> Result<(), &'static str> {
        match in_plugin {
            PubAttrIssInputPlugin::Raw(v) => {
                let end = 2usize.saturating_add(v.len());
                if h_generators_prefix.len() < end {
                    return Err("PluginPubAttrIss: H generator slice too short for attribute count");
                }
                aux.g1_bases = Some(h_generators_prefix[2..end].to_vec());
            }
            PubAttrIssInputPlugin::Indexed(pairs) => {
                let mut bases = Vec::with_capacity(pairs.len());
                for &(_ci, ai) in pairs {
                    let idx = 2usize.saturating_add(ai);
                    let hi = h_generators_prefix
                        .get(idx)
                        .ok_or("PluginPubAttrIss: H generator slice too short for indexed attribute")?;
                    bases.push(*hi);
                }
                aux.g1_bases = Some(bases);
            }
        }
        Ok(())
    }

}

impl<PP: PublicParams> BbsNizkIssuanceHooks<PP, (PluginPubAttrIss, PluginSelDis)> for PluginPubAttrIss {
    fn bbs_blind_committed_messages_from_priv(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        <PluginPubAttrIss as Plugin<PubAttrSelCore<PP>, PP, (PluginPubAttrIss, PluginSelDis)>>::derive_attributes(
            priv_plugin,
        )
    }

    fn bbs_committed_message_slots_for_issue_row(
        in_plugin: &Self::InputPlugin,
    ) -> Result<usize, &'static str> {
        <PluginPubAttrIss as BbsNizkIssuanceHooks<PP, (PluginPubAttrIss,)>>::bbs_committed_message_slots_for_issue_row(
            in_plugin,
        )
    }

    fn bind_aux_to_bbs_h_generators(
        in_plugin: &Self::InputPlugin,
        aux: &mut Self::AuxPlugin,
        h_generators_prefix: &[blst::blst_p1],
    ) -> Result<(), &'static str> {
        <PluginPubAttrIss as BbsNizkIssuanceHooks<PP, (PluginPubAttrIss,)>>::bind_aux_to_bbs_h_generators(
            in_plugin,
            aux,
            h_generators_prefix,
        )
    }
}

// Two-plugin core: (CtxNym, PubAttrIss) where PubAttrIss is plugin-1.
impl<PP: PublicParams> BbsNizkIssuanceHooks<PP, (PluginCtxNym, PluginPubAttrIss)> for PluginPubAttrIss {
    fn bbs_blind_committed_messages_from_priv(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        <PluginPubAttrIss as BbsNizkIssuanceHooks<PP, (PluginPubAttrIss,)>>::bbs_blind_committed_messages_from_priv(priv_plugin)
    }

    fn bbs_committed_message_slots_for_issue_row(
        in_plugin: &Self::InputPlugin,
    ) -> Result<usize, &'static str> {
        <PluginPubAttrIss as BbsNizkIssuanceHooks<PP, (PluginPubAttrIss,)>>::bbs_committed_message_slots_for_issue_row(in_plugin)
    }

    fn bind_aux_to_bbs_h_generators(
        in_plugin: &Self::InputPlugin,
        aux: &mut Self::AuxPlugin,
        h_generators_prefix: &[blst::blst_p1],
    ) -> Result<(), &'static str> {
        // In (CtxNym, PubAttrIss), plugin-0 (CtxNym) consumes one committed-message slot (usk bytes),
        // so PubAttrIss's committed-message bases start one position later than in the single-plugin layout.
        let shift = 1usize;
        match in_plugin {
            PubAttrIssInputPlugin::Raw(v) => {
                let start = 2usize.saturating_add(shift);
                let end = start.saturating_add(v.len());
                if h_generators_prefix.len() < end {
                    return Err("PluginPubAttrIss(two): H generator slice too short for attribute count");
                }
                aux.g1_bases = Some(h_generators_prefix[start..end].to_vec());
            }
            PubAttrIssInputPlugin::Indexed(pairs) => {
                let start = 2usize.saturating_add(shift);
                let mut bases = Vec::with_capacity(pairs.len());
                for &(_ci, ai) in pairs {
                    let idx = start.saturating_add(ai);
                    let hi = h_generators_prefix
                        .get(idx)
                        .ok_or("PluginPubAttrIss(two): H generator slice too short for indexed attribute")?;
                    bases.push(*hi);
                }
                aux.g1_bases = Some(bases);
            }
        }
        Ok(())
    }
}

impl<PP: PublicParams> Plugin<PubAttrSelCore<PP>, PP, (PluginPubAttrIss, PluginSelDis)> for PluginPubAttrIss {
    type InputPlugin = PubAttrIssInputPlugin;
    type PrivPlugin = Vec<Vec<u8>>;
    type AuxPlugin = PubAttrIssAux;
    type OutputUserPlugin = ();
    type OutputIssuerPlugin = ();
    type OutputVerifierPlugin = ();
    type StateReqPlugin = ();
    type StateVerifierEntry = ();
    type CheckPredicate = ParametricPredicate;
    type WitnessPlugin = ();
    type Attribute = Vec<u8>;
    type CredentialId = ();
    type CredentialView = (
        <PubAttrSelCore<PP> as CoreBase<PP>>::PublicKey,
        [u8; 32],
        Self::PrivPlugin,
        Self::Attribute,
        <PubAttrSelCore<PP> as CoreBase<PP>>::Signature,
    );

    fn derive_req_check(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        public_point_predicates(in_plugin, aux_plugin)
    }

    fn derive_presentation_check(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        Ok(ParametricPredicate::configure(ParametricConjunction::default()))
    }

    fn derive_attributes(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Self::Attribute>, &'static str> {
        Ok(priv_plugin.iter().cloned().collect())
    }

    fn gen_req(
        creds: Vec<Self::CredentialView>,
        _issuer_pk: &<PubAttrSelCore<PP> as CoreBase<PP>>::PublicKey,
        _attr_dependencies: Vec<Self::Attribute>,
        in_plugin: &Self::InputPlugin,
        _priv_plugin: &Self::PrivPlugin,
        state_user: &<PubAttrSelCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::PrivPlugin,
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Vec<Self::OutputUserPlugin>,
        Self::StateReqPlugin,
        <PubAttrSelCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        let _ = match state_user {
            TwoUserStateRow::Plugin0(_) => {}
            TwoUserStateRow::Plugin1(_) => {
                return Err("PluginPubAttrIss: gen_req expects Plugin0 user state row");
            }
        };
        let (priv_p, aux_p) = match in_plugin {
            PubAttrIssInputPlugin::Raw(v) => (v.clone(), PubAttrIssAux::default()),
            PubAttrIssInputPlugin::Indexed(pairs) => {
                let mut rows = Vec::with_capacity(pairs.len());
                for &(ci, ai) in pairs {
                    let c = creds
                        .get(ci)
                        .ok_or("PluginPubAttrIss: credential index out of range")?;
                    let b = c
                        .2
                        .get(ai)
                        .cloned()
                        .ok_or("PluginPubAttrIss: attribute index out of range for credential")?;
                    rows.push(b);
                }
                let aux = PubAttrIssAux {
                    g1_bases: None,
                    attr_bytes: Some(rows.clone()),
                };
                (rows, aux)
            }
        };
        Ok((
            priv_p,
            aux_p,
            Default::default(),
            vec![()],
            Default::default(),
            TwoUserStateRow::Plugin0(vec![]),
        ))
    }

    fn issue(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
        _states_i: Vec<<PubAttrSelCore<PP> as CoreState<PP>>::StateIssuer>,
    ) -> Result<(
        Vec<Self::OutputIssuerPlugin>,
        Vec<<PubAttrSelCore<PP> as CoreState<PP>>::StateIssuer>,
    ), &'static str> {
        Ok((vec![()], vec![]))
    }

    fn gen_cred(
        _cred_id: &Self::CredentialId,
        _state_req_plugin: &Self::StateReqPlugin,
        _state_user_entry: &<PubAttrSelCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::OutputUserPlugin,
        <PubAttrSelCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        Ok(((), TwoUserStateRow::Plugin0(vec![])))
    }

    fn present(
        _m: &<PubAttrSelCore<PP> as CoreBase<PP>>::Message,
        _creds: Vec<Self::CredentialView>,
        _in_plugin: &Self::InputPlugin,
        _priv_plugin: &Self::PrivPlugin,
        _state_user_entry: &<PubAttrSelCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Self::OutputUserPlugin,
        <PubAttrSelCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        Ok((PubAttrIssAux::default(), (), (), TwoUserStateRow::Plugin0(vec![])))
    }

    fn verify(
        _m: &<PubAttrSelCore<PP> as CoreBase<PP>>::Message,
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
        state_v_entry: &<PubAttrSelCore<PP> as CoreState<PP>>::StateVerifierEntry,
    ) -> Result<(
        Self::OutputVerifierPlugin,
        <PubAttrSelCore<PP> as CoreState<PP>>::StateVerifierEntry,
    ), &'static str> {
        let _ = match state_v_entry {
            TwoUserStateRow::Plugin0(_) => {}
            TwoUserStateRow::Plugin1(_) => {
                return Err("PluginPubAttrIss: verify expects Plugin0 verifier state row");
            }
        };
        Ok(((), TwoUserStateRow::Plugin0(())))
    }

    fn proc_user(
        _in_plugin: &Self::InputPlugin,
        state_u: &<PubAttrSelCore<PP> as CoreState<PP>>::StateUser,
    ) -> Result<(Self::OutputUserPlugin, <PubAttrSelCore<PP> as CoreState<PP>>::StateUser), &'static str> {
        Ok(((), state_u.clone()))
    }

    fn proc_issuer(
        _in_plugin: &Self::InputPlugin,
        _state_i: &<PubAttrSelCore<PP> as CoreState<PP>>::StateIssuer,
    ) -> Result<(Self::OutputIssuerPlugin, <PubAttrSelCore<PP> as CoreState<PP>>::StateIssuer), &'static str> {
        Ok(((), ()))
    }

    fn proc_verifier(
        _in_plugin: &Self::InputPlugin,
        _state_v: &<PubAttrSelCore<PP> as CoreState<PP>>::StateVerifier,
    ) -> Result<(Self::OutputVerifierPlugin, <PubAttrSelCore<PP> as CoreState<PP>>::StateVerifier), &'static str> {
        Ok(((), vec![]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::PairingPublicParams;
    use crate::helper::unsafe_helpers::blst_fr_to_bytes;
    use crate::plugin::Plugin;

    type CoreP = BbsNIZK<PairingPublicParams, (PluginPubAttrIss,)>;

    #[test]
    fn derive_req_check_empty_conjunction() {
        let p = <PluginPubAttrIss as Plugin<CoreP, PairingPublicParams, (PluginPubAttrIss,)>>::derive_req_check(
            &PubAttrIssInputPlugin::Raw(vec![]),
            &PubAttrIssAux::default(),
        )
        .unwrap();
        assert!(p.conjunction().clauses().is_empty());
    }

    #[test]
    fn derive_req_check_each_slot_assigns_and_evals() {
        use crate::predicate::{ConfigurablePredicate, EvalError};

        let x = blst_fr_to_bytes(&hash_to_fr(b"msg-a"));
        let in_p = vec![x.to_vec(), vec![7u8; 32]];
        let in_plugin = PubAttrIssInputPlugin::Raw(in_p.clone());
        let mut pred =
            <PluginPubAttrIss as Plugin<CoreP, PairingPublicParams, (PluginPubAttrIss,)>>::derive_req_check(
                &in_plugin, &PubAttrIssAux::default(),
            )
            .unwrap();
        assert_eq!(pred.conjunction().clauses().len(), 2);

        let x0 = fr_from_input_bytes(&in_p[0]).unwrap();
        let x1 = fr_from_input_bytes(&in_p[1]).unwrap();
        let x0_g = g1_mul_scalar(&pub_attr_iss_g1_base(0), &x0);
        let x1_g = g1_mul_scalar(&pub_attr_iss_g1_base(1), &x1);

        assert!(matches!(pred.eval(), Err(EvalError::Unassigned(_))));

        pred.assign(pub_attr_iss_x_slot(0), TermValue::G1(x0_g)).unwrap();
        assert!(matches!(pred.eval(), Err(EvalError::Unassigned(_))));

        pred.assign(pub_attr_iss_x_slot(1), TermValue::G1(x1_g)).unwrap();
        assert_eq!(pred.eval(), Ok(true));

        // Once slots are concrete, `assign` no longer matches; use a fresh predicate for false case.
        let mut pred_bad =
            <PluginPubAttrIss as Plugin<CoreP, PairingPublicParams, (PluginPubAttrIss,)>>::derive_req_check(
                &in_plugin, &PubAttrIssAux::default(),
            )
            .unwrap();
        let wrong = g1_mul_scalar(&pub_attr_iss_g1_base(1), &hash_to_fr(b"nope"));
        pred_bad.assign(pub_attr_iss_x_slot(0), TermValue::G1(x0_g)).unwrap();
        pred_bad.assign(pub_attr_iss_x_slot(1), TermValue::G1(wrong)).unwrap();
        assert_eq!(pred_bad.eval(), Ok(false));
    }

    #[test]
    fn append_conjuncts_composes() {
        use crate::predicate::{ConfigurablePredicate, ParametricTerm};

        let in_p = vec![blst_fr_to_bytes(&hash_to_fr(b"a")).to_vec()];
        let in_plugin = PubAttrIssInputPlugin::Raw(in_p.clone());
        let mut a =
            <PluginPubAttrIss as Plugin<CoreP, PairingPublicParams, (PluginPubAttrIss,)>>::derive_req_check(
                &in_plugin, &PubAttrIssAux::default(),
            )
            .unwrap();

        let extra = ParametricPredicate::configure(ParametricConjunction::configure(vec![
            ParametricClause::configure(vec![ParametricTerm::configure_eq_fr(SlotId(1), SlotId(2))]),
        ]));

        a.append_conjuncts_from(extra);
        assert_eq!(a.conjunction().clauses().len(), 2);

        let x0 = fr_from_input_bytes(&in_p[0]).unwrap();
        let x0_g = g1_mul_scalar(&pub_attr_iss_g1_base(0), &x0);
        a.assign(pub_attr_iss_x_slot(0), TermValue::G1(x0_g)).unwrap();
        a.assign(SlotId(1), TermValue::Fr(hash_to_fr(b"z"))).unwrap();
        a.assign(SlotId(2), TermValue::Fr(hash_to_fr(b"z"))).unwrap();
        assert_eq!(a.eval(), Ok(true));
    }

    #[test]
    fn derive_req_check_indexed_namespaced_slots() {
        use crate::predicate::EvalError;

        let pairs = vec![(0usize, 0usize), (1usize, 1usize)];
        let aux = PubAttrIssAux {
            g1_bases: None,
            attr_bytes: Some(vec![b"a".to_vec(), b"b".to_vec()]),
        };
        let mut pred =
            <PluginPubAttrIss as Plugin<CoreP, PairingPublicParams, (PluginPubAttrIss,)>>::derive_req_check(
                &PubAttrIssInputPlugin::Indexed(pairs),
                &aux,
            )
            .unwrap();
        assert_eq!(pred.conjunction().clauses().len(), 2);

        let x0 = fr_from_input_bytes(b"a").unwrap();
        let x1 = fr_from_input_bytes(b"b").unwrap();
        let x0_g = g1_mul_scalar(&pub_attr_iss_g1_base(0), &x0);
        let x1_g = g1_mul_scalar(&pub_attr_iss_g1_base(1), &x1);

        pred.assign(pub_attr_iss_req_x_slot(0, 0), TermValue::G1(x0_g)).unwrap();
        assert!(matches!(pred.eval(), Err(EvalError::Unassigned(_))));

        pred.assign(pub_attr_iss_req_x_slot(1, 1), TermValue::G1(x1_g)).unwrap();
        assert_eq!(pred.eval(), Ok(true));
    }
}
