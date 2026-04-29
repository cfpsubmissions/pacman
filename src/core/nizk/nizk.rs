//! NIZKs for **G1** discrete logarithms and **Pedersen-style** linear openings.
//!
//! - [`DiscreteLogNIZK`]: independent equations \(P_i = x_i G_i\) (one Schnorr per pair).
//! - [`PedersenLinearNIZK`]: one equation \(P = \sum_i x_i G_i\) (single challenge, vector response).
//! - [`MergedAndNIZK`]: AND of several DL and Pedersen-linear clauses with a **single**
//!   Fiat–Shamir challenge and a **global witness vector** indexed per slot. For each slot
//!   `w` there is **one** nonce `k_w` and **one** response `z_w = k_w + c s_w`, reused everywhere
//!   `w` appears (e.g. \(T_1 = x G_1\), \(T_2 = y G_2\), and \(C = r H_0 + x H_1 + y H_2\) share
//!   `r_1 = k_x`, `r_2 = k_y` across DL commitments and the Pedersen sum).
//!   Slots **need not** appear in every clause: e.g. \(T_1 = x G_1\), \(T_2 = y G_2\),
//!   \(T_3 = r H_0 + x H_1 + z H_2\) uses four indices (\(z_x,z_y,z_r,z_z\)) with \(x\) shared only
//!   by \(T_1\) and \(T_3\), and \(y\) only in \(T_2\).

use blst::{blst_fr, blst_p1, blst_p1_affine};
use rand_core::{OsRng, RngCore};

use crate::core::nizk::NIZK;
use crate::core::PublicParams;
use crate::core::sigc::bbsplus::BBSPlus;
use crate::helper::unsafe_helpers::{
    blst_fr_to_bytes, bytes_to_blst_fr, fr_add, fr_mul, g1_add, g1_mul_scalar, hash_to_fr,
};

/// Marker public parameters for [`DiscreteLogNIZK`] (no curve setup; uses BLS12-381 G1 from hash / BBS `H`).
#[derive(Clone, Copy, Default)]
pub struct DiscreteLogNizkParams;

impl PublicParams for DiscreteLogNizkParams {}

/// One statement `P = x * G` with bases `(G, P)`.
#[derive(Clone)]
pub struct DiscreteLogNizkPredicate {
    pub pairs: Vec<(blst_p1, blst_p1)>,
}

/// Witness scalars `x_i` for each pair (same order as [`DiscreteLogNizkPredicate::pairs`]).
#[derive(Clone)]
pub struct DiscreteLogNizkWitness {
    pub scalars: Vec<blst_fr>,
}

/// Per-equation Schnorr response: commitment `R` and `z = k + c * x`.
#[derive(Clone)]
pub struct DiscreteLogNizkProof {
    pub responses: Vec<(blst_p1, blst_fr)>,
}

impl DiscreteLogNizkProof {
    /// Serializes this proof for hashing (e.g. BBS+ blind-sign `e`).
    ///
    /// # Byte layout
    ///
    /// Total length is **`4 + n·(48 + 32)`** bytes, where `n` is the number of Schnorr responses.
    ///
    /// | Offset | Length | Content |
    /// |--------|--------|---------|
    /// | `0` | `4` | `n` as **little-endian `u32`** (`n = responses.len()`) |
    /// | `4 + i·80` | `48` | `R_i`: **compressed G1** (`blst_p1_compress`, BLS12-381) |
    /// | `4 + i·80 + 48` | `32` | `z_i`: **scalar in Fr**, 32-byte **little-endian** encoding via `blst_lendian_from_scalar` |
    ///
    /// For `i = 0..n`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.responses.len() as u32;
        let mut out = Vec::with_capacity(4 + self.responses.len() * (48 + 32));
        out.extend_from_slice(&n.to_le_bytes());
        for (r, z) in &self.responses {
            let mut g1c = [0u8; 48];
            unsafe {
                blst::blst_p1_compress(g1c.as_mut_ptr(), r);
            }
            out.extend_from_slice(&g1c);
            out.extend_from_slice(&blst_fr_to_bytes(z));
        }
        out
    }

    /// Parses a proof produced by [`Self::to_bytes`].
    ///
    /// # Expected byte layout
    ///
    /// The slice must be at least **`4 + n·(48 + 32)`** bytes, with `n` read from the first four bytes
    /// as a **little-endian `u32`**. For each `i` in `0..n`:
    ///
    /// - bytes **`4 + i·80 .. 4 + i·80 + 48`**: compressed G1 point (**48 bytes**), passed to `blst_p1_uncompress`;
    /// - bytes **`4 + i·80 + 48 .. 4 + i·80 + 80`**: Fr as **32 little-endian bytes** (`blst_scalar_from_le_bytes`).
    ///
    /// Extra bytes after the encoded proof are ignored. If the buffer is shorter than required, or
    /// any G1/Fr chunk is invalid, returns `Err`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 4 {
            return Err("DiscreteLogNizkProof: truncated length");
        }
        let n = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let need = 4 + n * (48 + 32);
        if bytes.len() < need {
            return Err("DiscreteLogNizkProof: truncated body");
        }
        let mut responses = Vec::with_capacity(n);
        let mut off = 4;
        for _ in 0..n {
            let mut aff = blst_p1_affine::default();
            let st = unsafe { blst::blst_p1_uncompress(&mut aff, bytes[off..off + 48].as_ptr()) };
            if st != blst::BLST_ERROR::BLST_SUCCESS {
                return Err("DiscreteLogNizkProof: invalid G1");
            }
            off += 48;
            let z = bytes_to_blst_fr(&bytes[off..off + 32])
                .map_err(|_| "DiscreteLogNizkProof: invalid Fr")?;
            off += 32;
            let mut r_proj = blst_p1::default();
            unsafe {
                blst::blst_p1_from_affine(&mut r_proj, &aff);
            }
            responses.push((r_proj, z));
        }
        Ok(DiscreteLogNizkProof { responses })
    }
}

fn challenge_dl(g: &blst_p1, p: &blst_p1, r: &blst_p1) -> blst_fr {
    let mut dom = b"pacman::DiscreteLogNIZK::v1".to_vec();
    let mut buf = [0u8; 48];
    unsafe {
        blst::blst_p1_compress(buf.as_mut_ptr(), g);
    }
    dom.extend_from_slice(&buf);
    unsafe {
        blst::blst_p1_compress(buf.as_mut_ptr(), p);
    }
    dom.extend_from_slice(&buf);
    unsafe {
        blst::blst_p1_compress(buf.as_mut_ptr(), r);
    }
    dom.extend_from_slice(&buf);
    hash_to_fr(&dom)
}

pub struct DiscreteLogNIZK;

impl NIZK<DiscreteLogNizkParams> for DiscreteLogNIZK {
    type NIZKCRS = ();
    type NIZKProvingKey = ();
    type NIZKVerifyingKey = ();
    type NIZKPredicate = DiscreteLogNizkPredicate;
    type NIZKWitness = DiscreteLogNizkWitness;
    type NIZKProof = DiscreteLogNizkProof;

    fn setup(
        _pp: &DiscreteLogNizkParams,
    ) -> Result<(Self::NIZKProvingKey, Self::NIZKVerifyingKey), &'static str> {
        Ok(((), ()))
    }

    fn prove(
        _pk: &Self::NIZKProvingKey,
        pred: &Self::NIZKPredicate,
        witness: &Self::NIZKWitness,
    ) -> Result<Self::NIZKProof, &'static str> {
        if pred.pairs.len() != witness.scalars.len() {
            return Err("DiscreteLogNIZK: predicate and witness length mismatch");
        }
        let mut responses = Vec::with_capacity(pred.pairs.len());
        for ((g, p), x) in pred.pairs.iter().zip(witness.scalars.iter()) {
            let px = g1_mul_scalar(g, x);
            if !g1_eq_affine(&px, p) {
                return Err("DiscreteLogNIZK: witness does not match statement");
            }
            let mut rnd = [0u8; 32];
            OsRng.fill_bytes(&mut rnd);
            let k = hash_to_fr(&rnd);
            let r_pt = g1_mul_scalar(g, &k);
            let c = challenge_dl(g, p, &r_pt);
            let cx = fr_mul(x, &c);
            let z = fr_add(&k, &cx);
            responses.push((r_pt, z));
        }
        Ok(DiscreteLogNizkProof { responses })
    }

    fn verify(
        _vk: &Self::NIZKVerifyingKey,
        pred: &Self::NIZKPredicate,
        proof: &Self::NIZKProof,
    ) -> Result<bool, &'static str> {
        if pred.pairs.len() != proof.responses.len() {
            return Err("DiscreteLogNIZK: predicate and proof length mismatch");
        }
        for ((g, p), (r_pt, z)) in pred.pairs.iter().zip(proof.responses.iter()) {
            let c = challenge_dl(g, p, r_pt);
            let zg = g1_mul_scalar(g, z);
            let cp = g1_mul_scalar(p, &c);
            let rhs = g1_add(r_pt, &cp);
            if !g1_eq_affine(&zg, &rhs) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn g1_eq_affine(a: &blst_p1, b: &blst_p1) -> bool {
    let mut a_aff = blst_p1_affine::default();
    let mut b_aff = blst_p1_affine::default();
    unsafe {
        blst::blst_p1_to_affine(&mut a_aff, a);
        blst::blst_p1_to_affine(&mut b_aff, b);
        blst::blst_p1_affine_is_equal(&a_aff, &b_aff)
    }
}

// ---------------------------------------------------------------------------
// Pedersen-linear / multi-base opening NIZK: P = Σ x_i G_i
// ---------------------------------------------------------------------------

/// Marker public parameters for [`PedersenLinearNIZK`].
#[derive(Clone, Copy, Default)]
pub struct PedersenLinearNizkParams;

impl PublicParams for PedersenLinearNizkParams {}

/// Statement: `public = Σ_i x_i · bases[i]` in G1.
#[derive(Clone)]
pub struct PedersenLinearPredicate {
    pub bases: Vec<blst_p1>,
    pub public: blst_p1,
}

/// Opening scalars `x_i` in the same order as [`PedersenLinearPredicate::bases`].
#[derive(Clone)]
pub struct PedersenLinearWitness {
    pub scalars: Vec<blst_fr>,
}

/// Schnorr commitment `R = Σ k_i G_i` and responses `z_i = k_i + c·x_i`.
#[derive(Clone)]
pub struct PedersenLinearProof {
    pub r: blst_p1,
    pub responses: Vec<blst_fr>,
}

impl PedersenLinearProof {
    /// Layout: `4`-byte LE `n`, `48` bytes compressed `R`, then `n` × `32` LE Fr scalars (`z_i`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.responses.len() as u32;
        let mut out = Vec::with_capacity(4 + 48 + self.responses.len() * 32);
        out.extend_from_slice(&n.to_le_bytes());
        let mut buf = [0u8; 48];
        unsafe {
            blst::blst_p1_compress(buf.as_mut_ptr(), &self.r);
        }
        out.extend_from_slice(&buf);
        for z in &self.responses {
            out.extend_from_slice(&blst_fr_to_bytes(z));
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 4 + 48 {
            return Err("PedersenLinearProof: truncated header");
        }
        let n = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let need = 4 + 48 + n * 32;
        if bytes.len() < need {
            return Err("PedersenLinearProof: truncated body");
        }
        let mut aff = blst_p1_affine::default();
        let st = unsafe { blst::blst_p1_uncompress(&mut aff, bytes[4..52].as_ptr()) };
        if st != blst::BLST_ERROR::BLST_SUCCESS {
            return Err("PedersenLinearProof: invalid R");
        }
        let mut r = blst_p1::default();
        unsafe {
            blst::blst_p1_from_affine(&mut r, &aff);
        }
        let mut responses = Vec::with_capacity(n);
        let mut off = 52;
        for _ in 0..n {
            let z = bytes_to_blst_fr(&bytes[off..off + 32])
                .map_err(|_| "PedersenLinearProof: invalid Fr")?;
            responses.push(z);
            off += 32;
        }
        Ok(PedersenLinearProof { r, responses })
    }
}

fn g1_lincomb(bases: &[blst_p1], scalars: &[blst_fr]) -> blst_p1 {
    debug_assert_eq!(bases.len(), scalars.len());
    if bases.is_empty() {
        return blst_p1::default();
    }
    let mut acc = g1_mul_scalar(&bases[0], &scalars[0]);
    for i in 1..bases.len() {
        let t = g1_mul_scalar(&bases[i], &scalars[i]);
        acc = g1_add(&acc, &t);
    }
    acc
}

fn challenge_pedersen_linear(bases: &[blst_p1], public: &blst_p1, r: &blst_p1) -> blst_fr {
    let mut dom = b"pacman::PedersenLinearNIZK::v1".to_vec();
    let mut buf = [0u8; 48];
    for g in bases {
        unsafe {
            blst::blst_p1_compress(buf.as_mut_ptr(), g);
        }
        dom.extend_from_slice(&buf);
    }
    unsafe {
        blst::blst_p1_compress(buf.as_mut_ptr(), public);
    }
    dom.extend_from_slice(&buf);
    unsafe {
        blst::blst_p1_compress(buf.as_mut_ptr(), r);
    }
    dom.extend_from_slice(&buf);
    hash_to_fr(&dom)
}

pub struct PedersenLinearNIZK;

impl NIZK<PedersenLinearNizkParams> for PedersenLinearNIZK {
    type NIZKCRS = ();
    type NIZKProvingKey = ();
    type NIZKVerifyingKey = ();
    type NIZKPredicate = PedersenLinearPredicate;
    type NIZKWitness = PedersenLinearWitness;
    type NIZKProof = PedersenLinearProof;

    fn setup(
        _pp: &PedersenLinearNizkParams,
    ) -> Result<(Self::NIZKProvingKey, Self::NIZKVerifyingKey), &'static str> {
        Ok(((), ()))
    }

    fn prove(
        _pk: &Self::NIZKProvingKey,
        pred: &Self::NIZKPredicate,
        witness: &Self::NIZKWitness,
    ) -> Result<Self::NIZKProof, &'static str> {
        if pred.bases.is_empty() {
            return Err("PedersenLinearNIZK: bases must be non-empty");
        }
        if pred.bases.len() != witness.scalars.len() {
            return Err("PedersenLinearNIZK: bases and witness length mismatch");
        }
        let combo = g1_lincomb(&pred.bases, &witness.scalars);
        if !g1_eq_affine(&combo, &pred.public) {
            return Err("PedersenLinearNIZK: witness does not match public");
        }
        let n = pred.bases.len();
        let mut k_vals = Vec::with_capacity(n);
        let mut r_acc = blst_p1::default();
        for i in 0..n {
            let mut rnd = [0u8; 32];
            OsRng.fill_bytes(&mut rnd);
            let k_i = hash_to_fr(&rnd);
            let rg = g1_mul_scalar(&pred.bases[i], &k_i);
            r_acc = if i == 0 { rg } else { g1_add(&r_acc, &rg) };
            k_vals.push(k_i);
        }
        let c = challenge_pedersen_linear(&pred.bases, &pred.public, &r_acc);
        let responses = k_vals
            .into_iter()
            .zip(witness.scalars.iter())
            .map(|(k_i, x_i)| fr_add(&k_i, &fr_mul(x_i, &c)))
            .collect();
        Ok(PedersenLinearProof {
            r: r_acc,
            responses,
        })
    }

    fn verify(
        _vk: &Self::NIZKVerifyingKey,
        pred: &Self::NIZKPredicate,
        proof: &Self::NIZKProof,
    ) -> Result<bool, &'static str> {
        if pred.bases.is_empty() {
            return Err("PedersenLinearNIZK: bases must be non-empty");
        }
        if pred.bases.len() != proof.responses.len() {
            return Err("PedersenLinearNIZK: bases and proof responses length mismatch");
        }
        let lhs = g1_lincomb(&pred.bases, &proof.responses);
        let c = challenge_pedersen_linear(&pred.bases, &pred.public, &proof.r);
        let cpub = g1_mul_scalar(&pred.public, &c);
        let rhs = g1_add(&proof.r, &cpub);
        Ok(g1_eq_affine(&lhs, &rhs))
    }
}

// ---------------------------------------------------------------------------
// AND of DL + Pedersen-linear clauses: single challenge, indexed witnesses
// ---------------------------------------------------------------------------

/// Public parameters for [`MergedAndNIZK`].
#[derive(Clone, Copy, Default)]
pub struct MergedAndNizkParams;

impl PublicParams for MergedAndNizkParams {}

/// One discrete-log equation \(P = x G\) with `witness_idx` selecting `x` from [`MergedAndWitness::scalars`].
#[derive(Clone)]
pub struct DlSubclause {
    pub g: blst_p1,
    pub p: blst_p1,
    pub witness_idx: usize,
}

/// One Pedersen-linear equation `public = Σ_i w_i · bases[i]` with per-base witness indices.
#[derive(Clone)]
pub struct PedersenSubclause {
    pub bases: Vec<blst_p1>,
    pub public: blst_p1,
    pub witness_indices: Vec<usize>,
}

/// AND of [`DlSubclause`] and [`PedersenSubclause`] instances (order is part of the statement).
#[derive(Clone)]
pub struct MergedAndPredicate {
    pub dl: Vec<DlSubclause>,
    pub pedersen: Vec<PedersenSubclause>,
}

/// Global witness vector; each subclause entry points into `scalars` by index.
#[derive(Clone)]
pub struct MergedAndWitness {
    pub scalars: Vec<blst_fr>,
}

/// Proof for [`MergedAndNIZK`].
///
/// For witness slot `w`, one nonce `k_w` feeds every appearance of `w`:
/// each DL clause with `witness_idx == w` has \(R = k_w G\), and each Pedersen clause
/// has \(R = \sum_j k_{w_j} H_j\) using the same `k_{w_j}`. The vector `z` holds
/// `z[w] = k_w + c s_w` for all slots (the **same** `z[w]` in DL and Pedersen checks).
///
/// `c` is the Fiat–Shamir challenge from [`challenge_merged`] over the full statement
/// (`pred`) and first-message commitments (`dl_r`, `pedersen_r`). It is stored explicitly
/// so the proof object carries the transcript challenge; verify still checks consistency with
/// `challenge_merged(pred, dl_r, pedersen_r)` under the verifier’s `pred`.
#[derive(Clone)]
pub struct MergedAndProof {
    /// `R_i = k_{w_i} · G_i` for each [`DlSubclause`] in order.
    pub dl_r: Vec<blst_p1>,
    /// Pedersen Schnorr commitments, one per [`PedersenSubclause`] in order.
    pub pedersen_r: Vec<blst_p1>,
    /// `z[w] = k_w + c · witness[w]` for `w = 0 .. n-1` with `n =` witness slot count.
    pub z: Vec<blst_fr>,
    /// Fiat–Shamir challenge \(c = H(\texttt{pred} \,\|\, \texttt{dl\_r} \,\|\, \texttt{pedersen\_r})\).
    pub c: blst_fr,
}

fn append_u64_le(dom: &mut Vec<u8>, x: u64) {
    dom.extend_from_slice(&x.to_le_bytes());
}

fn append_usize_le(dom: &mut Vec<u8>, x: usize) {
    append_u64_le(dom, x as u64);
}

fn append_merged_and_nizk_v2_predicate_bytes(dom: &mut Vec<u8>, pred: &MergedAndPredicate) {
    let mut buf = [0u8; 48];
    append_usize_le(dom, pred.dl.len());
    for c in &pred.dl {
        unsafe {
            blst::blst_p1_compress(buf.as_mut_ptr(), &c.g);
        }
        dom.extend_from_slice(&buf);
        unsafe {
            blst::blst_p1_compress(buf.as_mut_ptr(), &c.p);
        }
        dom.extend_from_slice(&buf);
        append_usize_le(dom, c.witness_idx);
    }
    append_usize_le(dom, pred.pedersen.len());
    for c in &pred.pedersen {
        append_usize_le(dom, c.bases.len());
        for g in &c.bases {
            unsafe {
                blst::blst_p1_compress(buf.as_mut_ptr(), g);
            }
            dom.extend_from_slice(&buf);
        }
        unsafe {
            blst::blst_p1_compress(buf.as_mut_ptr(), &c.public);
        }
        dom.extend_from_slice(&buf);
        for &wi in &c.witness_indices {
            append_usize_le(dom, wi);
        }
    }
}

fn append_compressed_g1_slice(dom: &mut Vec<u8>, rs: &[blst_p1]) {
    let mut buf = [0u8; 48];
    for r in rs {
        unsafe {
            blst::blst_p1_compress(buf.as_mut_ptr(), r);
        }
        dom.extend_from_slice(&buf);
    }
}

fn challenge_merged(
    pred: &MergedAndPredicate,
    dl_r: &[blst_p1],
    ped_r: &[blst_p1],
) -> blst_fr {
    debug_assert_eq!(dl_r.len(), pred.dl.len());
    debug_assert_eq!(ped_r.len(), pred.pedersen.len());
    let mut dom = b"pacman::MergedAndNIZK::v2".to_vec();
    append_merged_and_nizk_v2_predicate_bytes(&mut dom, pred);
    append_compressed_g1_slice(&mut dom, dl_r);
    append_compressed_g1_slice(&mut dom, ped_r);
    hash_to_fr(&dom)
}

/// Single Fiat–Shamir challenge for **presentation**: merged predicate layout, all BBS+ first-move
/// bundles (via `bbs_extra`), then MergedAnd first-move commitments.
pub(crate) fn challenge_presentation_unified(
    pred: &MergedAndPredicate,
    bbs_extra: &[u8],
    dl_r: &[blst_p1],
    ped_r: &[blst_p1],
) -> blst_fr {
    debug_assert_eq!(dl_r.len(), pred.dl.len());
    debug_assert_eq!(ped_r.len(), pred.pedersen.len());
    let mut dom = b"pacman::MergedAndNIZK::presentation_unified_v1".to_vec();
    append_merged_and_nizk_v2_predicate_bytes(&mut dom, pred);
    append_u64_le(&mut dom, bbs_extra.len() as u64);
    dom.extend_from_slice(bbs_extra);
    append_compressed_g1_slice(&mut dom, dl_r);
    append_compressed_g1_slice(&mut dom, ped_r);
    hash_to_fr(&dom)
}

impl MergedAndProof {
    /// Layout: `n_dl` (LE u32), `n_dl` × 48-byte compressed G1; `n_ped` (LE u32),
    /// `n_ped` × 48-byte compressed G1; `n_z` (LE u32), `n_z` × 32-byte Fr (`z[w]`); 32-byte `c`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            12 + 48 * (self.dl_r.len() + self.pedersen_r.len()) + 32 * self.z.len() + 32,
        );
        out.extend_from_slice(&(self.dl_r.len() as u32).to_le_bytes());
        let mut g1c = [0u8; 48];
        for r in &self.dl_r {
            unsafe {
                blst::blst_p1_compress(g1c.as_mut_ptr(), r);
            }
            out.extend_from_slice(&g1c);
        }
        out.extend_from_slice(&(self.pedersen_r.len() as u32).to_le_bytes());
        for r in &self.pedersen_r {
            unsafe {
                blst::blst_p1_compress(g1c.as_mut_ptr(), r);
            }
            out.extend_from_slice(&g1c);
        }
        out.extend_from_slice(&(self.z.len() as u32).to_le_bytes());
        for zw in &self.z {
            out.extend_from_slice(&blst_fr_to_bytes(zw));
        }
        out.extend_from_slice(&blst_fr_to_bytes(&self.c));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 4 {
            return Err("MergedAndProof: truncated n_dl");
        }
        let n_dl = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let mut off = 4usize;
        let need = off.checked_add(48 * n_dl).ok_or("MergedAndProof: overflow")?;
        if bytes.len() < need + 4 {
            return Err("MergedAndProof: truncated dl_r");
        }
        let mut dl_r = Vec::with_capacity(n_dl);
        for _ in 0..n_dl {
            let mut aff = blst_p1_affine::default();
            let st = unsafe { blst::blst_p1_uncompress(&mut aff, bytes[off..off + 48].as_ptr()) };
            if st != blst::BLST_ERROR::BLST_SUCCESS {
                return Err("MergedAndProof: invalid dl R");
            }
            off += 48;
            let mut r_proj = blst_p1::default();
            unsafe {
                blst::blst_p1_from_affine(&mut r_proj, &aff);
            }
            dl_r.push(r_proj);
        }
        let n_ped = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let need2 = off.checked_add(48 * n_ped).ok_or("MergedAndProof: overflow")?;
        if bytes.len() < need2 + 4 {
            return Err("MergedAndProof: truncated pedersen_r");
        }
        let mut pedersen_r = Vec::with_capacity(n_ped);
        for _ in 0..n_ped {
            let mut aff = blst_p1_affine::default();
            let st = unsafe { blst::blst_p1_uncompress(&mut aff, bytes[off..off + 48].as_ptr()) };
            if st != blst::BLST_ERROR::BLST_SUCCESS {
                return Err("MergedAndProof: invalid pedersen R");
            }
            off += 48;
            let mut r_proj = blst_p1::default();
            unsafe {
                blst::blst_p1_from_affine(&mut r_proj, &aff);
            }
            pedersen_r.push(r_proj);
        }
        let n_z = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let need3 = off.checked_add(32 * n_z).ok_or("MergedAndProof: overflow")?;
        if bytes.len() < need3 + 32 {
            return Err("MergedAndProof: truncated z or missing c");
        }
        let mut z = Vec::with_capacity(n_z);
        for _ in 0..n_z {
            z.push(
                bytes_to_blst_fr(&bytes[off..off + 32]).map_err(|_| "MergedAndProof: invalid z")?,
            );
            off += 32;
        }
        let c = bytes_to_blst_fr(&bytes[off..off + 32]).map_err(|_| "MergedAndProof: invalid c")?;
        off += 32;
        if off != bytes.len() {
            return Err("MergedAndProof: trailing bytes");
        }
        Ok(MergedAndProof {
            dl_r,
            pedersen_r,
            z,
            c,
        })
    }
}

/// Number of witness slots: `max(witness index) + 1` over all subclauses.
pub fn merged_num_witness_slots(pred: &MergedAndPredicate) -> usize {
    let mut m = 0usize;
    for c in &pred.dl {
        m = m.max(c.witness_idx.saturating_add(1));
    }
    for c in &pred.pedersen {
        for &wi in &c.witness_indices {
            m = m.max(wi.saturating_add(1));
        }
    }
    m
}

fn merged_check_openings(pred: &MergedAndPredicate, w: &MergedAndWitness) -> Result<(), &'static str> {
    if pred.dl.is_empty() && pred.pedersen.is_empty() {
        return Err("MergedAndNIZK: empty predicate");
    }
    let n = merged_num_witness_slots(pred);
    if n == 0 {
        return Err("MergedAndNIZK: no witness slots");
    }
    if w.scalars.len() != n {
        return Err("MergedAndNIZK: witness length must equal witness slot count");
    }
    for c in &pred.dl {
        if c.witness_idx >= w.scalars.len() {
            return Err("MergedAndNIZK: DL witness_idx out of range");
        }
        let x = &w.scalars[c.witness_idx];
        let px = g1_mul_scalar(&c.g, x);
        if !g1_eq_affine(&px, &c.p) {
            return Err("MergedAndNIZK: DL witness does not match statement");
        }
    }
    for c in &pred.pedersen {
        if c.bases.is_empty() {
            return Err("MergedAndNIZK: Pedersen bases must be non-empty");
        }
        if c.bases.len() != c.witness_indices.len() {
            return Err("MergedAndNIZK: Pedersen bases and witness_indices length mismatch");
        }
        for &wi in &c.witness_indices {
            if wi >= w.scalars.len() {
                return Err("MergedAndNIZK: Pedersen witness_idx out of range");
            }
        }
        let scalars: Vec<blst_fr> = c
            .witness_indices
            .iter()
            .map(|&i| w.scalars[i])
            .collect();
        let combo = g1_lincomb(&c.bases, &scalars);
        if !g1_eq_affine(&combo, &c.public) {
            return Err("MergedAndNIZK: Pedersen witness does not match public");
        }
    }
    Ok(())
}

pub struct MergedAndNIZK;

impl NIZK<MergedAndNizkParams> for MergedAndNIZK {
    type NIZKCRS = ();
    type NIZKProvingKey = ();
    type NIZKVerifyingKey = ();
    type NIZKPredicate = MergedAndPredicate;
    type NIZKWitness = MergedAndWitness;
    type NIZKProof = MergedAndProof;

    fn setup(
        _pp: &MergedAndNizkParams,
    ) -> Result<(Self::NIZKProvingKey, Self::NIZKVerifyingKey), &'static str> {
        Ok(((), ()))
    }

    fn prove(
        _pk: &Self::NIZKProvingKey,
        pred: &Self::NIZKPredicate,
        witness: &Self::NIZKWitness,
    ) -> Result<Self::NIZKProof, &'static str> {
        merged_check_openings(pred, witness)?;
        let n = merged_num_witness_slots(pred);
        let mut k_w = Vec::with_capacity(n);
        for _ in 0..n {
            let mut rnd = [0u8; 32];
            OsRng.fill_bytes(&mut rnd);
            k_w.push(hash_to_fr(&rnd));
        }
        let mut dl_rs = Vec::with_capacity(pred.dl.len());
        for clause in &pred.dl {
            let k = &k_w[clause.witness_idx];
            dl_rs.push(g1_mul_scalar(&clause.g, k));
        }
        let mut ped_rs: Vec<blst_p1> = Vec::with_capacity(pred.pedersen.len());
        for clause in &pred.pedersen {
            let nb = clause.bases.len();
            let mut r_acc = blst_p1::default();
            for i in 0..nb {
                let k = &k_w[clause.witness_indices[i]];
                let rg = g1_mul_scalar(&clause.bases[i], k);
                r_acc = if i == 0 { rg } else { g1_add(&r_acc, &rg) };
            }
            ped_rs.push(r_acc);
        }
        let c = challenge_merged(pred, &dl_rs, &ped_rs);
        let z: Vec<blst_fr> = (0..n)
            .map(|w| {
                let s = &witness.scalars[w];
                fr_add(&k_w[w], &fr_mul(s, &c))
            })
            .collect();
        Ok(MergedAndProof {
            dl_r: dl_rs,
            pedersen_r: ped_rs,
            z,
            c,
        })
    }

    fn verify(
        _vk: &Self::NIZKVerifyingKey,
        pred: &Self::NIZKPredicate,
        proof: &Self::NIZKProof,
    ) -> Result<bool, &'static str> {
        if pred.dl.is_empty() && pred.pedersen.is_empty() {
            return Err("MergedAndNIZK: empty predicate");
        }
        if pred.dl.len() != proof.dl_r.len() {
            return Err("MergedAndNIZK: DL clause count mismatch");
        }
        if pred.pedersen.len() != proof.pedersen_r.len() {
            return Err("MergedAndNIZK: Pedersen clause count mismatch");
        }
        let n = merged_num_witness_slots(pred);
        if proof.z.len() != n {
            return Err("MergedAndNIZK: z length must match witness slot count");
        }
        let c_expected = challenge_merged(pred, &proof.dl_r, &proof.pedersen_r);
        if blst_fr_to_bytes(&proof.c) != blst_fr_to_bytes(&c_expected) {
            return Ok(false);
        }
        let c = proof.c;
        for (clause, r_pt) in pred.dl.iter().zip(proof.dl_r.iter()) {
            let z = &proof.z[clause.witness_idx];
            let zg = g1_mul_scalar(&clause.g, z);
            let cp = g1_mul_scalar(&clause.p, &c);
            let rhs = g1_add(r_pt, &cp);
            if !g1_eq_affine(&zg, &rhs) {
                return Ok(false);
            }
        }
        for (clause, r_pt) in pred.pedersen.iter().zip(proof.pedersen_r.iter()) {
            let zs: Vec<blst_fr> = clause
                .witness_indices
                .iter()
                .map(|&wi| proof.z[wi])
                .collect();
            let lhs = g1_lincomb(&clause.bases, &zs);
            let cpub = g1_mul_scalar(&clause.public, &c);
            let rhs = g1_add(r_pt, &cpub);
            if !g1_eq_affine(&lhs, &rhs) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl MergedAndNIZK {
    /// Presentation [`MergedAndNIZK`] prove path: one challenge binds the merged predicate, **all**
    /// per-credential BBS+ ProofInit transcripts, and the outer Schnorr commitments.
    pub fn prove_presentation_unified<F>(
        pred: &MergedAndPredicate,
        bbs_fs_wires: &[crate::core::sigc::bbsplus::BbsPresentationFsWire],
        build_witness: F,
    ) -> Result<MergedAndProof, &'static str>
    where
        F: FnOnce(&blst_fr) -> Result<MergedAndWitness, &'static str>,
    {
        let n = merged_num_witness_slots(pred);
        if n == 0 {
            return Err("MergedAndNIZK: no witness slots");
        }
        let mut k_w = Vec::with_capacity(n);
        for _ in 0..n {
            let mut rnd = [0u8; 32];
            OsRng.fill_bytes(&mut rnd);
            k_w.push(hash_to_fr(&rnd));
        }
        let mut dl_rs = Vec::with_capacity(pred.dl.len());
        for clause in &pred.dl {
            let k = &k_w[clause.witness_idx];
            dl_rs.push(g1_mul_scalar(&clause.g, k));
        }
        let mut ped_rs: Vec<blst_p1> = Vec::with_capacity(pred.pedersen.len());
        for clause in &pred.pedersen {
            let nb = clause.bases.len();
            let mut r_acc = blst_p1::default();
            for i in 0..nb {
                let k = &k_w[clause.witness_indices[i]];
                let rg = g1_mul_scalar(&clause.bases[i], k);
                r_acc = if i == 0 { rg } else { g1_add(&r_acc, &rg) };
            }
            ped_rs.push(r_acc);
        }
        let mut bbs_dom = Vec::new();
        BBSPlus::append_joint_bbs_presentation_fs_transcript(&mut bbs_dom, bbs_fs_wires);
        let c = challenge_presentation_unified(pred, &bbs_dom, &dl_rs, &ped_rs);
        let witness = build_witness(&c)?;
        merged_check_openings(pred, &witness)?;
        let z: Vec<blst_fr> = (0..n)
            .map(|w| {
                let s = &witness.scalars[w];
                fr_add(&k_w[w], &fr_mul(s, &c))
            })
            .collect();
        Ok(MergedAndProof {
            dl_r: dl_rs,
            pedersen_r: ped_rs,
            z,
            c,
        })
    }

    /// Verifier side for [`Self::prove_presentation_unified`].
    pub fn verify_presentation_unified(
        pred: &MergedAndPredicate,
        proof: &MergedAndProof,
        bbs_fs_wires: &[crate::core::sigc::bbsplus::BbsPresentationFsWire],
    ) -> Result<bool, &'static str> {
        if pred.dl.is_empty() && pred.pedersen.is_empty() {
            return Err("MergedAndNIZK: empty predicate");
        }
        if pred.dl.len() != proof.dl_r.len() {
            return Err("MergedAndNIZK: DL clause count mismatch");
        }
        if pred.pedersen.len() != proof.pedersen_r.len() {
            return Err("MergedAndNIZK: Pedersen clause count mismatch");
        }
        let n = merged_num_witness_slots(pred);
        if proof.z.len() != n {
            return Err("MergedAndNIZK: z length must match witness slot count");
        }
        let mut bbs_dom = Vec::new();
        BBSPlus::append_joint_bbs_presentation_fs_transcript(&mut bbs_dom, bbs_fs_wires);
        let c_expected = challenge_presentation_unified(pred, &bbs_dom, &proof.dl_r, &proof.pedersen_r);
        if blst_fr_to_bytes(&proof.c) != blst_fr_to_bytes(&c_expected) {
            return Ok(false);
        }
        let c = proof.c;
        for (clause, r_pt) in pred.dl.iter().zip(proof.dl_r.iter()) {
            let z = &proof.z[clause.witness_idx];
            let zg = g1_mul_scalar(&clause.g, z);
            let cp = g1_mul_scalar(&clause.p, &c);
            let rhs = g1_add(r_pt, &cp);
            if !g1_eq_affine(&zg, &rhs) {
                return Ok(false);
            }
        }
        for (clause, r_pt) in pred.pedersen.iter().zip(proof.pedersen_r.iter()) {
            let zs: Vec<blst_fr> = clause
                .witness_indices
                .iter()
                .map(|&wi| proof.z[wi])
                .collect();
            let lhs = g1_lincomb(&clause.bases, &zs);
            let cpub = g1_mul_scalar(&clause.public, &c);
            let rhs = g1_add(r_pt, &cpub);
            if !g1_eq_affine(&lhs, &rhs) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::unsafe_helpers::fr_from_u64;

    #[test]
    fn prove_verify_roundtrip() {
        let g = crate::helper::unsafe_helpers::hash_to_g1(b"g");
        let x = hash_to_fr(b"x");
        let p = g1_mul_scalar(&g, &x);
        let pred = DiscreteLogNizkPredicate {
            pairs: vec![(g, p)],
        };
        let wit = DiscreteLogNizkWitness {
            scalars: vec![x],
        };
        let (pk, vk) = DiscreteLogNIZK::setup(&DiscreteLogNizkParams).unwrap();
        let pi = DiscreteLogNIZK::prove(&pk, &pred, &wit).unwrap();
        assert!(DiscreteLogNIZK::verify(&vk, &pred, &pi).unwrap());
        let bytes = pi.to_bytes();
        let pi2 = DiscreteLogNizkProof::from_bytes(&bytes).unwrap();
        assert!(DiscreteLogNIZK::verify(&vk, &pred, &pi2).unwrap());
    }

    #[test]
    fn pedersen_linear_prove_verify_two_bases() {
        let g0 = crate::helper::unsafe_helpers::hash_to_g1(b"g0");
        let g1 = crate::helper::unsafe_helpers::hash_to_g1(b"g1");
        let x0 = fr_from_u64(7);
        let x1 = fr_from_u64(11);
        let public = {
            let t0 = g1_mul_scalar(&g0, &x0);
            let t1 = g1_mul_scalar(&g1, &x1);
            g1_add(&t0, &t1)
        };
        let pred = PedersenLinearPredicate {
            bases: vec![g0, g1],
            public,
        };
        let wit = PedersenLinearWitness {
            scalars: vec![x0, x1],
        };
        let (pk, vk) = PedersenLinearNIZK::setup(&PedersenLinearNizkParams).unwrap();
        let pi = PedersenLinearNIZK::prove(&pk, &pred, &wit).unwrap();
        assert!(PedersenLinearNIZK::verify(&vk, &pred, &pi).unwrap());
        let bytes = pi.to_bytes();
        let pi2 = PedersenLinearProof::from_bytes(&bytes).unwrap();
        assert!(PedersenLinearNIZK::verify(&vk, &pred, &pi2).unwrap());
    }

    #[test]
    fn pedersen_linear_prove_verify_five_bases_pedersen_shape() {
        let bases: Vec<_> = (0u8..5)
            .map(|i| crate::helper::unsafe_helpers::hash_to_g1(&[b'h', i]))
            .collect();
        let scalars: Vec<_> = (0..5)
            .map(|i| hash_to_fr(&[b's', i as u8]))
            .collect();
        let public = g1_lincomb(&bases, &scalars);
        let pred = PedersenLinearPredicate {
            bases,
            public,
        };
        let wit = PedersenLinearWitness { scalars };
        let (pk, vk) = PedersenLinearNIZK::setup(&PedersenLinearNizkParams).unwrap();
        let pi = PedersenLinearNIZK::prove(&pk, &pred, &wit).unwrap();
        assert!(PedersenLinearNIZK::verify(&vk, &pred, &pi).unwrap());
    }

    #[test]
    fn pedersen_linear_single_base_matches_discrete_log_relation() {
        let g = crate::helper::unsafe_helpers::hash_to_g1(b"shared_g");
        let x = hash_to_fr(b"x_open");
        let public = g1_mul_scalar(&g, &x);
        let pred = PedersenLinearPredicate {
            bases: vec![g],
            public,
        };
        let wit = PedersenLinearWitness { scalars: vec![x] };
        let (pk, vk) = PedersenLinearNIZK::setup(&PedersenLinearNizkParams).unwrap();
        let pi = PedersenLinearNIZK::prove(&pk, &pred, &wit).unwrap();
        assert!(PedersenLinearNIZK::verify(&vk, &pred, &pi).unwrap());
    }

    #[test]
    fn pedersen_linear_prove_rejects_bad_witness() {
        let g0 = crate::helper::unsafe_helpers::hash_to_g1(b"g0");
        let g1 = crate::helper::unsafe_helpers::hash_to_g1(b"g1");
        let public = g1_mul_scalar(&g0, &fr_from_u64(3));
        let pred = PedersenLinearPredicate {
            bases: vec![g0, g1],
            public,
        };
        let wit = PedersenLinearWitness {
            scalars: vec![fr_from_u64(1), fr_from_u64(2)],
        };
        let (pk, _) = PedersenLinearNIZK::setup(&PedersenLinearNizkParams).unwrap();
        assert!(PedersenLinearNIZK::prove(&pk, &pred, &wit).is_err());
    }

    #[test]
    fn pedersen_linear_verify_rejects_tampered_response() {
        let g0 = crate::helper::unsafe_helpers::hash_to_g1(b"g0");
        let g1 = crate::helper::unsafe_helpers::hash_to_g1(b"g1");
        let x0 = fr_from_u64(5);
        let x1 = fr_from_u64(9);
        let public = g1_add(
            &g1_mul_scalar(&g0, &x0),
            &g1_mul_scalar(&g1, &x1),
        );
        let pred = PedersenLinearPredicate {
            bases: vec![g0, g1],
            public,
        };
        let wit = PedersenLinearWitness {
            scalars: vec![x0, x1],
        };
        let (pk, vk) = PedersenLinearNIZK::setup(&PedersenLinearNizkParams).unwrap();
        let mut pi = PedersenLinearNIZK::prove(&pk, &pred, &wit).unwrap();
        pi.responses[0] = fr_add(
            &pi.responses[0],
            &fr_from_u64(1),
        );
        assert!(!PedersenLinearNIZK::verify(&vk, &pred, &pi).unwrap());
    }

    #[test]
    fn merged_and_prove_verify_shared_x_across_dl_and_pedersen() {
        let g = crate::helper::unsafe_helpers::hash_to_g1(b"merged_G");
        let x = hash_to_fr(b"merged_x");
        let p = g1_mul_scalar(&g, &x);
        let h0 = crate::helper::unsafe_helpers::hash_to_g1(b"merged_H0");
        let h1 = crate::helper::unsafe_helpers::hash_to_g1(b"merged_H1");
        let h2 = crate::helper::unsafe_helpers::hash_to_g1(b"merged_H2");
        let r = fr_from_u64(77);
        let z = fr_from_u64(99);
        let public = {
            let t0 = g1_mul_scalar(&h0, &r);
            let t1 = g1_mul_scalar(&h1, &x);
            let t2 = g1_mul_scalar(&h2, &z);
            g1_add(&g1_add(&t0, &t1), &t2)
        };
        let pred = MergedAndPredicate {
            dl: vec![DlSubclause {
                g,
                p,
                witness_idx: 1,
            }],
            pedersen: vec![PedersenSubclause {
                bases: vec![h0, h1, h2],
                public,
                witness_indices: vec![0, 1, 2],
            }],
        };
        let wit = MergedAndWitness {
            scalars: vec![r, x, z],
        };
        let (pk, vk) = MergedAndNIZK::setup(&MergedAndNizkParams).unwrap();
        let pi = MergedAndNIZK::prove(&pk, &pred, &wit).unwrap();
        assert!(MergedAndNIZK::verify(&vk, &pred, &pi).unwrap());
        let bytes = pi.to_bytes();
        let pi2 = MergedAndProof::from_bytes(&bytes).unwrap();
        assert!(MergedAndNIZK::verify(&vk, &pred, &pi2).unwrap());
    }

    #[test]
    fn merged_and_verify_rejects_stored_challenge_mismatch() {
        let g = crate::helper::unsafe_helpers::hash_to_g1(b"c_bad_G");
        let x = hash_to_fr(b"c_bad_x");
        let p = g1_mul_scalar(&g, &x);
        let pred = MergedAndPredicate {
            dl: vec![DlSubclause {
                g,
                p,
                witness_idx: 0,
            }],
            pedersen: vec![],
        };
        let wit = MergedAndWitness { scalars: vec![x] };
        let (pk, vk) = MergedAndNIZK::setup(&MergedAndNizkParams).unwrap();
        let mut pi = MergedAndNIZK::prove(&pk, &pred, &wit).unwrap();
        pi.c = fr_add(&pi.c, &fr_from_u64(1));
        assert!(!MergedAndNIZK::verify(&vk, &pred, &pi).unwrap());
    }

    #[test]
    fn merged_and_prove_rejects_inconsistent_witness_for_shared_index() {
        let g = crate::helper::unsafe_helpers::hash_to_g1(b"mG");
        let x_true = hash_to_fr(b"x_ok");
        let p = g1_mul_scalar(&g, &x_true);
        let h1 = crate::helper::unsafe_helpers::hash_to_g1(b"mH1");
        let h2 = crate::helper::unsafe_helpers::hash_to_g1(b"mH2");
        let public = g1_add(
            &g1_mul_scalar(&h1, &x_true),
            &g1_mul_scalar(&h2, &fr_from_u64(3)),
        );
        let pred = MergedAndPredicate {
            dl: vec![DlSubclause {
                g,
                p,
                witness_idx: 0,
            }],
            pedersen: vec![PedersenSubclause {
                bases: vec![h1, h2],
                public,
                witness_indices: vec![0, 1],
            }],
        };
        let wit_bad = MergedAndWitness {
            scalars: vec![
                fr_from_u64(999),
                fr_from_u64(3),
            ],
        };
        let (pk, _) = MergedAndNIZK::setup(&MergedAndNizkParams).unwrap();
        assert!(MergedAndNIZK::prove(&pk, &pred, &wit_bad).is_err());
    }

    #[test]
    fn merged_and_verify_rejects_dl_response_from_standalone_discrete_log_proof() {
        let g = crate::helper::unsafe_helpers::hash_to_g1(b"stitch_G");
        let x = hash_to_fr(b"stitch_x");
        let p = g1_mul_scalar(&g, &x);
        let h0 = crate::helper::unsafe_helpers::hash_to_g1(b"stitch_H0");
        let h1 = crate::helper::unsafe_helpers::hash_to_g1(b"stitch_H1");
        let r_blind = fr_from_u64(5);
        let public = g1_add(&g1_mul_scalar(&h0, &r_blind), &g1_mul_scalar(&h1, &x));
        let pred = MergedAndPredicate {
            dl: vec![DlSubclause {
                g,
                p,
                witness_idx: 1,
            }],
            pedersen: vec![PedersenSubclause {
                bases: vec![h0, h1],
                public,
                witness_indices: vec![0, 1],
            }],
        };
        let wit = MergedAndWitness {
            scalars: vec![r_blind, x],
        };
        let (pk, vk) = MergedAndNIZK::setup(&MergedAndNizkParams).unwrap();
        let mut pi = MergedAndNIZK::prove(&pk, &pred, &wit).unwrap();
        let pred_dl = DiscreteLogNizkPredicate {
            pairs: vec![(g, p)],
        };
        let wit_dl = DiscreteLogNizkWitness { scalars: vec![x] };
        let (pk_d, _) = DiscreteLogNIZK::setup(&DiscreteLogNizkParams).unwrap();
        let pi_dl = DiscreteLogNIZK::prove(&pk_d, &pred_dl, &wit_dl).unwrap();
        pi.z[1] = pi_dl.responses[0].1;
        assert!(!MergedAndNIZK::verify(&vk, &pred, &pi).unwrap());
    }

    #[test]
    fn merged_and_verify_rejects_when_challenge_scope_broken() {
        let g = crate::helper::unsafe_helpers::hash_to_g1(b"chk_G");
        let x = hash_to_fr(b"chk_x");
        let p = g1_mul_scalar(&g, &x);
        let pred = MergedAndPredicate {
            dl: vec![DlSubclause {
                g,
                p,
                witness_idx: 0,
            }],
            pedersen: vec![],
        };
        let wit = MergedAndWitness { scalars: vec![x] };
        let (pk, vk) = MergedAndNIZK::setup(&MergedAndNizkParams).unwrap();
        let mut pi = MergedAndNIZK::prove(&pk, &pred, &wit).unwrap();
        let pred_dl = DiscreteLogNizkPredicate {
            pairs: vec![(g, p)],
        };
        let wit_dl = DiscreteLogNizkWitness { scalars: vec![x] };
        let (pk_d, _) = DiscreteLogNIZK::setup(&DiscreteLogNizkParams).unwrap();
        let pi_only = DiscreteLogNIZK::prove(&pk_d, &pred_dl, &wit_dl).unwrap();
        pi.z[0] = pi_only.responses[0].1;
        assert!(!MergedAndNIZK::verify(&vk, &pred, &pi).unwrap());
    }

    #[test]
    fn merged_and_verify_rejects_tampered_pedersen_response() {
        let g = crate::helper::unsafe_helpers::hash_to_g1(b"tG");
        let x = hash_to_fr(b"t_x");
        let p = g1_mul_scalar(&g, &x);
        let h0 = crate::helper::unsafe_helpers::hash_to_g1(b"tH0");
        let h1 = crate::helper::unsafe_helpers::hash_to_g1(b"tH1");
        let public = g1_add(
            &g1_mul_scalar(&h0, &fr_from_u64(2)),
            &g1_mul_scalar(&h1, &x),
        );
        let pred = MergedAndPredicate {
            dl: vec![DlSubclause {
                g,
                p,
                witness_idx: 1,
            }],
            pedersen: vec![PedersenSubclause {
                bases: vec![h0, h1],
                public,
                witness_indices: vec![0, 1],
            }],
        };
        let wit = MergedAndWitness {
            scalars: vec![fr_from_u64(2), x],
        };
        let (pk, vk) = MergedAndNIZK::setup(&MergedAndNizkParams).unwrap();
        let mut pi = MergedAndNIZK::prove(&pk, &pred, &wit).unwrap();
        pi.z[0] = fr_add(&pi.z[0], &fr_from_u64(1));
        assert!(!MergedAndNIZK::verify(&vk, &pred, &pi).unwrap());
    }

    /// \(T_1 = x G_1\), \(T_2 = y G_2\), \(T_3 = r H_0 + x H_1 + y H_2\): one nonce per slot
    /// (`rr, r_x, r_y`) so \(z_r = rr + c r\), \(z_x = r_x + c x\), \(z_y = r_y + c y\) everywhere.
    #[test]
    fn merged_and_t1_t2_t3_single_nonce_per_witness() {
        let g1 = crate::helper::unsafe_helpers::hash_to_g1(b"T1_G1");
        let g2 = crate::helper::unsafe_helpers::hash_to_g1(b"T2_G2");
        let h0 = crate::helper::unsafe_helpers::hash_to_g1(b"T3_H0");
        let h1 = crate::helper::unsafe_helpers::hash_to_g1(b"T3_H1");
        let h2 = crate::helper::unsafe_helpers::hash_to_g1(b"T3_H2");
        let r = fr_from_u64(3);
        let x = hash_to_fr(b"T_xy_x");
        let y = hash_to_fr(b"T_xy_y");
        let t1 = g1_mul_scalar(&g1, &x);
        let t2 = g1_mul_scalar(&g2, &y);
        let t3 = g1_add(
            &g1_add(&g1_mul_scalar(&h0, &r), &g1_mul_scalar(&h1, &x)),
            &g1_mul_scalar(&h2, &y),
        );
        let pred = MergedAndPredicate {
            dl: vec![
                DlSubclause {
                    g: g1,
                    p: t1,
                    witness_idx: 1,
                },
                DlSubclause {
                    g: g2,
                    p: t2,
                    witness_idx: 2,
                },
            ],
            pedersen: vec![PedersenSubclause {
                bases: vec![h0, h1, h2],
                public: t3,
                witness_indices: vec![0, 1, 2],
            }],
        };
        let wit = MergedAndWitness {
            scalars: vec![r, x, y],
        };
        assert_eq!(merged_num_witness_slots(&pred), 3);
        let (pk, vk) = MergedAndNIZK::setup(&MergedAndNizkParams).unwrap();
        let pi = MergedAndNIZK::prove(&pk, &pred, &wit).unwrap();
        assert!(MergedAndNIZK::verify(&vk, &pred, &pi).unwrap());
        assert_eq!(pi.z.len(), 3);
    }

    /// \(T_1 = x G_1\), \(T_2 = y G_2\), \(T_3 = r H_0 + x H_1 + z H_2\). Witness order
    /// \([r,x,y,z]\) at indices \(0,1,2,3\); `pi.z = (z_r,z_x,z_y,z_z)`. Only \(x\) is shared by
    /// \(T_1\) and \(H_1\); \(y\) is DL-only; \(r,z\) appear only in \(T_3\).
    #[test]
    fn merged_and_t1_t2_t3_disjoint_slots_r_x_y_z() {
        let g1 = crate::helper::unsafe_helpers::hash_to_g1(b"mix_G1");
        let g2 = crate::helper::unsafe_helpers::hash_to_g1(b"mix_G2");
        let h0 = crate::helper::unsafe_helpers::hash_to_g1(b"mix_H0");
        let h1 = crate::helper::unsafe_helpers::hash_to_g1(b"mix_H1");
        let h2 = crate::helper::unsafe_helpers::hash_to_g1(b"mix_H2");
        let r = fr_from_u64(5);
        let x = hash_to_fr(b"mix_x");
        let y = hash_to_fr(b"mix_y");
        let z = fr_from_u64(17);
        let t1 = g1_mul_scalar(&g1, &x);
        let t2 = g1_mul_scalar(&g2, &y);
        let t3 = g1_add(
            &g1_add(&g1_mul_scalar(&h0, &r), &g1_mul_scalar(&h1, &x)),
            &g1_mul_scalar(&h2, &z),
        );
        let pred = MergedAndPredicate {
            dl: vec![
                DlSubclause {
                    g: g1,
                    p: t1,
                    witness_idx: 1,
                },
                DlSubclause {
                    g: g2,
                    p: t2,
                    witness_idx: 2,
                },
            ],
            pedersen: vec![PedersenSubclause {
                bases: vec![h0, h1, h2],
                public: t3,
                witness_indices: vec![0, 1, 3],
            }],
        };
        let wit = MergedAndWitness {
            scalars: vec![r, x, y, z],
        };
        assert_eq!(merged_num_witness_slots(&pred), 4);
        let (pk, vk) = MergedAndNIZK::setup(&MergedAndNizkParams).unwrap();
        let pi = MergedAndNIZK::prove(&pk, &pred, &wit).unwrap();
        assert!(MergedAndNIZK::verify(&vk, &pred, &pi).unwrap());
        assert_eq!(pi.z.len(), 4);
    }

    /// Each clause is a valid *standalone* statement, but the merged predicate forces one
    /// scalar `x` at index 1 for both \(P = x G\) and the \(x · H_1\) term. If `P` encodes
    /// `x_dl` while the Pedersen `public` encodes `x_ped ≠ x_dl`, **no joint witness** exists;
    /// [`MergedAndNIZK::prove`] must fail (and a scheme that did not tie those uses of `x`
    /// together would miss this inconsistency at proving time).
    #[test]
    fn merged_and_prove_fails_when_clauses_only_satisfiable_with_different_linked_secrets() {
        let g1 = crate::helper::unsafe_helpers::hash_to_g1(b"split_G1");
        let h0 = crate::helper::unsafe_helpers::hash_to_g1(b"split_H0");
        let h1 = crate::helper::unsafe_helpers::hash_to_g1(b"split_H1");
        let r = fr_from_u64(11);
        let x_dl = fr_from_u64(7);
        let x_ped = fr_from_u64(42);
        let p = g1_mul_scalar(&g1, &x_dl);
        let public_ped = g1_add(
            &g1_mul_scalar(&h0, &r),
            &g1_mul_scalar(&h1, &x_ped),
        );
        let pred = MergedAndPredicate {
            dl: vec![DlSubclause {
                g: g1,
                p,
                witness_idx: 1,
            }],
            pedersen: vec![PedersenSubclause {
                bases: vec![h0, h1],
                public: public_ped,
                witness_indices: vec![0, 1],
            }],
        };
        let wit_dl_x = MergedAndWitness {
            scalars: vec![r, x_dl],
        };
        let wit_ped_x = MergedAndWitness {
            scalars: vec![r, x_ped],
        };
        let (pk, _) = MergedAndNIZK::setup(&MergedAndNizkParams).unwrap();
        assert!(MergedAndNIZK::prove(&pk, &pred, &wit_dl_x).is_err());
        assert!(MergedAndNIZK::prove(&pk, &pred, &wit_ped_x).is_err());

        let (pk_d, _) = DiscreteLogNIZK::setup(&DiscreteLogNizkParams).unwrap();
        let pi_dl = DiscreteLogNIZK::prove(
            &pk_d,
            &DiscreteLogNizkPredicate {
                pairs: vec![(g1, p)],
            },
            &DiscreteLogNizkWitness {
                scalars: vec![x_dl],
            },
        )
        .unwrap();
        assert!(DiscreteLogNIZK::verify(
            &(),
            &DiscreteLogNizkPredicate {
                pairs: vec![(g1, p)],
            },
            &pi_dl,
        )
        .unwrap());

        let (pk_p, _) = PedersenLinearNIZK::setup(&PedersenLinearNizkParams).unwrap();
        let pred_p = PedersenLinearPredicate {
            bases: vec![h0, h1],
            public: public_ped,
        };
        let pi_p = PedersenLinearNIZK::prove(
            &pk_p,
            &pred_p,
            &PedersenLinearWitness {
                scalars: vec![r, x_ped],
            },
        )
        .unwrap();
        assert!(PedersenLinearNIZK::verify(&(), &pred_p, &pi_p).unwrap());
    }
}
