use crate::core::{Core, CoreBase, CoreState, PublicParams, PairingPublicParams};
use crate::core::nizk::{
    DlSubclause, MergedAndNIZK, MergedAndNizkParams, MergedAndPredicate, MergedAndProof,
    MergedAndWitness, NIZK, PedersenSubclause,
};
use crate::core::sigc::{
    commit_with_generators_scalar0, BbsPresentationFsWire, BBSPlus, PedersenCommitment, SigC,
};
use blst::blst_p1;
use crate::helper::unsafe_helpers::{
    blst_fr_to_bytes, bytes_to_blst_fr, fr_add, fr_from_u64, g1_mul_scalar, hash_to_fr,
};
use crate::core::bbs_nizk_registry::{
    validate_bbs_nizk_plugin_slot_order, BbsNizkPluginKind, RegisteredPlugin, MAX_BBS_NIZK_PLUGINS,
};
use crate::plugin::PUB_ATTR_ISS_X_SLOT_BASE;
use crate::plugin::{
    Plugin, PluginList, PluginSelDis, PluginStateVerifierEntry, SinglePluginCoerce, TwoAttribute,
    TwoAux, TwoInput, TwoPluginCoerce, TwoPriv, TwoStateReq, TwoUserStateRow, TwoWitness,
};
use crate::predicate::{
    ConfigurablePredicate, OperandKind, ParametricConjunction, ParametricPredicate, ParametricTerm,
    SlotId, TermOperand, TermValue,
};
use rand_core::{OsRng, RngCore, CryptoRng};

type SigCCommitment = <BBSPlus as SigC<PairingPublicParams>>::SigCCommitment;
type SigCRandomness = <BBSPlus as SigC<PairingPublicParams>>::SigCRandomness;
type SigCMessage = <BBSPlus as SigC<PairingPublicParams>>::SigCMessage;
type SigCSignature = <BBSPlus as SigC<PairingPublicParams>>::SigCSignature;

/// **R**elation **iss**uance NIZK: alias for [`MergedAndNIZK`] used in `gen_req` / `issue` (DL ∧ Pedersen opening).
type Riss = MergedAndNIZK;

/// **R**elation **pres**entation NIZK: same proving system as [`MergedAndNIZK`], distinct name for presentation proofs.
pub type Rpres = MergedAndNIZK;

/// Runtime plugin slots for [BbsNIZK]: at most [`MAX_BBS_NIZK_PLUGINS`], filled in **dependency order**
/// (e.g. register `PluginPubAttrIss` before `PluginSelDis`). Call [`Self::validate_dependency_order`]
/// after registration to check cross-plugin rules.
pub struct BbsNIZK<PP: PublicParams, Plugins = ()> {
    _phantom: std::marker::PhantomData<(PP, Plugins)>,
    plugin_slots: [Option<Box<dyn RegisteredPlugin<PP>>>; MAX_BBS_NIZK_PLUGINS],
}

impl<PP: PublicParams, Plugins> BbsNIZK<PP, Plugins> {
    pub fn new() -> Self {
        Self {
            _phantom: std::marker::PhantomData,
            plugin_slots: std::array::from_fn(|_| None),
        }
    }

    /// Register the next free plugin slot, preserving registration order.
    pub fn register_plugin<P>(&mut self, plugin: P) -> Result<&mut Self, &'static str>
    where
        P: Plugin<BbsNIZK<PP, (P,)>, PP, (P,)>
            + RegisteredPlugin<PP>
            + Send
            + Sync
            + 'static,
    {
        let slot = self
            .plugin_slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or("BbsNIZK: maximum number of registered plugins reached")?;
        *slot = Some(Box::new(plugin));
        Ok(self)
    }

    pub fn clear_registered_plugins(&mut self) {
        self.plugin_slots = std::array::from_fn(|_| None);
    }

    pub fn plugins(&self) -> impl Iterator<Item = &dyn RegisteredPlugin<PP>> + '_ {
        self.plugin_slots.iter().filter_map(|s| s.as_deref())
    }

    pub fn registered_plugin_count(&self) -> usize {
        self.plugin_slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn registered_plugin_kinds(&self) -> impl Iterator<Item = BbsNizkPluginKind> + '_ {
        self.plugins().filter_map(|p| p.registry_kind())
    }

    pub fn validate_dependency_order(&self) -> Result<(), &'static str> {
        let kinds: Vec<_> = self.registered_plugin_kinds().collect();
        validate_bbs_nizk_plugin_slot_order(&kinds)
    }
}

impl<PP: PublicParams, Plugins> Default for BbsNIZK<PP, Plugins> {
    fn default() -> Self {
        Self::new()
    }
}

impl<PP: PublicParams, Plugins> CoreBase<PP> for BbsNIZK<PP, Plugins> {
    type PublicKey = <BBSPlus as SigC<PairingPublicParams>>::SigCPublicKey;
    type SecretKey = <BBSPlus as SigC<PairingPublicParams>>::SigCSecretKey;
    type Signature = ();
    /// Message bound into the unified Fiat–Shamir transcript for presentation proofs.
    type Message = Vec<u8>;
}

impl<PP: PublicParams> CoreState<PP> for BbsNIZK<PP, ()> {
    type StateUserEntry = ();
    type StateIssuer = ();
    type StateVerifierEntry = ();
    type StateUser = ();
    type StateVerifier = ();
}

impl<PP: PublicParams, P1> CoreState<PP> for BbsNIZK<PP, (P1,)>
where
    P1: PluginStateVerifierEntry + crate::plugin::PluginStateUserEntry,
{
    type StateUserEntry = P1::StateUserEntry;
    type StateIssuer = ();
    type StateVerifierEntry = P1::StateVerifierEntry;
    type StateUser = Vec<P1::StateUserEntry>;
    type StateVerifier = Vec<P1::StateVerifierEntry>;
}

impl<PP: PublicParams, P1, P2> CoreState<PP> for BbsNIZK<PP, (P1, P2)>
where
    P1: PluginStateVerifierEntry + crate::plugin::PluginStateUserEntry,
    P2: PluginStateVerifierEntry + crate::plugin::PluginStateUserEntry,
{
    type StateUserEntry = TwoUserStateRow<P1::StateUserEntry, P2::StateUserEntry>;
    type StateUser = Vec<Self::StateUserEntry>;
    type StateIssuer = ();
    type StateVerifierEntry =
        TwoUserStateRow<<P1 as PluginStateVerifierEntry>::StateVerifierEntry, <P2 as PluginStateVerifierEntry>::StateVerifierEntry>;
    type StateVerifier = Vec<Self::StateVerifierEntry>;
}

/// Public values threaded into issuance-time NIZK compilation/proving.
#[derive(Clone, Debug)]
pub struct IssuanceNizkPublicInputs {
    /// One opaque blob per plugin row (same order as `gen_req` rows), for hooks that rebuild
    /// subpredicates on verify (e.g. [`crate::plugin::PluginCtxNym`] CYM1 aux).
    pub aux_hook_opaque_rows: Vec<Vec<u8>>,
    /// Witness index of each row’s first blind BBS message scalar inside the commitment-opening
    /// [`PedersenSubclause`] (CU occupies index `0`).
    pub bbs_blind_message_witness_start: Vec<usize>,
}

impl Default for IssuanceNizkPublicInputs {
    fn default() -> Self {
        Self {
            aux_hook_opaque_rows: Vec::new(),
            bbs_blind_message_witness_start: Vec::new(),
        }
    }
}

/// Public values threaded into presentation-time NIZK compilation/proving.
///
/// `per_plugin_presentation_checks` mirrors each row’s
/// [`Plugin::derive_presentation_check`](crate::plugin::Plugin::derive_presentation_check) output so
/// [`BbsNizkIssuanceHooks::presentation_nizk_clause`] can depend on that structure when needed; the
/// default compiler still lowers from the merged [`ParametricPredicate`] only.
#[derive(Clone, Debug)]
pub struct PresentationNizkPublicInputs {
    pub per_plugin_presentation_checks: Vec<ParametricPredicate>,
    /// Clause index where core-appended BBS+ presentation subpredicates start in the merged
    /// conjunction (sum of [`ParametricPredicate::conjunction`] clause counts of each plugin check).
    pub bbs_first_clause_index: usize,
    /// One opaque blob per plugin row (same order as `in_plugins` / `aux_plugins`), filled by the
    /// core from [`BbsNizkIssuanceHooks::encode_aux_for_presentation_hook`]. Plugins that rebuild
    /// merged predicates in [`BbsNizkIssuanceHooks::presentation_nizk_clause`] use this on verify when
    /// witnesses are absent.
    pub aux_hook_opaque_rows: Vec<Vec<u8>>,
}

impl Default for PresentationNizkPublicInputs {
    fn default() -> Self {
        Self {
            per_plugin_presentation_checks: Vec::new(),
            bbs_first_clause_index: 0,
            aux_hook_opaque_rows: Vec::new(),
        }
    }
}

/// Witness material for presentation-time subpredicates not fully inlined in [`ParametricPredicate`].
///
/// For now, this bundles the per-plugin witnesses returned by [`Plugin::present`].
#[derive(Clone, Debug, Default)]
pub struct PresentationNizkWitnessBundle<W = ()> {
    pub witness_plugins: Vec<W>,
}

/// Complete **Rpres** ([`MergedAndNIZK`]) presentation proof: outer Schnorr proof **and** everything
/// needed to check the BBS+ sub-claims under the same unified Fiat–Shamir challenge.
///
/// Conceptually this is a single proof object for the full presentation relation (merged plugin
/// checks ∧ BBS proof-of-possession), not only the [`MergedAndProof`] Schnorr layer: without
/// [`Self::bbs_parametric`] and [`Self::bbs_fs_wires`], a verifier cannot validate the BBS-related
/// part of the lowered predicate or recompute the joint challenge transcript.
///
/// [`Self::bbs_issuer_pks`] carries the issuer public key per credential (same order as
/// [`Self::bbs_fs_wires`]) so verify can run the BBS+ **pairing** check on `Abar`/`Bbar` from each
/// [`BbsPresentationFsWire`] (see [`BBSPlus::verify_bbs_pok_pairing_product_points`]).
#[derive(Clone)]
pub struct RpresPresentationProof {
    /// Outer merged proof (`dl_r`, `pedersen_r`, `z`, unified `c`) for the full [`MergedAndPredicate`].
    pub merged: MergedAndProof,
    /// Fully assigned parametric BBS+ clauses (§3.7.2 response scalars inlined in the two G₁
    /// identities per credential), merged into the presentation conjunction on verify.
    pub bbs_parametric: ParametricPredicate,
    /// Per-credential BBS+ ProofInit material (Ābar, B̄bar, D, T₁, T₂, domain, `ph`) for the unified
    /// FS hash together with `merged`’s first moves (see [`MergedAndNIZK::verify_presentation_unified`]).
    pub bbs_fs_wires: Vec<BbsPresentationFsWire>,
    /// Issuer public key per presented credential (same order as [`Self::bbs_fs_wires`]); needed with
    /// `abar`/`bbar` on each wire for the BBS+ pairing product at verify.
    pub bbs_issuer_pks: Vec<<BBSPlus as SigC<PairingPublicParams>>::SigCPublicKey>,
}

/// State for a credential request (st_req). Holds commitment, issuer pk, credential id, plugin data, randomness, witnesses, attributes, and per-plugin state.
#[derive(Clone)]
pub struct GenReqStateRequest<PP, C, Plugins>
where
    PP: PublicParams,
    Plugins: PluginList<C, PP>,
{
    pub com: SigCCommitment,
    pub pk: <BBSPlus as SigC<PairingPublicParams>>::SigCPublicKey,
    pub cu: [u8; 32],
    pub data_plugins: Vec<Plugins::PrivPlugin>,
    pub o: SigCRandomness,
    pub witness_plugins: Vec<Plugins::WitnessPlugin>,
    pub attrs_plugins: Vec<Plugins::Attribute>,
    /// Per-plugin state from each plugin's gen_req (one entry per registered plugin).
    pub st_req_plugins: Vec<Plugins::StateReqPlugin>,
}

/// Hooks used only by [`BbsNIZK`] when wiring **BBS+** Pedersen commitments and the issuance-time
/// **Riss** ([`MergedAndNIZK`]) proof: public-attribute DL ∧ commitment opening.
///
/// These do **not** belong on the general [`Plugin`] trait: other cores or NIZK constructions
/// should not have to carry BBS `H` slices or discrete-log statement shapes.
pub trait BbsNizkIssuanceHooks<PP: PublicParams, Plugins: PluginList<BbsNIZK<PP, Plugins>, PP>>:
    Plugin<BbsNIZK<PP, Plugins>, PP, Plugins, CheckPredicate = ParametricPredicate>
where
    Self: Sized,
    BbsNIZK<PP, Plugins>: CoreState<PP>,
{
    /// After the core fixes the BBS+ `H` prefix passed to [`commit_with_generators`](crate::core::sigc::commit_with_generators), copy the
    /// per-attribute G1 bases into plugin auxiliary data (see e.g. [`crate::plugin::PubAttrIssAux`]).
    fn bind_aux_to_bbs_h_generators(
        _in_plugin: &Self::InputPlugin,
        _aux: &mut Self::AuxPlugin,
        _h_generators_prefix: &[blst_p1],
    ) -> Result<(), &'static str> {
        Ok(())
    }

    /// Extra parametric conjuncts at issuance, AND-ed **after** [`Plugin::derive_req_check`] for the
    /// same `(in_plugin, aux)` (per index), before merging across indices.
    ///
    /// TODO: Implement for plugins that add issuance checks not expressible (yet) inside
    /// `derive_req_check` alone. Default: empty (vacuous).
    fn issuance_extra_parametric_predicates(
        _in_plugin: &Self::InputPlugin,
        _aux: &Self::AuxPlugin,
    ) -> Result<ParametricPredicate, &'static str> {
        Ok(ParametricPredicate::configure(ParametricConjunction::default()))
    }

    /// Turn the **merged** issuance formula `check_p AND other_predicates` (across hooks and rows),
    /// including the core BBS+ commitment opening conjunct, into a [`MergedAndPredicate`] and
    /// [`MergedAndWitness`] for **Riss** ([`MergedAndNIZK`]).
    ///
    /// `public_inputs` / `witnesses` are stubs for now; extend them when new subpredicates need
    /// data not already embedded in [`ParametricPredicate`].
    ///
    /// Default: lowers the BBS+ commitment opening from `final_predicate`, then runs
    /// [`Self::issuance_nizk_merge_extras`].
    fn issuance_nizk_clause(
        final_predicate: &ParametricPredicate,
        public_inputs: &IssuanceNizkPublicInputs,
        witness_plugins: &[<Plugins as PluginList<BbsNIZK<PP, Plugins>, PP>>::WitnessPlugin],
    ) -> Result<(MergedAndPredicate, MergedAndWitness), &'static str> {
        let (mut pred, mut wit) =
            compile_parametric_predicate_to_merged_issuance_nizk(final_predicate)?;
        Self::issuance_nizk_merge_extras(
            &mut pred,
            &mut wit,
            public_inputs,
            witness_plugins,
        )?;
        Ok((pred, wit))
    }

    /// Append issuance-time subpredicates and witness scalars not produced by
    /// [`compile_parametric_predicate_to_merged_issuance_nizk`] alone (e.g. CtxNym DL ∧ Pedersen).
    ///
    /// For a `(P1, P2)` core, the `gen_req` path calls this once per plugin on the **same** merged
    /// `(pred, wit)` so both plugins can extend the joint Riss statement.
    fn issuance_nizk_merge_extras(
        _merged_pred: &mut MergedAndPredicate,
        _merged_wit: &mut MergedAndWitness,
        _public_inputs: &IssuanceNizkPublicInputs,
        _witness_plugins: &[<Plugins as PluginList<BbsNIZK<PP, Plugins>, PP>>::WitnessPlugin],
    ) -> Result<(), &'static str> {
        Ok(())
    }

    /// Extend the issuer-side merged predicate from [`merged_issuance_nizk_predicate_for_issue`]
    /// so it matches the shape produced at prove time (including plugin-specific subclauses).
    fn issuance_verify_merge_merged_extras(
        _merged: &mut MergedAndPredicate,
        _pk: &<BBSPlus as SigC<PairingPublicParams>>::SigCPublicKey,
        _com: &blst_p1,
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
        _bbs_blind_message_witness_start: usize,
    ) -> Result<(), &'static str> {
        Ok(())
    }

    /// Turn the **merged** presentation formula (plugin checks AND core signature correctness subpredicates)
    /// into a [`MergedAndPredicate`] and [`MergedAndWitness`] for the presentation NIZK.
    ///
    /// Default: lowers from the fully-assigned predicate only (ignores `witnesses`).
    /// Plugins that need additional secret inputs not represented inside the parametric template
    /// should override this.
    fn presentation_nizk_clause(
        final_predicate: &ParametricPredicate,
        public_inputs: &PresentationNizkPublicInputs,
        witnesses: &PresentationNizkWitnessBundle<
            <Plugins as PluginList<BbsNIZK<PP, Plugins>, PP>>::WitnessPlugin,
        >,
    ) -> Result<(MergedAndPredicate, MergedAndWitness), &'static str> {
        let _ = (
            public_inputs.per_plugin_presentation_checks.len(),
            witnesses,
        );
        compile_parametric_predicate_to_merged_presentation_nizk(
            final_predicate,
            public_inputs.bbs_first_clause_index,
        )
    }

    /// Optional encoding of [`Plugin::AuxPlugin`] for [`PresentationNizkPublicInputs::aux_hook_opaque_rows`].
    /// Override when [`presentation_nizk_clause`] needs aux on the verify path (empty witness bundle).
    fn encode_aux_for_presentation_hook(aux: &Self::AuxPlugin) -> Vec<u8> {
        let _ = aux;
        Vec::new()
    }

    /// BBS+ blind-committed message bodies for this plugin, **after** the leading 32-byte scalar slot
    /// (`CU` during the request, or credential id `c` in the finished credential).
    ///
    /// Each entry is one [`SigCMessage`] (`Vec<u8>`) passed to [`BBSPlus::hidden_recv`] / signing.
    fn bbs_blind_committed_messages_from_priv(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Vec<u8>>, &'static str>;

    /// How many blind-committed BBS+ message slots this issuance row consumes (matches the length of
    /// [`bbs_blind_committed_messages_from_priv`] on the `PrivPlugin` returned by [`Plugin::gen_req`]
    /// for the same row). Used only to size the issuer-side merged Pedersen subclause.
    fn bbs_committed_message_slots_for_issue_row(
        in_plugin: &Self::InputPlugin,
    ) -> Result<usize, &'static str>;
}

/// If `term` is `com = Σ base_i · scalar_i` with concrete `com` and scalars (BBS+ opening after assign).
fn try_bbs_issuance_pedersen_opening_assigned(
    term: &ParametricTerm,
    witness_offset: usize,
) -> Option<(PedersenSubclause, Vec<blst::blst_fr>)> {
    let (lhs, lin_pairs) = term.as_eq_lhs_and_g1_lincomb()?;
    let com = match lhs {
        TermOperand::Value(TermValue::G1(p)) => *p,
        _ => return None,
    };
    if lin_pairs.len() < 2 {
        return None;
    }
    let mut bases = Vec::with_capacity(lin_pairs.len());
    let mut scalars = Vec::with_capacity(lin_pairs.len());
    for (g, op) in lin_pairs {
        bases.push(*g);
        let f = match op {
            TermOperand::Value(TermValue::Fr(fr)) => *fr,
            _ => return None,
        };
        scalars.push(f);
    }
    let witness_indices: Vec<usize> = (0..bases.len())
        .map(|i| witness_offset.saturating_add(i))
        .collect();
    Some((
        PedersenSubclause {
            bases,
            public: com,
            witness_indices,
        },
        scalars,
    ))
}

/// Public-attribute discrete-log atom: `X_slot = x · G` with placeholder `X` and concrete `x`.
fn try_pub_attr_issuance_dl_term(term: &ParametricTerm) -> Option<(blst_p1, blst_p1, blst::blst_fr)> {
    let (lhs, lin_pairs) = term.as_eq_lhs_and_g1_lincomb()?;
    let (slot, expected) = match lhs {
        TermOperand::Placeholder { slot, expected } => (*slot, *expected),
        TermOperand::Value(_) => return None,
    };
    if expected != OperandKind::G1 || slot.0 < PUB_ATTR_ISS_X_SLOT_BASE {
        return None;
    }
    if lin_pairs.len() != 1 {
        return None;
    }
    let (g_i, sop) = &lin_pairs[0];
    let x_fr = match sop {
        TermOperand::Value(TermValue::Fr(f)) => *f,
        _ => return None,
    };
    let p_i = g1_mul_scalar(g_i, &x_fr);
    Some((*g_i, p_i, x_fr))
}

/// Lower issuance [`ParametricPredicate`] (including assigned BBS+ Pedersen opening) to merged AND NIZK data.
fn compile_parametric_predicate_to_merged_issuance_nizk(
    check: &ParametricPredicate,
) -> Result<(MergedAndPredicate, MergedAndWitness), &'static str> {
    let mut dl = Vec::new();
    let mut pedersen = Vec::new();
    let mut scalars: Vec<blst::blst_fr> = Vec::new();

    for clause in check.conjunction().clauses() {
        if clause.terms().is_empty() {
            return Err("compile_merged_issuance: empty clause");
        }
        if clause.terms().len() != 1 {
            continue;
        }
        let term = &clause.terms()[0];
        if let Some((ped_clause, ped_wit)) =
            try_bbs_issuance_pedersen_opening_assigned(term, scalars.len())
        {
            scalars.extend(ped_wit);
            pedersen.push(ped_clause);
            continue;
        }
        if let Some((g, p, x)) = try_pub_attr_issuance_dl_term(term) {
            let widx = scalars.len();
            scalars.push(x);
            dl.push(DlSubclause {
                g,
                p,
                witness_idx: widx,
            });
        }
    }

    if pedersen.is_empty() {
        return Err("compile_merged_issuance: missing BBS+ commitment opening clause");
    }
    Ok((
        MergedAndPredicate { dl, pedersen },
        MergedAndWitness { scalars },
    ))
}

fn compress_g1_point(p: &blst_p1) -> [u8; 48] {
    let mut out = [0u8; 48];
    unsafe {
        blst::blst_p1_compress(out.as_mut_ptr(), p);
    }
    out
}

fn merged_and_predicates_shape_equal(a: &MergedAndPredicate, b: &MergedAndPredicate) -> bool {
    if a.dl.len() != b.dl.len() || a.pedersen.len() != b.pedersen.len() {
        return false;
    }
    for (x, y) in a.dl.iter().zip(b.dl.iter()) {
        if x.witness_idx != y.witness_idx {
            return false;
        }
        if compress_g1_point(&x.g) != compress_g1_point(&y.g) {
            return false;
        }
        if compress_g1_point(&x.p) != compress_g1_point(&y.p) {
            return false;
        }
    }
    for (x, y) in a.pedersen.iter().zip(b.pedersen.iter()) {
        if compress_g1_point(&x.public) != compress_g1_point(&y.public) {
            return false;
        }
        if x.bases.len() != y.bases.len() || x.witness_indices.len() != y.witness_indices.len() {
            return false;
        }
        if x.witness_indices != y.witness_indices {
            return false;
        }
        for (bx, by) in x.bases.iter().zip(y.bases.iter()) {
            if compress_g1_point(bx) != compress_g1_point(by) {
                return false;
            }
        }
    }
    true
}

/// Like [`try_bbs_issuance_pedersen_opening_assigned`], but the **first** linear coefficient uses a
/// single shared witness slot for the presentation Fiat–Shamir challenge `c` across all BBS+ rows.
fn try_bbs_presentation_pedersen_shared_c_first(
    term: &ParametricTerm,
    scalars: &mut Vec<blst::blst_fr>,
    c_slot: &mut Option<usize>,
) -> Option<PedersenSubclause> {
    let (lhs, lin_pairs) = term.as_eq_lhs_and_g1_lincomb()?;
    let com = match lhs {
        TermOperand::Value(TermValue::G1(p)) => *p,
        _ => return None,
    };
    if lin_pairs.len() < 2 {
        return None;
    }
    let mut bases = Vec::with_capacity(lin_pairs.len());
    let mut witness_indices = Vec::with_capacity(lin_pairs.len());
    for (i, (g, op)) in lin_pairs.iter().enumerate() {
        bases.push(*g);
        let f = match op {
            TermOperand::Value(TermValue::Fr(fr)) => *fr,
            _ => return None,
        };
        if i == 0 {
            let cs = match *c_slot {
                None => {
                    let cs = scalars.len();
                    scalars.push(f);
                    *c_slot = Some(cs);
                    cs
                }
                Some(cs) => {
                    if blst_fr_to_bytes(&scalars[cs]) != blst_fr_to_bytes(&f) {
                        return None;
                    }
                    cs
                }
            };
            witness_indices.push(cs);
        } else {
            let w = scalars.len();
            scalars.push(f);
            witness_indices.push(w);
        }
    }
    Some(PedersenSubclause {
        bases,
        public: com,
        witness_indices,
    })
}

pub(crate) fn compile_parametric_predicate_to_merged_presentation_nizk(
    check: &ParametricPredicate,
    first_bbs_clause_index: usize,
) -> Result<(MergedAndPredicate, MergedAndWitness), &'static str> {
    let mut dl = Vec::new();
    let mut pedersen = Vec::new();
    let mut scalars: Vec<blst::blst_fr> = Vec::new();
    let mut c_slot: Option<usize> = None;
    for (clause_idx, clause) in check.conjunction().clauses().iter().enumerate() {
        if clause.terms().is_empty() {
            return Err("compile_merged_presentation: empty clause");
        }
        if clause.terms().len() != 1 {
            continue;
        }
        let term = &clause.terms()[0];
        if clause_idx >= first_bbs_clause_index {
            if let Some(ped_clause) =
                try_bbs_presentation_pedersen_shared_c_first(term, &mut scalars, &mut c_slot)
            {
                pedersen.push(ped_clause);
                continue;
            }
        }
        if let Some((ped_clause, ped_wit)) =
            try_bbs_issuance_pedersen_opening_assigned(term, scalars.len())
        {
            scalars.extend(ped_wit);
            pedersen.push(ped_clause);
            continue;
        }
        if let Some((g, p, x)) = try_pub_attr_issuance_dl_term(term) {
            let widx = scalars.len();
            scalars.push(x);
            dl.push(DlSubclause {
                g,
                p,
                witness_idx: widx,
            });
        }
    }
    if pedersen.is_empty() {
        return Err("compile_merged_presentation: missing BBS+ commitment opening clause");
    }
    if first_bbs_clause_index < check.conjunction().clauses().len() && c_slot.is_none() {
        return Err("compile_merged_presentation: BBS region present but shared-c wiring failed");
    }
    Ok((
        MergedAndPredicate { dl, pedersen },
        MergedAndWitness { scalars },
    ))
}

/// Rebuild the issuance [`MergedAndPredicate`] on the issuer from public request data (no witness).
fn merged_issuance_nizk_predicate_for_issue<PP: PublicParams, P1>(
    pk: &<BBSPlus as SigC<PairingPublicParams>>::SigCPublicKey,
    com: &blst_p1,
    in_plugins: &[P1::InputPlugin],
    aux_plugins: &[P1::AuxPlugin],
) -> Result<MergedAndPredicate, &'static str>
where
    (P1,): PluginList<BbsNIZK<PP, (P1,)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1,)>, PP, (P1,), CheckPredicate = ParametricPredicate>,
    P1: BbsNizkIssuanceHooks<PP, (P1,)>,
{
    let mut dl = Vec::new();
    let mut w = 0usize;
    for i in 0..in_plugins.len() {
        let mut row_p = P1::derive_req_check(&in_plugins[i], &aux_plugins[i])?;
        let extra = P1::issuance_extra_parametric_predicates(&in_plugins[i], &aux_plugins[i])?;
        row_p.append_conjuncts_from(extra);
        for clause in row_p.conjunction().clauses() {
            if clause.terms().len() != 1 {
                continue;
            }
            if let Some((g, p, _x)) = try_pub_attr_issuance_dl_term(&clause.terms()[0]) {
                dl.push(DlSubclause {
                    g,
                    p,
                    witness_idx: w,
                });
                w += 1;
            }
        }
    }

    let mut k = 1usize;
    for in_row in in_plugins {
        k += P1::bbs_committed_message_slots_for_issue_row(in_row)?;
    }
    if k > pk.2 {
        return Err("merged issuance verify: committed message count exceeds m");
    }
    let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);
    let needed_generators = k.saturating_add(1);
    if h_generators.len() < needed_generators {
        return Err("merged issuance verify: not enough H generators");
    }
    let h_generators_slice = &h_generators[..needed_generators];
    let w_off = dl.len();
    let witness_indices: Vec<usize> = (0..h_generators_slice.len())
        .map(|i| w_off.saturating_add(i))
        .collect();
    let ped = PedersenSubclause {
        bases: h_generators_slice.to_vec(),
        public: *com,
        witness_indices,
    };
    let mut pred = MergedAndPredicate {
        dl,
        pedersen: vec![ped],
    };
    // BBS opening witness indices are offset by `w_off = dl.len()` (since we prepend DL scalars).
    // The first plugin blind message scalar is therefore at `w_off + 2` (after `o` and `CU`).
    let mut blind_cursor = w_off.saturating_add(2);
    for i in 0..in_plugins.len() {
        <P1 as BbsNizkIssuanceHooks<PP, (P1,)>>::issuance_verify_merge_merged_extras(
            &mut pred,
            pk,
            com,
            &in_plugins[i],
            &aux_plugins[i],
            blind_cursor,
        )?;
        blind_cursor += P1::bbs_committed_message_slots_for_issue_row(&in_plugins[i])?;
    }
    Ok(pred)
}

/// Two-plugin variant of [`merged_issuance_nizk_predicate_for_issue`].
fn merged_issuance_nizk_predicate_for_issue_two<PP: PublicParams, P1, P2>(
    pk: &<BBSPlus as SigC<PairingPublicParams>>::SigCPublicKey,
    com: &blst_p1,
    in_plugins: &[<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::InputPlugin],
    aux_plugins: &[<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::AuxPlugin],
) -> Result<MergedAndPredicate, &'static str>
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2), CheckPredicate = ParametricPredicate>
        + BbsNizkIssuanceHooks<PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2), CheckPredicate = ParametricPredicate>
        + BbsNizkIssuanceHooks<PP, (P1, P2)>,
{
    let mut dl = Vec::new();
    let mut w = 0usize;
    for i in 0..in_plugins.len() {
        let in_row = unsafe { as_two_input_ref(&in_plugins[i]) };
        let aux_row = unsafe { as_two_aux_ref(&aux_plugins[i]) };
        let mut row_p = match (in_row, aux_row) {
            (TwoInput::_0(in_p), TwoAux::_0(aux_p)) => {
                P1::derive_req_check(in_p, aux_p)?
            }
            (TwoInput::_1(in_p), TwoAux::_1(aux_p)) => {
                P2::derive_req_check(in_p, aux_p)?
            }
            _ => return Err("merged issuance two: in_plugins / aux_plugins row kind mismatch"),
        };
        let extra = match (in_row, aux_row) {
            (TwoInput::_0(in_p), TwoAux::_0(aux_p)) => {
                P1::issuance_extra_parametric_predicates(in_p, aux_p)?
            }
            (TwoInput::_1(in_p), TwoAux::_1(aux_p)) => {
                P2::issuance_extra_parametric_predicates(in_p, aux_p)?
            }
            _ => return Err("merged issuance two: extra predicates row kind mismatch"),
        };
        row_p.append_conjuncts_from(extra);
        for clause in row_p.conjunction().clauses() {
            if clause.terms().len() != 1 {
                continue;
            }
            if let Some((g, p, _x)) = try_pub_attr_issuance_dl_term(&clause.terms()[0]) {
                dl.push(DlSubclause {
                    g,
                    p,
                    witness_idx: w,
                });
                w += 1;
            }
        }
    }

    let mut k = 1usize;
    for in_slot in in_plugins {
        let in_row = unsafe { as_two_input_ref(in_slot) };
        match in_row {
            TwoInput::_0(in_p) => {
                if std::mem::size_of::<P1::InputPlugin>() == 0 {
                    // ZST input: no committed bodies from this row.
                } else {
                    k += P1::bbs_committed_message_slots_for_issue_row(in_p)?;
                }
            }
            TwoInput::_1(in_p) => {
                if std::mem::size_of::<P2::InputPlugin>() == 0 {
                } else {
                    k += P2::bbs_committed_message_slots_for_issue_row(in_p)?;
                }
            }
        }
    }
    if k > pk.2 {
        return Err("merged issuance verify: committed message count exceeds m");
    }
    let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);
    let needed_generators = k.saturating_add(1);
    if h_generators.len() < needed_generators {
        return Err("merged issuance verify: not enough H generators");
    }
    let h_generators_slice = &h_generators[..needed_generators];
    let w_off = dl.len();
    let witness_indices: Vec<usize> = (0..h_generators_slice.len())
        .map(|i| w_off.saturating_add(i))
        .collect();
    let ped = PedersenSubclause {
        bases: h_generators_slice.to_vec(),
        public: *com,
        witness_indices,
    };
    let mut pred = MergedAndPredicate {
        dl,
        pedersen: vec![ped],
    };
    // BBS opening witness indices are offset by `w_off = dl.len()` (since we prepend DL scalars).
    let mut blind_cursor = w_off.saturating_add(2);
    for i in 0..in_plugins.len() {
        let in_row = unsafe { as_two_input_ref(&in_plugins[i]) };
        let aux_row = unsafe { as_two_aux_ref(&aux_plugins[i]) };
        match (in_row, aux_row) {
            (TwoInput::_0(in_p), TwoAux::_0(aux_p)) => {
                <P1 as BbsNizkIssuanceHooks<PP, (P1, P2)>>::issuance_verify_merge_merged_extras(
                    &mut pred,
                    pk,
                    com,
                    in_p,
                    aux_p,
                    blind_cursor,
                )?;
                blind_cursor += P1::bbs_committed_message_slots_for_issue_row(in_p)?;
            }
            (TwoInput::_1(in_p), TwoAux::_1(aux_p)) => {
                <P2 as BbsNizkIssuanceHooks<PP, (P1, P2)>>::issuance_verify_merge_merged_extras(
                    &mut pred,
                    pk,
                    com,
                    in_p,
                    aux_p,
                    blind_cursor,
                )?;
                blind_cursor += P2::bbs_committed_message_slots_for_issue_row(in_p)?;
            }
            _ => return Err("merged issuance two: verify extras in/aux row mismatch"),
        }
    }
    Ok(pred)
}

/// [`SlotId`]s for the BBS+ issuance Pedersen opening sub-predicate (disjoint from pub-attr slots).
const BBS_ISS_COMMIT_COM_SLOT: SlotId = SlotId(0x7082_0000);
const BBS_ISS_COMMIT_R_SLOT: SlotId = SlotId(0x7082_0001);

#[inline]
fn bbs_iss_commit_message_slot(i: usize) -> SlotId {
    SlotId(0x7082_0002u32.wrapping_add(i as u32))
}

/// Pedersen opening for `com` under `h_generators` (same prefix as [`commit_with_generators_scalar0`]),
/// with message scalars: `m0` interpreted as `Fr` bytes and the rest as `hash_to_fr(msg)`;
/// fully assigned for eval / later NIZK wiring.
fn materialized_bbs_commitment_opening_subpredicate(
    h_generators: &[blst_p1],
    com: &blst_p1,
    committed_messages: &[SigCMessage],
    o: &SigCRandomness,
) -> Result<ParametricPredicate, &'static str> {
    let ped = PedersenCommitment::new_with_generators(h_generators.to_vec());
    let msg_slots: Vec<SlotId> = (0..committed_messages.len())
        .map(bbs_iss_commit_message_slot)
        .collect();
    let mut pred = ped
        .commit_add_predicate(BBS_ISS_COMMIT_COM_SLOT, BBS_ISS_COMMIT_R_SLOT, &msg_slots)
        .map_err(|_| "bbs issuance: commitment sub-predicate")?;
    pred
        .assign(BBS_ISS_COMMIT_COM_SLOT, TermValue::G1(*com))
        .map_err(|_| "bbs issuance: assign com")?;
    pred
        .assign(BBS_ISS_COMMIT_R_SLOT, TermValue::Fr(*o))
        .map_err(|_| "bbs issuance: assign r")?;
    for (i, msg) in committed_messages.iter().enumerate() {
        let scalar = if i == 0 && msg.len() == 32 {
            bytes_to_blst_fr(msg.as_slice()).map_err(|_| "bbs issuance: CU must be 32 bytes (Fr)")?
        } else {
            hash_to_fr(msg.as_slice())
        };
        pred.assign(bbs_iss_commit_message_slot(i), TermValue::Fr(scalar))
            .map_err(|_| "bbs issuance: assign message scalar")?;
    }
    Ok(pred)
}

/// First blind-committed slot (`cu` or `c`) plus every plugin’s [`BbsNizkIssuanceHooks::bbs_blind_committed_messages_from_priv`].
fn bbs_committed_segment_from_priv_plugins<PP: PublicParams, P1>(
    first_committed_slot: SigCMessage,
    data_plugins: &[P1::PrivPlugin],
) -> Result<Vec<SigCMessage>, &'static str>
where
    (P1,): PluginList<BbsNIZK<PP, (P1,)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1,)>, PP, (P1,)>,
    P1: BbsNizkIssuanceHooks<PP, (P1,)>,
{
    let mut out = vec![first_committed_slot];
    for dp in data_plugins {
        out.extend(P1::bbs_blind_committed_messages_from_priv(dp)?);
    }
    Ok(out)
}

fn bbs_committed_segment_from_priv_two_plugins<PP: PublicParams, P1, P2>(
    first_committed_slot: SigCMessage,
    data_plugins: &[<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::PrivPlugin],
) -> Result<Vec<SigCMessage>, &'static str>
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)> + BbsNizkIssuanceHooks<PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)> + BbsNizkIssuanceHooks<PP, (P1, P2)>,
{
    let mut out = vec![first_committed_slot];
    for slot in data_plugins {
        match unsafe { as_two_priv_ref(slot) } {
            TwoPriv::_0(p) => out.extend(P1::bbs_blind_committed_messages_from_priv(p)?),
            TwoPriv::_1(p) => out.extend(P2::bbs_blind_committed_messages_from_priv(p)?),
        }
    }
    Ok(out)
}

/// Coerce PluginList::InputPlugin to P1::InputPlugin (same type for (P1,)) so plugin methods accept it.
#[inline(always)]
fn coerce_in_plugin_1<PP: PublicParams, P1>(
    x: &<(P1,) as PluginList<BbsNIZK<PP, (P1,)>, PP>>::InputPlugin,
) -> &P1::InputPlugin
where
    (P1,): PluginList<BbsNIZK<PP, (P1,)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1,)>, PP, (P1,)>,
{
    unsafe { &*(x as *const _ as *const P1::InputPlugin) }
}

/// Coerce PluginList::StateReqPlugin to P1::StateReqPlugin (same type for (P1,)).
#[inline(always)]
fn coerce_state_req_1<PP: PublicParams, P1>(
    x: &<(P1,) as PluginList<BbsNIZK<PP, (P1,)>, PP>>::StateReqPlugin,
) -> &P1::StateReqPlugin
where
    (P1,): PluginList<BbsNIZK<PP, (P1,)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1,)>, PP, (P1,)>,
{
    unsafe { &*(x as *const _ as *const P1::StateReqPlugin) }
}

/// Coerce &PluginList::PrivPlugin to &P1::PrivPlugin (same type for (P1,)).
#[inline(always)]
fn coerce_priv_1<PP: PublicParams, P1>(
    x: &<(P1,) as PluginList<BbsNIZK<PP, (P1,)>, PP>>::PrivPlugin,
) -> &P1::PrivPlugin
where
    (P1,): PluginList<BbsNIZK<PP, (P1,)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1,)>, PP, (P1,)>,
{
    unsafe { &*(x as *const _ as *const P1::PrivPlugin) }
}

/// SAFETY: `(P1, P2)` as [`PluginList`] uses [`TwoInput`] / [`TwoPriv`] / [`TwoAux`] / [`TwoStateReq`].
#[inline(always)]
unsafe fn as_two_input_ref<PP: PublicParams, P1, P2>(
    x: &<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::InputPlugin,
) -> &TwoInput<P1::InputPlugin, P2::InputPlugin>
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
{
    &*(x as *const _ as *const TwoInput<P1::InputPlugin, P2::InputPlugin>)
}

#[inline(always)]
unsafe fn as_two_priv_ref<PP: PublicParams, P1, P2>(
    x: &<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::PrivPlugin,
) -> &TwoPriv<P1::PrivPlugin, P2::PrivPlugin>
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
{
    &*(x as *const _ as *const TwoPriv<P1::PrivPlugin, P2::PrivPlugin>)
}

#[inline(always)]
unsafe fn as_two_aux_ref<PP: PublicParams, P1, P2>(
    x: &<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::AuxPlugin,
) -> &TwoAux<P1::AuxPlugin, P2::AuxPlugin>
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
{
    &*(x as *const _ as *const TwoAux<P1::AuxPlugin, P2::AuxPlugin>)
}

#[inline(always)]
unsafe fn as_two_state_req_ref<PP: PublicParams, P1, P2>(
    x: &<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::StateReqPlugin,
) -> &TwoStateReq<P1::StateReqPlugin, P2::StateReqPlugin>
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
{
    &*(x as *const _ as *const TwoStateReq<P1::StateReqPlugin, P2::StateReqPlugin>)
}

#[inline(always)]
unsafe fn as_two_attr_ref<PP: PublicParams, P1, P2>(
    x: &<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::Attribute,
) -> &TwoAttribute<P1::Attribute, P2::Attribute>
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
{
    &*(x as *const _ as *const TwoAttribute<P1::Attribute, P2::Attribute>)
}

/// Copy a [`TwoPriv`] row into [`PluginList::PrivPlugin`] for `(P1, P2)` (nominal types differ; layout matches).
#[inline(always)]
unsafe fn copy_two_priv_into_plugin_list<PP: PublicParams, P1, P2>(
    x: TwoPriv<P1::PrivPlugin, P2::PrivPlugin>,
) -> <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::PrivPlugin
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
{
    let out = std::mem::transmute_copy(&x);
    std::mem::forget(x);
    out
}

#[inline(always)]
unsafe fn copy_two_aux_into_plugin_list<PP: PublicParams, P1, P2>(
    x: TwoAux<P1::AuxPlugin, P2::AuxPlugin>,
) -> <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::AuxPlugin
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
{
    let out = std::mem::transmute_copy(&x);
    std::mem::forget(x);
    out
}

#[inline(always)]
unsafe fn copy_two_witness_into_plugin_list<PP: PublicParams, P1, P2>(
    x: TwoWitness<P1::WitnessPlugin, P2::WitnessPlugin>,
) -> <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::WitnessPlugin
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
{
    let out = std::mem::transmute_copy(&x);
    std::mem::forget(x);
    out
}

#[inline(always)]
unsafe fn copy_two_state_req_into_plugin_list<PP: PublicParams, P1, P2>(
    x: TwoStateReq<P1::StateReqPlugin, P2::StateReqPlugin>,
) -> <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::StateReqPlugin
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
{
    let out = std::mem::transmute_copy(&x);
    std::mem::forget(x);
    out
}

#[inline(always)]
unsafe fn copy_two_attr_into_plugin_list<PP: PublicParams, P1, P2>(
    x: TwoAttribute<P1::Attribute, P2::Attribute>,
) -> <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::Attribute
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>,
{
    let out = std::mem::transmute_copy(&x);
    std::mem::forget(x);
    out
}

/// Copy a single-plugin witness into [`PluginList::WitnessPlugin`] for `(P1,)` (nominal types differ).
#[inline(always)]
unsafe fn copy_witness_singleton_into_plugin_list<PP: PublicParams, P1>(
    x: P1::WitnessPlugin,
) -> <(P1,) as PluginList<BbsNIZK<PP, (P1,)>, PP>>::WitnessPlugin
where
    (P1,): PluginList<BbsNIZK<PP, (P1,)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1,)>, PP, (P1,)>,
{
    let out = std::mem::transmute_copy(&x);
    std::mem::forget(x);
    out
}

/// Generates `Core<PP, Plugins>` impl for `BbsNIZK<PP, Plugins>` for a given plugin tuple.
/// Invoke once per tuple length: `impl_core_for_plugins!(P1);` for one plugin,
/// `impl_core_for_plugins!(P1, P2);` for two, etc. Add a new arm per arity.
macro_rules! impl_core_for_plugins {
    // One plugin: (P1,)
    ($P1:ident) => {
        impl<PP: PublicParams, $P1> Core<PP, ($P1,)> for BbsNIZK<PP, ($P1,)>
        where
            ($P1,): PluginList<BbsNIZK<PP, ($P1,)>, PP>,
            $P1: Plugin<BbsNIZK<PP, ($P1,)>, PP, ($P1,), CheckPredicate = ParametricPredicate>,
            $P1: BbsNizkIssuanceHooks<PP, ($P1,)>,
        {
            type SecParam = u16; // Security parameter in bits; typically 128, or 256
            /// Request = (commitment com, merged DL ∧ Pedersen issuance NIZK proof pi, aux_plugins).
            type Request = (SigCCommitment, MergedAndProof, Vec<$P1::AuxPlugin>);
            /// PreCredential = (presig, CI) where CI is the random scalar used in the blind-sign offset.
            type PreCredential = (SigCSignature, SigCRandomness);
            /// Credential = (pk, C, attrs_plugins, o_bytes, data_plugins, mu).
            ///
            /// Holder stores typed per-plugin private payloads (`data_plugins`, same as in
            /// [`GenReqStateRequest::data_plugins`]) plus the blind Pedersen opening scalar `o` as
            /// 32 bytes (`blst_fr_to_bytes`). The credential id `C` is `c.1` only (not duplicated in
            /// `data_plugins`). At presentation time the core rebuilds the canonical BBS+ message vector
            /// (plain empty slots, `o`, then committed `[c] ++` each plugin’s
            /// [`BbsNizkIssuanceHooks::bbs_blind_committed_messages_from_priv`], same as at issuance).
            type Credential = (
                <Self as CoreBase<PP>>::PublicKey, // issuer pk (BBS+)
                [u8; 32], // credential id C
                Vec<$P1::Attribute>, // plugin attrs (CredentialView)
                [u8; 32], // Pedersen opening o
                Vec<<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::PrivPlugin>, // holder priv per plugin
                SigCSignature, // BBS+ signature mu
            );
            /// Presentation = ([`RpresPresentationProof`], `aux_plugins`).
            ///
            /// The first component is the **full** [`Rpres`] / [`MergedAndNIZK`] presentation proof:
            /// outer Schnorr ([`MergedAndProof`]) plus BBS parametric material and BBS ProofInit wires
            /// needed to verify the entire lowered predicate and unified challenge (see
            /// [`RpresPresentationProof`]).
            type Presentation = (RpresPresentationProof, Vec<$P1::AuxPlugin>);
            type StateUser = <Self as CoreState<PP>>::StateUser;
            type StateUserEntry = <Self as CoreState<PP>>::StateUserEntry;
            type StateRequest = GenReqStateRequest<PP, BbsNIZK<PP, ($P1,)>, ($P1,)>;
            type StateIssuer = <Self as CoreState<PP>>::StateIssuer;
            type StateVerifierEntry = <Self as CoreState<PP>>::StateVerifierEntry;
            type StateVerifier = <Self as CoreState<PP>>::StateVerifier;

    fn setup(
        secparam: &Self::SecParam
    ) -> Result<PP, &'static str> {

        // From the paper: "Both the PAC construction as well as plugins share 
        // common public parameters pp honestly generated by a global setup 
        // algorithm. One should think of pp as containing the group description.
        // This ensures compatibility of all components. All algorithms in this 
        // paper take pp as implicit input."
        //
        // Step 3 - Usage: After obtaining pp from setup, build the core and register
        // plugins in a chosen order, e.g.:
        //   let mut core = BbsNIZK::<PP, (PluginPubAttrIss,)>::new();
        //   core.register_plugin(PluginPubAttrIss)?;
        //
        // Step 4 - To call Plugin methods on a stored plugin, downcast via as_any():
        //   for erasure in core.plugins() {
        //       if let Some(p) = erasure.as_any().downcast_ref::<DummyPluginA>() {
        //           // use p as &DummyPluginA and call Plugin methods
        //       }
        //   }

        if *secparam < 128 || *secparam > 256 {
            return Err("Invalid security parameter");
        }

        // For now, we only have one pick for the public parameters: PairingPublicParams over BLS12-381.
        //
        // IMPORTANT: `m` (committed-message capacity) must be large enough to fit the committed
        // segment used by the core (credential id / CU) plus the plugins' committed messages.
        // For example, `PluginPubAttrIss` needs `m >= number_of_issued_attributes`.
        //
        // We keep conservative defaults, but allow overriding them via environment variables so
        // benchmarks can scale without recompiling:
        //   - `PACMAN_BBS_N_PLAIN`  (default 10)
        //   - `PACMAN_BBS_M_COMMITTED` (default 10)
        const DEFAULT_N: usize = 10; // Number of plain messages
        const DEFAULT_M: usize = 10; // Number of committed messages (CU + plugin data)

        let n_plain: usize = std::env::var("PACMAN_BBS_N_PLAIN")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(DEFAULT_N);
        let m_committed: usize = std::env::var("PACMAN_BBS_M_COMMITTED")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(DEFAULT_M);
        if n_plain == 0 {
            return Err("Invalid public parameter: n (plain message capacity) must be > 0");
        }
        if m_committed == 0 {
            return Err("Invalid public parameter: m (committed message capacity) must be > 0");
        }
        
        // Create PairingPublicParams
        let pp = PairingPublicParams::new(n_plain, m_committed);
        
        // UNSAFE: Convert PairingPublicParams to generic PP using transmute_copy
        // This assumes that PP is actually PairingPublicParams when this implementation is used.
        // 
        // SAFETY: This is only safe when:
        // - PP is PairingPublicParams (same size and layout)
        // - Both types have identical memory representation
        //
        // For a production implementation, consider:
        // - Making PP a concrete type instead of generic for this implementation
        // - Using associated types to specify the PP type
        // - Adding a trait method to PublicParams for creating instances
        unsafe {
            // Transmute_copy creates a copy, avoiding the lifetime issue
            // This is safe only when PP == PairingPublicParams
            Ok(std::mem::transmute_copy(&pp))
        }
    }

    fn keygen<R: RngCore + CryptoRng>(
        rng: &mut R,
        pp: &PP
    ) -> Result<(
        Self::PublicKey, 
        Self::SecretKey
    ), &'static str> {
        // Generate an issuer key pair with the underlying SigC building block.
        // Cast PP to PairingPublicParams (same assumption as in setup)
        let pp_pairing: &PairingPublicParams = unsafe {
            std::mem::transmute(pp)
        };
        
        // Call BBSPlus::keygen to generate the key pair
        BBSPlus::keygen(rng, pp_pairing)
    }

    fn gen_req(
        pk: &<Self as CoreBase<PP>>::PublicKey,
        creds: Vec<Self::Credential>,
        in_plugins: Vec<<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::InputPlugin>,
        priv_plugins: Vec<<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::PrivPlugin>,
        state_u: &<Self as CoreState<PP>>::StateUser,
    ) -> Result<(
        Self::Request,
        <($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::OutputUserPlugin,
        Self::StateRequest,
        <Self as CoreState<PP>>::StateUser,
    ), &'static str> {
        // Input controls:
        // - in_plugins and priv_plugins must have the same length (equal to number of plugins).
        // - At least one of in_plugins or priv_plugins must be non-empty.
        if in_plugins.len() != priv_plugins.len() {
            return Err("in_plugins and priv_plugins must have the same length");
        }
        if in_plugins.is_empty() && priv_plugins.is_empty() {
            return Err("at least one of in_plugins or priv_plugins must be non-empty");
        }
        // state_u must be ordered like in_plugins: state_u[i] is the state for in_plugins[i].
        // TODO: enforce this invariant (e.g. type-level or runtime check) in the future.
        if state_u.len() != in_plugins.len() {
            return Err("state_user length must match in_plugins length");
        }

        let n = in_plugins.len();
        let mut data_plugins = Vec::with_capacity(n);
        let mut witness_plugins = Vec::with_capacity(n);
        let mut output_user_plugins = Vec::with_capacity(n);
        let mut state_req_plugins = Vec::with_capacity(n);
        let mut state_user_plugins = Vec::with_capacity(n);
        let mut attrs_plugins = Vec::new();
        let mut aux_plugins = Vec::with_capacity(n);

        // Project credentials to this plugin's view (single plugin: one entry per cred).
        // CredentialView uses CoreBase::Signature (()), not the credential's SigCSignature.
        let creds_view_raw: Vec<(_, _, _, _, ())> = creds
            .iter()
            .map(|c| {
                let priv_pl = c
                    .4
                    .get(0)
                    .ok_or("credential missing plugin private data")?;
                let priv_p = coerce_priv_1(priv_pl).clone();
                Ok((
                    c.0.clone(),
                    c.1,
                    priv_p,
                    c.2.get(0).cloned().ok_or("credential missing plugin attrs")?,
                    (),
                ))
            })
            .collect::<Result<Vec<_>, &'static str>>()?;
        // For (P1,) the tuple is $P1::CredentialView; help the compiler.
        let creds_view: Vec<$P1::CredentialView> = unsafe { std::mem::transmute(creds_view_raw) };

        // Full H-vector for this key; `bind_aux_to_bbs_h_generators` only reads a prefix per plugin.
        let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);

        // Credential id CU and commitment randomness o (independent of plugin loop).
        let mut cu = [0u8; 32];
        OsRng.fill_bytes(&mut cu);
        let mut o_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut o_bytes);
        let o = hash_to_fr(&o_bytes);

        let mut committed_messages: Vec<SigCMessage> = vec![cu.to_vec()];
        let mut final_issuance_predicate = ParametricPredicate::configure(ParametricConjunction::default());

        // Single paper-style loop per plugin: GenUReq, bind BBS `H` into aux, derive_req_check (before
        // derive_attributes, as in the paper), issuance extras, then derive_attributes for commitment + attrs.
        for i in 0..n {
            let state_entry: &<Self as CoreState<PP>>::StateUserEntry = &state_u[i];
            let priv_p: &$P1::PrivPlugin = coerce_priv_1(&priv_plugins[i]);

            let (data_p, mut aux_p, wit_p, output_user_p, state_req_p, state_user_p) = $P1::gen_req(
                creds_view.clone(),
                pk,
                vec![], // attr_dependencies: empty per plugin for this pass
                coerce_in_plugin_1(&in_plugins[i]),
                priv_p,
                state_entry,
            )?;

            $P1::bind_aux_to_bbs_h_generators(
                coerce_in_plugin_1(&in_plugins[i]),
                &mut aux_p,
                &h_generators,
            )?;
            let check_p =
                <$P1 as Plugin<BbsNIZK<PP, ($P1,)>, PP, ($P1,)>>::derive_req_check(
                    coerce_in_plugin_1(&in_plugins[i]),
                    &aux_p,
                )?;
            let extra = $P1::issuance_extra_parametric_predicates(
                coerce_in_plugin_1(&in_plugins[i]),
                &aux_p,
            )?;
            let mut row_predicate = check_p;
            row_predicate.append_conjuncts_from(extra);
            final_issuance_predicate.append_conjuncts_from(row_predicate);

            let attrs_p = $P1::derive_attributes(&data_p)?;
            attrs_plugins.extend(attrs_p.iter().cloned());

            committed_messages.extend($P1::bbs_blind_committed_messages_from_priv(&data_p)?);

            data_plugins.push(data_p);
            aux_plugins.push(aux_p);
            witness_plugins.push(wit_p);
            output_user_plugins.extend(output_user_p);
            state_req_plugins.push(state_req_p);
            state_user_plugins.push(state_user_p);
        }

        // No padding: commitment is variable-length; BBS+ hidden_sign/hidden_recv pad internally to m.
        // commit_with_generators requires generators.len() == messages.len() + 1.
        let k = committed_messages.len();
        if k > pk.2 {
            return Err("committed message count exceeds m");
        }
        let needed_generators = k + 1;
        if h_generators.len() < needed_generators {
            return Err("not enough generators for committed messages");
        }
        let h_generators_slice = &h_generators[..needed_generators];
        let com = commit_with_generators_scalar0(h_generators_slice, &committed_messages, &o)
            .map_err(|_| "commit failed")?;

        let commitment_opening_pred = materialized_bbs_commitment_opening_subpredicate(
            h_generators_slice,
            &com,
            &committed_messages,
            &o,
        )?;
        final_issuance_predicate.append_conjuncts_from(commitment_opening_pred);

        // BBS+ opening witness order matches `PedersenCommitment::commit_add_predicate`:
        // index 0 = opening randomness `o`, index 1 = `CU`, then each plugin blind message in order.
        let mut blind_msg_wit = 2usize;
        let mut bbs_blind_message_witness_start = Vec::with_capacity(n);
        for i in 0..n {
            bbs_blind_message_witness_start.push(blind_msg_wit);
            blind_msg_wit += $P1::bbs_committed_message_slots_for_issue_row(coerce_in_plugin_1(
                &in_plugins[i],
            ))?;
        }
        let aux_hook_opaque_rows: Vec<Vec<u8>> = aux_plugins
            .iter()
            .map(|aux| $P1::encode_aux_for_presentation_hook(aux))
            .collect();
        let issuance_public_inputs = IssuanceNizkPublicInputs {
            aux_hook_opaque_rows,
            bbs_blind_message_witness_start,
        };

        let witness_plugins_pl: &[<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::WitnessPlugin] =
            unsafe { std::mem::transmute(witness_plugins.as_slice()) };
        let (merged_pred, merged_wit) = $P1::issuance_nizk_clause(
            &final_issuance_predicate,
            &issuance_public_inputs,
            witness_plugins_pl,
        )?;
        let (nizk_pk, _nizk_vk) = Riss::setup(&MergedAndNizkParams).map_err(|_| "NIZK setup failed")?;
        let pi = Riss::prove(&nizk_pk, &merged_pred, &merged_wit).map_err(|_| "NIZK prove failed")?;

        let req = (com.clone(), pi, aux_plugins);

        // For (P1,) the PluginList types equal $P1::*; coerce so the struct type-checks.
        let data_plugins_pl = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_vec_priv(data_plugins);
        let witness_plugins_pl = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_vec_witness(witness_plugins);
        let attrs_plugins_pl = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_vec_attr(attrs_plugins);
        let state_req_plugins_pl = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_vec_state_req(state_req_plugins);

        let st_req = GenReqStateRequest::<PP, BbsNIZK<PP, ($P1,)>, (P1,)> {
            com,
            pk: pk.clone(),
            cu,
            data_plugins: data_plugins_pl,
            o,
            witness_plugins: witness_plugins_pl,
            attrs_plugins: attrs_plugins_pl,
            st_req_plugins: state_req_plugins_pl,
        };

        // st_user = one entry per plugin (index i = state for plugin i); do not flatten.
        let st_user: <Self as CoreState<PP>>::StateUser = state_user_plugins;

        // Return first output as the single P::OutputUserPlugin (trait returns one).
        let output_user_p1 = output_user_plugins
            .into_iter()
            .next()
            .ok_or("at least one plugin output required")?;
        let output_user = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_output_user(output_user_p1);

        Ok((req, output_user, st_req, st_user))
    }

    fn issue(
        sk: &<Self as CoreBase<PP>>::SecretKey,
        req: &Self::Request,
        in_plugins: Vec<<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::InputPlugin>,
        state_i: &<Self as CoreState<PP>>::StateIssuer,
    ) -> Result<(Self::PreCredential, <($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::OutputIssuerPlugin, <Self as CoreState<PP>>::StateIssuer), &'static str> {
        if in_plugins.len() != req.2.len() {
            return Err("in_plugins and aux_plugins must have the same length");
        }
        let aux_plugins = &req.2;

        // SAFETY: for `(P1,)`, `PluginList::InputPlugin` / `AuxPlugin` are type aliases of `P1::*`.
        let in_plugins_t: &[$P1::InputPlugin] =
            unsafe { std::mem::transmute(in_plugins.as_slice()) };
        let aux_plugins_t: &[$P1::AuxPlugin] =
            unsafe { std::mem::transmute(aux_plugins.as_slice()) };
        let pred_issue = merged_issuance_nizk_predicate_for_issue::<PP, $P1>(
            &sk.1,
            &req.0,
            in_plugins_t,
            aux_plugins_t,
        )?;
        let (_, nizk_vk) = Riss::setup(&MergedAndNizkParams).map_err(|_| "NIZK setup failed")?;
        if !Riss::verify(&nizk_vk, &pred_issue, &req.1).map_err(|_| "NIZK verify failed")? {
            return Err("issuance NIZK verify failed");
        }
        let pi_bytes = req.1.to_bytes();

        // for p in plugins: (out_i_p, state_i_p) <- p.issue(in_p, aux_p, state_i_p)
        let mut out_issuer_plugins = Vec::with_capacity(in_plugins.len());
        let mut state_i_plugins = Vec::with_capacity(in_plugins.len());
        for i in 0..in_plugins.len() {
            let states_i = std::iter::once(state_i.clone()).collect::<Vec<_>>();
            let (out_i, st_i) = $P1::issue(coerce_in_plugin_1(&in_plugins[i]), &aux_plugins[i], states_i)?;
            out_issuer_plugins.extend(out_i);
            state_i_plugins.extend(st_i);
        }

        // CI = random scalar in Fr
        let mut ci_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut ci_bytes);
        let ci = hash_to_fr(&ci_bytes);

        // pk from sk; n, m from pk
        let pk = &sk.1;
        let n = pk.1;
        let m = pk.2;

        // offset = (CI, 0, ..., 0) of length m
        let zero = fr_from_u64(0);
        let mut offset: Vec<SigCRandomness> = Vec::with_capacity(m);
        if m > 0 {
            offset.push(ci);
            offset.extend(std::iter::repeat(zero).take(m - 1));
        }

        // plain messages: n empty messages for blind issuance (only commitment + offset are signed)
        let plain_messages: Vec<SigCMessage> = (0..n).map(|_| vec![]).collect();

        // presig <- Sig.HiddenSign(pk_i, com, offset=(CI, 0, ..., 0), sk_i)
        let presig = BBSPlus::hidden_sign(sk, &req.0, &plain_messages, &offset, &pi_bytes)?;

        let precred = (presig, ci);

        // Return first issuer output and first state (trait returns single plugin output/state)
        let out_issuer_p1 = out_issuer_plugins
            .into_iter()
            .next()
            .ok_or("at least one plugin output required")?;
        let out_issuer = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_output_issuer(out_issuer_p1);
        let st_i = state_i_plugins.into_iter().next().unwrap_or_else(|| state_i.clone());

        Ok((precred, out_issuer, st_i))
    }

    fn gen_cred(
        pre_cred: &Self::PreCredential,
        state_req: &Self::StateRequest,
        state_u: &<Self as CoreState<PP>>::StateUser,
    ) -> Result<(Self::Credential, <($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::OutputUserPlugin, <Self as CoreState<PP>>::StateUser), &'static str> {
        let (presig, ci) = pre_cred;
        let com = &state_req.com;
        let pk = &state_req.pk;
        let cu = state_req.cu;
        let o = &state_req.o;

        // C = CU + CI (credential id; both cu and ci as scalars, then store c as bytes)
        let cu_fr = bytes_to_blst_fr(&cu).map_err(|_| "gen_cred: CU must be 32 bytes (Fr)")?;
        let c_fr = fr_add(&cu_fr, ci);
        let c = blst_fr_to_bytes(&c_fr);

        // offset = (CI, 0, ..., 0) of length m
        let m = pk.2;
        let zero = fr_from_u64(0);
        let mut offset: Vec<SigCRandomness> = Vec::with_capacity(m);
        if m > 0 {
            offset.push(*ci);
            offset.extend(std::iter::repeat(zero).take(m - 1));
        }

        // committed_messages_blind: same construction as `gen_req` (CU + [`BbsNizkIssuanceHooks::bbs_blind_committed_messages_from_priv`]).
        let data_plugins_p1 = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_vec_priv_from_pl(state_req.data_plugins.clone());
        let committed_messages_blind =
            bbs_committed_segment_from_priv_plugins::<PP, $P1>(cu.to_vec(), &data_plugins_p1)?;
        // No padding: BBS+ hidden_recv pads committed_messages to m (and plain to n) internally.
        let n = pk.1;
        let plain_messages_clear: Vec<SigCMessage> = (0..n).map(|_| vec![]).collect();

        // mu <- SigC.HiddenRecv(pk, com, offset=(CI,0,...,0), presig, o); verification is done inside hidden_recv
        let (_full_messages, mu) =
            BBSPlus::hidden_recv(pk, com, o, &committed_messages_blind, &plain_messages_clear, presig, &offset)?;

        let o_bytes: [u8; 32] = blst_fr_to_bytes(o);
        let attrs_plugins_p1 = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_vec_attr_from_pl(state_req.attrs_plugins.clone());
        let cred = (
            pk.clone(),
            c,
            attrs_plugins_p1,
            o_bytes,
            state_req.data_plugins.clone(),
            mu,
        );

        let st_req_plugins = &state_req.st_req_plugins;
        if state_u.len() != st_req_plugins.len() {
            return Err("gen_cred: state_u.len() != st_req_plugins.len()");
        }

        let cred_id = $P1::CredentialId::default();
        let mut out_user_plugins = Vec::with_capacity(st_req_plugins.len());
        let mut new_state_u = Vec::with_capacity(st_req_plugins.len());
        for i in 0..st_req_plugins.len() {
            let (out_p, st_u_entry) =
                $P1::gen_cred(&cred_id, coerce_state_req_1(&st_req_plugins[i]), &state_u[i])?;
            out_user_plugins.push(out_p);
            new_state_u.push(st_u_entry);
        }
        let out_u_p_p1 = out_user_plugins.into_iter().next().ok_or("gen_cred: no plugins")?;
        let out_u_p = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_output_user(out_u_p_p1);

        Ok((cred, out_u_p, new_state_u))
    }

    fn present(
        m: &<Self as CoreBase<PP>>::Message,
        creds: Vec<Self::Credential>,
        in_plugins: Vec<<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::InputPlugin>,
        priv_plugins: Vec<<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::PrivPlugin>,
        state_u: &<Self as CoreState<PP>>::StateUser,
    ) -> Result<(Self::Presentation, <($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::OutputUserPlugin, <Self as CoreState<PP>>::StateUser), &'static str> {
        // in_plugins and priv_plugins must have the same length (equal to number of plugins).
        if in_plugins.len() != priv_plugins.len() {
            return Err("present: in_plugins and priv_plugins must have the same length");
        }
        if in_plugins.len() != state_u.len() {
            return Err("present: in_plugins and state_u must have the same length");
        }
        let n = in_plugins.len();

        let creds_view_raw: Vec<(_, _, _, _, ())> = creds
            .iter()
            .map(|c| {
                let priv_pl = c
                    .4
                    .get(0)
                    .ok_or("credential missing plugin private data")?;
                let priv_p = coerce_priv_1(priv_pl).clone();
                Ok((
                    c.0.clone(),
                    c.1,
                    priv_p,
                    c.2.get(0).cloned().ok_or("credential missing plugin attrs")?,
                    (),
                ))
            })
            .collect::<Result<Vec<_>, &'static str>>()?;
        let creds_view: Vec<$P1::CredentialView> = unsafe { std::mem::transmute(creds_view_raw) };

        let mut aux_plugins = Vec::with_capacity(n);
        let mut witness_plugins: Vec<<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::WitnessPlugin> =
            Vec::with_capacity(n);
        let mut out_user_plugins = Vec::with_capacity(n);
        let mut new_state_u = Vec::with_capacity(n);
        let mut check_plugins: Vec<ParametricPredicate> = Vec::with_capacity(n);

        for i in 0..n {
            // (aux_p, wit_p, out_u_p, state_u_p) <- p.present(m, creds, in_p, priv_p, state_u_p)
            // priv_plugins[i] contains the private data for plugin i.
            // It may be empty (vec![]), but the vector itself must exist.
            let priv_p: &$P1::PrivPlugin = coerce_priv_1(&priv_plugins[i]);

            let (aux_p, wit_p, out_u_p, state_u_p) = $P1::present(
                m,
                creds_view.clone(),
                coerce_in_plugin_1(&in_plugins[i]),
                priv_p,
                &state_u[i],
            )?;
            aux_plugins.push(aux_p);
            witness_plugins.push(unsafe { copy_witness_singleton_into_plugin_list::<PP, $P1>(wit_p) });
            out_user_plugins.push(out_u_p);
            new_state_u.push(state_u_p);

            // check_p <- p.derive_presentation_check(in_p, aux_p)
            let check_p = $P1::derive_presentation_check(coerce_in_plugin_1(&in_plugins[i]), &aux_plugins[i])
                .map_err(|_| "derive_presentation_check failed")?;
            check_plugins.push(check_p);
            // TODO: assert check_p(creds, wit_p) when predicate type supports it
        }

        let bbs_first_clause_index: usize = check_plugins
            .iter()
            .map(|p| p.conjunction().clauses().len())
            .sum();

        let mut phase1s: Vec<crate::core::sigc::bbsplus::HiddenAllPlainPrepared> =
            Vec::with_capacity(creds.len());
        let mut fs_wires: Vec<BbsPresentationFsWire> = Vec::with_capacity(creds.len());
        for cred in &creds {
            let pk = &cred.0;
            let mu = &cred.5;
            let n_plain = pk.1 as usize;
            let m_committed_capacity = pk.2;
            let data_plugins_p1 = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_vec_priv_from_pl(cred.4.clone());
            let committed_messages = bbs_committed_segment_from_priv_plugins::<PP, $P1>(cred.1.to_vec(), &data_plugins_p1)?;
            if committed_messages.is_empty() {
                return Err("present: credential missing committed_messages (needs credential id slot)");
            }
            let o = bytes_to_blst_fr(&cred.3).map_err(|_| "present: invalid o bytes")?;
            let plain_messages: Vec<SigCMessage> = (0..n_plain).map(|_| vec![]).collect();
            let m_cap = m_committed_capacity;
            let offset: Vec<SigCRandomness> = std::iter::repeat(fr_from_u64(0)).take(m_cap).collect();

            let prep = BBSPlus::prepare_signature_hidden_all_plain_hidden(
                pk,
                mu,
                &blst_p1::default(),
                &o,
                &committed_messages,
                &plain_messages,
                &offset,
                &[],
            )
            .map_err(|_| "present: BBS+ hidden signature prepare failed")?;
            fs_wires.push(BbsPresentationFsWire::from_init(
                &prep.init,
                committed_messages.len(),
                m.as_slice(),
            ));
            phase1s.push(prep);
        }

        let placeholder_c = fr_from_u64(1);
        let mut placeholder_bbs = ParametricPredicate::configure(ParametricConjunction::default());
        for prep in &phase1s {
            let (bbs_pred, _) = BBSPlus::finish_signature_hidden_all_plain_hidden(prep, &placeholder_c)
                .map_err(|_| "present: BBS+ placeholder finalize failed")?;
            placeholder_bbs.append_conjuncts_from(bbs_pred);
        }

        let mut final_placeholder =
            ParametricPredicate::configure(ParametricConjunction::default());
        for p in &check_plugins {
            final_placeholder.append_conjuncts_from(p.clone());
        }
        final_placeholder.append_conjuncts_from(placeholder_bbs.clone());

        for i in 0..n {
            for (slot, val) in $P1::presentation_parametric_assignments(
                coerce_in_plugin_1(&in_plugins[i]),
                &aux_plugins[i],
            )
            .map_err(|_| "present: presentation_parametric_assignments failed")?
            {
                final_placeholder
                    .assign(slot, val)
                    .map_err(|_| "present: presentation placeholder assign failed")?;
            }
        }

        let aux_hook_opaque_rows: Vec<Vec<u8>> = (0..n)
            .map(|i| $P1::encode_aux_for_presentation_hook(&aux_plugins[i]))
            .collect();
        let presentation_public_inputs = PresentationNizkPublicInputs {
            per_plugin_presentation_checks: check_plugins.clone(),
            bbs_first_clause_index,
            aux_hook_opaque_rows: aux_hook_opaque_rows.clone(),
        };
        // Per-plugin secrets for merged `MergedAndNIZK` (not the Schnorr nonces `k_w` inside
        // `prove_presentation_unified`). Filled from `Plugin::present` → `wit_p` above (e.g.
        // `CtxNymWitness::r_per_cred` + `usk`); `BbsNizkIssuanceHooks::presentation_nizk_clause` copies
        // these into `MergedAndWitness::scalars` in witness-index order.
        let presentation_witnesses: PresentationNizkWitnessBundle<
            <($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::WitnessPlugin,
        > = PresentationNizkWitnessBundle {
            witness_plugins: witness_plugins.clone(),
        };
        let (merged_pred_ph, _) = $P1::presentation_nizk_clause(
            &final_placeholder,
            &presentation_public_inputs,
            &presentation_witnesses,
        )
        .map_err(|_| "present: presentation NIZK clause (placeholder) failed")?;

        let phase1s_shared = phase1s.clone();
        let check_plugins_clone = check_plugins.clone();
        let in_plugins_assign = in_plugins.clone();
        let aux_assign = aux_plugins.clone();
        let witness_plugins_closure = witness_plugins.clone();
        let pi = MergedAndNIZK::prove_presentation_unified(
            &merged_pred_ph,
            &fs_wires,
            |c_uni| {
                let mut real_bbs = ParametricPredicate::configure(ParametricConjunction::default());
                for prep in &phase1s_shared {
                    let (bbs_pred, _) = BBSPlus::finish_signature_hidden_all_plain_hidden(prep, c_uni)
                        .map_err(|_| "present: BBS+ finalize under unified c failed")?;
                    real_bbs.append_conjuncts_from(bbs_pred);
                }
                let mut final_real = ParametricPredicate::configure(ParametricConjunction::default());
                for p in &check_plugins_clone {
                    final_real.append_conjuncts_from(p.clone());
                }
                final_real.append_conjuncts_from(real_bbs);
                for i in 0..n {
                    for (slot, val) in $P1::presentation_parametric_assignments(
                        coerce_in_plugin_1(&in_plugins_assign[i]),
                        &aux_assign[i],
                    )
                    .map_err(|_| "present: presentation_parametric_assignments (real) failed")?
                    {
                        final_real
                            .assign(slot, val)
                            .map_err(|_| "present: real presentation placeholder assign failed")?;
                    }
                }
                let (merged_pred_r, wit_r) = $P1::presentation_nizk_clause(
                    &final_real,
                    &PresentationNizkPublicInputs {
                        per_plugin_presentation_checks: check_plugins_clone.clone(),
                        bbs_first_clause_index,
                        aux_hook_opaque_rows: aux_hook_opaque_rows.clone(),
                    },
                    &PresentationNizkWitnessBundle {
                        witness_plugins: witness_plugins_closure.clone(),
                    },
                )
                .map_err(|_| "present: presentation NIZK clause (real) failed")?;
                if !merged_and_predicates_shape_equal(&merged_pred_ph, &merged_pred_r) {
                    return Err("present: internal merged predicate shape mismatch");
                }
                Ok(wit_r)
            },
        )
        .map_err(|_| "present: unified presentation NIZK prove failed")?;

        let bbs_issuer_pks: Vec<<BBSPlus as SigC<PairingPublicParams>>::SigCPublicKey> =
            creds.iter().map(|c| c.0.clone()).collect();
        let mut bbs_for_presentation_wire =
            ParametricPredicate::configure(ParametricConjunction::default());
        for prep in &phase1s {
            let (bbs_pred, _) = BBSPlus::finish_signature_hidden_all_plain_hidden(prep, &pi.c)
                .map_err(|_| "present: BBS+ finalize with proof c failed")?;
            bbs_for_presentation_wire.append_conjuncts_from(bbs_pred);
        }

        let mut final_check = ParametricPredicate::configure(ParametricConjunction::default());
        for p in &check_plugins {
            final_check.append_conjuncts_from(p.clone());
        }
        final_check.append_conjuncts_from(bbs_for_presentation_wire.clone());

        for i in 0..n {
            for (slot, val) in $P1::presentation_parametric_assignments(
                coerce_in_plugin_1(&in_plugins[i]),
                &aux_plugins[i],
            )
            .map_err(|_| "present: presentation_parametric_assignments (post) failed")?
            {
                final_check
                    .assign(slot, val)
                    .map_err(|_| "present: post presentation placeholder assign failed")?;
            }
        }

        match final_check.eval() {
            Ok(true) => {}
            Ok(false) => return Err("present: final predicate does not hold"),
            // Some plugins intentionally leave witness-backed placeholders unassigned and rely on
            // the merged NIZK instead of eager evaluation.
            Err(_) => {}
        }

        let _w = (creds, witness_plugins);

        let pres = (
            RpresPresentationProof {
                merged: pi,
                bbs_parametric: bbs_for_presentation_wire,
                bbs_fs_wires: fs_wires,
                bbs_issuer_pks,
            },
            aux_plugins,
        );
        let out_u_p_p1 = out_user_plugins.into_iter().next().ok_or("present: no plugins")?;
        let out_u_p = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_output_user(out_u_p_p1);

        Ok((pres, out_u_p, new_state_u))
    }

    fn verify(
        pres: &Self::Presentation,
        m: &<Self as CoreBase<PP>>::Message,
        in_plugins: Vec<<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::InputPlugin>,
        state_v: &<Self as CoreState<PP>>::StateVerifier,
    ) -> Result<(<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::OutputVerifierPlugin, <Self as CoreState<PP>>::StateVerifier), &'static str> {
        let (pres_proof, aux_plugins) = pres;
        if in_plugins.len() != aux_plugins.len() {
            return Err("verify: in_plugins and aux_plugins (from pres) must have the same length");
        }
        if in_plugins.len() != state_v.len() {
            return Err("verify: in_plugins and state_v must have the same length");
        }
        let n = in_plugins.len();

        let mut check_plugins: Vec<ParametricPredicate> = Vec::with_capacity(n);
        for i in 0..n {
            check_plugins.push(
                $P1::derive_presentation_check(coerce_in_plugin_1(&in_plugins[i]), &aux_plugins[i])
                    .map_err(|_| "verify: derive_presentation_check failed")?,
            );
        }

        let bbs_first_clause_index: usize = check_plugins
            .iter()
            .map(|p| p.conjunction().clauses().len())
            .sum();

        let mut final_presentation_predicate =
            ParametricPredicate::configure(ParametricConjunction::default());
        for p in &check_plugins {
            final_presentation_predicate.append_conjuncts_from(p.clone());
        }
        final_presentation_predicate.append_conjuncts_from(pres_proof.bbs_parametric.clone());

        for i in 0..n {
            for (slot, val) in $P1::presentation_parametric_assignments(
                coerce_in_plugin_1(&in_plugins[i]),
                &aux_plugins[i],
            )
            .map_err(|_| "verify: presentation_parametric_assignments failed")?
            {
                final_presentation_predicate
                    .assign(slot, val)
                    .map_err(|_| "verify: presentation placeholder assign failed")?;
            }
        }

        match final_presentation_predicate.eval() {
            Ok(true) => {}
            Ok(false) => return Err("verify: final presentation predicate does not hold"),
            Err(_) => {}
        }

        let aux_hook_opaque_rows: Vec<Vec<u8>> = (0..n)
            .map(|i| $P1::encode_aux_for_presentation_hook(&aux_plugins[i]))
            .collect();
        let presentation_public_inputs = PresentationNizkPublicInputs {
            per_plugin_presentation_checks: check_plugins.clone(),
            bbs_first_clause_index,
            aux_hook_opaque_rows,
        };
        let presentation_witnesses: PresentationNizkWitnessBundle<
            <($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::WitnessPlugin,
        > = PresentationNizkWitnessBundle {
            witness_plugins: vec![],
        };
        let (merged_pred, _) = $P1::presentation_nizk_clause(
            &final_presentation_predicate,
            &presentation_public_inputs,
            &presentation_witnesses,
        )
        .map_err(|_| "verify: presentation NIZK clause rebuild failed")?;

        if !MergedAndNIZK::verify_presentation_unified(
            &merged_pred,
            &pres_proof.merged,
            &pres_proof.bbs_fs_wires,
        )
        .map_err(|_| "verify: presentation NIZK verify failed")?
        {
            return Err("invalid presentation NIZK proof");
        }

        if pres_proof.bbs_issuer_pks.len() != pres_proof.bbs_fs_wires.len() {
            return Err("verify: BBS issuer pk count does not match fs_wire count");
        }
        for (pk, wire) in pres_proof
            .bbs_issuer_pks
            .iter()
            .zip(pres_proof.bbs_fs_wires.iter())
        {
            if !BBSPlus::verify_bbs_pok_pairing_product_points(pk, &wire.abar, &wire.bbar) {
                return Err("verify: BBS+ PoK pairing check failed");
            }
        }

        for wire in pres_proof.bbs_fs_wires.iter() {
            if wire.ph.as_slice() != m.as_slice() {
                return Err("verify: presentation message does not match BBS+ fs wire (ph)");
            }
        }

        // state_v_plugins <- state_v; for p in plugins do: (out_v_p, state_v_p) <- p.verify(m, in_p, aux_p, state_v_p)
        let mut out_v_plugins = Vec::with_capacity(n);
        let mut state_v_plugins = Vec::with_capacity(n);
        for i in 0..n {
            let (out_v_p, state_v_p) =
                $P1::verify(m, coerce_in_plugin_1(&in_plugins[i]), &aux_plugins[i], &state_v[i])?;
            out_v_plugins.push(out_v_p);
            state_v_plugins.push(state_v_p);
        }

        // return (out_v_plugins, state_v_plugins). Core returns single output and full state.
        let out_v_p_p1 = out_v_plugins.into_iter().next().ok_or("verify: no plugins")?;
        let out_v_p = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_output_verifier(out_v_p_p1);
        Ok((out_v_p, state_v_plugins))
    }

    fn proc_user(
        in_plugin: &<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::InputPlugin,
        state_u: &<Self as CoreState<PP>>::StateUser,
    ) -> Result<(<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::OutputUserPlugin, <Self as CoreState<PP>>::StateUser), &'static str> {
        let (out_p, state_u_p) = $P1::proc_user(coerce_in_plugin_1(in_plugin), state_u)?;
        let out_pl = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_output_user(out_p);
        Ok((out_pl, state_u_p))
    }

    fn proc_issuer(
        in_plugin: &<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::InputPlugin,
        state_i: &<Self as CoreState<PP>>::StateIssuer,
    ) -> Result<(<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::OutputIssuerPlugin, <Self as CoreState<PP>>::StateIssuer), &'static str> {
        let (out_p, state_i_p) = $P1::proc_issuer(coerce_in_plugin_1(in_plugin), state_i)?;
        let out_pl = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_output_issuer(out_p);
        Ok((out_pl, state_i_p))
    }

    fn proc_verifier(
        in_plugin: &<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::InputPlugin,
        state_v: &<Self as CoreState<PP>>::StateVerifier,
    ) -> Result<(<($P1,) as PluginList<BbsNIZK<PP, ($P1,)>, PP>>::OutputVerifierPlugin, <Self as CoreState<PP>>::StateVerifier), &'static str> {
        let (out_p, state_v_p) = $P1::proc_verifier(coerce_in_plugin_1(in_plugin), state_v)?;
        let out_pl = <($P1,) as SinglePluginCoerce<BbsNIZK<PP, ($P1,)>, PP, $P1>>::coerce_output_verifier(out_p);
        Ok((out_pl, state_v_p))
    }
        }
    };

}

impl_core_for_plugins!(P1);

/// Builds per-credential plugin-2 [`Plugin::CredentialView`] values for the two-plugin core.
///
/// [`PluginSelDis`] as `P2` uses a 6-tuple view that includes plugin-0 exposed attributes (for
/// selective disclosure). Any other `P2` keeps the legacy 5-tuple layout.
fn two_plugin_cred_views_for_p2<PP, P1, P2>(
    creds: &[(
        <BbsNIZK<PP, (P1, P2)> as CoreBase<PP>>::PublicKey,
        [u8; 32],
        Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::Attribute>,
        [u8; 32],
        Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::PrivPlugin>,
        SigCSignature,
    )],
) -> Result<Vec<<P2 as Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)>>::CredentialView>, &'static str>
where
    PP: PublicParams,
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)> + 'static,
    P1::Attribute: 'static,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2)> + 'static,
{
    use std::any::TypeId;
    use std::any::Any;

    let map_one = |c: &(
        <BbsNIZK<PP, (P1, P2)> as CoreBase<PP>>::PublicKey,
        [u8; 32],
        Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::Attribute>,
        [u8; 32],
        Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::PrivPlugin>,
        SigCSignature,
    )| -> Result<_, &'static str> {
        let priv_pl = c.4.get(1).ok_or("cred: missing plugin1 priv row")?;
        let priv_p = match unsafe { as_two_priv_ref::<PP, P1, P2>(priv_pl) } {
            TwoPriv::_1(p) => p.clone(),
            _ => return Err("cred: plugin1 priv tag mismatch"),
        };
        let attr_p = c
            .2
            .iter()
            .find_map(|a| match unsafe { as_two_attr_ref::<PP, P1, P2>(a) } {
                TwoAttribute::_1(x) => Some(x.clone()),
                _ => None,
            })
            .ok_or("cred: missing plugin1 attrs")?;
        Ok((c.0.clone(), c.1, priv_p, attr_p, ()))
    };

    if TypeId::of::<P2>() == TypeId::of::<PluginSelDis>() {
        type AttrBytes = Vec<u8>;
        let raw: Vec<(_, _, _, _, (), Vec<AttrBytes>)> = creds
            .iter()
            .map(|c| {
                let (pk, c_id, priv_p, attr_p, sig_unit) = map_one(c)?;
                // Exposed attributes of plugin0, as bytes, for selective disclosure.
                // This is only valid when plugin0's Attribute is `Vec<u8>` (e.g. PluginPubAttrIss).
                let mut exposed_plugin0: Vec<Vec<u8>> = Vec::new();
                for a in &c.2 {
                    if let TwoAttribute::_0(x) = unsafe { as_two_attr_ref::<PP, P1, P2>(a) } {
                        let any = x as &dyn Any;
                        let xb = any
                            .downcast_ref::<Vec<u8>>()
                            .ok_or("two_plugin_cred_views_for_p2: Plugin0 Attribute must be Vec<u8> when P2 is PluginSelDis")?
                            .clone();
                        exposed_plugin0.push(xb);
                    }
                }
                Ok((pk, c_id, priv_p, attr_p, sig_unit, exposed_plugin0))
            })
            .collect::<Result<_, _>>()?;
        Ok(unsafe { std::mem::transmute(raw) })
    } else {
        let raw: Vec<(_, _, _, _, ())> = creds.iter().map(map_one).collect::<Result<_, _>>()?;
        Ok(unsafe { std::mem::transmute(raw) })
    }
}

include!("bbs_nizk_core_impl_two.inc");

#[cfg(test)]
mod tests_ctx_nym {
    use super::*;
    use crate::core::{Core, PairingPublicParams};
    use crate::plugin::PluginCtxNym;
    use rand_core::OsRng;

    type Plugins = (PluginCtxNym,);
    type NIZK = BbsNIZK<PairingPublicParams, Plugins>;

    const SECPARAM: u16 = 128;

    /// 1. Setup.
    #[test]
    fn test_setup() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let _ = pp;
    }

    /// 2. Setup + keygen.
    #[test]
    fn test_setup_keygen() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let _ = (pk, sk);
    }

    /// 3. Setup + keygen + gen_req.
    #[test]
    fn test_setup_keygen_gen_req() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, _sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let ctx = b"verifier-ctx".to_vec();
        // For PluginCtxNym: in_plugins[0] = vec![ctx] (one input value), priv_plugins[0] = vec![] (no private data)
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![]];
        let (req, _out_u, st_req, _st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            vec![vec![ctx]],
            vec![vec![]],
            &state_u,
        )
        .expect("gen_req failed");
        let _ = (req, st_req);
    }

    /// 4. Setup + keygen + gen_req + issue.
    #[test]
    fn test_setup_keygen_gen_req_issue() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let ctx = b"verifier-ctx".to_vec();
        // For PluginCtxNym: in_plugins[0] = vec![ctx] (one input value), priv_plugins[0] = vec![] (no private data)
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![]];
        let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            vec![vec![ctx.clone()]],
            vec![vec![]],
            &state_u,
        )
        .expect("gen_req failed");
        let in_plugins = vec![vec![ctx]];
        let state_i = ();
        let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
            &sk,
            &req,
            in_plugins,
            &state_i,
        )
        .expect("issue failed");
        let _ = (precred, st_req, st_user);
    }

    /// 5. Setup + keygen + gen_req + issue + gen_cred.
    #[test]
    fn test_setup_keygen_gen_req_issue_gen_cred() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let ctx = b"verifier-ctx".to_vec();
        // For PluginCtxNym: in_plugins[0] = vec![ctx] (one input value), priv_plugins[0] = vec![] (no private data)
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![]];
        let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            vec![vec![ctx.clone()]],
            vec![vec![]],
            &state_u,
        )
        .expect("gen_req failed");
        let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
            &sk,
            &req,
            vec![vec![ctx]],
            &(),
        )
        .expect("issue failed");
        let (cred, _out_u2, _st_user2) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(
            &precred,
            &st_req,
            &st_user,
        )
        .expect("gen_cred failed");
        let _ = cred;
    }

    /// 6. Setup + keygen + gen_req + issue + gen_cred + present.
    #[test]
    fn test_setup_keygen_gen_req_issue_gen_cred_present() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let ctx = b"verifier-ctx".to_vec();
        // For PluginCtxNym: in_plugins[0] = vec![ctx] (one input value), priv_plugins[0] = vec![] (no private data)
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![]];
        let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            vec![vec![ctx.clone()]],
            vec![vec![]],
            &state_u,
        )
        .expect("gen_req failed");
        let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
            &sk,
            &req,
            vec![vec![ctx.clone()]],
            &(),
        )
        .expect("issue failed");
        let (cred, _out_u2, st_user2) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(
            &precred,
            &st_req,
            &st_user,
        )
        .expect("gen_cred failed");
        let m: Vec<u8> = vec![1u8; 32];
        let (pres, _out_u3, _st_user3) = <NIZK as Core<PairingPublicParams, Plugins>>::present(
            &m,
            vec![cred],
            vec![vec![ctx]],
            vec![vec![]],
            &st_user2,
        )
        .expect("present failed");
        let _ = pres;
    }

    /// 7. Setup + keygen + gen_req + issue + gen_cred + present + verify.
    #[test]
    fn test_setup_keygen_gen_req_issue_gen_cred_present_verify() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let ctx = b"verifier-ctx".to_vec();
        // For PluginCtxNym: in_plugins[0] = vec![ctx] (one input value), priv_plugins[0] = vec![] (no private data)
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![]];
        let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            vec![vec![ctx.clone()]],
            vec![vec![]],
            &state_u,
        )
        .expect("gen_req failed");
        let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
            &sk,
            &req,
            vec![vec![ctx.clone()]],
            &(),
        )
        .expect("issue failed");
        let (cred, _out_u2, st_user2) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(
            &precred,
            &st_req,
            &st_user,
        )
        .expect("gen_cred failed");
        let creds_present = vec![cred.clone()];
        let m: Vec<u8> = vec![1u8; 32];
        let (pres, _out_u3, _st_user3) = <NIZK as Core<PairingPublicParams, Plugins>>::present(
            &m,
            creds_present.clone(),
            vec![vec![ctx.clone()]],
            vec![vec![]],
            &st_user2,
        )
        .expect("present failed");
        let state_v: <NIZK as Core<PairingPublicParams, Plugins>>::StateVerifier = vec![()];
        let (out_v, _st_v) = <NIZK as Core<PairingPublicParams, Plugins>>::verify(
            &pres,
            &m,
            vec![vec![ctx]],
            &state_v,
        )
        .expect("verify failed");
        let _ = (out_v, _st_user3);
    }

    // --- Negative tests: tampering built only from honest Core outputs (two independent flows) ---

    /// Issuer receives a request whose commitment does not match the bundled issuance NIZK.
    #[test]
    fn test_negative_issue_receives_wrong_commitment() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let ctx_a = b"verifier-ctx-a".to_vec();
        let ctx_b = b"verifier-ctx-b".to_vec();
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![]];
        let (req_a, _, _, _) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            vec![vec![ctx_a.clone()]],
            vec![vec![]],
            &state_u,
        )
        .expect("gen_req failed");
        let (req_b, _, _, _) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            vec![vec![ctx_b]],
            vec![vec![]],
            &state_u,
        )
        .expect("gen_req failed");
        let req_bad = (req_b.0, req_a.1.clone(), req_a.2.clone());
        let err = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
            &sk,
            &req_bad,
            vec![vec![ctx_a]],
            &(),
        )
        .expect_err("issue must reject commitment/NIZK mismatch");
        assert_eq!(err, "issuance NIZK verify failed");
    }

    /// User receives precred whose CI does not belong with the presignature (cross two issues).
    #[test]
    fn test_negative_gen_cred_receives_wrong_ci() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let ctx = b"verifier-ctx".to_vec();
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![]];
        let flow = || {
            let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
                &pk,
                vec![],
                vec![vec![ctx.clone()]],
                vec![vec![]],
                &state_u,
            )
            .expect("gen_req failed");
            let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
                &sk,
                &req,
                vec![vec![ctx.clone()]],
                &(),
            )
            .expect("issue failed");
            (precred, st_req, st_user)
        };
        let (precred_a, st_req_a, st_user_a) = flow();
        let (precred_b, _st_req_b, _st_user_b) = flow();
        let precred_bad = (precred_a.0.clone(), precred_b.1);
        let result =
            <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(&precred_bad, &st_req_a, &st_user_a);
        assert!(result.is_err(), "gen_cred must fail when ci does not match presignature");
    }

    /// User receives precred whose presignature does not match CI (cross two issues).
    #[test]
    fn test_negative_gen_cred_receives_wrong_presig() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let ctx = b"verifier-ctx".to_vec();
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![]];
        let flow = || {
            let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
                &pk,
                vec![],
                vec![vec![ctx.clone()]],
                vec![vec![]],
                &state_u,
            )
            .expect("gen_req failed");
            let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
                &sk,
                &req,
                vec![vec![ctx.clone()]],
                &(),
            )
            .expect("issue failed");
            (precred, st_req, st_user)
        };
        let (precred_a, st_req_a, st_user_a) = flow();
        let (precred_b, _st_req_b, _st_user_b) = flow();
        let precred_bad = (precred_b.0, precred_a.1);
        let result =
            <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(&precred_bad, &st_req_a, &st_user_a);
        assert!(result.is_err(), "gen_cred must fail when presignature is swapped");
    }
}

#[cfg(test)]
mod tests_pub_attr_iss {
    use super::*;
    use crate::core::{Core, PairingPublicParams};
    use crate::plugin::PluginPubAttrIss;
    use rand_core::OsRng;

    type Plugins = (PluginPubAttrIss,);
    type NIZK = BbsNIZK<PairingPublicParams, Plugins>;

    const SECPARAM: u16 = 128;

    /// 1. Setup.
    #[test]
    fn test_setup() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let _ = pp;
    }

    /// 2. Setup + keygen.
    #[test]
    fn test_setup_keygen() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let _ = (pk, sk);
    }

    /// 3. Setup + keygen + gen_req.
    #[test]
    fn test_setup_keygen_gen_req() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, _sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        // Two public attributes encoded as bytes: age = "41", country = "ES".
        // in_plugins[0] contains all attributes for the single plugin.
        let age = b"41".to_vec();
        let country = b"ES".to_vec();
        let in_plugins = vec![vec![age, country].into()];
        // priv_plugins[0] is empty (no private data for this plugin).
        let priv_plugins: Vec<Vec<Vec<u8>>> = vec![vec![]];
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![()]];
        let (req, _out_u, st_req, _st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_plugins,
            priv_plugins,
            &state_u,
        )
        .expect("gen_req failed");
        let _ = (req, st_req);
    }

    /// 4. Setup + keygen + gen_req + issue.
    #[test]
    fn test_setup_keygen_gen_req_issue() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let age = b"41".to_vec();
        let country = b"ES".to_vec();
        let in_plugins = vec![vec![age.clone(), country.clone()].into()];
        let priv_plugins: Vec<Vec<Vec<u8>>> = vec![vec![]];
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![()]];
        let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_plugins,
            priv_plugins,
            &state_u,
        )
        .expect("gen_req failed");
        let in_plugins = vec![vec![age, country].into()];
        let state_i = ();
        let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
            &sk,
            &req,
            in_plugins,
            &state_i,
        )
        .expect("issue failed");
        let _ = (precred, st_req, st_user);
    }

    /// 5. Setup + keygen + gen_req + issue + gen_cred.
    #[test]
    fn test_setup_keygen_gen_req_issue_gen_cred() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let age = b"41".to_vec();
        let country = b"ES".to_vec();
        let in_plugins = vec![vec![age.clone(), country.clone()].into()];
        let priv_plugins: Vec<Vec<Vec<u8>>> = vec![vec![]];
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![()]];
        let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_plugins,
            priv_plugins,
            &state_u,
        )
        .expect("gen_req failed");
        let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
            &sk,
            &req,
            vec![vec![age, country].into()],
            &(),
        )
        .expect("issue failed");
        let (cred, _out_u2, _st_user2) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(
            &precred,
            &st_req,
            &st_user,
        )
        .expect("gen_cred failed");
        let _ = cred;
    }

    /// 6. Setup + keygen + gen_req + issue + gen_cred + present.
    #[test]
    fn test_setup_keygen_gen_req_issue_gen_cred_present() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let age = b"41".to_vec();
        let country = b"ES".to_vec();
        let in_plugins = vec![vec![age.clone(), country.clone()].into()];
        let priv_plugins: Vec<Vec<Vec<u8>>> = vec![vec![]];
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![()]];
        let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_plugins,
            priv_plugins,
            &state_u,
        )
        .expect("gen_req failed");
        let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
            &sk,
            &req,
            vec![vec![age.clone(), country.clone()].into()],
            &(),
        )
        .expect("issue failed");
        let (cred, _out_u2, st_user2) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(
            &precred,
            &st_req,
            &st_user,
        )
        .expect("gen_cred failed");
        let m: Vec<u8> = vec![1u8; 32];
        let (pres, _out_u3, _st_user3) = <NIZK as Core<PairingPublicParams, Plugins>>::present(
            &m,
            vec![cred],
            vec![vec![age, country].into()],
            vec![vec![]], // no priv_plugins provided
            &st_user2,
        )
        .expect("present failed");
        let _ = pres;
    }

    /// 7. Setup + keygen + gen_req + issue + gen_cred + present + verify.
    #[test]
    fn test_setup_keygen_gen_req_issue_gen_cred_present_verify() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let age = b"41".to_vec();
        let country = b"ES".to_vec();
        let in_plugins = vec![vec![age.clone(), country.clone()].into()];
        let priv_plugins: Vec<Vec<Vec<u8>>> = vec![vec![]];
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![()]];
        let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_plugins,
            priv_plugins,
            &state_u,
        )
        .expect("gen_req failed");
        let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
            &sk,
            &req,
            vec![vec![age.clone(), country.clone()].into()],
            &(),
        )
        .expect("issue failed");
        let (cred, _out_u2, st_user2) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(
            &precred,
            &st_req,
            &st_user,
        )
        .expect("gen_cred failed");
        let creds_present = vec![cred.clone()];
        let m: Vec<u8> = vec![1u8; 32];
        let (pres, _out_u3, _st_user3) = <NIZK as Core<PairingPublicParams, Plugins>>::present(
            &m,
            creds_present.clone(),
            vec![vec![age.clone(), country.clone()].into()],
            vec![vec![]], // no priv_plugins provided
            &st_user2,
        )
        .expect("present failed");
        let state_v: <NIZK as Core<PairingPublicParams, Plugins>>::StateVerifier = vec![()];
        let (out_v, _st_v) = <NIZK as Core<PairingPublicParams, Plugins>>::verify(
            &pres,
            &m,
            vec![vec![age, country].into()],
            &state_v,
        )
        .expect("verify failed");
        let _ = (out_v, _st_user3);
    }

    // --- Negative tests: tampering built only from honest Core outputs (two independent flows) ---

    /// Issuer receives a request whose commitment does not match the bundled issuance NIZK.
    #[test]
    fn test_negative_issue_receives_wrong_commitment() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let age_a = b"41".to_vec();
        let country_a = b"ES".to_vec();
        let age_b = b"42".to_vec();
        let country_b = b"PT".to_vec();
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![()]];
        let (req_a, _, _, _) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            vec![vec![age_a.clone(), country_a.clone()].into()],
            vec![vec![]],
            &state_u,
        )
        .expect("gen_req failed");
        let (req_b, _, _, _) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            vec![vec![age_b, country_b].into()],
            vec![vec![]],
            &state_u,
        )
        .expect("gen_req failed");
        let req_bad = (req_b.0, req_a.1.clone(), req_a.2.clone());
        let err = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
            &sk,
            &req_bad,
            vec![vec![age_a, country_a].into()],
            &(),
        )
        .expect_err("issue must reject commitment/NIZK mismatch");
        assert_eq!(err, "issuance NIZK verify failed");
    }

    /// User receives precred whose CI does not belong with the presignature (cross two issues).
    #[test]
    fn test_negative_gen_cred_receives_wrong_ci() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let age = b"41".to_vec();
        let country = b"ES".to_vec();
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![()]];
        let flow = || {
            let in_plugins = vec![vec![age.clone(), country.clone()].into()];
            let priv_plugins: Vec<Vec<Vec<u8>>> = vec![vec![]];
            let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
                &pk,
                vec![],
                in_plugins.clone(),
                priv_plugins,
                &state_u,
            )
            .expect("gen_req failed");
            let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
                &sk,
                &req,
                vec![vec![age.clone(), country.clone()].into()],
                &(),
            )
            .expect("issue failed");
            (precred, st_req, st_user)
        };
        let (precred_a, st_req_a, st_user_a) = flow();
        let (precred_b, _st_req_b, _st_user_b) = flow();
        let precred_bad = (precred_a.0.clone(), precred_b.1);
        let result =
            <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(&precred_bad, &st_req_a, &st_user_a);
        assert!(result.is_err(), "gen_cred must fail when ci does not match presignature");
    }

    /// User receives precred whose presignature does not match CI (cross two issues).
    #[test]
    fn test_negative_gen_cred_receives_wrong_presig() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup failed");
        let (pk, sk) = <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen failed");
        let age = b"41".to_vec();
        let country = b"ES".to_vec();
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![vec![()]];
        let flow = || {
            let in_plugins = vec![vec![age.clone(), country.clone()].into()];
            let priv_plugins: Vec<Vec<Vec<u8>>> = vec![vec![]];
            let (req, _out_u, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
                &pk,
                vec![],
                in_plugins.clone(),
                priv_plugins,
                &state_u,
            )
            .expect("gen_req failed");
            let (precred, _out_i, _st_i) = <NIZK as Core<PairingPublicParams, Plugins>>::issue(
                &sk,
                &req,
                vec![vec![age.clone(), country.clone()].into()],
                &(),
            )
            .expect("issue failed");
            (precred, st_req, st_user)
        };
        let (precred_a, st_req_a, st_user_a) = flow();
        let (precred_b, _st_req_b, _st_user_b) = flow();
        let precred_bad = (precred_b.0, precred_a.1);
        let result =
            <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(&precred_bad, &st_req_a, &st_user_a);
        assert!(result.is_err(), "gen_cred must fail when presignature is swapped");
    }
}

#[cfg(test)]
mod tests_pub_attr_sel_dis {
    use super::*;
    use crate::core::{Core, PairingPublicParams};
    use crate::plugin::{PluginPubAttrIss, PluginSelDis, TwoInput, TwoPriv, TwoUserStateRow};
    use rand_core::OsRng;

    type Plugins = (PluginPubAttrIss, PluginSelDis);
    type NIZK = BbsNIZK<PairingPublicParams, Plugins>;

    const SECPARAM: u16 = 128;

    #[test]
    fn test_two_plugin_pub_attr_then_sel_dis_roundtrip() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup");
        let (pk, sk) =
            <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen");

        let age = b"41".to_vec();
        let country = b"ES".to_vec();
        let in_plugins = vec![
            TwoInput::_0(vec![age.clone(), country.clone()].into()),
            TwoInput::_1(vec![(0, 0), (0, 1)]),
        ];
        let priv_plugins = vec![
            TwoPriv::_0(vec![age.clone(), country.clone()]),
            TwoPriv::_1(()),
        ];
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![
            TwoUserStateRow::Plugin0(vec![]),
            TwoUserStateRow::Plugin1(()),
        ];

        let (req, _ou, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_plugins.clone(),
            priv_plugins.clone(),
            &state_u,
        )
        .expect("gen_req");

        let (precred, _oi, _) =
            <NIZK as Core<PairingPublicParams, Plugins>>::issue(&sk, &req, in_plugins.clone(), &())
                .expect("issue");

        let (cred, _, st_u2) =
            <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(&precred, &st_req, &st_user)
                .expect("gen_cred");

        let creds_present = vec![cred.clone()];
        let m: Vec<u8> = vec![1u8; 32];
        let (pres, _, _st_u3) = <NIZK as Core<PairingPublicParams, Plugins>>::present(
            &m,
            creds_present.clone(),
            in_plugins.clone(),
            priv_plugins.clone(),
            &st_u2,
        )
        .expect("present");

        let state_v = vec![TwoUserStateRow::Plugin0(()), TwoUserStateRow::Plugin1(())];
        let _ = <NIZK as Core<PairingPublicParams, Plugins>>::verify(
            &pres,
            &m,
            in_plugins,
            &state_v,
        )
            .expect("verify");
    }

    #[test]
    fn test_two_plugin_sel_dis_across_two_credentials() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup");
        let (pk, sk) =
            <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen");

        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![
            TwoUserStateRow::Plugin0(vec![]),
            TwoUserStateRow::Plugin1(()),
        ];

        // Same public attributes on both credentials so plugin0's single `InputPlugin` row matches
        // every credential in `present` (different credential ids `C` still distinguish the two).
        let issue_one = || {
            let age = b"41".to_vec();
            let country = b"ES".to_vec();
            let in_plugins = vec![
                TwoInput::_0(vec![age.clone(), country.clone()].into()),
                TwoInput::_1(vec![(0, 0), (0, 1)]),
            ];
            let priv_plugins = vec![
                TwoPriv::_0(vec![age, country]),
                TwoPriv::_1(()),
            ];
            let (req, _ou, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
                &pk,
                vec![],
                in_plugins.clone(),
                priv_plugins.clone(),
                &state_u,
            )
            .expect("gen_req");
            let (precred, _oi, _) =
                <NIZK as Core<PairingPublicParams, Plugins>>::issue(&sk, &req, in_plugins.clone(), &())
                    .expect("issue");
            let (cred, _, _st_u2) =
                <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(&precred, &st_req, &st_user)
                    .expect("gen_cred");
            cred
        };

        let cred_a = issue_one();
        let cred_b = issue_one();

        // Disclose first attribute of credential 0 and first attribute of credential 1.
        let in_plugins = vec![
            TwoInput::_0(vec![b"41".to_vec(), b"ES".to_vec()].into()),
            TwoInput::_1(vec![(0, 0), (1, 0)]),
        ];
        let priv_plugins = vec![
            TwoPriv::_0(vec![b"41".to_vec(), b"ES".to_vec()]),
            TwoPriv::_1(()),
        ];
        let st_u2 = vec![
            TwoUserStateRow::Plugin0(vec![]),
            TwoUserStateRow::Plugin1(()),
        ];

        let creds_present = vec![cred_a.clone(), cred_b.clone()];
        let m: Vec<u8> = vec![1u8; 32];
        let (pres, _, _st_u3) = <NIZK as Core<PairingPublicParams, Plugins>>::present(
            &m,
            creds_present.clone(),
            in_plugins.clone(),
            priv_plugins.clone(),
            &st_u2,
        )
        .expect("present");

        let state_v = vec![TwoUserStateRow::Plugin0(()), TwoUserStateRow::Plugin1(())];
        let _ = <NIZK as Core<PairingPublicParams, Plugins>>::verify(
            &pres,
            &m,
            in_plugins,
            &state_v,
        )
            .expect("verify");
    }
}

#[cfg(test)]
mod tests_ctx_nym_pub_attr_iss_two {
    use super::*;
    use crate::core::{Core, PairingPublicParams};
    use crate::plugin::{PluginCtxNym, PluginPubAttrIss, PubAttrIssInputPlugin, TwoInput, TwoPriv, TwoUserStateRow};
    use rand_core::OsRng;

    type Plugins = (PluginCtxNym, PluginPubAttrIss);
    type NIZK = BbsNIZK<PairingPublicParams, Plugins>;

    const SECPARAM: u16 = 128;

    #[test]
    fn test_two_plugin_ctx_nym_then_pub_attr_roundtrip() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup");
        let (pk, sk) =
            <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen");

        let ctx = b"verifier-ctx".to_vec();
        let age = b"41".to_vec();
        let country = b"ES".to_vec();

        let in_plugins = vec![
            TwoInput::_0(vec![ctx.clone()]),
            TwoInput::_1(PubAttrIssInputPlugin::from(vec![age.clone(), country.clone()])),
        ];
        let priv_plugins = vec![
            TwoPriv::_0(vec![]), // let CtxNym pick/store usk_u
            TwoPriv::_1(vec![age.clone(), country.clone()]),
        ];
        let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![
            TwoUserStateRow::Plugin0(vec![]),
            TwoUserStateRow::Plugin1(vec![]),
        ];

        let (req, _ou, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_plugins.clone(),
            priv_plugins.clone(),
            &state_u,
        )
        .expect("gen_req");

        let (precred, _oi, _st_i) =
            <NIZK as Core<PairingPublicParams, Plugins>>::issue(&sk, &req, in_plugins.clone(), &())
                .expect("issue");

        let (cred, _ou2, st_u2) =
            <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(&precred, &st_req, &st_user)
                .expect("gen_cred");

        let m: Vec<u8> = vec![1u8; 32];
        let (pres, _out_u, _st_u3) = <NIZK as Core<PairingPublicParams, Plugins>>::present(
            &m,
            vec![cred.clone()],
            in_plugins.clone(),
            priv_plugins.clone(),
            &st_u2,
        )
        .expect("present");

        let state_v = vec![TwoUserStateRow::Plugin0(()), TwoUserStateRow::Plugin1(())];
        let _ = <NIZK as Core<PairingPublicParams, Plugins>>::verify(
            &pres,
            &m,
            in_plugins,
            &state_v,
        )
        .expect("verify");
    }

    #[test]
    fn test_two_plugin_ctx_nym_then_pub_attr_present_rejects_mismatched_usks_across_two_creds() {
        let pp = <NIZK as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).expect("setup");
        let (pk, sk) =
            <NIZK as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).expect("keygen");

        let ctx = b"verifier-ctx".to_vec();
        let age = b"41".to_vec();
        let country = b"ES".to_vec();

        let issue_one = |usk_bytes: Vec<u8>| {
            let in_plugins = vec![
                TwoInput::_0(vec![ctx.clone()]),
                TwoInput::_1(PubAttrIssInputPlugin::from(vec![age.clone(), country.clone()])),
            ];
            let priv_plugins = vec![
                TwoPriv::_0(vec![usk_bytes]), // force CtxNym usk_u
                TwoPriv::_1(vec![age.clone(), country.clone()]),
            ];
            let state_u: <NIZK as Core<PairingPublicParams, Plugins>>::StateUser = vec![
                TwoUserStateRow::Plugin0(vec![]),
                TwoUserStateRow::Plugin1(vec![]),
            ];
            let (req, _ou, st_req, st_user) = <NIZK as Core<PairingPublicParams, Plugins>>::gen_req(
                &pk,
                vec![],
                in_plugins.clone(),
                priv_plugins.clone(),
                &state_u,
            )
            .expect("gen_req");
            let (precred, _oi, _st_i) =
                <NIZK as Core<PairingPublicParams, Plugins>>::issue(&sk, &req, in_plugins.clone(), &())
                    .expect("issue");
            let (cred, _ou2, _st_u2) =
                <NIZK as Core<PairingPublicParams, Plugins>>::gen_cred(&precred, &st_req, &st_user)
                    .expect("gen_cred");
            (cred, in_plugins, priv_plugins, state_u)
        };

        let (cred_a, in_plugins, priv_plugins, st_u) = issue_one(vec![1u8; 32]);
        let (cred_b, _in_plugins_b, _priv_plugins_b, _st_u_b) = issue_one(vec![2u8; 32]);

        // Sanity: ensure the two credentials really carry different CtxNym `usk` bytes
        // in the plugin-0 PrivPlugin slot.
        let extract_usk0 = |cred: &<NIZK as Core<PairingPublicParams, Plugins>>::Credential| -> Vec<u8> {
            let priv0 = cred
                .4
                .get(0)
                .expect("credential missing plugin0 priv row");
            match unsafe { as_two_priv_ref::<PairingPublicParams, PluginCtxNym, PluginPubAttrIss>(priv0) } {
                TwoPriv::_0(p) => p.first().cloned().expect("CtxNym priv payload empty"),
                _ => panic!("credential plugin0 priv tag mismatch"),
            }
        };
        let usk_a = extract_usk0(&cred_a);
        let usk_b = extract_usk0(&cred_b);
        assert_ne!(usk_a, usk_b, "test setup: expected different usk bytes in the two credentials");

        // Present both credentials together; CtxNym must reject because credentials carry different USKs.
        let m: Vec<u8> = vec![7u8; 32];
        let result = <NIZK as Core<PairingPublicParams, Plugins>>::present(
            &m,
            vec![cred_a, cred_b],
            in_plugins,
            priv_plugins,
            &st_u,
        );
        assert!(result.is_err(), "present must fail when credentials carry different usk_u");
    }
}