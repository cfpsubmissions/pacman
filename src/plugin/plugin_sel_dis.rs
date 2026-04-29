//! Selective disclosure plugin (stub).
//!
//! This plugin is intended to let the holder disclose a chosen subset of attributes at presentation
//! time, while proving knowledge of the remaining ones.
//!
//! This file provides **stubs** for the full [`crate::plugin::Plugin`] trait surface so it compiles
//! and can be wired into `BbsNIZK`. The actual disclosure logic (predicate/witness construction,
//! linkage to BBS message indices, etc.) is TODO.

use crate::core::sigc::BBSPlus;
use crate::core::{BbsNizkIssuanceHooks, CoreBase, CoreState, PublicParams, BbsNIZK};
use crate::helper::unsafe_helpers::{g1_mul_scalar, hash_to_fr, hash_to_g1};
use crate::plugin::{
    AuxFromDisclosedAttrs, Plugin, PluginDependency, PluginPubAttrIss, PluginStateVerifierEntry,
    TwoUserStateRow,
};
use crate::predicate::{
    ConfigurableClause, ConfigurableConjunction, ConfigurablePredicate, OperandKind, ParametricClause,
    ParametricConjunction, ParametricPredicate, ParametricTerm, SlotId, TermOperand, TermValue,
};

/// Plugin for selective disclosure (stub implementation).
pub struct PluginSelDis;

type SelDisCore<PP> = BbsNIZK<PP, (PluginSelDis,)>;
type PubAttrSelCore<PP> = BbsNIZK<PP, (PluginPubAttrIss, PluginSelDis)>;

/// Base [`SlotId`] for presentation-time selective-disclosure atoms `X_{cred,attr}`.
pub const SEL_DIS_PRES_X_SLOT_BASE: u32 = 0x7083_0000;
const SEL_DIS_ATTR_STRIDE: u32 = 4096;

/// Placeholder slot for `X_{credential_index, attribute_index}` in selective-disclosure presentation checks.
#[inline]
pub fn sel_dis_pres_x_slot(cred_idx: usize, attr_idx: usize) -> SlotId {
    let o = (cred_idx as u32)
        .saturating_mul(SEL_DIS_ATTR_STRIDE)
        .saturating_add(attr_idx as u32);
    SlotId(SEL_DIS_PRES_X_SLOT_BASE.wrapping_add(o))
}

pub fn sel_dis_fallback_g1_base(cred_idx: usize, attr_idx: usize) -> blst::blst_p1 {
    let mut dom = b"pacman::plugin_sel_dis::fallback_G".to_vec();
    dom.extend_from_slice(&(cred_idx as u64).to_le_bytes());
    dom.extend_from_slice(&(attr_idx as u64).to_le_bytes());
    hash_to_g1(&dom)
}

/// Presentation aux for selective disclosure: disclosed attribute bytes plus optional per-attribute bases.
#[derive(Clone, Default)]
pub struct SelDisAux {
    pub disclosed: Vec<Vec<u8>>,
    /// If provided, must align with `disclosed` (same length, same order).
    pub g1_bases: Option<Vec<blst::blst_p1>>,
}

impl AuxFromDisclosedAttrs for SelDisAux {
    fn from_disclosed(disclosed: Vec<Vec<u8>>, g1_bases: Option<Vec<blst::blst_p1>>) -> Self {
        Self { disclosed, g1_bases }
    }

    fn disclosed(&self) -> &[Vec<u8>] {
        &self.disclosed
    }

    fn g1_bases(&self) -> Option<&[blst::blst_p1]> {
        self.g1_bases.as_deref()
    }
}

impl PluginStateVerifierEntry for PluginSelDis {
    type StateVerifierEntry = ();
}

impl crate::plugin::PluginStateUserEntry for PluginSelDis {
    type StateUserEntry = ();
}

impl<PP: PublicParams> Plugin<SelDisCore<PP>, PP, (PluginSelDis,)> for PluginSelDis {
    /// Each pair is `(credential_index, attribute_index)` into the depended-on plugin's exposed
    /// attributes (see [`PluginDependency::ExposedAttributes`] on the multi-plugin core path).
    type InputPlugin = Vec<(usize, usize)>;
    /// Private plugin payload (holder-only).
    ///
    /// TODO: Define the hidden attributes / mapping to BBS message slots.
    type PrivPlugin = ();
    /// Auxiliary data included in request/presentation objects.
    ///
    /// TODO: Include disclosed values, commitments, or auxiliary proof data.
    type AuxPlugin = SelDisAux;
    /// Output to the user after each stage.
    type OutputUserPlugin = ();
    /// Output to the issuer after each stage.
    type OutputIssuerPlugin = ();
    /// Output to the verifier after each stage.
    type OutputVerifierPlugin = SelDisAux;
    /// Per-plugin request-time state stored in `Core::StateRequest.st_req_plugins[i]`.
    type StateReqPlugin = ();
    /// Per-plugin verifier entry state.
    type StateVerifierEntry = ();
    /// Predicates produced by this plugin.
    type CheckPredicate = ParametricPredicate;
    /// Witness produced during `present` for presentation-time NIZK compilation.
    type WitnessPlugin = ();
    /// Attributes contributed to the credential.
    type Attribute = ();
    /// Plugin-specific credential id component.
    type CredentialId = ();
    /// This plugin's view of a credential passed in by the core.
    type CredentialView = (
        <SelDisCore<PP> as CoreBase<PP>>::PublicKey,
        [u8; 32],
        Self::PrivPlugin,
        Self::Attribute,
        <SelDisCore<PP> as CoreBase<PP>>::Signature,
    );

    fn derive_req_check(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        // TODO: Add request-time checks (if any).
        Ok(ParametricPredicate::configure(ParametricConjunction::default()))
    }

    fn derive_presentation_check(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        // `in_plugin[k] = (credential_index, attribute_index)` selects one exposed attribute per
        // disclosure row (attribute index is within that credential's exposed list for the depended-on plugin).
        // `aux_plugin.disclosed[k]` is the disclosed byte string for that row.
        //
        // Predicate (per row): `X_{cred,attr} = hash_to_fr(disclosed) · G_k` where `G_k` is supplied
        // in aux when possible (BBS `H` bases). The core assigns each `X_{cred,attr}` placeholder from
        // the same disclosed bytes and bases in presentation aux (holder-chosen disclosure), before
        // evaluating the merged presentation predicate — the verifier never sees the full credential.
        if in_plugin.len() != aux_plugin.disclosed.len() {
            return Err("PluginSelDis: in_plugin and aux_plugin length mismatch");
        }
        if let Some(b) = aux_plugin.g1_bases.as_ref() {
            if b.len() != aux_plugin.disclosed.len() {
                return Err("PluginSelDis: aux g1_bases length mismatch");
            }
        }
        let mut clauses = Vec::with_capacity(in_plugin.len());
        for (k, &(cred_idx, attr_idx)) in in_plugin.iter().enumerate() {
            let x_fr = hash_to_fr(aux_plugin.disclosed[k].as_slice());
            let g_i = aux_plugin
                .g1_bases
                .as_ref()
                .and_then(|v| v.get(k))
                .copied()
                .unwrap_or_else(|| sel_dis_fallback_g1_base(cred_idx, attr_idx));
            let term = ParametricTerm::configure_eq_g1_lincomb(
                TermOperand::placeholder(sel_dis_pres_x_slot(cred_idx, attr_idx), OperandKind::G1),
                vec![(g_i, TermOperand::Value(TermValue::Fr(x_fr)))],
            );
            clauses.push(ParametricClause::configure(vec![term]));
        }
        Ok(ParametricPredicate::configure(ParametricConjunction::configure(
            clauses,
        )))
    }

    fn derive_attributes(_priv_plugin: &Self::PrivPlugin) -> Result<Vec<Self::Attribute>, &'static str> {
        // TODO: Convert holder private data into credential attributes.
        Ok(vec![])
    }

    fn gen_req(
        _creds: Vec<Self::CredentialView>,
        _issuer_pk: &<SelDisCore<PP> as CoreBase<PP>>::PublicKey,
        _attr_dependencies: Vec<Self::Attribute>,
        _in_plugin: &Self::InputPlugin,
        _priv_plugin: &Self::PrivPlugin,
        state_user: &<SelDisCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::PrivPlugin,
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Vec<Self::OutputUserPlugin>,
        Self::StateReqPlugin,
        <SelDisCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        // TODO: Generate request-time aux + witness, possibly sampling secrets.
        Ok((
            (),
            SelDisAux::default(),
            (),
            vec![()],
            (),
            state_user.clone(),
        ))
    }

    fn issue(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
        states_i: Vec<<SelDisCore<PP> as CoreState<PP>>::StateIssuer>,
    ) -> Result<(Vec<Self::OutputIssuerPlugin>, Vec<<SelDisCore<PP> as CoreState<PP>>::StateIssuer>), &'static str> {
        // TODO: Issuer-side processing for this plugin (if any).
        Ok((vec![()], states_i))
    }

    fn gen_cred(
        _cred_id: &Self::CredentialId,
        _state_req_plugin: &Self::StateReqPlugin,
        state_user_entry: &<SelDisCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(Self::OutputUserPlugin, <SelDisCore<PP> as CoreState<PP>>::StateUserEntry), &'static str> {
        // TODO: Finalize credential-time state for this plugin.
        Ok(((), state_user_entry.clone()))
    }

    fn present(
        _m: &<SelDisCore<PP> as CoreBase<PP>>::Message,
        _creds: Vec<Self::CredentialView>,
        in_plugin: &Self::InputPlugin,
        _priv_plugin: &Self::PrivPlugin,
        state_user_entry: &<SelDisCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Self::OutputUserPlugin,
        <SelDisCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        // Single-plugin lineup: no depended-on exposed attributes in `CredentialView`; disclosure
        // aux is only meaningful on the `(PubAttrIss, SelDis)` core path.
        let _ = in_plugin;
        Ok((SelDisAux::default(), (), (), state_user_entry.clone()))
    }

    fn verify(
        _m: &<SelDisCore<PP> as CoreBase<PP>>::Message,
        _in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
        state_v_entry: &<SelDisCore<PP> as CoreState<PP>>::StateVerifierEntry,
    ) -> Result<(Self::OutputVerifierPlugin, <SelDisCore<PP> as CoreState<PP>>::StateVerifierEntry), &'static str> {
        Ok((aux_plugin.clone(), state_v_entry.clone()))
    }

    fn proc_user(
        _in_plugin: &Self::InputPlugin,
        state_u: &<SelDisCore<PP> as CoreState<PP>>::StateUser,
    ) -> Result<(Self::OutputUserPlugin, <SelDisCore<PP> as CoreState<PP>>::StateUser), &'static str> {
        // TODO: User-side processing hook.
        Ok(((), state_u.clone()))
    }

    fn proc_issuer(
        _in_plugin: &Self::InputPlugin,
        state_i: &<SelDisCore<PP> as CoreState<PP>>::StateIssuer,
    ) -> Result<(Self::OutputIssuerPlugin, <SelDisCore<PP> as CoreState<PP>>::StateIssuer), &'static str> {
        // TODO: Issuer-side processing hook.
        Ok(((), state_i.clone()))
    }

    fn proc_verifier(
        _in_plugin: &Self::InputPlugin,
        state_v: &<SelDisCore<PP> as CoreState<PP>>::StateVerifier,
    ) -> Result<(Self::OutputVerifierPlugin, <SelDisCore<PP> as CoreState<PP>>::StateVerifier), &'static str> {
        Ok((SelDisAux::default(), state_v.clone()))
    }
}

// Note: this plugin is intended to consume exposed attributes from dependencies (not from its own
// `PrivPlugin`), so it no longer provides a helper to slice from a locally-owned attribute vector.

impl<PP: PublicParams> BbsNizkIssuanceHooks<PP, (PluginSelDis,)> for PluginSelDis {
    fn bbs_blind_committed_messages_from_priv(
        _priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        Ok(vec![])
    }

    fn bbs_committed_message_slots_for_issue_row(
        _in_plugin: &Self::InputPlugin,
    ) -> Result<usize, &'static str> {
        Ok(0)
    }
}

impl<PP: PublicParams> BbsNizkIssuanceHooks<PP, (PluginPubAttrIss, PluginSelDis)> for PluginSelDis {
    fn bbs_blind_committed_messages_from_priv(
        _priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        Ok(vec![])
    }

    fn bbs_committed_message_slots_for_issue_row(
        _in_plugin: &Self::InputPlugin,
    ) -> Result<usize, &'static str> {
        Ok(0)
    }
}

impl<PP: PublicParams> Plugin<PubAttrSelCore<PP>, PP, (PluginPubAttrIss, PluginSelDis)> for PluginSelDis {
    type InputPlugin = Vec<(usize, usize)>;
    type PrivPlugin = ();
    type AuxPlugin = SelDisAux;
    type OutputUserPlugin = ();
    type OutputIssuerPlugin = ();
    type OutputVerifierPlugin = SelDisAux;
    type StateReqPlugin = ();
    type StateVerifierEntry = ();
    type CheckPredicate = ParametricPredicate;
    type WitnessPlugin = ();
    type Attribute = ();
    type CredentialId = ();
    // Last component: exposed attributes from `PluginPubAttrIss` for this credential (merged order).
    type CredentialView = (
        <PubAttrSelCore<PP> as CoreBase<PP>>::PublicKey,
        [u8; 32],
        Self::PrivPlugin,
        Self::Attribute,
        <PubAttrSelCore<PP> as CoreBase<PP>>::Signature,
        Vec<Vec<u8>>,
    );

    fn dependencies() -> Vec<PluginDependency> {
        vec![PluginDependency::ExposedAttributes {
            plugin_index: 0, // PluginPubAttrIss in (PubAttrIss, SelDis)
        }]
    }

    fn derive_req_check(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        Ok(ParametricPredicate::configure(ParametricConjunction::default()))
    }

    fn derive_presentation_check(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str> {
        <PluginSelDis as Plugin<SelDisCore<PP>, PP, (PluginSelDis,)>>::derive_presentation_check(
            in_plugin, aux_plugin,
        )
    }

    fn presentation_parametric_assignments(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Vec<(SlotId, TermValue)>, &'static str> {
        if in_plugin.is_empty() {
            return Ok(vec![]);
        }
        if in_plugin.len() != aux_plugin.disclosed.len() {
            return Err("PluginSelDis: in_plugin and aux_plugin length mismatch");
        }
        let mut out = Vec::with_capacity(in_plugin.len());
        for (k, &(cred_idx, attr_idx)) in in_plugin.iter().enumerate() {
            let bytes = aux_plugin
                .disclosed
                .get(k)
                .ok_or("PluginSelDis: disclosed row missing")?;
            let x_fr = hash_to_fr(bytes.as_slice());
            let g_i = aux_plugin
                .g1_bases
                .as_ref()
                .and_then(|v| v.get(k))
                .copied()
                .unwrap_or_else(|| sel_dis_fallback_g1_base(cred_idx, attr_idx));
            let x_i = g1_mul_scalar(&g_i, &x_fr);
            out.push((sel_dis_pres_x_slot(cred_idx, attr_idx), TermValue::G1(x_i)));
        }
        Ok(out)
    }

    fn derive_attributes(_priv_plugin: &Self::PrivPlugin) -> Result<Vec<Self::Attribute>, &'static str> {
        Ok(vec![])
    }

    fn gen_req(
        _creds: Vec<Self::CredentialView>,
        _issuer_pk: &<PubAttrSelCore<PP> as CoreBase<PP>>::PublicKey,
        _attr_dependencies: Vec<Self::Attribute>,
        _in_plugin: &Self::InputPlugin,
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
        let st = match state_user {
            TwoUserStateRow::Plugin1(()) => TwoUserStateRow::Plugin1(()),
            TwoUserStateRow::Plugin0(_) => {
                return Err("PluginSelDis: gen_req expects Plugin1 user state row");
            }
        };
        Ok(((), SelDisAux::default(), (), vec![()], (), st))
    }

    fn issue(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
        states_i: Vec<<PubAttrSelCore<PP> as CoreState<PP>>::StateIssuer>,
    ) -> Result<(Vec<Self::OutputIssuerPlugin>, Vec<<PubAttrSelCore<PP> as CoreState<PP>>::StateIssuer>), &'static str> {
        Ok((vec![()], states_i))
    }

    fn gen_cred(
        _cred_id: &Self::CredentialId,
        _state_req_plugin: &Self::StateReqPlugin,
        state_user_entry: &<PubAttrSelCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(Self::OutputUserPlugin, <PubAttrSelCore<PP> as CoreState<PP>>::StateUserEntry), &'static str> {
        let st = match state_user_entry {
            TwoUserStateRow::Plugin1(()) => TwoUserStateRow::Plugin1(()),
            TwoUserStateRow::Plugin0(_) => {
                return Err("PluginSelDis: gen_cred expects Plugin1 user state row");
            }
        };
        Ok(((), st))
    }

    fn present(
        _m: &<PubAttrSelCore<PP> as CoreBase<PP>>::Message,
        creds: Vec<Self::CredentialView>,
        in_plugin: &Self::InputPlugin,
        _priv_plugin: &Self::PrivPlugin,
        state_user_entry: &<PubAttrSelCore<PP> as CoreState<PP>>::StateUserEntry,
    ) -> Result<(
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Self::OutputUserPlugin,
        <PubAttrSelCore<PP> as CoreState<PP>>::StateUserEntry,
    ), &'static str> {
        let st = match state_user_entry {
            TwoUserStateRow::Plugin1(()) => TwoUserStateRow::Plugin1(()),
            TwoUserStateRow::Plugin0(_) => {
                return Err("PluginSelDis: present expects Plugin1 user state row");
            }
        };
        if in_plugin.is_empty() {
            return Ok((SelDisAux::default(), (), (), st));
        }

        let mut disclosed = Vec::with_capacity(in_plugin.len());
        let mut bases_row = Vec::with_capacity(in_plugin.len());
        for &(cred_idx, attr_idx) in in_plugin.iter() {
            let cred = creds
                .get(cred_idx)
                .ok_or("PluginSelDis: credential index out of bounds for presentation")?;
            let exposed = cred.5.as_slice();
            if exposed.is_empty() {
                return Err("PluginSelDis: credential has no exposed attributes from depended-on plugin");
            }
            disclosed.push(
                exposed
                    .get(attr_idx)
                    .cloned()
                    .ok_or("PluginSelDis: disclose attribute index out of bounds")?,
            );
            let pk = &cred.0;
            let (_, h) = BBSPlus::compute_generators(pk.1, pk.2);
            let end = 2usize.saturating_add(exposed.len());
            let g_i = if h.len() >= end {
                *h[2..end]
                    .get(attr_idx)
                    .ok_or("PluginSelDis: H base index out of bounds")?
            } else {
                sel_dis_fallback_g1_base(cred_idx, attr_idx)
            };
            bases_row.push(g_i);
        }
        let aux = SelDisAux::from_disclosed(disclosed, Some(bases_row));
        Ok((aux, (), (), st))
    }

    fn verify(
        _m: &<PubAttrSelCore<PP> as CoreBase<PP>>::Message,
        _in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
        state_v_entry: &<PubAttrSelCore<PP> as CoreState<PP>>::StateVerifierEntry,
    ) -> Result<(
        Self::OutputVerifierPlugin,
        <PubAttrSelCore<PP> as CoreState<PP>>::StateVerifierEntry,
    ), &'static str> {
        let st = match state_v_entry {
            TwoUserStateRow::Plugin1(()) => TwoUserStateRow::Plugin1(()),
            TwoUserStateRow::Plugin0(_) => {
                return Err("PluginSelDis: verify expects Plugin1 verifier state row");
            }
        };
        Ok((aux_plugin.clone(), st))
    }

    fn proc_user(
        _in_plugin: &Self::InputPlugin,
        state_u: &<PubAttrSelCore<PP> as CoreState<PP>>::StateUser,
    ) -> Result<(Self::OutputUserPlugin, <PubAttrSelCore<PP> as CoreState<PP>>::StateUser), &'static str> {
        Ok(((), state_u.clone()))
    }

    fn proc_issuer(
        _in_plugin: &Self::InputPlugin,
        state_i: &<PubAttrSelCore<PP> as CoreState<PP>>::StateIssuer,
    ) -> Result<(Self::OutputIssuerPlugin, <PubAttrSelCore<PP> as CoreState<PP>>::StateIssuer), &'static str> {
        Ok(((), state_i.clone()))
    }

    fn proc_verifier(
        _in_plugin: &Self::InputPlugin,
        state_v: &<PubAttrSelCore<PP> as CoreState<PP>>::StateVerifier,
    ) -> Result<(Self::OutputVerifierPlugin, <PubAttrSelCore<PP> as CoreState<PP>>::StateVerifier), &'static str> {
        Ok((SelDisAux::default(), state_v.clone()))
    }
}

