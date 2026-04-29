use crate::core::{CoreBase, CoreState, PublicParams};
use crate::predicate::{SlotId, TermValue};

mod plugin_ctx_nym;
mod plugin_pub_attr_iss;
mod plugin_sel_dis;
pub mod plugin_list;

pub use plugin_ctx_nym::{
    ctxnym_pedersen_bases_v1, PluginCtxNym, CtxNymAux, CtxNymWitness, CTXNYM_HASH_DOMAIN_G_V1,
    CTXNYM_HASH_DOMAIN_H_V1,
};
pub use plugin_pub_attr_iss::{
    PluginPubAttrIss, PubAttrIssAux, PubAttrIssInputPlugin, PUB_ATTR_ISS_REQ_X_SLOT_BASE,
    PUB_ATTR_ISS_X_SLOT_BASE, pub_attr_iss_g1_base, pub_attr_iss_req_x_slot, pub_attr_iss_x_slot,
};
pub use plugin_sel_dis::{
    sel_dis_fallback_g1_base, sel_dis_pres_x_slot, PluginSelDis, SelDisAux, SEL_DIS_PRES_X_SLOT_BASE,
};
pub use plugin_list::{
    PluginList, SinglePluginCoerce, TwoPluginCoerce, TwoInput, TwoPriv, TwoAux, TwoOutputUser,
    TwoOutputIssuer, TwoOutputVerifier, TwoStateReq, TwoAttribute, TwoWitness, TwoUserStateRow,
};

/// Declares a dependency that a plugin needs the core to satisfy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginDependency {
    /// This plugin depends on the **exposed** attributes (`Credential.2`) of another plugin.
    ///
    /// - `plugin_index`: index within the plugin tuple (e.g. in `(A, B)` → `A = 0`, `B = 1`)
    ///
    /// Which **credential** in `Core::present`'s `creds` vector is used is chosen per disclosure
    /// entry in the dependent plugin's `InputPlugin` (e.g. `(credential_index, attribute_index)`).
    /// The verifier does not receive credentials: disclosed bytes and bases are carried in presentation
    /// aux instead.
    ExposedAttributes { plugin_index: usize },
}

/// Aux payloads that can be constructed from disclosed attributes coming from dependencies.
///
/// This is used by the compile-time 2-plugin core to feed `PluginSelDis` (and similar consumers)
/// with attributes extracted from other plugins’ credential views.
pub trait AuxFromDisclosedAttrs: Clone {
    fn from_disclosed(disclosed: Vec<Vec<u8>>, g1_bases: Option<Vec<blst::blst_p1>>) -> Self;
    fn disclosed(&self) -> &[Vec<u8>];
    fn g1_bases(&self) -> Option<&[blst::blst_p1]> {
        None
    }
}

/// Minimal trait used by [crate::core::CoreState] so CoreState impl doesn't require [PluginList]/[Plugin] (breaks cycle).
pub trait PluginStateVerifierEntry {
    type StateVerifierEntry: Clone;
}

/// Minimal trait used by [crate::core::CoreState] to customize StateUserEntry per plugin.
pub trait PluginStateUserEntry {
    type StateUserEntry: Clone;
}

/// Plugin trait: requires C: CoreBase + CoreState (not Core) to avoid Core ↔ PluginList cycle.
/// Every Plugin must also implement [PluginStateVerifierEntry] and [PluginStateUserEntry] (so CoreState for BbsNIZK\<PP, (P,)\> can be proved without cycle).
pub trait Plugin<C, PP: PublicParams, Plugins>
where
    C: CoreBase<PP> + CoreState<PP>,
    Self: Sized + PluginStateVerifierEntry + PluginStateUserEntry,
    Self::CredentialId: Default,
    Self::InputPlugin: Clone,
    Self::PrivPlugin: Clone,
    Self::AuxPlugin: Clone,
    Self::OutputUserPlugin: Clone,
    Self::OutputIssuerPlugin: Clone,
    Self::OutputVerifierPlugin: Clone,
    Self::StateReqPlugin: Clone,
    Self::Attribute: Clone,
    Self::WitnessPlugin: Clone,
    <Self as PluginStateVerifierEntry>::StateVerifierEntry: Clone,
{

    type InputPlugin;
    type PrivPlugin;
    type AuxPlugin;
    type OutputUserPlugin;
    type OutputIssuerPlugin;
    type OutputVerifierPlugin;
    type CheckPredicate;
    type WitnessPlugin;
    type Attribute;
    type CredentialId;
    /// Per-plugin state stored in Core::StateRequest.st_req_plugins[i].
    type StateReqPlugin;
    /// Per-plugin verifier state (Core passes state_v[i] for plugin i in verify).
    type StateVerifierEntry: Clone;
    /// This plugin's view of a credential (Core projects and passes Vec<Self::CredentialView> to gen_req/present).
    type CredentialView: Clone;

    /// Declare which dependency inputs this plugin expects the core to provide (if any).
    fn dependencies() -> Vec<PluginDependency> {
        vec![]
    }

    fn derive_req_check(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str>;

    fn derive_presentation_check(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
    ) -> Result<Self::CheckPredicate, &'static str>;

    /// Optional `(slot, value)` pairs the multi-plugin core [`assign`](crate::predicate::ParametricPredicate::assign)s
    /// into the merged presentation [`ParametricPredicate`](crate::predicate::ParametricPredicate) before
    /// NIZK compilation. Default: none.
    fn presentation_parametric_assignments(
        _in_plugin: &Self::InputPlugin,
        _aux_plugin: &Self::AuxPlugin,
    ) -> Result<Vec<(SlotId, TermValue)>, &'static str> {
        Ok(vec![])
    }

    /// Converts this plugin’s private payload ([`Self::PrivPlugin`], a vector of raw attribute blobs)
    /// into the credential’s shareable attributes ([`Self::Attribute`] per entry).
    fn derive_attributes(
        priv_plugin: &Self::PrivPlugin,
    ) -> Result<Vec<Self::Attribute>, &'static str>;

    /// state_user is only this plugin's state entry (Core passes state_u[i] for plugin i).
    /// creds is this plugin's view (Core projects from product credential when multiple plugins).
    fn gen_req(
        creds: Vec<Self::CredentialView>,
        issuer_pk: &C::PublicKey,
        attr_dependencies: Vec<Self::Attribute>,
        in_plugin: &Self::InputPlugin,
        priv_plugin: &Self::PrivPlugin,
        state_user: &C::StateUserEntry,
    ) -> Result<(
        Self::PrivPlugin, // data
        Self::AuxPlugin, // aux_data
        Self::WitnessPlugin, // wit_plugin
        Vec<Self::OutputUserPlugin>, // output_plugin
        Self::StateReqPlugin, // state_req_plugin: per-plugin state stored in Core state_req.st_req_plugins[i]
        C::StateUserEntry, // state_user (this plugin's updated state only)
    ), &'static str>;

    fn issue(
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
        states_i: Vec<C::StateIssuer>
    ) -> Result<(
        Vec<Self::OutputIssuerPlugin>, 
        Vec<C::StateIssuer>
    ), &'static str>;

    /// Called per plugin with that plugin's state_req_plugin (st_req_plugins[i]) and state_user_entry (state_u[i]).
    fn gen_cred(
        cred_id: &Self::CredentialId,
        state_req_plugin: &Self::StateReqPlugin,
        state_user_entry: &C::StateUserEntry,
    ) -> Result<(
        Self::OutputUserPlugin,
        C::StateUserEntry,
    ), &'static str>;

    /// Receives (m, creds, in_p, priv_p, state_u_p). creds is this plugin's view (Core projects when multiple plugins).
    fn present(
        m: &C::Message,
        creds: Vec<Self::CredentialView>,
        in_plugin: &Self::InputPlugin,
        priv_plugin: &Self::PrivPlugin,
        state_user_entry: &C::StateUserEntry,
    ) -> Result<(
        Self::AuxPlugin,
        Self::WitnessPlugin,
        Self::OutputUserPlugin,
        C::StateUserEntry,
    ), &'static str>;
    
    /// Called per plugin with that plugin's state_v_entry (state_v[i]).
    fn verify(
        m: &C::Message,
        in_plugin: &Self::InputPlugin,
        aux_plugin: &Self::AuxPlugin,
        state_v_entry: &C::StateVerifierEntry,
    ) -> Result<(
        Self::OutputVerifierPlugin,
        C::StateVerifierEntry,
    ), &'static str>;
    
    /// Process with user state; returns plugin output and updated user state.
    fn proc_user(
        in_plugin: &Self::InputPlugin,
        state_u: &C::StateUser,
    ) -> Result<(Self::OutputUserPlugin, C::StateUser), &'static str>;

    /// Process with issuer state; returns plugin output and updated issuer state.
    fn proc_issuer(
        in_plugin: &Self::InputPlugin,
        state_i: &C::StateIssuer,
    ) -> Result<(Self::OutputIssuerPlugin, C::StateIssuer), &'static str>;

    /// Process with verifier state; returns plugin output and updated verifier state.
    fn proc_verifier(
        in_plugin: &Self::InputPlugin,
        state_v: &C::StateVerifier,
    ) -> Result<(Self::OutputVerifierPlugin, C::StateVerifier), &'static str>;
}