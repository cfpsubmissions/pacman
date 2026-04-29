/// Core types and parameters shared across the library.
/// 
/// This module contains public parameters and other shared types
/// used by multiple modules in the pacman library.

pub mod public_params;
pub mod sigc;
pub mod nizk;
pub mod bbs_nizk_registry;
pub mod core_bbs_nizk;

pub use public_params::{PublicParams, PairingPublicParams};
pub use bbs_nizk_registry::{
    validate_bbs_nizk_plugin_slot_order, BbsNizkPluginKind, RegisteredPlugin, MAX_BBS_NIZK_PLUGINS,
};
pub use core_bbs_nizk::{
    BbsNIZK, BbsNizkIssuanceHooks, GenReqStateRequest, IssuanceNizkPublicInputs, Rpres,
    RpresPresentationProof,
};

use rand_core::{RngCore, CryptoRng};

/// Minimal core types (no plugin list). Used to break circular deps and for Plugin::CredentialView.
pub trait CoreBase<PP: PublicParams> {
    type PublicKey;
    type SecretKey;
    type Signature;
    type Message;
}

/// Per-plugin state types so [Plugin] can depend on CoreBase + CoreState instead of [Core], breaking Core ↔ PluginList recursion.
pub trait CoreState<PP: PublicParams> {
    type StateUserEntry;
    type StateIssuer;
    type StateVerifierEntry;
    type StateUser;
    type StateVerifier;
}

/// Core trait: generic over public params and a *list* of plugins (e.g. `(CtxNym,)` or `(CtxNym, PubAttrIss)`).
/// PublicKey, SecretKey, Signature, Message come from [CoreBase].
pub trait Core<PP: PublicParams, Plugins> 
where
    Plugins: crate::plugin::PluginList<Self, PP>,
    Self: Sized + CoreBase<PP> + CoreState<PP>,
{
    type SecParam;
    type Request;
    type PreCredential;
    type Credential;
    type Presentation;
    type StateRequest;
    /// Aggregate user state: one entry per plugin (index i = state for plugin i).
    type StateUser;
    /// One plugin's user state (entry at index i in StateUser).
    type StateUserEntry;
    type StateIssuer;
    /// One plugin's verifier state (entry at index i in StateVerifier).
    type StateVerifierEntry;
    type StateVerifier;

    fn setup(
        secparam: &Self::SecParam,
    ) -> Result<PP, &'static str>;

    fn keygen<R: RngCore + CryptoRng>(
        rng: &mut R,
        pp: &PP
    ) -> Result<(<Self as CoreBase<PP>>::PublicKey, <Self as CoreBase<PP>>::SecretKey), &'static str>;

    fn gen_req(
        pk: &<Self as CoreBase<PP>>::PublicKey, 
        creds: Vec<Self::Credential>,
        in_plugins: Vec<Plugins::InputPlugin>,
        priv_plugins: Vec<Plugins::PrivPlugin>,
        state_u: &<Self as CoreState<PP>>::StateUser
    ) -> Result<(
        Self::Request, 
        Plugins::OutputUserPlugin,
        Self::StateRequest,
        <Self as CoreState<PP>>::StateUser
    ), 
    &'static str>;

    fn issue(
        sk: &<Self as CoreBase<PP>>::SecretKey,
        req: &Self::Request,
        in_plugins: Vec<Plugins::InputPlugin>,
        state_i: &<Self as CoreState<PP>>::StateIssuer
    ) -> Result<(
        Self::PreCredential, 
        Plugins::OutputIssuerPlugin, 
        <Self as CoreState<PP>>::StateIssuer
    ), 
    &'static str>;

    fn gen_cred(
        pre_cred: &Self::PreCredential,
        state_req: &Self::StateRequest,
        state_u: &<Self as CoreState<PP>>::StateUser
    ) -> Result<(
        Self::Credential, 
        Plugins::OutputUserPlugin, 
        <Self as CoreState<PP>>::StateUser
    ), 
    &'static str>;

    fn present(
        m: &<Self as CoreBase<PP>>::Message,
        creds: Vec<Self::Credential>,
        in_plugins: Vec<Plugins::InputPlugin>,
        priv_plugins: Vec<Plugins::PrivPlugin>,
        state_u: &<Self as CoreState<PP>>::StateUser
    ) -> Result<(
        Self::Presentation, 
        Plugins::OutputUserPlugin, 
        <Self as CoreState<PP>>::StateUser
    ), 
    &'static str>;

    /// Verifies a presentation using only data the verifier is allowed to see: the presentation
    /// object, the message, verifier plugin inputs, and verifier state. Implementations re-derive
    /// presentation checks from [`crate::plugin::Plugin::derive_presentation_check`] using
    /// `in_plugins` and the per-row aux bundled in [`Self::Presentation`](Core::Presentation).
    fn verify(
        pres: &Self::Presentation,
        m: &<Self as CoreBase<PP>>::Message,
        in_plugins: Vec<Plugins::InputPlugin>,
        state_v: &<Self as CoreState<PP>>::StateVerifier
    ) -> Result<(
        Plugins::OutputVerifierPlugin, 
        <Self as CoreState<PP>>::StateVerifier
    ), 
    &'static str>;

    fn proc_user(
        in_plugin: &Plugins::InputPlugin,
        state_u: &<Self as CoreState<PP>>::StateUser,
    ) -> Result<(Plugins::OutputUserPlugin, <Self as CoreState<PP>>::StateUser), &'static str>;

    fn proc_issuer(
        in_plugin: &Plugins::InputPlugin,
        state_i: &<Self as CoreState<PP>>::StateIssuer,
    ) -> Result<(Plugins::OutputIssuerPlugin, <Self as CoreState<PP>>::StateIssuer), &'static str>;

    fn proc_verifier(
        in_plugin: &Plugins::InputPlugin,
        state_v: &<Self as CoreState<PP>>::StateVerifier,
    ) -> Result<(Plugins::OutputVerifierPlugin, <Self as CoreState<PP>>::StateVerifier), &'static str>;

}