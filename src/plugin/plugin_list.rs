//! Type-level plugin lists so the Core can be generic over an arbitrary number of plugins.
//!
//! Use tuple types to instantiate: `(CtxNym,)` for one plugin, `(CtxNym, PubAttrIss)` for two, etc.
//! The Core trait is `Core<PP, Plugins>` where `Plugins: PluginList<C, PP>`.

use crate::core::{CoreBase, CoreState, PublicParams};
use crate::plugin::{Plugin, PluginStateVerifierEntry};

// ---------- Product types for two plugins (generic enums) ----------

#[derive(Clone)]
pub enum TwoInput<I1, I2> {
    _0(I1),
    _1(I2),
}

#[derive(Clone)]
pub enum TwoPriv<P1, P2> {
    _0(P1),
    _1(P2),
}

#[derive(Clone)]
pub enum TwoAux<A1, A2> {
    _0(A1),
    _1(A2),
}

/// Per-plugin user output for a two-plugin [`PluginList`] (tuple: plugin 0, plugin 1).
pub type TwoOutputUser<O1, O2> = (O1, O2);

/// Per-plugin issuer output for a two-plugin [`PluginList`].
pub type TwoOutputIssuer<O1, O2> = (O1, O2);

/// Per-plugin verifier output for a two-plugin [`PluginList`].
pub type TwoOutputVerifier<O1, O2> = (O1, O2);

#[derive(Clone)]
pub enum TwoStateReq<S1, S2> {
    _0(S1),
    _1(S2),
}

#[derive(Clone)]
pub enum TwoAttribute<A1, A2> {
    _0(A1),
    _1(A2),
}

#[derive(Clone)]
pub enum TwoWitness<W1, W2> {
    _0(W1),
    _1(W2),
}

/// One row of user (or verifier) state for [`PluginList`] `(P1, P2)` — index `i` matches plugin slot `i`.
#[derive(Clone)]
pub enum TwoUserStateRow<E1, E2> {
    Plugin0(E1),
    Plugin1(E2),
}

/// Help the compiler unify P1::X with <(P1,) as PluginList<C, PP>>::X (same type for single plugin).
pub trait SinglePluginCoerce<C, PP, P1>: PluginList<C, PP>
where
    PP: PublicParams,
    C: CoreBase<PP> + CoreState<PP>,
    P1: Plugin<C, PP, (P1,)>,
{
    fn coerce_output_user(o: P1::OutputUserPlugin) -> Self::OutputUserPlugin;
    fn coerce_output_issuer(o: P1::OutputIssuerPlugin) -> Self::OutputIssuerPlugin;
    fn coerce_output_verifier(o: P1::OutputVerifierPlugin) -> Self::OutputVerifierPlugin;
    fn coerce_vec_priv(v: Vec<P1::PrivPlugin>) -> Vec<Self::PrivPlugin>;
    fn coerce_vec_witness(v: Vec<P1::WitnessPlugin>) -> Vec<Self::WitnessPlugin>;
    fn coerce_vec_attr(v: Vec<P1::Attribute>) -> Vec<Self::Attribute>;
    fn coerce_vec_state_req(v: Vec<P1::StateReqPlugin>) -> Vec<Self::StateReqPlugin>;
    /// Reverse: from PluginList vec to P1 vec (identity for (P1,)).
    fn coerce_vec_priv_from_pl(v: Vec<Self::PrivPlugin>) -> Vec<P1::PrivPlugin>;
    fn coerce_vec_attr_from_pl(v: Vec<Self::Attribute>) -> Vec<P1::Attribute>;
}

/// Coerce product [`PluginList`] types for `(P1, P2)` back to per-plugin values (for two-plugin [`crate::core::BbsNIZK`]).
pub trait TwoPluginCoerce<C, PP, P1, P2>: PluginList<C, PP>
where
    PP: PublicParams,
    C: CoreBase<PP> + CoreState<PP>,
    P1: Plugin<C, PP, (P1, P2)>,
    P2: Plugin<C, PP, (P1, P2)>,
{
    fn coerce_output_user_pair(o1: P1::OutputUserPlugin, o2: P2::OutputUserPlugin) -> Self::OutputUserPlugin;
    fn coerce_output_issuer_pair(o1: P1::OutputIssuerPlugin, o2: P2::OutputIssuerPlugin) -> Self::OutputIssuerPlugin;
    fn coerce_output_verifier_pair(o1: P1::OutputVerifierPlugin, o2: P2::OutputVerifierPlugin)
        -> Self::OutputVerifierPlugin;
    fn coerce_vec_priv_from_rows(v: Vec<TwoPriv<P1::PrivPlugin, P2::PrivPlugin>>) -> (Vec<P1::PrivPlugin>, Vec<P2::PrivPlugin>);
    fn coerce_vec_attr_from_rows(v: Vec<TwoAttribute<P1::Attribute, P2::Attribute>>) -> (Vec<P1::Attribute>, Vec<P2::Attribute>);
}

impl<C, PP, P1, P2> TwoPluginCoerce<C, PP, P1, P2> for (P1, P2)
where
    PP: PublicParams,
    C: CoreBase<PP> + CoreState<PP>,
    P1: Plugin<C, PP, (P1, P2)>,
    P2: Plugin<C, PP, (P1, P2)>,
{
    fn coerce_output_user_pair(o1: P1::OutputUserPlugin, o2: P2::OutputUserPlugin) -> Self::OutputUserPlugin {
        (o1, o2)
    }
    fn coerce_output_issuer_pair(o1: P1::OutputIssuerPlugin, o2: P2::OutputIssuerPlugin) -> Self::OutputIssuerPlugin {
        (o1, o2)
    }
    fn coerce_output_verifier_pair(
        o1: P1::OutputVerifierPlugin,
        o2: P2::OutputVerifierPlugin,
    ) -> Self::OutputVerifierPlugin {
        (o1, o2)
    }
    fn coerce_vec_priv_from_rows(
        v: Vec<TwoPriv<P1::PrivPlugin, P2::PrivPlugin>>,
    ) -> (Vec<P1::PrivPlugin>, Vec<P2::PrivPlugin>) {
        let mut a = Vec::with_capacity(v.len());
        let mut b = Vec::with_capacity(v.len());
        for slot in v {
            match slot {
                TwoPriv::_0(p) => a.push(p),
                TwoPriv::_1(p) => b.push(p),
            }
        }
        (a, b)
    }
    fn coerce_vec_attr_from_rows(
        v: Vec<TwoAttribute<P1::Attribute, P2::Attribute>>,
    ) -> (Vec<P1::Attribute>, Vec<P2::Attribute>) {
        let mut a = Vec::with_capacity(v.len());
        let mut b = Vec::with_capacity(v.len());
        for slot in v {
            match slot {
                TwoAttribute::_0(x) => a.push(x),
                TwoAttribute::_1(x) => b.push(x),
            }
        }
        (a, b)
    }
}

impl<C, PP, P1> SinglePluginCoerce<C, PP, P1> for (P1,)
where
    PP: PublicParams,
    C: CoreBase<PP> + CoreState<PP>,
    P1: Plugin<C, PP, (P1,)>,
{
    fn coerce_output_user(o: P1::OutputUserPlugin) -> Self::OutputUserPlugin {
        o
    }
    fn coerce_output_issuer(o: P1::OutputIssuerPlugin) -> Self::OutputIssuerPlugin {
        o
    }
    fn coerce_output_verifier(o: P1::OutputVerifierPlugin) -> Self::OutputVerifierPlugin {
        o
    }
    fn coerce_vec_priv(v: Vec<P1::PrivPlugin>) -> Vec<Self::PrivPlugin> {
        v
    }
    fn coerce_vec_witness(v: Vec<P1::WitnessPlugin>) -> Vec<Self::WitnessPlugin> {
        v
    }
    fn coerce_vec_attr(v: Vec<P1::Attribute>) -> Vec<Self::Attribute> {
        v
    }
    fn coerce_vec_state_req(v: Vec<P1::StateReqPlugin>) -> Vec<Self::StateReqPlugin> {
        v
    }
    fn coerce_vec_priv_from_pl(v: Vec<Self::PrivPlugin>) -> Vec<P1::PrivPlugin> {
        v
    }
    fn coerce_vec_attr_from_pl(v: Vec<Self::Attribute>) -> Vec<P1::Attribute> {
        v
    }
}

/// Type-level list of plugins. Implemented for `(P1,)` and `(P1, P2)`.
/// Core is generic over `Plugins: PluginList<C, PP>`. No bound on C to avoid circular deps.
pub trait PluginList<C, PP>
where
    PP: PublicParams,
    Self: Sized,
{
    const LEN: usize;

    type InputPlugin: Clone;
    type PrivPlugin: Clone;
    type AuxPlugin: Clone;
    type OutputUserPlugin: Clone;
    type OutputIssuerPlugin: Clone;
    type OutputVerifierPlugin: Clone;
    type StateReqPlugin: Clone;
    type StateVerifierEntry: Clone;
    type Attribute: Clone;
    type WitnessPlugin: Clone;
    type CheckPredicate;
    type CredentialId: Default;
}

/// Single plugin: product types are just that plugin's types.
impl<C, PP, P1> PluginList<C, PP> for (P1,)
where
    PP: PublicParams,
    C: CoreBase<PP> + CoreState<PP>,
    P1: Plugin<C, PP, (P1,)>,
{
    const LEN: usize = 1;

    type InputPlugin = P1::InputPlugin;
    type PrivPlugin = P1::PrivPlugin;
    type AuxPlugin = P1::AuxPlugin;
    type OutputUserPlugin = P1::OutputUserPlugin;
    type OutputIssuerPlugin = P1::OutputIssuerPlugin;
    type OutputVerifierPlugin = P1::OutputVerifierPlugin;
    type StateReqPlugin = P1::StateReqPlugin;
    type StateVerifierEntry = <P1 as PluginStateVerifierEntry>::StateVerifierEntry;
    type Attribute = P1::Attribute;
    type WitnessPlugin = P1::WitnessPlugin;
    type CheckPredicate = P1::CheckPredicate;
    type CredentialId = P1::CredentialId;
}

/// Two plugins: product types are enums with one variant per plugin.
impl<C, PP, P1, P2> PluginList<C, PP> for (P1, P2)
where
    PP: PublicParams,
    C: CoreBase<PP> + CoreState<PP>,
    P1: Plugin<C, PP, (P1, P2)>,
    P2: Plugin<C, PP, (P1, P2)>,
{
    const LEN: usize = 2;

    type InputPlugin = TwoInput<P1::InputPlugin, P2::InputPlugin>;
    type PrivPlugin = TwoPriv<P1::PrivPlugin, P2::PrivPlugin>;
    type AuxPlugin = TwoAux<P1::AuxPlugin, P2::AuxPlugin>;
    type OutputUserPlugin = TwoOutputUser<P1::OutputUserPlugin, P2::OutputUserPlugin>;
    type OutputIssuerPlugin = TwoOutputIssuer<P1::OutputIssuerPlugin, P2::OutputIssuerPlugin>;
    type OutputVerifierPlugin = TwoOutputVerifier<P1::OutputVerifierPlugin, P2::OutputVerifierPlugin>;
    type StateReqPlugin = TwoStateReq<P1::StateReqPlugin, P2::StateReqPlugin>;
    type StateVerifierEntry = (<P1 as PluginStateVerifierEntry>::StateVerifierEntry, <P2 as PluginStateVerifierEntry>::StateVerifierEntry);
    type Attribute = TwoAttribute<P1::Attribute, P2::Attribute>;
    type WitnessPlugin = TwoWitness<P1::WitnessPlugin, P2::WitnessPlugin>;
    type CheckPredicate = (P1::CheckPredicate, P2::CheckPredicate);
    type CredentialId = (P1::CredentialId, P2::CredentialId);
}
