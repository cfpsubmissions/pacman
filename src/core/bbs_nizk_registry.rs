//! Runtime plugin lineup for [`super::BbsNIZK`]: fixed-capacity slots, registration order, and
//! lightweight dependency checks.

use crate::core::public_params::PublicParams;
use crate::core::BbsNIZK;
use crate::plugin::{Plugin, PluginCtxNym, PluginPubAttrIss, PluginSelDis};
use std::any::Any;

/// Maximum number of plugins that can be registered on one [`BbsNIZK`] instance (runtime lineup).
pub const MAX_BBS_NIZK_PLUGINS: usize = 5;

/// Known BBS+NIZK plugins for ordering checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum BbsNizkPluginKind {
    CtxNym,
    PubAttrIss,
    SelDis,
}

/// Object-safe trait for plugins stored in [`BbsNIZK`] at runtime (see [`MAX_BBS_NIZK_PLUGINS`]).
pub trait RegisteredPlugin<PP: PublicParams>: Send + Sync {
    fn type_name(&self) -> &'static str;
    fn as_any(&self) -> &dyn Any;
    /// Kind for dependency validation; `None` skips ordering rules for this entry.
    fn registry_kind(&self) -> Option<BbsNizkPluginKind> {
        None
    }
}

macro_rules! impl_registered_bbs_plugin {
    ($Plugin:ty, $kind:expr) => {
        impl<PP: PublicParams> RegisteredPlugin<PP> for $Plugin
        where
            $Plugin: Plugin<BbsNIZK<PP, ($Plugin,)>, PP, ($Plugin,)> + Send + Sync + 'static,
        {
            fn type_name(&self) -> &'static str {
                std::any::type_name::<$Plugin>()
            }
            fn as_any(&self) -> &dyn Any {
                self
            }
            fn registry_kind(&self) -> Option<BbsNizkPluginKind> {
                Some($kind)
            }
        }
    };
}

impl_registered_bbs_plugin!(PluginCtxNym, BbsNizkPluginKind::CtxNym);
impl_registered_bbs_plugin!(PluginPubAttrIss, BbsNizkPluginKind::PubAttrIss);
impl_registered_bbs_plugin!(PluginSelDis, BbsNizkPluginKind::SelDis);

/// Validate cross-plugin ordering rules over the registered lineup.
///
/// Current rule: `SelDis` must come **after** `PubAttrIss` if both are present.
pub fn validate_bbs_nizk_plugin_slot_order(kinds: &[BbsNizkPluginKind]) -> Result<(), &'static str> {
    let mut pub_attr_idx: Option<usize> = None;
    let mut sel_dis_idx: Option<usize> = None;
    for (i, k) in kinds.iter().enumerate() {
        match k {
            BbsNizkPluginKind::PubAttrIss => pub_attr_idx = Some(i),
            BbsNizkPluginKind::SelDis => sel_dis_idx = Some(i),
            _ => {}
        }
    }
    if let (Some(p), Some(s)) = (pub_attr_idx, sel_dis_idx) {
        if s <= p {
            return Err("BbsNIZK: PluginSelDis must be registered after PluginPubAttrIss");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::PairingPublicParams;
    use crate::plugin::{PluginCtxNym, PluginPubAttrIss, PluginSelDis};

    #[test]
    fn register_plugin_enforces_max_slots() {
        let mut core = BbsNIZK::<PairingPublicParams, ()>::new();
        for _ in 0..MAX_BBS_NIZK_PLUGINS {
            core.register_plugin(PluginCtxNym).unwrap();
        }
        assert!(core.register_plugin(PluginCtxNym).is_err());
        assert_eq!(core.registered_plugin_count(), MAX_BBS_NIZK_PLUGINS);
    }

    #[test]
    fn validate_dependency_accepts_pub_attr_before_sel_dis() {
        let mut core = BbsNIZK::<PairingPublicParams, ()>::new();
        core.register_plugin(PluginPubAttrIss).unwrap();
        core.register_plugin(PluginSelDis).unwrap();
        core.validate_dependency_order().unwrap();
    }

    #[test]
    fn clear_registered_plugins() {
        let mut core = BbsNIZK::<PairingPublicParams, ()>::new();
        core.register_plugin(PluginCtxNym).unwrap();
        core.clear_registered_plugins();
        assert_eq!(core.registered_plugin_count(), 0);
    }
}

