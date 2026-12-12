//! Feature state. Each piece owns a slice of state, exposes it as an observable and persists
//! changes through the database [`WalletApp`](crate::app::WalletApp) lends it per call.

pub mod app_mode;
pub mod localization;
pub mod pin;
