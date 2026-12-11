//! Feature managers. Each one owns a slice of state, exposes it as an observable and persists
//! mutations through the [`crate::storage`] that [`crate::app::WalletApp`] lends it per call:
//! managers hold no handle to the database or to secure storage of their own.

pub mod app_mode;
pub mod localization;
pub mod pin;
