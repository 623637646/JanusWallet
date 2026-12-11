//! Feature managers. Each one owns a slice of persisted state, exposes it as
//! an observable and persists mutations through [`crate::storage::db::Repository`].

pub mod app_mode;
pub mod localization;
pub mod pin;
