//! Core business logic of Janus Wallet, independent of Flutter.
//!
//! [`app::WalletApp`] owns the [`storage`] and the feature state under [`managers`], and is the
//! only way to reach them. State is exposed as rx-rust observables so the UI can render
//! reactively.

pub mod app;
pub mod error;
pub mod logger;
pub mod managers;
mod persisted;
pub mod published;
pub mod storage;
