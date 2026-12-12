//! Low-level cryptographic primitives for Janus Wallet.
//!
//! Two public entry points:
//! - [`database_key::DatabaseKey`], the random key the whole database is encrypted under, which
//!   binds it to the device.
//! - [`secret_context::SecretContext`], which wraps an X25519 key pair whose private key is
//!   encrypted under a key derived from the user's PIN.
//!
//! Layering (bottom → top):
//! - `random` — the OS CSPRNG.
//! - [`database_key`] — the random database key.
//! - `pin_key` — Argon2id PIN → key derivation.
//! - `symmetric` — AES-256-GCM.
//! - `asymmetric` — X25519 ECDH + HKDF + AES-256-GCM (ECIES-style).
//! - [`secret_context`] — the persisted, PIN-protected key container.
//!
//! ```
//! use rust_secret::secret_context::SecretContext;
//!
//! let ctx = SecretContext::new(b"123456");
//! let ciphertext = ctx.encrypt(b"hello").unwrap();
//! assert_eq!(ctx.decrypt(b"123456", &ciphertext).unwrap().as_slice(), b"hello");
//! ```

#![forbid(unsafe_code)]

pub(crate) mod asymmetric;
pub mod database_key;
pub(crate) mod pin_key;
pub(crate) mod random;
pub mod secret_context;
pub(crate) mod symmetric;
