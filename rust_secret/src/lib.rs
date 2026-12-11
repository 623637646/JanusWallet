//! Low-level cryptographic primitives for Janus Wallet.
//!
//! The only public entry point is [`secret_context::SecretContext`], which
//! wraps an X25519 key pair whose private key is encrypted under a key derived
//! from the user's PIN and a device-bound secret, all sealed under a key
//! derived from the device secret alone.
//!
//! Layering (bottom → top):
//! - `random` — the OS CSPRNG.
//! - `pin_key` — Argon2id PIN → key derivation.
//! - `symmetric` — AES-256-GCM.
//! - `asymmetric` — X25519 ECDH + HKDF + AES-256-GCM (ECIES-style).
//! - [`secret_context`] — the persisted, PIN-protected key container, sealed
//!   under the device secret.
//!
//! ```
//! use rust_secret::secret_context::SecretContext;
//!
//! let device_secret = &SecretContext::generate_device_secret();
//! let ctx = SecretContext::new(b"123456", device_secret);
//! let ciphertext = ctx.encrypt(device_secret, b"hello").unwrap();
//! assert_eq!(ctx.decrypt(b"123456", device_secret, &ciphertext).unwrap().as_slice(), b"hello");
//! ```

#![forbid(unsafe_code)]

pub(crate) mod asymmetric;
pub(crate) mod pin_key;
pub(crate) mod random;
pub mod secret_context;
pub(crate) mod symmetric;

// HKDF's HMAC keeps its key in two SHA-256 states, which only sha2's `zeroize` feature wipes on
// drop (see Cargo.toml). This fails to compile if the feature is ever dropped.
const _: () = {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    let _ = assert_zeroize_on_drop::<sha2::Sha256>;
};
