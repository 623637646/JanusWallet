use crate::{
    asymmetric::{self, X25519Key},
    pin_key::{Salt, derive_pin_key},
    random::random_bytes,
    symmetric,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Why [`SecretContext::decrypt`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptError {
    /// The PIN does not unlock the private key.
    WrongPin,

    /// The context unlocked, but the ciphertext is malformed, was altered, or was not made for
    /// this context.
    InvalidCiphertext,
}

/// A PIN-protected X25519 key pair that can be persisted as bytes.
///
/// The public key is stored in the clear, so data can be encrypted without the PIN; the private
/// key is encrypted under `Argon2id(pin)`. Nothing here is bound to the device: the caller keeps
/// the stored bytes where only this device can read them (a database encrypted under a
/// [`DatabaseKey`](crate::database_key::DatabaseKey) that only this device holds), since a
/// 6-digit PIN alone cannot stop an offline guess.
///
/// ```
/// use rust_secret::secret_context::SecretContext;
///
/// let ctx = SecretContext::new(b"123456");
///
/// // Persist and restore.
/// let ctx = SecretContext::from_bytes(&ctx.to_bytes()).unwrap();
/// assert!(ctx.verify_pin(b"123456"));
/// assert!(!ctx.verify_pin(b"000000"));
///
/// // Change the PIN; ciphertexts stay valid.
/// let secret = ctx.encrypt(b"seed phrase").unwrap();
/// let ctx = ctx.update_pin(b"123456", b"654321").unwrap();
/// assert_eq!(ctx.decrypt(b"654321", &secret).unwrap().as_slice(), b"seed phrase");
/// ```
///
/// A context never changes: [`update_pin`](Self::update_pin) returns a new one, so the caller
/// replaces the stored context only once the new one exists. `#[must_use]` sits on the type, not
/// only on the functions that return one: a context that comes out of `update_pin` through `?`
/// counts as used for a function-level `#[must_use]`, and would be dropped without a warning.
///
/// Not `Serialize` or `Deserialize`: [`to_bytes`](Self::to_bytes) and
/// [`from_bytes`](Self::from_bytes) are the only way in and out, so the stored form always
/// carries its version and is always the canonical encoding. That form is [`StoredContext`],
/// which spells out each version's fields; the fields here are free to change.
#[must_use]
#[derive(Debug, Clone)]
pub struct SecretContext {
    salt: Salt,
    public_key: X25519Key,
    encrypted_private_key: symmetric::EncryptedData,
}

/// What [`SecretContext::to_bytes`] stores, one variant per format version.
///
/// postcard writes the variant index as a varint, then each field in declaration order,
/// recursively, with no names; a `Vec` is a varint length and its items. So this enum and the
/// field order of every type inside it *are* the stored format: add a new variant for a new
/// format, have [`SecretContext::from_bytes`] turn the old ones into a [`SecretContext`], and
/// never reorder, retype or remove a field or variant once it has shipped.
#[derive(Serialize, Deserialize)]
enum StoredContext {
    V1 {
        salt: Salt,
        public_key: X25519Key,
        encrypted_private_key: symmetric::EncryptedData,
    },
}

/// What [`SecretContext::encrypt`] returns. Only the holder of the PIN can decrypt it, so callers
/// store it locally; the same rules as [`StoredContext`] apply.
#[derive(Serialize, Deserialize)]
enum StoredCiphertext {
    V1(asymmetric::EncryptedData),
}

/// Encodes `value` with postcard.
fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    postcard::to_allocvec(value).expect("encoding byte arrays and vectors into a Vec cannot fail")
}

/// Decodes `bytes` only if they are exactly the encoding of the value they decode to.
///
/// postcard ignores trailing bytes and accepts overlong varints (`0x80 0x00` for 0), so many
/// byte strings decode to the same value. Requiring the canonical encoding leaves each value one
/// valid form, as [`asymmetric`] does for the key it derives. Nothing here is aligned, so the
/// bytes may sit at any offset (a slice out of a larger buffer, say).
fn decode<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let value = postcard::from_bytes(bytes).ok()?;
    (encode(&value) == bytes).then_some(value)
}

impl SecretContext {
    /// Generates a new key pair and locks its private key with `pin`.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    pub fn new(pin: &[u8]) -> Self {
        Self::lock(&StaticSecret::random(), pin)
    }

    /// Locks `private_key` under `pin` with a fresh salt, beside the public key it belongs to.
    ///
    /// The public key is the AES-GCM associated data, which ties the wrapped private key to it:
    /// a public key that does not match, or a wrapped key grafted in from another context, fails
    /// to unlock. Without the tie, the PIN would still verify while [`encrypt`](Self::encrypt),
    /// which takes no PIN, sealed data to a key nobody holds.
    ///
    /// No label goes with it: the key is derived from a salt of this context's own and encrypts
    /// nothing else, so there is nothing to keep it apart from, and the format version is
    /// [`StoredContext`]'s.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    fn lock(private_key: &StaticSecret, pin: &[u8]) -> Self {
        let salt: Salt = *random_bytes();
        let public_key = PublicKey::from(private_key).to_bytes();
        let encrypted_private_key = symmetric::encrypt(
            &derive_pin_key(pin, &salt),
            private_key.as_bytes(),
            &public_key,
        );
        Self {
            salt,
            public_key,
            encrypted_private_key,
        }
    }

    /// Decrypts the private key with `pin`; `None` if the PIN is wrong. `StaticSecret` zeroizes
    /// itself on drop.
    fn unlock_private_key(&self, pin: &[u8]) -> Option<StaticSecret> {
        let unwrapped = symmetric::decrypt(
            &derive_pin_key(pin, &self.salt),
            &self.encrypted_private_key,
            &self.public_key,
        )?;
        // x25519-dalek takes the key by value, so it passes through one unwiped temporary.
        let private_key = X25519Key::try_from(unwrapped.as_slice()).ok()?;
        Some(StaticSecret::from(private_key))
    }

    /// Re-locks the private key under `new_pin` with a fresh salt. The key pair stays, so
    /// ciphertexts made for this context stay valid. `None` if `old_pin` is wrong.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    pub fn update_pin(&self, old_pin: &[u8], new_pin: &[u8]) -> Option<Self> {
        let private_key = self.unlock_private_key(old_pin)?;
        Some(Self::lock(&private_key, new_pin))
    }

    /// `true` if `pin` unlocks the private key.
    #[must_use]
    pub fn verify_pin(&self, pin: &[u8]) -> bool {
        self.unlock_private_key(pin).is_some()
    }

    /// Serializes for persistence. Contains no plaintext secret, but a PIN guess can be checked
    /// against it offline, so it belongs where only this device can read it.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        encode(&StoredContext::V1 {
            salt: self.salt,
            public_key: self.public_key,
            encrypted_private_key: self.encrypted_private_key.clone(),
        })
    }

    /// Inverse of [`to_bytes`](Self::to_bytes); `None` if the bytes are not the canonical
    /// encoding of a known format version.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match decode(bytes)? {
            StoredContext::V1 {
                salt,
                public_key,
                encrypted_private_key,
            } => Some(Self {
                salt,
                public_key,
                encrypted_private_key,
            }),
        }
    }

    /// Encrypts `plaintext` to this context's public key. No PIN needed.
    ///
    /// `None` if the stored public key is a low-order point, which no context this code made
    /// has: only altered stored bytes could hold one. Nothing is encrypted then.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    #[must_use]
    pub fn encrypt(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let encrypted_data = asymmetric::encrypt(&self.public_key, plaintext)?;
        Some(encode(&StoredCiphertext::V1(encrypted_data)))
    }

    /// Decrypts output of [`encrypt`](Self::encrypt). The plaintext is zeroized on drop.
    ///
    /// The context is unlocked before the ciphertext is looked at, so a wrong PIN is reported as
    /// such whatever the ciphertext.
    pub fn decrypt(
        &self,
        pin: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
        let private_key = self.unlock_private_key(pin).ok_or(DecryptError::WrongPin)?;
        let StoredCiphertext::V1(encrypted_data) =
            decode(ciphertext).ok_or(DecryptError::InvalidCiphertext)?;
        asymmetric::decrypt(&private_key, &encrypted_data).ok_or(DecryptError::InvalidCiphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &[u8] = b"123456";
    const NEW_PIN: &[u8] = b"654321";
    const WRONG_PIN: &[u8] = b"111111";

    #[test]
    fn test_secret_context_new() {
        // Two contexts from the same PIN share nothing: salt and key pair are both random.
        let ctx1 = SecretContext::new(PIN);
        let ctx2 = SecretContext::new(PIN);

        assert_ne!(ctx1.salt, ctx2.salt);
        assert_ne!(ctx1.public_key, ctx2.public_key);
        assert_ne!(ctx1.encrypted_private_key, ctx2.encrypted_private_key);
    }

    #[test]
    fn test_secret_context_serialization() {
        let ctx = SecretContext::new(PIN);

        let restored = SecretContext::from_bytes(&ctx.to_bytes()).unwrap();

        assert_eq!(restored.to_bytes(), ctx.to_bytes());
        assert_eq!(restored.public_key, ctx.public_key);
        assert!(restored.verify_pin(PIN));
        let ciphertext = restored.encrypt(b"seed phrase").unwrap();
        assert_eq!(
            restored.decrypt(PIN, &ciphertext).unwrap().as_slice(),
            b"seed phrase"
        );
    }

    #[test]
    fn test_secret_context_from_bytes_invalid() {
        assert!(SecretContext::from_bytes(b"invalid_bytes").is_none());
    }

    #[test]
    fn test_secret_context_parses_bytes_at_any_offset() {
        let ctx = SecretContext::new(PIN);
        let ciphertext = ctx.encrypt(b"seed phrase").unwrap();

        // A slice out of a larger buffer may start anywhere.
        for offset in 0..16 {
            let mut buffer = vec![0u8; offset];
            buffer.extend_from_slice(&ctx.to_bytes());
            let restored = SecretContext::from_bytes(&buffer[offset..])
                .unwrap_or_else(|| panic!("context at offset {offset} did not parse"));

            let mut buffer = vec![0u8; offset];
            buffer.extend_from_slice(&ciphertext);
            let decrypted = restored
                .decrypt(PIN, &buffer[offset..])
                .unwrap_or_else(|_| panic!("ciphertext at offset {offset} did not decrypt"));
            assert_eq!(decrypted.as_slice(), b"seed phrase");
        }
    }

    /// Bytes written by an earlier build, one field per line. If this test fails, a stored format
    /// has changed: existing data would no longer load. Add a new `StoredContext` or
    /// `StoredCiphertext` version instead of editing V1.
    const GOLDEN_CONTEXT: &str = concat!(
        "00",                                                               // V1
        "ce60a4f6a4246943beb7d3e1c770cd1d",                                 // salt
        "852f93f4e7702435eac3752097aee7f89111648bd07139926f3b550d6a922f1a", // public key
        "cb70cea0901e564927015aac",                                         // private key nonce
        "30", // private key ciphertext length (48)
        "91d5f9826079cd256e5e64aed99cea115fe071d21bae1d560c0875ee6c827b74", // private key ciphertext
        "a360066b078b87cde014032c43c6099e",
    );
    const GOLDEN_CIPHERTEXT: &str = concat!(
        "00",                                                               // V1
        "701b2946bca6f414d99fcf736c7bf015f839330e4a73f3f3982a4a191e622d60", // ephemeral public key
        "b3ca3eb016e499c0ec692eb1",                                         // nonce
        "1b",                                                     // ciphertext length (27)
        "39de98c70df30caa5ab599de0e17883743eaba32837e7ac7219061", // ciphertext
    );
    const GOLDEN_PIN: &[u8] = b"123456";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_stored_format_is_stable() {
        let context = hex(GOLDEN_CONTEXT);
        let ctx = SecretContext::from_bytes(&context).expect("golden context did not load");
        assert_eq!(ctx.to_bytes(), context);
        assert!(ctx.verify_pin(GOLDEN_PIN));

        let ciphertext = hex(GOLDEN_CIPHERTEXT);
        let decrypted = ctx
            .decrypt(GOLDEN_PIN, &ciphertext)
            .expect("golden ciphertext did not decrypt");
        assert_eq!(decrypted.as_slice(), b"seed phrase");
    }

    #[test]
    fn test_secret_context_rejects_non_canonical_bytes() {
        let context = hex(GOLDEN_CONTEXT);
        let ciphertext = hex(GOLDEN_CIPHERTEXT);
        let ctx = SecretContext::from_bytes(&context).unwrap();

        // A trailing byte.
        let mut trailing = context.clone();
        trailing.push(0);
        assert!(SecretContext::from_bytes(&trailing).is_none());
        let mut trailing = ciphertext.clone();
        trailing.push(0);
        assert_eq!(
            ctx.decrypt(GOLDEN_PIN, &trailing).unwrap_err(),
            DecryptError::InvalidCiphertext
        );

        // An overlong varint: version 0 written as `0x80 0x00`.
        let overlong = [&[0x80, 0x00], &context[1..]].concat();
        assert!(SecretContext::from_bytes(&overlong).is_none());
        let overlong = [&[0x80, 0x00], &ciphertext[1..]].concat();
        assert_eq!(
            ctx.decrypt(GOLDEN_PIN, &overlong).unwrap_err(),
            DecryptError::InvalidCiphertext
        );

        // A version this build does not know.
        let mut unknown = context.clone();
        unknown[0] = 1;
        assert!(SecretContext::from_bytes(&unknown).is_none());
    }

    #[test]
    fn test_secret_context_encrypt_decrypt() {
        let ctx = SecretContext::new(PIN);
        let plaintext = b"Hello, janus wallet!";

        let ciphertext = ctx.encrypt(plaintext).unwrap();

        let decrypted = ctx.decrypt(PIN, &ciphertext).unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn test_secret_context_decrypt_wrong_pin() {
        let ctx = SecretContext::new(PIN);
        let ciphertext = ctx.encrypt(b"Hello, World!").unwrap();

        assert_eq!(
            ctx.decrypt(WRONG_PIN, &ciphertext).unwrap_err(),
            DecryptError::WrongPin
        );
    }

    #[test]
    fn test_secret_context_decrypt_corrupted_ciphertext() {
        let ctx = SecretContext::new(PIN);
        let mut ciphertext = ctx.encrypt(b"Hello, World!").unwrap();

        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0xff;

        assert_eq!(
            ctx.decrypt(PIN, &ciphertext).unwrap_err(),
            DecryptError::InvalidCiphertext
        );
    }

    #[test]
    fn test_secret_context_decrypt_invalid_format() {
        let ctx = SecretContext::new(PIN);

        assert_eq!(
            ctx.decrypt(PIN, b"not_a_valid_encrypted_data").unwrap_err(),
            DecryptError::InvalidCiphertext
        );
    }

    /// The context is unlocked first, so a wrong PIN is reported as one even when the ciphertext
    /// is no good either: a caller counting wrong PINs cannot be fed a free guess.
    #[test]
    fn test_secret_context_decrypt_reports_a_wrong_pin_before_the_ciphertext() {
        let ctx = SecretContext::new(PIN);

        assert_eq!(
            ctx.decrypt(WRONG_PIN, b"not_a_valid_encrypted_data")
                .unwrap_err(),
            DecryptError::WrongPin
        );
    }

    #[test]
    fn test_secret_context_update_pin() {
        let ctx = SecretContext::new(PIN);
        let ciphertext = ctx.encrypt(b"Hello, janus wallet!").unwrap();

        let updated = ctx.update_pin(PIN, NEW_PIN).unwrap();

        // A fresh salt, the same key pair.
        assert_ne!(ctx.salt, updated.salt);
        assert_eq!(ctx.public_key, updated.public_key);

        assert_eq!(
            updated.decrypt(PIN, &ciphertext).unwrap_err(),
            DecryptError::WrongPin
        );
        assert_eq!(
            updated.decrypt(NEW_PIN, &ciphertext).unwrap().as_slice(),
            b"Hello, janus wallet!"
        );

        // The context it was made from is left as it was.
        assert!(ctx.verify_pin(PIN));
    }

    #[test]
    fn test_secret_context_update_pin_wrong_old_pin() {
        let ctx = SecretContext::new(PIN);

        assert!(ctx.update_pin(WRONG_PIN, NEW_PIN).is_none());
    }

    #[test]
    fn test_secret_context_verify_pin() {
        let ctx = SecretContext::new(PIN);

        assert!(ctx.verify_pin(PIN));
        assert!(!ctx.verify_pin(WRONG_PIN));
    }

    #[test]
    fn test_secret_context_verify_pin_after_update() {
        let ctx = SecretContext::new(PIN).update_pin(PIN, NEW_PIN).unwrap();

        assert!(!ctx.verify_pin(PIN));
        assert!(ctx.verify_pin(NEW_PIN));
    }

    /// A wrapped key from another context, even one under the same PIN, does not unlock
    /// alongside this context's public key.
    #[test]
    fn test_secret_context_rejects_grafted_private_key() {
        let mut grafted = SecretContext::new(PIN);
        let donor = SecretContext::new(PIN);
        grafted.salt = donor.salt;
        grafted.encrypted_private_key = donor.encrypted_private_key;

        assert!(!grafted.verify_pin(PIN));
        let ciphertext = grafted.encrypt(b"seed phrase").unwrap();
        assert!(grafted.decrypt(PIN, &ciphertext).is_err());
    }

    /// A public key swapped for another context's does not unlock: otherwise the PIN would still
    /// verify while `encrypt` sealed data to a key this context cannot open.
    #[test]
    fn test_secret_context_rejects_a_mismatched_public_key() {
        let mut ctx = SecretContext::new(PIN);
        ctx.public_key = SecretContext::new(PIN).public_key;

        assert!(!ctx.verify_pin(PIN));
        assert!(ctx.update_pin(PIN, NEW_PIN).is_none());
    }

    /// A low-order public key, which only altered stored bytes could hold, encrypts nothing.
    #[test]
    fn test_secret_context_encrypt_rejects_a_low_order_public_key() {
        let mut ctx = SecretContext::new(PIN);
        ctx.public_key = [0; 32];

        assert!(ctx.encrypt(b"seed phrase").is_none());
    }

    #[test]
    fn test_secret_context_encrypt_after_update_pin_and_restore() {
        let ctx = SecretContext::new(PIN).update_pin(PIN, NEW_PIN).unwrap();

        let restored = SecretContext::from_bytes(&ctx.to_bytes()).unwrap();
        let ciphertext = restored.encrypt(b"seed phrase").unwrap();
        assert_eq!(
            restored.decrypt(NEW_PIN, &ciphertext).unwrap().as_slice(),
            b"seed phrase"
        );
    }
}
