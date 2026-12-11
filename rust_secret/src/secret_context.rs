use crate::{
    asymmetric::{self, X25519Key},
    pin_key::{Salt, derive_pin_key},
    random::random_bytes,
    symmetric::{self, AesKey},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// HKDF `info` the seal key is derived with, so it can never collide with a key the device secret
/// yields for another purpose (it is also Argon2's secret input). Changing it locks out every
/// stored context, so a new scheme gets a new version, not an edit.
const SEAL_KEY_LABEL: &[u8] = b"janus-wallet/secret-context-seal-hkdf-sha256-aes256gcm/v1";

/// Label the private key's AES-GCM associated data starts with; see [`private_key_aad`].
/// Changing it locks out every stored context, so a new scheme gets a new version, not an edit.
const PRIVATE_KEY_AAD_LABEL: &[u8] = b"janus-wallet/x25519-private-key-aes256gcm/v1";

/// Device secret from [`SecretContext::generate_device_secret`].
///
/// Fixed-length by type: HKDF and Argon2 both take it as a key, and a caller cannot hand them a
/// value of any other length.
pub type DeviceSecret = [u8; 32];

/// Why a [`SecretContext`] could not be unlocked.
///
/// Only [`WrongPin`](Self::WrongPin) says anything about the PIN, so it is the only outcome a
/// caller may count as a failed PIN attempt. Counting [`Corrupted`](Self::Corrupted) as well
/// would punish the user for a device secret that went missing or out of step, which no PIN can
/// fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockError {
    /// The device secret opened the seal, so the context is intact and is this device's, but the
    /// PIN does not unlock the private key.
    WrongPin,

    /// The seal does not open: the device secret is not the one the context was sealed with, or
    /// the stored bytes were altered. The PIN was never tried.
    Corrupted,
}

/// Why [`SecretContext::decrypt`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptError {
    /// The context could not be unlocked; see [`UnlockError`].
    Unlock(UnlockError),

    /// The context unlocked, but the ciphertext is malformed, was altered, or was not made for
    /// this context.
    InvalidCiphertext,
}

impl From<UnlockError> for DecryptError {
    fn from(error: UnlockError) -> Self {
        Self::Unlock(error)
    }
}

/// A PIN-protected X25519 key pair, sealed under the device secret, that can be persisted as
/// bytes.
///
/// It has two layers, and each fails in a way of its own:
///
/// - **The seal.** The whole context is encrypted with AES-256-GCM under a key derived from the
///   device secret alone. It opens only under the secret it was sealed with, and only if no
///   stored byte changed. So it authenticates every field at once, and it tells a wrong or
///   altered device secret ([`UnlockError::Corrupted`]) apart from a wrong PIN
///   ([`UnlockError::WrongPin`]) before the PIN is tried at all. Without the device secret, the
///   stored bytes reveal nothing, not even the public key.
/// - **The private key**, inside the seal, encrypted under
///   `Argon2id(pin, secret = device_secret)`.
///
/// A context never changes: [`update_pin`](Self::update_pin) returns a new one, so the caller
/// replaces the stored context only once the new one exists.
///
/// ```
/// use rust_secret::secret_context::{SecretContext, UnlockError};
///
/// // Generated once per PIN, then kept in secure storage.
/// let device_secret = &SecretContext::generate_device_secret();
/// let ctx = SecretContext::new(b"123456", device_secret);
///
/// // Persist and restore.
/// let ctx = SecretContext::from_bytes(&ctx.to_bytes()).unwrap();
/// assert_eq!(ctx.verify_pin(b"123456", device_secret), Ok(()));
/// assert_eq!(ctx.verify_pin(b"000000", device_secret), Err(UnlockError::WrongPin));
///
/// // Another device secret is not a wrong PIN.
/// let other_secret = &SecretContext::generate_device_secret();
/// assert_eq!(ctx.verify_pin(b"123456", other_secret), Err(UnlockError::Corrupted));
///
/// // Change the PIN; ciphertexts stay valid.
/// let secret = ctx.encrypt(device_secret, b"seed phrase").unwrap();
/// let ctx = ctx.update_pin(b"123456", b"654321", device_secret).unwrap();
/// assert_eq!(ctx.decrypt(b"654321", device_secret, &secret).unwrap().as_slice(), b"seed phrase");
/// ```
///
/// `#[must_use]` on the type, not only on the functions that return one: a context that comes
/// out of [`update_pin`](Self::update_pin) through `?` counts as used for a function-level
/// `#[must_use]`, so `ctx.update_pin(..)?;` would otherwise drop the new context without a
/// warning.
#[must_use]
#[derive(Debug, Clone)]
pub struct SecretContext {
    /// Kept as stored, version and all: what a version means (the seal key, the layout inside
    /// the seal) can only be read once the seal is open, so [`open`](Self::open) is where the
    /// version is told apart.
    stored: StoredContext,
}

/// What the seal holds. The field order is part of the stored format; see [`StoredContext`].
#[derive(Serialize, Deserialize)]
struct OpenedContext {
    salt: Salt,
    public_key: X25519Key,
    encrypted_private_key: symmetric::EncryptedData,
}

/// What [`SecretContext::to_bytes`] stores: the sealed [`OpenedContext`], encoded and encrypted
/// under [`seal_key`].
///
/// postcard writes the variant index as a varint, then each field in declaration order,
/// recursively, with no names; a `Vec` is a varint length and its items. So this enum, the
/// field order of every type inside it, and that of [`OpenedContext`] inside the seal *are* the
/// stored format: add a new variant for a new format, and never reorder, retype or remove a
/// field or variant once it has shipped.
#[derive(Serialize, Deserialize, Debug, Clone)]
enum StoredContext {
    V1(symmetric::EncryptedData),
}

/// What [`SecretContext::encrypt`] returns. Only this device can decrypt it (it takes the PIN and
/// the device secret), so callers store it locally; the same rules as [`StoredContext`] apply.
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

/// The AES-256 key of the seal: HKDF-SHA256 over `device_secret`, with [`SEAL_KEY_LABEL`] as
/// `info`, zeroized on drop.
///
/// No AES-GCM associated data goes with it: the label already binds the key to this scheme and
/// version, as it does in [`asymmetric`].
fn seal_key(device_secret: &DeviceSecret) -> Zeroizing<AesKey> {
    let mut key = Zeroizing::new(AesKey::default());
    Hkdf::<Sha256>::new(None, device_secret)
        .expand(SEAL_KEY_LABEL, key.as_mut())
        .expect("32-byte HKDF output length is valid");
    key
}

/// AES-GCM associated data for the encrypted private key: [`PRIVATE_KEY_AAD_LABEL`] `||`
/// `public_key`. It ties the wrapped private key to the public key beside it, so a private key
/// that does not match `public_key` can never be unlocked, even if the two were ever put
/// together wrongly inside a seal.
fn private_key_aad(public_key: &X25519Key) -> Vec<u8> {
    [PRIVATE_KEY_AAD_LABEL, public_key.as_slice()].concat()
}

impl OpenedContext {
    /// Locks `private_key` under `pin` + `device_secret` with a fresh salt, beside the public key
    /// it belongs to.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    fn lock(private_key: &StaticSecret, pin: &[u8], device_secret: &DeviceSecret) -> Self {
        let salt: Salt = *random_bytes();
        let public_key = PublicKey::from(private_key).to_bytes();
        let encrypted_private_key = symmetric::encrypt(
            &derive_pin_key(pin, device_secret, &salt),
            private_key.as_bytes(),
            &private_key_aad(&public_key),
        );
        Self {
            salt,
            public_key,
            encrypted_private_key,
        }
    }

    /// Seals this context under `device_secret`.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    fn seal(&self, device_secret: &DeviceSecret) -> SecretContext {
        SecretContext {
            stored: StoredContext::V1(symmetric::encrypt(
                &seal_key(device_secret),
                &encode(self),
                b"",
            )),
        }
    }

    /// Decrypts the private key with `pin`. `StaticSecret` zeroizes itself on drop.
    ///
    /// The seal has already vouched for every byte here, so a key that does not come out is
    /// down to the PIN.
    fn unlock_private_key(
        &self,
        pin: &[u8],
        device_secret: &DeviceSecret,
    ) -> Result<StaticSecret, UnlockError> {
        let unwrapped = symmetric::decrypt(
            &derive_pin_key(pin, device_secret, &self.salt),
            &self.encrypted_private_key,
            &private_key_aad(&self.public_key),
        )
        .ok_or(UnlockError::WrongPin)?;
        // Only a context this code sealed gets here, and it always wraps exactly a key.
        // x25519-dalek takes the key by value, so it passes through one unwiped temporary.
        let private_key =
            X25519Key::try_from(unwrapped.as_slice()).map_err(|_| UnlockError::Corrupted)?;
        Ok(StaticSecret::from(private_key))
    }
}

impl SecretContext {
    /// Generates a fresh 32-byte device secret from the OS CSPRNG, zeroized on
    /// drop. The caller keeps it in secure storage and passes it to every other
    /// method; it is generated here so all key material comes from one place.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    #[must_use]
    pub fn generate_device_secret() -> Zeroizing<DeviceSecret> {
        random_bytes()
    }

    /// Generates a new key pair, locks it with `pin` + `device_secret` and seals it under
    /// `device_secret`.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    pub fn new(pin: &[u8], device_secret: &DeviceSecret) -> Self {
        OpenedContext::lock(&StaticSecret::random(), pin, device_secret).seal(device_secret)
    }

    /// Opens the seal. [`UnlockError::Corrupted`] if `device_secret` is not the one this context
    /// was sealed with, or the stored bytes were altered.
    fn open(&self, device_secret: &DeviceSecret) -> Result<OpenedContext, UnlockError> {
        match &self.stored {
            StoredContext::V1(sealed) => {
                let plaintext = symmetric::decrypt(&seal_key(device_secret), sealed, b"")
                    .ok_or(UnlockError::Corrupted)?;
                decode(&plaintext).ok_or(UnlockError::Corrupted)
            }
        }
    }

    /// Re-locks the private key under `new_pin` with a fresh salt, and seals the result anew.
    /// The key pair stays, so ciphertexts made for this context stay valid.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    pub fn update_pin(
        &self,
        old_pin: &[u8],
        new_pin: &[u8],
        device_secret: &DeviceSecret,
    ) -> Result<Self, UnlockError> {
        let private_key = self
            .open(device_secret)?
            .unlock_private_key(old_pin, device_secret)?;
        Ok(OpenedContext::lock(&private_key, new_pin, device_secret).seal(device_secret))
    }

    /// `Ok` if `pin` + `device_secret` unlock the private key.
    pub fn verify_pin(&self, pin: &[u8], device_secret: &DeviceSecret) -> Result<(), UnlockError> {
        self.open(device_secret)?
            .unlock_private_key(pin, device_secret)
            .map(drop)
    }

    /// Serializes for persistence. Contains no plaintext secrets, and nothing readable without
    /// the device secret.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        encode(&self.stored)
    }

    /// Inverse of [`to_bytes`](Self::to_bytes); `None` if the bytes are not the canonical
    /// encoding of a known format version.
    ///
    /// Only the framing is checked here: whether the seal opens can only be told with the device
    /// secret, so a context that loads may still turn out [`UnlockError::Corrupted`].
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        decode(bytes).map(|stored| Self { stored })
    }

    /// Encrypts `plaintext` to this context's public key. No PIN needed, but the device secret
    /// is, to open the seal the public key is kept in.
    ///
    /// `None` if the seal does not open, as with [`UnlockError::Corrupted`]: nothing is encrypted
    /// then.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    #[must_use]
    pub fn encrypt(&self, device_secret: &DeviceSecret, plaintext: &[u8]) -> Option<Vec<u8>> {
        let opened = self.open(device_secret).ok()?;
        let encrypted_data = asymmetric::encrypt(&opened.public_key, plaintext)?;
        Some(encode(&StoredCiphertext::V1(encrypted_data)))
    }

    /// Decrypts output of [`encrypt`](Self::encrypt). The plaintext is zeroized on drop.
    ///
    /// The context is unlocked before the ciphertext is looked at, so a wrong PIN is reported as
    /// such whatever the ciphertext.
    pub fn decrypt(
        &self,
        pin: &[u8],
        device_secret: &DeviceSecret,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
        let private_key = self
            .open(device_secret)?
            .unlock_private_key(pin, device_secret)?;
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
    const DEVICE_SECRET: DeviceSecret = [0x11; 32];
    const OTHER_DEVICE_SECRET: DeviceSecret = [0x22; 32];

    #[test]
    fn test_secret_context_new() {
        // Two contexts from the same inputs share nothing: salt, key pair and seal are all random.
        let ctx1 = SecretContext::new(PIN, &DEVICE_SECRET);
        let ctx2 = SecretContext::new(PIN, &DEVICE_SECRET);
        assert_ne!(ctx1.to_bytes(), ctx2.to_bytes());

        let opened1 = ctx1.open(&DEVICE_SECRET).unwrap();
        let opened2 = ctx2.open(&DEVICE_SECRET).unwrap();
        assert_ne!(opened1.salt, opened2.salt);
        assert_ne!(opened1.public_key, opened2.public_key);
        assert_ne!(opened1.encrypted_private_key, opened2.encrypted_private_key);
    }

    #[test]
    fn test_secret_context_serialization() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);
        let public_key = ctx.open(&DEVICE_SECRET).unwrap().public_key;

        let restored = SecretContext::from_bytes(&ctx.to_bytes()).unwrap();

        assert_eq!(restored.to_bytes(), ctx.to_bytes());
        assert_eq!(
            restored.open(&DEVICE_SECRET).unwrap().public_key,
            public_key
        );
        assert_eq!(restored.verify_pin(PIN, &DEVICE_SECRET), Ok(()));
        let ciphertext = restored.encrypt(&DEVICE_SECRET, b"seed phrase").unwrap();
        assert_eq!(
            restored
                .decrypt(PIN, &DEVICE_SECRET, &ciphertext)
                .unwrap()
                .as_slice(),
            b"seed phrase"
        );
    }

    /// The stored bytes give nothing away without the device secret, not even the public key.
    #[test]
    fn test_secret_context_stored_bytes_hide_the_public_key() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);
        let public_key = ctx.open(&DEVICE_SECRET).unwrap().public_key;

        let stored = ctx.to_bytes();
        assert!(!stored.windows(public_key.len()).any(|w| w == public_key));
    }

    #[test]
    fn test_secret_context_from_bytes_invalid() {
        assert!(SecretContext::from_bytes(b"invalid_bytes").is_none());
    }

    #[test]
    fn test_secret_context_parses_bytes_at_any_offset() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);
        let ciphertext = ctx.encrypt(&DEVICE_SECRET, b"seed phrase").unwrap();

        // A slice out of a larger buffer may start anywhere.
        for offset in 0..16 {
            let mut buffer = vec![0u8; offset];
            buffer.extend_from_slice(&ctx.to_bytes());
            let restored = SecretContext::from_bytes(&buffer[offset..])
                .unwrap_or_else(|| panic!("context at offset {offset} did not parse"));

            let mut buffer = vec![0u8; offset];
            buffer.extend_from_slice(&ciphertext);
            let decrypted = restored
                .decrypt(PIN, &DEVICE_SECRET, &buffer[offset..])
                .unwrap_or_else(|_| panic!("ciphertext at offset {offset} did not decrypt"));
            assert_eq!(decrypted.as_slice(), b"seed phrase");
        }
    }

    /// Bytes written by an earlier build, one field per line. If this test fails, a stored format
    /// has changed: existing data would no longer load. Add a new `StoredContext` or
    /// `StoredCiphertext` version instead of editing V1.
    const GOLDEN_CONTEXT: &str = concat!(
        "00",                                                               // V1
        "45c5fe1a2f7f1c443aaeb99b",                                         // seal nonce
        "7d", // seal ciphertext length (125)
        "f5d1c0aea691452e45c266bd7b68e70af46e9b8b1105ce5747016d5938145fb5", // seal ciphertext
        "dd4d13cfcfda533a08f90901311d51a22042069bd99a35799e1033cb2ec6d181",
        "78877b31482bb843427ed473344684beada822b96c663675c556e00ceb549084",
        "2e5228f85209b2b7ddda10252fb944005bb38e713459fcf705f2f27fb5",
    );
    const GOLDEN_CIPHERTEXT: &str = concat!(
        "00",                                                               // V1
        "c789868cb5259d924ab4202feb1a86bb974cda0c4891f274dfda46771d0ced52", // ephemeral public key
        "5b43ba53bbeca3201b52f438",                                         // nonce
        "1b",                                                     // ciphertext length (27)
        "aa33956abfff9749c198270f8f259d88110130bcd8b31549dc27a6", // ciphertext
    );
    const GOLDEN_PIN: &[u8] = b"123456";
    const GOLDEN_DEVICE_SECRET: &DeviceSecret = b"golden-device-secret-32-bytes!!!";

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
        assert_eq!(ctx.verify_pin(GOLDEN_PIN, GOLDEN_DEVICE_SECRET), Ok(()));

        let ciphertext = hex(GOLDEN_CIPHERTEXT);
        let decrypted = ctx
            .decrypt(GOLDEN_PIN, GOLDEN_DEVICE_SECRET, &ciphertext)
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
            ctx.decrypt(GOLDEN_PIN, GOLDEN_DEVICE_SECRET, &trailing)
                .unwrap_err(),
            DecryptError::InvalidCiphertext
        );

        // An overlong varint: version 0 written as `0x80 0x00`.
        let overlong = [&[0x80, 0x00], &context[1..]].concat();
        assert!(SecretContext::from_bytes(&overlong).is_none());
        let overlong = [&[0x80, 0x00], &ciphertext[1..]].concat();
        assert_eq!(
            ctx.decrypt(GOLDEN_PIN, GOLDEN_DEVICE_SECRET, &overlong)
                .unwrap_err(),
            DecryptError::InvalidCiphertext
        );

        // A version this build does not know.
        let mut unknown = context.clone();
        unknown[0] = 1;
        assert!(SecretContext::from_bytes(&unknown).is_none());
    }

    #[test]
    fn test_secret_context_encrypt_decrypt() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);
        let plaintext = b"Hello, janus wallet!";

        let ciphertext = ctx.encrypt(&DEVICE_SECRET, plaintext).unwrap();

        let decrypted = ctx.decrypt(PIN, &DEVICE_SECRET, &ciphertext).unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn test_secret_context_decrypt_wrong_pin() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);
        let ciphertext = ctx.encrypt(&DEVICE_SECRET, b"Hello, World!").unwrap();

        assert_eq!(
            ctx.decrypt(WRONG_PIN, &DEVICE_SECRET, &ciphertext)
                .unwrap_err(),
            DecryptError::Unlock(UnlockError::WrongPin)
        );
    }

    #[test]
    fn test_secret_context_decrypt_wrong_device_secret() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);
        let ciphertext = ctx.encrypt(&DEVICE_SECRET, b"Hello, World!").unwrap();

        assert_eq!(
            ctx.decrypt(PIN, &OTHER_DEVICE_SECRET, &ciphertext)
                .unwrap_err(),
            DecryptError::Unlock(UnlockError::Corrupted)
        );
    }

    #[test]
    fn test_secret_context_decrypt_corrupted_ciphertext() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);
        let mut ciphertext = ctx.encrypt(&DEVICE_SECRET, b"Hello, World!").unwrap();

        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0xff;

        assert_eq!(
            ctx.decrypt(PIN, &DEVICE_SECRET, &ciphertext).unwrap_err(),
            DecryptError::InvalidCiphertext
        );
    }

    #[test]
    fn test_secret_context_decrypt_invalid_format() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);

        assert_eq!(
            ctx.decrypt(PIN, &DEVICE_SECRET, b"not_a_valid_encrypted_data")
                .unwrap_err(),
            DecryptError::InvalidCiphertext
        );
    }

    /// The context is unlocked first, so a wrong PIN is reported as one even when the ciphertext
    /// is no good either: a caller counting wrong PINs cannot be fed a free guess.
    #[test]
    fn test_secret_context_decrypt_reports_a_wrong_pin_before_the_ciphertext() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);

        assert_eq!(
            ctx.decrypt(WRONG_PIN, &DEVICE_SECRET, b"not_a_valid_encrypted_data")
                .unwrap_err(),
            DecryptError::Unlock(UnlockError::WrongPin)
        );
    }

    #[test]
    fn test_secret_context_update_pin() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);
        let ciphertext = ctx
            .encrypt(&DEVICE_SECRET, b"Hello, janus wallet!")
            .unwrap();
        let old = ctx.open(&DEVICE_SECRET).unwrap();

        let updated = ctx.update_pin(PIN, NEW_PIN, &DEVICE_SECRET).unwrap();
        let new = updated.open(&DEVICE_SECRET).unwrap();

        // A fresh salt, the same key pair.
        assert_ne!(old.salt, new.salt);
        assert_eq!(old.public_key, new.public_key);

        assert_eq!(
            updated
                .decrypt(PIN, &DEVICE_SECRET, &ciphertext)
                .unwrap_err(),
            DecryptError::Unlock(UnlockError::WrongPin)
        );
        assert_eq!(
            updated
                .decrypt(NEW_PIN, &DEVICE_SECRET, &ciphertext)
                .unwrap()
                .as_slice(),
            b"Hello, janus wallet!"
        );

        // The context it was made from is left as it was.
        assert_eq!(ctx.verify_pin(PIN, &DEVICE_SECRET), Ok(()));
    }

    #[test]
    fn test_secret_context_update_pin_wrong_old_pin() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);

        assert_eq!(
            ctx.update_pin(WRONG_PIN, NEW_PIN, &DEVICE_SECRET)
                .unwrap_err(),
            UnlockError::WrongPin
        );
    }

    #[test]
    fn test_secret_context_update_pin_wrong_device_secret() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);

        assert_eq!(
            ctx.update_pin(PIN, NEW_PIN, &OTHER_DEVICE_SECRET)
                .unwrap_err(),
            UnlockError::Corrupted
        );
    }

    #[test]
    fn test_secret_context_verify_pin() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);

        assert_eq!(ctx.verify_pin(PIN, &DEVICE_SECRET), Ok(()));
        assert_eq!(
            ctx.verify_pin(WRONG_PIN, &DEVICE_SECRET),
            Err(UnlockError::WrongPin)
        );
        // Another device secret is not a wrong PIN, whatever the PIN.
        assert_eq!(
            ctx.verify_pin(PIN, &OTHER_DEVICE_SECRET),
            Err(UnlockError::Corrupted)
        );
        assert_eq!(
            ctx.verify_pin(WRONG_PIN, &OTHER_DEVICE_SECRET),
            Err(UnlockError::Corrupted)
        );
    }

    #[test]
    fn test_secret_context_verify_pin_after_update() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);

        let ctx = ctx.update_pin(PIN, NEW_PIN, &DEVICE_SECRET).unwrap();

        assert_eq!(
            ctx.verify_pin(PIN, &DEVICE_SECRET),
            Err(UnlockError::WrongPin)
        );
        assert_eq!(ctx.verify_pin(NEW_PIN, &DEVICE_SECRET), Ok(()));
    }

    /// Any altered byte of the seal, nonce or ciphertext, is caught before the PIN is tried:
    /// reported as corrupted, never as a wrong PIN.
    #[test]
    fn test_secret_context_rejects_a_tampered_seal() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);
        let stored = ctx.to_bytes();

        // Every byte after the version.
        for index in 1..stored.len() {
            let mut tampered = stored.clone();
            tampered[index] ^= 1;
            // A flip in the length prefix may leave bytes that no longer parse at all.
            let Some(tampered) = SecretContext::from_bytes(&tampered) else {
                continue;
            };
            assert_eq!(
                tampered.verify_pin(PIN, &DEVICE_SECRET),
                Err(UnlockError::Corrupted),
                "byte {index}"
            );
            assert!(tampered.encrypt(&DEVICE_SECRET, b"seed phrase").is_none());
        }
    }

    /// A context sealed under another device secret does not open under this one, even with the
    /// right PIN.
    #[test]
    fn test_secret_context_rejects_a_context_from_another_device_secret() {
        let other = SecretContext::new(PIN, &OTHER_DEVICE_SECRET);

        assert_eq!(
            other.verify_pin(PIN, &DEVICE_SECRET),
            Err(UnlockError::Corrupted)
        );
        assert!(other.encrypt(&DEVICE_SECRET, b"seed phrase").is_none());
    }

    #[test]
    fn test_generate_device_secret_is_random_and_usable() {
        let device_secret1 = SecretContext::generate_device_secret();
        let device_secret2 = SecretContext::generate_device_secret();
        assert_ne!(device_secret1, device_secret2);

        let ctx = SecretContext::new(PIN, &device_secret1);
        let ciphertext = ctx.encrypt(&device_secret1, b"seed phrase").unwrap();
        assert_eq!(
            ctx.decrypt(PIN, &device_secret1, &ciphertext)
                .unwrap()
                .as_slice(),
            b"seed phrase"
        );
    }

    /// A wrapped key from another context, even one under the same PIN and device secret, does
    /// not unlock alongside this context's public key.
    #[test]
    fn test_secret_context_rejects_grafted_private_key() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);
        let other = SecretContext::new(PIN, &DEVICE_SECRET);

        let mut grafted = ctx.open(&DEVICE_SECRET).unwrap();
        let donor = other.open(&DEVICE_SECRET).unwrap();
        grafted.salt = donor.salt;
        grafted.encrypted_private_key = donor.encrypted_private_key;
        let grafted = grafted.seal(&DEVICE_SECRET);

        assert!(grafted.verify_pin(PIN, &DEVICE_SECRET).is_err());
        let ciphertext = grafted.encrypt(&DEVICE_SECRET, b"seed phrase").unwrap();
        assert!(grafted.decrypt(PIN, &DEVICE_SECRET, &ciphertext).is_err());
    }

    #[test]
    fn test_secret_context_encrypt_rejects_wrong_device_secret() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET);

        assert!(ctx.encrypt(&OTHER_DEVICE_SECRET, b"seed phrase").is_none());
    }

    #[test]
    fn test_secret_context_encrypt_after_update_pin_and_restore() {
        let ctx = SecretContext::new(PIN, &DEVICE_SECRET)
            .update_pin(PIN, NEW_PIN, &DEVICE_SECRET)
            .unwrap();

        let restored = SecretContext::from_bytes(&ctx.to_bytes()).unwrap();
        let ciphertext = restored.encrypt(&DEVICE_SECRET, b"seed phrase").unwrap();
        assert_eq!(
            restored
                .decrypt(NEW_PIN, &DEVICE_SECRET, &ciphertext)
                .unwrap()
                .as_slice(),
            b"seed phrase"
        );
    }
}
