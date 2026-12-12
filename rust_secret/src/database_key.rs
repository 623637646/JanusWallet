use crate::random::random_bytes;
use std::fmt;
use zeroize::Zeroizing;

/// Length of a [`DatabaseKey`]: 256 bits.
pub const DATABASE_KEY_LENGTH: usize = 32;

/// A random 256-bit key the whole database is encrypted under.
///
/// It binds the database to this device, not to the PIN: the caller keeps it in secure storage
/// and reads it without one. Whatever must stay closed without the PIN is encrypted under the
/// PIN as well, inside the database.
///
/// Full-entropy random bytes, so the key is used as it is, with no key derivation. Zeroized on
/// drop, and its `Debug` shows no byte of it.
///
/// ```
/// use rust_secret::database_key::DatabaseKey;
///
/// let key = DatabaseKey::generate();
/// let restored = DatabaseKey::from_bytes(key.as_bytes()).unwrap();
/// assert_eq!(restored.as_bytes(), key.as_bytes());
/// ```
pub struct DatabaseKey(Zeroizing<[u8; DATABASE_KEY_LENGTH]>);

impl DatabaseKey {
    /// A fresh key from the OS random number generator.
    ///
    /// # Panics
    ///
    /// If the OS cannot supply randomness.
    #[must_use]
    pub fn generate() -> Self {
        Self(random_bytes())
    }

    /// The key stored as `bytes`; `None` unless they are exactly [`DATABASE_KEY_LENGTH`] long.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != DATABASE_KEY_LENGTH {
            return None;
        }
        let mut key = Zeroizing::new([0u8; DATABASE_KEY_LENGTH]);
        key.copy_from_slice(bytes);
        Some(Self(key))
    }

    /// The raw key, for storing it and for handing it to the database.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; DATABASE_KEY_LENGTH] {
        &self.0
    }
}

impl fmt::Debug for DatabaseKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DatabaseKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_database_key_generate_is_random() {
        assert_ne!(
            DatabaseKey::generate().as_bytes(),
            DatabaseKey::generate().as_bytes()
        );
    }

    #[test]
    fn test_database_key_from_bytes_round_trips() {
        let key = DatabaseKey::generate();

        let restored = DatabaseKey::from_bytes(key.as_bytes()).unwrap();

        assert_eq!(restored.as_bytes(), key.as_bytes());
    }

    #[test]
    fn test_database_key_from_bytes_rejects_other_lengths() {
        for length in [0, 1, DATABASE_KEY_LENGTH - 1, DATABASE_KEY_LENGTH + 1] {
            assert!(DatabaseKey::from_bytes(&vec![7; length]).is_none());
        }
    }

    #[test]
    fn test_database_key_debug_hides_the_key() {
        let key = DatabaseKey::from_bytes(&[0xab; DATABASE_KEY_LENGTH]).unwrap();

        assert_eq!(format!("{key:?}"), "DatabaseKey(..)");
    }
}
