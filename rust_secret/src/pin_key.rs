use crate::symmetric::AesKey;
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

// Argon2 parameters are pinned explicitly so that a future change of the
// `argon2` crate defaults can never silently make existing PINs unverifiable.
// These values equal the argon2 0.5 defaults (OWASP recommendation).
const ARGON2_M_COST_KIB: u32 = 19 * 1024;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

/// Argon2 salt.
pub(crate) type Salt = [u8; 16];

/// Argon2id with the pinned parameters.
fn argon2() -> Argon2<'static> {
    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(size_of::<AesKey>()),
    )
    .expect("argon2 params are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Derives a 32-byte key from `pin` with Argon2id.
///
/// The result is deterministic for the same PIN and salt, and is zeroized on drop. A 6-digit PIN
/// has only a million values, so Argon2 alone does not stop an offline guess: the stored context
/// must stay where only this device can read it, which is why it lives in a database encrypted
/// under a key that only this device's secure storage holds.
pub(crate) fn derive_pin_key(pin: &[u8], salt: &Salt) -> Zeroizing<AesKey> {
    let mut output = Zeroizing::new(AesKey::default());

    argon2()
        .hash_password_into(pin, salt, output.as_mut())
        .expect("argon2 hashing with valid params never fails");

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_pin_key_consistency() {
        let pin = b"123456";
        let salt: Salt = [1u8; _];

        let key1 = derive_pin_key(pin, &salt);
        let key2 = derive_pin_key(pin, &salt);

        assert_eq!(key1, key2);
    }

    #[test]
    fn test_derive_pin_key_known_answer() {
        // Fixed inputs → fixed output. Any change to the pinned parameters or
        // the `argon2` crate's output would lock users out of stored PINs, and
        // fails this test first.
        let pin = b"123456";
        let salt: Salt = [7u8; _];

        let key = derive_pin_key(pin, &salt);

        assert_eq!(
            hex(key.as_ref()),
            "5b60c249dbf863167e1c4166abd50b98a0734841d07cf6f492c5e6f839fc6464"
        );
    }

    #[test]
    fn test_derive_pin_key_variation() {
        let pin1 = b"123456";
        let pin2 = b"654321";
        let salt1: Salt = [1u8; _];
        let salt2: Salt = [2u8; _];

        let base_key = derive_pin_key(pin1, &salt1);

        // Change pin
        let diff_pin_key = derive_pin_key(pin2, &salt1);
        assert_ne!(base_key, diff_pin_key);

        // Change salt
        let diff_salt_key = derive_pin_key(pin1, &salt2);
        assert_ne!(base_key, diff_salt_key);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
