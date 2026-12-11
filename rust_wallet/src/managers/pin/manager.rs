use crate::{
    error::WalletError,
    published::{Published, PublishedObservable},
    storage::secure_storage::{SecureStorage, SecureStorageError},
};
use rust_secret::secret_context::SecretContext;
use rx_rust::{observable::ObservableExt, operators::transforming::map::Map};
use thiserror::Error;

/// A PIN operation the current [`PinStatus`], which it carries, does not allow.
///
/// Creating needs [`PinStatus::NotSet`]; verifying and updating need [`PinStatus::Enabled`];
/// [`PinStatus::Unreadable`] allows none of them.
#[derive(Error, Debug)]
#[error("Not allowed while the PIN is {0:?}")]
pub struct PinStatusError(pub PinStatus);

/// Outcome of a PIN check.
pub enum PinAttemptResult {
    Success,
    /// Wrong PIN; carries the remaining attempts. `0` means the limit was
    /// hit, and [`crate::app::WalletApp`] has reset the app before returning it.
    Failed(u8),
}

/// Whether a PIN is set, as the UI sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinStatus {
    /// No PIN record is stored.
    NotSet,

    /// A PIN is set.
    Enabled,

    /// The record could not be loaded: secure storage failed to read it, or it does not decode.
    /// The app cannot know its PIN, so it offers nothing but a retry
    /// ([`WalletApp::retry_loading`](crate::app::WalletApp::retry_loading)), for a failure that
    /// may pass, and a full reset, which only the user decides. Every PIN operation fails with
    /// [`PinStatusError`] meanwhile, so nothing is written over the record.
    Unreadable,
}

/// The PIN record in secure storage, as last loaded or written.
#[derive(Debug, Clone)]
pub enum PinRecord {
    Missing,
    Valid(SecretContext),
    Unreadable,
}

/// What [`PinManager::pin_status`] returns: the [`PinStatus`] of the record, which a consumer
/// can follow but not change.
///
/// Named rather than boxed: its selector captures nothing, so it is a plain function pointer and
/// the whole pipeline can be written out.
pub type PinStatusObservable =
    Map<PinRecord, PublishedObservable<PinRecord>, fn(PinRecord) -> PinStatus>;

/// The one secure-storage entry the PIN lives in: the serialized [`SecretContext`].
pub(crate) const KEY_NAME_PIN_RECORD: &str = "pin_record";
const KEY_NAME_NUMBER_OF_PIN_FAILED: &str = "number_of_pin_failed";

/// How many digits a PIN has. The attempt limit and the Argon2id cost are set for this many: a
/// shorter PIN would fall to far fewer guesses than they assume.
///
/// Every PIN passed in is this many bytes, each a digit's value 0 to 9 (not its ASCII character:
/// the keypad hands the digits over as numbers). Any other PIN panics: only a bug in the caller
/// produces one, so it is not an error for the UI to handle, but neither may it be stored or
/// counted as an attempt. The panic comes before anything is read or written.
pub const PIN_LENGTH: usize = 6;

/// How many failed PIN attempts in a row trigger a full app reset.
pub(crate) const TOTAL_ATTEMPTS: u8 = 3;

/// Creates, verifies and rotates the user's PIN.
///
/// The PIN never touches disk: it locks a [`SecretContext`], and the whole PIN state is that one
/// context, kept in a single secure-storage entry. Every change is one write of that entry, so
/// there is no state in which part of the PIN is stored and part is not. Secure storage keeps
/// it on this device only; it is never in the database or in a backup.
///
/// A record that cannot be loaded, because secure storage fails to read it or it does not
/// decode, is [`PinStatus::Unreadable`]: the app asks the user to retry, or for a full reset and
/// a restore from the recovery phrase, never for a repair.
///
/// There is no way to remove the PIN on its own. It locks the key to everything it protects, so
/// removing it would leave that data unreadable but still stored: it goes only with that data,
/// in a full app reset.
///
/// # Data encrypted under the PIN
///
/// Data encrypted to the [`SecretContext`] lives in the database, the PIN record in secure
/// storage, and the two can part: a reset that stopped halfway, or a database copied to another
/// device without its secure storage. The app keeps its data out of backups and device transfers
/// (the Android manifest, `AppDelegate.swift` on iOS), so that takes a copy made some other way,
/// such as a backup from before the app opted out. The rules that keep a parting from going
/// unnoticed, for when such data exists:
///
/// - **Encrypted data needs a PIN record.** While the database holds data encrypted under the
///   PIN, a missing record is not [`PinStatus::NotSet`] but lost data, and the app asks for a
///   reset. Offering "create PIN" then would lock that data out for good under a new key pair.
///   The check only asks whether such data exists; no key is stored beside it.
/// - **The PIN record is written before the data it protects.** A crash in between leaves a PIN
///   with nothing under it, which is harmless; the other order would leave data with no PIN.
///   For the cold wallet the PIN is therefore set in the same flow that creates the wallet.
/// - **A mismatch is found when decrypting, not at startup.** A record from another install, or
///   altered data, shows as [`DecryptError::InvalidCiphertext`] once the PIN has unlocked the
///   context: that, and only that, is reported as damaged data, never a failure to read the
///   database.
///
/// [`DecryptError::InvalidCiphertext`]: rust_secret::secret_context::DecryptError::InvalidCiphertext
///
/// After `TOTAL_ATTEMPTS` (3) consecutive failures the attempt reports `Failed(0)`, and
/// [`crate::app::WalletApp`] resets the app. Once the count is used up, no PIN is checked again
/// until a reset succeeds.
///
/// # Known limit: offline guessing
///
/// The attempt limit is enforced by this code, not by hardware. Whoever copies the PIN record
/// out of secure storage (a jailbroken or rooted device, a forensic image of an unlocked one) can
/// try every 6-digit PIN offline, with no limit: at the pinned Argon2id cost, hours to days of
/// work. Only a key the OS holds in hardware and rate-limits itself (Secure Enclave, Android
/// Keystore/StrongBox with user authentication), wrapping the record, would close that.
///
/// Deliberately not done: it matters only once the device itself is compromised, while it costs
/// a native plugin per platform, and such a key can be invalidated by the OS (a biometric or
/// passcode change), which would leave the record unreadable and the wallet to be reset.
///
/// Owned by `WalletApp`, which lends it secure storage on every call. Every method that changes
/// PIN state takes `&mut self`, so two of them can never interleave. Use it through `WalletApp`'s
/// PIN methods, such as [`WalletApp::verify_pin`](crate::app::WalletApp::verify_pin).
pub struct PinManager {
    /// Only [`Published::set`], on `&mut self`, changes it, and [`pin_status`](Self::pin_status)
    /// is derived from it, so every change reaches its subscribers.
    record: Published<PinRecord>,
}

impl PinManager {
    /// Loads the PIN record. One that cannot be loaded is [`PinStatus::Unreadable`], not an
    /// error: the app still starts, to offer the way out.
    pub(crate) async fn new(secure_storage: &impl SecureStorage) -> Self {
        Self {
            record: Published::new(load_record(secure_storage).await),
        }
    }

    /// Loads the record again while it is [`PinStatus::Unreadable`]; a [`PinStatusError`] if it
    /// still cannot be loaded. The status changes only on success, and reaches the subscribers
    /// already there.
    pub(crate) async fn retry_loading(
        &mut self,
        secure_storage: &impl SecureStorage,
    ) -> Result<(), PinStatusError> {
        if self.status() != PinStatus::Unreadable {
            return Ok(());
        }
        match load_record(secure_storage).await {
            PinRecord::Unreadable => Err(PinStatusError(PinStatus::Unreadable)),
            record => {
                self.record.set(record);
                log::info!("PIN record loaded on retry");
                Ok(())
            }
        }
    }

    /// The status of the PIN; replays the latest value.
    pub(crate) fn pin_status(&self) -> PinStatusObservable {
        self.record.observable().map(pin_status as fn(_) -> _)
    }

    /// Back to "no PIN set" after secure storage has been wiped.
    pub(crate) fn reset_to_default(&mut self) {
        self.record.set(PinRecord::Missing);
    }

    /// The current status.
    fn status(&self) -> PinStatus {
        pin_status(self.record.value())
    }

    /// The context of the PIN that is set; a [`PinStatusError`] unless it is
    /// [`PinStatus::Enabled`].
    fn secret_context(&self) -> Result<SecretContext, PinStatusError> {
        match self.record.value() {
            PinRecord::Valid(secret_context) => Ok(secret_context),
            record => Err(PinStatusError(pin_status(record))),
        }
    }

    /// Sets the initial PIN. A [`PinStatusError`] unless the status is [`PinStatus::NotSet`].
    ///
    /// # Panics
    ///
    /// If `pin` is not [`PIN_LENGTH`] digits.
    pub(crate) async fn create(
        &mut self,
        secure_storage: &mut impl SecureStorage,
        pin: &[u8],
    ) -> Result<(), WalletError> {
        assert_pin_format(pin);
        let status = self.status();
        if status != PinStatus::NotSet {
            return Err(PinStatusError(status).into());
        }
        let secret_context = SecretContext::new(pin);
        // A new PIN starts with every attempt. With no PIN set no count should be stored, but
        // one that is belongs to no PIN and must not carry over to this one. Cleared first, so a
        // failure leaves no PIN rather than a PIN with attempts it never used.
        remove_pin_failed_count(secure_storage).await?;
        write_record(secure_storage, &secret_context).await?;
        self.record.set(PinRecord::Valid(secret_context));
        log::info!("PIN created");
        Ok(())
    }

    /// Replaces the PIN. A wrong `old_pin` counts as a failed attempt.
    ///
    /// # Panics
    ///
    /// If `old_pin` or `new_pin` is not [`PIN_LENGTH`] digits.
    pub(crate) async fn update_pin(
        &mut self,
        secure_storage: &mut impl SecureStorage,
        old_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<PinAttemptResult, WalletError> {
        assert_pin_format(old_pin);
        assert_pin_format(new_pin);
        let secret_context = self.secret_context()?;
        if attempts_exhausted(secure_storage).await? {
            return Ok(PinAttemptResult::Failed(0));
        }
        // A new context: the stored one only changes once the new one is written.
        let Some(secret_context) = secret_context.update_pin(old_pin, new_pin) else {
            return Ok(PinAttemptResult::Failed(
                handle_pin_failed(secure_storage).await?,
            ));
        };
        // The old PIN was right, so the count goes. Cleared before the write: if the write
        // fails, the old PIN stays, with the attempts the user just earned back.
        remove_pin_failed_count(secure_storage).await?;
        write_record(secure_storage, &secret_context).await?;
        self.record.set(PinRecord::Valid(secret_context));
        log::info!("PIN updated");
        Ok(PinAttemptResult::Success)
    }

    /// Checks `pin`; success clears the failure counter.
    ///
    /// `&mut self` although the PIN itself does not change: a check reads and writes the failure
    /// counter, so it must not interleave with any other PIN operation either.
    ///
    /// # Panics
    ///
    /// If `pin` is not [`PIN_LENGTH`] digits.
    pub(crate) async fn verify_pin(
        &mut self,
        secure_storage: &mut impl SecureStorage,
        pin: &[u8],
    ) -> Result<PinAttemptResult, WalletError> {
        assert_pin_format(pin);
        let secret_context = self.secret_context()?;
        if attempts_exhausted(secure_storage).await? {
            return Ok(PinAttemptResult::Failed(0));
        }
        if secret_context.verify_pin(pin) {
            remove_pin_failed_count(secure_storage).await?;
            Ok(PinAttemptResult::Success)
        } else {
            Ok(PinAttemptResult::Failed(
                handle_pin_failed(secure_storage).await?,
            ))
        }
    }
}

/// Panics unless `pin` is [`PIN_LENGTH`] digits, each 0 to 9; see [`PIN_LENGTH`].
///
/// `assert!`, not `debug_assert!`: a release build must not store a malformed PIN either. The
/// message names the rule, never the PIN, since a panic is logged.
fn assert_pin_format(pin: &[u8]) {
    assert!(
        pin.len() == PIN_LENGTH && pin.iter().all(|&digit| digit <= 9),
        "a PIN must be {PIN_LENGTH} digits, each 0 to 9"
    );
}

/// Reads and decodes the PIN record; [`PinRecord::Unreadable`], logged, if either fails.
async fn load_record(secure_storage: &impl SecureStorage) -> PinRecord {
    match secure_storage.read(KEY_NAME_PIN_RECORD.to_owned()).await {
        Ok(None) => PinRecord::Missing,
        Ok(Some(bytes)) => match SecretContext::from_bytes(&bytes) {
            Some(secret_context) => PinRecord::Valid(secret_context),
            None => {
                log::error!("The stored PIN record does not decode");
                PinRecord::Unreadable
            }
        },
        Err(error) => {
            log::error!("The PIN record cannot be read: {error}");
            PinRecord::Unreadable
        }
    }
}

/// Stores `secret_context` as the PIN record, in one write.
async fn write_record(
    secure_storage: &mut impl SecureStorage,
    secret_context: &SecretContext,
) -> Result<(), SecureStorageError> {
    secure_storage
        .write(
            KEY_NAME_PIN_RECORD.to_owned(),
            Some(secret_context.to_bytes()),
        )
        .await
}

/// How many attempts in a row have failed, read fail-closed: a count of any length but one byte
/// is read as exhausted, never as zero, so a damaged counter cannot hand out a fresh set of
/// attempts.
async fn read_pin_failed_count(
    secure_storage: &impl SecureStorage,
) -> Result<u8, SecureStorageError> {
    let stored = secure_storage
        .read(KEY_NAME_NUMBER_OF_PIN_FAILED.to_owned())
        .await?;
    Ok(match stored.as_deref() {
        None => 0,
        Some(&[count]) => count,
        Some(other) => {
            log::error!(
                "Stored PIN failure count is {} bytes, expected 1; treating attempts as exhausted",
                other.len()
            );
            TOTAL_ATTEMPTS
        }
    })
}

/// Whether the attempts are used up, so no PIN may be checked.
///
/// Checked before every attempt, not only counted after a wrong one: the count reaches the limit
/// before the reset it triggers, and a reset can fail. Were the PIN still checked then, every
/// further guess would trigger another failing reset and the guessing would never stop; and a
/// right guess would clear the count.
async fn attempts_exhausted(secure_storage: &impl SecureStorage) -> Result<bool, WalletError> {
    let exhausted = read_pin_failed_count(secure_storage).await? >= TOTAL_ATTEMPTS;
    if exhausted {
        log::warn!("PIN attempts already exhausted; the PIN is not checked");
    }
    Ok(exhausted)
}

/// Counts one failed attempt and reports how many are left; `0` means the caller is to reset the
/// app.
async fn handle_pin_failed(
    secure_storage: &mut impl SecureStorage,
) -> Result<u8, SecureStorageError> {
    // Saturating and capped: a stored count at the maximum of its type would otherwise wrap
    // back to zero and hand out a fresh set of attempts.
    let failed = read_pin_failed_count(secure_storage)
        .await?
        .saturating_add(1)
        .min(TOTAL_ATTEMPTS);
    // Persisted before the app is reset, not after: if the reset fails or the app dies first,
    // the count is already at the limit, so no PIN is checked again until a reset succeeds.
    secure_storage
        .write(KEY_NAME_NUMBER_OF_PIN_FAILED.to_owned(), Some(vec![failed]))
        .await?;
    let remaining = TOTAL_ATTEMPTS - failed;
    if remaining == 0 {
        log::warn!("PIN attempts exhausted");
    } else {
        log::info!("PIN attempt failed, {} attempt(s) left", remaining);
    }
    Ok(remaining)
}

/// Clears the failure count. An absent count is zero, so there is no other way to reset it.
async fn remove_pin_failed_count(
    secure_storage: &mut impl SecureStorage,
) -> Result<(), SecureStorageError> {
    secure_storage
        .write(KEY_NAME_NUMBER_OF_PIN_FAILED.to_owned(), None)
        .await
}

/// The selector of [`PinStatusObservable`].
fn pin_status(record: PinRecord) -> PinStatus {
    match record {
        PinRecord::Missing => PinStatus::NotSet,
        PinRecord::Valid(_) => PinStatus::Enabled,
        PinRecord::Unreadable => PinStatus::Unreadable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::secure_storage::mock_secure_storage::MockSecureStorage;
    use futures::FutureExt;
    use std::panic::AssertUnwindSafe;
    use std::sync::{Arc, Mutex};

    const PIN: &[u8] = &[1, 2, 3, 4, 5, 6];
    const NEW_PIN: &[u8] = &[6, 5, 4, 3, 2, 1];
    const WRONG_PIN: &[u8] = &[1, 1, 1, 1, 1, 1];
    /// PINs of the wrong length, the ASCII characters instead of the digits, a byte past 9.
    const MALFORMED_PINS: [&[u8]; 5] = [
        &[],
        &[1, 2, 3, 4, 5],
        &[1, 2, 3, 4, 5, 6, 7],
        b"123456",
        &[1, 2, 3, 4, 5, 10],
    ];

    /// A [`PinManager`] together with the secure storage it borrows, the way `WalletApp` holds
    /// them.
    struct Fixture {
        secure_storage: MockSecureStorage,
        manager: PinManager,
    }

    impl Fixture {
        async fn new() -> Self {
            Self::with(MockSecureStorage::new()).await
        }

        async fn with(secure_storage: MockSecureStorage) -> Self {
            let manager = PinManager::new(&secure_storage).await;
            Self {
                secure_storage,
                manager,
            }
        }

        async fn create(&mut self, pin: &[u8]) -> Result<(), WalletError> {
            self.manager.create(&mut self.secure_storage, pin).await
        }

        async fn update_pin(
            &mut self,
            old_pin: &[u8],
            new_pin: &[u8],
        ) -> Result<PinAttemptResult, WalletError> {
            self.manager
                .update_pin(&mut self.secure_storage, old_pin, new_pin)
                .await
        }

        async fn verify_pin(&mut self, pin: &[u8]) -> Result<PinAttemptResult, WalletError> {
            self.manager.verify_pin(&mut self.secure_storage, pin).await
        }

        fn status(&self) -> PinStatus {
            self.manager.status()
        }

        async fn stored(&self, key: &str) -> Option<Vec<u8>> {
            self.secure_storage.read(key.to_owned()).await.unwrap()
        }

        async fn store(&mut self, key: &str, value: Vec<u8>) {
            self.secure_storage
                .write(key.to_owned(), Some(value))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn new_manager_starts_without_pin() {
        let mut f = Fixture::new().await;

        assert_eq!(f.status(), PinStatus::NotSet);
        assert!(matches!(
            f.verify_pin(PIN).await,
            Err(WalletError::PinStatusError(PinStatusError(
                PinStatus::NotSet
            )))
        ));
    }

    /// The status is derived from the record rather than kept beside it, so this covers every
    /// way it changes: loaded at startup, a PIN created, a PIN updated, and a full app reset.
    #[tokio::test]
    async fn pin_status_follows_the_record() {
        let mut f = Fixture::new().await;

        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_in_observer = seen.clone();
        let _subscription = f.manager.pin_status().subscribe_with_callback(
            move |status| seen_in_observer.lock().unwrap().push(status),
            |_| {},
        );

        // Subscribing takes the current value.
        assert_eq!(*seen.lock().unwrap(), [PinStatus::NotSet]);

        f.create(PIN).await.unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [PinStatus::NotSet, PinStatus::Enabled]
        );

        f.update_pin(PIN, NEW_PIN).await.unwrap();
        f.manager.reset_to_default();
        assert_eq!(
            *seen.lock().unwrap(),
            [
                PinStatus::NotSet,
                PinStatus::Enabled,
                PinStatus::Enabled,
                PinStatus::NotSet
            ]
        );
    }

    #[tokio::test]
    async fn create_pin_stores_the_record_and_verifies_pin() {
        let mut f = Fixture::new().await;

        f.create(PIN).await.unwrap();

        assert_eq!(f.status(), PinStatus::Enabled);
        assert!(f.stored(KEY_NAME_PIN_RECORD).await.is_some());
        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
        assert!(matches!(
            f.verify_pin(WRONG_PIN).await,
            Ok(PinAttemptResult::Failed(_))
        ));
    }

    #[tokio::test]
    async fn create_pin_fails_when_pin_already_exists() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        let result = f.create(NEW_PIN).await;

        assert!(matches!(
            result,
            Err(WalletError::PinStatusError(PinStatusError(
                PinStatus::Enabled
            )))
        ));
        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
        assert!(matches!(
            f.verify_pin(NEW_PIN).await,
            Ok(PinAttemptResult::Failed(_))
        ));
    }

    #[tokio::test]
    async fn create_pin_fails_when_the_record_cannot_be_written() {
        let mut f = Fixture::new().await;
        f.secure_storage.fail_writes_to(KEY_NAME_PIN_RECORD, true);

        assert!(matches!(
            f.create(PIN).await,
            Err(WalletError::SecureStorageError(
                SecureStorageError::WriteFailed(_)
            ))
        ));
        assert_eq!(f.status(), PinStatus::NotSet);
    }

    /// The leftover count is cleared before the record is written, so a failure to clear it
    /// leaves no PIN, not a PIN that starts with attempts already used.
    #[tokio::test]
    async fn create_pin_writes_nothing_when_a_leftover_count_cannot_be_cleared() {
        let mut f = Fixture::new().await;
        f.store(KEY_NAME_NUMBER_OF_PIN_FAILED, vec![2]).await;
        f.secure_storage
            .fail_writes_to(KEY_NAME_NUMBER_OF_PIN_FAILED, true);

        assert!(f.create(PIN).await.is_err());

        assert_eq!(f.status(), PinStatus::NotSet);
        assert_eq!(f.stored(KEY_NAME_PIN_RECORD).await, None);
    }

    #[tokio::test]
    async fn create_pin_clears_a_leftover_failure_count() {
        let mut f = Fixture::new().await;
        f.store(KEY_NAME_NUMBER_OF_PIN_FAILED, vec![TOTAL_ATTEMPTS])
            .await;

        f.create(PIN).await.unwrap();

        assert_eq!(f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await, None);
        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }

    #[tokio::test]
    async fn update_pin_replaces_old_pin() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        f.update_pin(PIN, NEW_PIN).await.unwrap();

        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Failed(_))
        ));
        assert!(matches!(
            f.verify_pin(NEW_PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }

    #[tokio::test]
    async fn update_pin_fails_when_old_pin_is_wrong() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        let result = f.update_pin(WRONG_PIN, NEW_PIN).await;

        assert!(matches!(result, Ok(PinAttemptResult::Failed(_))));
        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
        assert!(matches!(
            f.verify_pin(NEW_PIN).await,
            Ok(PinAttemptResult::Failed(_))
        ));
    }

    /// The new record replaces the old one in a single write, so a failed write leaves the old
    /// PIN in place, in storage and in memory alike.
    #[tokio::test]
    async fn update_pin_keeps_the_old_pin_when_the_record_cannot_be_written() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        f.secure_storage.fail_writes_to(KEY_NAME_PIN_RECORD, true);
        assert!(f.update_pin(PIN, NEW_PIN).await.is_err());
        f.secure_storage.fail_writes_to(KEY_NAME_PIN_RECORD, false);

        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
        let mut reloaded = PinManager::new(&f.secure_storage).await;
        assert!(matches!(
            reloaded.verify_pin(&mut f.secure_storage, PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }

    #[tokio::test]
    async fn update_pin_fails_when_pin_does_not_exist() {
        let mut f = Fixture::new().await;

        assert!(matches!(
            f.update_pin(PIN, NEW_PIN).await,
            Err(WalletError::PinStatusError(PinStatusError(
                PinStatus::NotSet
            )))
        ));
    }

    #[tokio::test]
    async fn the_record_is_loaded_from_secure_storage() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        let mut reloaded = PinManager::new(&f.secure_storage).await;

        assert_eq!(reloaded.status(), PinStatus::Enabled);
        assert!(matches!(
            reloaded.verify_pin(&mut f.secure_storage, PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }

    /// A record that cannot be read is unreadable, and stays so until a retry can read it.
    #[tokio::test]
    async fn a_record_that_cannot_be_read_is_unreadable_until_a_retry_reads_it() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();
        f.secure_storage.fail_reads(true);
        let mut reloaded = PinManager::new(&f.secure_storage).await;

        assert_eq!(reloaded.status(), PinStatus::Unreadable);
        assert!(matches!(
            reloaded.retry_loading(&f.secure_storage).await,
            Err(PinStatusError(PinStatus::Unreadable))
        ));

        f.secure_storage.fail_reads(false);
        reloaded.retry_loading(&f.secure_storage).await.unwrap();
        assert_eq!(reloaded.status(), PinStatus::Enabled);
    }

    /// A record that does not decode is unreadable: every PIN operation refuses it, and nothing
    /// is written, neither over the record nor to the failure count.
    #[tokio::test]
    async fn a_record_that_does_not_decode_is_unreadable_and_left_alone() {
        let mut secure_storage = MockSecureStorage::new();
        secure_storage
            .write(
                KEY_NAME_PIN_RECORD.to_owned(),
                Some(b"not a record".to_vec()),
            )
            .await
            .unwrap();
        let mut f = Fixture::with(secure_storage).await;

        assert_eq!(f.status(), PinStatus::Unreadable);
        assert!(matches!(
            f.create(PIN).await,
            Err(WalletError::PinStatusError(PinStatusError(
                PinStatus::Unreadable
            )))
        ));
        for result in [f.verify_pin(PIN).await, f.update_pin(PIN, NEW_PIN).await] {
            assert!(matches!(
                result,
                Err(WalletError::PinStatusError(PinStatusError(
                    PinStatus::Unreadable
                )))
            ));
        }
        assert_eq!(
            f.stored(KEY_NAME_PIN_RECORD).await,
            Some(b"not a record".to_vec())
        );
        assert_eq!(f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await, None);
    }

    #[tokio::test]
    async fn remaining_attempts_count_down_to_zero() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        for remaining in (0..TOTAL_ATTEMPTS).rev() {
            assert!(matches!(
                f.verify_pin(WRONG_PIN).await,
                Ok(PinAttemptResult::Failed(left)) if left == remaining
            ));
        }
    }

    /// The count is persisted before the app is reset, so a reset that never happens — it
    /// failed, or the app died first — does not hand out fresh attempts on the next start.
    #[tokio::test]
    async fn the_exhausted_count_is_persisted_before_the_app_is_reset() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        for _ in 0..TOTAL_ATTEMPTS {
            f.verify_pin(WRONG_PIN).await.unwrap();
        }

        assert_eq!(
            f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await,
            Some(vec![TOTAL_ATTEMPTS])
        );
    }

    /// Once the attempts are used up, no PIN is checked until a reset succeeds: not a wrong one,
    /// which would keep the guessing going, and not the right one either, which would clear the
    /// count and undo the limit.
    #[tokio::test]
    async fn no_pin_is_checked_once_the_attempts_are_used_up() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();
        for _ in 0..TOTAL_ATTEMPTS {
            f.verify_pin(WRONG_PIN).await.unwrap();
        }
        let record = f.stored(KEY_NAME_PIN_RECORD).await;

        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Failed(0))
        ));
        assert!(matches!(
            f.update_pin(PIN, NEW_PIN).await,
            Ok(PinAttemptResult::Failed(0))
        ));

        assert_eq!(
            f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await,
            Some(vec![TOTAL_ATTEMPTS])
        );
        assert_eq!(f.stored(KEY_NAME_PIN_RECORD).await, record);
    }

    /// A stored count at the maximum of its type must not wrap back to zero and restore the
    /// attempts it was meant to have used up.
    #[tokio::test]
    async fn a_count_at_the_type_maximum_does_not_wrap_around() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        f.store(KEY_NAME_NUMBER_OF_PIN_FAILED, vec![u8::MAX]).await;

        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Failed(0))
        ));
    }

    /// A count of any length but one byte is read as exhausted, never as zero: an empty value
    /// would otherwise hand out a fresh set of attempts, and a longer one would be read from
    /// whichever byte happened to be last.
    #[tokio::test]
    async fn a_malformed_count_is_read_as_exhausted() {
        for stored in [vec![], vec![0, 0]] {
            let mut f = Fixture::new().await;
            f.create(PIN).await.unwrap();

            f.store(KEY_NAME_NUMBER_OF_PIN_FAILED, stored).await;

            assert!(matches!(
                f.verify_pin(PIN).await,
                Ok(PinAttemptResult::Failed(0))
            ));
        }
    }

    #[tokio::test]
    async fn verify_pin_clears_failed_count_on_success() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        // 1st wrong attempt → remaining attempts = 2
        assert!(matches!(
            f.verify_pin(WRONG_PIN).await,
            Ok(PinAttemptResult::Failed(2))
        ));
        assert_eq!(f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await, Some(vec![1]));

        // Correct pin → clears the count
        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
        assert_eq!(f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await, None);

        // Wrong again → counting restarts from 3
        assert!(matches!(
            f.verify_pin(WRONG_PIN).await,
            Ok(PinAttemptResult::Failed(2))
        ));
    }

    #[tokio::test]
    async fn update_pin_failures_increment_failed_count_and_success_clears() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        // Update with wrong pin → remaining attempts = 2
        assert!(matches!(
            f.update_pin(WRONG_PIN, NEW_PIN).await,
            Ok(PinAttemptResult::Failed(2))
        ));
        assert_eq!(f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await, Some(vec![1]));

        // Update with correct old pin → clears the count
        f.update_pin(PIN, NEW_PIN).await.unwrap();
        assert_eq!(f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await, None);
    }

    /// Runs a PIN operation that must panic on a malformed PIN, and reports whether it did.
    async fn panics<T>(operation: impl Future<Output = T>) -> bool {
        AssertUnwindSafe(operation).catch_unwind().await.is_err()
    }

    #[tokio::test]
    async fn create_panics_on_a_malformed_pin_and_stores_nothing() {
        let mut f = Fixture::new().await;

        for pin in MALFORMED_PINS {
            assert!(panics(f.create(pin)).await);
        }

        assert_eq!(f.status(), PinStatus::NotSet);
        assert_eq!(f.stored(KEY_NAME_PIN_RECORD).await, None);
    }

    /// The panic comes before the PIN is checked: no attempt is counted, and the PIN stays as it
    /// was.
    #[tokio::test]
    async fn a_malformed_pin_panics_without_counting_an_attempt() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        for pin in MALFORMED_PINS {
            assert!(panics(f.verify_pin(pin)).await);
            assert!(panics(f.update_pin(pin, NEW_PIN)).await);
            assert!(panics(f.update_pin(PIN, pin)).await);
        }

        assert_eq!(f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await, None);
        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }
}
