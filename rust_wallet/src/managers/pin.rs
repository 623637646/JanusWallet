//! PIN lifecycle and brute-force protection.

use crate::{
    error::WalletError,
    published::{Published, PublishedObservable},
    storage::db::Database,
};
use rust_secret::secret_context::SecretContext;
use rx_rust::{observable::ObservableExt, operators::transforming::map::Map};

/// Single-row table `pin`: the whole PIN state, so every change to it is one row written.
mod entity {
    use sea_orm::entity::prelude::*;

    #[sea_orm::model]
    #[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel, Default)]
    #[sea_orm(table_name = "pin")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub(crate) id: i32,
        /// The serialized `SecretContext`; `None` while no PIN is set.
        pub(crate) record: Option<Vec<u8>>,
        /// Failed attempts in a row since the last right PIN.
        pub(crate) failed_attempts: i32,
    }

    impl ActiveModelBehavior for ActiveModel {}
}
pub(crate) use entity::{Entity, Model};

/// Outcome of a PIN check.
pub enum PinAttemptResult {
    Success,
    /// Wrong PIN; carries the remaining attempts. `0` means the limit was hit, and
    /// [`WalletApp`](crate::app::WalletApp) has reset the app before returning it.
    Failed(u8),
}

/// Whether a PIN is set, as the UI sees it. Meaningful only while the stored data is
/// [`StorageStatus::Ready`](crate::storage::StorageStatus::Ready).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinStatus {
    NotSet,
    Enabled,
}

/// The PIN record, as last loaded or written: the context the PIN locks, `None` if no PIN is set.
type PinRecord = Option<SecretContext>;

/// What [`PinManager::pin_status`] returns. Named rather than boxed: its selector captures
/// nothing, so it is a plain function pointer.
pub type PinStatusObservable =
    Map<PinRecord, PublishedObservable<PinRecord>, fn(PinRecord) -> PinStatus>;

/// How many digits a PIN has. The attempt limit and the Argon2id cost are set for this many: a
/// shorter PIN would fall to far fewer guesses than they assume.
///
/// Every PIN passed in is this many bytes, each a digit's value 0 to 9 (not its ASCII character).
/// Any other PIN panics, before anything is read or written: only a bug in the caller produces
/// one, so it is not an error for the UI to handle, but neither may it be stored or counted as an
/// attempt.
pub const PIN_LENGTH: usize = 6;

/// How many failed PIN attempts in a row trigger a full app reset.
pub(crate) const TOTAL_ATTEMPTS: u8 = 3;

/// Creates, verifies and rotates the user's PIN.
///
/// The PIN never touches disk: it locks a [`SecretContext`], and the whole PIN state is that
/// context together with the count of failed attempts, kept in one row (see [`Model`]). Every
/// change is one write of that row, so no change is ever half stored.
///
/// A record that does not decode fails the load, and with it the whole stored data: the app asks
/// the user to retry, or for a full reset and a restore from the recovery phrase, never for a
/// repair. There is no way to remove the PIN on its own: it locks the key to everything it
/// protects, so it goes only with that data, in a full reset.
///
/// # Data encrypted under the PIN
///
/// Such data lives in the same database as the record, so a reset, a lost key or a copied file
/// takes both or neither. What is left to keep them in step:
///
/// - **The PIN record is written before, or together with, the data it protects.** A crash in
///   between leaves a PIN with nothing under it, which is harmless; the other order would leave
///   data with no PIN. For the cold wallet the PIN is therefore set in the same flow that creates
///   the wallet.
/// - **A mismatch is found when decrypting, not at startup.** Altered data, or a record from
///   another context, shows as [`DecryptError::InvalidCiphertext`] once the PIN has unlocked the
///   context: that, and only that, is reported as damaged data.
///
/// [`DecryptError::InvalidCiphertext`]: rust_secret::secret_context::DecryptError::InvalidCiphertext
///
/// # Known limit: offline guessing
///
/// The attempt limit is enforced by this code, not by hardware. Whoever copies the database
/// together with its key out of secure storage (a rooted device, a forensic image of an unlocked
/// one) can try every PIN offline, and can put back an older copy with a lower failure count.
/// Only a hardware key the OS rate-limits itself (Secure Enclave, StrongBox) would close that.
/// Deliberately not done: it matters only once the device itself is compromised, costs a native
/// plugin per platform, and the OS can invalidate such a key, which would force a reset.
pub struct PinManager {
    record: Published<PinRecord>,
}

impl PinManager {
    /// A manager with no PIN, until [`load`](Self::load) reads the stored record.
    pub(crate) fn new() -> Self {
        Self {
            record: Published::new(None),
        }
    }

    /// Loads the record. One that does not decode is [`WalletError::PinRecordUndecodable`] and
    /// leaves the record as it was.
    pub(crate) async fn load(&mut self, database: &Database) -> Result<(), WalletError> {
        let record = match database.read_unique::<Entity>().await?.record {
            None => None,
            Some(bytes) => {
                Some(SecretContext::from_bytes(&bytes).ok_or(WalletError::PinRecordUndecodable)?)
            }
        };
        self.record.set(record);
        Ok(())
    }

    /// Replays the latest value.
    pub(crate) fn pin_status(&self) -> PinStatusObservable {
        self.record.observable().map(pin_status as fn(_) -> _)
    }

    pub(crate) fn status(&self) -> PinStatus {
        pin_status(self.record.value())
    }

    /// Sets the initial PIN; [`WalletError::PinAlreadySet`] if one is set. A new PIN starts with
    /// every attempt: the count is written as zero in the same row.
    ///
    /// # Panics
    ///
    /// If `pin` is not [`PIN_LENGTH`] digits.
    pub(crate) async fn create(
        &mut self,
        database: &mut Database,
        pin: &[u8],
    ) -> Result<(), WalletError> {
        assert_pin_format(pin);
        if self.status() != PinStatus::NotSet {
            return Err(WalletError::PinAlreadySet);
        }
        let secret_context = SecretContext::new(pin);
        write_state(database, &secret_context, 0).await?;
        self.record.set(Some(secret_context));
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
        database: &mut Database,
        old_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<PinAttemptResult, WalletError> {
        assert_pin_format(old_pin);
        assert_pin_format(new_pin);
        let secret_context = self.secret_context()?;
        let Some(failed) = failed_attempts(database).await? else {
            return Ok(PinAttemptResult::Failed(0));
        };
        let Some(new_context) = secret_context.update_pin(old_pin, new_pin) else {
            return Ok(PinAttemptResult::Failed(
                count_failure(database, &secret_context, failed).await?,
            ));
        };
        // The count goes in the same write as the new record: if the write fails, the old PIN
        // stays, with the attempts it had.
        write_state(database, &new_context, 0).await?;
        self.record.set(Some(new_context));
        log::info!("PIN updated");
        Ok(PinAttemptResult::Success)
    }

    /// Checks `pin`; success clears the failure count. `&mut self` although the PIN does not
    /// change: a check reads and writes the failure count.
    ///
    /// # Panics
    ///
    /// If `pin` is not [`PIN_LENGTH`] digits.
    pub(crate) async fn verify_pin(
        &mut self,
        database: &mut Database,
        pin: &[u8],
    ) -> Result<PinAttemptResult, WalletError> {
        assert_pin_format(pin);
        let secret_context = self.secret_context()?;
        let Some(failed) = failed_attempts(database).await? else {
            return Ok(PinAttemptResult::Failed(0));
        };
        if !secret_context.verify_pin(pin) {
            return Ok(PinAttemptResult::Failed(
                count_failure(database, &secret_context, failed).await?,
            ));
        }
        if failed > 0 {
            write_state(database, &secret_context, 0).await?;
        }
        Ok(PinAttemptResult::Success)
    }

    /// The context of the PIN that is set; [`WalletError::PinNotSet`] if none is.
    fn secret_context(&self) -> Result<SecretContext, WalletError> {
        self.record.value().ok_or(WalletError::PinNotSet)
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

/// Stores `secret_context` as the PIN record with `failed_attempts`, in one write of the row.
async fn write_state(
    database: &mut Database,
    secret_context: &SecretContext,
    failed_attempts: u8,
) -> Result<(), WalletError> {
    database
        .write_unique::<Entity>(Model {
            id: 0,
            record: Some(secret_context.to_bytes()),
            failed_attempts: i32::from(failed_attempts),
        })
        .await
}

/// How many attempts in a row have failed; `None` once they are used up, when no PIN may be
/// checked.
///
/// Checked before every attempt, not only counted after a wrong one: the count reaches the limit
/// before the reset it triggers, and a reset can fail. Were the PIN still checked then, every
/// further guess would trigger another failing reset, and a right guess would clear the count.
///
/// Read fail-closed: a count outside `0..=TOTAL_ATTEMPTS` is read as used up, never as zero. Read
/// from the database on every attempt, not kept in memory: the stored count is the one that
/// survives the app being killed between attempts.
async fn failed_attempts(database: &Database) -> Result<Option<u8>, WalletError> {
    let stored = database.read_unique::<Entity>().await?.failed_attempts;
    Ok(match u8::try_from(stored) {
        Ok(count) if count < TOTAL_ATTEMPTS => Some(count),
        Ok(TOTAL_ATTEMPTS) => {
            log::warn!("PIN attempts already exhausted; the PIN is not checked");
            None
        }
        _ => {
            log::error!(
                "Stored PIN failure count is {stored}, outside 0..={TOTAL_ATTEMPTS}; treating attempts as exhausted"
            );
            None
        }
    })
}

/// Counts one failed attempt after `failed` earlier ones, and reports how many are left; `0`
/// means the caller is to reset the app.
///
/// Persisted before the app is reset, not after: if the reset fails or the app dies first, the
/// count is already at the limit, so no PIN is checked again until a reset succeeds.
async fn count_failure(
    database: &mut Database,
    secret_context: &SecretContext,
    failed: u8,
) -> Result<u8, WalletError> {
    let failed = failed + 1;
    write_state(database, secret_context, failed).await?;
    let remaining = TOTAL_ATTEMPTS - failed;
    if remaining == 0 {
        log::warn!("PIN attempts exhausted");
    } else {
        log::info!("PIN attempt failed, {remaining} attempt(s) left");
    }
    Ok(remaining)
}

/// The selector of [`PinStatusObservable`].
fn pin_status(record: PinRecord) -> PinStatus {
    match record {
        None => PinStatus::NotSet,
        Some(_) => PinStatus::Enabled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// A [`PinManager`] together with the database it borrows, the way `WalletApp` holds them.
    struct Fixture {
        database: Database,
        manager: PinManager,
    }

    impl Fixture {
        /// A manager loaded from an empty database.
        async fn new() -> Self {
            Self::with(Model::default()).await
        }

        /// A manager loaded from a database whose PIN row is `stored`.
        async fn with(stored: Model) -> Self {
            let mut f = Self::unloaded(stored).await;
            f.manager.load(&f.database).await.unwrap();
            f
        }

        /// A manager not loaded yet, beside a database whose PIN row is `stored`.
        async fn unloaded(stored: Model) -> Self {
            let mut database = Database::new_memory_db().await.unwrap();
            database.write_unique::<Entity>(stored).await.unwrap();
            Self {
                database,
                manager: PinManager::new(),
            }
        }

        async fn create(&mut self, pin: &[u8]) -> Result<(), WalletError> {
            self.manager.create(&mut self.database, pin).await
        }

        async fn update_pin(
            &mut self,
            old_pin: &[u8],
            new_pin: &[u8],
        ) -> Result<PinAttemptResult, WalletError> {
            self.manager
                .update_pin(&mut self.database, old_pin, new_pin)
                .await
        }

        async fn verify_pin(&mut self, pin: &[u8]) -> Result<PinAttemptResult, WalletError> {
            self.manager.verify_pin(&mut self.database, pin).await
        }

        fn status(&self) -> PinStatus {
            self.manager.status()
        }

        /// A manager loaded afresh from the same database, as a restart would.
        async fn reloaded(&self) -> PinManager {
            let mut manager = PinManager::new();
            manager.load(&self.database).await.unwrap();
            manager
        }

        async fn stored(&self) -> Model {
            self.database.read_unique::<Entity>().await.unwrap()
        }

        async fn store_failed_attempts(&mut self, failed_attempts: i32) {
            let mut model = self.stored().await;
            model.failed_attempts = failed_attempts;
            self.database.write_unique::<Entity>(model).await.unwrap();
        }
    }

    fn row(record: Option<Vec<u8>>, failed_attempts: i32) -> Model {
        Model {
            id: 0,
            record,
            failed_attempts,
        }
    }

    #[tokio::test]
    async fn a_manager_has_no_pin_until_loaded() {
        assert_eq!(PinManager::new().status(), PinStatus::NotSet);
    }

    #[tokio::test]
    async fn an_empty_database_has_no_pin() {
        let mut f = Fixture::new().await;

        assert_eq!(f.status(), PinStatus::NotSet);
        assert!(matches!(
            f.verify_pin(PIN).await,
            Err(WalletError::PinNotSet)
        ));
    }

    /// The status is derived from the record rather than kept beside it, so this covers every
    /// way it changes: a PIN created, a PIN updated, and a load.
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
        f.update_pin(PIN, NEW_PIN).await.unwrap();
        f.manager.load(&f.database).await.unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [
                PinStatus::NotSet,
                PinStatus::Enabled,
                PinStatus::Enabled,
                PinStatus::Enabled,
            ]
        );
    }

    #[tokio::test]
    async fn create_pin_stores_the_record_and_verifies_pin() {
        let mut f = Fixture::new().await;

        f.create(PIN).await.unwrap();

        assert_eq!(f.status(), PinStatus::Enabled);
        assert!(f.stored().await.record.is_some());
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

        assert!(matches!(result, Err(WalletError::PinAlreadySet)));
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
        f.database.fail_writes = true;

        assert!(matches!(f.create(PIN).await, Err(WalletError::Database(_))));
        assert_eq!(f.status(), PinStatus::NotSet);
        assert_eq!(f.stored().await.record, None);
    }

    /// A count stored with no PIN belongs to no PIN: the new one starts with every attempt.
    #[tokio::test]
    async fn create_pin_starts_with_every_attempt() {
        let mut f = Fixture::with(row(None, i32::from(TOTAL_ATTEMPTS))).await;

        f.create(PIN).await.unwrap();

        assert_eq!(f.stored().await.failed_attempts, 0);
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

        f.database.fail_writes = true;
        assert!(f.update_pin(PIN, NEW_PIN).await.is_err());
        f.database.fail_writes = false;

        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
        let mut reloaded = f.reloaded().await;
        assert!(matches!(
            reloaded.verify_pin(&mut f.database, PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }

    #[tokio::test]
    async fn update_pin_fails_when_pin_does_not_exist() {
        let mut f = Fixture::new().await;

        assert!(matches!(
            f.update_pin(PIN, NEW_PIN).await,
            Err(WalletError::PinNotSet)
        ));
    }

    #[tokio::test]
    async fn the_record_is_loaded_from_the_database() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        let mut reloaded = f.reloaded().await;

        assert_eq!(reloaded.status(), PinStatus::Enabled);
        assert!(matches!(
            reloaded.verify_pin(&mut f.database, PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }

    /// A record that does not decode fails to load, leaves the record in memory as it was, and
    /// writes nothing: `WalletApp` then keeps the stored data closed, so no operation reaches it.
    #[tokio::test]
    async fn a_record_that_does_not_decode_fails_to_load_and_is_left_alone() {
        let stored = row(Some(b"not a record".to_vec()), 0);
        let mut f = Fixture::unloaded(stored.clone()).await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_in_observer = seen.clone();
        let _subscription = f.manager.pin_status().subscribe_with_callback(
            move |status| seen_in_observer.lock().unwrap().push(status),
            |_| {},
        );

        assert!(matches!(
            f.manager.load(&f.database).await,
            Err(WalletError::PinRecordUndecodable)
        ));

        assert_eq!(*seen.lock().unwrap(), [PinStatus::NotSet]);
        assert_eq!(f.stored().await, stored);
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

        assert_eq!(f.stored().await.failed_attempts, i32::from(TOTAL_ATTEMPTS));
    }

    /// A failed attempt whose count cannot be written is an error, not a free guess.
    #[tokio::test]
    async fn a_failed_attempt_whose_count_cannot_be_written_is_an_error() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();
        f.database.fail_writes = true;

        assert!(matches!(
            f.verify_pin(WRONG_PIN).await,
            Err(WalletError::Database(_))
        ));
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
        let stored = f.stored().await;

        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Failed(0))
        ));
        assert!(matches!(
            f.update_pin(PIN, NEW_PIN).await,
            Ok(PinAttemptResult::Failed(0))
        ));

        assert_eq!(f.stored().await, stored);
    }

    /// A count outside `0..=TOTAL_ATTEMPTS` is read as exhausted, never as zero: neither one past
    /// the limit, nor one at the maximum of a byte or of the column, nor a negative one.
    #[tokio::test]
    async fn a_count_out_of_range_is_read_as_exhausted() {
        for stored in [
            i32::from(TOTAL_ATTEMPTS) + 1,
            i32::from(u8::MAX),
            i32::from(u8::MAX) + 1,
            i32::MAX,
            -1,
            i32::MIN,
        ] {
            let mut f = Fixture::new().await;
            f.create(PIN).await.unwrap();

            f.store_failed_attempts(stored).await;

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
        assert_eq!(f.stored().await.failed_attempts, 1);

        // Correct pin → clears the count
        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
        assert_eq!(f.stored().await.failed_attempts, 0);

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
        assert_eq!(f.stored().await.failed_attempts, 1);

        // Update with correct old pin → clears the count
        f.update_pin(PIN, NEW_PIN).await.unwrap();
        assert_eq!(f.stored().await.failed_attempts, 0);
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
        assert_eq!(f.stored().await.record, None);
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

        assert_eq!(f.stored().await.failed_attempts, 0);
        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }
}
