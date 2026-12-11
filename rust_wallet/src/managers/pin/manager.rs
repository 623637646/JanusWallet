use crate::{
    error::WalletError,
    managers::pin,
    published::{Published, PublishedObservable},
    storage::{
        db::Repository,
        secure_storage::{SecureStorage, SecureStorageError},
    },
};
use rust_secret::secret_context::{DeviceSecret, SecretContext, UnlockError};
use rx_rust::{observable::ObservableExt, operators::transforming::map::Map};
use thiserror::Error;
use zeroize::Zeroizing;

/// An operation the current PIN state does not allow, or stored PIN data that cannot be used.
#[derive(Error, Debug)]
pub enum PinError {
    /// Creating a PIN while one is set.
    #[error("A PIN is already set")]
    PinAlreadySet,

    /// Deleting, updating or verifying the PIN while none is set.
    #[error("No PIN is set")]
    PinNotSet,

    /// The stored secret context or device secret cannot be used. Which one is logged where it
    /// is detected; callers handle both the same way.
    #[error("Stored PIN data is corrupted")]
    CorruptedPinData,
}

/// Outcome of a PIN check.
pub enum PinAttemptResult {
    Success,
    /// Wrong PIN; carries the remaining attempts. `0` means the limit was
    /// hit, and [`crate::app::WalletApp`] has reset the app before returning it.
    Failed(u8),
}

/// What [`PinManager::has_pin`] returns: whether a PIN is set, derived from the secret context,
/// which a consumer can follow but not change.
///
/// Named rather than boxed: its selector captures nothing, so it is a plain function pointer and
/// the whole pipeline can be written out.
pub type HasPin = Map<
    Option<SecretContext>,
    PublishedObservable<Option<SecretContext>>,
    fn(Option<SecretContext>) -> bool,
>;

const KEY_NAME_DEVICE_SECRET: &str = "hardware_based_device_secret";
const KEY_NAME_NUMBER_OF_PIN_FAILED: &str = "number_of_pin_failed";

/// How many failed PIN attempts in a row trigger a full app reset.
pub(crate) const TOTAL_ATTEMPTS: u8 = 3;

/// Creates, verifies and rotates the user's PIN.
///
/// The PIN never touches disk: it locks a [`SecretContext`] stored in the
/// database, mixed with a random device secret held in secure storage, which also seals the
/// context. Only a PIN the seal proves wrong counts as a failed attempt; a device secret that
/// does not open the seal is reported as [`PinError::CorruptedPinData`] and never counted.
/// After `TOTAL_ATTEMPTS` (3) consecutive failures the attempt reports `Failed(0)`, and
/// [`crate::app::WalletApp`] resets the app.
///
/// Owned by `WalletApp`, which lends it the repository and secure storage on every call. Every
/// method that changes PIN state takes `&mut self`, so two of them can never interleave: that is
/// what keeps two concurrent calls from each generating a device secret of their own. Use it
/// through `WalletApp`'s PIN methods, such as
/// [`WalletApp::verify_pin`](crate::app::WalletApp::verify_pin).
pub struct PinManager {
    /// `None` until the user sets a PIN. Only [`Published::set`], on `&mut self`, changes it, and
    /// [`has_pin`](Self::has_pin) is derived from it, so every change reaches its subscribers.
    secret_context: Published<Option<SecretContext>>,
}

impl PinManager {
    pub(crate) async fn new(repository: &impl Repository) -> Result<Self, WalletError> {
        let model = repository.read_unique::<pin::Entity>().await?;
        // Reported rather than asserted: stored data that cannot be read would otherwise panic on
        // every start, with no way out of it, and silently treating it as "no PIN set" would drop
        // the PIN protection altogether. Only the framing can be checked here: whether the seal
        // opens is known once the device secret is read, at the first PIN operation.
        let secret_context = match model.secret_context_data {
            Some(value) => Some(SecretContext::from_bytes(&value).ok_or_else(|| {
                log::error!("Stored PIN data could not be read");
                PinError::CorruptedPinData
            })?),
            None => None,
        };
        Ok(Self {
            secret_context: Published::new(secret_context),
        })
    }

    /// Whether a PIN is set; replays the latest value.
    pub(crate) fn has_pin(&self) -> HasPin {
        self.secret_context
            .observable()
            .map(is_pin_set as fn(_) -> _)
    }

    /// Back to "no PIN set" after the repository and secure storage have been wiped.
    pub(crate) fn reset_to_default(&mut self) {
        self.secret_context.set(None);
    }

    /// Sets the initial PIN. Errors with [`PinError::PinAlreadySet`] if one exists.
    pub(crate) async fn create(
        &mut self,
        repository: &mut impl Repository,
        secure_storage: &mut impl SecureStorage,
        pin: &[u8],
    ) -> Result<(), WalletError> {
        if self.secret_context.value().is_some() {
            return Err(PinError::PinAlreadySet.into());
        }
        let secret_context = {
            let device_secret = new_device_secret(secure_storage).await?;
            SecretContext::new(pin, &device_secret)
        };
        // A new PIN starts with every attempt. A count left behind by an earlier PIN, which
        // `delete_pin` could not remove, must not carry over to this one.
        remove_pin_failed_count(secure_storage).await?;

        let mut model = pin::Model::default();
        model.secret_context_data = Some(secret_context.to_bytes());
        repository.write_unique::<pin::Entity>(model).await?;
        self.secret_context.set(Some(secret_context));
        log::info!("PIN created");
        Ok(())
    }

    /// Removes the PIN, then the device secret and the failure counter.
    ///
    /// The PIN record goes first: while it is stored, the device secret is what unlocks it, so
    /// removing the secret first and then failing to write the record would lock the user out.
    /// Once the record is gone, the secret and the counter are harmless leftovers: `create`
    /// replaces the secret and clears the counter. So a failure to remove them is logged, not
    /// returned, since the PIN the caller asked to delete is deleted.
    pub(crate) async fn delete_pin(
        &mut self,
        repository: &mut impl Repository,
        secure_storage: &mut impl SecureStorage,
    ) -> Result<(), WalletError> {
        if self.secret_context.value().is_none() {
            return Err(PinError::PinNotSet.into());
        }

        let mut model = pin::Model::default();
        model.secret_context_data = None;
        repository.write_unique::<pin::Entity>(model).await?;
        self.secret_context.set(None);
        log::info!("PIN deleted");

        if let Err(error) = remove_pin_failed_count(secure_storage).await {
            log::warn!("PIN deleted, but its failure count was left behind: {error}");
        }
        if let Err(error) = remove_device_secret(secure_storage).await {
            log::warn!("PIN deleted, but the device secret was left behind: {error}");
        }
        Ok(())
    }

    /// Replaces the PIN. A wrong `old_pin` counts as a failed attempt.
    pub(crate) async fn update_pin(
        &mut self,
        repository: &mut impl Repository,
        secure_storage: &mut impl SecureStorage,
        old_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<PinAttemptResult, WalletError> {
        let Some(secret_context) = self.secret_context.value() else {
            return Err(PinError::PinNotSet.into());
        };
        // A new context: the stored one only changes once the new one is persisted.
        let updated = {
            let device_secret = device_secret(secure_storage).await?;
            secret_context.update_pin(old_pin, new_pin, &device_secret)
        };
        let secret_context = match updated {
            Ok(secret_context) => secret_context,
            Err(error) => return unlock_failed(secure_storage, error).await,
        };
        remove_pin_failed_count(secure_storage).await?;

        let mut model = pin::Model::default();
        model.secret_context_data = Some(secret_context.to_bytes());
        repository.write_unique::<pin::Entity>(model).await?;
        self.secret_context.set(Some(secret_context));
        log::info!("PIN updated");
        Ok(PinAttemptResult::Success)
    }

    /// Checks `pin`; success clears the failure counter.
    ///
    /// `&mut self` although the PIN itself does not change: a check reads and writes the failure
    /// counter, so it must not interleave with any other PIN operation either.
    pub(crate) async fn verify_pin(
        &mut self,
        secure_storage: &mut impl SecureStorage,
        pin: &[u8],
    ) -> Result<PinAttemptResult, WalletError> {
        let Some(secret_context) = self.secret_context.value() else {
            return Err(PinError::PinNotSet.into());
        };
        let verified = {
            let device_secret = device_secret(secure_storage).await?;
            secret_context.verify_pin(pin, &device_secret)
        };
        match verified {
            Ok(()) => {
                remove_pin_failed_count(secure_storage).await?;
                Ok(PinAttemptResult::Success)
            }
            Err(error) => unlock_failed(secure_storage, error).await,
        }
    }
}

/// The outcome of an attempt that did not unlock the context.
///
/// Only [`UnlockError::WrongPin`] is a failed attempt. [`UnlockError::Corrupted`] means the
/// device secret does not open the seal (it is not the one the PIN was created with, or the
/// stored context was altered), so no PIN could succeed: counting it would wear the attempts
/// down to a full reset for a fault the user cannot fix by typing. It is reported instead, and
/// the count is left alone.
async fn unlock_failed(
    secure_storage: &mut impl SecureStorage,
    error: UnlockError,
) -> Result<PinAttemptResult, WalletError> {
    match error {
        UnlockError::WrongPin => Ok(PinAttemptResult::Failed(
            handle_pin_failed(secure_storage).await?,
        )),
        UnlockError::Corrupted => {
            log::error!("The device secret does not open the stored PIN data");
            Err(PinError::CorruptedPinData.into())
        }
    }
}

/// Reads the device secret of the PIN that is set.
///
/// Zeroized on drop, so it is wiped on every path out of the caller, early returns and
/// panics included. Callers keep it in a block that ends right after use.
///
/// Never generates one: only [`new_device_secret`], called by `create`, does. A secret that is
/// missing or not exactly 32 bytes is reported as [`PinError::CorruptedPinData`] and left as it
/// is. The stored PIN data is locked under the original secret, so a fresh one could never
/// unlock it: every attempt would count as a wrong PIN until the app reset itself. A secret goes
/// missing, for one, when a backup restores the database to a new device but not the keychain
/// item, which never leaves the device it was made on.
async fn device_secret(
    secure_storage: &mut impl SecureStorage,
) -> Result<Zeroizing<DeviceSecret>, WalletError> {
    let Some(stored) = secure_storage
        .read(KEY_NAME_DEVICE_SECRET.to_owned())
        .await?
    else {
        log::error!("A PIN is set, but its device secret is missing");
        return Err(PinError::CorruptedPinData.into());
    };
    let stored = Zeroizing::new(stored);
    let mut device_secret = Zeroizing::new(DeviceSecret::default());
    if stored.len() != device_secret.len() {
        log::error!(
            "Stored device secret is {} bytes, expected {}",
            stored.len(),
            device_secret.len()
        );
        return Err(PinError::CorruptedPinData.into());
    }
    device_secret.copy_from_slice(&stored);
    Ok(device_secret)
}

/// Generates a device secret for a new PIN and stores it, replacing any left behind by an
/// earlier PIN that `delete_pin` or a reset could not remove. That one locks nothing any more,
/// so a fresh secret per PIN costs nothing, and a copy of an old PIN record cannot be unlocked
/// with the new one.
async fn new_device_secret(
    secure_storage: &mut impl SecureStorage,
) -> Result<Zeroizing<DeviceSecret>, WalletError> {
    let device_secret = SecretContext::generate_device_secret();
    // The copy handed to secure storage crosses the bridge to the host, which owns it from
    // then on, so it cannot be zeroized here. Every copy Rust keeps is.
    secure_storage
        .write(
            KEY_NAME_DEVICE_SECRET.to_owned(),
            Some(device_secret.to_vec()),
        )
        .await?;
    Ok(device_secret)
}

async fn remove_device_secret(
    secure_storage: &mut impl SecureStorage,
) -> Result<(), SecureStorageError> {
    secure_storage
        .write(KEY_NAME_DEVICE_SECRET.to_owned(), None)
        .await
}

/// Counts one failed attempt and reports how many are left; `0` means the caller is to reset the
/// app.
async fn handle_pin_failed(
    secure_storage: &mut impl SecureStorage,
) -> Result<u8, SecureStorageError> {
    let stored = secure_storage
        .read(KEY_NAME_NUMBER_OF_PIN_FAILED.to_owned())
        .await?;
    let failed = match stored.as_deref() {
        None => 0,
        Some(&[count]) => count,
        // The count is one byte. Any other length is fail-closed: read as exhausted, not as
        // zero, so a damaged counter cannot hand out a fresh set of attempts.
        Some(other) => {
            log::error!(
                "Stored PIN failure count is {} bytes, expected 1; treating attempts as exhausted",
                other.len()
            );
            TOTAL_ATTEMPTS
        }
    };
    // Saturating and capped: a stored count at the maximum of its type would otherwise wrap
    // back to zero and hand out a fresh set of attempts.
    let failed = failed.saturating_add(1).min(TOTAL_ATTEMPTS);
    // Persisted before the app is reset, not after: if the reset fails or the app dies first,
    // the count is already at the limit, so the next attempt resets again instead of letting
    // the PIN be guessed three more times.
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

/// The selector of [`HasPin`].
fn is_pin_set(secret_context: Option<SecretContext>) -> bool {
    secret_context.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{
        db::{Database, RepositoryError},
        secure_storage::{SecureStorageError, mock_secure_storage::MockSecureStorage},
    };
    use sea_orm::{EntityTrait, IntoActiveModel, PrimaryKeyTrait};
    use std::sync::{Arc, Mutex};

    const PIN: &[u8] = b"123456";
    const NEW_PIN: &[u8] = b"654321";
    const WRONG_PIN: &[u8] = b"111111";

    /// A [`Database`] whose writes can be made to fail mid-test.
    struct FailingWrites {
        inner: Database,
        fail: bool,
    }

    impl FailingWrites {
        fn new(inner: Database) -> Self {
            Self { inner, fail: false }
        }

        fn fail_writes(&mut self, fail: bool) {
            self.fail = fail;
        }
    }

    impl Repository for FailingWrites {
        async fn read_unique<T>(&self) -> Result<T::Model, RepositoryError>
        where
            T: EntityTrait,
            T::Model: IntoActiveModel<T::ActiveModel> + Default,
            T::ActiveModel: Send,
            <T::PrimaryKey as PrimaryKeyTrait>::ValueType: From<u8>,
        {
            self.inner.read_unique::<T>().await
        }

        async fn write_unique<T>(&mut self, model: T::Model) -> Result<(), RepositoryError>
        where
            T: EntityTrait,
            T::Model: IntoActiveModel<T::ActiveModel>,
            T::ActiveModel: Send,
        {
            if self.fail {
                Err(RepositoryError::IOError(std::io::Error::other(
                    "write denied",
                )))
            } else {
                self.inner.write_unique::<T>(model).await
            }
        }

        async fn reset(&mut self) -> Result<(), RepositoryError> {
            self.inner.reset().await
        }
    }

    /// A [`PinManager`] together with the resources it borrows, the way `WalletApp` holds them.
    struct Fixture<R = Database> {
        repository: R,
        secure_storage: MockSecureStorage,
        manager: PinManager,
    }

    impl Fixture {
        async fn new() -> Self {
            Self::with(
                Database::new_memory_db().await.unwrap(),
                MockSecureStorage::new(),
            )
            .await
        }
    }

    impl<R: Repository> Fixture<R> {
        async fn with(repository: R, secure_storage: MockSecureStorage) -> Self {
            let manager = PinManager::new(&repository).await.unwrap();
            Self {
                repository,
                secure_storage,
                manager,
            }
        }

        async fn create(&mut self, pin: &[u8]) -> Result<(), WalletError> {
            self.manager
                .create(&mut self.repository, &mut self.secure_storage, pin)
                .await
        }

        async fn delete_pin(&mut self) -> Result<(), WalletError> {
            self.manager
                .delete_pin(&mut self.repository, &mut self.secure_storage)
                .await
        }

        async fn update_pin(
            &mut self,
            old_pin: &[u8],
            new_pin: &[u8],
        ) -> Result<PinAttemptResult, WalletError> {
            self.manager
                .update_pin(
                    &mut self.repository,
                    &mut self.secure_storage,
                    old_pin,
                    new_pin,
                )
                .await
        }

        async fn verify_pin(&mut self, pin: &[u8]) -> Result<PinAttemptResult, WalletError> {
            self.manager.verify_pin(&mut self.secure_storage, pin).await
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

        assert!(f.manager.secret_context.value().is_none());
        assert!(matches!(
            f.verify_pin(PIN).await,
            Err(WalletError::PinError(PinError::PinNotSet))
        ));
    }

    /// `has_pin` is derived from the secret context rather than kept beside it, so this covers
    /// every way it changes: loaded at startup, a PIN created, a PIN deleted, and a full app
    /// reset.
    #[tokio::test]
    async fn has_pin_follows_the_secret_context() {
        let mut f = Fixture::new().await;

        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_in_observer = seen.clone();
        let _subscription = f.manager.has_pin().subscribe_with_callback(
            move |has_pin| seen_in_observer.lock().unwrap().push(has_pin),
            |_| {},
        );

        // Subscribing takes the current value.
        assert_eq!(*seen.lock().unwrap(), [false]);

        f.create(PIN).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [false, true]);

        f.delete_pin().await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [false, true, false]);

        f.create(PIN).await.unwrap();
        f.manager.reset_to_default();
        assert_eq!(*seen.lock().unwrap(), [false, true, false, true, false]);
    }

    #[tokio::test]
    async fn create_pin_stores_secret_context_and_verifies_pin() {
        let mut f = Fixture::new().await;

        f.create(PIN).await.unwrap();

        assert!(f.manager.secret_context.value().is_some());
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
            Err(WalletError::PinError(PinError::PinAlreadySet))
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
    async fn delete_pin_clears_secret_context() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        f.delete_pin().await.unwrap();

        assert!(f.manager.secret_context.value().is_none());
        assert!(matches!(
            f.verify_pin(PIN).await,
            Err(WalletError::PinError(PinError::PinNotSet))
        ));
    }

    #[tokio::test]
    async fn delete_pin_removes_the_device_secret_and_the_failure_count() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();
        f.verify_pin(WRONG_PIN).await.unwrap();

        f.delete_pin().await.unwrap();

        for key in [KEY_NAME_DEVICE_SECRET, KEY_NAME_NUMBER_OF_PIN_FAILED] {
            assert_eq!(f.stored(key).await, None);
        }
    }

    /// The device secret is what unlocks the stored PIN, so it must outlive a failed attempt to
    /// remove the PIN record: the PIN is still set afterwards and still verifies.
    #[tokio::test]
    async fn delete_pin_keeps_the_device_secret_when_the_record_cannot_be_removed() {
        let repository = FailingWrites::new(Database::new_memory_db().await.unwrap());
        let mut f = Fixture::with(repository, MockSecureStorage::new()).await;
        f.create(PIN).await.unwrap();

        f.repository.fail_writes(true);
        assert!(matches!(f.delete_pin().await, Err(WalletError::DBError(_))));
        f.repository.fail_writes(false);

        assert!(f.manager.secret_context.value().is_some());
        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }

    /// Once the record is gone the PIN is deleted, whatever happens to the leftovers: a new PIN
    /// replaces the device secret and starts with every attempt.
    #[tokio::test]
    async fn delete_pin_succeeds_when_the_leftovers_cannot_be_removed() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();
        for _ in 1..TOTAL_ATTEMPTS {
            f.verify_pin(WRONG_PIN).await.unwrap();
        }

        f.secure_storage.fail_writes(true);
        f.delete_pin().await.unwrap();
        f.secure_storage.fail_writes(false);
        assert!(f.manager.secret_context.value().is_none());

        f.create(NEW_PIN).await.unwrap();
        assert!(matches!(
            f.verify_pin(WRONG_PIN).await,
            Ok(PinAttemptResult::Failed(remaining)) if remaining == TOTAL_ATTEMPTS - 1
        ));
        assert!(matches!(
            f.verify_pin(NEW_PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }

    #[tokio::test]
    async fn delete_pin_fails_when_pin_does_not_exist() {
        let mut f = Fixture::new().await;

        assert!(matches!(
            f.delete_pin().await,
            Err(WalletError::PinError(PinError::PinNotSet))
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

    #[tokio::test]
    async fn update_pin_fails_when_pin_does_not_exist() {
        let mut f = Fixture::new().await;

        assert!(matches!(
            f.update_pin(PIN, NEW_PIN).await,
            Err(WalletError::PinError(PinError::PinNotSet))
        ));
    }

    #[tokio::test]
    async fn pin_state_is_loaded_from_repository() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        let mut reloaded = PinManager::new(&f.repository).await.unwrap();

        assert!(reloaded.secret_context.value().is_some());
        assert!(matches!(
            reloaded.verify_pin(&mut f.secure_storage, PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }

    #[tokio::test]
    async fn create_pin_fails_when_device_secret_cannot_be_persisted() {
        let mut f = Fixture::with(
            Database::new_memory_db().await.unwrap(),
            MockSecureStorage::new_failing(false, true),
        )
        .await;

        assert!(matches!(
            f.create(PIN).await,
            Err(WalletError::SecureStorageError(
                SecureStorageError::WriteFailed(_)
            ))
        ));
        assert!(f.manager.secret_context.value().is_none());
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
    /// failed, or the app died first — does not hand out three fresh attempts on the next start.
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

        // Nothing was reset here, so a further attempt reports exhaustion again instead of
        // granting more.
        assert!(matches!(
            f.verify_pin(WRONG_PIN).await,
            Ok(PinAttemptResult::Failed(0))
        ));
    }

    /// A stored count at the maximum of its type must not wrap back to zero and restore the
    /// attempts it was meant to have used up.
    #[tokio::test]
    async fn a_count_at_the_type_maximum_does_not_wrap_around() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        f.store(KEY_NAME_NUMBER_OF_PIN_FAILED, vec![u8::MAX]).await;

        assert!(matches!(
            f.verify_pin(WRONG_PIN).await,
            Ok(PinAttemptResult::Failed(0))
        ));
        assert_eq!(
            f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await,
            Some(vec![TOTAL_ATTEMPTS])
        );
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
                f.verify_pin(WRONG_PIN).await,
                Ok(PinAttemptResult::Failed(0))
            ));
        }
    }

    /// A stored device secret of the wrong length is reported and kept, not replaced: the PIN
    /// data is locked under it, so a fresh secret would lock the user out for good.
    #[tokio::test]
    async fn a_device_secret_of_the_wrong_length_is_reported() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        f.store(KEY_NAME_DEVICE_SECRET, vec![0x11; 31]).await;

        assert!(matches!(
            f.verify_pin(PIN).await,
            Err(WalletError::PinError(PinError::CorruptedPinData))
        ));
        assert_eq!(f.stored(KEY_NAME_DEVICE_SECRET).await, Some(vec![0x11; 31]));
    }

    /// A device secret gone missing while a PIN is set, as after a backup restored the database
    /// but not the keychain, is reported, never generated afresh: a new secret could not unlock
    /// the stored PIN, so even the right PIN would count as wrong until the app reset itself.
    #[tokio::test]
    async fn a_missing_device_secret_is_reported_not_generated() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        f.secure_storage
            .write(KEY_NAME_DEVICE_SECRET.to_owned(), None)
            .await
            .unwrap();

        assert!(matches!(
            f.verify_pin(PIN).await,
            Err(WalletError::PinError(PinError::CorruptedPinData))
        ));
        assert!(matches!(
            f.update_pin(PIN, NEW_PIN).await,
            Err(WalletError::PinError(PinError::CorruptedPinData))
        ));
        assert_eq!(f.stored(KEY_NAME_DEVICE_SECRET).await, None);
        assert_eq!(f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await, None);
    }

    /// A device secret that is there but does not open the stored PIN data, as when it went out
    /// of step with the database, is reported and never counted: no PIN could succeed, so
    /// counting would wear the attempts down to a full reset however often the user got it right.
    #[tokio::test]
    async fn a_device_secret_that_does_not_open_the_pin_data_is_reported_not_counted() {
        let mut f = Fixture::new().await;
        f.create(PIN).await.unwrap();

        f.store(KEY_NAME_DEVICE_SECRET, vec![0x11; 32]).await;

        for _ in 0..=TOTAL_ATTEMPTS {
            assert!(matches!(
                f.verify_pin(PIN).await,
                Err(WalletError::PinError(PinError::CorruptedPinData))
            ));
            assert!(matches!(
                f.update_pin(PIN, NEW_PIN).await,
                Err(WalletError::PinError(PinError::CorruptedPinData))
            ));
        }
        assert_eq!(f.stored(KEY_NAME_NUMBER_OF_PIN_FAILED).await, None);
        assert!(f.manager.secret_context.value().is_some());
    }

    /// Every PIN gets a device secret of its own, so a secret left behind by an earlier PIN is
    /// replaced rather than reused.
    #[tokio::test]
    async fn create_pin_replaces_a_leftover_device_secret() {
        let mut f = Fixture::new().await;
        f.store(KEY_NAME_DEVICE_SECRET, vec![0x11; 32]).await;

        f.create(PIN).await.unwrap();

        let stored = f.stored(KEY_NAME_DEVICE_SECRET).await.unwrap();
        assert_eq!(stored.len(), 32);
        assert_ne!(stored, vec![0x11; 32]);
        assert!(matches!(
            f.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));
    }

    /// Stored PIN data that cannot be read is reported, not asserted: a panic would happen on
    /// every start, and treating it as "no PIN set" would drop the protection.
    #[tokio::test]
    async fn corrupted_stored_pin_data_is_reported() {
        let mut db = Database::new_memory_db().await.unwrap();
        let mut model = pin::Model::default();
        model.secret_context_data = Some(b"not a secret context".to_vec());
        db.write_unique::<pin::Entity>(model).await.unwrap();

        assert!(matches!(
            PinManager::new(&db).await,
            Err(WalletError::PinError(PinError::CorruptedPinData))
        ));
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
}
