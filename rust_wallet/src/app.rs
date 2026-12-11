use crate::{
    error::WalletError,
    managers::{
        app_mode::{
            entities::AppMode,
            manager::{AppModeManager, AppModeObservable},
        },
        localization::{
            entities::Language,
            manager::{LanguageObservable, LocalizationManager, TextLookup},
        },
        pin::manager::{PinAttemptResult, PinManager, PinStatusObservable},
    },
    storage::{
        db::{Database, Repository},
        secure_storage::{
            HostSecureStorage, SecureStorage, SecureStorageCleaner, SecureStorageReader,
            SecureStorageWriter,
        },
    },
};
use bon::bon;
use std::{collections::HashMap, path::PathBuf};

/// Top-level container owning every manager and their shared dependencies.
///
/// # Ownership and concurrency
///
/// `WalletApp` is the single owner of all wallet state and of the only handles to the database
/// and to secure storage, neither of which is `Clone`. Managers hold no handle of their own:
/// `WalletApp` lends them the ones a call needs. Every method that changes state takes
/// `&mut self`, so whoever embeds `WalletApp` has to give it exclusive access for the call, and
/// two changes can never interleave. Methods that only hand out observables take `&self`.
///
/// Keep it that way: never clone a handle, and never move one into a spawned task or a
/// subscription callback, since either would let a change bypass `&mut self`.
///
/// Build it with the generated builder (`bon`). All secure-storage
/// operations are delegated to closures supplied by the host (Dart).
///
/// ```no_run
/// use rust_wallet::app::WalletApp;
/// use rust_wallet::managers::app_mode::entities::AppMode;
/// use rust_wallet::storage::secure_storage::{
///     SecureStorageCleaner, SecureStorageReader, SecureStorageWriter,
/// };
///
/// # async fn example() -> Result<(), rust_wallet::error::WalletError> {
/// let writer: SecureStorageWriter = Box::new(|_key, _data| Box::pin(async { Ok(()) }));
/// let reader: SecureStorageReader = Box::new(|_key| Box::pin(async { Ok(None) }));
/// let cleaner: SecureStorageCleaner = Box::new(|| Box::pin(async { Ok(()) }));
///
/// let mut app = WalletApp::builder()
///     .working_dir("/path/to/app/data".into())
///     .secure_storage_writer(writer)
///     .secure_storage_reader(reader)
///     .secure_storage_cleaner(cleaner)
///     .build()
///     .await?;
///
/// app.set_app_mode(AppMode::ColdWallet).await?;
/// # Ok(()) }
/// ```
pub struct WalletApp {
    database: Database,
    secure_storage: HostSecureStorage,
    app_mode_manager: AppModeManager,
    localization_manager: LocalizationManager,
    pin_manager: PinManager,
}

#[bon]
impl WalletApp {
    /// Opens the database under `working_dir` and loads persisted state into every manager.
    ///
    /// With no database yet, this is a fresh install, and secure storage is cleared before the
    /// database is created. Secure storage can outlive the app's files (the iOS keychain survives
    /// an uninstall), and without the database it was kept beside, it belongs to nothing: a PIN
    /// left there would lock an empty wallet. Cleared first, so a crash before the database exists
    /// clears it again on the next start.
    ///
    /// A PIN record that cannot be loaded does not stop the start: the PIN comes up
    /// [`PinStatus::Unreadable`]. Only a failure to clear secure storage on a fresh install, or
    /// to open the database, is returned.
    ///
    /// [`PinStatus::Unreadable`]: crate::managers::pin::manager::PinStatus::Unreadable
    #[builder]
    pub async fn new(
        working_dir: PathBuf,
        secure_storage_writer: SecureStorageWriter,
        secure_storage_reader: SecureStorageReader,
        secure_storage_cleaner: SecureStorageCleaner,
    ) -> Result<Self, WalletError> {
        let mut secure_storage = HostSecureStorage::new(
            secure_storage_writer,
            secure_storage_reader,
            secure_storage_cleaner,
        );
        if !Database::exists(&working_dir)? {
            log::info!("No database yet: clearing secure storage left from an earlier install");
            secure_storage.clean().await?;
        }
        let database = Database::new(working_dir).await?;
        let app_mode_manager = AppModeManager::new(&database).await?;
        let localization_manager = LocalizationManager::new(&database).await?;
        let pin_manager = PinManager::new(&secure_storage).await;

        Ok(Self {
            database,
            secure_storage,
            app_mode_manager,
            localization_manager,
            pin_manager,
        })
    }
}

/// App mode.
impl WalletApp {
    /// The current mode; replays the latest value to new subscribers.
    ///
    /// ```no_run
    /// # use rust_wallet::app::WalletApp;
    /// # use rx_rust::observable::ObservableExt;
    /// # fn example(app: &WalletApp) {
    /// let _sub = app
    ///     .app_mode()
    ///     .subscribe_with_callback(|mode| println!("mode = {mode:?}"), |_| {});
    /// # }
    /// ```
    pub fn app_mode(&self) -> AppModeObservable {
        self.app_mode_manager.app_mode()
    }

    /// Persists `app_mode` and emits it on [`app_mode`](Self::app_mode).
    pub async fn set_app_mode(&mut self, app_mode: AppMode) -> Result<(), WalletError> {
        self.app_mode_manager
            .set_app_mode(&mut self.database, app_mode)
            .await?;
        Ok(())
    }
}

/// Localization.
impl WalletApp {
    /// The user's explicit choice (`None` = follow the system).
    pub fn language(&self) -> LanguageObservable {
        self.localization_manager.language()
    }

    /// Persists the user's choice; every [`lookup`](Self::lookup) re-emits in it.
    pub async fn set_language(&mut self, language: Option<Language>) -> Result<(), WalletError> {
        self.localization_manager
            .set_language(&mut self.database, language)
            .await?;
        Ok(())
    }

    /// Updates the host locales (BCP-47 tags, most preferred first). Unparseable tags are
    /// ignored.
    pub fn set_system_languages(&mut self, languages: Vec<String>) {
        self.localization_manager
            .set_supported_system_languages(languages);
    }

    /// Resolves `text_id` in the effective language, re-emitting whenever it changes. Fails if
    /// no locale defines the id.
    ///
    /// ```no_run
    /// # use rust_wallet::{app::WalletApp, managers::localization::entities::Language};
    /// # use rx_rust::observable::ObservableExt;
    /// # use std::collections::HashMap;
    /// # async fn example(app: &mut WalletApp) -> Result<(), rust_wallet::error::WalletError> {
    /// app.set_system_languages(vec!["zh-CN".into(), "en".into()]);
    ///
    /// let args = HashMap::from([("attempts".to_string(), "2".to_string())]);
    /// let _sub = app
    ///     .lookup("pin-incorrect".into(), Some(args))
    ///     .subscribe_with_callback(|text| println!("{text}"), |_| {});
    ///
    /// app.set_language(Some(Language::English)).await?; // the stream re-emits in English
    /// # Ok(()) }
    /// ```
    pub fn lookup(&self, text_id: String, args: Option<HashMap<String, String>>) -> TextLookup {
        self.localization_manager.lookup(text_id, args)
    }
}

/// PIN.
impl WalletApp {
    /// The status of the PIN; replays the latest value. While it is
    /// [`PinStatus::Unreadable`] the UI offers only [`retry_loading`](Self::retry_loading) and
    /// [`reset_app`](Self::reset_app).
    ///
    /// [`PinStatus::Unreadable`]: crate::managers::pin::manager::PinStatus::Unreadable
    pub fn pin_status(&self) -> PinStatusObservable {
        self.pin_manager.pin_status()
    }

    /// Loads the PIN record again after it could not be loaded, for a failure that may pass,
    /// such as secure storage busy for a moment. An error if it still cannot be loaded.
    pub async fn retry_loading(&mut self) -> Result<(), WalletError> {
        self.pin_manager
            .retry_loading(&self.secure_storage)
            .await
            .inspect_err(|error| log::warn!("Retried loading the PIN record: {error}"))?;
        Ok(())
    }

    /// Sets the initial PIN. Fails if one exists.
    ///
    /// ```no_run
    /// # use rust_wallet::{app::WalletApp, managers::pin::manager::PinAttemptResult};
    /// # async fn example(app: &mut WalletApp) -> Result<(), rust_wallet::error::WalletError> {
    /// app.create_pin(&[1, 2, 3, 4, 5, 6]).await?;
    ///
    /// match app.verify_pin(&[0, 0, 0, 0, 0, 0]).await? {
    ///     PinAttemptResult::Success => println!("unlocked"),
    ///     PinAttemptResult::Failed(left) => println!("{left} attempts left"),
    /// }
    ///
    /// app.update_pin(&[1, 2, 3, 4, 5, 6], &[6, 5, 4, 3, 2, 1]).await?;
    /// # Ok(()) }
    /// ```
    pub async fn create_pin(&mut self, pin: &[u8]) -> Result<(), WalletError> {
        self.pin_manager.create(&mut self.secure_storage, pin).await
    }

    /// Replaces the PIN. A wrong `old_pin` counts as a failed attempt; the last one resets the
    /// app before this returns.
    pub async fn update_pin(
        &mut self,
        old_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<PinAttemptResult, WalletError> {
        let result = self
            .pin_manager
            .update_pin(&mut self.secure_storage, old_pin, new_pin)
            .await?;
        self.reset_if_attempts_exhausted(result).await
    }

    /// Checks the PIN. A wrong one counts as a failed attempt; the last one resets the app
    /// before this returns.
    pub async fn verify_pin(&mut self, pin: &[u8]) -> Result<PinAttemptResult, WalletError> {
        let result = self
            .pin_manager
            .verify_pin(&mut self.secure_storage, pin)
            .await?;
        self.reset_if_attempts_exhausted(result).await
    }

    /// Resets the app once the attempts are used up, inside the same call that used up the last
    /// one: nothing can run between the attempt and the reset.
    ///
    /// A failed reset is returned, not swallowed. The count is already persisted at the limit,
    /// so no PIN is checked again: every later attempt reports exhaustion and resets again.
    async fn reset_if_attempts_exhausted(
        &mut self,
        result: PinAttemptResult,
    ) -> Result<PinAttemptResult, WalletError> {
        if let PinAttemptResult::Failed(0) = result {
            log::warn!("PIN attempts exhausted, resetting the app");
            self.reset_app().await.inspect_err(|error| {
                log::error!("App reset after exhausted PIN attempts failed: {error}");
            })?;
        }
        Ok(result)
    }
}

/// Reset.
impl WalletApp {
    /// Wipes secure storage and the database, and puts every manager back to its default.
    /// Irreversible.
    ///
    /// Secure storage goes first, in one call: it holds the PIN record, which locks the key to
    /// everything the database keeps encrypted. Once it is gone, that data is unreadable even if
    /// wiping the database then fails, and a later reset finishes the job.
    ///
    /// It asks for no PIN, on purpose. A reset only destroys: it reveals nothing and signs
    /// nothing, and the recovery phrase brings the wallet back, so the PIN would protect nothing
    /// here. And it must stay open to whoever has lost the PIN, or whose PIN record cannot be
    /// read, since a reset is their only way out. The cost, accepted: anyone holding the unlocked
    /// phone can wipe the wallet.
    pub async fn reset_app(&mut self) -> Result<(), WalletError> {
        log::warn!("Resetting the app: clearing secure storage and the database");
        self.secure_storage.clean().await?;
        self.pin_manager.reset_to_default();
        self.database.reset().await?;
        self.app_mode_manager.reset_to_default();
        self.localization_manager.reset_to_default();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        managers::pin::manager::{KEY_NAME_PIN_RECORD, PinStatus, PinStatusError, TOTAL_ATTEMPTS},
        storage::secure_storage::SecureStorageError,
    };
    use rx_rust::observable::ObservableExt;
    use std::{
        path::Path,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU32, Ordering},
        },
    };

    const PIN: &[u8] = &[1, 2, 3, 4, 5, 6];
    const WRONG_PIN: &[u8] = &[1, 1, 1, 1, 1, 1];

    /// Secure storage for the tests: its entries, and switches that make every read, or every
    /// clean, fail.
    #[derive(Default)]
    struct FakeStore {
        entries: Mutex<HashMap<String, Vec<u8>>>,
        fail_reads: AtomicBool,
        fail_cleans: AtomicBool,
    }

    type Store = Arc<FakeStore>;

    /// A directory of its own for one test's database. Numbered, not timestamped: on macOS the
    /// clock ticks in microseconds, so tests running in parallel could get the same time.
    fn temp_dir() -> PathBuf {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        std::env::temp_dir().join(format!(
            "janus_wallet_app_test_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// A `WalletApp` on a fresh database in its own directory, with secure storage kept in
    /// `store`, which the test can inspect.
    async fn app(store: &Store) -> (WalletApp, PathBuf) {
        let dir = temp_dir();
        (open(&dir, store).await, dir)
    }

    /// A `WalletApp` started on `dir`, as a launch of the app would: on the database already
    /// there, if any.
    async fn open(dir: &Path, store: &Store) -> WalletApp {
        let (writer_store, reader_store, cleaner_store) =
            (store.clone(), store.clone(), store.clone());
        let writer: SecureStorageWriter = Box::new(move |key, data| {
            let mut store = writer_store.entries.lock().unwrap();
            match data {
                Some(data) => store.insert(key, data),
                None => store.remove(&key),
            };
            Box::pin(async { Ok(()) })
        });
        let reader: SecureStorageReader = Box::new(move |key| {
            let result = if reader_store.fail_reads.load(Ordering::Relaxed) {
                Err(SecureStorageError::ReadFailed("unavailable".to_owned()))
            } else {
                Ok(reader_store.entries.lock().unwrap().get(&key).cloned())
            };
            Box::pin(async move { result })
        });
        let cleaner: SecureStorageCleaner = Box::new(move || {
            let result = if cleaner_store.fail_cleans.load(Ordering::Relaxed) {
                Err(SecureStorageError::CleanFailed("unavailable".to_owned()))
            } else {
                cleaner_store.entries.lock().unwrap().clear();
                Ok(())
            };
            Box::pin(async move { result })
        });
        WalletApp::builder()
            .working_dir(dir.to_owned())
            .secure_storage_writer(writer)
            .secure_storage_reader(reader)
            .secure_storage_cleaner(cleaner)
            .build()
            .await
            .unwrap()
    }

    /// The value a replaying observable holds now.
    macro_rules! current {
        ($observable:expr) => {
            $observable
                .into_try_future()
                .await
                .unwrap()
                .expect("a replaying observable")
        };
    }

    /// The last allowed failure wipes everything within the same call, so the attempt that used
    /// up the PIN is answered only once the wallet is gone.
    #[tokio::test]
    async fn the_last_failed_attempt_resets_the_app_before_returning() {
        let store = Store::default();
        let (mut app, dir) = app(&store).await;
        app.set_app_mode(AppMode::ColdWallet).await.unwrap();
        app.set_language(Some(Language::Chinese)).await.unwrap();
        app.create_pin(PIN).await.unwrap();

        for remaining in (1..TOTAL_ATTEMPTS).rev() {
            assert!(matches!(
                app.verify_pin(WRONG_PIN).await,
                Ok(PinAttemptResult::Failed(left)) if left == remaining
            ));
            assert_eq!(current!(app.pin_status()), PinStatus::Enabled);
        }
        assert!(matches!(
            app.verify_pin(WRONG_PIN).await,
            Ok(PinAttemptResult::Failed(0))
        ));

        assert_eq!(current!(app.pin_status()), PinStatus::NotSet);
        assert_eq!(current!(app.app_mode()), AppMode::Init);
        assert_eq!(current!(app.language()), None);
        assert!(store.entries.lock().unwrap().is_empty());

        // The wallet is usable again from scratch.
        app.create_pin(PIN).await.unwrap();
        assert!(matches!(
            app.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A reset takes the persisted state with it: a fresh start on the same directory finds
    /// none of it.
    #[tokio::test]
    async fn reset_app_wipes_what_a_restart_would_load() {
        let store = Store::default();
        let (mut app, dir) = app(&store).await;
        app.set_app_mode(AppMode::HotWallet).await.unwrap();
        app.create_pin(PIN).await.unwrap();

        app.reset_app().await.unwrap();

        let restarted = PinManager::new(&app.secure_storage).await;
        assert_eq!(current!(restarted.pin_status()), PinStatus::NotSet);
        let restarted = AppModeManager::new(&app.database).await.unwrap();
        assert_eq!(current!(restarted.app_mode()), AppMode::Init);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A PIN record that does not decode does not stop the app from starting; a retry cannot
    /// help it, and a reset brings the wallet back to a fresh start. That every PIN operation is
    /// refused meanwhile, writing nothing, is `PinManager`'s to test.
    #[tokio::test]
    async fn a_pin_record_that_does_not_decode_asks_for_a_reset() {
        let store = Store::default();
        let (app, dir) = app(&store).await;
        drop(app);
        store
            .entries
            .lock()
            .unwrap()
            .insert(KEY_NAME_PIN_RECORD.to_owned(), b"not a record".to_vec());
        let mut app = open(&dir, &store).await;

        assert_eq!(current!(app.pin_status()), PinStatus::Unreadable);
        // Retrying cannot help a record that does not decode.
        assert!(app.retry_loading().await.is_err());
        assert_eq!(current!(app.pin_status()), PinStatus::Unreadable);

        app.reset_app().await.unwrap();

        assert_eq!(current!(app.pin_status()), PinStatus::NotSet);
        assert!(store.entries.lock().unwrap().is_empty());
        app.create_pin(PIN).await.unwrap();
        assert!(matches!(
            app.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A read that fails at startup asks for a reset too, but resets nothing: once secure storage
    /// reads again, a retry brings back the PIN that was there.
    #[tokio::test]
    async fn a_failed_read_at_startup_asks_for_a_reset_and_a_retry_recovers() {
        let store = Store::default();
        let (mut app, dir) = app(&store).await;
        app.create_pin(PIN).await.unwrap();
        drop(app);

        store.fail_reads.store(true, Ordering::Relaxed);
        let mut app = open(&dir, &store).await;
        assert_eq!(current!(app.pin_status()), PinStatus::Unreadable);
        assert!(app.retry_loading().await.is_err());

        store.fail_reads.store(false, Ordering::Relaxed);
        app.retry_loading().await.unwrap();

        assert_eq!(current!(app.pin_status()), PinStatus::Enabled);
        assert!(matches!(
            app.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));

        let _ = std::fs::remove_dir_all(dir);
    }

    /// Secure storage that outlived the app's files, as the iOS keychain outlives an uninstall,
    /// is cleared on a fresh install: the PIN it holds would lock a wallet that is gone.
    #[tokio::test]
    async fn a_fresh_install_clears_secure_storage_left_from_an_earlier_one() {
        let store = Store::default();
        let (mut earlier, dir) = app(&store).await;
        earlier.create_pin(PIN).await.unwrap();
        earlier.verify_pin(WRONG_PIN).await.unwrap();
        drop(earlier);
        let _ = std::fs::remove_dir_all(dir);

        let (app, dir) = app(&store).await;

        assert_eq!(current!(app.pin_status()), PinStatus::NotSet);
        assert!(store.entries.lock().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A start on an existing database keeps secure storage: the PIN survives a restart.
    #[tokio::test]
    async fn a_restart_keeps_the_pin() {
        let store = Store::default();
        let (mut app, dir) = app(&store).await;
        app.create_pin(PIN).await.unwrap();
        drop(app);

        let mut app = open(&dir, &store).await;

        assert_eq!(current!(app.pin_status()), PinStatus::Enabled);
        assert!(matches!(
            app.verify_pin(PIN).await,
            Ok(PinAttemptResult::Success)
        ));

        let _ = std::fs::remove_dir_all(dir);
    }

    /// The UI subscribes once and keeps listening, so a successful retry must reach the
    /// subscriptions made before it, not only new ones.
    #[tokio::test]
    async fn subscribers_follow_a_successful_retry() {
        let store = Store::default();
        let (mut app, dir) = app(&store).await;
        app.create_pin(PIN).await.unwrap();
        drop(app);
        store.fail_reads.store(true, Ordering::Relaxed);
        let mut app = open(&dir, &store).await;

        let pin_statuses = Arc::new(Mutex::new(Vec::new()));
        let seen = pin_statuses.clone();
        let _pin_subscription = app
            .pin_status()
            .subscribe_with_callback(move |status| seen.lock().unwrap().push(status), |_| {});

        store.fail_reads.store(false, Ordering::Relaxed);
        app.retry_loading().await.unwrap();

        assert_eq!(
            *pin_statuses.lock().unwrap(),
            [PinStatus::Unreadable, PinStatus::Enabled]
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A reset that cannot clear secure storage has not happened: the app still asks for one,
    /// the record it could not load is still there, and PIN operations are still refused.
    #[tokio::test]
    async fn a_failed_reset_keeps_asking_for_a_reset() {
        let store = Store::default();
        let (app, dir) = app(&store).await;
        drop(app);
        store
            .entries
            .lock()
            .unwrap()
            .insert(KEY_NAME_PIN_RECORD.to_owned(), b"not a record".to_vec());
        let mut app = open(&dir, &store).await;

        store.fail_cleans.store(true, Ordering::Relaxed);
        assert!(matches!(
            app.reset_app().await,
            Err(WalletError::SecureStorageError(
                SecureStorageError::CleanFailed(_)
            ))
        ));

        assert_eq!(current!(app.pin_status()), PinStatus::Unreadable);
        assert_eq!(
            store.entries.lock().unwrap().get(KEY_NAME_PIN_RECORD),
            Some(&b"not a record".to_vec())
        );
        assert!(matches!(
            app.create_pin(PIN).await,
            Err(WalletError::PinStatusError(PinStatusError(
                PinStatus::Unreadable
            )))
        ));

        // Once secure storage can be cleared, the reset goes through.
        store.fail_cleans.store(false, Ordering::Relaxed);
        app.reset_app().await.unwrap();
        assert_eq!(current!(app.pin_status()), PinStatus::NotSet);

        let _ = std::fs::remove_dir_all(dir);
    }
}
