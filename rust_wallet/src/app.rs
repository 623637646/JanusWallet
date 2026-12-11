use crate::{
    error::WalletError,
    managers::{
        app_mode::manager::AppModeManager,
        localization::manager::LocalizationManager,
        pin::manager::{AppResetSubscription, PinManager},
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
use rx_rust::observable::ObservableExt;
use std::path::PathBuf;

/// Top-level container owning every manager and their shared dependencies.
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
/// use std::sync::Arc;
///
/// # async fn example() -> Result<(), rust_wallet::error::WalletError> {
/// let writer: SecureStorageWriter = Arc::new(|_key, _data| Box::pin(async { Ok(()) }));
/// let reader: SecureStorageReader = Arc::new(|_key| Box::pin(async { Ok(None) }));
/// let cleaner: SecureStorageCleaner = Arc::new(|| Box::pin(async { Ok(()) }));
///
/// let app = WalletApp::builder()
///     .working_dir("/path/to/app/data".into())
///     .secure_storage_writer(writer)
///     .secure_storage_reader(reader)
///     .secure_storage_cleaner(cleaner)
///     .build()
///     .await?;
///
/// app.app_mode_manager.set_app_mode(AppMode::ColdWallet).await?;
/// # Ok(()) }
/// ```
pub struct WalletApp {
    database: Database,
    secure_storage: HostSecureStorage,
    pub app_mode_manager: AppModeManager<Database>,
    pub localization_manager: LocalizationManager<Database>,
    pub pin_manager: PinManager<Database, HostSecureStorage>,
    _subscription: AppResetSubscription,
}

#[bon]
impl WalletApp {
    /// Opens the database under `working_dir`, loads persisted state into every
    /// manager and starts listening for the PIN-exhaustion reset signal.
    #[builder]
    pub async fn new(
        working_dir: PathBuf,
        secure_storage_writer: SecureStorageWriter,
        secure_storage_reader: SecureStorageReader,
        secure_storage_cleaner: SecureStorageCleaner,
    ) -> Result<Self, WalletError> {
        // Data base
        let database = Database::new(working_dir).await?;

        // Secure storage
        let secure_storage = HostSecureStorage::new(
            secure_storage_writer,
            secure_storage_reader,
            secure_storage_cleaner,
        );

        // App settings
        let app_mode_manager = AppModeManager::new(database.clone()).await?;

        // Localization
        let localization_manager = LocalizationManager::new(database.clone()).await?;

        // Pin
        let pin_manager = PinManager::new(database.clone(), secure_storage.clone()).await?;

        // Subscribe to pin reset signal: when PIN attempts are exhausted, perform a full app reset.
        // The runtime handle is captured here because rx-rust invokes the callback synchronously
        // on the emitting thread, which is not guaranteed to be a tokio worker.
        let database_cloned = database.clone();
        let secure_storage_cloned = secure_storage.clone();
        let runtime = tokio::runtime::Handle::current();
        let _subscription = pin_manager.app_reset_required().subscribe_with_callback(
            move |_| {
                let db = database_cloned.clone();
                let storage = secure_storage_cloned.clone();
                runtime.spawn(async move {
                    // Logged, not unwrapped: this runs detached, so a panic here would be
                    // swallowed by the task and leave no trace of a reset that did not happen.
                    match do_reset_app(&storage, &db).await {
                        Ok(()) => log::warn!("App reset after exhausted PIN attempts"),
                        Err(error) => {
                            log::error!("App reset after exhausted PIN attempts failed: {error}")
                        }
                    }
                });
            },
            |_| {},
        );

        Ok(Self {
            database,
            secure_storage,
            app_mode_manager,
            localization_manager,
            pin_manager,
            _subscription,
        })
    }

    /// Wipes secure storage and the database, then notifies every manager so
    /// their observables emit default values. Irreversible.
    pub async fn reset_app(&self) -> Result<(), WalletError> {
        do_reset_app(&self.secure_storage, &self.database).await
    }
}

async fn do_reset_app(storage: &HostSecureStorage, db: &Database) -> Result<(), WalletError> {
    log::warn!("Resetting the app: clearing secure storage and the database");
    storage.clean().await?;
    db.reset().await?;
    Ok(())
}
