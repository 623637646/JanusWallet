//! [`WalletApp`], the one owner of all wallet state. This file holds what spans every feature:
//! construction, and loading, retrying and resetting the stored data. Each feature's methods
//! live in a file of their own beside it.

mod app_mode;
mod localization;
mod pin;
#[cfg(test)]
mod tests;

use crate::{
    error::WalletError,
    managers::{app_mode::AppMode, localization::LocalizationManager, pin::PinManager},
    persisted::Persisted,
    published::PublishedObservable,
    storage::{Storage, StorageStatus, secure_storage::SecureStorage},
};
use std::path::PathBuf;

/// Top-level container owning all wallet state.
///
/// # Ownership and concurrency
///
/// `WalletApp` is the single owner of all wallet state and, through [`Storage`], of the only
/// handles to the database and to secure storage, neither of which is `Clone`. Features hold no
/// handle of their own: `WalletApp` lends them the database a call needs. Every method that
/// changes state takes `&mut self`, so whoever embeds `WalletApp` has to give it exclusive access
/// for the call, and two changes can never interleave. Methods that only hand out observables
/// take `&self`.
///
/// Keep it that way, for every type below this one: change stored data only through `&mut self`,
/// never clone a handle, and never move one into a spawned task or a subscription callback.
///
/// # Storage
///
/// Everything the app keeps lives in one database, encrypted as a whole under a random key that
/// secure storage holds and nothing else does. One store means one transaction boundary: the PIN
/// record, its failure count and the data under the PIN can never part. Stored data the app
/// cannot load leaves it started but [`StorageStatus::Unreadable`]: it refuses everything that
/// reads or writes stored data, and offers a [`retry_loading`](Self::retry_loading) or a
/// [`reset_app`](Self::reset_app).
///
/// ```no_run
/// use rust_wallet::app::WalletApp;
/// use rust_wallet::managers::app_mode::AppMode;
/// use rust_wallet::storage::secure_storage::SecureStorage;
///
/// # async fn example() -> Result<(), rust_wallet::error::WalletError> {
/// let secure_storage = SecureStorage::new(
///     || Box::pin(async { Ok(None) }),
///     |_key| Box::pin(async { Ok(()) }),
///     || Box::pin(async { Ok(()) }),
/// );
/// let mut app = WalletApp::new("/path/to/app/data".into(), secure_storage).await;
///
/// app.set_app_mode(AppMode::ColdWallet).await?;
/// # Ok(()) }
/// ```
pub struct WalletApp {
    storage: Storage,
    app_mode: Persisted<AppMode>,
    localization: LocalizationManager,
    pin: PinManager,
}

impl WalletApp {
    /// Opens the database under `working_dir`, creating it on a fresh install, and loads every
    /// feature from it.
    ///
    /// Never fails: stored data that cannot be loaded leaves the app started and
    /// [`StorageStatus::Unreadable`].
    pub async fn new(working_dir: PathBuf, secure_storage: SecureStorage) -> Self {
        let mut app = Self {
            storage: Storage::new(working_dir, secure_storage),
            app_mode: Persisted::new(),
            localization: LocalizationManager::new(),
            pin: PinManager::new(),
        };
        // Logged inside; the status says the rest.
        let _ = app.load().await;
        app
    }

    /// Whether the stored data can be read; replays the latest value. While it is
    /// [`StorageStatus::Unreadable`] the UI offers only [`retry_loading`](Self::retry_loading)
    /// and [`reset_app`](Self::reset_app).
    pub fn storage_status(&self) -> PublishedObservable<StorageStatus> {
        self.storage.status()
    }

    /// Loads the stored data again while it is unreadable, for a failure that may pass, such as
    /// secure storage busy for a moment. An error if it still cannot be loaded.
    pub async fn retry_loading(&mut self) -> Result<(), WalletError> {
        if self.storage.is_ready() {
            return Ok(());
        }
        self.load().await
    }

    /// Wipes secure storage and the database, and starts again on a new, empty database, which
    /// puts every feature back to its default. Irreversible.
    ///
    /// It asks for no PIN, on purpose. A reset only destroys: it reveals nothing and signs
    /// nothing, and the recovery phrase brings the wallet back, so the PIN would protect nothing
    /// here. And it must stay open to whoever has lost the PIN, or whose stored data cannot be
    /// read, since a reset is their only way out. The cost, accepted: anyone holding the unlocked
    /// phone can wipe the wallet.
    pub async fn reset_app(&mut self) -> Result<(), WalletError> {
        log::warn!("Resetting the app");
        self.storage
            .wipe()
            .await
            .inspect_err(|error| log::error!("The reset did not finish the wipe: {error}"))?;
        self.load().await
    }

    /// Opens the database and loads every feature from it; only called while it is closed.
    ///
    /// The database is attached only once every feature has loaded from it: on any failure it
    /// is dropped again, so the app is never left on one it could not fully load.
    async fn load(&mut self) -> Result<(), WalletError> {
        async {
            let database = self.storage.open().await?;
            self.app_mode.load(&database).await?;
            self.localization.load(&database).await?;
            self.pin.load(&database).await?;
            self.storage.attach(database);
            Ok::<_, WalletError>(())
        }
        .await
        .inspect(|()| log::info!("Stored data loaded"))
        .inspect_err(|error| log::error!("The stored data cannot be loaded: {error}"))
    }
}
