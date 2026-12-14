//! The stores the app keeps its data in, and their lifecycle: the SQLite database, encrypted as a
//! whole, and the host's secure storage, which holds nothing but the database key.

pub(crate) mod db;
pub mod secure_storage;

use crate::{
    error::WalletError,
    published::{Published, PublishedObservable},
};
use db::Database;
use rust_secret::database_key::DatabaseKey;
use secure_storage::SecureStorage;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Whether the stored data can be read, as the UI sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageStatus {
    /// The database is open and every manager has loaded from it.
    Ready,

    /// The stored data cannot be loaded: the database does not open, or a manager cannot load
    /// what it holds. Nothing can be read or written; the app offers only a retry
    /// ([`WalletApp::retry_loading`](crate::app::WalletApp::retry_loading)) and a reset
    /// ([`WalletApp::reset_app`](crate::app::WalletApp::reset_app)). Also the status before the
    /// first load.
    Unreadable,
}

/// The database and secure storage, and whether the stored data can be read.
///
/// The database is open exactly while the status is [`StorageStatus::Ready`].
pub(crate) struct Storage {
    working_dir: PathBuf,
    secure_storage: SecureStorage,
    /// `Some` exactly while `status` is [`StorageStatus::Ready`]; only
    /// [`set_database`](Self::set_database) changes either.
    database: Option<Database>,
    status: Published<StorageStatus>,
}

impl Storage {
    /// Storage under `working_dir`, [`StorageStatus::Unreadable`] until a database is
    /// [`attach`](Self::attach)ed.
    pub(crate) fn new(working_dir: PathBuf, secure_storage: SecureStorage) -> Self {
        Self {
            working_dir,
            secure_storage,
            database: None,
            status: Published::new(StorageStatus::Unreadable),
        }
    }

    /// Replays the latest value.
    pub(crate) fn status(&self) -> PublishedObservable<StorageStatus> {
        self.status.observable()
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.database.is_some()
    }

    /// The open database; [`WalletError::StorageUnreadable`] unless the status is
    /// [`StorageStatus::Ready`].
    pub(crate) fn database(&mut self) -> Result<&mut Database, WalletError> {
        self.database.as_mut().ok_or(WalletError::StorageUnreadable)
    }

    /// Opens the database (see [`open_database`]) without making it the open one: the caller
    /// loads from it, then [`attach`](Self::attach)es it. Dropped instead, it closes with
    /// nothing changed.
    pub(crate) async fn open(&mut self) -> Result<Database, WalletError> {
        open_database(&self.working_dir, &mut self.secure_storage).await
    }

    /// Makes `database` the open one: the status becomes [`StorageStatus::Ready`].
    pub(crate) fn attach(&mut self, database: Database) {
        self.set_database(Some(database));
    }

    /// Wipes secure storage and the database, and leaves the storage closed, for a later
    /// [`open`](Self::open) to start again on a new, empty database. Irreversible.
    ///
    /// Secure storage goes first: it holds the only copy of the database key, so once it is
    /// cleared every byte of the database is unreadable, even if deleting the files then fails.
    /// A failure to clear it changes nothing; a failure after it leaves the storage closed, and a
    /// later wipe finishes the job.
    pub(crate) async fn wipe(&mut self) -> Result<(), WalletError> {
        self.secure_storage.clear().await?;
        if let Some(database) = self.set_database(None) {
            // The files go next whether or not the connection closes cleanly.
            if let Err(error) = database.close().await {
                log::error!("Closing the database for a wipe failed: {error}");
            }
        }
        Database::delete_files(&self.working_dir).await
    }

    /// Replaces the database and publishes the status that goes with it; returns the one it
    /// replaces.
    fn set_database(&mut self, database: Option<Database>) -> Option<Database> {
        let status = match database {
            Some(_) => StorageStatus::Ready,
            None => StorageStatus::Unreadable,
        };
        let previous = std::mem::replace(&mut self.database, database);
        if self.status.value() != status {
            self.status.set(status);
        }
        previous
    }
}

/// Opens the database under `working_dir` with the key secure storage keeps for it.
///
/// With no database yet, this is a fresh install: a new key is stored, replacing any an earlier
/// install left (the iOS keychain survives an uninstall), and the database is created under it.
/// The key is stored before the database exists, so a crash in between leaves a key and no
/// database, which the next open treats as a fresh install again; the other order could leave a
/// database that no key opens.
///
/// A database whose key is missing, malformed, or does not open it is an error, never a fresh
/// install: nothing is changed, so the data stays for a retry, or for a reset that only the user
/// decides on.
async fn open_database(
    working_dir: &Path,
    secure_storage: &mut SecureStorage,
) -> Result<Database, WalletError> {
    if !Database::exists(working_dir)? {
        log::info!("No database yet: creating one under a new key");
        let key = DatabaseKey::generate();
        secure_storage.write_key(key.as_bytes().to_vec()).await?;
        return Database::open(working_dir, &key).await;
    }

    let stored = Zeroizing::new(
        secure_storage
            .read_key()
            .await?
            .ok_or(WalletError::DatabaseKeyMissing)?,
    );
    let key =
        DatabaseKey::from_bytes(&stored).ok_or(WalletError::DatabaseKeyMalformed(stored.len()))?;
    Database::open(working_dir, &key).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managers::app_mode::{self, AppMode};
    use rust_secret::database_key::DATABASE_KEY_LENGTH;
    use rx_rust::observable::ObservableExt;
    use secure_storage::fake::FakeSecureStorage;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    };

    fn temp_dir() -> PathBuf {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        std::env::temp_dir().join(format!(
            "janus_wallet_storage_test_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn hot_wallet() -> app_mode::Model {
        app_mode::Model {
            id: 0,
            app_mode: AppMode::HotWallet,
        }
    }

    /// A fresh install replaces a key an earlier one left with the key of the database it
    /// creates.
    #[tokio::test]
    async fn a_fresh_install_replaces_a_left_over_key() {
        let dir = temp_dir();
        let fake = FakeSecureStorage::default();
        fake.set_key(Some(vec![2; 32]));

        open_database(&dir, &mut fake.secure_storage())
            .await
            .unwrap();

        let key = fake.key().unwrap();
        assert_eq!(key.len(), DATABASE_KEY_LENGTH);
        assert_ne!(key, vec![2; 32]);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// The next open finds the database and opens it with the same key, keeping its data.
    #[tokio::test]
    async fn an_existing_database_opens_with_its_stored_key() {
        let dir = temp_dir();
        let fake = FakeSecureStorage::default();
        let mut secure_storage = fake.secure_storage();
        let mut database = open_database(&dir, &mut secure_storage).await.unwrap();
        database
            .write_unique::<app_mode::Entity>(hot_wallet())
            .await
            .unwrap();
        database.close().await.unwrap();
        let key = fake.key();

        let database = open_database(&dir, &mut secure_storage).await.unwrap();

        assert_eq!(fake.key(), key);
        assert_eq!(
            database.read_unique::<app_mode::Entity>().await.unwrap(),
            hot_wallet()
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A database whose key is gone, malformed, or another one is an error, and nothing is
    /// changed: the key and the database file are left as they were.
    #[tokio::test]
    async fn a_database_without_its_key_is_an_error_and_left_alone() {
        for stored in [None, Some(vec![3; 31]), Some(vec![3; 32])] {
            let dir = temp_dir();
            let fake = FakeSecureStorage::default();
            let mut secure_storage = fake.secure_storage();
            open_database(&dir, &mut secure_storage)
                .await
                .unwrap()
                .close()
                .await
                .unwrap();
            fake.set_key(stored.clone());
            let file = std::fs::read(dir.join("wallet.db")).unwrap();

            let result = open_database(&dir, &mut secure_storage).await;

            match stored {
                None => assert!(matches!(result, Err(WalletError::DatabaseKeyMissing))),
                Some(ref bytes) if bytes.len() != DATABASE_KEY_LENGTH => {
                    assert!(matches!(result, Err(WalletError::DatabaseKeyMalformed(31))))
                }
                Some(_) => assert!(matches!(result, Err(WalletError::Database(_)))),
            }
            assert_eq!(fake.key(), stored);
            assert_eq!(std::fs::read(dir.join("wallet.db")).unwrap(), file);

            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A key that cannot be read is an error, which a later open, once it reads, gets past.
    #[tokio::test]
    async fn a_key_that_cannot_be_read_is_an_error_until_it_reads() {
        let dir = temp_dir();
        let fake = FakeSecureStorage::default();
        let mut secure_storage = fake.secure_storage();
        open_database(&dir, &mut secure_storage)
            .await
            .unwrap()
            .close()
            .await
            .unwrap();

        fake.fail_reads(true);
        assert!(matches!(
            open_database(&dir, &mut secure_storage).await,
            Err(WalletError::SecureStorage(_))
        ));

        fake.fail_reads(false);
        assert!(open_database(&dir, &mut secure_storage).await.is_ok());

        let _ = std::fs::remove_dir_all(dir);
    }

    /// The statuses `storage` publishes from now on, as a subscriber sees them, for as long as
    /// the subscription returned beside them is kept.
    fn statuses(storage: &Storage) -> (Arc<Mutex<Vec<StorageStatus>>>, impl Sized + use<>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_in_observer = seen.clone();
        let subscription = storage.status().subscribe_with_callback(
            move |status| seen_in_observer.lock().unwrap().push(status),
            |_| {},
        );
        (seen, subscription)
    }

    /// An opened database is lent out only once it is attached, and the status says so then,
    /// not before.
    #[tokio::test]
    async fn an_attached_database_is_ready() {
        let dir = temp_dir();
        let mut storage = Storage::new(dir.clone(), FakeSecureStorage::default().secure_storage());
        let (seen, _subscription) = statuses(&storage);

        let database = storage.open().await.unwrap();
        assert!(storage.database().is_err());
        assert_eq!(*seen.lock().unwrap(), [StorageStatus::Unreadable]);
        storage.attach(database);

        assert!(storage.is_ready());
        assert!(storage.database().is_ok());
        assert_eq!(
            *seen.lock().unwrap(),
            [StorageStatus::Unreadable, StorageStatus::Ready]
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A wipe takes the key and the files and leaves the storage closed; the next open starts a
    /// new database, under a new key, without what the old one held.
    #[tokio::test]
    async fn a_wipe_closes_the_storage_and_the_next_open_starts_afresh() {
        let dir = temp_dir();
        let fake = FakeSecureStorage::default();
        let mut storage = Storage::new(dir.clone(), fake.secure_storage());
        let database = storage.open().await.unwrap();
        storage.attach(database);
        storage
            .database()
            .unwrap()
            .write_unique::<app_mode::Entity>(hot_wallet())
            .await
            .unwrap();
        let key = fake.key();
        let (seen, _subscription) = statuses(&storage);

        storage.wipe().await.unwrap();

        assert!(!storage.is_ready());
        assert_eq!(
            *seen.lock().unwrap(),
            [StorageStatus::Ready, StorageStatus::Unreadable]
        );
        assert!(!Database::exists(&dir).unwrap());
        assert_eq!(fake.key(), None);

        let database = storage.open().await.unwrap();
        storage.attach(database);
        assert_ne!(fake.key(), key);
        assert_eq!(
            storage
                .database()
                .unwrap()
                .read_unique::<app_mode::Entity>()
                .await
                .unwrap(),
            app_mode::Model::default()
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A wipe that cannot clear secure storage has changed nothing: the database is still open,
    /// its files and its key still there.
    #[tokio::test]
    async fn a_wipe_that_cannot_clear_secure_storage_changes_nothing() {
        let dir = temp_dir();
        let fake = FakeSecureStorage::default();
        let mut storage = Storage::new(dir.clone(), fake.secure_storage());
        let database = storage.open().await.unwrap();
        storage.attach(database);
        let key = fake.key();

        fake.fail_clears(true);
        assert!(matches!(
            storage.wipe().await,
            Err(WalletError::SecureStorage(_))
        ));

        assert!(storage.is_ready());
        assert!(Database::exists(&dir).unwrap());
        assert_eq!(fake.key(), key);

        let _ = std::fs::remove_dir_all(dir);
    }
}
