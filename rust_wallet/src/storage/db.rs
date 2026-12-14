use crate::error::WalletError;
use rust_secret::database_key::DatabaseKey;
use sea_orm::{
    ActiveModelTrait, ConnectOptions, DatabaseConnection, EntityTrait, IntoActiveModel, Iterable,
    PrimaryKeyToColumn, PrimaryKeyTrait, sea_query::OnConflict,
};
use std::path::Path;

/// The SQLite database, encrypted as a whole by SQLCipher.
///
/// Every page of the file is encrypted and authenticated under a [`DatabaseKey`] that only this
/// device's secure storage holds, so the file alone, copied off the device, can be neither read
/// nor altered unnoticed. The key binds the database to the device, not to the PIN: what must
/// stay closed without the PIN is encrypted under the PIN as well, inside.
///
/// Every managed table holds exactly one row (`id = 0`), hence [`read_unique`](Self::read_unique)
/// and [`write_unique`](Self::write_unique).
pub struct Database {
    connection: DatabaseConnection,
    /// Makes every write fail, for tests.
    #[cfg(test)]
    pub(crate) fail_writes: bool,
}

const DB_NAME: &str = "wallet.db";

/// The database file, and the sidecar files SQLite may keep beside it (WAL / journal).
const DB_FILE_SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];

impl Database {
    /// Whether `<working_dir>/wallet.db` exists. An error, such as a directory that cannot be
    /// read, is returned rather than taken for "no database".
    pub(crate) fn exists(working_dir: &Path) -> Result<bool, WalletError> {
        Ok(working_dir.join(DB_NAME).try_exists()?)
    }

    /// Opens (or creates) `<working_dir>/wallet.db` under `key` and syncs the schema.
    ///
    /// SQLCipher reads the key only when the first page is read, which the schema sync does, so a
    /// wrong key, or a file that is not this database, fails here rather than on a later query.
    pub(crate) async fn open(working_dir: &Path, key: &DatabaseKey) -> Result<Self, WalletError> {
        std::fs::create_dir_all(working_dir)?;
        let db_path = working_dir.join(DB_NAME);
        let db_path = db_path
            .to_str()
            .ok_or_else(|| WalletError::InvalidWorkingDir(working_dir.to_owned()))?;
        Self::connect(format!("sqlite://{db_path}?mode=rwc"), Some(key)).await
    }

    /// In-memory database for tests, unencrypted.
    #[cfg(test)]
    pub(crate) async fn new_memory_db() -> Result<Self, WalletError> {
        Self::connect("sqlite::memory:".to_owned(), None).await
    }

    async fn connect(db_url: String, key: Option<&DatabaseKey>) -> Result<Self, WalletError> {
        let mut opt = ConnectOptions::new(db_url);
        // Off: the statements would land in the log, and the key pragma is one of them.
        opt.sqlx_logging(false);
        if let Some(key) = key {
            // A raw key, so SQLCipher skips PBKDF2: it is full-entropy random already. sqlx sends
            // it first on every connection the pool opens, so the options keep a copy for as long
            // as the pool lives, which nothing here can wipe.
            let pragma = sqlcipher_key_pragma(key);
            opt.map_sqlx_sqlite_opts(move |options| options.pragma("key", pragma.clone()));
        }

        let connection = sea_orm::Database::connect(opt).await?;
        // Also the first read, which checks the key.
        connection
            .get_schema_registry(module_path!().split("::").next().unwrap())
            .sync(&connection)
            .await?;
        log::info!("Database connected");

        Ok(Self {
            connection,
            #[cfg(test)]
            fail_writes: false,
        })
    }

    /// Closes the connection, so the files can be deleted.
    pub(crate) async fn close(self) -> Result<(), WalletError> {
        Ok(self.connection.close().await?)
    }

    /// Deletes `<working_dir>/wallet.db` together with its sidecar files. Files already absent
    /// are no error.
    pub(crate) async fn delete_files(working_dir: &Path) -> Result<(), WalletError> {
        log::warn!("Deleting the database files");
        for suffix in DB_FILE_SUFFIXES {
            match tokio::fs::remove_file(working_dir.join(format!("{DB_NAME}{suffix}"))).await {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.into());
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Reads the single row of `T`, or `T::Model::default()` if absent.
    pub(crate) async fn read_unique<T>(&self) -> Result<T::Model, WalletError>
    where
        T: EntityTrait,
        T::Model: Default,
        <T::PrimaryKey as PrimaryKeyTrait>::ValueType: From<u8>,
    {
        Ok(T::find_by_id(0)
            .one(&self.connection)
            .await?
            .unwrap_or_default())
    }

    /// Writes the single row of `T`, replacing it whole.
    pub(crate) async fn write_unique<T>(&mut self, model: T::Model) -> Result<(), WalletError>
    where
        T: EntityTrait,
        T::Model: IntoActiveModel<T::ActiveModel>,
        T::ActiveModel: Send,
    {
        #[cfg(test)]
        if self.fail_writes {
            return Err(sea_orm::DbErr::Custom("write denied".to_owned()).into());
        }
        // `INSERT … ON CONFLICT (id) DO UPDATE`, with every column marked as set by `reset_all`,
        // so the update writes them all, not only those that differ from the defaults.
        let on_conflict = OnConflict::columns(T::PrimaryKey::iter().map(|key| key.into_column()))
            .update_columns(T::Column::iter())
            .to_owned();
        T::insert(model.into_active_model().reset_all())
            .on_conflict(on_conflict)
            .exec_without_returning(&self.connection)
            .await?;
        Ok(())
    }
}

/// The value of SQLCipher's `key` pragma for a raw key: `"x'<64 hex digits>'"`.
fn sqlcipher_key_pragma(key: &DatabaseKey) -> String {
    let hex: String = key
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("\"x'{hex}'\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managers::app_mode::{self, AppMode};
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU32, Ordering},
    };

    fn model(app_mode: AppMode) -> app_mode::Model {
        app_mode::Model { id: 0, app_mode }
    }

    /// A directory of its own for one test's database. Numbered, not timestamped: tests running in
    /// parallel could get the same time.
    fn temp_working_dir() -> PathBuf {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        std::env::temp_dir().join(format!(
            "janus_wallet_db_test_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[tokio::test]
    async fn write_unique_then_read_unique_round_trips() {
        let mut db = Database::new_memory_db().await.unwrap();

        db.write_unique::<app_mode::Entity>(model(AppMode::ColdWallet))
            .await
            .unwrap();
        assert_eq!(
            db.read_unique::<app_mode::Entity>().await.unwrap(),
            model(AppMode::ColdWallet)
        );

        // A second write updates, not inserts a duplicate row.
        db.write_unique::<app_mode::Entity>(model(AppMode::HotWallet))
            .await
            .unwrap();
        assert_eq!(
            db.read_unique::<app_mode::Entity>().await.unwrap(),
            model(AppMode::HotWallet)
        );
    }

    /// Nothing of the database is on disk in the clear: not SQLite's header, not a stored value.
    /// The same key opens it again.
    #[tokio::test]
    async fn the_file_is_encrypted_and_reopens_with_its_key() {
        let dir = temp_working_dir();
        let key = DatabaseKey::generate();
        let mut db = Database::open(&dir, &key).await.unwrap();
        db.write_unique::<app_mode::Entity>(model(AppMode::ColdWallet))
            .await
            .unwrap();
        db.close().await.unwrap();

        let bytes = std::fs::read(dir.join(DB_NAME)).unwrap();
        assert!(!bytes.starts_with(b"SQLite format 3"));
        assert!(!bytes.windows(10).any(|window| window == b"coldWallet"));

        let db = Database::open(&dir, &key).await.unwrap();
        assert_eq!(
            db.read_unique::<app_mode::Entity>().await.unwrap(),
            model(AppMode::ColdWallet)
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn another_key_does_not_open_the_database() {
        let dir = temp_working_dir();
        Database::open(&dir, &DatabaseKey::generate())
            .await
            .unwrap()
            .close()
            .await
            .unwrap();

        assert!(
            Database::open(&dir, &DatabaseKey::generate())
                .await
                .is_err()
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn delete_files_removes_the_database() {
        let dir = temp_working_dir();
        let key = DatabaseKey::generate();
        let mut db = Database::open(&dir, &key).await.unwrap();
        db.write_unique::<app_mode::Entity>(model(AppMode::ColdWallet))
            .await
            .unwrap();
        db.close().await.unwrap();

        Database::delete_files(&dir).await.unwrap();

        assert!(!Database::exists(&dir).unwrap());
        // Deleting again, with every file already gone, is no error.
        Database::delete_files(&dir).await.unwrap();
        // A database opened afterwards starts empty.
        let db = Database::open(&dir, &key).await.unwrap();
        assert_eq!(
            db.read_unique::<app_mode::Entity>().await.unwrap().app_mode,
            AppMode::Init
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_key_pragma_is_the_raw_key_in_hex() {
        let key = DatabaseKey::from_bytes(&[0x0f; 32]).unwrap();

        assert_eq!(
            sqlcipher_key_pragma(&key),
            format!("\"x'{}'\"", "0f".repeat(32))
        );
    }
}
