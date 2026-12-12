use crate::error::WalletError;
use rust_secret::database_key::DatabaseKey;
use sea_orm::{
    ActiveModelTrait, ConnectOptions, DatabaseConnection, EntityTrait, IntoActiveModel, Iterable,
    PrimaryKeyToColumn, PrimaryKeyTrait, sea_query::OnConflict,
};
use std::path::Path;

#[derive(Error, Debug)]
pub enum RepositoryError {
    #[error("Database error: {0}")]
    DBError(#[from] sea_orm::DbErr),

    #[error("IO error: {0}")]
    IOError(#[from] std::io::Error),

    #[error("Working path is not valid UTF-8: {0}")]
    InvalidWorkingPath(PathBuf),
}

pub trait Repository {
    fn read_unique<T>(&self) -> impl Future<Output = Result<T::Model, RepositoryError>> + Send
    where
        T: EntityTrait,
        T::Model: IntoActiveModel<T::ActiveModel> + Default,
        T::ActiveModel: Send,
        <T::PrimaryKey as PrimaryKeyTrait>::ValueType: From<u8>;

    fn write_unique<T>(
        &mut self,
        model: T::Model,
    ) -> impl Future<Output = Result<(), RepositoryError>> + Send
    where
        T: EntityTrait,
        T::Model: IntoActiveModel<T::ActiveModel>,
        T::ActiveModel: Send;
}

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
}

const DB_NAME: &str = "wallet.db";

/// The database file, and the sidecar files SQLite may keep beside it (WAL / journal).
const DB_FILE_SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];

impl Database {
    pub(crate) fn exists(working_path: &Path) -> Result<bool, RepositoryError> {
        Ok(working_path.join(DB_NAME).try_exists()?)
    }

    /// Opens (or creates) `<working_dir>/wallet.db` under `key` and syncs the schema.
    ///
    /// SQLCipher reads the key only when the first page is read, which the schema sync does, so a
    /// wrong key, or a file that is not this database, fails here rather than on a later query.
    pub(crate) async fn open(
        working_path: &Path,
        key: &DatabaseKey,
    ) -> Result<Self, RepositoryError> {
        std::fs::create_dir_all(working_path)?;
        let db_path = working_path.join(DB_NAME);
        let db_path = db_path
            .to_str()
            .ok_or_else(|| RepositoryError::InvalidWorkingPath(db_path.clone()))?;
        let connection = Database::connect(format!("sqlite://{db_path}?mode=rwc"), Some(key))
            .await
            .inspect_err(|error| log::error!("The database cannot be opened: {error}"))?;
        Ok(Self { connection })
    }

    /// In-memory database for tests, unencrypted.
    #[cfg(test)]
    pub(crate) async fn new_memory_db() -> Result<Self, RepositoryError> {
        let connection = Database::connect("sqlite::memory:".to_owned(), None).await?;
        Ok(Self { connection })
    }

    async fn connect(
        db_url: String,
        key: Option<&DatabaseKey>,
    ) -> Result<DatabaseConnection, RepositoryError> {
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

        Ok(connection)
    }

    /// Closes the connection, so the files can be deleted.
    pub(crate) async fn close(self) -> Result<(), RepositoryError> {
        self.connection.close().await?;
        Ok(())
    }

    pub(crate) async fn delete_files(working_path: &Path) -> Result<(), RepositoryError> {
        log::warn!("Deleting the database files");
        for suffix in DB_FILE_SUFFIXES {
            let path = working_path.join(format!("{DB_NAME}{suffix}"));
            match tokio::fs::remove_file(&path).await {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    log::error!("Failed to delete {}: {error}", path.display());
                    return Err(error.into());
                }
            }
        }
        Ok(())
    }
}

    /// Reads the single row of `T`, or `T::Model::default()` if absent.
fn sqlcipher_key_pragma(key: &DatabaseKey) -> String {
    let mut pragma = String::with_capacity(5 + 2 * key.as_bytes().len());
    pragma.push_str("\"x'");
    for byte in key.as_bytes() {
        pragma.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
        pragma.push(char::from_digit(u32::from(byte & 0xf), 16).unwrap());
    }
    pragma.push_str("'\"");
    pragma
}

impl Repository for Database {
    async fn read_unique<T>(&self) -> Result<T::Model, RepositoryError>
    where
        T: EntityTrait,
        T::Model: IntoActiveModel<T::ActiveModel> + Default,
        T::ActiveModel: Send,
        <T::PrimaryKey as PrimaryKeyTrait>::ValueType: From<u8>,
    {
        match T::find_by_id(0).one(&self.connection).await? {
            Some(model) => Ok(model),
            None => Ok(T::Model::default()),
        }
    }

    /// Writes the single row of `T`, replacing it whole.
    async fn write_unique<T>(&mut self, model: T::Model) -> Result<(), RepositoryError>
    where
        T: EntityTrait,
        T::Model: IntoActiveModel<T::ActiveModel>,
        T::ActiveModel: Send,
    {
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
