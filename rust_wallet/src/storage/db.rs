use sea_orm::{
    ActiveModelTrait, ConnectOptions, DatabaseConnection, EntityTrait, IntoActiveModel,
    PrimaryKeyTrait,
};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Errors from the SQLite repository.
#[derive(Error, Debug)]
pub enum RepositoryError {
    #[error("Database error: {0}")]
    DBError(#[from] sea_orm::DbErr),

    #[error("IO error: {0}")]
    IOError(#[from] std::io::Error),

    #[error("Working path is not valid UTF-8: {0}")]
    InvalidWorkingPath(PathBuf),
}

/// Persistence abstraction used by the managers.
///
/// Every managed table holds exactly one row (`id = 0`), hence the
/// `*_unique` helpers. Reads take `&self`; everything that changes stored data, writes and
/// [`reset`](Self::reset), takes `&mut self`, so a change can never overlap a read or another
/// change, and code holding only `&WalletApp` cannot change stored data at all.
pub trait Repository {
    /// Reads the single row of `T`, or `T::Model::default()` if absent.
    fn read_unique<T>(&self) -> impl Future<Output = Result<T::Model, RepositoryError>> + Send
    where
        T: EntityTrait,
        T::Model: IntoActiveModel<T::ActiveModel> + Default,
        T::ActiveModel: Send,
        <T::PrimaryKey as PrimaryKeyTrait>::ValueType: From<u8>;

    /// Upserts the single row of `T`.
    fn write_unique<T>(
        &mut self,
        model: T::Model,
    ) -> impl Future<Output = Result<(), RepositoryError>> + Send
    where
        T: EntityTrait,
        T::Model: IntoActiveModel<T::ActiveModel>,
        T::ActiveModel: Send;

    /// Deletes all data and re-creates the schema.
    fn reset(&mut self) -> impl Future<Output = Result<(), RepositoryError>> + Send;
}

/// SQLite-backed [`Repository`].
///
/// Deliberately not `Clone`: [`crate::app::WalletApp`] owns the only handle and lends it to the
/// managers per call, so the database can only be reached through `WalletApp`, and every change
/// to it is serialized by `&mut WalletApp`.
pub struct Database {
    connection: DatabaseConnection,
    working_path: Option<PathBuf>,
}

const DB_NAME: &str = "wallet.db";

impl Database {
    /// Whether `<working_path>/wallet.db` exists, that is, whether [`new`](Self::new) would open
    /// a database rather than create one. An error, such as a directory that cannot be read, is
    /// returned rather than taken for "no database".
    pub(crate) fn exists(working_path: &Path) -> Result<bool, RepositoryError> {
        Ok(working_path.join(DB_NAME).try_exists()?)
    }

    /// Opens (or creates) `<working_path>/wallet.db` and syncs the schema.
    pub(crate) async fn new(working_path: PathBuf) -> Result<Self, RepositoryError> {
        let connection = Database::connect_db(Some(&working_path)).await?;
        Ok(Self {
            connection,
            working_path: Some(working_path),
        })
    }

    async fn connect_db(
        working_path: Option<&Path>,
    ) -> Result<DatabaseConnection, RepositoryError> {
        // Create working folder if it doesn't exist
        let db_url = if let Some(working_path) = working_path {
            // `create_dir_all` rather than `create_dir`: it is idempotent and also creates the
            // parents, so a nested working directory does not fail here.
            std::fs::create_dir_all(working_path)?;

            let db_path = working_path.join(DB_NAME);
            // Reported rather than asserted: the path comes from the platform through the FFI
            // bridge, and a SQLite URL cannot carry one that is not UTF-8.
            let db_path = db_path
                .to_str()
                .ok_or_else(|| RepositoryError::InvalidWorkingPath(db_path.clone()))?;
            format!("sqlite://{db_path}?mode=rwc")
        } else {
            "sqlite::memory:".to_owned()
        };

        let mut opt = ConnectOptions::new(db_url);
        opt.sqlx_logging(false);

        let connection = sea_orm::Database::connect(opt).await?;
        log::info!("Database connected");

        // Register schema
        connection
            .get_schema_registry(module_path!().split("::").next().unwrap())
            .sync(&connection)
            .await?;

        Ok(connection)
    }

    /// In-memory database for tests.
    #[cfg(test)]
    pub(crate) async fn new_memory_db() -> Result<Self, RepositoryError> {
        let connection = Database::connect_db(None).await?;
        Ok(Self {
            connection,
            working_path: None,
        })
    }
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

    async fn write_unique<T>(&mut self, model: T::Model) -> Result<(), RepositoryError>
    where
        T: EntityTrait,
        T::Model: IntoActiveModel<T::ActiveModel>,
        T::ActiveModel: Send,
    {
        let active_model = model.into_active_model();
        let active_model = active_model.reset_all();

        // 1. Try updating the record first (assumes it exists)
        match active_model.clone().update(&self.connection).await {
            Ok(_) => Ok(()),
            // 2. If it fails because the row does not exist, insert it
            Err(sea_orm::DbErr::RecordNotUpdated) => {
                active_model.insert(&self.connection).await?;
                Ok(())
            }
            Err(e) => Err(RepositoryError::DBError(e)),
        }
    }

    async fn reset(&mut self) -> Result<(), RepositoryError> {
        log::warn!("Reset Database");

        // close db connection
        self.connection.clone().close().await?;

        // remove db file together with SQLite sidecar files (WAL / journal).
        // Errors here are logged but must not abort the reset: the connection
        // is already closed, so we must always reconnect below to leave the
        // manager in a usable state.
        if let Some(working_path) = &self.working_path {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let path = working_path.join(format!("{DB_NAME}{suffix}"));
                match tokio::fs::remove_file(&path).await {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => log::error!("Failed to remove {}: {}", path.display(), e),
                }
            }
        }

        // reconnect
        self.connection = Database::connect_db(self.working_path.as_deref()).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managers::app_mode::{self, AppMode};

    fn cold_model() -> app_mode::Model {
        let mut model = app_mode::Model::default();
        model.app_mode = AppMode::ColdWallet;
        model
    }

    fn hot_model() -> app_mode::Model {
        let mut model = app_mode::Model::default();
        model.app_mode = AppMode::HotWallet;
        model
    }

    fn temp_working_dir() -> PathBuf {
        let unique = format!(
            "janus_wallet_db_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        std::env::temp_dir().join(unique)
    }

    #[tokio::test]
    async fn write_unique_then_read_unique_round_trips() {
        let mut db = Database::new_memory_db().await.unwrap();

        let model = cold_model();
        db.write_unique::<app_mode::Entity>(model.clone())
            .await
            .unwrap();

        let read = db.read_unique::<app_mode::Entity>().await.unwrap();
        assert_eq!(read, model);

        // Second write must update, not insert a duplicate row.
        let model = hot_model();
        db.write_unique::<app_mode::Entity>(model.clone())
            .await
            .unwrap();
        let read = db.read_unique::<app_mode::Entity>().await.unwrap();
        assert_eq!(read, model);
    }

    #[tokio::test]
    async fn reset_wipes_file_db() {
        let dir = temp_working_dir();
        let mut db = Database::new(dir.clone()).await.unwrap();

        db.write_unique::<app_mode::Entity>(cold_model())
            .await
            .unwrap();

        db.reset().await.unwrap();

        let read = db.read_unique::<app_mode::Entity>().await.unwrap();
        assert_eq!(read.app_mode, AppMode::Init);

        // The manager must still be usable after a reset (connection re-opened).
        db.write_unique::<app_mode::Entity>(hot_model())
            .await
            .unwrap();

        // Resetting twice in a row must not fail even if sidecar files are absent.
        db.reset().await.unwrap();

        let _ = std::fs::remove_dir_all(dir);
    }
}
