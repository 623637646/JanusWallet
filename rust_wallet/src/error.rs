use crate::storage::secure_storage::SecureStorageError;
use rust_secret::database_key::DATABASE_KEY_LENGTH;
use std::path::PathBuf;
use thiserror::Error;

/// The one error type of this crate.
#[derive(Error, Debug)]
pub enum WalletError {
    #[error("Database error: {0}")]
    Database(#[from] sea_orm::DbErr),

    #[error("File error: {0}")]
    Io(#[from] std::io::Error),

    /// A SQLite URL cannot carry a path that is not UTF-8.
    #[error("The working directory is not valid UTF-8: {0}")]
    InvalidWorkingDir(PathBuf),

    #[error("{0}")]
    SecureStorage(#[from] SecureStorageError),

    /// The database exists, but secure storage holds no key for it.
    #[error("The database exists, but its key is missing")]
    DatabaseKeyMissing,

    /// The stored key is not [`DATABASE_KEY_LENGTH`] bytes long; carries its length.
    #[error("The stored database key is {0} bytes, expected {DATABASE_KEY_LENGTH}")]
    DatabaseKeyMalformed(usize),

    /// The stored data is [`StorageStatus::Unreadable`](crate::storage::StorageStatus::Unreadable):
    /// nothing can be read or written until a retry or a reset succeeds.
    #[error("The stored data is not open")]
    StorageUnreadable,

    /// The PIN record in the database does not decode: a retry cannot help, only a reset.
    #[error("The stored PIN record does not decode")]
    PinRecordUndecodable,

    #[error("A PIN is already set")]
    PinAlreadySet,

    #[error("No PIN is set")]
    PinNotSet,
}
