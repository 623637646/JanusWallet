use crate::storage::secure_storage::SecureStorageError;
use rust_secret::database_key::DATABASE_KEY_LENGTH;
use std::path::PathBuf;
use thiserror::Error;

/// The one error type of this crate.
#[derive(Error, Debug)]
pub enum WalletError {
    #[error("Database error: {0}")]
    DBError(#[from] db::RepositoryError),

    #[error("Pin error: {0}")]
    PinStatusError(#[from] pin::manager::PinStatusError),
    /// A SQLite URL cannot carry a path that is not UTF-8.
    /// The database exists, but secure storage holds no key for it.
    /// The stored key is not [`DATABASE_KEY_LENGTH`] bytes long; carries its length.
    /// The stored data is [`StorageStatus::Unreadable`](crate::storage::StorageStatus::Unreadable):
    /// nothing can be read or written until a retry or a reset succeeds.

    #[error("Secure storage error: {0}")]
    SecureStorageError(#[from] secure_storage::SecureStorageError),
    /// The PIN record in the database does not decode: a retry cannot help, only a reset.
}
