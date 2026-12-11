use crate::{
    managers::pin,
    storage::{db, secure_storage},
};
use thiserror::Error;

/// Unified error type returned by [`crate::app::WalletApp`] and the managers.
#[derive(Error, Debug)]
pub enum WalletError {
    #[error("Database error: {0}")]
    DBError(#[from] db::RepositoryError),

    #[error("Pin error: {0}")]
    PinStatusError(#[from] pin::manager::PinStatusError),

    #[error("Secure storage error: {0}")]
    SecureStorageError(#[from] secure_storage::SecureStorageError),
}
