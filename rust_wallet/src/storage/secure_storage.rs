use futures::future::BoxFuture;
use thiserror::Error;

/// Errors reported by the host's secure storage (Keychain / Keystore).
#[derive(Error, Debug)]
pub enum SecureStorageError {
    #[error("Read failed: {0}")]
    ReadFailed(String),

    #[error("Write failed: {0}")]
    WriteFailed(String),

    #[error("Clean failed: {0}")]
    CleanFailed(String),
}

/// Key/value store for small secrets (the PIN record, the PIN failure counter).
///
/// Implemented by [`HostSecureStorage`] in production and by a mock in
/// tests. Reads take `&self`; everything that changes stored data, writes and
/// [`clean`](Self::clean), takes `&mut self`, so code holding only `&WalletApp` cannot change it.
pub trait SecureStorage {
    /// Stores `data` under `key`; `None` deletes the key.
    fn write(
        &mut self,
        key: String,
        data: Option<Vec<u8>>,
    ) -> impl Future<Output = Result<(), SecureStorageError>>;

    /// Returns the value for `key`, or `None` if absent.
    fn read(
        &self,
        key: String,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, SecureStorageError>>;

    /// Deletes every key owned by the app.
    fn clean(&mut self) -> impl Future<Output = Result<(), SecureStorageError>>;
}

/// Host callback: `(key, Some(data))` writes, `(key, None)` deletes.
pub type SecureStorageWriter = Box<
    dyn Fn(String, Option<Vec<u8>>) -> BoxFuture<'static, Result<(), SecureStorageError>>
        + Send
        + Sync,
>;

/// Host callback: reads `key`.
pub type SecureStorageReader = Box<
    dyn Fn(String) -> BoxFuture<'static, Result<Option<Vec<u8>>, SecureStorageError>> + Send + Sync,
>;

/// Host callback: deletes all keys.
pub type SecureStorageCleaner =
    Box<dyn Fn() -> BoxFuture<'static, Result<(), SecureStorageError>> + Send + Sync>;

/// [`SecureStorage`] that forwards to the host-provided closures.
///
/// Deliberately not `Clone`: [`crate::app::WalletApp`] owns the only handle, so secure storage
/// can only be reached through it, and every change to it is serialized by `&mut WalletApp`.
///
/// ```
/// use rust_wallet::storage::secure_storage::{SecureStorageError, SecureStorageWriter};
///
/// // A writer that rejects everything; readers/cleaners follow the same shape.
/// let writer: SecureStorageWriter = Box::new(|key, _data| {
///     Box::pin(async move { Err(SecureStorageError::WriteFailed(format!("{key}: read-only"))) })
/// });
/// ```
pub struct HostSecureStorage {
    writer: SecureStorageWriter,
    reader: SecureStorageReader,
    cleaner: SecureStorageCleaner,
}

impl HostSecureStorage {
    pub(crate) fn new(
        writer: SecureStorageWriter,
        reader: SecureStorageReader,
        cleaner: SecureStorageCleaner,
    ) -> Self {
        Self {
            writer,
            reader,
            cleaner,
        }
    }
}

impl SecureStorage for HostSecureStorage {
    async fn write(
        &mut self,
        key: String,
        data: Option<Vec<u8>>,
    ) -> Result<(), SecureStorageError> {
        // Routine traffic, so `debug`: at `warn` every read and write of normal operation drowns
        // out the entries that really are warnings. Only the key is logged, never the value.
        log::debug!("Secure storage write: {key}");
        (self.writer)(key.clone(), data).await.inspect_err(|error| {
            log::error!("Secure storage write failed for {key}: {error}");
        })
    }

    async fn read(&self, key: String) -> Result<Option<Vec<u8>>, SecureStorageError> {
        log::debug!("Secure storage read: {key}");
        (self.reader)(key.clone()).await.inspect_err(|error| {
            log::error!("Secure storage read failed for {key}: {error}");
        })
    }

    async fn clean(&mut self) -> Result<(), SecureStorageError> {
        log::warn!("Secure storage clean");
        (self.cleaner)().await.inspect_err(|error| {
            log::error!("Secure storage clean failed: {error}");
        })
    }
}

/// In-memory [`SecureStorage`] with optional injected failures, for tests.
#[cfg(test)]
pub(crate) mod mock_secure_storage {
    use super::*;
    use std::collections::{HashMap, HashSet};

    /// Not `Clone`, like the real one: a test owns it and lends it to the code under test.
    #[derive(Debug, Default)]
    pub(crate) struct MockSecureStorage {
        data: HashMap<String, Vec<u8>>,
        read_failure: bool,
        write_failure: bool,
        /// Keys whose writes fail even while `write_failure` is off.
        failing_keys: HashSet<String>,
    }

    impl MockSecureStorage {
        pub(crate) fn new() -> Self {
            Self::default()
        }

        pub(crate) fn new_failing(read_failure: bool, write_failure: bool) -> Self {
            Self {
                read_failure,
                write_failure,
                ..Self::default()
            }
        }

        /// Makes every later write to `key` fail, or succeed again.
        pub(crate) fn fail_writes_to(&mut self, key: &str, fail: bool) {
            if fail {
                self.failing_keys.insert(key.to_owned());
            } else {
                self.failing_keys.remove(key);
            }
        }
    }

    impl SecureStorage for MockSecureStorage {
        async fn write(
            &mut self,
            key: String,
            data: Option<Vec<u8>>,
        ) -> Result<(), SecureStorageError> {
            if self.write_failure || self.failing_keys.contains(&key) {
                return Err(SecureStorageError::WriteFailed("write denied".to_owned()));
            }
            match data {
                Some(data) => self.data.insert(key, data),
                None => self.data.remove(&key),
            };
            Ok(())
        }

        async fn read(&self, key: String) -> Result<Option<Vec<u8>>, SecureStorageError> {
            if self.read_failure {
                Err(SecureStorageError::ReadFailed("read denied".to_owned()))
            } else {
                Ok(self.data.get(&key).cloned())
            }
        }

        async fn clean(&mut self) -> Result<(), SecureStorageError> {
            self.data.clear();
            Ok(())
        }
    }
}
