//! The host's secure storage (Keychain / Keystore). The app keeps one thing there: the key the
//! database is encrypted under.

use futures::future::BoxFuture;
use thiserror::Error;

/// A secure-storage call the host reports as failed, with the host's message.
#[derive(Error, Debug)]
pub enum SecureStorageError {
    #[error("Read failed: {0}")]
    ReadFailed(String),

    #[error("Write failed: {0}")]
    WriteFailed(String),

/// What a host callback returns.
    #[error("Clean failed: {0}")]
    CleanFailed(String),
}

pub trait SecureStorage {
    fn write(
        &mut self,
        key: String,
        data: Option<Vec<u8>>,
    ) -> impl Future<Output = Result<(), SecureStorageError>>;

    fn read(
        &self,
        key: String,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, SecureStorageError>>;

    fn clean(&mut self) -> impl Future<Output = Result<(), SecureStorageError>>;
}

/// Secure storage, through callbacks the host (Dart) supplies.
pub type SecureStorageWriter = Box<
    dyn Fn(String, Option<Vec<u8>>) -> BoxFuture<'static, Result<(), SecureStorageError>>
        + Send
        + Sync,
>;

pub type SecureStorageReader = Box<
    dyn Fn(String) -> BoxFuture<'static, Result<Option<Vec<u8>>, SecureStorageError>> + Send + Sync,
>;

pub type SecureStorageCleaner =
    Box<dyn Fn() -> BoxFuture<'static, Result<(), SecureStorageError>> + Send + Sync>;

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
    /// `read_key` returns the stored database key, `None` if there is none; `write_key` stores
    /// one, replacing any; `clear` deletes everything the app keeps in secure storage.
    ///
    /// ```
    /// use rust_wallet::storage::secure_storage::SecureStorage;
    ///
    /// let secure_storage = SecureStorage::new(
    ///     || Box::pin(async { Ok(None) }),
    ///     |_key| Box::pin(async { Ok(()) }),
    ///     || Box::pin(async { Ok(()) }),
    /// );
    /// ```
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

/// Secure storage for tests.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    /// Shared, like the host's: it outlives one `WalletApp`, so the next one started finds what
    /// it held, as a relaunch would. Its reads, or its clears, can be made to fail.
    #[derive(Clone, Default)]
    pub(crate) struct FakeSecureStorage(Arc<State>);

    #[derive(Default)]
    struct State {
        key: Mutex<Option<Vec<u8>>>,
        fail_reads: AtomicBool,
        fail_clears: AtomicBool,
    }

    impl FakeSecureStorage {
        pub(crate) fn key(&self) -> Option<Vec<u8>> {
            self.0.key.lock().unwrap().clone()
        }

        pub(crate) fn set_key(&self, key: Option<Vec<u8>>) {
            *self.0.key.lock().unwrap() = key;
        }

        pub(crate) fn fail_reads(&self, fail: bool) {
            self.0.fail_reads.store(fail, Ordering::Relaxed);
        }

        pub(crate) fn fail_clears(&self, fail: bool) {
            self.0.fail_clears.store(fail, Ordering::Relaxed);
        }

        /// A [`SecureStorage`] backed by this one.
        pub(crate) fn secure_storage(&self) -> SecureStorage {
            let (reader, writer, clearer) = (self.0.clone(), self.0.clone(), self.0.clone());
            SecureStorage::new(
                move || {
                    let result = if reader.fail_reads.load(Ordering::Relaxed) {
                        Err(SecureStorageError("read denied".to_owned()))
                    } else {
                        Ok(reader.key.lock().unwrap().clone())
                    };
                    Box::pin(async move { result })
                },
                move |key| {
                    *writer.key.lock().unwrap() = Some(key);
                    Box::pin(async { Ok(()) })
                },
                move || {
                    let result = if clearer.fail_clears.load(Ordering::Relaxed) {
                        Err(SecureStorageError("clear denied".to_owned()))
                    } else {
                        *clearer.key.lock().unwrap() = None;
                        Ok(())
                    };
                    Box::pin(async move { result })
                },
            )
        }
    }
}
