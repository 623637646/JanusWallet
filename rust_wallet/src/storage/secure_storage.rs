//! The host's secure storage (Keychain / Keystore). The app keeps one thing there: the key the
//! database is encrypted under.

use futures::future::BoxFuture;
use thiserror::Error;

/// A secure-storage call the host reports as failed, with the host's message.
#[derive(Error, Debug)]
#[error("Secure storage failed: {0}")]
pub struct SecureStorageError(pub String);

/// What a host callback returns.
pub type SecureStorageFuture<T> = BoxFuture<'static, Result<T, SecureStorageError>>;

/// Secure storage, through callbacks the host (Dart) supplies.
pub struct SecureStorage {
    read_key: Box<dyn Fn() -> SecureStorageFuture<Option<Vec<u8>>> + Send + Sync>,
    write_key: Box<dyn Fn(Vec<u8>) -> SecureStorageFuture<()> + Send + Sync>,
    clear: Box<dyn Fn() -> SecureStorageFuture<()> + Send + Sync>,
}

impl SecureStorage {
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
    pub fn new(
        read_key: impl Fn() -> SecureStorageFuture<Option<Vec<u8>>> + Send + Sync + 'static,
        write_key: impl Fn(Vec<u8>) -> SecureStorageFuture<()> + Send + Sync + 'static,
        clear: impl Fn() -> SecureStorageFuture<()> + Send + Sync + 'static,
    ) -> Self {
        Self {
            read_key: Box::new(read_key),
            write_key: Box::new(write_key),
            clear: Box::new(clear),
        }
    }

    pub(crate) async fn read_key(&self) -> Result<Option<Vec<u8>>, SecureStorageError> {
        log::debug!("Reading the database key from secure storage");
        (self.read_key)().await
    }

    pub(crate) async fn write_key(&mut self, key: Vec<u8>) -> Result<(), SecureStorageError> {
        log::debug!("Writing the database key to secure storage");
        (self.write_key)(key).await
    }

    pub(crate) async fn clear(&mut self) -> Result<(), SecureStorageError> {
        log::warn!("Clearing secure storage");
        (self.clear)().await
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
