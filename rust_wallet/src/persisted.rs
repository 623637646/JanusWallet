//! [`Persisted`]: a [`Published`] value that lives in a single-row table of its own.

use crate::{
    error::WalletError,
    published::{Published, PublishedObservable},
    storage::db::Database,
};

/// A value stored as the single row of a table.
pub(crate) trait Stored: Clone + Default + Send + Sync + 'static {
    /// Reads the stored value, or the default if none is stored.
    fn read(database: &Database) -> impl Future<Output = Result<Self, WalletError>> + Send;

    /// Stores `self`, replacing the stored value.
    fn write(self, database: &mut Database)
    -> impl Future<Output = Result<(), WalletError>> + Send;
}

/// A stored value, and every subscriber following it.
pub(crate) struct Persisted<T> {
    value: Published<T>,
}

impl<T: Stored> Persisted<T> {
    /// The default value, until [`load`](Self::load) reads the stored one.
    pub(crate) fn new() -> Self {
        Self {
            value: Published::new(T::default()),
        }
    }

    /// Reads the stored value and emits it. A failure leaves the value as it was.
    pub(crate) async fn load(&mut self, database: &Database) -> Result<(), WalletError> {
        self.value.set(T::read(database).await?);
        Ok(())
    }

    /// Stores `value`, then emits it. A failure leaves the value as it was.
    pub(crate) async fn set(
        &mut self,
        database: &mut Database,
        value: T,
    ) -> Result<(), WalletError> {
        value.clone().write(database).await?;
        self.value.set(value);
        Ok(())
    }

    pub(crate) fn value(&self) -> T {
        self.value.value()
    }

    /// Replays the current value, then follows every change.
    pub(crate) fn observable(&self) -> PublishedObservable<T> {
        self.value.observable()
    }
}
