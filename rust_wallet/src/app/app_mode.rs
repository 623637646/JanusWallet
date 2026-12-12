//! App mode.

use super::WalletApp;
use crate::{error::WalletError, managers::app_mode::AppMode, published::PublishedObservable};

impl WalletApp {
    /// The current mode; replays the latest value.
    pub fn app_mode(&self) -> PublishedObservable<AppMode> {
        self.app_mode.observable()
    }

    /// Persists `app_mode` and emits it on [`app_mode`](Self::app_mode).
    pub async fn set_app_mode(&mut self, app_mode: AppMode) -> Result<(), WalletError> {
        let database = self.storage.database()?;
        self.app_mode.set(database, app_mode.clone()).await?;
        log::info!("App mode set to {app_mode:?}");
        Ok(())
    }
}
