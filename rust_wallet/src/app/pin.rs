//! PIN.

use super::WalletApp;
use crate::{
    error::WalletError,
    managers::pin::{PinAttemptResult, PinStatusObservable},
};

impl WalletApp {
    /// The status of the PIN; replays the latest value. Meaningful only while the stored data is
    /// [`StorageStatus::Ready`](crate::storage::StorageStatus::Ready).
    pub fn pin_status(&self) -> PinStatusObservable {
        self.pin.pin_status()
    }

    /// Sets the initial PIN. Fails if one exists.
    ///
    /// ```no_run
    /// # use rust_wallet::{app::WalletApp, managers::pin::PinAttemptResult};
    /// # async fn example(app: &mut WalletApp) -> Result<(), rust_wallet::error::WalletError> {
    /// app.create_pin(&[1, 2, 3, 4, 5, 6]).await?;
    ///
    /// match app.verify_pin(&[0, 0, 0, 0, 0, 0]).await? {
    ///     PinAttemptResult::Success => println!("unlocked"),
    ///     PinAttemptResult::Failed(left) => println!("{left} attempts left"),
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn create_pin(&mut self, pin: &[u8]) -> Result<(), WalletError> {
        let database = self.storage.database()?;
        self.pin.create(database, pin).await
    }

    /// Replaces the PIN. A wrong `old_pin` counts as a failed attempt; the last one resets the
    /// app before this returns.
    pub async fn update_pin(
        &mut self,
        old_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<PinAttemptResult, WalletError> {
        let database = self.storage.database()?;
        let result = self.pin.update_pin(database, old_pin, new_pin).await?;
        self.reset_if_attempts_exhausted(result).await
    }

    /// Checks the PIN. A wrong one counts as a failed attempt; the last one resets the app
    /// before this returns.
    pub async fn verify_pin(&mut self, pin: &[u8]) -> Result<PinAttemptResult, WalletError> {
        let database = self.storage.database()?;
        let result = self.pin.verify_pin(database, pin).await?;
        self.reset_if_attempts_exhausted(result).await
    }

    /// Resets the app once the attempts are used up, inside the same call that used up the last
    /// one: nothing can run between the attempt and the reset.
    ///
    /// A failed reset is returned, not swallowed. The count is already persisted at the limit,
    /// so no PIN is checked again: every later attempt reports exhaustion and resets again.
    async fn reset_if_attempts_exhausted(
        &mut self,
        result: PinAttemptResult,
    ) -> Result<PinAttemptResult, WalletError> {
        if let PinAttemptResult::Failed(0) = result {
            log::warn!("PIN attempts exhausted, resetting the app");
            self.reset_app().await?;
        }
        Ok(result)
    }
}
