use crate::api::context::Context;
use crate::utils::bridge_helper::{bridge_state_stream, BridgeSubscription};
use crate::utils::never::BridgeNever;
use flutter_rust_bridge::{frb, DartFnFuture};
use rust_wallet::managers::pin::manager::PIN_LENGTH;
pub use rust_wallet::managers::pin::manager::{PinAttemptResult, PinStatus};
use zeroize::Zeroizing;

/// Mirror of `rust_wallet`'s `PinAttemptResult` for Dart
/// (`PinAttemptResult_Success` / `PinAttemptResult_Failed`).
#[frb(mirror(PinAttemptResult))]
pub enum _PinAttemptResult {
    Success,
    /// Remaining attempts; `0` means the app has been reset.
    Failed(u8),
}

/// Mirror of `rust_wallet`'s `PinStatus` for Dart.
#[frb(mirror(PinStatus))]
pub enum _PinStatus {
    NotSet,
    Enabled,
    /// The PIN record cannot be loaded; the UI offers [`Context::retry_loading`] and
    /// [`Context::reset_app`], and nothing else.
    Unreadable,
}

/// How many digits a PIN has. Rust refuses any other length, so the keypad takes its length
/// from here rather than from a number of its own.
///
/// ```dart
/// final length = pinLength();
/// ```
#[frb(sync)]
pub fn pin_length() -> u32 {
    PIN_LENGTH as u32
}

// PINs arrive as owned `Vec<u8>`, not `&[u8]`: the bridge decodes each argument into a buffer
// of its own, and taking it by value is the only way to wrap that buffer in `Zeroizing` so it is
// wiped once the call ends. The bridge's own transfer buffer is out of reach either way.
impl Context {
    /// Streams the [`PinStatus`], replaying the latest value.
    pub async fn pin_status_stream(
        &self,
        on_next: impl Fn(PinStatus) -> DartFnFuture<()> + Send + 'static,
        on_termination: impl FnOnce(Option<BridgeNever>) -> DartFnFuture<()> + Send + 'static,
    ) -> BridgeSubscription {
        bridge_state_stream(self.wallet_app.pin_status(), on_next, on_termination)
    }

    /// Loads the PIN record again after it could not be loaded; throws if it still cannot be.
    pub async fn retry_loading(&mut self) -> anyhow::Result<()> {
        self.wallet_app.retry_loading().await?;
        Ok(())
    }

    /// Sets the initial PIN. `pin` is the raw digit list (e.g. `[1,2,3,4,5,6]`): [`pin_length`]
    /// digits, each 0 to 9. Any other PIN is a bug in the caller: Rust panics, which reaches Dart as
    /// a `PanicException`, before anything is stored or counted. The same holds for every PIN
    /// below.
    ///
    /// Throws if a PIN already exists.
    ///
    /// ```dart
    /// await ref.appContext.createPin(pin: [1, 2, 3, 4, 5, 6]);
    /// ```
    pub async fn create_pin(&mut self, pin: Vec<u8>) -> anyhow::Result<()> {
        let pin = Zeroizing::new(pin);
        self.wallet_app.create_pin(&pin).await?;
        Ok(())
    }

    /// Replaces the PIN; a wrong `old_pin` counts as a failed attempt, and the last one resets
    /// the app before this returns.
    pub async fn update_pin(
        &mut self,
        old_pin: Vec<u8>,
        new_pin: Vec<u8>,
    ) -> anyhow::Result<PinAttemptResult> {
        let old_pin = Zeroizing::new(old_pin);
        let new_pin = Zeroizing::new(new_pin);
        Ok(self.wallet_app.update_pin(&old_pin, &new_pin).await?)
    }

    /// Checks the PIN.
    ///
    /// ```dart
    /// final result = await ref.appContext.verifyPin(pin: digits);
    /// switch (result) {
    ///   case PinAttemptResult_Success():
    ///     // unlocked
    ///   case PinAttemptResult_Failed(:final field0):
    ///     // field0 == remaining attempts; 0 => app was reset
    /// }
    /// ```
    pub async fn verify_pin(&mut self, pin: Vec<u8>) -> anyhow::Result<PinAttemptResult> {
        let pin = Zeroizing::new(pin);
        Ok(self.wallet_app.verify_pin(&pin).await?)
    }
}
