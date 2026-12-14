use crate::api::context::Context;
use crate::utils::bridge_helper::{bridge_state_stream, BridgeSubscription};
use crate::utils::never::BridgeNever;
use flutter_rust_bridge::{frb, DartFnFuture};
pub use rust_wallet::storage::StorageStatus;

/// Mirror of `rust_wallet`'s `StorageStatus` for Dart.
#[frb(mirror(StorageStatus))]
pub enum _StorageStatus {
    /// The stored data is loaded; everything else in the app works.
    Ready,
    /// The stored data cannot be loaded, because the database does not open or what it holds
    /// does not load; the UI offers [`Context::retry_loading`] and [`Context::reset_app`], and
    /// nothing else.
    Unreadable,
}

impl Context {
    /// Streams the [`StorageStatus`], replaying the latest value.
    ///
    /// ```dart
    /// RustStreamBuilder<StorageStatus, BridgeNever>(
    ///   subscriptionBuilder: (ctx, onNext, onTermination) =>
    ///       ctx.storageStatusStream(onNext: onNext, onTermination: onTermination),
    ///   builder: (context, status) => Text('$status'),
    /// )
    /// ```
    pub async fn storage_status_stream(
        &self,
        on_next: impl Fn(StorageStatus) -> DartFnFuture<()> + Send + 'static,
        on_termination: impl FnOnce(Option<BridgeNever>) -> DartFnFuture<()> + Send + 'static,
    ) -> BridgeSubscription {
        bridge_state_stream(self.wallet_app.storage_status(), on_next, on_termination)
    }

    /// Opens and loads the stored data again after it could not be loaded; throws if it still
    /// cannot be.
    ///
    /// ```dart
    /// await ref.appContext.retryLoading();
    /// ```
    pub async fn retry_loading(&mut self) -> anyhow::Result<()> {
        self.wallet_app.retry_loading().await?;
        Ok(())
    }
}
