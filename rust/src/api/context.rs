use crate::utils::bridge_helper::{bridge_event_stream, BridgeSubscription};
use flutter_rust_bridge::{frb, DartFnFuture, PanicBacktrace};
pub use rust_wallet::logger::{LogEntry, LogLevel};
use rust_wallet::{
    app::WalletApp,
    logger::get_logger_observable,
    storage::secure_storage::{SecureStorage, SecureStorageError},
};
use std::convert::Infallible;
use std::num::NonZeroUsize;

/// FRB entry point, run once by `RustLib.init()`. Enables panic backtraces.
#[flutter_rust_bridge::frb(init)]
pub async fn init_rust() {
    std::env::set_var("RUST_BACKTRACE", "1");
    PanicBacktrace::setup();
}

/// How many log entries wait for Dart at most. Beyond this the oldest waiting entries are dropped,
/// keeping the newest, which are the ones closest to whatever caused the burst; the bridge logs a
/// warning saying how many.
const LOG_BUFFER_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

#[frb(mirror(LogEntry))]
pub struct _LogEntry {
    pub time_millis: u128,
    pub level: LogLevel,
    pub tag: String,
    pub msg: String,
}

#[frb(mirror(LogLevel))]
pub enum _LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

/// Boots the Rust core and returns the [`Context`] every other API hangs off.
///
/// Dart supplies the log sink and the secure-storage callbacks, which keep the one entry the app
/// has there, the database key. A callback reports failure by returning an error message,
/// success by returning `null`.
///
/// Never fails: stored data that cannot be loaded leaves the storage `StorageStatus.unreadable`,
/// and the app offers a retry and a reset.
///
/// ```dart
/// final context = await initContext(
///   workingDir: await getDatabasesPath(),
///   logger: logFromRust,
///   readDatabaseKey: () async => (bytesOrNull, null),
///   writeDatabaseKey: (key) async => null,
///   clearSecureStorage: () async => null,
/// );
/// ```
pub async fn init_context(
    working_dir: String,
    logger: impl Fn(LogEntry) -> DartFnFuture<()> + Send + 'static,
    read_database_key: impl Fn() -> DartFnFuture<(Option<Vec<u8>>, Option<String>)>
        + Send
        + Sync
        + 'static,
    write_database_key: impl Fn(Vec<u8>) -> DartFnFuture<Option<String>> + Send + Sync + 'static,
    clear_secure_storage: impl Fn() -> DartFnFuture<Option<String>> + Send + Sync + 'static,
) -> Context {
    // Must init logger first
    let _log_subscription = bridge_event_stream(
        get_logger_observable(),
        LOG_BUFFER_CAPACITY,
        logger,
        // The log subject never completes today. Should that change, Dart merely stops receiving
        // Rust logs: a panic here would take the whole app down over a logging channel.
        |_: Option<Infallible>| Box::pin(async {}),
    );

    let secure_storage = SecureStorage::new(
        move || {
            let future = read_database_key();
            Box::pin(async move {
                match future.await {
                    (_, Some(error)) => Err(SecureStorageError(error)),
                    (key, None) => Ok(key),
                }
            })
        },
        move |key| {
            let future = write_database_key(key);
            Box::pin(async move { failure(future.await) })
        },
        move || {
            let future = clear_secure_storage();
            Box::pin(async move { failure(future.await) })
        },
    );
    let wallet_app = WalletApp::new(working_dir.into(), secure_storage).await;

    Context {
        wallet_app,
        _log_subscription,
    }
}

/// A Dart callback's answer: an error message, or `None` for success.
fn failure(error: Option<String>) -> Result<(), SecureStorageError> {
    error.map_or(Ok(()), |error| Err(SecureStorageError(error)))
}

/// Opaque handle to the running wallet core. Obtain it from [`init_context`];
/// on the Dart side it is provided by `appContextProvider`.
///
/// Every method that changes state takes `&mut self`, which is what gives [`WalletApp`] the
/// exclusive access its own `&mut self` methods ask for: FRB keeps an opaque type behind a lock,
/// and holds the write lock for the whole of a `&mut self` call, so two of them never interleave.
/// Methods that only subscribe take `&self`, and so the read lock. A Rust-side task that needs the
/// wallet would have no such lock to go through; give `Context` one of its own then.
///
/// While a call holds the write lock it may wait on the Dart secure-storage callbacks, so those
/// callbacks must never call back into `Context`: the call would wait for the lock forever.
#[flutter_rust_bridge::frb(opaque)]
pub struct Context {
    pub(crate) wallet_app: WalletApp,
    _log_subscription: BridgeSubscription,
}

impl Context {
    /// Wipes secure storage and the database, and starts again on a new one. Irreversible; the
    /// app mode stream then emits `AppMode.init`, and the storage status `StorageStatus.ready`.
    ///
    /// ```dart
    /// await ref.appContext.resetApp();
    /// ```
    pub async fn reset_app(&mut self) -> anyhow::Result<()> {
        self.wallet_app.reset_app().await?;
        Ok(())
    }
}
