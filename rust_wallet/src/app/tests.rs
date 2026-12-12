//! `WalletApp` end to end, on a real database and a fake host secure storage: what holds across
//! features and the storage they share. Each part on its own is tested beside it.

use super::*;
use crate::{
    managers::{
        localization::Language,
        pin::{self, PinAttemptResult, PinStatus, TOTAL_ATTEMPTS},
    },
    storage::{db::Database, secure_storage::fake::FakeSecureStorage},
};
use rx_rust::observable::ObservableExt;
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

const PIN: &[u8] = &[1, 2, 3, 4, 5, 6];
const WRONG_PIN: &[u8] = &[1, 1, 1, 1, 1, 1];

type Store = FakeSecureStorage;

/// A directory of its own for one test's database. Numbered, not timestamped: on macOS the
/// clock ticks in microseconds, so tests running in parallel could get the same time.
fn temp_dir() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    std::env::temp_dir().join(format!(
        "janus_wallet_app_test_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// A `WalletApp` on a fresh database in its own directory, with secure storage kept in
/// `store`, which the test can inspect.
async fn app(store: &Store) -> (WalletApp, PathBuf) {
    let dir = temp_dir();
    (open(&dir, store).await, dir)
}

/// A `WalletApp` started on `dir`, as a launch of the app would: on the database already
/// there, if any.
async fn open(dir: &Path, store: &Store) -> WalletApp {
    WalletApp::new(dir.to_owned(), store.secure_storage()).await
}

/// A `WalletApp` restarted on `dir` whose database holds `record` as the PIN record.
async fn open_with_pin_record(dir: &Path, store: &Store, record: &[u8]) -> WalletApp {
    let mut app = open(dir, store).await;
    app.storage
        .database()
        .unwrap()
        .write_unique::<pin::Entity>(pin::Model {
            id: 0,
            record: Some(record.to_vec()),
            failed_attempts: 0,
        })
        .await
        .unwrap();
    drop(app);
    open(dir, store).await
}

/// The value a replaying observable holds now.
macro_rules! current {
    ($observable:expr) => {
        $observable
            .into_try_future()
            .await
            .unwrap()
            .expect("a replaying observable")
    };
}

/// The last allowed failure wipes everything within the same call, so the attempt that used
/// up the PIN is answered only once the wallet is gone.
#[tokio::test]
async fn the_last_failed_attempt_resets_the_app_before_returning() {
    let store = Store::default();
    let (mut app, dir) = app(&store).await;
    app.set_app_mode(AppMode::ColdWallet).await.unwrap();
    app.set_language(Some(Language::Chinese)).await.unwrap();
    app.create_pin(PIN).await.unwrap();
    let key = store.key();

    for remaining in (1..TOTAL_ATTEMPTS).rev() {
        assert!(matches!(
            app.verify_pin(WRONG_PIN).await,
            Ok(PinAttemptResult::Failed(left)) if left == remaining
        ));
        assert_eq!(current!(app.pin_status()), PinStatus::Enabled);
    }
    assert!(matches!(
        app.verify_pin(WRONG_PIN).await,
        Ok(PinAttemptResult::Failed(0))
    ));

    assert_eq!(current!(app.pin_status()), PinStatus::NotSet);
    assert_eq!(current!(app.app_mode()), AppMode::Init);
    assert_eq!(current!(app.language()), None);
    // A new database, under a new key.
    assert_ne!(store.key(), key);

    // The wallet is usable again from scratch.
    app.create_pin(PIN).await.unwrap();
    assert!(matches!(
        app.verify_pin(PIN).await,
        Ok(PinAttemptResult::Success)
    ));

    let _ = std::fs::remove_dir_all(dir);
}

/// A reset takes the persisted state with it: a fresh start on the same directory finds
/// none of it.
#[tokio::test]
async fn reset_app_wipes_what_a_restart_would_load() {
    let store = Store::default();
    let (mut app, dir) = app(&store).await;
    app.set_app_mode(AppMode::HotWallet).await.unwrap();
    app.create_pin(PIN).await.unwrap();

    app.reset_app().await.unwrap();
    drop(app);
    let restarted = open(&dir, &store).await;

    assert_eq!(current!(restarted.pin_status()), PinStatus::NotSet);
    assert_eq!(current!(restarted.app_mode()), AppMode::Init);

    let _ = std::fs::remove_dir_all(dir);
}

/// A PIN record that does not decode does not stop the app from starting, but leaves the
/// whole database closed: everything stored is refused, a retry cannot help, and a reset
/// brings the wallet back to a fresh start.
#[tokio::test]
async fn a_pin_record_that_does_not_decode_asks_for_a_reset() {
    let store = Store::default();
    let dir = temp_dir();
    let mut app = open_with_pin_record(&dir, &store, b"not a record").await;

    assert_eq!(current!(app.storage_status()), StorageStatus::Unreadable);
    assert!(matches!(
        app.verify_pin(PIN).await,
        Err(WalletError::StorageUnreadable)
    ));
    assert!(matches!(
        app.set_app_mode(AppMode::HotWallet).await,
        Err(WalletError::StorageUnreadable)
    ));
    // Retrying cannot help a record that does not decode.
    assert!(matches!(
        app.retry_loading().await,
        Err(WalletError::PinRecordUndecodable)
    ));
    assert_eq!(current!(app.storage_status()), StorageStatus::Unreadable);

    app.reset_app().await.unwrap();

    assert_eq!(current!(app.storage_status()), StorageStatus::Ready);
    assert_eq!(current!(app.pin_status()), PinStatus::NotSet);
    app.create_pin(PIN).await.unwrap();
    assert!(matches!(
        app.verify_pin(PIN).await,
        Ok(PinAttemptResult::Success)
    ));

    let _ = std::fs::remove_dir_all(dir);
}

/// A database whose key is gone from secure storage cannot be opened: the app still starts,
/// refuses everything that would read or write stored data, leaves the file alone, and a
/// retry cannot help. A reset starts it again on a new database.
#[tokio::test]
async fn a_lost_database_key_asks_for_a_reset() {
    let store = Store::default();
    let (mut app, dir) = app(&store).await;
    app.set_app_mode(AppMode::ColdWallet).await.unwrap();
    app.create_pin(PIN).await.unwrap();
    drop(app);
    store.set_key(None);
    let file = std::fs::read(dir.join("wallet.db")).unwrap();

    let mut app = open(&dir, &store).await;

    assert_eq!(current!(app.storage_status()), StorageStatus::Unreadable);
    assert!(matches!(
        app.set_app_mode(AppMode::HotWallet).await,
        Err(WalletError::StorageUnreadable)
    ));
    assert!(matches!(
        app.set_language(Some(Language::English)).await,
        Err(WalletError::StorageUnreadable)
    ));
    assert!(matches!(
        app.verify_pin(PIN).await,
        Err(WalletError::StorageUnreadable)
    ));
    assert!(matches!(
        app.create_pin(PIN).await,
        Err(WalletError::StorageUnreadable)
    ));
    assert!(matches!(
        app.retry_loading().await,
        Err(WalletError::DatabaseKeyMissing)
    ));
    assert_eq!(std::fs::read(dir.join("wallet.db")).unwrap(), file);
    assert_eq!(store.key(), None);

    app.reset_app().await.unwrap();

    assert_eq!(current!(app.storage_status()), StorageStatus::Ready);
    assert_eq!(current!(app.pin_status()), PinStatus::NotSet);
    assert_eq!(current!(app.app_mode()), AppMode::Init);
    app.set_app_mode(AppMode::HotWallet).await.unwrap();
    app.create_pin(PIN).await.unwrap();

    let _ = std::fs::remove_dir_all(dir);
}

/// A key that cannot be read at startup asks for a reset too, but resets nothing: once secure
/// storage reads again, a retry brings back everything that was there.
#[tokio::test]
async fn a_failed_read_at_startup_asks_for_a_reset_and_a_retry_recovers() {
    let store = Store::default();
    let (mut app, dir) = app(&store).await;
    app.set_app_mode(AppMode::ColdWallet).await.unwrap();
    app.create_pin(PIN).await.unwrap();
    drop(app);

    store.fail_reads(true);
    let mut app = open(&dir, &store).await;
    assert_eq!(current!(app.storage_status()), StorageStatus::Unreadable);
    assert!(app.retry_loading().await.is_err());

    store.fail_reads(false);
    app.retry_loading().await.unwrap();

    assert_eq!(current!(app.pin_status()), PinStatus::Enabled);
    assert_eq!(current!(app.app_mode()), AppMode::ColdWallet);
    assert!(matches!(
        app.verify_pin(PIN).await,
        Ok(PinAttemptResult::Success)
    ));

    let _ = std::fs::remove_dir_all(dir);
}

/// A start on an existing database keeps everything stored: the PIN survives a restart.
#[tokio::test]
async fn a_restart_keeps_the_pin() {
    let store = Store::default();
    let (mut app, dir) = app(&store).await;
    app.set_language(Some(Language::Chinese)).await.unwrap();
    app.create_pin(PIN).await.unwrap();
    drop(app);

    let mut app = open(&dir, &store).await;

    assert_eq!(current!(app.pin_status()), PinStatus::Enabled);
    assert_eq!(current!(app.language()), Some(Language::Chinese));
    assert!(matches!(
        app.verify_pin(PIN).await,
        Ok(PinAttemptResult::Success)
    ));

    let _ = std::fs::remove_dir_all(dir);
}

/// The UI subscribes once and keeps listening, so a successful retry must reach the
/// subscriptions made before it, not only new ones.
#[tokio::test]
async fn subscribers_follow_a_successful_retry() {
    let store = Store::default();
    let (mut app, dir) = app(&store).await;
    app.set_language(Some(Language::Chinese)).await.unwrap();
    app.create_pin(PIN).await.unwrap();
    drop(app);
    store.fail_reads(true);
    let mut app = open(&dir, &store).await;

    let storage_statuses = Arc::new(Mutex::new(Vec::new()));
    let seen = storage_statuses.clone();
    let _storage_subscription = app
        .storage_status()
        .subscribe_with_callback(move |status| seen.lock().unwrap().push(status), |_| {});
    let pin_statuses = Arc::new(Mutex::new(Vec::new()));
    let seen = pin_statuses.clone();
    let _pin_subscription = app
        .pin_status()
        .subscribe_with_callback(move |status| seen.lock().unwrap().push(status), |_| {});
    let languages = Arc::new(Mutex::new(Vec::new()));
    let seen = languages.clone();
    let _language_subscription = app
        .language()
        .subscribe_with_callback(move |language| seen.lock().unwrap().push(language), |_| {});

    store.fail_reads(false);
    app.retry_loading().await.unwrap();

    assert_eq!(
        *storage_statuses.lock().unwrap(),
        [StorageStatus::Unreadable, StorageStatus::Ready]
    );
    assert_eq!(
        pin_statuses.lock().unwrap().last(),
        Some(&PinStatus::Enabled)
    );
    assert_eq!(
        languages.lock().unwrap().last(),
        Some(&Some(Language::Chinese))
    );

    let _ = std::fs::remove_dir_all(dir);
}

/// A reset that cannot clear secure storage has not happened: the app still asks for one,
/// the database is still there, and stored data is still refused.
#[tokio::test]
async fn a_failed_reset_keeps_asking_for_a_reset() {
    let store = Store::default();
    let (app, dir) = app(&store).await;
    drop(app);
    store.set_key(None);
    let mut app = open(&dir, &store).await;

    store.fail_clears(true);
    assert!(matches!(
        app.reset_app().await,
        Err(WalletError::SecureStorage(_))
    ));

    assert_eq!(current!(app.storage_status()), StorageStatus::Unreadable);
    assert!(Database::exists(&dir).unwrap());
    assert!(matches!(
        app.create_pin(PIN).await,
        Err(WalletError::StorageUnreadable)
    ));

    // Once secure storage can be cleared, the reset goes through.
    store.fail_clears(false);
    app.reset_app().await.unwrap();
    assert_eq!(current!(app.pin_status()), PinStatus::NotSet);

    let _ = std::fs::remove_dir_all(dir);
}
