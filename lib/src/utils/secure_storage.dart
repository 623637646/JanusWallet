import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:janus_wallet/src/utils/logger.dart';

/// Keychain / Keystore access exposed as the three closures `initContext`
/// expects. Values are base64-encoded; a closure returns an error message on
/// failure and `null` on success.
///
/// ```dart
/// final storage = SecureStorageManager();
/// final context = await initContext(
///   workingDir: dir,
///   logger: logFromRust,
///   secureStorageWriter: storage.writer(),
///   secureStorageReader: storage.reader(),
///   secureStorageCleaner: storage.cleaner(),
/// );
/// ```
class SecureStorageManager {
  final _storage = FlutterSecureStorage(
    iOptions: IOSOptions(
      accessibility: KeychainAccessibility.unlocked_this_device,
      accessControlFlags: [],
      synchronizable: false,
    ),

    // Never wipe on error: an unreadable entry (OS upgrade, a restore from a
    // backup made before the app opted out of backups, damaged Keystore) must
    // surface as an error, not as a silently erased store. Erasing loses the PIN record and with it the key to everything
    // it protects, while Rust answers a read error with a reset screen that
    // also offers a retry, and resets only if the user confirms. Read and
    // write failures reach Rust through the closures below.
    aOptions: AndroidOptions(
      resetOnError: false,
      migrateOnAlgorithmChange: true,
      // Back up entries before an algorithm migration, so a migration that
      // fails or is interrupted can be recovered instead of losing them.
      migrateWithBackup: true,
      keyCipherAlgorithm:
          KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding,
      storageCipherAlgorithm: StorageCipherAlgorithm.AES_GCM_NoPadding,
      enforceBiometrics: false,
    ),
  );

  /// `(key, data)` writes; `(key, null)` deletes.
  FutureOr<String?> Function(String, Uint8List?) writer() {
    return (key, data) async {
      try {
        if (data == null) {
          await _storage.delete(key: key);
        } else {
          await _storage.write(key: key, value: base64Encode(data));
        }
        return null;
      } catch (error, stackTrace) {
        logger.e(
          'Secure storage write failed',
          error: error,
          stackTrace: stackTrace,
        );
        return error.toString();
      }
    };
  }

  /// Returns `(value, null)` — `value` is `null` when the key is absent.
  FutureOr<(Uint8List?, String?)> Function(String) reader() {
    return (key) async {
      try {
        final value = await _storage.read(key: key);
        if (value == null) return (null, null);
        return (base64Decode(value), null);
      } catch (error, stackTrace) {
        logger.e(
          'Secure storage read failed',
          error: error,
          stackTrace: stackTrace,
        );
        return (null, error.toString());
      }
    };
  }

  /// Deletes every key stored by this app.
  FutureOr<String?> Function() cleaner() {
    return () async {
      try {
        await _storage.deleteAll();
        return null;
      } catch (error, stackTrace) {
        logger.e(
          'Secure storage clean failed',
          error: error,
          stackTrace: stackTrace,
        );
        return error.toString();
      }
    };
  }
}
