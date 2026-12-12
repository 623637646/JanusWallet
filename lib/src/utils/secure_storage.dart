import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:janus_wallet/src/utils/logger.dart';

/// Keychain / Keystore access exposed as the three closures `initContext`
/// expects. Rust keeps a single entry here: the key the whole database is
/// encrypted under, base64-encoded. A closure returns an error message on
/// failure and `null` on success.
///
/// ```dart
/// final storage = SecureStorageManager();
/// final context = await initContext(
///   workingDir: dir,
///   logger: logFromRust,
///   readDatabaseKey: storage.readDatabaseKey,
///   writeDatabaseKey: storage.writeDatabaseKey,
///   clearSecureStorage: storage.clear,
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
    // surface as an error, not as a silently erased store. Erasing loses the
    // database key and with it everything the database holds, while Rust
    // answers a read error with a reset screen that also offers a retry, and
    // resets only if the user confirms. Read and write failures reach Rust
    // through the closures below.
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

  static const _databaseKey = 'database_key';

  /// Stores the database key, replacing any.
  Future<String?> writeDatabaseKey(Uint8List key) async {
    try {
      await _storage.write(key: _databaseKey, value: base64Encode(key));
      return null;
    } catch (error, stackTrace) {
      logger.e(
        'Secure storage write failed',
        error: error,
        stackTrace: stackTrace,
      );
      return error.toString();
    }
  }

  /// Returns `(key, null)`; `key` is `null` when none is stored.
  Future<(Uint8List?, String?)> readDatabaseKey() async {
    try {
      final value = await _storage.read(key: _databaseKey);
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
  }

  /// Deletes everything this app keeps in secure storage.
  Future<String?> clear() async {
    try {
      await _storage.deleteAll();
      return null;
    } catch (error, stackTrace) {
      logger.e(
        'Secure storage clear failed',
        error: error,
        stackTrace: stackTrace,
      );
      return error.toString();
    }
  }
}
