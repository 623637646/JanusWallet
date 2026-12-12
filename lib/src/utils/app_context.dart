import 'dart:async';
import 'dart:ui';

import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:janus_wallet/src/rust/api/context.dart';
import 'package:janus_wallet/src/utils/logger.dart';
import 'package:janus_wallet/src/utils/secure_storage.dart';
import 'package:sqflite/sqflite.dart';

/// The Rust [Context], booted by `main` before the app starts and injected
/// with `overrideWithValue`. Read it through [AppContextRef.appContext].
final appContextProvider = Provider<Context>(
  (ref) => throw StateError('appContextProvider is set up by main'),
);

/// Boots the Rust core, pushes the system locales to it, and keeps them in
/// step for the life of the app. A failure here is fatal: the app cannot
/// start, and the error is logged.
///
/// ```dart
/// final context = await initAppContext();
/// runApp(ProviderScope(
///   overrides: [appContextProvider.overrideWithValue(context)],
///   child: const MyApp(),
/// ));
/// ```
Future<Context> initAppContext() async {
  try {
    final workingDir = await getDatabasesPath();
    final secureStorage = SecureStorageManager();

    final context = await initContext(
      workingDir: workingDir,
      logger: logFromRust,
      readDatabaseKey: secureStorage.readDatabaseKey,
      writeDatabaseKey: secureStorage.writeDatabaseKey,
      clearSecureStorage: secureStorage.clear,
    );

    await _updateSystemLanguages(context);
    // A WidgetsBindingObserver rather than `PlatformDispatcher.onLocaleChanged`,
    // which would replace the callback Flutter's own locale handling installs.
    WidgetsBinding.instance.addObserver(_SystemLocaleObserver(context));

    logger.i('App context initialized (workingDir: $workingDir)');
    return context;
  } catch (error, stackTrace) {
    logger.e(
      'Failed to initialize app context',
      error: error,
      stackTrace: stackTrace,
    );
    rethrow;
  }
}

/// Forwards system locale changes to the Rust context.
class _SystemLocaleObserver with WidgetsBindingObserver {
  final Context _context;

  _SystemLocaleObserver(this._context);

  @override
  void didChangeLocales(List<Locale>? locales) {
    unawaited(_updateSystemLanguages(_context));
  }
}

/// Sends the current system locales to Rust as BCP-47 tags (`en-US`,
/// `zh-Hans-CN`), script included so Rust negotiates on the full tag.
Future<void> _updateSystemLanguages(Context context) async {
  final languages = PlatformDispatcher.instance.locales
      .map((locale) => locale.toLanguageTag())
      .toList();
  await context.setSystemLanguages(languages: languages);
}

/// Access to the [Context] from any `ConsumerWidget`.
extension AppContextRef on WidgetRef {
  /// The Rust [Context].
  Context get appContext => read(appContextProvider);
}
