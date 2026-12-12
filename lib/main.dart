import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:janus_wallet/src/rust/frb_generated.dart';
import 'package:janus_wallet/src/utils/app_context.dart';
import 'package:janus_wallet/src/utils/ffi_logging_handler.dart';
import 'package:janus_wallet/src/widgets/my_app.dart';

/// Entry point: loads the Rust library and boots its core while the native
/// splash screen is still up, then starts the app. Either failing ends the
/// launch: no screen of the app can work without them.
Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  await RustLib.init(handler: CustomLoggingHandler());
  final context = await initAppContext();

  runApp(
    ProviderScope(
      overrides: [appContextProvider.overrideWithValue(context)],
      child: const MyApp(),
    ),
  );
}
