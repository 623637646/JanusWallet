import 'dart:ui';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../rust/api/app_mode.dart';
import '../rust/api/localization.dart';
import '../utils/app_context.dart';
import '../utils/design_tokens.dart';
import '../utils/logger.dart';

/// Shown instead of the whole app when the Rust core fails to start
/// (`initAppContext` throws: the database cannot be opened, say). It offers a
/// retry, which boots the core again; the error itself is only logged.
///
/// The one screen not built on [LocalizedText]: that needs the [Context] that
/// failed to start. Its text comes from [lookUpTextWithoutContext] instead,
/// in the system's language.
class BootstrapErrorScreen extends ConsumerWidget {
  const BootstrapErrorScreen({super.key});

  /// The text for [textId] in the system's language, or [textId] itself if
  /// no locale defines it.
  static String _text(String textId) {
    final text = lookUpTextWithoutContext(
      textId: textId,
      systemLanguages: PlatformDispatcher.instance.locales
          .map((locale) => locale.toLanguageTag())
          .toList(),
    );
    if (text == null) {
      logger.w('No text for $textId');
    }
    return text ?? textId;
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final tokens = DesignTokens.of(AppMode.init);
    final btnPrimary = tokens.components.buttonPrimary;

    return Scaffold(
      backgroundColor: tokens.colors.canvas,
      body: SafeArea(
        child: Padding(
          padding: EdgeInsets.all(DesignTokens.spacing.lg),
          child: Column(
            children: [
              const Spacer(),
              Icon(
                Icons.error_outline,
                color: tokens.colors.danger,
                size: 48.0,
              ),
              SizedBox(height: DesignTokens.spacing.md),
              Text(
                _text('bootstrap-error-title'),
                style: DesignTokens.typography.bodyStrong.copyWith(
                  color: tokens.colors.ink,
                  fontSize: 20.0,
                ),
                textAlign: TextAlign.center,
              ),
              SizedBox(height: DesignTokens.spacing.sm),
              Text(
                _text('bootstrap-error-message'),
                style: DesignTokens.typography.body.copyWith(
                  color: tokens.colors.bodyMuted,
                ),
                textAlign: TextAlign.center,
              ),
              const Spacer(),
              SizedBox(
                width: double.infinity,
                child: ElevatedButton(
                  onPressed: () {
                    logger.i('Retrying to start the app');
                    // No `Context` exists to drop: the failed start made none.
                    ref.invalidate(appContextProvider);
                  },
                  style: ElevatedButton.styleFrom(
                    backgroundColor: btnPrimary.backgroundColor,
                    foregroundColor: btnPrimary.textColor,
                    elevation: 0,
                    padding: btnPrimary.padding,
                    shape: RoundedRectangleBorder(
                      borderRadius: btnPrimary.borderRadius,
                    ),
                  ),
                  child: Text(
                    _text('bootstrap-error-retry'),
                    style: DesignTokens.typography.body.copyWith(
                      fontWeight: FontWeight.w600,
                      color: btnPrimary.textColor,
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
