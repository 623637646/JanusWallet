import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../utils/app_context.dart';
import '../../utils/design_tokens.dart';
import '../../utils/logger.dart';
import 'localized_text.dart';
import 'toast.dart';

/// Full wallet reset behind a confirmation dialog, for every screen that
/// offers one. It asks for no PIN, on purpose; `WalletApp::reset_app` in
/// Rust says why.
///
/// ```dart
/// await ResetWalletDialog.confirmAndReset(context, ref);
/// ```
abstract final class ResetWalletDialog {
  /// Warns that all local data goes, then resets the app if the user
  /// confirms. A failed reset is logged and shown as a toast.
  static Future<void> confirmAndReset(
    BuildContext context,
    WidgetRef ref,
  ) async {
    final tokens = DesignTheme.of(context);
    // Read before the dialog: `ref` must not be used after an async gap, when
    // the calling screen may already be gone.
    final appContext = ref.appContext;
    final bool? confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        backgroundColor: tokens.colors.canvasParchment,
        shape: RoundedRectangleBorder(borderRadius: DesignTokens.rounded.md),
        title: Row(
          children: [
            Icon(
              Icons.warning_amber_rounded,
              color: tokens.colors.danger,
              size: 28.0,
            ),
            SizedBox(width: DesignTokens.spacing.xs),
            LocalizedText(
              'settings-reset-warning-title',
              style: DesignTokens.typography.bodyStrong.copyWith(
                color: tokens.colors.ink,
                fontSize: 18.0,
              ),
            ),
          ],
        ),
        content: LocalizedText(
          'settings-reset-warning-message',
          style: DesignTokens.typography.body.copyWith(
            color: tokens.colors.ink,
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: LocalizedText(
              'settings-reset-warning-cancel',
              style: DesignTokens.typography.buttonUtility.copyWith(
                color: tokens.colors.bodyMuted,
              ),
            ),
          ),
          TextButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: LocalizedText(
              'settings-reset-warning-confirm',
              style: DesignTokens.typography.buttonUtility.copyWith(
                color: tokens.colors.danger,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
      ),
    );
    if (confirmed != true) return;

    logger.w('Resetting the wallet on user request');
    try {
      await appContext.resetApp();
    } catch (error, stackTrace) {
      logger.e('Failed to reset the app', error: error, stackTrace: stackTrace);
      if (context.mounted) {
        Toast.show(context, 'reset-failed');
      }
    }
  }
}
