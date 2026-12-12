import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../utils/app_context.dart';
import '../utils/design_tokens.dart';
import '../utils/logger.dart';
import 'common/loading_overlay.dart';
import 'common/localized_text.dart';
import 'common/reset_wallet_dialog.dart';
import 'common/toast.dart';

/// Shown instead of the whole app while the stored data cannot be loaded
/// (`StorageStatus.unreadable`): the database does not open, or what it holds,
/// such as the PIN record, does not load. It offers the only two ways out: retry the
/// load, for a failure that may pass, or reset the wallet. Nothing resets
/// without the user's confirmation.
class ResetRequiredScreen extends ConsumerWidget {
  const ResetRequiredScreen({super.key});

  Future<void> _retry(BuildContext context, WidgetRef ref) async {
    // Read before any `await`: this screen goes away once the retry succeeds.
    final appContext = ref.appContext;
    final loading = ref.read(globalLoadingProvider.notifier);
    loading.show();
    try {
      await appContext.retryLoading();
      logger.i('Stored data loaded on retry');
    } catch (error, stackTrace) {
      logger.w('Retry still fails', error: error, stackTrace: stackTrace);
      if (context.mounted) {
        Toast.show(context, 'reset-required-retry-failed');
      }
    } finally {
      loading.hide();
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final tokens = DesignTheme.of(context);
    final btnPrimary = tokens.components.buttonPrimary;
    final btnSecondary = tokens.components.buttonSecondaryPill;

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
              LocalizedText(
                'reset-required-title',
                style: DesignTokens.typography.bodyStrong.copyWith(
                  color: tokens.colors.ink,
                  fontSize: 20.0,
                ),
                textAlign: TextAlign.center,
              ),
              SizedBox(height: DesignTokens.spacing.sm),
              LocalizedText(
                'reset-required-message',
                style: DesignTokens.typography.body.copyWith(
                  color: tokens.colors.bodyMuted,
                ),
                textAlign: TextAlign.center,
              ),
              const Spacer(),
              SizedBox(
                width: double.infinity,
                child: ElevatedButton(
                  onPressed: () => _retry(context, ref),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: btnPrimary.backgroundColor,
                    foregroundColor: btnPrimary.textColor,
                    elevation: 0,
                    padding: btnPrimary.padding,
                    shape: RoundedRectangleBorder(
                      borderRadius: btnPrimary.borderRadius,
                    ),
                  ),
                  child: LocalizedText(
                    'reset-required-retry',
                    style: DesignTokens.typography.body.copyWith(
                      fontWeight: FontWeight.w600,
                      color: btnPrimary.textColor,
                    ),
                  ),
                ),
              ),
              SizedBox(height: DesignTokens.spacing.md),
              SizedBox(
                width: double.infinity,
                child: OutlinedButton(
                  onPressed: () =>
                      ResetWalletDialog.confirmAndReset(context, ref),
                  style: OutlinedButton.styleFrom(
                    backgroundColor: btnSecondary.backgroundColor,
                    foregroundColor: tokens.colors.danger,
                    side: btnSecondary.border,
                    elevation: 0,
                    padding: btnSecondary.padding,
                    shape: RoundedRectangleBorder(
                      borderRadius: btnSecondary.borderRadius,
                    ),
                  ),
                  child: LocalizedText(
                    'reset-required-reset',
                    style: DesignTokens.typography.body.copyWith(
                      fontWeight: FontWeight.w600,
                      color: tokens.colors.danger,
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
