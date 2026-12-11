import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../rust/api/pin.dart';
import '../rust/utils/never.dart';
import '../utils/app_context.dart';
import '../utils/design_tokens.dart';
import '../utils/logger.dart';
import 'common/language_selection_bottom_sheet.dart';
import 'common/localized_text.dart';
import 'common/pin_bottom_sheet.dart';
import 'common/rust_stream_builder.dart';

/// Settings: language, create/modify PIN, and full app reset (with a
/// confirmation dialog). Damaged PIN data turns the PIN row into a reset.
///
/// ```dart
/// Navigator.of(context).push(
///   MaterialPageRoute(builder: (_) => const SettingsScreen()),
/// );
/// ```
class SettingsScreen extends ConsumerWidget {
  const SettingsScreen({super.key});

  /// One tappable row: leading icon, localized title, chevron.
  Widget _buildSettingItem(
    BuildContext context, {
    required IconData icon,
    required String titleKey,
    required VoidCallback onTap,
  }) {
    final tokens = DesignTheme.of(context);
    // The tile color lives on the Material, not on a child Container: an opaque
    // Container would paint over the InkWell's ripple.
    return Material(
      color: tokens.colors.surfaceTile1,
      borderRadius: DesignTokens.rounded.md,
      child: InkWell(
        onTap: onTap,
        borderRadius: DesignTokens.rounded.md,
        child: Padding(
          padding: EdgeInsets.all(DesignTokens.spacing.md),
          child: Row(
            children: [
              Icon(icon, color: tokens.colors.ink, size: 24.0),
              SizedBox(width: DesignTokens.spacing.md),
              Expanded(
                child: LocalizedText(
                  titleKey,
                  style: DesignTokens.typography.body.copyWith(
                    color: tokens.colors.ink,
                    fontWeight: FontWeight.w500,
                  ),
                ),
              ),
              Icon(
                Icons.chevron_right_outlined,
                color: tokens.colors.bodyMuted,
                size: 20.0,
              ),
            ],
          ),
        ),
      ),
    );
  }

  /// Asks for confirmation, then wipes the wallet. [messageKey] is the
  /// warning shown: the plain reset, or the one for damaged PIN data.
  Future<void> _confirmAndResetApp(
    BuildContext context,
    WidgetRef ref, {
    required String messageKey,
  }) async {
    final tokens = DesignTheme.of(context);
    // Read before the dialog: `ref` must not be used after an async gap, when
    // this screen may already be gone.
    final appContext = ref.appContext;
    final bool? confirmReset = await showDialog<bool>(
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
          messageKey,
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

    if (confirmReset == true) {
      try {
        await appContext.resetApp();
      } catch (e, s) {
        logger.e('Failed to reset the app', error: e, stackTrace: s);
      }
    }
  }

  /// The PIN row: create or modify the PIN, or, when its stored data is
  /// damaged, the way out, which is a full reset.
  Widget _buildPinItem(
    BuildContext context,
    WidgetRef ref,
    PinStatus pinStatus,
  ) {
    switch (pinStatus) {
      case PinStatus.notSet:
        return _buildSettingItem(
          context,
          icon: Icons.lock_outline,
          titleKey: 'settings-create-pin',
          onTap: () =>
              PinBottomSheet.show(context, mode: PinBottomSheetMode.create),
        );
      case PinStatus.enabled:
        return _buildSettingItem(
          context,
          icon: Icons.lock_open_outlined,
          titleKey: 'settings-modify-pin',
          onTap: () =>
              PinBottomSheet.show(context, mode: PinBottomSheetMode.modify),
        );
      case PinStatus.corrupted:
        return _buildSettingItem(
          context,
          icon: Icons.error_outline,
          titleKey: 'settings-pin-corrupted',
          onTap: () => _confirmAndResetApp(
            context,
            ref,
            messageKey: 'settings-pin-corrupted-message',
          ),
        );
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final tokens = DesignTheme.of(context);

    return Scaffold(
      backgroundColor: tokens.colors.canvas,
      appBar: AppBar(
        backgroundColor: Colors.transparent,
        elevation: 0,
        leading: IconButton(
          icon: Icon(Icons.arrow_back, color: tokens.colors.ink),
          onPressed: () => Navigator.of(context).pop(),
        ),
        title: LocalizedText(
          'settings-title',
          style: DesignTokens.typography.bodyStrong.copyWith(
            color: tokens.colors.ink,
          ),
        ),
        centerTitle: true,
      ),
      body: SafeArea(
        child: Padding(
          padding: EdgeInsets.symmetric(
            horizontal: DesignTokens.spacing.lg,
            vertical: DesignTokens.spacing.md,
          ),
          child: RustStreamBuilder<PinStatus, BridgeNever>(
            subscriptionBuilder: (rustContext, onNext, onTermination) =>
                rustContext.pinStatusStream(
                  onNext: onNext,
                  onTermination: onTermination,
                ),
            initialData: PinStatus.notSet,
            builder: (context, pinStatus) {
              return Column(
                children: [
                  _buildSettingItem(
                    context,
                    icon: Icons.language_outlined,
                    titleKey: 'settings-change-language',
                    onTap: () => LanguageSelectionBottomSheet.show(context),
                  ),
                  SizedBox(height: DesignTokens.spacing.md),
                  _buildPinItem(context, ref, pinStatus),
                  SizedBox(height: DesignTokens.spacing.md),
                  _buildSettingItem(
                    context,
                    icon: Icons.restart_alt_outlined,
                    titleKey: 'settings-reset-wallet-mode',
                    onTap: () => _confirmAndResetApp(
                      context,
                      ref,
                      messageKey: 'settings-reset-warning-message',
                    ),
                  ),
                ],
              );
            },
          ),
        ),
      ),
    );
  }
}
