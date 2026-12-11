import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../rust/api/pin.dart';
import '../rust/utils/never.dart';
import '../utils/design_tokens.dart';
import 'common/language_selection_bottom_sheet.dart';
import 'common/localized_text.dart';
import 'common/pin_bottom_sheet.dart';
import 'common/reset_wallet_dialog.dart';
import 'common/rust_stream_builder.dart';

/// Settings: language, create/modify PIN, and full app reset (with a
/// confirmation dialog).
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

  /// The PIN row: create the PIN, or modify the one that is set.
  Widget _buildPinItem(BuildContext context, PinStatus pinStatus) {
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
      case PinStatus.unreadable:
        // Never shown: `MyApp` replaces the whole app with the reset screen.
        return const SizedBox.shrink();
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
                  _buildPinItem(context, pinStatus),
                  SizedBox(height: DesignTokens.spacing.md),
                  _buildSettingItem(
                    context,
                    icon: Icons.restart_alt_outlined,
                    titleKey: 'settings-reset-wallet-mode',
                    onTap: () =>
                        ResetWalletDialog.confirmAndReset(context, ref),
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
