use crate::api::context::Context;
use crate::utils::bridge_helper::{bridge_state_stream, BridgeSubscription};
use crate::utils::never::BridgeNever;
use flutter_rust_bridge::{frb, DartFnFuture};
pub use rust_wallet::managers::localization::entities::Language;
use rx_rust::observable::ObservableExt;
use rx_rust::operators::creating::throw::Throw;
use std::collections::HashMap;

/// Mirror of `rust_wallet`'s `Language` for Dart.
#[frb(mirror(Language))]
pub enum _Language {
    English,
    Chinese,
}

/// Resolves `text_id` once, in the language negotiated from `system_languages` (BCP-47, most
/// preferred first); `null` if no locale defines it.
///
/// Needs no [`Context`]: it is only for the screen shown when `initContext` fails, where there is
/// none. Everywhere else use the `LocalizedText` widget, which follows the user's language.
///
/// ```dart
/// final title = lookUpTextWithoutContext(
///   textId: 'bootstrap-error-title',
///   systemLanguages: ['zh-Hans-CN'],
/// );
/// ```
#[frb(sync)]
pub fn look_up_text_without_context(
    text_id: String,
    system_languages: Vec<String>,
) -> Option<String> {
    rust_wallet::managers::localization::manager::lookup_in_system_language(
        &text_id,
        &system_languages,
    )
}

impl Context {
    /// Streams the user-selected language (`null` = follow system).
    pub async fn language_stream(
        &self,
        on_next: impl Fn(Option<Language>) -> DartFnFuture<()> + Send + 'static,
        on_termination: impl FnOnce(Option<BridgeNever>) -> DartFnFuture<()> + Send + 'static,
    ) -> BridgeSubscription {
        bridge_state_stream(self.wallet_app.language(), on_next, on_termination)
    }

    /// Sets the user language; `null` follows the system.
    ///
    /// ```dart
    /// await ref.appContext.setLanguage(language: Language.chinese);
    /// ```
    pub async fn set_language(&mut self, language: Option<Language>) -> anyhow::Result<()> {
        self.wallet_app.set_language(language).await?;
        Ok(())
    }

    /// Pushes the host locales (BCP-47, most preferred first). Called on
    /// startup and on every system locale change.
    pub async fn set_system_languages(&mut self, languages: Vec<String>) {
        self.wallet_app.set_system_languages(languages);
    }

    /// Streams the localized text for `text_id`, re-emitting on language
    /// change. Terminates with an error string if the id is unknown.
    /// Prefer the `LocalizedText` widget over calling this directly.
    ///
    /// ```dart
    /// ctx.lookUpText(
    ///   textId: 'pin-incorrect',
    ///   args: {'attempts': '2'},
    ///   onNext: (text) => print(text),
    ///   onTermination: (error) {},
    /// );
    /// ```
    pub async fn look_up_text(
        &self,
        text_id: String,
        args: Option<HashMap<String, String>>,
        on_next: impl Fn(String) -> DartFnFuture<()> + Send + 'static,
        on_termination: impl FnOnce(Option<String>) -> DartFnFuture<()> + Send + 'static,
    ) -> BridgeSubscription {
        bridge_state_stream(
            self.wallet_app
                .lookup(text_id, args)
                .catch(|error| Throw::new(error.to_string()).with_item_type::<String>()),
            on_next,
            on_termination,
        )
    }
}
