use crate::{
    managers::localization::{self, Language},
    published::{Published, PublishedObservable},
    storage::db::{Repository, RepositoryError},
};
use fluent_bundle::FluentValue;
use fluent_langneg::{NegotiationStrategy, negotiate_languages};
use fluent_templates::{Loader, static_loader};
use rx_rust::{
    observable::{
        ObservableExt, boxed_observable::SendBoxedObservable, either_observable::EitherObservable,
    },
    operators::creating::{just::Just, throw::Throw},
    thread_mode::Shared,
};
use std::{borrow::Cow, collections::HashMap, sync::LazyLock};
use thiserror::Error;

static_loader! {
    static LOCALES = {
        locales: "locales",
        fallback_language: "en",
    };
}

/// The languages the bundled locales cover, parsed once: the negotiation below runs on every
/// language change, and parsing the whole list again each time is pure waste.
static AVAILABLE_LANGUAGES: LazyLock<Vec<NegotiatedLanguage>> = LazyLock::new(|| {
    LOCALES
        .locales()
        .filter_map(|locale| locale.to_string().parse().ok())
        .collect()
});

/// The language negotiation falls back to, parsed once for the same reason.
static DEFAULT_LANGUAGE: LazyLock<NegotiatedLanguage> = LazyLock::new(|| {
    Language::English
        .to_string()
        .parse()
        .expect("English parses")
});

/// The language type the negotiation works in, from `fluent_langneg` (which is `icu_locid`'s).
type NegotiatedLanguage = fluent_langneg::LanguageIdentifier;

/// The language type the Fluent lookup works in, from `fluent_templates` (which is
/// `unic_langid`'s). It is a different type from [`NegotiatedLanguage`], and the two crates offer
/// no conversion between them, so crossing from one to the other goes through a string.
type LookupLanguage = fluent_templates::LanguageIdentifier;

/// Errors from [`LocalizationManager::lookup`].
#[derive(Error, Debug)]
pub enum LocalizationError {
    #[error("Localization text not found for id: {0}")]
    LocalizationTextNotFound(String),
}

/// What [`LocalizationManager::language`] returns: the language the user picked (`None` when the
/// system's is to be used), which a consumer can follow but not change, so it cannot bypass
/// [`LocalizationManager::set_language`], which persists it.
pub type LanguageObservable = PublishedObservable<Option<Language>>;

/// What [`LocalizationManager::lookup`] returns: the text, re-resolved whenever the language
/// changes.
///
/// Boxed at this boundary because the pipeline carries closures, so its type cannot be named. The
/// box costs an allocation per subscription and a dynamic call per event; events only come with a
/// language change, and each one then crosses the FFI bridge, which costs far more.
pub type TextLookup =
    SendBoxedObservable<'static, 'static, 'static, String, LocalizationError, Shared>;

/// Resolves text ids to localized strings, reactively.
///
/// The effective language is the user's explicit choice, or else the best
/// match between the system locales and the bundled `locales/` (fallback
/// `en`). Every [`lookup`](Self::lookup) stream re-emits when it changes.
///
/// Owned by [`crate::app::WalletApp`], which lends it the repository on every call; use it through
/// `WalletApp`'s language methods, such as [`WalletApp::lookup`](crate::app::WalletApp::lookup).
pub struct LocalizationManager {
    /// User-selected language; `None` = follow `system_language`.
    language: Published<Option<Language>>,
    /// Locales reported by the host, most preferred first.
    system_language: Published<Vec<NegotiatedLanguage>>,
}

impl LocalizationManager {
    pub(crate) async fn new(repository: &impl Repository) -> Result<Self, RepositoryError> {
        let model = repository.read_unique::<localization::Entity>().await?;
        Ok(Self {
            language: Published::new(model.language),
            system_language: Published::new(Vec::new()),
        })
    }

    /// The user's explicit choice (`None` = system).
    pub(crate) fn language(&self) -> LanguageObservable {
        self.language.observable()
    }

    /// Persists the user's choice and updates the effective language.
    pub(crate) async fn set_language(
        &mut self,
        repository: &mut impl Repository,
        language: Option<Language>,
    ) -> Result<(), RepositoryError> {
        let mut model = localization::Model::default();
        model.language = language.clone();
        repository
            .write_unique::<localization::Entity>(model)
            .await?;
        log::info!("Language set to {language:?}");
        self.language.set(language);
        Ok(())
    }

    /// Back to following the system language after the repository has been wiped. The system
    /// languages are the host's, not stored, so they stay.
    pub(crate) fn reset_to_default(&mut self) {
        self.language.set(None);
    }

    /// Updates the host locales (BCP-47 tags, most preferred first).
    /// Unparseable tags are ignored.
    pub(crate) fn set_supported_system_languages(&mut self, languages: Vec<String>) {
        self.system_language.set(parse_languages(&languages));
    }

    /// Resolves `text_id` against the effective language: the one the user picked, or else the
    /// one negotiated from the system's.
    ///
    /// Each lookup subscribes both languages on its own rather than sharing one cached effective
    /// language, so a language change negotiates once per live lookup. Negotiation is cheap, and
    /// both are multicast already, so nothing has to be kept alive in between. The pipeline holds
    /// only their observable sides, so a live lookup cannot change either.
    ///
    /// Errors with [`LocalizationError::LocalizationTextNotFound`] if the id is missing in both
    /// the effective and fallback language.
    pub(crate) fn lookup(
        &self,
        text_id: String,
        args: Option<HashMap<String, String>>,
    ) -> TextLookup {
        let system_language = self.system_language.observable();
        // Converted once here, not on every language change inside the pipeline.
        let args: Option<HashMap<Cow<'static, str>, FluentValue<'static>>> = args.map(|args| {
            args.into_iter()
                .map(|(key, value)| (Cow::Owned(key), FluentValue::from(value)))
                .collect()
        });
        self.language
            .observable()
            // The two branches have different types, which `EitherObservable` holds without
            // boxing on every language change. Both emit the language the lookup needs, so the
            // conversion happens once per branch instead of once more for the two of them.
            .flat_map(move |language| match language {
                Some(language) => EitherObservable::Left(Just::new((&language).into())),
                None => {
                    EitherObservable::Right(system_language.clone().map(negotiate_system_language))
                }
            })
            .with_error_type::<LocalizationError>()
            .flat_map(move |language| {
                let result = match &args {
                    Some(args) => LOCALES.try_lookup_with_args(&language, &text_id, args),
                    None => LOCALES.try_lookup(&language, &text_id),
                };
                match result {
                    Some(text) => EitherObservable::Left(
                        Just::new(text).with_error_type::<LocalizationError>(),
                    ),
                    None => EitherObservable::Right(
                        Throw::new(LocalizationError::LocalizationTextNotFound(text_id.clone()))
                            .with_item_type::<String>(),
                    ),
                }
            })
            .into_boxed()
    }
}

/// Resolves `text_id` once, in the bundled language that best matches `system_languages` (BCP-47
/// tags, most preferred first; unparseable ones are ignored). `None` if no locale defines it.
///
/// Needs no [`LocalizationManager`], and so no [`WalletApp`](crate::app::WalletApp): it is for the
/// one screen shown when the app fails to start, where there is neither, nor the language the
/// user may have picked. Everything else goes through [`LocalizationManager::lookup`].
pub fn lookup_in_system_language(text_id: &str, system_languages: &[String]) -> Option<String> {
    LOCALES.try_lookup(
        &negotiate_system_language(parse_languages(system_languages)),
        text_id,
    )
}

/// Parses BCP-47 tags, dropping those that do not parse.
fn parse_languages(languages: &[String]) -> Vec<NegotiatedLanguage> {
    languages
        .iter()
        .filter_map(|language| language.parse().ok())
        .collect()
}

/// Picks the bundled language that best matches the system's, falling back to English.
fn negotiate_system_language(requested: Vec<NegotiatedLanguage>) -> LookupLanguage {
    let negotiated = negotiate_languages(
        &requested,
        &AVAILABLE_LANGUAGES,
        Some(&DEFAULT_LANGUAGE),
        NegotiationStrategy::Lookup,
    );
    // The fallback is passed in above, so there is always a first; `unwrap_or` is only there so
    // this cannot panic.
    negotiated
        .first()
        .copied()
        .unwrap_or(&DEFAULT_LANGUAGE)
        .to_string()
        .parse()
        .expect("a negotiated language parses")
}

impl From<&Language> for LookupLanguage {
    fn from(value: &Language) -> Self {
        value.to_string().parse().expect("a language parses")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::db::Database;
    use rx_rust::observable::ObservableExt;

    const TITLE_ID: &str = "settings-title";
    const TITLE_EN: &str = "Settings";
    const TITLE_ZH: &str = "设置";

    async fn manager() -> (Database, LocalizationManager) {
        let db = Database::new_memory_db().await.unwrap();
        let manager = LocalizationManager::new(&db).await.unwrap();
        (db, manager)
    }

    /// Takes the text the manager currently resolves `text_id` to.
    async fn lookup(
        manager: &LocalizationManager,
        text_id: &str,
        args: Option<HashMap<String, String>>,
    ) -> Result<Option<String>, LocalizationError> {
        manager
            .lookup(text_id.to_owned(), args)
            .into_try_future()
            .await
    }

    /// A language the user picked wins over the system's, in either direction.
    #[tokio::test]
    async fn a_selected_language_is_the_one_looked_up() {
        let (mut db, mut manager) = manager().await;
        manager.set_supported_system_languages(vec!["zh-CN".to_owned()]);

        manager
            .set_language(&mut db, Some(Language::English))
            .await
            .unwrap();
        assert_eq!(
            lookup(&manager, TITLE_ID, None).await.unwrap().as_deref(),
            Some(TITLE_EN)
        );

        manager
            .set_language(&mut db, Some(Language::Chinese))
            .await
            .unwrap();
        assert_eq!(
            lookup(&manager, TITLE_ID, None).await.unwrap().as_deref(),
            Some(TITLE_ZH)
        );
    }

    /// With no language picked, the system's is negotiated against the bundled locales.
    #[tokio::test]
    async fn the_system_language_is_negotiated_when_none_is_selected() {
        let (mut db, mut manager) = manager().await;
        manager.set_language(&mut db, None).await.unwrap();

        manager.set_supported_system_languages(vec!["zh-Hans-CN".to_owned()]);
        assert_eq!(
            lookup(&manager, TITLE_ID, None).await.unwrap().as_deref(),
            Some(TITLE_ZH)
        );
    }

    /// A system language none of the bundled locales covers falls back to English.
    #[tokio::test]
    async fn an_unsupported_system_language_falls_back_to_english() {
        let (mut db, mut manager) = manager().await;
        manager.set_language(&mut db, None).await.unwrap();

        manager.set_supported_system_languages(vec!["fr-FR".to_owned()]);
        assert_eq!(
            lookup(&manager, TITLE_ID, None).await.unwrap().as_deref(),
            Some(TITLE_EN)
        );
    }

    /// Arguments are converted once, before the pipeline is built, and still reach Fluent: a
    /// lookup carrying them resolves the same as one without.
    #[tokio::test]
    async fn arguments_are_passed_to_the_lookup() {
        let (mut db, mut manager) = manager().await;
        manager
            .set_language(&mut db, Some(Language::English))
            .await
            .unwrap();

        let args = HashMap::from([("unused".to_owned(), "value".to_owned())]);
        assert_eq!(
            lookup(&manager, TITLE_ID, Some(args))
                .await
                .unwrap()
                .as_deref(),
            Some(TITLE_EN)
        );
    }

    /// A text id no locale defines fails the stream.
    #[tokio::test]
    async fn an_unknown_text_id_fails() {
        let (mut db, mut manager) = manager().await;
        manager
            .set_language(&mut db, Some(Language::English))
            .await
            .unwrap();

        assert!(matches!(
            lookup(&manager, "no-such-text-id", None).await,
            Err(LocalizationError::LocalizationTextNotFound(id)) if id == "no-such-text-id"
        ));
    }

    /// Without a `WalletApp`, text still comes in the system's language, and in the fallback
    /// language for a system language with no locale.
    #[test]
    fn lookup_in_system_language_negotiates_from_the_system_languages_alone() {
        let en = lookup_in_system_language("bootstrap-error-title", &["en-US".to_owned()]);
        let zh = lookup_in_system_language("bootstrap-error-title", &["zh-Hans-CN".to_owned()]);
        let fallback = lookup_in_system_language(
            "bootstrap-error-title",
            &["fr-FR".to_owned(), "not a tag".to_owned()],
        );

        assert!(en.is_some());
        assert!(zh.is_some());
        assert_ne!(en, zh);
        assert_eq!(fallback, en);
        assert_eq!(lookup_in_system_language("no-such-id", &[]), None);
    }
}
