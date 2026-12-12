//! User-facing text lookup (Fluent) in the language the user picked, or else the one negotiated
//! from the system's.

use crate::{
    error::WalletError,
    persisted::{Persisted, Stored},
    published::{Published, PublishedObservable},
    storage::db::Database,
};
use fluent_bundle::FluentValue;
use fluent_langneg::{NegotiationStrategy, negotiate_languages};
use fluent_templates::{Loader, static_loader};
use rx_rust::{
    observable::{ObservableExt, boxed_observable::SendBoxedObservable},
    thread_mode::Shared,
};
use sea_orm::{DeriveActiveEnum, EnumIter, sea_query::StringLen};
use std::{borrow::Cow, collections::HashMap, convert::Infallible, sync::LazyLock};
use strum_macros::Display;

/// Languages the user can pick explicitly. `Display` yields the BCP-47 tag used for Fluent
/// lookup (`en-US`, `zh-CN`).
#[derive(Debug, Clone, PartialEq, Eq, EnumIter, DeriveActiveEnum, Display)]
#[sea_orm(
    rs_type = "String",
    db_type = "String(StringLen::None)",
    rename_all = "camelCase"
)]
pub enum Language {
    #[strum(serialize = "en-US")]
    English,
    #[strum(serialize = "zh-CN")]
    Chinese,
}

/// Single-row table `localization`.
mod entity {
    use super::Language;
    use sea_orm::entity::prelude::*;

    #[sea_orm::model]
    #[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel, Default)]
    #[sea_orm(table_name = "localization")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub(crate) id: i32,
        /// `None` = follow the system language.
        pub(crate) language: Option<Language>,
    }

    impl ActiveModelBehavior for ActiveModel {}
}
use entity::{Entity, Model};

/// The user's choice; `None` follows the system.
impl Stored for Option<Language> {
    async fn read(database: &Database) -> Result<Self, WalletError> {
        Ok(database.read_unique::<Entity>().await?.language)
    }

    async fn write(self, database: &mut Database) -> Result<(), WalletError> {
        database
            .write_unique::<Entity>(Model {
                id: 0,
                language: self,
            })
            .await
    }
}

static_loader! {
    static LOCALES = {
        locales: "locales",
        fallback_language: "en",
    };
}

/// The languages the bundled locales cover, parsed once.
static AVAILABLE_LANGUAGES: LazyLock<Vec<NegotiatedLanguage>> = LazyLock::new(|| {
    LOCALES
        .locales()
        .filter_map(|locale| locale.to_string().parse().ok())
        .collect()
});

/// The language negotiation falls back to, parsed once.
static DEFAULT_LANGUAGE: LazyLock<NegotiatedLanguage> = LazyLock::new(|| {
    Language::English
        .to_string()
        .parse()
        .expect("English parses")
});

/// The language type the negotiation works in, from `fluent_langneg` (which is `icu_locid`'s).
type NegotiatedLanguage = fluent_langneg::LanguageIdentifier;

/// The language type the Fluent lookup works in, from `fluent_templates` (which is
/// `unic_langid`'s). The two crates offer no conversion between them, so crossing from one to
/// the other goes through a string.
type LookupLanguage = fluent_templates::LanguageIdentifier;

/// What [`LocalizationManager::lookup`] returns: the text, re-resolved whenever the language
/// changes. Boxed because the pipeline carries a closure, so its type cannot be named.
pub type TextLookup = SendBoxedObservable<'static, 'static, 'static, String, Infallible, Shared>;

/// Resolves text ids to localized strings, reactively.
pub struct LocalizationManager {
    language: Persisted<Option<Language>>,
    /// Locales reported by the host, most preferred first.
    system_languages: Vec<NegotiatedLanguage>,
    /// The language user-facing text is in: `language`, or else the one negotiated from
    /// `system_languages`. Kept in step by every method that changes either.
    effective_language: Published<LookupLanguage>,
}

impl LocalizationManager {
    /// A manager following the system language, until [`load`](Self::load) reads the user's
    /// stored choice.
    pub(crate) fn new() -> Self {
        Self {
            language: Persisted::new(),
            system_languages: Vec::new(),
            effective_language: Published::new(negotiate_system_language(&[])),
        }
    }

    /// Reads the user's stored choice. A failure leaves the language as it was.
    pub(crate) async fn load(&mut self, database: &Database) -> Result<(), WalletError> {
        self.language.load(database).await?;
        self.update_effective_language();
        Ok(())
    }

    /// The user's explicit choice (`None` = system); replays the latest value.
    pub(crate) fn language(&self) -> PublishedObservable<Option<Language>> {
        self.language.observable()
    }

    /// Persists the user's choice.
    pub(crate) async fn set_language(
        &mut self,
        database: &mut Database,
        language: Option<Language>,
    ) -> Result<(), WalletError> {
        self.language.set(database, language.clone()).await?;
        log::info!("Language set to {language:?}");
        self.update_effective_language();
        Ok(())
    }

    /// Updates the host locales (BCP-47 tags, most preferred first). Unparseable tags are
    /// ignored.
    pub(crate) fn set_system_languages(&mut self, languages: Vec<String>) {
        self.system_languages = languages
            .iter()
            .filter_map(|language| language.parse().ok())
            .collect();
        self.update_effective_language();
    }

    /// Resolves `text_id` in the effective language, re-emitting whenever it changes. An id no
    /// locale defines is a bug: it is logged, and the id itself is shown in place of the text.
    pub(crate) fn lookup(
        &self,
        text_id: String,
        args: Option<HashMap<String, String>>,
    ) -> TextLookup {
        let args: Option<HashMap<Cow<'static, str>, FluentValue<'static>>> = args.map(|args| {
            args.into_iter()
                .map(|(key, value)| (Cow::Owned(key), FluentValue::from(value)))
                .collect()
        });
        self.effective_language
            .observable()
            .map(move |language| {
                let text = match &args {
                    Some(args) => LOCALES.try_lookup_with_args(&language, &text_id, args),
                    None => LOCALES.try_lookup(&language, &text_id),
                };
                text.unwrap_or_else(|| {
                    log::error!("No locale defines the text id {text_id}");
                    text_id.clone()
                })
            })
            .into_boxed()
    }

    fn update_effective_language(&mut self) {
        let effective = match self.language.value() {
            Some(language) => LookupLanguage::from(&language),
            None => negotiate_system_language(&self.system_languages),
        };
        if self.effective_language.value() != effective {
            self.effective_language.set(effective);
        }
    }
}

/// Picks the bundled language that best matches the system's, falling back to English.
fn negotiate_system_language(requested: &[NegotiatedLanguage]) -> LookupLanguage {
    negotiate_languages(
        requested,
        &AVAILABLE_LANGUAGES,
        Some(&DEFAULT_LANGUAGE),
        NegotiationStrategy::Lookup,
    )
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

    const TITLE_ID: &str = "settings-title";
    const TITLE_EN: &str = "Settings";
    const TITLE_ZH: &str = "设置";

    async fn manager() -> (Database, LocalizationManager) {
        let db = Database::new_memory_db().await.unwrap();
        let mut manager = LocalizationManager::new();
        manager.load(&db).await.unwrap();
        (db, manager)
    }

    /// The text the manager currently resolves `text_id` to.
    async fn lookup(
        manager: &LocalizationManager,
        text_id: &str,
        args: Option<HashMap<String, String>>,
    ) -> String {
        manager
            .lookup(text_id.to_owned(), args)
            .into_try_future()
            .await
            .unwrap()
            .expect("a replaying observable")
    }

    /// A language the user picked wins over the system's, in either direction.
    #[tokio::test]
    async fn a_selected_language_is_the_one_looked_up() {
        let (mut db, mut manager) = manager().await;
        manager.set_system_languages(vec!["zh-CN".to_owned()]);

        manager
            .set_language(&mut db, Some(Language::English))
            .await
            .unwrap();
        assert_eq!(lookup(&manager, TITLE_ID, None).await, TITLE_EN);

        manager
            .set_language(&mut db, Some(Language::Chinese))
            .await
            .unwrap();
        assert_eq!(lookup(&manager, TITLE_ID, None).await, TITLE_ZH);
    }

    /// With no language picked, the system's is negotiated against the bundled locales.
    #[tokio::test]
    async fn the_system_language_is_negotiated_when_none_is_selected() {
        let (mut db, mut manager) = manager().await;
        manager.set_language(&mut db, None).await.unwrap();

        manager.set_system_languages(vec!["zh-Hans-CN".to_owned()]);
        assert_eq!(lookup(&manager, TITLE_ID, None).await, TITLE_ZH);
    }

    /// A system language none of the bundled locales covers, or a tag that does not parse, falls
    /// back to English.
    #[tokio::test]
    async fn an_unsupported_system_language_falls_back_to_english() {
        let (_db, mut manager) = manager().await;

        manager.set_system_languages(vec!["fr-FR".to_owned(), "not a tag".to_owned()]);
        assert_eq!(lookup(&manager, TITLE_ID, None).await, TITLE_EN);
    }

    /// A live lookup follows every change of the effective language.
    #[tokio::test]
    async fn a_live_lookup_follows_the_language() {
        let (mut db, mut manager) = manager().await;
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_in_observer = seen.clone();
        let _subscription = manager
            .lookup(TITLE_ID.to_owned(), None)
            .subscribe_with_callback(
                move |text| seen_in_observer.lock().unwrap().push(text),
                |_| {},
            );

        manager.set_system_languages(vec!["zh-CN".to_owned()]);
        // The same effective language again emits nothing.
        manager.set_system_languages(vec!["zh-Hans-CN".to_owned()]);
        manager
            .set_language(&mut db, Some(Language::English))
            .await
            .unwrap();

        assert_eq!(*seen.lock().unwrap(), [TITLE_EN, TITLE_ZH, TITLE_EN]);
    }

    /// Arguments still reach Fluent: a lookup carrying them resolves the same as one without.
    #[tokio::test]
    async fn arguments_are_passed_to_the_lookup() {
        let (_db, manager) = manager().await;

        let args = HashMap::from([("unused".to_owned(), "value".to_owned())]);
        assert_eq!(lookup(&manager, TITLE_ID, Some(args)).await, TITLE_EN);
    }

    /// A text id no locale defines shows as the id itself.
    #[tokio::test]
    async fn an_unknown_text_id_shows_as_itself() {
        let (_db, manager) = manager().await;

        assert_eq!(
            lookup(&manager, "no-such-text-id", None).await,
            "no-such-text-id"
        );
    }
}
