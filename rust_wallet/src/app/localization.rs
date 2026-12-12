//! Localization.

use super::WalletApp;
use crate::{
    error::WalletError,
    managers::localization::{Language, TextLookup},
    published::PublishedObservable,
};
use std::collections::HashMap;

impl WalletApp {
    /// The user's explicit choice (`None` = follow the system); replays the latest value.
    pub fn language(&self) -> PublishedObservable<Option<Language>> {
        self.localization.language()
    }

    /// Persists the user's choice; every [`lookup`](Self::lookup) re-emits in it.
    pub async fn set_language(&mut self, language: Option<Language>) -> Result<(), WalletError> {
        let database = self.storage.database()?;
        self.localization.set_language(database, language).await
    }

    /// Updates the host locales (BCP-47 tags, most preferred first). Unparseable tags are
    /// ignored.
    pub fn set_system_languages(&mut self, languages: Vec<String>) {
        self.localization.set_system_languages(languages);
    }

    /// Resolves `text_id` in the effective language, re-emitting whenever it changes.
    ///
    /// ```no_run
    /// # use rust_wallet::app::WalletApp;
    /// # use rx_rust::observable::ObservableExt;
    /// # use std::collections::HashMap;
    /// # fn example(app: &WalletApp) {
    /// let args = HashMap::from([("attempts".to_string(), "2".to_string())]);
    /// let _sub = app
    ///     .lookup("pin-incorrect".into(), Some(args))
    ///     .subscribe_with_callback(|text| println!("{text}"), |_| {});
    /// # }
    /// ```
    pub fn lookup(&self, text_id: String, args: Option<HashMap<String, String>>) -> TextLookup {
        self.localization.lookup(text_id, args)
    }
}
