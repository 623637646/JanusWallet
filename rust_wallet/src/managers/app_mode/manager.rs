use crate::{
    managers::app_mode::{self, AppMode},
    published::{Published, PublishedObservable},
    storage::db::{Repository, RepositoryError},
};

/// What [`AppModeManager::app_mode`] returns: the mode, which a consumer can follow but not
/// change, so it cannot bypass [`AppModeManager::set_app_mode`], which persists it.
pub type AppModeObservable = PublishedObservable<AppMode>;

/// Persists and broadcasts the current [`AppMode`].
///
/// Owned by [`crate::app::WalletApp`], which lends it the repository on every call; use it through
/// [`WalletApp::app_mode`](crate::app::WalletApp::app_mode) and
/// [`WalletApp::set_app_mode`](crate::app::WalletApp::set_app_mode).
pub struct AppModeManager {
    app_mode: Published<AppMode>,
}

impl AppModeManager {
    pub(crate) async fn new(repository: &impl Repository) -> Result<Self, RepositoryError> {
        let model = repository.read_unique::<app_mode::Entity>().await?;
        Ok(Self {
            app_mode: Published::new(model.app_mode),
        })
    }

    /// Current mode; replays the latest value to new subscribers.
    pub(crate) fn app_mode(&self) -> AppModeObservable {
        self.app_mode.observable()
    }

    /// Persists `app_mode` and emits it on [`app_mode`](Self::app_mode).
    pub(crate) async fn set_app_mode(
        &mut self,
        repository: &mut impl Repository,
        app_mode: AppMode,
    ) -> Result<(), RepositoryError> {
        let mut model = app_mode::Model::default();
        model.app_mode = app_mode.clone();
        repository.write_unique::<app_mode::Entity>(model).await?;
        log::info!("App mode set to {app_mode:?}");
        self.app_mode.set(app_mode);
        Ok(())
    }

    /// Back to the default after the repository has been wiped.
    pub(crate) fn reset_to_default(&mut self) {
        self.app_mode.set(AppMode::default());
    }
}
