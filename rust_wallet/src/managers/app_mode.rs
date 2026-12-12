//! Which mode (cold / hot / not yet chosen) the app instance runs in.

use crate::{error::WalletError, persisted::Stored, storage::db::Database};
use sea_orm::{DeriveActiveEnum, EnumIter, sea_query::StringLen};

#[derive(Debug, Clone, PartialEq, Eq, EnumIter, DeriveActiveEnum, Default)]
#[sea_orm(
    rs_type = "String",
    db_type = "String(StringLen::None)",
    rename_all = "camelCase"
)]
pub enum AppMode {
    /// Mode not chosen yet — the onboarding flow is shown.
    #[default]
    Init,
    /// Offline key management and signing.
    ColdWallet,
    /// Online balance lookup, unsigned-tx creation and broadcast.
    HotWallet,
}

/// Single-row table `app_mode`.
mod entity {
    use super::AppMode;
    use sea_orm::entity::prelude::*;

    #[sea_orm::model]
    #[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel, Default)]
    #[sea_orm(table_name = "app_mode")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub(crate) id: i32,
        pub(crate) app_mode: AppMode,
    }

    impl ActiveModelBehavior for ActiveModel {}
}
pub(crate) use entity::{Entity, Model};

impl Stored for AppMode {
    async fn read(database: &Database) -> Result<Self, WalletError> {
        Ok(database.read_unique::<Entity>().await?.app_mode)
    }

    async fn write(self, database: &mut Database) -> Result<(), WalletError> {
        database
            .write_unique::<Entity>(Model {
                id: 0,
                app_mode: self,
            })
            .await
    }
}
