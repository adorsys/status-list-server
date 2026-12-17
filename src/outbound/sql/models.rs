use jsonwebtoken::jwk::Jwk;
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::{FromJsonQueryResult, entity::prelude::*};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, FromJsonQueryResult)]
pub struct PublicKey(pub Jwk);

impl From<PublicKey> for Jwk {
    fn from(public_key: PublicKey) -> Self {
        public_key.0
    }
}

impl From<Jwk> for PublicKey {
    fn from(jwk: Jwk) -> Self {
        PublicKey(jwk)
    }
}

pub(crate) mod credentials {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "credentials")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub issuer: String,
        #[sea_orm(column_type = "Json")]
        pub public_key: PublicKey,
        /// Indexed copy of `public_key.kid` used for management authentication.
        pub key_id: Option<String>,
        /// Legacy and not maintained; the quota counts `issuers.list_count`.
        pub list_count: i64,
        /// Legacy; lookups and assignment use `issuers.aggregation_id`.
        pub aggregation_id: Option<String>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Credentials {
    pub issuer: String,
    pub public_key: Jwk,
    pub aggregation_id: Option<String>,
}

impl Credentials {
    pub fn new(issuer: String, public_key: Jwk) -> Self {
        Self {
            issuer,
            public_key,
            aggregation_id: None,
        }
    }

    pub fn with_aggregation_id(self, aggregation_id: String) -> Self {
        Self {
            aggregation_id: Some(aggregation_id),
            ..self
        }
    }
}

impl From<credentials::Model> for Credentials {
    fn from(model: credentials::Model) -> Self {
        Self {
            issuer: model.issuer,
            public_key: model.public_key.into(),
            aggregation_id: model.aggregation_id,
        }
    }
}

impl From<Credentials> for credentials::ActiveModel {
    fn from(creds: Credentials) -> Self {
        Self {
            issuer: Set(creds.issuer),
            key_id: Set(creds.public_key.common.key_id.clone()),
            public_key: Set(PublicKey(creds.public_key)),
            // NotSet so a credential update never resets the counter.
            list_count: NotSet,
            // NotSet unless given, so an update can't change an ID that URIs already use.
            aggregation_id: creds
                .aggregation_id
                .map_or(NotSet, |aggregation_id| Set(Some(aggregation_id))),
        }
    }
}

/// Durable issuer ownership, list quota, and registry aggregation identity.
/// A hosted issuer is *this* row, keyed in `issuer` by its server-assigned
/// UUID, with the hosted metadata columns added by the `hosted_issuers`
/// migration, not a second ownership model.
pub(crate) mod issuers {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "issuers")]
    pub(crate) struct Model {
        #[sea_orm(primary_key)]
        pub issuer: String,
        pub aggregation_id: Option<String>,
        pub list_count: i64,
        pub display_name: Option<String>,
        pub source: String,
        pub tier: String,
        pub state: String,
        pub owner: Option<String>,
        /// Unix seconds of hosted registration; 0 for rows created by
        /// another trust source.
        pub created_at: i64,
        /// Unix seconds; until when the hosted issuer may authenticate.
        pub expires_at: Option<i64>,
        /// Optimistic-concurrency version of hosted-profile writes.
        pub version: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub(crate) enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

// Hosted issuer public signing keys; `kid` is the PK used to resolve JWTs.
pub(crate) mod hosted_issuer_keys {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "issuer_keys")]
    pub(crate) struct Model {
        #[sea_orm(primary_key, column_type = "String(StringLen::N(255))")]
        pub kid: String,
        /// The owning `issuers.issuer` (a server-assigned UUID for hosted
        /// issuers); text to match the unrestricted PK column.
        #[sea_orm(column_type = "Text")]
        pub issuer_id: String,
        /// SHA-256 of the canonical key material (RFC 7638 §7 parameters),
        /// uniquely indexed so material reuse is a database constraint instead
        /// of a race-prone application scan.
        #[sea_orm(column_type = "String(StringLen::N(64))")]
        pub key_material: String,
        pub alg: String,
        #[sea_orm(column_type = "Json")]
        pub jwk: PublicKey,
        pub state: String,
        /// Unix seconds.
        pub not_before: Option<i64>,
        /// Unix seconds.
        pub not_after: Option<i64>,
        /// Unix seconds.
        pub created_at: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub(crate) enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

// Append-only hosted issuer lifecycle audit. Payloads contain state metadata only.
pub(crate) mod issuer_audit_events {
    use super::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "issuer_audit_events")]
    pub(crate) struct Model {
        #[sea_orm(primary_key)]
        pub id: String,
        pub issuer_id: Option<String>,
        pub actor: Option<String>,
        pub action: String,
        #[sea_orm(column_type = "Json")]
        pub before: Option<serde_json::Value>,
        #[sea_orm(column_type = "Json")]
        pub after: Option<serde_json::Value>,
        pub created_at: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub(crate) enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

// Statuses entries
pub(crate) mod status_lists {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "status_lists")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub list_id: String,
        pub issuer: String,
        #[sea_orm(column_type = "Json")]
        pub status_list: StatusList,
        pub sub: String,
        pub updated_at: i64,
        pub version: i64,
        pub retired_at: Option<i64>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) type StatusListRecord = status_lists::Model;

#[allow(unreachable_pub)]
pub(crate) mod status_list_id_registry {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "status_list_id_registry")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub list_id: String,
        pub issuer: String,
        pub retired_at: Option<i64>,
        pub deleted_at: Option<i64>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

// Immutable snapshots kept for draft-21 §8.4 `?time=` lookups.
pub(crate) mod status_list_history {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "status_list_history")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub snapshot_id: String,
        pub list_id: String,
        pub issuer: String,
        #[sea_orm(column_type = "Json")]
        pub status_list: StatusList,
        pub sub: String,
        pub iat: i64,
        pub exp: i64,
        pub version: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) type StatusListHistoryRecord = status_list_history::Model;

#[allow(unreachable_pub)]
pub(crate) mod status_list_allocations {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "status_list_allocations")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub list_id: String,
        #[sea_orm(primary_key, auto_increment = false)]
        pub idx: i32,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

#[allow(unreachable_pub)]
pub(crate) mod static_key_revocations {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "static_key_revocations")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub kid: String,
        pub material: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

// SeaORM's generated entity types are public within this crate-private module.
#[allow(unreachable_pub)]
pub(crate) mod registry_static_claims {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "registry_static_claims")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub claim: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, FromJsonQueryResult)]
pub struct StatusList {
    pub bits: u8,
    pub lst: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_status: Option<crate::domain::models::status_list::Status>,
}
