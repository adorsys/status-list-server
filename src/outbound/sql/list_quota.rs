//! Fresh databases enforce the quota at once; upgraded ones wait for recount and enable.
//! Both lock the switch row exclusively, and publish re-reads it shared, so nothing slips past.

use std::{collections::HashMap, fmt::Write};

use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbErr, DeriveIden,
    EntityTrait, FromQueryResult, PaginatorTrait, QueryFilter, QuerySelect, Statement,
    sea_query::{Expr, ExprTrait, LockType, Query},
};

use super::hosted::PORTAL_SOURCE;
use super::migrations::RECOUNT_LIST_COUNT_SQL;
use super::models::{issuers, status_list_history, status_list_id_registry, status_lists};
use super::store::begin_read_committed;
use crate::domain::models::status_list::MIN_RETIRED_LIST_RETENTION_SECS;
use crate::domain::models::tier::{IssuerTier, Tiers};
use crate::utils::metrics::record_list_quota_enforced;

pub(crate) const ROW_ID: i32 = 1;
/// Issuers named per reason in a refusal.
const NAMED_ISSUERS: usize = 20;

#[derive(DeriveIden)]
enum ListQuota {
    Table,
    Id,
    Enforced,
}

#[derive(Debug, thiserror::Error)]
pub enum ListQuotaError {
    #[error("database error: {0}")]
    Db(#[from] DbErr),
    #[error("the list quota is enforced; run `list-quota disable` before recounting")]
    Enforced,
    #[error(
        "limits.max_lists_per_issuer is not enforced on this database, which a release without \
         the list quota has served. For the rollout from that release, set \
         APP_LIMITS__LIST_QUOTA_TRANSITION=true; once no pod of it is left, run \
         `list-quota recount` and `list-quota enable`, then remove the setting"
    )]
    NotEnforced,
    #[error("refusing to enable the list quota{}", describe_refusal(.max, .over_quota, .miscounted))]
    Refused {
        max: u64,
        over_quota: Vec<IssuerCount>,
        miscounted: Vec<IssuerCount>,
    },
    #[error("status list {0} was not found")]
    ListNotFound(String),
    #[error("status list {0} is already retired")]
    AlreadyRetired(String),
    #[error("status list {0} is not retired")]
    NotRetired(String),
    #[error(
        "status list {0} has a deletion tombstone; investigate ID reuse using the query in docs/deployment-runbook.md#checking-for-list-ids-reused-after-a-rollback"
    )]
    AlreadyDeleted(String),
    #[error(
        "status list {list_id} was retired at {retired_at}; deletion is allowed after {eligible_at}",
        retired_at = format_unix_timestamp(*.retired_at),
        eligible_at = format_unix_timestamp(*.eligible_at),
    )]
    RetentionNotElapsed {
        list_id: String,
        retired_at: i64,
        eligible_at: i64,
    },
    #[error("issuer {issuer} has {count} active lists; unretiring would exceed {max}")]
    UnretireOverQuota {
        issuer: String,
        count: i64,
        max: u64,
    },
    #[error("status list owner {0} is missing from issuers")]
    MissingIssuer(String),
    #[error("status list {0} changed owner during retirement")]
    OwnerChanged(String),
}

/// Permanently deletes explicitly selected retired lists after the minimum retention period.
/// The caller must ensure no live referenced token points to each list.
pub async fn delete_retired(
    db: &DatabaseConnection,
    list_ids: &[String],
    now: i64,
    snapshot_retention_secs: u64,
) -> Result<Vec<String>, ListQuotaError> {
    let txn = begin_read_committed(db).await?;
    let locked = lock_status_lists(&txn, list_ids).await?;
    let mut deleted = Vec::with_capacity(locked.len());
    for (_, row) in locked {
        let list_id = row.list_id;
        let issuer = row.issuer;
        let retired_at = row
            .retired_at
            .ok_or_else(|| ListQuotaError::NotRetired(list_id.clone()))?;
        let minimum_retention_secs =
            i64::try_from(MIN_RETIRED_LIST_RETENTION_SECS).unwrap_or(i64::MAX);
        let retention_secs = std::cmp::max(
            minimum_retention_secs,
            i64::try_from(snapshot_retention_secs).unwrap_or(i64::MAX),
        );
        let eligible_at = retired_at.saturating_add(retention_secs);
        if now < eligible_at {
            return Err(ListQuotaError::RetentionNotElapsed {
                list_id,
                retired_at,
                eligible_at,
            });
        }
        let tombstone = status_list_id_registry::Entity::update_many()
            .col_expr(
                status_list_id_registry::Column::RetiredAt,
                Expr::value(Some(retired_at)),
            )
            .col_expr(status_list_id_registry::Column::DeletedAt, Expr::value(now))
            .filter(status_list_id_registry::Column::ListId.eq(&list_id))
            .filter(status_list_id_registry::Column::Issuer.eq(&issuer))
            .filter(status_list_id_registry::Column::DeletedAt.is_null())
            .exec(&txn)
            .await?;
        if tombstone.rows_affected == 0 {
            if let Some(registry_row) = status_list_id_registry::Entity::find_by_id(&list_id)
                .one(&txn)
                .await?
            {
                return Err(if registry_row.deleted_at.is_some() {
                    ListQuotaError::AlreadyDeleted(list_id)
                } else {
                    ListQuotaError::ListNotFound(list_id)
                });
            }
            status_list_id_registry::Entity::insert(status_list_id_registry::ActiveModel {
                list_id: Set(list_id.clone()),
                issuer: Set(issuer),
                retired_at: Set(Some(retired_at)),
                deleted_at: Set(Some(now)),
            })
            .exec_without_returning(&txn)
            .await?;
        }
        status_list_history::Entity::delete_many()
            .filter(status_list_history::Column::ListId.eq(&list_id))
            .exec(&txn)
            .await?;
        let result = status_lists::Entity::delete_by_id(&list_id)
            .exec(&txn)
            .await?;
        if result.rows_affected != 1 {
            return Err(ListQuotaError::ListNotFound(list_id));
        }
        deleted.push(list_id);
    }
    txn.commit().await?;
    Ok(deleted)
}

#[derive(Clone, Debug, PartialEq, Eq, FromQueryResult)]
pub struct IssuerCount {
    pub issuer: String,
    pub list_count: i64,
    /// Lists that exist.
    pub actual: i64,
}

fn describe_refusal(max: &u64, over_quota: &[IssuerCount], miscounted: &[IssuerCount]) -> String {
    let mut out = String::new();
    if !over_quota.is_empty() {
        let _ = write!(
            out,
            "\n  {} issuer(s) have more than {max} active status lists; retire lists or raise \
             limits.max_lists_per_issuer:",
            over_quota.len()
        );
        list_issuers(&mut out, over_quota, |c| format!("{} lists", c.actual));
    }
    if !miscounted.is_empty() {
        let _ = write!(
            out,
            "\n  {} issuer(s) have a list_count that does not match their lists; run \
             `list-quota recount` once no pod of an older release is left:",
            miscounted.len()
        );
        list_issuers(&mut out, miscounted, |c| {
            format!("list_count {}, {} lists", c.list_count, c.actual)
        });
    }
    out
}

fn list_issuers(
    out: &mut String,
    issuers: &[IssuerCount],
    detail: impl Fn(&IssuerCount) -> String,
) {
    for issuer in issuers.iter().take(NAMED_ISSUERS) {
        let _ = write!(out, "\n    {} ({})", issuer.issuer, detail(issuer));
    }
    if issuers.len() > NAMED_ISSUERS {
        let _ = write!(out, "\n    … and {} more", issuers.len() - NAMED_ISSUERS);
    }
}

/// If it reads off, re-read under a shared lock to wait out a running enable or recount.
pub(crate) async fn list_quota_enforced(txn: &DatabaseTransaction) -> Result<bool, DbErr> {
    let enforced = read_switch(txn, None).await? || read_switch(txn, Some(LockType::Share)).await?;
    record_list_quota_enforced(enforced);
    Ok(enforced)
}

pub async fn is_enforced(db: &DatabaseConnection) -> Result<bool, DbErr> {
    read_switch(db, None).await
}

#[derive(Debug, PartialEq, Eq)]
pub enum StartupState {
    Enforced,
    /// `limits.list_quota_transition` is still set.
    EnforcedWithTransitionSet,
    Transition,
}

/// On for fresh databases; elsewhere it may stay off only while transition is set.
pub async fn on_startup(
    db: &DatabaseConnection,
    fresh: bool,
    transition: bool,
    max_lists_per_issuer: u64,
) -> Result<StartupState, ListQuotaError> {
    if fresh {
        enable(db, max_lists_per_issuer).await?;
    }
    let enforced = is_enforced(db).await?;
    record_list_quota_enforced(enforced);
    match (enforced, transition) {
        (true, false) => Ok(StartupState::Enforced),
        (true, true) => Ok(StartupState::EnforcedWithTransitionSet),
        (false, true) => Ok(StartupState::Transition),
        (false, false) => Err(ListQuotaError::NotEnforced),
    }
}

/// Refuses while any issuer is over the cap or miscounted, and names them.
pub async fn enable(
    db: &DatabaseConnection,
    max_lists_per_issuer: u64,
) -> Result<(), ListQuotaError> {
    let txn = begin_read_committed(db).await?;
    read_switch(&txn, Some(LockType::Update)).await?;
    set_switch(&txn, true).await?;

    let max = i64::try_from(max_lists_per_issuer).unwrap_or(i64::MAX);
    // `max` is an integer, so interpolating it is safe.
    let sql = issuer_counts(&format!("actual > {max} OR list_count <> actual"));
    let offenders =
        IssuerCount::find_by_statement(Statement::from_string(db.get_database_backend(), sql))
            .all(&txn)
            .await?;
    if offenders.is_empty() {
        txn.commit().await?;
        return Ok(());
    }
    txn.rollback().await?;

    let over_quota = offenders
        .iter()
        .filter(|c| c.actual > max)
        .cloned()
        .collect();
    let miscounted = offenders
        .into_iter()
        .filter(|c| c.list_count != c.actual)
        .collect();
    Err(ListQuotaError::Refused {
        max: max_lists_per_issuer,
        over_quota,
        miscounted,
    })
}

/// The quota only bounds new lists, so issuers can be over from an earlier, higher cap.
pub async fn issuers_over(db: &DatabaseConnection, limit: u64) -> Result<Vec<IssuerCount>, DbErr> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    // `limit` is an integer, so interpolating it is safe.
    let sql = issuer_counts(&format!("actual > {limit}"));
    IssuerCount::find_by_statement(Statement::from_string(db.get_database_backend(), sql))
        .all(db)
        .await
}

pub fn name_issuers(issuers: &[IssuerCount]) -> String {
    let mut out = String::new();
    list_issuers(&mut out, issuers, |c| format!("{} lists", c.actual));
    out
}

#[derive(Debug, FromQueryResult)]
pub struct IssuerStatus {
    pub issuer: String,
    pub active: i64,
    pub retired: i64,
}

pub async fn issuer_status(db: &DatabaseConnection) -> Result<Vec<IssuerStatus>, DbErr> {
    let sql = "SELECT a.issuer AS issuer, \
        COUNT(CASE WHEN s.retired_at IS NULL THEN s.list_id END) AS active, \
        COUNT(CASE WHEN s.retired_at IS NOT NULL THEN s.list_id END) AS retired \
        FROM issuers a LEFT JOIN status_lists s ON s.issuer = a.issuer \
        GROUP BY a.issuer ORDER BY a.issuer";
    IssuerStatus::find_by_statement(Statement::from_string(db.get_database_backend(), sql))
        .all(db)
        .await
}

/// Wrapped in an outer query since Postgres can't use the `actual` alias in HAVING.
fn issuer_counts(condition: &str) -> String {
    format!(
        "SELECT issuer, list_count, actual FROM (\
           SELECT a.issuer AS issuer, a.list_count AS list_count, COUNT(s.list_id) AS actual \
           FROM issuers a LEFT JOIN status_lists s ON s.issuer = a.issuer AND s.retired_at IS NULL \
           GROUP BY a.issuer, a.list_count\
         ) counts \
         WHERE {condition} \
         ORDER BY issuer"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetirementChange {
    pub list_id: String,
    pub issuer: String,
    pub active_count: i64,
}

pub async fn set_retired(
    db: &DatabaseConnection,
    list_ids: &[String],
    retired: bool,
    tiers: &Tiers,
    registry_tiers: &HashMap<String, IssuerTier>,
) -> Result<Vec<RetirementChange>, ListQuotaError> {
    let txn = begin_read_committed(db).await?;
    let locked = lock_status_lists(&txn, list_ids).await?;
    let mut changes = Vec::with_capacity(locked.len());
    for (owner, row) in locked {
        match set_retired_one(&txn, &owner, &row, retired, tiers, registry_tiers).await {
            Ok(change) => changes.push(change),
            Err(error) => {
                txn.rollback().await?;
                return Err(error);
            }
        }
    }
    txn.commit().await?;
    Ok(changes)
}

/// Lock selected lists in issuer order so retirement and deletion share one lock order.
async fn lock_status_lists(
    txn: &DatabaseTransaction,
    list_ids: &[String],
) -> Result<Vec<(issuers::Model, LockedStatusList)>, ListQuotaError> {
    // The switch lock serializes this operation with recount and enable when either is running.
    read_switch(txn, Some(LockType::Share)).await?;
    let mut requested = Vec::with_capacity(list_ids.len());
    for list_id in list_ids {
        let row = status_list_lock_fields(txn, list_id)
            .await?
            .ok_or_else(|| ListQuotaError::ListNotFound(list_id.clone()))?;
        requested.push((row.issuer, row.list_id));
    }
    requested.sort();
    requested.dedup();

    let mut locked = Vec::with_capacity(requested.len());
    for (issuer, list_id) in requested {
        let owner = issuers::Entity::find_by_id(&issuer)
            .lock_exclusive()
            .one(txn)
            .await?
            .ok_or_else(|| ListQuotaError::MissingIssuer(issuer.clone()))?;
        let row = status_list_lock_fields(txn, &list_id)
            .await?
            .ok_or_else(|| ListQuotaError::ListNotFound(list_id.clone()))?;
        if row.issuer != issuer {
            return Err(ListQuotaError::OwnerChanged(list_id));
        }
        locked.push((owner, row));
    }
    Ok(locked)
}

#[derive(Debug, FromQueryResult)]
struct LockedStatusList {
    list_id: String,
    issuer: String,
    retired_at: Option<i64>,
}

async fn status_list_lock_fields(
    txn: &DatabaseTransaction,
    list_id: &str,
) -> Result<Option<LockedStatusList>, DbErr> {
    status_lists::Entity::find_by_id(list_id.to_owned())
        .select_only()
        .columns([
            status_lists::Column::ListId,
            status_lists::Column::Issuer,
            status_lists::Column::RetiredAt,
        ])
        .into_model::<LockedStatusList>()
        .one(txn)
        .await
}

async fn set_retired_one(
    txn: &DatabaseTransaction,
    owner: &issuers::Model,
    row: &LockedStatusList,
    retired: bool,
    tiers: &Tiers,
    registry_tiers: &HashMap<String, IssuerTier>,
) -> Result<RetirementChange, ListQuotaError> {
    let issuer = &row.issuer;
    let list_id = &row.list_id;
    if row.retired_at.is_some() == retired {
        return Err(if retired {
            ListQuotaError::AlreadyRetired(list_id.to_owned())
        } else {
            ListQuotaError::NotRetired(list_id.to_owned())
        });
    }

    let tier = if owner.source == PORTAL_SOURCE {
        IssuerTier::from_name_or_strictest(&owner.tier)
    } else {
        registry_tiers
            .get(issuer)
            .copied()
            .unwrap_or(IssuerTier::Sandbox)
    };
    let max = tiers.get(tier).max_lists;
    let limit = i64::try_from(max).unwrap_or(i64::MAX);
    let actual = status_lists::Entity::find()
        .filter(status_lists::Column::Issuer.eq(issuer))
        .filter(status_lists::Column::RetiredAt.is_null())
        .count(txn)
        .await?;
    let count = i64::try_from(actual).unwrap_or(i64::MAX);
    if !retired && count >= limit {
        return Err(ListQuotaError::UnretireOverQuota {
            issuer: issuer.to_owned(),
            count,
            max,
        });
    }
    let active_count = count + if retired { -1 } else { 1 };
    let retired_at = retired.then(|| time::OffsetDateTime::now_utc().unix_timestamp());
    let updated = status_lists::Entity::update_many()
        .col_expr(status_lists::Column::RetiredAt, Expr::value(retired_at))
        .filter(status_lists::Column::ListId.eq(list_id))
        .exec(txn)
        .await?;
    if updated.rows_affected != 1 {
        return Err(ListQuotaError::ListNotFound(list_id.to_owned()));
    }
    issuers::Entity::update_many()
        .col_expr(issuers::Column::ListCount, Expr::value(active_count))
        .filter(issuers::Column::Issuer.eq(issuer))
        .exec(txn)
        .await?;
    Ok(RetirementChange {
        list_id: list_id.to_owned(),
        issuer: issuer.to_owned(),
        active_count,
    })
}

fn format_unix_timestamp(timestamp: i64) -> String {
    use time::format_description::well_known::Rfc3339;

    match time::OffsetDateTime::from_unix_timestamp(timestamp) {
        Ok(datetime) => datetime
            .format(&Rfc3339)
            .unwrap_or_else(|_| timestamp.to_string()),
        Err(_) => timestamp.to_string(),
    }
}

pub async fn disable(db: &DatabaseConnection) -> Result<(), ListQuotaError> {
    let txn = begin_read_committed(db).await?;
    read_switch(&txn, Some(LockType::Update)).await?;
    set_switch(&txn, false).await?;
    txn.commit().await?;
    Ok(())
}

/// Refused while enforced: a recount racing enforced publishes could undercount.
pub async fn recount(db: &DatabaseConnection) -> Result<(), ListQuotaError> {
    let txn = begin_read_committed(db).await?;
    if read_switch(&txn, Some(LockType::Update)).await? {
        txn.rollback().await?;
        return Err(ListQuotaError::Enforced);
    }
    txn.execute_unprepared(RECOUNT_LIST_COUNT_SQL).await?;
    txn.commit().await?;
    Ok(())
}

async fn read_switch<C: ConnectionTrait>(conn: &C, lock: Option<LockType>) -> Result<bool, DbErr> {
    let mut query = Query::select()
        .column(ListQuota::Enforced)
        .from(ListQuota::Table)
        .and_where(Expr::col(ListQuota::Id).eq(ROW_ID))
        .to_owned();
    if let Some(lock) = lock {
        query.lock(lock);
    }
    conn.query_one_raw(conn.get_database_backend().build(&query))
        .await?
        .ok_or_else(|| DbErr::RecordNotFound("the list_quota row is missing".to_string()))?
        .try_get_by_index(0)
}

async fn set_switch(txn: &DatabaseTransaction, enforced: bool) -> Result<(), DbErr> {
    let update = Query::update()
        .table(ListQuota::Table)
        .value(ListQuota::Enforced, enforced)
        .and_where(Expr::col(ListQuota::Id).eq(ROW_ID))
        .to_owned();
    txn.execute_raw(txn.get_database_backend().build(&update))
        .await?;
    Ok(())
}
