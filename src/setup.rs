#[cfg(feature = "aws")]
use aws_config::{BehaviorVersion, Region};
#[cfg(any(
    feature = "acme",
    feature = "sqlite",
    feature = "postgres",
    feature = "mysql"
))]
use color_eyre::eyre::Context;
use color_eyre::eyre::Result as EyeResult;
#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
use sea_orm::{ConnectOptions, DbErr};
#[cfg(any(
    feature = "sqlite",
    feature = "postgres",
    feature = "mysql",
    feature = "redis"
))]
use secrecy::ExposeSecret;
use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU64,
    sync::Arc,
    time::Duration,
};
#[cfg(feature = "acme")]
use tracing::warn;

#[cfg(feature = "aws")]
use crate::cert_manager::challenge::AwsRoute53DnsProvider;
#[cfg(all(feature = "acme", feature = "azure"))]
use crate::cert_manager::challenge::AzureDnsProvider;
#[cfg(all(feature = "acme", feature = "gcp"))]
use crate::cert_manager::challenge::GoogleCloudDnsProvider;
#[cfg(feature = "acme")]
use crate::cert_manager::challenge::{
    AcmeDnsCredentials, AcmeDnsProvider, CloudflareDnsProvider, Dns01Handler, PebbleDnsProvider,
};
#[cfg(feature = "acme")]
use crate::cert_manager::http_client::DefaultHttpClient;
#[cfg(all(
    feature = "acme",
    not(feature = "vault"),
    not(feature = "gcp"),
    not(feature = "azure"),
    not(feature = "aws")
))]
use crate::cert_manager::storage::MemoryStorage;
#[cfg(feature = "acme")]
use crate::cert_manager::{
    CertManager,
    storage::{CryptoCachePolicy, Storage},
};
use crate::config::CacheBackend;
use crate::config::{Config as AppConfig, DatabaseBackend};
#[cfg(feature = "acme")]
use crate::config::{DnsProviderKind, ResolvedDnsProvider, TelemetryEnvironment};
#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
use crate::domain::models::status_list::AGGREGATION_DEFAULT_LIMIT;
use crate::domain::{
    models::{
        credential::Issuer,
        tier::{IssuerTier, IssuerUsage, Tiers},
    },
    ports::{CertificateProvider, CredentialRepo, StatusListRepo, StatusListSnapshotRepo},
    service::Service,
};
#[cfg(all(
    feature = "aws",
    not(feature = "vault"),
    not(feature = "gcp"),
    not(feature = "azure")
))]
use crate::outbound::aws::AwsSecretsManager;
#[cfg(all(feature = "azure", not(feature = "vault"), not(feature = "gcp")))]
use crate::outbound::azure::AzureKeyVaultClient;
#[cfg(feature = "redis")]
use crate::outbound::cache::RedisStatusListCache;
use crate::outbound::cache::{CachingCredentialRepo, DisabledStatusListCache, MokaStatusListCache};
#[cfg(feature = "acme")]
use crate::outbound::cert::AcmeCertificateProvider;
#[cfg(not(feature = "acme"))]
use crate::outbound::cert::{CertificateNotYetValid, ReloadingCertificateProvider};
#[cfg(all(feature = "gcp", not(feature = "vault")))]
use crate::outbound::gcp_secret::GcpSecretManagerClient;
#[cfg(feature = "memory")]
use crate::outbound::memory::{MemoryCredentials, MemoryStatusListSnapshotRepo, MemoryStatusLists};
#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
use crate::outbound::sql::{
    SeaOrmStore, SqlCredentialRepo, SqlHostedIssuerStore, SqlStatusListRepo,
    SqlStatusListSnapshotRepo, SwappableDatabaseConnection,
    list_quota::{self, StartupState},
    run_migrations, verify_binlog_format, verify_innodb_engines,
};
#[cfg(feature = "vault")]
use crate::outbound::vault::VaultClient;
use crate::server::AppState;
use crate::server::health::{AlwaysReady, Readiness};
#[cfg(any(
    not(feature = "acme"),
    any(feature = "sqlite", feature = "postgres", feature = "mysql")
))]
use crate::utils::file_watcher::FileWatcher;
#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
use crate::utils::metrics::TARGET_DATABASE;
#[cfg(not(feature = "acme"))]
use crate::utils::metrics::TARGET_TOKEN_SIGNING_KEY;
#[cfg(any(
    feature = "sqlite",
    feature = "postgres",
    feature = "mysql",
    not(feature = "acme")
))]
use crate::utils::metrics::record_rotation;

#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
fn classify_db_connect_error(err: &DbErr) -> &'static str {
    match err {
        DbErr::ConnectionAcquire(_) => "connection_acquire",
        DbErr::Conn(_) => "connection",
        DbErr::Exec(_) => "execution",
        DbErr::Query(_) => "query",
        DbErr::TryIntoErr { .. } => "conversion",
        DbErr::ConvertFromU64(_) => "conversion",
        DbErr::UnpackInsertId => "last_insert_id",
        DbErr::UpdateGetPrimaryKey => "missing_primary_key",
        DbErr::RecordNotFound(_) => "record_not_found",
        DbErr::AttrNotSet(_) => "attribute_not_set",
        DbErr::Custom(_) => "custom",
        DbErr::Type(_) => "type",
        DbErr::Json(_) => "json",
        DbErr::Migration(_) => "migration",
        DbErr::RecordNotInserted => "record_not_inserted",
        DbErr::RecordNotUpdated => "record_not_updated",
        _ => "other",
    }
}

#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
async fn connect_database_pool(config: &AppConfig) -> EyeResult<sea_orm::DatabaseConnection> {
    let db_backend = config.database.backend;
    let resolved_db_url = config
        .database
        .load_resolved_url()
        .await
        .wrap_err("Invalid database connection configuration")?;
    let db_url = resolved_db_url.expose_secret();
    if !db_backend.validate_url_scheme(db_url) {
        return Err(color_eyre::eyre::eyre!(
            "URL scheme does not match configured backend '{}'. Expected URL starting with {}",
            db_backend.as_str(),
            db_backend.expected_scheme_description()
        ));
    }

    let mut opt = ConnectOptions::new(db_url.to_string());

    if db_backend == DatabaseBackend::Sqlite || db_backend == DatabaseBackend::Memory {
        opt.max_connections(1);
        #[cfg(feature = "sqlite")]
        opt.map_sqlx_sqlite_opts(|o| o.foreign_keys(true));
    } else {
        let pool = &config.database.pool;
        opt.max_connections(pool.max_connections)
            .min_connections(pool.min_connections)
            .acquire_timeout(Duration::from_secs(pool.acquire_timeout_secs))
            .connect_timeout(Duration::from_secs(pool.connect_timeout_secs))
            .idle_timeout(Duration::from_secs(pool.idle_timeout_secs))
            .max_lifetime(Duration::from_secs(pool.max_lifetime_secs))
            .sqlx_logging(false);
    }

    sea_orm::Database::connect(opt).await.map_err(|err| {
        color_eyre::eyre::eyre!(
            "Failed to connect to database (kind={}, {})",
            classify_db_connect_error(&err),
            config.database.redacted_target()
        )
    })
}

#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
fn spawn_database_rotation(config: AppConfig, db: Arc<SwappableDatabaseConnection>) {
    let Some(password_file) = config.database.password_file.clone() else {
        return;
    };
    FileWatcher::new(
        vec![password_file],
        Duration::from_secs(config.watcher.poll_interval_secs),
    )
    .spawn(TARGET_DATABASE, move || {
        let config = config.clone();
        let db = db.clone();
        async move {
            tracing::info!(
                event = "rotation_started",
                rotation.target = TARGET_DATABASE,
                target = %config.database.redacted_target(),
                "database credential rotation started"
            );
            match connect_database_pool(&config).await {
                Ok(new_db) => {
                    if let Err(err) = new_db.ping().await {
                        record_rotation(TARGET_DATABASE, false);
                        tracing::error!(
                            event = "rotation_failed",
                            rotation.target = TARGET_DATABASE,
                            error.kind = %classify_db_connect_error(&err),
                            target = %config.database.redacted_target(),
                            "database credential rotation validation failed"
                        );
                        return;
                    }
                    let old_db = db.swap(Arc::new(new_db));
                    tokio::spawn(async move {
                        drain_and_close_database(old_db).await;
                    });
                    record_rotation(TARGET_DATABASE, true);
                    tracing::info!(
                        event = "rotation_succeeded",
                        rotation.target = TARGET_DATABASE,
                        target = %config.database.redacted_target(),
                        "database credential rotation succeeded"
                    );
                }
                Err(err) => {
                    record_rotation(TARGET_DATABASE, false);
                    tracing::error!(
                        event = "rotation_failed",
                        rotation.target = TARGET_DATABASE,
                        target = %config.database.redacted_target(),
                        error = %err,
                        "database credential rotation failed"
                    );
                }
            }
        }
    });
}

#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
async fn drain_and_close_database(mut db: Arc<sea_orm::DatabaseConnection>) {
    loop {
        match Arc::try_unwrap(db) {
            Ok(db) => {
                if let Err(err) = db.close().await {
                    tracing::warn!(
                        event = "database_pool_close_failed",
                        error = %err,
                        "previous database pool failed to close after rotation"
                    );
                }
                return;
            }
            Err(still_shared) => {
                db = still_shared;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

#[cfg(not(feature = "acme"))]
fn spawn_cert_rotation(config: AppConfig, provider: ReloadingCertificateProvider) {
    let (Some(certificate_path), Some(signing_key_path)) = (
        config.server.cert.store.certificate_path.clone(),
        config.server.cert.store.signing_key_path.clone(),
    ) else {
        return;
    };

    FileWatcher::new(
        vec![
            certificate_path.clone().into(),
            signing_key_path.clone().into(),
        ],
        Duration::from_secs(config.watcher.poll_interval_secs),
    )
    .spawn_with_retry(TARGET_TOKEN_SIGNING_KEY, move || {
        let provider = provider.clone();
        let certificate_path = certificate_path.clone();
        let signing_key_path = signing_key_path.clone();
        async move {
            tracing::info!(
                event = "rotation_started",
                rotation.target = TARGET_TOKEN_SIGNING_KEY,
                "token signing material rotation started"
            );
            match provider
                .reload_from_files(&certificate_path, &signing_key_path)
                .await
            {
                Ok(()) => {
                    record_rotation(TARGET_TOKEN_SIGNING_KEY, true);
                    tracing::info!(
                        event = "rotation_succeeded",
                        rotation.target = TARGET_TOKEN_SIGNING_KEY,
                        "token signing material rotation succeeded"
                    );
                    None
                }
                Err(err) => {
                    record_rotation(TARGET_TOKEN_SIGNING_KEY, false);
                    tracing::error!(
                        event = "rotation_failed",
                        rotation.target = TARGET_TOKEN_SIGNING_KEY,
                        error = %err,
                        "token signing material rotation failed"
                    );
                    CertificateNotYetValid::retry_delay(&err)
                }
            }
        }
    });
}

pub const LIST_QUOTA_USAGE: &str =
    "usage: status-list-server list-quota <status|recount|enable|disable|retire|unretire|delete> [list_id... | --ids-file <path> | -] [--confirm-no-live-tokens]

  status   show enforcement and each issuer's active and retired counts
  recount  recompute every issuer's active-list count (refused while enforced)
  enable   enforce the quota; refused, naming the issuers, while any issuer
           has more lists than the cap or a stale count
  disable  stop enforcing the quota
  retire   stop writes and aggregation for each list; free its quota slot
  unretire restore writes and aggregation for each list if quota allows
  delete   permanently delete retired lists whose retention period has passed;
           requires --confirm-no-live-tokens

For retire, unretire, or delete, pass IDs directly, `-` for newline-delimited stdin,
or `--ids-file <path>` for newline-delimited IDs from a file. Keep
`--confirm-no-live-tokens` on the command line for delete; it is not an ID-file option.";

#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ListQuotaAction {
    Status,
    Recount,
    Enable,
    Disable,
    Retire,
    Unretire,
    Delete,
}

#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
impl TryFrom<&str> for ListQuotaAction {
    type Error = color_eyre::eyre::Error;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "status" => Ok(Self::Status),
            "recount" => Ok(Self::Recount),
            "enable" => Ok(Self::Enable),
            "disable" => Ok(Self::Disable),
            "retire" => Ok(Self::Retire),
            "unretire" => Ok(Self::Unretire),
            "delete" => Ok(Self::Delete),
            _ => Err(color_eyre::eyre::eyre!(LIST_QUOTA_USAGE)),
        }
    }
}

/// Does not run migrations.
#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
pub async fn run_list_quota_command(
    config: &AppConfig,
    action: &str,
    list_ids: &[String],
    confirm_no_live_tokens: bool,
) -> EyeResult<String> {
    let parsed_action = ListQuotaAction::try_from(action)?;
    let needs_ids = matches!(
        parsed_action,
        ListQuotaAction::Retire | ListQuotaAction::Unretire | ListQuotaAction::Delete
    );
    if needs_ids != !list_ids.is_empty() {
        return Err(color_eyre::eyre::eyre!("{LIST_QUOTA_USAGE}"));
    }
    if parsed_action == ListQuotaAction::Delete && !confirm_no_live_tokens {
        return Err(color_eyre::eyre::eyre!(
            "delete requires --confirm-no-live-tokens, confirming the issuer checked that no live token points to any selected list"
        ));
    }
    if parsed_action != ListQuotaAction::Delete && confirm_no_live_tokens {
        return Err(color_eyre::eyre::eyre!("{LIST_QUOTA_USAGE}"));
    }
    if config.database.backend == DatabaseBackend::Memory {
        return Err(color_eyre::eyre::eyre!(
            "the memory backend enforces the list quota from startup; list-quota applies to \
             SQL backends"
        ));
    }
    let db = connect_database_pool(config).await?;
    let max = config.limits.max_lists_per_issuer;
    match parsed_action {
        ListQuotaAction::Status => {
            let enforced = list_quota::is_enforced(&db).await?;
            let mut output = if enforced {
                format!("list quota: enforced (max {max} lists per issuer)")
            } else {
                "list quota: not enforced".to_string()
            };
            for issuer in list_quota::issuer_status(&db).await? {
                output.push_str(&format!(
                    "\n  {}: {} active, {} retired",
                    issuer.issuer, issuer.active, issuer.retired
                ));
            }
            Ok(output)
        }
        ListQuotaAction::Recount => {
            list_quota::recount(&db).await?;
            Ok("recomputed every issuer's active-list count".to_string())
        }
        ListQuotaAction::Enable => {
            list_quota::enable(&db, max).await?;
            Ok(format!("list quota enforced: max {max} lists per issuer"))
        }
        ListQuotaAction::Disable => {
            list_quota::disable(&db).await?;
            Ok("list quota no longer enforced".to_string())
        }
        ListQuotaAction::Retire | ListQuotaAction::Unretire => {
            let retired = parsed_action == ListQuotaAction::Retire;
            let tiers = config.tier_limits()?;
            let registry_tiers = if let Some(path) = &config.management_auth.issuers_file {
                crate::server::auth::issuer_registry::IssuerRegistry::from_file(path)?
                    .issuers()
                    .iter()
                    .map(|issuer| (issuer.id.clone(), issuer.tier))
                    .collect()
            } else {
                HashMap::new()
            };
            let changes =
                list_quota::set_retired(&db, list_ids, retired, &tiers, &registry_tiers).await?;
            let mut output = format!("{action}d {} status list(s)", changes.len());
            for change in changes {
                output.push_str(&format!(
                    "\n  {}: {} ({} active)",
                    change.issuer, change.list_id, change.active_count
                ));
            }
            Ok(output)
        }
        ListQuotaAction::Delete => {
            let deleted = list_quota::delete_retired(
                &db,
                list_ids,
                time::OffsetDateTime::now_utc().unix_timestamp(),
                config.status_list.snapshot_retention_secs,
            )
            .await?;
            let mut output = format!(
                "permanently deleted {} retired status list(s) and their history",
                deleted.len()
            );
            for list_id in deleted {
                output.push_str(&format!("\n  {list_id}"));
            }
            Ok(output)
        }
    }
}

#[cfg(not(any(feature = "sqlite", feature = "postgres", feature = "mysql")))]
pub async fn run_list_quota_command(
    _config: &AppConfig,
    _action: &str,
    _list_ids: &[String],
    _confirm_no_live_tokens: bool,
) -> EyeResult<String> {
    Err(color_eyre::eyre::eyre!(
        "this build has no SQL backend; the memory backend enforces the list quota from startup"
    ))
}

#[cfg(feature = "acme")]
pub async fn build_state(config: &AppConfig) -> EyeResult<AppState> {
    build_state_with_cert_manager(config)
        .await
        .map(|(state, _cert_manager)| state)
}

#[cfg(not(feature = "acme"))]
pub async fn build_state(config: &AppConfig) -> EyeResult<AppState> {
    build_state_internal(config).await
}

#[cfg(feature = "acme")]
pub async fn build_state_with_cert_manager(
    config: &AppConfig,
) -> EyeResult<(AppState, Arc<CertManager>)> {
    build_state_internal(config).await
}

#[cfg(feature = "acme")]
async fn build_state_internal(config: &AppConfig) -> EyeResult<(AppState, Arc<CertManager>)> {
    build_state_impl(config).await
}

#[cfg(not(feature = "acme"))]
async fn build_state_internal(config: &AppConfig) -> EyeResult<AppState> {
    let (state,) = build_state_impl(config).await?;
    Ok(state)
}

#[cfg(feature = "acme")]
type BuildStateResult = (AppState, Arc<CertManager>);

#[cfg(not(feature = "acme"))]
type BuildStateResult = (AppState,);

async fn build_state_impl(config: &AppConfig) -> EyeResult<BuildStateResult> {
    // Validate operator input before connecting to the database or running migrations.
    let tiers = Arc::new(config.tier_limits()?);
    let issuer_registry = Arc::new(
        match config.management_auth.issuers_file.as_deref() {
            Some(path) if !path.is_empty() => {
                crate::server::auth::issuer_registry::RegistryHandle::load(path)?
            }
            _ => {
                tracing::warn!("management_auth.issuers_file is unset; no issuer keys are trusted");
                crate::server::auth::issuer_registry::RegistryHandle::empty()
            }
        }
        .with_key_limits(tiers.clone()),
    );
    if let Err(message) = validate_admin_auth_settings(
        config.telemetry.environment,
        &config.admin_auth.audiences,
        &config.management_auth.audiences,
        !issuer_registry.snapshot().admins().is_empty(),
    ) {
        color_eyre::eyre::bail!("{message}");
    }
    // Kept so the readiness probe can reach the real DB, which the ports hide.
    #[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
    let db_arc: Option<Arc<SwappableDatabaseConnection>>;
    let aggregation_withheld_from: HashSet<Issuer>;
    // Why all tokens must leave out `aggregation_uri`, when they must.
    let aggregation_withheld: Option<String>;
    // The dynamic trust source behind the composite resolver: `Some` only in
    // the hosted profile, where registrations live in durable SQL storage.
    let dynamic_issuer_store: Option<Arc<dyn crate::domain::ports::HostedIssuerStore>>;
    let revocation_store: Option<Arc<dyn crate::domain::ports::HostedIssuerStore>>;
    let hosted_lifecycle_service: Option<
        Arc<crate::server::auth::hosted_service::HostedIssuerLifecycleService>,
    >;

    let (status_list_repo, credential_repo, status_list_snapshot): (
        Arc<dyn StatusListRepo>,
        Arc<dyn CredentialRepo>,
        Arc<dyn StatusListSnapshotRepo>,
    ) = match config.database.backend {
        #[cfg(feature = "memory")]
        DatabaseBackend::Memory => {
            #[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
            {
                db_arc = None;
            }
            aggregation_withheld = None;
            aggregation_withheld_from = HashSet::new();
            dynamic_issuer_store = None;
            revocation_store = None;
            hosted_lifecycle_service = None;
            let memory_snapshot = MemoryStatusListSnapshotRepo::default();
            let memory_lists = MemoryStatusLists::default().with_snapshot(&memory_snapshot);
            (
                Arc::new(memory_lists),
                Arc::new(MemoryCredentials::default()),
                Arc::new(memory_snapshot),
            )
        }
        #[cfg(not(feature = "memory"))]
        DatabaseBackend::Memory => {
            return Err(color_eyre::eyre::eyre!(
                "Database backend 'memory' configured, but 'memory' feature flag was not compiled in."
            ));
        }
        #[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
        _db_backend => {
            let db = connect_database_pool(config).await?;

            let fresh = run_migrations(&db)
                .await
                .wrap_err("Failed to run database migrations")?;

            verify_innodb_engines(&db).await.wrap_err(
                "Startup aborted: one or more tables are not using the InnoDB storage engine. \
                     See the logged error(s) above for the table name(s) and the ALTER TABLE \
                     runbook command to fix the issue.",
            )?;

            verify_binlog_format(&db).await.wrap_err(
                "Startup aborted: MySQL binary logging is incompatible with the READ COMMITTED \
                     isolation level this server pins on every write. See the logged error \
                     above for the fix.",
            )?;

            let list_quota_enforced = match list_quota::on_startup(
                &db,
                fresh,
                config.limits.list_quota_transition,
                config.limits.max_lists_per_issuer,
            )
            .await
            .wrap_err("Startup aborted: the list quota is not enforced")?
            {
                StartupState::Enforced => true,
                StartupState::EnforcedWithTransitionSet => {
                    tracing::warn!(
                        "limits.list_quota_transition is set, but the list quota is already \
                         enforced; remove APP_LIMITS__LIST_QUOTA_TRANSITION."
                    );
                    true
                }
                StartupState::Transition => {
                    tracing::error!(
                        "limits.max_lists_per_issuer is NOT enforced: \
                         limits.list_quota_transition is set. Once no pod of the previous \
                         release is left, run `status-list-server list-quota recount`, then \
                         `status-list-server list-quota enable`, then remove \
                         APP_LIMITS__LIST_QUOTA_TRANSITION."
                    );
                    false
                }
            };
            aggregation_withheld =
                (!list_quota_enforced).then(|| "the list quota is not enforced".to_string());
            aggregation_withheld_from = if list_quota_enforced {
                let over = list_quota::issuers_over(&db, AGGREGATION_DEFAULT_LIMIT as u64)
                    .await
                    .wrap_err("Failed to count each issuer's status lists")?;
                if !over.is_empty()
                    && config
                        .server
                        .aggregation_uri(config.telemetry.environment)?
                        .is_some()
                {
                    tracing::warn!(
                        "server.aggregation_uri is not advertised in the tokens of {} issuer(s) \
                         that have more status lists than one aggregation page \
                         ({AGGREGATION_DEFAULT_LIMIT}); retire lists until none does, then \
                         restart:{}",
                        over.len(),
                        list_quota::name_issuers(&over)
                    );
                }
                over.into_iter().map(|count| Issuer(count.issuer)).collect()
            } else {
                HashSet::new()
            };

            let db_handle = Arc::new(SwappableDatabaseConnection::new(Arc::new(db)));
            db_arc = Some(db_handle.clone());
            spawn_database_rotation(config.clone(), db_handle.clone());
            revocation_store = Some(Arc::new(SqlHostedIssuerStore::from_handle(
                db_handle.clone(),
            )));
            let hosted_store = config.server.profile.is_hosted().then(|| {
                Arc::new(
                    SqlHostedIssuerStore::from_handle(db_handle.clone())
                        .with_key_limits(tiers.clone()),
                )
            });
            dynamic_issuer_store = hosted_store
                .clone()
                .map(|store| store as Arc<dyn crate::domain::ports::HostedIssuerStore>);
            hosted_lifecycle_service = hosted_store.map(|store| {
                Arc::new(
                    crate::server::auth::hosted_service::HostedIssuerLifecycleService::new(store),
                )
            });
            (
                Arc::new(SqlStatusListRepo::new(SeaOrmStore::from_handle(
                    db_handle.clone(),
                ))),
                Arc::new(SqlCredentialRepo::new(SeaOrmStore::from_handle(
                    db_handle.clone(),
                ))),
                Arc::new(SqlStatusListSnapshotRepo::new(SeaOrmStore::from_handle(
                    db_handle.clone(),
                ))),
            )
        }
        #[cfg(not(any(feature = "sqlite", feature = "postgres", feature = "mysql")))]
        other => {
            return Err(color_eyre::eyre::eyre!(
                "Database backend '{}' configured, but feature flag for it was not compiled in.",
                other.as_str()
            ));
        }
    };

    #[cfg(feature = "acme")]
    let (cert_provider, cert_manager_opt): (
        Arc<dyn CertificateProvider>,
        Option<Arc<CertManager>>,
    ) = {
        let app_env = crate::config::normalize_app_env();
        let cert_domains = [config.server.domain.as_str()];
        let material_storage = build_crypto_storage(config).await?;

        let mut cert_manager_builder = CertManager::builder()
            .domains(cert_domains)
            .email(&config.server.cert.email)
            .organization(config.server.cert.organization.as_deref())
            .acme_directory_url(&config.server.cert.acme_directory_url)
            .crypto_cache_policy(CryptoCachePolicy::new(Duration::from_secs(
                config.server.cert.signing_key_cache_ttl,
            )))
            .crypto_storage(material_storage)
            .eku(&config.server.cert.eku);

        let dns_provider = config
            .server
            .cert
            .dns
            .resolve(app_env)
            .wrap_err("Invalid DNS provider configuration")?;
        if dns_provider.kind() == DnsProviderKind::Pebble
            && crate::config::classify_app_env(app_env).is_production()
        {
            warn!(
                "The 'pebble' DNS provider is a development-only fake DNS server \
                 but APP_ENV=production; ACME challenges will not succeed against a real CA"
            );
        }
        let challenge_handler =
            build_dns_challenge_handler(dns_provider, config, &cert_domains).await?;
        cert_manager_builder = cert_manager_builder
            .challenge_handler(challenge_handler)
            .acme_strategy();

        if crate::config::classify_app_env(app_env) == TelemetryEnvironment::Development {
            let root_cert = include_bytes!("../test_data/pebble.pem");
            let http_client = DefaultHttpClient::new(Some(root_cert))?;
            cert_manager_builder = cert_manager_builder.acme_http_client(http_client);
        }

        let certificate_manager = cert_manager_builder.build()?;
        let cert_manager = Arc::new(certificate_manager);
        (
            Arc::new(AcmeCertificateProvider::new(cert_manager.clone())),
            Some(cert_manager),
        )
    };

    #[cfg(not(feature = "acme"))]
    let (cert_provider, _cert_manager_opt): (Arc<dyn CertificateProvider>, Option<()>) = {
        use crate::outbound::cert::{InlineCertificateProvider, ReloadingCertificateProvider};

        let store = &config.server.cert.store;

        let cert_path = store
            .certificate_path
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let key_path = store
            .signing_key_path
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let cert_inline = store
            .certificate
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let key_inline = store
            .signing_key
            .as_deref()
            .filter(|s| !s.trim().is_empty());

        let has_fs = cert_path.is_some() || key_path.is_some();
        let has_inline = cert_inline.is_some() || key_inline.is_some();

        let provider: Arc<dyn CertificateProvider> = match (
            cert_path,
            key_path,
            cert_inline,
            key_inline,
        ) {
            (Some(cp), Some(kp), None, None) => {
                let p = ReloadingCertificateProvider::from_files(
                    cp.to_owned(),
                    kp.to_owned(),
                    &config.server.cert.eku,
                )
                .await
                .map_err(|e| color_eyre::eyre::eyre!("{e}"))?;
                spawn_cert_rotation(config.clone(), p.clone());
                Arc::new(p)
            }
            (None, None, Some(ci), Some(ki)) => Arc::new(
                InlineCertificateProvider::new(
                    ci.to_owned(),
                    ki.to_owned(),
                    &config.server.cert.eku,
                )
                .map_err(|e| color_eyre::eyre::eyre!("{e}"))?,
            ),
            _ if has_fs && has_inline => {
                return Err(color_eyre::eyre::eyre!(
                    "certificate and signing key must both come from the same source; \
                     do not mix filesystem paths with inline (env var) values"
                ));
            }
            _ => {
                return Err(color_eyre::eyre::eyre!(
                    "static certificate mode requires both certificate and signing key; \
                     set APP_SERVER__CERT__STORE__CERTIFICATE_PATH + APP_SERVER__CERT__STORE__SIGNING_KEY_PATH \
                     (filesystem) OR APP_SERVER__CERT__STORE__CERTIFICATE + APP_SERVER__CERT__STORE__SIGNING_KEY \
                     (inline PEM)"
                ));
            }
        };

        (provider, None)
    };

    let status_list_cache: Arc<dyn crate::domain::ports::StatusListCache> = if config.cache.ttl == 0
    {
        tracing::info!(
            cache.backend = "disabled",
            cache.reason = "ttl_zero",
            "status-list cache disabled"
        );
        Arc::new(DisabledStatusListCache)
    } else {
        match config.cache.backend {
            CacheBackend::Memory => {
                tracing::info!(
                    cache.backend = "memory",
                    cache.ttl_secs = config.cache.ttl,
                    cache.max_capacity = config.cache.max_capacity,
                    "status-list cache backend selected"
                );
                Arc::new(MokaStatusListCache::new(
                    NonZeroU64::new(config.cache.ttl)
                        .expect("cache TTL is nonzero after disabled-cache selection"),
                    config.cache.max_capacity,
                ))
            }
            CacheBackend::Redis => {
                #[cfg(feature = "redis")]
                {
                    let redis_url = config.cache.load_resolved_redis_url().await?;
                    let ca_cert = match &config.cache.ca_file {
                        Some(path) => Some(tokio::fs::read(path).await.map_err(|err| {
                            color_eyre::eyre::eyre!(
                                "failed to read Redis cache CA file '{}': {err}",
                                path.display()
                            )
                        })?),
                        None => None,
                    };
                    let cache = RedisStatusListCache::new(
                        redis_url.expose_secret(),
                        config.cache.ttl,
                        config.cache.key_prefix.clone(),
                        Duration::from_millis(config.cache.response_timeout_ms),
                        Duration::from_millis(config.cache.connection_timeout_ms),
                        Duration::from_millis(config.cache.reconnect_cooldown_ms),
                        ca_cert,
                    )
                    .map_err(|error| {
                        color_eyre::eyre::eyre!(
                            "failed to configure Redis status-list cache client: {error}"
                        )
                    })?;
                    if let Err(error) = cache.warm_up().await {
                        tracing::warn!(
                            cache.backend = "redis",
                            cache.ttl_secs = config.cache.ttl,
                            cache.target = %config.cache.redacted_redis_target(),
                            error = ?error,
                            "Redis status-list cache unavailable at startup; continuing with lazy reconnecting cache"
                        );
                    } else {
                        tracing::info!(
                            cache.backend = "redis",
                            cache.ttl_secs = config.cache.ttl,
                            cache.target = %config.cache.redacted_redis_target(),
                            "status-list cache backend selected"
                        );
                    }
                    Arc::new(cache)
                }
                #[cfg(not(feature = "redis"))]
                {
                    return Err(color_eyre::eyre::eyre!(
                        "cache.backend=redis is configured, but this binary was not built with the redis feature"
                    ));
                }
            }
        }
    };

    let snapshot_option = if config.status_list.snapshot_retention_secs == 0 {
        None
    } else {
        Some(status_list_snapshot)
    };

    let service = Arc::new(Service::from_arcs(
        status_list_repo,
        Arc::new(CachingCredentialRepo::new(credential_repo)),
        status_list_cache,
        snapshot_option,
        cert_provider.clone(),
    ));

    let mut readiness = Readiness::default();

    #[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
    {
        match db_arc {
            Some(db) => readiness = readiness.with_check(crate::server::health::DbCheck::new(db)),
            None => readiness = readiness.with_check(AlwaysReady::new("database")),
        }
    }
    #[cfg(not(any(feature = "sqlite", feature = "postgres", feature = "mysql")))]
    {
        readiness = readiness.with_check(AlwaysReady::new("database"));
    }

    #[cfg(feature = "acme")]
    {
        if let Some(manager) = &cert_manager_opt {
            readiness =
                readiness.with_check(crate::server::health::CertStoreCheck::new(manager.clone()));
        }
    }
    #[cfg(not(feature = "acme"))]
    {
        readiness = readiness.with_check(crate::server::health::FilesystemCertCheck::new(
            cert_provider,
        ));
    }

    // Read APP_ENV, not telemetry.environment, which operators may flip just for log format.
    // Also catches the Helm chart's localhost fallback under APP_ENV=production.
    let app_env = crate::config::normalize_app_env();
    let base_url = config.server.resolved_public_base_url();
    match check_production_base_url(app_env, &base_url) {
        Err(message) => return Err(color_eyre::eyre::eyre!(message)),
        Ok(Some(warning)) => tracing::warn!("{warning}"),
        Ok(None) => {}
    }

    // ACME only covers `server.domain`, so a `sub` on another host fails relying-party checks.
    #[cfg(feature = "acme")]
    {
        let base_url = config.server.resolved_public_base_url();
        let sub_host = url::Url::parse(&base_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .and_then(|h| url::Host::parse(&h).ok());
        let domain_host = config
            .server
            .domain
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(url::Host::Ipv6)
            .or_else(|| url::Host::parse(&config.server.domain).ok());
        if let (Some(sub_host), Some(domain_host)) = (sub_host, domain_host)
            && sub_host != domain_host
        {
            tracing::warn!(
                cert.host = %config.server.domain,
                sub.host = %sub_host,
                "server.public_base_url host differs from the ACME certificate host \
                 (server.domain); tokens are signed with sub = {base_url} but the certificate \
                 only covers {}. Relying parties that pin the token signature to sub's host \
                 will reject them.",
                config.server.domain
            );
        }
    }

    let _registry_database_guard = if let Some(store) = &dynamic_issuer_store {
        Some(store.registry_write_guard().await?)
    } else {
        None
    };
    issuer_registry.validate_candidate(&issuer_registry.snapshot())?;
    if let Some(dynamic_store) = &revocation_store {
        crate::server::auth::hosted::validate_static_revocation_history(
            dynamic_store,
            &issuer_registry.snapshot(),
        )
        .await?;
    }
    let empty_registry = crate::server::auth::issuer_registry::RegistryHandle::empty().snapshot();
    // Cross-source checks are read-only and run before the immutable aggregation
    // rows are written, so a rejected registry leaves no adoption side effects.
    if let Some(dynamic_store) = &dynamic_issuer_store {
        // In both directions of a collision the registry wins
        // (composite resolution is static-first), so a candidate colliding
        // with durable dynamic state must keep the last-known-good snapshot
        // in force rather than silently absorb or shadow it.
        crate::server::auth::hosted::validate_static_candidate_against_dynamic(
            dynamic_store,
            &empty_registry,
            &issuer_registry.snapshot(),
        )
        .await?;
        warn_hosted_issuers_over_key_limit(dynamic_store.as_ref(), &tiers).await;
    }
    validate_registry_aggregation_ids(&service, &empty_registry, &issuer_registry.snapshot())
        .await?;
    if let Some(dynamic_store) = &revocation_store {
        crate::server::auth::hosted::record_static_revocation_history(
            dynamic_store,
            &issuer_registry.snapshot(),
        )
        .await?;
    }
    if let Some(dynamic_store) = &dynamic_issuer_store {
        crate::server::auth::hosted::record_static_registry_claims(
            dynamic_store,
            &issuer_registry.snapshot(),
        )
        .await?;
    }
    crate::utils::metrics::set_issuer_registry_keys(issuer_registry.snapshot().key_count());
    tracing::info!(
        fingerprint = %issuer_registry.snapshot().fingerprint(),
        "issuer registry loaded"
    );
    warn_missing_registry_issuers(&service, &issuer_registry.snapshot(), &dynamic_issuer_store)
        .await;
    let issuer_rate_limiter = Arc::new(crate::server::rate_limit::IssuerRateLimiter::new(&tiers));
    crate::server::rate_limit::IssuerRateLimiter::spawn_pruner(&issuer_rate_limiter);
    let state = AppState {
        service,
        public_base_url: config.server.resolved_public_base_url(),
        aggregation_uri: advertised_aggregation_uri(config, aggregation_withheld.as_deref())?,
        aggregation_withheld_from: Arc::new(aggregation_withheld_from),
        token_exp_secs: config.status_list.token_exp_secs,
        token_ttl_secs: config.status_list.token_ttl_secs,
        max_serialized_list_size: config.limits.max_serialized_list_size,
        tiers: tiers.clone(),
        issuer_rate_limiter,
        snapshot_retention_secs: config.status_list.snapshot_retention_secs,
        management_auth: crate::server::ManagementAuthConfig::from(&config.management_auth),
        admin_auth: crate::server::AdminAuthConfig::from(&config.admin_auth),
        admin_registry: issuer_registry.clone(),
        hosted_issuer_store: dynamic_issuer_store.clone(),
        issuer_key_resolver: build_issuer_key_resolver(
            issuer_registry.clone(),
            dynamic_issuer_store.clone(),
        ),
        issuer_registry: issuer_registry.clone(),
        hosted_lifecycle_service,
        links: crate::server::ServiceLinks {
            documentation: config.server.links.documentation.clone(),
            portal: config.server.links.portal.clone(),
        },
        token_bytes_cache: crate::server::cache::TokenBytesCache::new(
            config.token_bytes_cache.max_capacity,
        ),
        readiness,
    };
    spawn_issuer_usage_refresh(
        issuer_registry.clone(),
        dynamic_issuer_store.clone(),
        &state.service,
        tiers,
    );

    if let Some(path) = config
        .management_auth
        .issuers_file
        .as_deref()
        .filter(|path| !path.is_empty())
    {
        spawn_issuer_registry_watcher(
            issuer_registry.clone(),
            state.service.clone(),
            dynamic_issuer_store.clone(),
            revocation_store.clone(),
            path.into(),
            Duration::from_secs(config.watcher.poll_interval_secs),
            RegistryWatcherAuthValidation {
                environment: config.telemetry.environment,
                admin_audiences: config.admin_auth.audiences.clone(),
                management_audiences: config.management_auth.audiences.clone(),
            },
        );
    }

    #[cfg(feature = "acme")]
    {
        Ok((state, cert_manager_opt.unwrap()))
    }
    #[cfg(not(feature = "acme"))]
    {
        Ok((state,))
    }
}

fn validate_admin_auth_settings(
    environment: crate::config::TelemetryEnvironment,
    admin_audiences: &[String],
    management_audiences: &[String],
    admins_configured: bool,
) -> Result<(), &'static str> {
    if admin_audiences
        .iter()
        .any(|aud| management_audiences.contains(aud))
    {
        return Err("admin_auth.audiences and management_auth.audiences must not overlap");
    }
    if admins_configured && environment.is_production() && admin_audiences.is_empty() {
        return Err(
            "admin_auth.audiences must not be empty in production when admins are configured",
        );
    }
    Ok(())
}

/// A hosted deployment resolves through the composite: the static registry
/// first, then the dynamic store behind the same port. Private deployments
/// resolve against the registry only, exactly as before.
pub(crate) fn build_issuer_key_resolver(
    registry: Arc<crate::server::auth::issuer_registry::RegistryHandle>,
    dynamic: Option<Arc<dyn crate::domain::ports::HostedIssuerStore>>,
) -> Arc<dyn crate::domain::ports::IssuerKeyResolver> {
    if dynamic.is_some() {
        return Arc::new(
            crate::server::auth::hosted::CompositeIssuerKeyResolver::new(registry, dynamic),
        );
    }
    registry
}

#[derive(Clone)]
pub(crate) struct RegistryWatcherAuthValidation {
    pub(crate) environment: crate::config::TelemetryEnvironment,
    pub(crate) admin_audiences: Vec<String>,
    pub(crate) management_audiences: Vec<String>,
}

pub(crate) fn spawn_issuer_registry_watcher(
    registry_handle: Arc<crate::server::auth::issuer_registry::RegistryHandle>,
    service: Arc<Service>,
    dynamic_issuer_store: Option<Arc<dyn crate::domain::ports::HostedIssuerStore>>,
    revocation_store: Option<Arc<dyn crate::domain::ports::HostedIssuerStore>>,
    path: std::path::PathBuf,
    poll_interval: Duration,
    auth_validation: RegistryWatcherAuthValidation,
) {
    crate::utils::file_watcher::FileWatcher::new(vec![path], poll_interval)
        .spawn_with_initial_reconcile("issuer_registry", move || {
            let registry_handle = registry_handle.clone();
            let service = service.clone();
            let dynamic_issuer_store = dynamic_issuer_store.clone();
            let revocation_store = revocation_store.clone();
            let retry_interval = poll_interval;
            let auth_validation = auth_validation.clone();
            async move {
                loop {
                    let result = async {
                        let candidate =
                            crate::server::auth::issuer_registry::IssuerRegistry::from_file(
                                registry_handle.path(),
                            )?;
                        validate_admin_auth_settings(
                            auth_validation.environment,
                            &auth_validation.admin_audiences,
                            &auth_validation.management_audiences,
                            !candidate.admins().is_empty(),
                        )
                        .map_err(|message| {
                            crate::server::auth::issuer_registry::RegistryError::Semantic(
                                message.into(),
                            )
                        })?;
                        registry_handle.validate_candidate(&candidate)?;
                        if let Some(dynamic_store) = &revocation_store {
                            crate::server::auth::hosted::validate_static_revocation_history(
                                dynamic_store,
                                &candidate,
                            )
                            .await?;
                        }
                        let _guard = registry_handle.write_lock().await;
                        let _database_guard = if let Some(store) = &dynamic_issuer_store {
                            Some(store.registry_write_guard().await.map_err(|error| {
                                crate::server::auth::issuer_registry::RegistryError::Database(
                                    error.to_string(),
                                )
                            })?)
                        } else {
                            None
                        };
                        let active = registry_handle.snapshot();
                        // Read-only cross-source checks run before the immutable
                        // aggregation rows are written, so rejection leaves none.
                        if let Some(dynamic_store) = &dynamic_issuer_store {
                            crate::server::auth::hosted::validate_static_candidate_against_dynamic(
                                dynamic_store,
                                &active,
                                &candidate,
                            )
                            .await?;
                        }
                        validate_registry_aggregation_ids(&service, &active, &candidate).await?;
                        if let Some(revocation_store) = &revocation_store {
                            crate::server::auth::hosted::record_static_revocation_history(
                                revocation_store,
                                &candidate,
                            )
                            .await?;
                        }
                        if let Some(dynamic_store) = &dynamic_issuer_store {
                            crate::server::auth::hosted::record_static_registry_claims(
                                dynamic_store,
                                &candidate,
                            )
                            .await?;
                        }
                        registry_handle.replace(candidate)
                    }
                    .await;
                    match result {
                        Ok(()) => {
                            crate::utils::metrics::record_issuer_registry_reload_success();
                            crate::utils::metrics::record_rotation("issuer_registry", true);
                            crate::utils::metrics::set_issuer_registry_keys(
                                registry_handle.snapshot().key_count(),
                            );
                            warn_missing_registry_issuers(
                                &service,
                                &registry_handle.snapshot(),
                                &dynamic_issuer_store,
                            )
                            .await;
                            tracing::info!(
                                event = "issuer_registry_reloaded",
                                fingerprint = %registry_handle.snapshot().fingerprint(),
                                "issuer registry reloaded"
                            );
                            break;
                        }
                        Err(
                            error
                            @ crate::server::auth::issuer_registry::RegistryError::Database(_),
                        ) => {
                            registry_handle.record_reload_failure();
                            crate::utils::metrics::record_rotation("issuer_registry", false);
                            crate::utils::metrics::record_issuer_registry_reload_failure();
                            tracing::error!(
                                event = "issuer_registry_reload_failed",
                                path = %registry_handle.path().display(),
                                error = %error,
                                "issuer registry database check failed; retrying"
                            );
                            tokio::time::sleep(retry_interval).await;
                        }
                        Err(error) => {
                            registry_handle.record_reload_failure();
                            crate::utils::metrics::record_rotation("issuer_registry", false);
                            crate::utils::metrics::record_issuer_registry_reload_failure();
                            tracing::error!(
                                event = "issuer_registry_reload_failed",
                                path = %registry_handle.path().display(),
                                error = %error,
                                "keeping last-known-good issuer registry"
                            );
                            break;
                        }
                    }
                }
            }
        });
}

async fn validate_registry_aggregation_ids(
    service: &Service,
    active: &crate::server::auth::issuer_registry::ValidatedRegistry,
    registry: &crate::server::auth::issuer_registry::ValidatedRegistry,
) -> Result<(), crate::server::auth::issuer_registry::RegistryError> {
    use crate::server::auth::issuer_registry::RegistryError;
    let mut mappings = Vec::new();
    let mut legacy_adoptions = Vec::new();
    for issuer in registry.issuers() {
        let expected = crate::domain::models::credential::AggregationId(issuer.aggregation_id);
        if active.issuer_aggregation_id(&issuer.id) == Some(expected) {
            continue;
        }
        let stored = service
            .credential_repo()
            .find_stored_aggregation_id(&issuer.id)
            .await
            .map_err(|error| {
                RegistryError::Database(format!(
                    "cannot verify aggregation_id for issuer `{}`: {error}",
                    issuer.id
                ))
            })?;
        if stored.flatten().is_some_and(|stored| stored != expected) {
            return Err(RegistryError::Semantic(format!(
                "aggregation_id for issuer `{}` differs from its persisted issuer mapping (stored: {})",
                issuer.id,
                stored.flatten().expect("checked above")
            )));
        }
        let owner = service
            .credential_repo()
            .find_issuer_by_aggregation_id(expected)
            .await
            .map_err(|error| {
                RegistryError::Database(format!(
                    "cannot verify owner of aggregation_id `{expected}`: {error}"
                ))
            })?;
        if owner.is_some_and(|owner| owner.0 != issuer.id) {
            return Err(RegistryError::Semantic(format!(
                "aggregation_id `{expected}` belongs to another database issuer"
            )));
        }
        mappings.push((issuer.id.clone(), expected));
        if stored == Some(None) {
            legacy_adoptions.push((issuer.id.as_str(), expected));
        }
    }
    if !mappings.is_empty() {
        service
            .credential_repo()
            .record_registry_aggregation_ids(&mappings)
            .await
            .map_err(|error| match error {
                crate::domain::models::credential::CredentialError::AlreadyExists => {
                    RegistryError::Semantic(
                        "issuer aggregation mapping conflicts with its persisted immutable history"
                            .into(),
                    )
                }
                error => RegistryError::Database(format!(
                    "cannot record immutable issuer aggregation mappings: {error}"
                )),
            })?;
    }
    for (issuer, expected) in legacy_adoptions {
        let repo = service.credential_repo();
        repo.assign_aggregation_id(issuer, expected)
            .await
            .map_err(|error| {
                RegistryError::Database(format!(
                    "cannot adopt aggregation_id `{expected}` for legacy issuer `{issuer}`: {error}"
                ))
            })?;
        let stored = repo
            .find_stored_aggregation_id(issuer)
            .await
            .map_err(|error| {
                RegistryError::Database(format!(
                    "cannot verify adopted aggregation_id for legacy issuer `{issuer}`: {error}"
                ))
            })?;
        if stored.flatten() != Some(expected) {
            return Err(RegistryError::Semantic(format!(
                "aggregation_id for issuer `{issuer}` differs from its persisted issuer mapping (stored: {})",
                stored
                    .flatten()
                    .map_or_else(|| "NULL".to_owned(), |id| id.to_string())
            )));
        }
    }
    Ok(())
}

/// How often each pod refreshes the issuer usage gauges. A reload, a list
/// another pod creates and a key whose `not_after` passes all show within one
/// interval.
const ISSUER_USAGE_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Refreshes the usage gauges at once, then on every interval, until the
/// service is dropped.
fn spawn_issuer_usage_refresh(
    registry: Arc<crate::server::auth::issuer_registry::RegistryHandle>,
    hosted: Option<Arc<dyn crate::domain::ports::HostedIssuerStore>>,
    service: &Arc<Service>,
    tiers: Arc<Tiers>,
) {
    let service = Arc::downgrade(service);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(ISSUER_USAGE_REFRESH_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let Some(service) = service.upgrade() else {
                break;
            };
            refresh_issuer_usage(&service, &registry.snapshot(), hosted.as_deref(), &tiers).await;
        }
    });
}

/// Hosted issuers and their keys, read together for the usage gauges.
type HostedSnapshot = (
    Vec<crate::domain::models::hosted_issuer::HostedIssuer>,
    Vec<crate::domain::models::hosted_issuer::HostedIssuerKey>,
);

async fn read_hosted(
    store: &dyn crate::domain::ports::HostedIssuerStore,
) -> Result<HostedSnapshot, crate::domain::models::hosted_issuer::HostedIssuerError> {
    Ok((store.all_issuers().await?, store.all_keys().await?))
}

/// Publishes every registry and hosted issuer's list and key usage against its
/// tier.
async fn refresh_issuer_usage(
    service: &Service,
    registry: &crate::server::auth::issuer_registry::ValidatedRegistry,
    hosted: Option<&dyn crate::domain::ports::HostedIssuerStore>,
    tiers: &Tiers,
) {
    let counts = match service.status_list_repo().list_counts_by_issuer().await {
        Ok(counts) => counts,
        Err(error) => {
            tracing::warn!(%error, "could not count status lists per issuer; usage metrics keep their previous values");
            return;
        }
    };
    let hosted = match hosted {
        Some(store) => match read_hosted(store).await {
            Ok(hosted) => hosted,
            Err(error) => {
                tracing::warn!(%error, "could not read hosted issuers; usage metrics keep their previous values");
                return;
            }
        },
        None => Default::default(),
    };
    crate::utils::metrics::set_issuer_usage(issuer_usage_samples(
        registry,
        &hosted,
        &counts,
        tiers,
        time::OffsetDateTime::now_utc(),
    ));
}

/// One sample per registry issuer, then per active hosted issuer the registry
/// does not own (the registry wins, as when keys resolve).
fn issuer_usage_samples(
    registry: &crate::server::auth::issuer_registry::ValidatedRegistry,
    (hosted_issuers, hosted_keys): &HostedSnapshot,
    counts: &HashMap<String, u64>,
    tiers: &Tiers,
    now: time::OffsetDateTime,
) -> Vec<(String, IssuerTier, IssuerUsage)> {
    let lists = |id: &str| counts.get(id).copied().unwrap_or(0);
    let mut samples: Vec<_> = registry
        .issuers()
        .iter()
        .map(|issuer| {
            let usage = IssuerUsage::new(
                lists(&issuer.id),
                issuer.active_key_count(now),
                tiers.get(issuer.tier),
            );
            (issuer.id.clone(), issuer.tier, usage)
        })
        .collect();
    let keys = hosted_key_counts(hosted_keys, now);
    samples.extend(
        hosted_issuers
            .iter()
            .filter(|issuer| {
                issuer.state == crate::domain::models::hosted_issuer::HostedIssuerState::Active
                    && !registry.issuers().iter().any(|owned| owned.id == issuer.id)
            })
            .map(|issuer| {
                let tier = IssuerTier::from_name_or_strictest(&issuer.tier);
                let usage = IssuerUsage::new(
                    lists(&issuer.id),
                    keys.get(issuer.id.as_str()).copied().unwrap_or(0),
                    tiers.get(tier),
                );
                (issuer.id.clone(), tier, usage)
            }),
    );
    samples
}

/// Keys per hosted issuer that count against its tier's `max_keys` at `now`.
fn hosted_key_counts(
    keys: &[crate::domain::models::hosted_issuer::HostedIssuerKey],
    now: time::OffsetDateTime,
) -> HashMap<&str, usize> {
    let mut counts = HashMap::new();
    for key in keys.iter().filter(|key| key.counts_against_quota(now)) {
        *counts.entry(key.issuer_id.as_str()).or_insert(0) += 1;
    }
    counts
}

/// Hosted keys are capped when added, but rows written before the cap, or
/// before a tier was lowered, can exceed it. They keep authenticating, so the
/// operator is told rather than the server refusing to start.
async fn warn_hosted_issuers_over_key_limit(
    store: &dyn crate::domain::ports::HostedIssuerStore,
    tiers: &Tiers,
) {
    let (issuers, keys) = match read_hosted(store).await {
        Ok(hosted) => hosted,
        Err(error) => {
            tracing::warn!(%error, "could not check hosted issuers against their key limits");
            return;
        }
    };
    let counts = hosted_key_counts(&keys, time::OffsetDateTime::now_utc());
    for issuer in &issuers {
        let tier = IssuerTier::from_name_or_strictest(&issuer.tier);
        let held = counts.get(issuer.id.as_str()).copied().unwrap_or(0);
        let max_keys = tiers.get(tier).max_keys;
        if held > max_keys {
            tracing::warn!(
                issuer = %issuer.id,
                tier = tier.as_str(),
                keys = held,
                max_keys,
                "hosted issuer holds more keys than its tier allows; revoke the extra keys"
            );
        }
    }
}

async fn warn_missing_registry_issuers(
    service: &crate::domain::service::Service,
    registry: &crate::server::auth::issuer_registry::ValidatedRegistry,
    dynamic_issuer_store: &Option<Arc<dyn crate::domain::ports::HostedIssuerStore>>,
) {
    let Ok(owners) = service.issuers_with_status_lists().await else {
        tracing::warn!("could not check status-list owners against issuer registry");
        return;
    };
    let missing: Vec<String> = owners
        .into_iter()
        .filter(|issuer| registry.issuer(issuer).is_none())
        .collect();
    if missing.is_empty() {
        return;
    }
    // A hosted issuer owns its lists legitimately and is not expected
    // to appear in the static registry; skip it so the warning keeps meaning
    // "an operator-backed issuer is missing". One batched query for the hosted
    // ids instead of one find_issuer per owner; a database error must not fall
    // through to the false "missing from the registry" warning.
    let to_warn = match missing_registry_issuers(&missing, dynamic_issuer_store).await {
        Ok(to_warn) => to_warn,
        Err(error) => {
            tracing::warn!(
                %error,
                "could not check hosted issuers; skipping the missing-issuer warnings"
            );
            return;
        }
    };
    for issuer in to_warn {
        tracing::warn!(issuer = %issuer, "issuer owns status lists but is missing from the trusted issuer registry");
    }
}

/// Which of the owners missing from the static registry are not hosted issuers
/// and should be warned about. A single batched `find_issuer_ids` call handles
/// all of them; a store error is returned so the caller skips the warnings
/// rather than emitting a false "missing from the registry" per owner.
async fn missing_registry_issuers(
    missing: &[String],
    dynamic_issuer_store: &Option<Arc<dyn crate::domain::ports::HostedIssuerStore>>,
) -> Result<Vec<String>, crate::domain::models::hosted_issuer::HostedIssuerError> {
    let Some(store) = dynamic_issuer_store else {
        return Ok(missing.to_vec());
    };
    let hosted = store.find_issuer_ids(missing).await?;
    Ok(missing
        .iter()
        .filter(|issuer| !hosted.contains(*issuer))
        .cloned()
        .collect())
}

/// Omitted while an issuer's lists might not fit one page: §9.3 clients treat page one as complete.
fn advertised_aggregation_uri(
    config: &AppConfig,
    withheld: Option<&str>,
) -> EyeResult<Option<url::Url>> {
    let uri = config
        .server
        .aggregation_uri(config.telemetry.environment)?;
    if let (Some(_), Some(reason)) = (&uri, withheld) {
        tracing::warn!("server.aggregation_uri is not advertised in tokens: {reason}");
        return Ok(None);
    }
    Ok(uri)
}

/// Starts the background task that deletes expired historical snapshots.
///
/// # Errors
///
/// Fails if snapshots are enabled and `cron_schedule` is invalid.
pub async fn setup_snapshot_cleanup_scheduler(
    app_state: AppState,
    cron_schedule: &str,
) -> color_eyre::Result<()> {
    use crate::utils::scheduler::{self, CronSchedule};
    use tracing::{error, info, warn};

    if app_state.snapshot_retention_secs == 0 {
        info!(
            "Historical snapshots are disabled (snapshot_retention_secs=0), skipping cleanup scheduler"
        );
        return Ok(());
    }

    let schedule = CronSchedule::parse(cron_schedule)?;
    scheduler::spawn(
        "snapshot-cleanup",
        schedule,
        Arc::new(time::OffsetDateTime::now_utc),
        move || {
            let app_state = app_state.clone();
            async move {
                let now = time::OffsetDateTime::now_utc().unix_timestamp();
                let cutoff = now - app_state.snapshot_retention_secs as i64;

                match app_state.service.cleanup_snapshots(cutoff).await {
                    Ok(deleted) => {
                        info!(
                            "Cleaned up {deleted} historical status list snapshots older than {cutoff}"
                        );
                    }
                    // Expected now and then; the next run retries, so warn instead of paging.
                    Err(crate::domain::models::status_list::StatusListError::Contention {
                        code,
                    }) => {
                        warn!(
                            db.contention_code = code,
                            "Historical snapshot cleanup lost a lock race; \
                             the next scheduled run will retry the remaining rows"
                        );
                    }
                    Err(e) => {
                        error!("Failed to clean up historical snapshots: {e:?}");
                    }
                }
            }
        },
    );
    info!("Historical snapshot cleanup scheduler started with schedule: {cron_schedule}");
    Ok(())
}

fn resolved_base_url_is_localhost(public_base_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(public_base_url) else {
        // Config already rejected unparsable URLs.
        return false;
    };
    let Some(host) = parsed.host() else {
        return false;
    };
    match host {
        url::Host::Domain(domain) => {
            let domain = domain.to_ascii_lowercase();
            domain == "localhost"
                || domain.starts_with("localhost.")
                || domain.ends_with(".localhost")
        }
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    }
}

fn resolved_base_url_is_private_or_local(public_base_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(public_base_url) else {
        return false;
    };
    let Some(host) = parsed.host() else {
        return false;
    };
    match host {
        url::Host::Domain(domain) => {
            let domain = domain.to_ascii_lowercase();
            domain == "local" || domain.ends_with(".local")
        }
        url::Host::Ipv4(ip) => ip.is_private() || ip.is_link_local(),
        url::Host::Ipv6(ip) => ip.is_unicast_link_local() || ip.is_unique_local(),
    }
}

/// Production only: localhost is an error, private or .local addresses just warn.
fn check_production_base_url(app_env: &str, base_url: &str) -> Result<Option<String>, String> {
    if !crate::config::classify_app_env(app_env).is_production() {
        return Ok(None);
    }
    if resolved_base_url_is_localhost(base_url) {
        return Err(format!(
            "server.public_base_url ({base_url}) resolves to localhost/loopback in a \
             production profile; status list tokens would be signed with a `sub` that every \
             relying party rejects. Set APP_SERVER__DOMAIN (or APP_SERVER__PUBLIC_BASE_URL) \
             to the public host."
        ));
    }
    if resolved_base_url_is_private_or_local(base_url) {
        return Ok(Some(format!(
            "server.public_base_url ({base_url}) resolves to a private/local host in a \
             production profile; internal-only relying parties may accept these tokens, but \
             external ones may not. Confirm this host is reachable by every relying party."
        )));
    }
    Ok(None)
}

#[cfg(feature = "acme")]
fn acme_dns_credentials(account: &crate::config::AcmeDnsAccount) -> AcmeDnsCredentials {
    AcmeDnsCredentials {
        username: account.username.clone(),
        password: account.password.clone(),
        subdomain: account.subdomain.clone(),
    }
}

#[cfg(feature = "acme")]
async fn build_crypto_storage(_config: &AppConfig) -> EyeResult<Box<dyn Storage>> {
    #[cfg(feature = "vault")]
    {
        tracing::info!("Using Vault KV v2 as secrets backend");
        let builder = match _config.vault.auth_method {
            crate::config::VaultAuthMethod::Approle => {
                if _config.vault.role_id.trim().is_empty() {
                    return Err(color_eyre::eyre::eyre!(
                        "Vault auth_method=approle requires 'role_id' to be configured"
                    ));
                }
                let secret_id = _config.vault.resolve_secret_id()?;
                VaultClient::builder_approle(&_config.vault.addr, &_config.vault.role_id, secret_id)
                    .auth_mount(&_config.vault.auth_mount)
            }
            crate::config::VaultAuthMethod::Kubernetes => {
                let k8s_role = _config.vault.k8s_role.as_deref().ok_or_else(|| {
                    color_eyre::eyre::eyre!(
                        "Vault auth_method=kubernetes requires 'k8s_role' to be configured"
                    )
                })?;
                VaultClient::builder_kubernetes(
                    &_config.vault.addr,
                    k8s_role,
                    &_config.vault.k8s_token_path,
                )
                .auth_mount(&_config.vault.k8s_auth_mount)
            }
        };

        Ok(Box::new(
            builder
                .mount(&_config.vault.mount)
                .path_prefix(&_config.vault.path_prefix)
                .namespace(_config.vault.namespace.as_deref())
                .secrets_cache_ttl(Duration::from_secs(
                    _config.server.cert.signing_key_cache_ttl,
                ))
                .timeout(Duration::from_secs(_config.vault.timeout_secs))
                .build()
                .await?,
        ))
    }

    #[cfg(all(feature = "gcp", not(feature = "vault")))]
    {
        tracing::info!("Using GCP Secret Manager as secrets backend");
        Ok(Box::new(
            GcpSecretManagerClient::builder(&_config.gcp_secret_manager.project_id)
                .service_account_key(_config.gcp_secret_manager.service_account_key.clone())
                .service_account_key_path(
                    _config
                        .gcp_secret_manager
                        .service_account_key_path
                        .as_deref(),
                )
                .endpoint(_config.gcp_secret_manager.endpoint.as_deref())
                .allow_anonymous_credentials(_config.gcp_secret_manager.allow_anonymous_credentials)
                .secrets_cache_ttl(Duration::from_secs(
                    _config.server.cert.signing_key_cache_ttl,
                ))
                .build()
                .await?,
        ))
    }

    #[cfg(all(feature = "azure", not(feature = "vault"), not(feature = "gcp")))]
    {
        tracing::info!("Using Azure Key Vault as secrets backend");
        let vault_url = _config.azure_keyvault.vault_url.clone().ok_or_else(|| {
            color_eyre::eyre::eyre!("Azure Key Vault configuration error: azure_keyvault.vault_url is required when azure is enabled")
        })?;
        Ok(Box::new(
            AzureKeyVaultClient::builder(vault_url)
                .service_principal(
                    _config.azure_keyvault.tenant_id.as_deref(),
                    _config.azure_keyvault.client_id.as_deref(),
                    _config.azure_keyvault.client_secret.clone(),
                )
                .secrets_cache_ttl(Duration::from_secs(
                    _config.server.cert.signing_key_cache_ttl,
                ))
                .build()?,
        ))
    }

    #[cfg(all(
        feature = "aws",
        not(feature = "vault"),
        not(feature = "gcp"),
        not(feature = "azure")
    ))]
    {
        tracing::info!("Using AWS Secrets Manager as cryptographic-material backend");
        let aws_config = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new(_config.aws.region.clone()))
            .load()
            .await;
        Ok(Box::new(
            AwsSecretsManager::new(
                &aws_config,
                Duration::from_secs(_config.server.cert.signing_key_cache_ttl),
            )
            .await?,
        ))
    }

    #[cfg(not(any(feature = "vault", feature = "gcp", feature = "azure", feature = "aws")))]
    {
        tracing::info!("Using in-memory cryptographic-material backend");
        Ok(Box::new(MemoryStorage::default()))
    }
}

#[cfg(feature = "acme")]
async fn build_dns_challenge_handler(
    provider: ResolvedDnsProvider<'_>,
    config: &AppConfig,
    cert_domains: &[&str],
) -> EyeResult<Dns01Handler> {
    let handler = match provider {
        #[cfg(feature = "aws")]
        ResolvedDnsProvider::Route53 => {
            let aws_config = aws_config::defaults(BehaviorVersion::latest())
                .region(Region::new(config.aws.region.clone()))
                .load()
                .await;
            Dns01Handler::new(AwsRoute53DnsProvider::new(&aws_config))
        }
        #[cfg(not(feature = "aws"))]
        ResolvedDnsProvider::Route53 => {
            return Err(color_eyre::eyre::eyre!(
                "Route53 DNS provider requested, but 'aws' feature is disabled at compile time."
            ));
        }
        ResolvedDnsProvider::Cloudflare(cfg) => {
            Dns01Handler::new(CloudflareDnsProvider::new(cfg.api_token.clone()))
        }
        #[cfg(feature = "gcp")]
        ResolvedDnsProvider::Gcloud(cfg) => {
            let provider = GoogleCloudDnsProvider::new(&cfg.project_id)?;
            Dns01Handler::new(provider)
        }
        #[cfg(not(feature = "gcp"))]
        ResolvedDnsProvider::Gcloud(_) => {
            return Err(color_eyre::eyre::eyre!(
                "Google Cloud DNS provider requested, but 'gcp' feature is disabled at compile time."
            ));
        }
        #[cfg(feature = "azure")]
        ResolvedDnsProvider::Azure(cfg) => {
            let provider = AzureDnsProvider::new(&cfg.subscription_id, &cfg.resource_group)
                .wrap_err("Invalid Azure DNS credential configuration")?;
            Dns01Handler::new(provider)
        }
        #[cfg(not(feature = "azure"))]
        ResolvedDnsProvider::Azure(_) => {
            return Err(color_eyre::eyre::eyre!(
                "Azure DNS provider requested, but 'azure' feature is disabled at compile time."
            ));
        }
        ResolvedDnsProvider::Acmedns(cfg) => {
            let accounts = cfg
                .accounts
                .iter()
                .map(|(domain, account)| (domain.clone(), acme_dns_credentials(account)))
                .collect();
            let provider = AcmeDnsProvider::new(
                &cfg.server_url,
                cfg.default_account().as_ref().map(acme_dns_credentials),
                accounts,
            )?;
            provider.check_order_domains(cert_domains)?;
            Dns01Handler::new(provider)
        }
        ResolvedDnsProvider::Pebble => {
            let dns_url = config
                .server
                .cert
                .dns_challenge_server_url
                .as_deref()
                .unwrap_or("http://challtestsrv:8055");
            Dns01Handler::new(PebbleDnsProvider::new(dns_url))
        }
    };
    Ok(handler)
}

#[cfg(all(test, feature = "acme"))]
mod tests {
    use super::*;
    use crate::cert_manager::challenge::Dns01Handler;
    #[cfg(feature = "gcp")]
    use crate::config::GcloudDnsConfig;
    use crate::config::{
        AcmeDnsConfig, AzureDnsConfig, CloudflareDnsConfig, DnsProviderKind, ENV_PRODUCTION,
    };

    fn build_dns_challenge_handler(
        provider: DnsProviderKind,
        config: &mut AppConfig,
        cert_domains: &[&str],
    ) -> EyeResult<Dns01Handler> {
        config.server.cert.dns.provider = Some(provider);
        let resolved = config.server.cert.dns.resolve(ENV_PRODUCTION)?;
        tokio::runtime::Runtime::new()
            .expect("failed to build test runtime")
            .block_on(super::build_dns_challenge_handler(
                resolved,
                config,
                cert_domains,
            ))
    }

    #[test]
    fn builds_handler_for_each_configured_provider() {
        let mut config = AppConfig::load_from_overrides(&[]).expect("Failed to load config");
        let domain = config.server.domain.clone();
        let domains = [domain.as_str()];

        #[cfg(feature = "aws")]
        assert!(
            build_dns_challenge_handler(DnsProviderKind::Route53, &mut config, &domains).is_ok()
        );
        assert!(
            build_dns_challenge_handler(DnsProviderKind::Pebble, &mut config, &domains).is_ok()
        );

        config.server.cert.dns.cloudflare = Some(CloudflareDnsConfig {
            api_token: "token".into(),
        });
        assert!(
            build_dns_challenge_handler(DnsProviderKind::Cloudflare, &mut config, &domains).is_ok()
        );

        config.server.cert.dns.azure = Some(AzureDnsConfig {
            subscription_id: "sub".into(),
            resource_group: "rg".into(),
        });
        assert!(build_dns_challenge_handler(DnsProviderKind::Azure, &mut config, &domains).is_ok());

        config.server.cert.dns.acmedns = Some(AcmeDnsConfig {
            server_url: "https://auth.example.org".into(),
            username: Some("user".into()),
            password: Some("password".into()),
            subdomain: Some("subdomain".into()),
            accounts: Default::default(),
        });
        assert!(
            build_dns_challenge_handler(DnsProviderKind::Acmedns, &mut config, &domains).is_ok()
        );

        #[cfg(feature = "gcp")]
        {
            config.server.cert.dns.gcloud = Some(GcloudDnsConfig {
                project_id: "test-project".into(),
            });
            assert!(
                build_dns_challenge_handler(DnsProviderKind::Gcloud, &mut config, &domains).is_ok()
            );
        }
    }
}

#[cfg(test)]
mod general_tests {
    use super::*;
    use crate::domain::models::hosted_issuer::{
        HostedIssuer, HostedIssuerError, HostedIssuerKey, HostedIssuerKeyEntry,
    };
    use crate::domain::ports::HostedIssuerStore;
    use crate::{
        domain::models::credential::{AggregationId, Credential, CredentialError},
        test_utils::test_app_state,
    };

    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Static certificate modes require the configured status-signing EKU.
    #[cfg(not(feature = "acme"))]
    fn status_signing_certified_key() -> rcgen::CertifiedKey<rcgen::KeyPair> {
        status_signing_certified_key_from(time::OffsetDateTime::UNIX_EPOCH)
    }

    #[cfg(not(feature = "acme"))]
    fn status_signing_certified_key_from(
        not_before: time::OffsetDateTime,
    ) -> rcgen::CertifiedKey<rcgen::KeyPair> {
        let signing_key = rcgen::KeyPair::generate().expect("generate test key");
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("certificate parameters");
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::Other(vec![
            1, 3, 6, 1, 5, 5, 7, 3, 45,
        ])];
        params.not_before = not_before;
        let cert = params
            .self_signed(&signing_key)
            .expect("generate test cert");
        rcgen::CertifiedKey { cert, signing_key }
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn signing_rotation_activates_future_chain_without_another_write() {
        use crate::domain::ports::CertificateProvider;

        let _metrics_guard = crate::utils::metrics::metrics_test_lock_async().await;
        let dir = tempfile::tempdir().expect("signing mount");
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let cert_path = cert_path.to_str().expect("certificate path");
        let key_path = key_path.to_str().expect("key path");
        let config = AppConfig::load_from_overrides(&[
            ("APP_SERVER__CERT__STORE__CERTIFICATE_PATH", cert_path),
            ("APP_SERVER__CERT__STORE__SIGNING_KEY_PATH", key_path),
            ("APP_WATCHER__POLL_INTERVAL_SECS", "1"),
        ])
        .expect("file signer config");
        let initial = status_signing_certified_key();
        tokio::fs::write(cert_path, initial.cert.pem())
            .await
            .expect("mount initial chain");
        tokio::fs::write(key_path, initial.signing_key.serialize_pem())
            .await
            .expect("mount initial key");
        let provider = ReloadingCertificateProvider::from_files(
            cert_path.into(),
            key_path.into(),
            &config.server.cert.eku,
        )
        .await
        .expect("load initial signer");
        let initial_material = provider.signing_material().await.expect("initial material");
        spawn_cert_rotation(config, provider.clone());
        let active = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let material = provider.signing_material().await.expect("active material");
                if !Arc::ptr_eq(&initial_material, &material) {
                    break material;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("watcher reconciles initial files");

        let replacement = status_signing_certified_key_from(
            time::OffsetDateTime::now_utc() + time::Duration::seconds(4),
        );
        let key = replacement.signing_key.serialize_pem();
        let expected = crate::utils::crypto::SigningKey::from_pem(&key).expect("replacement key");
        tokio::fs::write(cert_path, replacement.cert.pem())
            .await
            .expect("mount future chain");
        tokio::fs::write(key_path, key)
            .await
            .expect("mount matching key");

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(Arc::ptr_eq(
            &active,
            &provider
                .signing_material()
                .await
                .expect("retain previous signer")
        ));
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let material = provider.signing_material().await.expect("signing material");
                if material.signing_key.public_key_bytes() == expected.public_key_bytes() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("future replacement activates without another mount update");
    }

    #[test]
    fn admin_auth_settings_require_a_distinct_audience_and_production_configuration() {
        let production = crate::config::TelemetryEnvironment::Production;
        assert!(validate_admin_auth_settings(production, &[], &[], false).is_ok());
        assert!(validate_admin_auth_settings(production, &[], &[], true).is_err());
        assert!(
            validate_admin_auth_settings(production, &["shared".into()], &["shared".into()], true,)
                .is_err()
        );
        assert!(
            validate_admin_auth_settings(
                production,
                &["admin".into()],
                &["management".into()],
                true,
            )
            .is_ok()
        );
    }

    #[derive(Debug)]
    struct UnavailableCredentials;

    fn unavailable<T>() -> Result<T, CredentialError> {
        Err(CredentialError::Backend(
            "credential store unavailable".into(),
        ))
    }

    #[async_trait::async_trait]
    impl CredentialRepo for UnavailableCredentials {
        async fn find(&self, _: &str) -> Result<Option<Credential>, CredentialError> {
            unavailable()
        }

        async fn find_by_kid(&self, _: &str) -> Result<Option<Credential>, CredentialError> {
            unavailable()
        }

        async fn insert(
            &self,
            _: Credential,
            _: AggregationId,
        ) -> Result<AggregationId, CredentialError> {
            unavailable()
        }

        async fn find_aggregation_id(
            &self,
            _: &str,
        ) -> Result<Option<AggregationId>, CredentialError> {
            unavailable()
        }

        async fn find_stored_aggregation_id(
            &self,
            _: &str,
        ) -> Result<Option<Option<AggregationId>>, CredentialError> {
            unavailable()
        }

        async fn assign_aggregation_id(
            &self,
            _: &str,
            _: AggregationId,
        ) -> Result<(), CredentialError> {
            unavailable()
        }

        async fn find_issuer_by_aggregation_id(
            &self,
            _: AggregationId,
        ) -> Result<Option<Issuer>, CredentialError> {
            unavailable()
        }

        async fn record_registry_aggregation_ids(
            &self,
            _: &[(String, AggregationId)],
        ) -> Result<(), CredentialError> {
            unavailable()
        }
    }

    #[tokio::test]
    async fn unchanged_registry_mappings_do_not_require_the_database() {
        let registry = crate::server::auth::issuer_registry::IssuerRegistry::from_yaml(
            include_str!("../docs/schemas/issuers.v1.example.yaml"),
        )
        .unwrap();
        let mut state = test_app_state(None).await;
        let service = &state.service;
        state.service = Arc::new(Service::from_arcs(
            service.status_list_repo.clone(),
            Arc::new(UnavailableCredentials),
            service.status_list_cache.clone(),
            service.snapshot_repo.clone(),
            service.cert_provider.clone(),
        ));

        assert!(
            validate_registry_aggregation_ids(&state.service, &registry, &registry)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn existing_issuer_cannot_change_aggregation_id_in_registry() {
        use crate::test_utils::{register_issuer, test_app_state};
        let state = test_app_state(None).await;
        let existing = register_issuer(&state.service, "issuer1").await;
        let different = crate::domain::models::credential::AggregationId::generate();
        assert_ne!(existing, different);
        let registry = serde_saphyr::to_string(&serde_json::json!({
            "version": 1,
            "issuers": [{
                "id": "issuer1",
                "aggregation_id": different.0,
                "keys": [{
                    "kid": "058ikiXBnjVCnxgY5bOcUVun3CLKhnwXE_MlmaT0G50",
                    "alg": "ES256",
                    "jwk": {
                        "kty": "EC", "crv": "P-256",
                        "x": "chypcSL_5pNDkx4dzv1dppYLpI_bYISWR_aw4JARneY",
                        "y": "YwrO4sum6xF2PMUqSshAKVzLPJ-Ul87HgD7NGTo-oMA"
                    }
                }]
            }],
            "admins": []
        }))
        .unwrap();
        let candidate =
            crate::server::auth::issuer_registry::IssuerRegistry::from_yaml(&registry).unwrap();
        assert!(
            validate_registry_aggregation_ids(
                &state.service,
                &crate::server::auth::issuer_registry::RegistryHandle::empty().snapshot(),
                &candidate,
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn reload_keeps_existing_mapping_when_stored_id_disagrees() {
        use crate::test_utils::{register_issuer, test_app_state};
        let state = test_app_state(None).await;
        let existing = register_issuer(&state.service, "issuer1").await;
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("issuers.yaml");
        let registry_yaml = |aggregation_id| {
            serde_saphyr::to_string(&serde_json::json!({
                "version": 1,
                "issuers": [{
                    "id": "issuer1",
                    "aggregation_id": aggregation_id,
                    "keys": [{
                        "kid": "058ikiXBnjVCnxgY5bOcUVun3CLKhnwXE_MlmaT0G50",
                        "alg": "ES256",
                        "jwk": {
                            "kty": "EC", "crv": "P-256",
                            "x": "chypcSL_5pNDkx4dzv1dppYLpI_bYISWR_aw4JARneY",
                            "y": "YwrO4sum6xF2PMUqSshAKVzLPJ-Ul87HgD7NGTo-oMA"
                        }
                    }]
                }],
                "admins": []
            }))
            .unwrap()
        };
        std::fs::write(&file, registry_yaml(existing.0)).unwrap();
        let registry =
            Arc::new(crate::server::auth::issuer_registry::RegistryHandle::load(&file).unwrap());
        spawn_issuer_registry_watcher(
            registry.clone(),
            state.service,
            None,
            None,
            file.clone(),
            Duration::from_secs(1),
            RegistryWatcherAuthValidation {
                environment: crate::config::TelemetryEnvironment::Development,
                admin_audiences: Vec::new(),
                management_audiences: Vec::new(),
            },
        );
        std::fs::write(&file, registry_yaml(uuid::Uuid::new_v4())).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while registry.reload_failure_count() == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("changed aggregation ID was not rejected");
        assert_eq!(
            registry.snapshot().issuer_aggregation_id("issuer1"),
            Some(existing)
        );
    }

    #[test]
    fn aggregation_uri_is_withheld_for_a_reason() {
        let config = AppConfig::load_from_overrides(&[(
            "server.aggregation_uri",
            "https://statuslist.example.com/api/v1/aggregation",
        )])
        .unwrap();
        assert!(advertised_aggregation_uri(&config, None).unwrap().is_some());
        assert_eq!(
            advertised_aggregation_uri(&config, Some("the list quota is not enforced")).unwrap(),
            None
        );
    }

    struct Startable {
        overrides: Vec<(&'static str, String)>,
        #[cfg(feature = "vault")]
        _vault: wiremock::MockServer,
    }

    impl Startable {
        async fn new() -> Self {
            #[cfg(feature = "vault")]
            let vault = {
                let server = wiremock::MockServer::start().await;
                wiremock::Mock::given(wiremock::matchers::method("POST"))
                    .and(wiremock::matchers::path("/v1/auth/approle/login"))
                    .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                        serde_json::json!({
                            "auth": {
                                "client_token": "s.mock-token",
                                "lease_duration": 3600,
                                "renewable": true
                            }
                        }),
                    ))
                    .mount(&server)
                    .await;
                server
            };
            #[cfg(not(feature = "acme"))]
            let certified_key = status_signing_certified_key();

            Self {
                overrides: Vec::from([
                    #[cfg(not(feature = "acme"))]
                    (
                        "APP_SERVER__CERT__STORE__CERTIFICATE",
                        certified_key.cert.pem(),
                    ),
                    #[cfg(not(feature = "acme"))]
                    (
                        "APP_SERVER__CERT__STORE__SIGNING_KEY",
                        certified_key.signing_key.serialize_pem(),
                    ),
                    #[cfg(feature = "vault")]
                    ("APP_VAULT__ADDR", vault.uri()),
                    #[cfg(feature = "vault")]
                    ("APP_VAULT__ROLE_ID", "test-role".to_string()),
                    #[cfg(feature = "vault")]
                    ("APP_VAULT__SECRET_ID", "test-secret".to_string()),
                    #[cfg(feature = "gcp")]
                    (
                        "APP_GCP_SECRET_MANAGER__PROJECT_ID",
                        "test-project".to_string(),
                    ),
                    #[cfg(feature = "azure")]
                    (
                        "APP_AZURE_KEYVAULT__VAULT_URL",
                        "https://test.vault.azure.net/".to_string(),
                    ),
                ]),
                #[cfg(feature = "vault")]
                _vault: vault,
            }
        }

        fn config(&self, overrides: &[(&str, &str)]) -> AppConfig {
            let overrides: Vec<_> = self
                .overrides
                .iter()
                .map(|(key, value)| (*key, value.as_str()))
                .chain(overrides.iter().copied())
                .collect();
            AppConfig::load_from_overrides(&overrides).expect("Failed to load config")
        }
    }

    #[tokio::test]
    async fn build_state_succeeds_under_default_config() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let startable = Startable::new().await;
        let config = startable.config(&[
            ("APP_DATABASE__BACKEND", "memory"),
            ("APP_DATABASE__URL", "memory:"),
        ]);

        if let Err(ref e) = build_state(&config).await {
            panic!("build_state failed under default configuration: {e:?}");
        }
    }

    #[cfg(feature = "sqlite")]
    mod list_quota_cli_tests {
        use super::*;
        use crate::outbound::sql::{status_list_id_registry, status_lists};
        use crate::test_utils::{publish_list, register_issuer};
        use axum::{
            extract::{Path, Query, State},
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
        };
        use sea_orm::{ConnectionTrait, EntityTrait};

        fn database_file() -> (std::path::PathBuf, String) {
            let dir = std::env::temp_dir().join(format!("status-list-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            let url = format!("sqlite://{}?mode=rwc", dir.join("status-list.db").display());
            (dir, url)
        }

        async fn direct_get_status(state: &crate::server::AppState, list_id: &str) -> StatusCode {
            let result = crate::server::handlers::get_status_list(
                State(state.clone()),
                Path(list_id.to_string()),
                Ok(Query(crate::server::handlers::StatusListQuery {
                    time: None,
                })),
                HeaderMap::new(),
            )
            .await;
            match result {
                Ok(response) => response.into_response().status(),
                Err(error) => error.into_response().status(),
            }
        }

        fn install_test_signer(state: &mut crate::server::AppState) {
            let test_signer = Arc::new(crate::test_utils::TestCertProvider {
                key_pem: include_str!("../test_data/ec-private.pem").to_string(),
                cert_chain: Some(vec!["ZHVtbXlfY2VydA==".into()]),
            });
            state.service = Arc::new(crate::domain::service::Service::from_arcs(
                Arc::clone(&state.service.status_list_repo),
                Arc::clone(&state.service.credential_repo),
                Arc::clone(&state.service.status_list_cache),
                state.service.snapshot_repo.clone(),
                test_signer,
            ));
        }

        #[tokio::test]
        async fn list_quota_delete_checks_confirmation_retention_and_configured_window() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let startable = Startable::new().await;
            let (dir, database) = database_file();
            let snapshot_retention_secs = 180 * 24 * 60 * 60;
            let config = startable.config(&[
                ("APP_DATABASE__BACKEND", "sqlite"),
                ("APP_DATABASE__URL", &database),
                (
                    "APP_STATUS_LIST__SNAPSHOT_RETENTION_SECS",
                    &snapshot_retention_secs.to_string(),
                ),
                ("APP_CACHE__BACKEND", "memory"),
                ("APP_CACHE__TTL", "300"),
            ]);
            let mut state = build_state(&config).await.expect("start with SQLite");
            install_test_signer(&mut state);
            register_issuer(&state.service, "issuer").await;
            let list_id = uuid::Uuid::new_v4().to_string();
            publish_list(&state.service, "issuer", &list_id).await;

            let missing_confirmation =
                run_list_quota_command(&config, "delete", std::slice::from_ref(&list_id), false)
                    .await
                    .unwrap_err();
            assert!(
                missing_confirmation
                    .to_string()
                    .contains("--confirm-no-live-tokens")
            );
            assert!(
                missing_confirmation
                    .to_string()
                    .contains("issuer checked that no live token points")
            );
            let confirmation_on_retire =
                run_list_quota_command(&config, "retire", std::slice::from_ref(&list_id), true)
                    .await
                    .unwrap_err();
            assert!(confirmation_on_retire.to_string().contains("usage:"));

            run_list_quota_command(&config, "retire", std::slice::from_ref(&list_id), false)
                .await
                .expect("retire list");

            let recently_retired_at =
                time::OffsetDateTime::now_utc().unix_timestamp() - 100 * 24 * 60 * 60;
            let db = connect_database_pool(&config).await.unwrap();
            db.execute_unprepared(&format!(
                "UPDATE status_lists SET retired_at = {recently_retired_at} WHERE list_id = '{list_id}'"
            ))
            .await
            .unwrap();
            drop(db);

            let too_early =
                run_list_quota_command(&config, "delete", std::slice::from_ref(&list_id), true)
                    .await
                    .unwrap_err()
                    .to_string();
            assert!(
                too_early.contains("deletion is allowed after"),
                "{too_early}"
            );
            assert!(
                too_early.contains('T'),
                "timestamps should be RFC 3339: {too_early}"
            );
            assert!(
                too_early.contains('Z'),
                "timestamps should use UTC RFC 3339: {too_early}"
            );

            let db = connect_database_pool(&config).await.unwrap();
            let eligible_retired_at = time::OffsetDateTime::now_utc().unix_timestamp()
                - snapshot_retention_secs as i64
                - 1;
            db.execute_unprepared(&format!(
                "UPDATE status_lists SET retired_at = {eligible_retired_at} WHERE list_id = '{list_id}'"
            ))
            .await
            .unwrap();
            // Warm the cache only after backdating: in production a cached retired_at is never
            // later than the stored one, because re-retiring only moves it forward.
            state
                .service
                .status_list_cache()
                .invalidate(&list_id)
                .await
                .expect("clear earlier cache entry");
            assert_eq!(
                direct_get_status(&state, &list_id).await,
                StatusCode::OK,
                "warm the cache with the retired record"
            );
            let output =
                run_list_quota_command(&config, "delete", std::slice::from_ref(&list_id), true)
                    .await
                    .expect("delete after configured retention");
            assert!(output.contains(&list_id));
            assert!(
                status_lists::Entity::find_by_id(&list_id)
                    .one(&db)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                status_list_id_registry::Entity::find_by_id(&list_id)
                    .one(&db)
                    .await
                    .unwrap()
                    .unwrap()
                    .deleted_at
                    .is_some()
            );
            assert_eq!(
                direct_get_status(&state, &list_id).await,
                StatusCode::NOT_FOUND,
                "a warm per-process cache must not serve a list after deletion"
            );
            drop(db);
            let _ = std::fs::remove_dir_all(dir);
        }

        #[cfg(feature = "redis-tests")]
        #[tokio::test]
        async fn list_quota_delete_returns_not_found_through_shared_redis_cache() {
            use testcontainers_modules::testcontainers::{
                GenericImage,
                core::{IntoContainerPort, WaitFor},
                runners::AsyncRunner,
            };

            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let redis = GenericImage::new("redis", "8.10-alpine")
                .with_exposed_port(6379.tcp())
                .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
                .start()
                .await
                .expect("start test Redis");
            let redis_host = redis
                .get_host()
                .await
                .expect("resolve test Redis host")
                .to_string();
            let redis_port = redis
                .get_host_port_ipv4(6379)
                .await
                .expect("resolve test Redis port")
                .to_string();

            let startable = Startable::new().await;
            let (dir, database) = database_file();
            let retention = 180 * 24 * 60 * 60;
            let prefix = format!("status-list-server:delete-test:{}:", uuid::Uuid::new_v4());
            let config = startable.config(&[
                ("APP_DATABASE__BACKEND", "sqlite"),
                ("APP_DATABASE__URL", &database),
                ("APP_CACHE__BACKEND", "redis"),
                ("APP_CACHE__HOST", &redis_host),
                ("APP_CACHE__PORT", &redis_port),
                ("APP_CACHE__KEY_PREFIX", &prefix),
                ("APP_CACHE__TTL", "300"),
                (
                    "APP_STATUS_LIST__SNAPSHOT_RETENTION_SECS",
                    &retention.to_string(),
                ),
            ]);
            let mut state_a = build_state(&config)
                .await
                .expect("start first server state");
            install_test_signer(&mut state_a);
            register_issuer(&state_a.service, "issuer").await;
            let list_id = uuid::Uuid::new_v4().to_string();
            publish_list(&state_a.service, "issuer", &list_id).await;

            let mut state_b = build_state(&config)
                .await
                .expect("start second server state");
            install_test_signer(&mut state_b);

            run_list_quota_command(&config, "retire", std::slice::from_ref(&list_id), false)
                .await
                .expect("retire list");
            let eligible_retired_at =
                time::OffsetDateTime::now_utc().unix_timestamp() - retention as i64 - 1;
            let db = connect_database_pool(&config)
                .await
                .expect("connect to SQLite");
            db.execute_unprepared(&format!(
                "UPDATE status_lists SET retired_at = {eligible_retired_at} WHERE list_id = '{list_id}'"
            ))
            .await
            .expect("make list eligible for deletion");
            // Warm Redis only after backdating: in production a cached retired_at is never later
            // than the stored one, because re-retiring only moves it forward.
            state_a
                .service
                .status_list_cache()
                .invalidate(&list_id)
                .await
                .expect("clear earlier shared Redis entry");
            assert_eq!(
                direct_get_status(&state_a, &list_id).await,
                StatusCode::OK,
                "warm Redis with the retired record"
            );
            assert_eq!(
                direct_get_status(&state_b, &list_id).await,
                StatusCode::OK,
                "read the retired record through the shared Redis cache"
            );
            run_list_quota_command(&config, "delete", std::slice::from_ref(&list_id), true)
                .await
                .expect("delete retired list");

            assert_eq!(
                direct_get_status(&state_b, &list_id).await,
                StatusCode::NOT_FOUND,
                "a Redis hit from another server state must not serve a deleted list"
            );
            drop(db);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[cfg(feature = "sqlite")]
    mod aggregation_withheld {
        use super::*;
        use crate::server::handlers::status_list::utils::token::issuer_aggregation_uri;
        use crate::test_utils::{publish_list, publish_list_under_quota, register_issuer};

        const AGGREGATION_URI: &str = "https://statuslist.example.com/api/v1/aggregation";

        fn database_file() -> (std::path::PathBuf, String) {
            let dir = std::env::temp_dir().join(format!("status-list-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            let url = format!("sqlite://{}?mode=rwc", dir.join("status-list.db").display());
            (dir, url)
        }

        fn registry_yaml(aggregation_id: uuid::Uuid) -> String {
            serde_saphyr::to_string(&serde_json::json!({
                "version": 1,
                "issuers": [{
                    "id": "issuer-restart",
                    "aggregation_id": aggregation_id,
                    "keys": [{
                        "kid": "058ikiXBnjVCnxgY5bOcUVun3CLKhnwXE_MlmaT0G50",
                        "alg": "ES256",
                        "jwk": {
                            "kty": "EC", "crv": "P-256",
                            "x": "chypcSL_5pNDkx4dzv1dppYLpI_bYISWR_aw4JARneY",
                            "y": "YwrO4sum6xF2PMUqSshAKVzLPJ-Ul87HgD7NGTo-oMA"
                        }
                    }]
                }],
                "admins": []
            }))
            .expect("serialize registry")
        }

        #[tokio::test]
        async fn list_quota_retire_reports_each_changed_list() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let startable = Startable::new().await;
            let (dir, database) = database_file();
            let config = startable.config(&[
                ("APP_DATABASE__BACKEND", "sqlite"),
                ("APP_DATABASE__URL", &database),
            ]);
            let state = build_state(&config).await.expect("first start");
            register_issuer(&state.service, "issuer").await;
            let list_ids = [
                uuid::Uuid::new_v4().to_string(),
                uuid::Uuid::new_v4().to_string(),
            ];
            for list_id in &list_ids {
                publish_list(&state.service, "issuer", list_id).await;
            }

            let output = run_list_quota_command(&config, "retire", &list_ids, false)
                .await
                .expect("retire lists");
            for list_id in &list_ids {
                assert!(output.contains(list_id));
            }
            assert!(output.contains("issuer"));
            assert!(output.contains("0 active"));
            let _ = std::fs::remove_dir_all(dir);
        }

        #[tokio::test]
        async fn registry_aggregation_mapping_is_immutable_after_restart() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let startable = Startable::new().await;
            let (dir, database) = database_file();
            let registry_path = dir.join("issuers.yaml");
            let original = uuid::Uuid::new_v4();
            std::fs::write(&registry_path, registry_yaml(original)).unwrap();
            let overrides = [
                ("APP_DATABASE__BACKEND", "sqlite"),
                ("APP_DATABASE__URL", database.as_str()),
                (
                    "APP_MANAGEMENT_AUTH__ISSUERS_FILE",
                    registry_path.to_str().unwrap(),
                ),
            ];
            build_state(&startable.config(&overrides))
                .await
                .expect("first start accepts and persists the registry mapping");

            std::fs::write(&registry_path, registry_yaml(uuid::Uuid::new_v4())).unwrap();
            let error = build_state(&startable.config(&overrides))
                .await
                .expect_err("restart must reject a changed aggregation ID");
            assert!(
                error.to_string().contains("persisted issuer mapping"),
                "unexpected restart error: {error:?}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }

        #[tokio::test]
        async fn private_profile_rejects_a_static_key_revoked_before_registry_restore() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let startable = Startable::new().await;
            let (dir, database) = database_file();
            let registry_path = dir.join("issuers.yaml");
            let active_registry = registry_yaml(uuid::Uuid::new_v4());
            std::fs::write(&registry_path, &active_registry).unwrap();
            let overrides = [
                ("APP_DATABASE__BACKEND", "sqlite"),
                ("APP_DATABASE__URL", database.as_str()),
                (
                    "APP_MANAGEMENT_AUTH__ISSUERS_FILE",
                    registry_path.to_str().unwrap(),
                ),
                ("APP_SERVER__PROFILE", "private"),
            ];

            build_state(&startable.config(&overrides))
                .await
                .expect("private profile accepts the initial active registry");

            let mut revoked_registry: serde_json::Value =
                serde_saphyr::from_str(&active_registry).unwrap();
            let key = revoked_registry["issuers"][0]["keys"][0].take();
            revoked_registry["issuers"][0]["keys"] = serde_json::json!([{
                "kid": "another-active-key",
                "alg": "ES256",
                "jwk": {
                    "kty": "EC", "crv": "P-256",
                    "x": "qaCUinBNo9IgFyzWGAu6KfXt3F7eO96BcnzXj5CzedY",
                    "y": "BWYxfxFdS_axRuHChV_3uQ1DQFccSMXFqNrBqdBobks"
                }
            }]);
            revoked_registry["revoked_keys"] = serde_json::json!([key]);
            std::fs::write(
                &registry_path,
                serde_saphyr::to_string(&revoked_registry).unwrap(),
            )
            .unwrap();
            build_state(&startable.config(&overrides))
                .await
                .expect("revocation is persisted by the private profile");

            std::fs::write(&registry_path, &active_registry).unwrap();
            let error = build_state(&startable.config(&overrides))
                .await
                .expect_err("restarting with the old active registry must reject the revoked key");
            assert!(
                error.to_string().contains("previously revoked"),
                "unexpected restart error: {error:?}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }

        #[tokio::test]
        async fn live_reload_rejects_restored_static_key_after_revocation() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let startable = Startable::new().await;
            let (dir, database) = database_file();
            let registry_path = dir.join("issuers.yaml");
            let active_registry = registry_yaml(uuid::Uuid::new_v4());
            std::fs::write(&registry_path, &active_registry).unwrap();
            let overrides = [
                ("APP_DATABASE__BACKEND", "sqlite"),
                ("APP_DATABASE__URL", database.as_str()),
                ("APP_SERVER__PROFILE", "private"),
            ];
            let state = build_state(&startable.config(&overrides)).await.unwrap();
            let registry = Arc::new(
                crate::server::auth::issuer_registry::RegistryHandle::load(&registry_path).unwrap(),
            );
            let connection = sea_orm::Database::connect(&database).await.unwrap();
            let revocation_store: Arc<dyn crate::domain::ports::HostedIssuerStore> = Arc::new(
                crate::outbound::sql::SqlHostedIssuerStore::new(Arc::new(connection)),
            );
            spawn_issuer_registry_watcher(
                registry.clone(),
                state.service,
                None,
                Some(revocation_store),
                registry_path.clone(),
                Duration::from_secs(1),
                RegistryWatcherAuthValidation {
                    environment: crate::config::TelemetryEnvironment::Development,
                    admin_audiences: Vec::new(),
                    management_audiences: Vec::new(),
                },
            );

            let mut revoked_registry: serde_json::Value =
                serde_saphyr::from_str(&active_registry).unwrap();
            let key = revoked_registry["issuers"][0]["keys"][0].take();
            revoked_registry["issuers"][0]["keys"] = serde_json::json!([{
                "kid": "another-active-key",
                "alg": "ES256",
                "jwk": {
                    "kty": "EC", "crv": "P-256",
                    "x": "qaCUinBNo9IgFyzWGAu6KfXt3F7eO96BcnzXj5CzedY",
                    "y": "BWYxfxFdS_axRuHChV_3uQ1DQFccSMXFqNrBqdBobks"
                }
            }]);
            revoked_registry["revoked_keys"] = serde_json::json!([key]);
            std::fs::write(
                &registry_path,
                serde_saphyr::to_string(&revoked_registry).unwrap(),
            )
            .unwrap();
            tokio::time::timeout(Duration::from_secs(8), async {
                while !registry
                    .snapshot()
                    .has_revoked_kid("058ikiXBnjVCnxgY5bOcUVun3CLKhnwXE_MlmaT0G50")
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("live reload did not accept the revocation");

            let failures = registry.reload_failure_count();
            std::fs::write(&registry_path, active_registry).unwrap();
            tokio::time::timeout(Duration::from_secs(8), async {
                while registry.reload_failure_count() == failures {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("live reload did not reject the restored key");
            assert!(
                registry
                    .snapshot()
                    .has_revoked_kid("058ikiXBnjVCnxgY5bOcUVun3CLKhnwXE_MlmaT0G50")
            );
            let _ = std::fs::remove_dir_all(dir);
        }

        #[tokio::test]
        async fn rejected_registry_does_not_record_static_revocations() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let startable = Startable::new().await;
            let (dir, database) = database_file();
            let registry_path = dir.join("issuers.yaml");
            let original = uuid::Uuid::new_v4();
            let active_registry = registry_yaml(original);
            std::fs::write(&registry_path, &active_registry).unwrap();
            let overrides = [
                ("APP_DATABASE__BACKEND", "sqlite"),
                ("APP_DATABASE__URL", database.as_str()),
                (
                    "APP_MANAGEMENT_AUTH__ISSUERS_FILE",
                    registry_path.to_str().unwrap(),
                ),
                ("APP_SERVER__PROFILE", "private"),
            ];
            build_state(&startable.config(&overrides)).await.unwrap();

            let mut invalid: serde_json::Value = serde_saphyr::from_str(&active_registry).unwrap();
            let revoked = invalid["issuers"][0]["keys"][0].take();
            invalid["issuers"][0]["keys"] = serde_json::json!([]);
            invalid["issuers"][0]["aggregation_id"] = serde_json::json!(uuid::Uuid::new_v4());
            invalid["revoked_keys"] = serde_json::json!([revoked]);
            std::fs::write(&registry_path, serde_saphyr::to_string(&invalid).unwrap()).unwrap();
            assert!(build_state(&startable.config(&overrides)).await.is_err());

            use sea_orm::EntityTrait;
            let connection = sea_orm::Database::connect(&database).await.unwrap();
            let rows = crate::outbound::sql::static_key_revocations::Entity::find()
                .all(&connection)
                .await
                .unwrap();
            assert!(
                rows.is_empty(),
                "rejected registry must not leave tombstones"
            );
            let _ = std::fs::remove_dir_all(dir);
        }

        /// In transition publishes past the cap are accepted, so an issuer's
        /// aggregation can outgrow one page.
        #[tokio::test]
        async fn in_quota_transition_with_an_issuer_over_the_cap() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let startable = Startable::new().await;
            let (dir, database) = database_file();
            let deployment = [
                ("APP_DATABASE__BACKEND", "sqlite"),
                ("APP_DATABASE__URL", database.as_str()),
                ("APP_SERVER__AGGREGATION_URI", AGGREGATION_URI),
                ("APP_LIMITS__MAX_LISTS_PER_ISSUER", "2"),
            ];
            let config = startable.config(&deployment);
            let fresh = build_state(&config).await.expect("first start");
            assert!(fresh.aggregation_uri.is_some());

            run_list_quota_command(&config, "disable", &[], false)
                .await
                .expect("disable the quota");
            let mut transition = deployment.to_vec();
            transition.push(("APP_LIMITS__LIST_QUOTA_TRANSITION", "true"));
            let state = build_state(&startable.config(&transition))
                .await
                .expect("start in transition");
            register_issuer(&state.service, "issuer1").await;
            for _ in 0..3 {
                let list_id = uuid::Uuid::new_v4().to_string();
                publish_list_under_quota(&state.service, "issuer1", &list_id, 2)
                    .await
                    .expect("the cap is lifted in transition");
            }

            assert_eq!(state.aggregation_uri, None);
            let _ = std::fs::remove_dir_all(dir);
        }

        #[tokio::test]
        async fn only_from_an_issuer_with_more_lists_than_one_page() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let startable = Startable::new().await;
            let (dir, database) = database_file();
            let config = startable.config(&[
                ("APP_DATABASE__BACKEND", "sqlite"),
                ("APP_DATABASE__URL", &database),
                ("APP_SERVER__AGGREGATION_URI", AGGREGATION_URI),
            ]);
            let state = build_state(&config).await.expect("first start");
            assert!(state.aggregation_uri.is_some());

            run_list_quota_command(&config, "disable", &[], false)
                .await
                .expect("disable the quota");
            register_issuer(&state.service, "issuer1").await;
            for _ in 0..=AGGREGATION_DEFAULT_LIMIT {
                publish_list(&state.service, "issuer1", &uuid::Uuid::new_v4().to_string()).await;
            }
            let issuer2 = register_issuer(&state.service, "issuer2").await;
            for _ in 0..AGGREGATION_DEFAULT_LIMIT {
                publish_list(&state.service, "issuer2", &uuid::Uuid::new_v4().to_string()).await;
            }
            let db = connect_database_pool(&config).await.expect("connect");
            list_quota::enable(&db, 2 * AGGREGATION_DEFAULT_LIMIT as u64)
                .await
                .expect("enable under the earlier cap");

            let restarted = build_state(&config).await.expect("restart");
            assert!(restarted.aggregation_uri.is_some());
            assert_eq!(
                issuer_aggregation_uri(&restarted, &Issuer::from("issuer1")).await,
                None
            );
            assert_eq!(
                issuer_aggregation_uri(&restarted, &Issuer::from("issuer2")).await,
                Some(format!("{AGGREGATION_URI}/{issuer2}"))
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[cfg(all(feature = "redis", not(feature = "acme")))]
    #[tokio::test]
    async fn build_state_with_redis_cache_starts_when_redis_is_unreachable() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified_key = status_signing_certified_key();
        let config = AppConfig::load_from_overrides(&[
            ("APP_DATABASE__BACKEND", "memory"),
            ("APP_DATABASE__URL", "memory:"),
            (
                "APP_SERVER__CERT__STORE__CERTIFICATE",
                &certified_key.cert.pem(),
            ),
            (
                "APP_SERVER__CERT__STORE__SIGNING_KEY",
                &certified_key.signing_key.serialize_pem(),
            ),
            ("APP_CACHE__BACKEND", "redis"),
            ("APP_CACHE__HOST", "127.0.0.1"),
            ("APP_CACHE__PORT", "1"),
            ("APP_CACHE__CONNECTION_TIMEOUT_MS", "50"),
            ("APP_CACHE__RESPONSE_TIMEOUT_MS", "50"),
            ("APP_CACHE__RECONNECT_COOLDOWN_MS", "50"),
        ])
        .expect("load redis cache config");

        build_state(&config)
            .await
            .expect("redis cache startup failures should install lazy reconnecting cache");
    }

    #[cfg(all(not(feature = "redis"), not(feature = "acme")))]
    #[tokio::test]
    async fn build_state_rejects_redis_cache_without_redis_feature() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified_key = status_signing_certified_key();
        let config = AppConfig::load_from_overrides(&[
            ("APP_DATABASE__BACKEND", "memory"),
            ("APP_DATABASE__URL", "memory:"),
            (
                "APP_SERVER__CERT__STORE__CERTIFICATE",
                &certified_key.cert.pem(),
            ),
            (
                "APP_SERVER__CERT__STORE__SIGNING_KEY",
                &certified_key.signing_key.serialize_pem(),
            ),
            ("APP_CACHE__BACKEND", "redis"),
            ("APP_CACHE__HOST", "127.0.0.1"),
            ("APP_CACHE__PORT", "6379"),
        ])
        .expect("load redis cache config");

        let Err(error) = build_state(&config).await else {
            panic!("Redis cache configuration must fail without the redis feature");
        };
        assert!(
            error
                .to_string()
                .contains("cache.backend=redis is configured, but this binary was not built with the redis feature")
        );
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn build_state_uses_disabled_cache_when_ttl_is_zero() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified_key = status_signing_certified_key();
        let config = AppConfig::load_from_overrides(&[
            ("APP_DATABASE__BACKEND", "memory"),
            ("APP_DATABASE__URL", "memory:"),
            (
                "APP_SERVER__CERT__STORE__CERTIFICATE",
                &certified_key.cert.pem(),
            ),
            (
                "APP_SERVER__CERT__STORE__SIGNING_KEY",
                &certified_key.signing_key.serialize_pem(),
            ),
            ("APP_CACHE__BACKEND", "memory"),
            ("APP_CACHE__TTL", "0"),
        ])
        .expect("load ttl-zero cache config");

        let state = build_state(&config).await.expect("build state");
        assert_eq!(
            state
                .service
                .status_list_cache()
                .get("any")
                .await
                .expect("disabled cache get"),
            None
        );
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn build_state_succeeds_with_filesystem_cert_and_key() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let (cert_pem, key_pem) = {
            let certified_key = status_signing_certified_key();
            (
                certified_key.cert.pem(),
                certified_key.signing_key.serialize_pem(),
            )
        };

        let temp_dir = std::env::temp_dir().join(format!(
            "setup-fs-test-{}-{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let cert_path = temp_dir.join("tls.crt");
        let key_path = temp_dir.join("tls.key");
        std::fs::write(&cert_path, cert_pem).expect("write cert");
        std::fs::write(&key_path, key_pem).expect("write key");

        let config = AppConfig::load_from_overrides(&[
            ("APP_DATABASE__BACKEND", "memory"),
            ("APP_DATABASE__URL", "memory:"),
            (
                "APP_SERVER__CERT__STORE__CERTIFICATE_PATH",
                cert_path.to_str().unwrap(),
            ),
            (
                "APP_SERVER__CERT__STORE__SIGNING_KEY_PATH",
                key_path.to_str().unwrap(),
            ),
        ])
        .expect("load config");

        let result = build_state(&config).await;
        let _ = std::fs::remove_dir_all(&temp_dir);
        assert!(result.is_ok(), "build_state failed: {:?}", result.err());
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn build_state_rejects_inline_certificate_without_default_eku() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified_key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate test cert and key");
        let config = AppConfig::load_from_overrides(&[
            ("APP_DATABASE__BACKEND", "memory"),
            ("APP_DATABASE__URL", "memory:"),
            (
                "APP_SERVER__CERT__STORE__CERTIFICATE",
                &certified_key.cert.pem(),
            ),
            (
                "APP_SERVER__CERT__STORE__SIGNING_KEY",
                &certified_key.signing_key.serialize_pem(),
            ),
        ])
        .expect("load config");

        let Err(error) = build_state(&config).await else {
            panic!("a certificate without id-kp-oauthStatusSigning must be rejected");
        };
        assert!(
            error
                .to_string()
                .contains("lacks extended key usage 1.3.6.1.5.5.7.3.45")
        );
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn build_state_fails_when_missing_certificate_material() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let config = AppConfig::load_from_overrides(&[
            ("APP_DATABASE__BACKEND", "memory"),
            ("APP_DATABASE__URL", "memory:"),
        ])
        .expect("load config");

        let err = build_state(&config)
            .await
            .expect_err("should fail when no cert material provided");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("static certificate mode requires both certificate and signing key"),
            "unexpected error: {msg}"
        );
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn build_state_fails_when_mixing_filesystem_and_inline_material() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let config = AppConfig::load_from_overrides(&[
            ("APP_DATABASE__BACKEND", "memory"),
            ("APP_DATABASE__URL", "memory:"),
            ("APP_SERVER__CERT__STORE__CERTIFICATE_PATH", "/tmp/cert.pem"),
            ("APP_SERVER__CERT__STORE__SIGNING_KEY", "inline-key-pem"),
        ])
        .expect("load config");

        let err = build_state(&config)
            .await
            .expect_err("should fail when mixing sources");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("certificate and signing key must both come from the same source"),
            "unexpected error: {msg}"
        );
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn db_connect_error_redacts_sentinel_password() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let sentinel = "SENTINEL_PASSWORD_SHOULD_NOT_LEAK";
        let config = AppConfig::load_from_overrides(&[
            ("APP_DATABASE__BACKEND", "postgres"),
            ("APP_DATABASE__HOST", "127.0.0.1"),
            ("APP_DATABASE__PORT", "1"),
            ("APP_DATABASE__USERNAME", "postgres"),
            ("APP_DATABASE__PASSWORD", sentinel),
            ("APP_DATABASE__NAME", "status-list"),
            ("APP_DATABASE__POOL__CONNECT_TIMEOUT_SECS", "1"),
            ("APP_DATABASE__POOL__ACQUIRE_TIMEOUT_SECS", "1"),
        ])
        .expect("Failed to load postgres config");

        let err = build_state(&config)
            .await
            .expect_err("unreachable postgres port should fail");
        let rendered = format!("{err:?}");

        assert!(rendered.contains("Failed to connect to database"));
        assert!(rendered.contains("kind="));
        assert!(!rendered.contains(sentinel));
        assert!(!rendered.contains("postgres://"));
    }

    #[cfg(feature = "postgres-tests")]
    #[tokio::test]
    async fn test_pool_acquire_timeout_fires() {
        use sea_orm::{ConnectOptions, Database};
        use std::time::Instant;
        use testcontainers_modules::{
            postgres::Postgres as PostgresImage, testcontainers::runners::AsyncRunner,
        };

        let (_container, db_url) = if let Ok(url) = std::env::var("APP_DATABASE__URL") {
            (None, url)
        } else {
            let node = PostgresImage::default()
                .start()
                .await
                .expect("Failed to start Postgres container for pool test");
            let host = node
                .get_host()
                .await
                .expect("Failed to resolve Postgres host for pool test");
            let port = node
                .get_host_port_ipv4(5432)
                .await
                .expect("Failed to resolve Postgres port for pool test");
            (
                Some(node),
                format!("postgres://postgres:postgres@{host}:{port}/postgres"),
            )
        };

        const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

        let mut opt = ConnectOptions::new(db_url);
        opt.max_connections(1)
            .acquire_timeout(ACQUIRE_TIMEOUT)
            .sqlx_logging(false);

        let db = std::sync::Arc::new(
            Database::connect(opt)
                .await
                .expect("Failed to connect for pool test"),
        );

        let db_clone = db.clone();
        let _holder = tokio::spawn(async move {
            let _ = sea_orm::ConnectionTrait::execute_unprepared(
                db_clone.as_ref(),
                "SELECT pg_sleep(10)",
            )
            .await;
        });

        tokio::time::sleep(Duration::from_millis(100)).await;

        let start = Instant::now();
        let result = sea_orm::ConnectionTrait::execute_unprepared(db.as_ref(), "SELECT 1").await;
        let elapsed = start.elapsed();

        assert!(result.is_err(), "Expected pool-exhaustion error, got Ok");
        assert!(
            elapsed >= ACQUIRE_TIMEOUT,
            "failed before acquire_timeout could fire, so the error was not \
             pool exhaustion: {elapsed:?}"
        );
        const UPPER_BOUND: Duration = Duration::from_secs(8);
        assert!(
            elapsed < UPPER_BOUND,
            "acquire_timeout did not fire quickly enough, so the acquire queued \
             behind the holder rather than giving up: {elapsed:?}"
        );
    }

    #[cfg(feature = "postgres-tests")]
    #[tokio::test]
    async fn postgres_password_file_rotation_swaps_pool_without_dropping_inflight_query() {
        use crate::outbound::sql::test_containers::postgres_helpers::postgres_connection;
        use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

        let test_db = postgres_connection().await;
        let parsed = url::Url::parse(&test_db.url).expect("postgres test URL");
        let host = parsed.host_str().expect("host");
        let port = parsed.port().expect("port").to_string();
        let db_name = parsed.path().trim_start_matches('/');
        let role = format!("rotation_{}", uuid::Uuid::new_v4().simple());
        let old_password = "old_rotation_password";
        let new_password = "new_rotation_password";

        test_db
            .db
            .execute_unprepared(&format!(
                "CREATE USER {role} WITH PASSWORD '{old_password}'"
            ))
            .await
            .expect("create rotation user");

        let temp_dir =
            std::env::temp_dir().join(format!("status-list-db-rotation-{}", uuid::Uuid::new_v4()));
        let password_path = temp_dir.join("password");
        tokio::fs::create_dir_all(&temp_dir)
            .await
            .expect("create temp dir");
        tokio::fs::write(&password_path, old_password)
            .await
            .expect("write initial password");

        let config = AppConfig::load_from_overrides(&[
            ("APP_DATABASE__BACKEND", "postgres"),
            ("APP_DATABASE__HOST", host),
            ("APP_DATABASE__PORT", &port),
            ("APP_DATABASE__USERNAME", &role),
            ("APP_DATABASE__PASSWORD", "ignored-by-password-file"),
            (
                "APP_DATABASE__PASSWORD_FILE",
                password_path.to_str().expect("password path"),
            ),
            ("APP_DATABASE__NAME", db_name),
            ("APP_DATABASE__POOL__MAX_CONNECTIONS", "2"),
            ("APP_DATABASE__POOL__MIN_CONNECTIONS", "1"),
        ])
        .expect("rotation config");

        let initial = Arc::new(connect_database_pool(&config).await.expect("initial pool"));
        let handle = Arc::new(SwappableDatabaseConnection::new(initial.clone()));
        let inflight = {
            let db = handle.current();
            tokio::spawn(async move {
                db.query_one_raw(Statement::from_string(
                    DatabaseBackend::Postgres,
                    "SELECT pg_sleep(0.25), current_user".to_string(),
                ))
                .await
            })
        };

        test_db
            .db
            .execute_unprepared(&format!("ALTER USER {role} WITH PASSWORD '{new_password}'"))
            .await
            .expect("alter rotation user password");
        tokio::fs::write(&password_path, new_password)
            .await
            .expect("write rotated password");

        let rotated = Arc::new(connect_database_pool(&config).await.expect("rotated pool"));
        rotated.ping().await.expect("rotated pool validates");
        let old = handle.swap(rotated.clone());

        assert!(Arc::ptr_eq(&old, &initial));
        assert!(Arc::ptr_eq(&handle.current(), &rotated));
        inflight
            .await
            .expect("in-flight task joined")
            .expect("in-flight query survived");

        let _ = tokio::fs::remove_dir_all(temp_dir).await;
    }

    #[cfg(feature = "postgres-tests")]
    #[tokio::test]
    async fn postgres_password_file_rotation_failure_retains_old_pool_and_redacts_passwords() {
        use crate::outbound::sql::test_containers::postgres_helpers::postgres_connection;
        use sea_orm::ConnectionTrait;

        let test_db = postgres_connection().await;
        let parsed = url::Url::parse(&test_db.url).expect("postgres test URL");
        let host = parsed.host_str().expect("host");
        let port = parsed.port().expect("port").to_string();
        let db_name = parsed.path().trim_start_matches('/');
        let role = format!("rotation_{}", uuid::Uuid::new_v4().simple());
        let old_password = "old_rotation_password_secret";
        let wrong_password = "wrong_rotation_password_secret";

        test_db
            .db
            .execute_unprepared(&format!(
                "CREATE USER {role} WITH PASSWORD '{old_password}'"
            ))
            .await
            .expect("create rotation user");

        let temp_dir = std::env::temp_dir().join(format!(
            "status-list-db-rotation-failure-{}",
            uuid::Uuid::new_v4()
        ));
        let password_path = temp_dir.join("password");
        tokio::fs::create_dir_all(&temp_dir)
            .await
            .expect("create temp dir");
        tokio::fs::write(&password_path, old_password)
            .await
            .expect("write initial password");

        let config = AppConfig::load_from_overrides(&[
            ("APP_DATABASE__BACKEND", "postgres"),
            ("APP_DATABASE__HOST", host),
            ("APP_DATABASE__PORT", &port),
            ("APP_DATABASE__USERNAME", &role),
            ("APP_DATABASE__PASSWORD", "ignored-by-password-file"),
            (
                "APP_DATABASE__PASSWORD_FILE",
                password_path.to_str().expect("password path"),
            ),
            ("APP_DATABASE__NAME", db_name),
            ("APP_DATABASE__POOL__MAX_CONNECTIONS", "1"),
            ("APP_DATABASE__POOL__MIN_CONNECTIONS", "1"),
            ("APP_DATABASE__POOL__CONNECT_TIMEOUT_SECS", "1"),
            ("APP_DATABASE__POOL__ACQUIRE_TIMEOUT_SECS", "1"),
        ])
        .expect("rotation config");

        let initial = Arc::new(connect_database_pool(&config).await.expect("initial pool"));
        let handle = SwappableDatabaseConnection::new(initial.clone());
        tokio::fs::write(&password_path, wrong_password)
            .await
            .expect("write wrong password");

        let err = connect_database_pool(&config)
            .await
            .expect_err("wrong password must fail");
        let rendered = format!("{err:?}");

        assert!(Arc::ptr_eq(&handle.current(), &initial));
        initial.ping().await.expect("old pool remains usable");
        assert!(!rendered.contains(old_password));
        assert!(!rendered.contains(wrong_password));

        let _ = tokio::fs::remove_dir_all(temp_dir).await;
    }

    #[test]
    fn resolved_base_url_local_host_detection() {
        use super::{resolved_base_url_is_localhost, resolved_base_url_is_private_or_local};

        for localhost in [
            "https://localhost/api/v1",
            "https://localhost.localdomain/api/v1",
            "https://foo.localhost/api/v1",
            "https://127.0.0.1/api/v1",
            "https://[::1]/api/v1",
        ] {
            assert!(
                resolved_base_url_is_localhost(localhost),
                "{localhost} should be treated as localhost"
            );
            assert!(
                !resolved_base_url_is_private_or_local(localhost),
                "{localhost} must not also be classified as merely private/local"
            );
        }

        for private_local in [
            "https://10.0.0.5/api/v1",
            "https://192.168.1.10/api/v1",
            "https://169.254.169.254/api/v1",
            "https://myhost.local/api/v1",
            "https://[fd00::1]/api/v1",
            "https://[fe80::1]/api/v1",
        ] {
            assert!(
                !resolved_base_url_is_localhost(private_local),
                "{private_local} should not be treated as localhost"
            );
            assert!(
                resolved_base_url_is_private_or_local(private_local),
                "{private_local} should be treated as private/local"
            );
        }

        for public in [
            "https://statuslist.example.com/api/v1",
            "https://statuslist.example.org/api/v1",
        ] {
            assert!(
                !resolved_base_url_is_localhost(public),
                "{public} should not be treated as localhost"
            );
            assert!(
                !resolved_base_url_is_private_or_local(public),
                "{public} should not be treated as private/local"
            );
        }
    }

    #[test]
    fn production_localhost_public_base_url_detection() {
        use super::resolved_base_url_is_localhost;
        use crate::config::ENV_PRODUCTION;

        let explicit_localhost = AppConfig::load_from_overrides(&[
            ("APP_ENV", ENV_PRODUCTION),
            ("APP_SERVER__DOMAIN", "example.com"),
            ("APP_SERVER__PUBLIC_BASE_URL", "https://localhost/api/v1"),
        ])
        .expect("config loads");
        assert!(
            resolved_base_url_is_localhost(&explicit_localhost.server.resolved_public_base_url()),
            "an explicit localhost public_base_url in production must be flagged"
        );

        let overridden = AppConfig::load_from_overrides(&[
            ("APP_ENV", ENV_PRODUCTION),
            ("APP_SERVER__DOMAIN", "localhost"),
            (
                "APP_SERVER__PUBLIC_BASE_URL",
                "https://statuslist.example.com/api/v1",
            ),
        ])
        .expect("config loads");
        assert!(
            !resolved_base_url_is_localhost(&overridden.server.resolved_public_base_url()),
            "a public explicit public_base_url must not be flagged even with a localhost domain"
        );
    }

    #[test]
    fn production_base_url_check() {
        use super::check_production_base_url;
        use crate::config::ENV_PRODUCTION;

        for url in [
            "https://localhost/api/v1",
            "https://localhost.localdomain/api/v1",
            "https://foo.localhost/api/v1",
            "https://127.0.0.1/api/v1",
            "https://[::1]/api/v1",
        ] {
            let err = check_production_base_url(ENV_PRODUCTION, url)
                .expect_err(&format!("{url} must fail in production"));
            assert!(
                err.contains("localhost/loopback"),
                "unexpected error for {url}: {err}"
            );
        }

        for url in [
            "https://10.0.0.5/api/v1",
            "https://192.168.1.10/api/v1",
            "https://169.254.169.254/api/v1",
            "https://myhost.local/api/v1",
            "https://[fd00::1]/api/v1",
            "https://[fe80::1]/api/v1",
        ] {
            let warning = check_production_base_url(ENV_PRODUCTION, url)
                .unwrap_or_else(|_| panic!("{url} must not fail in production"))
                .unwrap_or_else(|| panic!("{url} must warn in production"));
            assert!(
                warning.contains("private/local"),
                "unexpected warning for {url}: {warning}"
            );
        }

        for url in [
            "https://statuslist.example.com/api/v1",
            "https://statuslist.example.org/api/v1",
        ] {
            assert!(
                check_production_base_url(ENV_PRODUCTION, url)
                    .expect("public host must not fail")
                    .is_none(),
                "{url} must not warn"
            );
        }

        let dev = crate::config::ENV_DEVELOPMENT;
        assert!(
            check_production_base_url(dev, "https://localhost/api/v1")
                .expect("development never fails")
                .is_none(),
            "development must be quiet even for localhost"
        );
    }

    #[test]
    fn prod_alias_fires_production_base_url_guard() {
        use super::check_production_base_url;

        for raw in ["prod", "PROD", " production ", "PrOd"] {
            let result = check_production_base_url(raw, "https://localhost/api/v1");
            assert!(
                result
                    .expect_err("localhost base URL in a prod profile must be a hard error")
                    .contains("localhost/loopback"),
                "APP_ENV={raw:?} must be treated as production for the base-URL guard"
            );
        }
    }

    /// A `HostedIssuerStore` double for the missing-issuer warning path: records
    /// every `find_issuer_ids` call and can be made to fail.
    #[derive(Default)]
    struct ProbeStore {
        portal: Mutex<HashSet<String>>,
        calls: Mutex<Vec<Vec<String>>>,
        fail: AtomicBool,
    }

    #[async_trait::async_trait]
    impl HostedIssuerStore for ProbeStore {
        async fn registry_write_guard(
            &self,
        ) -> Result<Box<dyn crate::domain::ports::RegistryWriteGuard>, HostedIssuerError> {
            Ok(Box::new(()))
        }

        async fn record_static_registry_claims(
            &self,
            _keys: &[(String, String, String)],
        ) -> Result<(), HostedIssuerError> {
            Ok(())
        }

        async fn static_claim_conflict(
            &self,
            _issuer_id: &str,
            _kid: Option<&str>,
            _material: Option<&str>,
        ) -> Result<Option<crate::domain::ports::StaticClaimConflict>, HostedIssuerError> {
            Ok(None)
        }

        async fn record_static_key_revocations(
            &self,
            _revocations: &[crate::domain::ports::StaticKeyRevocation],
        ) -> Result<(), crate::domain::models::hosted_issuer::HostedIssuerError> {
            Ok(())
        }

        async fn static_key_was_revoked(
            &self,
            _kid: &str,
            _material: &str,
        ) -> Result<bool, crate::domain::models::hosted_issuer::HostedIssuerError> {
            Ok(false)
        }

        async fn list_issuers_after(
            &self,
            _after: Option<&str>,
            _limit: usize,
            _filters: &crate::domain::models::hosted_issuer::HostedIssuerFilter,
            _now: time::OffsetDateTime,
        ) -> Result<Vec<HostedIssuer>, HostedIssuerError> {
            unreachable!("this authentication fixture does not serve admin reads")
        }
        async fn issuer_keys(
            &self,
            _issuer_id: &str,
        ) -> Result<Vec<HostedIssuerKey>, HostedIssuerError> {
            unreachable!("this authentication fixture does not serve admin reads")
        }

        async fn find_issuer_ids(
            &self,
            ids: &[String],
        ) -> Result<HashSet<String>, HostedIssuerError> {
            self.calls.lock().unwrap().push(ids.to_vec());
            if self.fail.load(Ordering::SeqCst) {
                return Err(HostedIssuerError::Backend(Box::new(std::io::Error::other(
                    "backend down",
                ))));
            }
            Ok(self.portal.lock().unwrap().clone())
        }
        async fn find_key_by_kid(
            &self,
            _kid: &str,
        ) -> Result<Option<HostedIssuerKeyEntry>, HostedIssuerError> {
            Ok(None)
        }
        async fn find_issuer(&self, _id: &str) -> Result<Option<HostedIssuer>, HostedIssuerError> {
            Ok(None)
        }
        async fn create_issuer(
            &self,
            _issuer: HostedIssuer,
            _actor: &str,
        ) -> Result<HostedIssuer, HostedIssuerError> {
            unreachable!("not used by the missing-issuer path")
        }
        async fn create_issuer_with_key(
            &self,
            _issuer: HostedIssuer,
            _key: HostedIssuerKey,
            _actor: &str,
        ) -> Result<HostedIssuer, HostedIssuerError> {
            unreachable!("not used by the missing-issuer path")
        }
        async fn add_key(
            &self,
            _key: HostedIssuerKey,
            _actor: &str,
        ) -> Result<(), HostedIssuerError> {
            unreachable!("not used by the missing-issuer path")
        }

        async fn add_key_if_version(
            &self,
            _key: HostedIssuerKey,
            _expected_version: u64,
            _actor: &str,
        ) -> Result<(), HostedIssuerError> {
            Err(HostedIssuerError::VersionMismatch)
        }
        async fn all_keys(&self) -> Result<Vec<HostedIssuerKey>, HostedIssuerError> {
            Ok(Vec::new())
        }
        async fn all_issuers(&self) -> Result<Vec<HostedIssuer>, HostedIssuerError> {
            Ok(Vec::new())
        }
        async fn find_key_by_material(
            &self,
            _material: &str,
        ) -> Result<Option<HostedIssuerKey>, HostedIssuerError> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn missing_registry_issuers_batches_one_call_for_many_owners() {
        let probe = Arc::new(ProbeStore::default());
        probe.portal.lock().unwrap().insert("portal-1".into());
        let store: Arc<dyn HostedIssuerStore> = probe.clone();
        let missing = vec!["a".into(), "portal-1".into(), "b".into(), "c".into()];

        let to_warn = missing_registry_issuers(&missing, &Some(store))
            .await
            .unwrap();

        assert_eq!(
            to_warn,
            vec!["a", "b", "c"],
            "portal owners must be excluded from the missing-issuer warnings"
        );
        let calls = probe.calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "one batched call, not one per owner");
        assert_eq!(
            calls[0].len(),
            missing.len(),
            "the batched call carries every owner"
        );
        for id in &missing {
            assert!(calls[0].contains(id), "missing {id:?} in the batched call");
        }
    }

    #[tokio::test]
    async fn missing_registry_issuers_skips_warnings_on_store_error() {
        let probe = Arc::new(ProbeStore::default());
        probe.fail.store(true, Ordering::SeqCst);
        let store: Arc<dyn HostedIssuerStore> = probe.clone();
        let missing = vec!["a".into(), "b".into()];

        let result = missing_registry_issuers(&missing, &Some(store)).await;

        assert!(
            result.is_err(),
            "a store error must skip the warnings, never fall through to a false per-owner warning"
        );
    }

    #[tokio::test]
    async fn missing_registry_issuers_without_dynamic_store_warns_all() {
        let missing = vec!["a".into(), "b".into()];
        let to_warn = missing_registry_issuers(&missing, &None).await.unwrap();
        assert_eq!(
            to_warn, missing,
            "no dynamic store means every missing owner is warned"
        );
    }

    #[test]
    fn test_usage_samples_include_hosted_only_issuers_under_their_stored_tier() {
        use crate::domain::models::hosted_issuer::{HostedIssuerKeyState, HostedIssuerState};

        let now = time::OffsetDateTime::now_utc();
        let hosted = |id: &str, tier: &str, state| HostedIssuer {
            id: id.into(),
            display_name: None,
            tier: tier.into(),
            state,
            owner: None,
            created_at: now,
            expires_at: None,
            version: 1,
            aggregation_id: AggregationId::generate(),
        };
        let key = |issuer_id: &str, state, not_after| HostedIssuerKey {
            kid: uuid::Uuid::new_v4().to_string(),
            issuer_id: issuer_id.into(),
            jwk: crate::server::auth::tests::test_public_jwk(),
            created_at: now,
            not_before: None,
            not_after,
            state,
        };
        let snapshot = (
            vec![
                hosted("hosted-sandbox", "sandbox", HostedIssuerState::Active),
                hosted("hosted-disabled", "standard", HostedIssuerState::Suspended),
            ],
            vec![
                key("hosted-sandbox", HostedIssuerKeyState::Active, None),
                key("hosted-sandbox", HostedIssuerKeyState::Revoked, None),
                key(
                    "hosted-sandbox",
                    HostedIssuerKeyState::Active,
                    Some(now - time::Duration::days(1)),
                ),
                key("hosted-disabled", HostedIssuerKeyState::Active, None),
            ],
        );
        let tiers = crate::test_utils::test_tiers();
        let counts = HashMap::from([("hosted-sandbox".to_owned(), 4)]);
        let registry = crate::server::auth::issuer_registry::RegistryHandle::empty().snapshot();

        let samples = issuer_usage_samples(&registry, &snapshot, &counts, &tiers, now);

        assert_eq!(
            samples,
            vec![(
                "hosted-sandbox".to_owned(),
                IssuerTier::Sandbox,
                IssuerUsage::new(4, 1, &tiers.sandbox),
            )],
            "a hosted-only issuer is exported under its stored tier; a disabled one is not"
        );
    }
}
