use color_eyre::{Result, eyre::eyre};
use dotenvy::dotenv;
use rustls::crypto::aws_lc_rs;
#[cfg(feature = "acme")]
use status_list_server::cert_manager::setup_cert_renewal_scheduler;
#[cfg(not(feature = "acme"))]
use status_list_server::setup::build_state;
#[cfg(feature = "acme")]
use status_list_server::setup::build_state_with_cert_manager;
use status_list_server::setup::{run_list_quota_command, setup_snapshot_cleanup_scheduler};
use status_list_server::telemetry::init_telemetry;
use status_list_server::{config::Config as AppConfig, startup::HttpServer};
#[cfg(not(target_env = "msvc"))]
use tikv_jemallocator::Jemalloc;
use tokio::sync::watch;
#[cfg(feature = "acme")]
use tracing::warn;

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[tokio::main]
async fn main() -> Result<()> {
    dotenv().ok();
    color_eyre::install()?;

    // Load configuration first so telemetry can read its settings
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("issuer-export") {
        return export_issuers(&args[1..]).await;
    }
    if args.first().map(String::as_str) == Some("check-signing") {
        return check_signing(&args[1..]).await;
    }
    let config = AppConfig::load()?;
    if args.first().map(String::as_str) == Some("list-quota") {
        let action = args.get(1).map(String::as_str).unwrap_or_default();
        let (confirm_no_live_tokens, id_args) =
            list_quota_confirmation(args.get(2..).unwrap_or(&[]));
        let list_ids = list_quota_ids(&id_args)?;
        println!(
            "{}",
            run_list_quota_command(&config, action, &list_ids, confirm_no_live_tokens).await?
        );
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("issuer-registry") {
        let path = config
            .management_auth
            .issuers_file
            .as_deref()
            .ok_or_else(|| {
                color_eyre::eyre::eyre!(
                    "management_auth.issuers_file is required for issuer-registry validation"
                )
            })?;
        let registry =
            status_list_server::server::auth::issuer_registry::IssuerRegistry::from_file(path)?;
        // The same tier key limits a pod enforces at startup and on reload.
        registry.validate_key_limits(&config.tier_limits()?, time::OffsetDateTime::now_utc())?;
        println!(
            "issuer registry is valid: {} trusted keys",
            registry.key_count()
        );
        return Ok(());
    }

    // Keep the guard alive until shutdown or pending spans are lost.
    let (_telemetry_guard, prometheus_registry) = init_telemetry(&config.telemetry)?;

    aws_lc_rs::default_provider()
        .install_default()
        .map_err(|e| eyre!("Failed to set crypto provider: {e:?}"))?;

    let config = AppConfig::load()?;

    #[cfg(feature = "acme")]
    let (app_state, cert_manager) = build_state_with_cert_manager(&config).await?;

    #[cfg(not(feature = "acme"))]
    let app_state = build_state(&config).await?;

    #[cfg(feature = "acme")]
    setup_cert_renewal_scheduler(
        cert_manager.clone(),
        &config.server.cert.renewal_cron_schedule,
    )
    .await?;

    // Daily at 00:00 UTC (six-field cron, seconds first).
    setup_snapshot_cleanup_scheduler(app_state.clone(), "0 0 0 * * *").await?;

    let http_server = HttpServer::new(&config, app_state, prometheus_registry).await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    HttpServer::install_shutdown_handler(&shutdown_tx);

    #[cfg(feature = "acme")]
    {
        cert_manager.init_cert_chain_cache_counters();

        cert_manager.init_renewal_counters();

        tokio::spawn(async move {
            if let Err(e) = cert_manager.renew_cert_if_needed().await {
                warn!("Certificate initialization failed: {e}");
            }
        });
    }

    http_server.run(shutdown_rx).await?;
    Ok(())
}

async fn check_signing(args: &[String]) -> Result<()> {
    let [mount, hostname] = args else {
        return Err(eyre!(
            "usage: status-list-server check-signing <secret-mount> <public-hostname>"
        ));
    };
    let root = std::env::var("SIGNING_ROOT_PEM")?;
    status_list_server::outbound::cert::check_signing_preflight(
        std::path::Path::new(mount),
        &root,
        hostname,
    )
    .await?;
    Ok(())
}

fn list_quota_ids(args: &[String]) -> Result<Vec<String>> {
    let content = match args {
        [input] if input == "-" => {
            use std::io::Read;
            let mut content = String::new();
            std::io::stdin().read_to_string(&mut content)?;
            Some(content)
        }
        [flag, path] if flag == "--ids-file" => Some(std::fs::read_to_string(path)?),
        _ if args.iter().any(|arg| arg == "--ids-file" || arg == "-") => {
            return Err(eyre!(
                "pass either list IDs, `-` for stdin, or `--ids-file <path>`"
            ));
        }
        _ => None,
    };
    Ok(match content {
        Some(content) => content
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect(),
        None => args.to_vec(),
    })
}

fn list_quota_confirmation(args: &[String]) -> (bool, Vec<String>) {
    let confirmed = args.iter().any(|arg| arg == "--confirm-no-live-tokens");
    let id_args = args
        .iter()
        .filter(|arg| arg.as_str() != "--confirm-no-live-tokens")
        .cloned()
        .collect();
    (confirmed, id_args)
}

#[cfg(test)]
mod list_quota_cli_tests {
    use super::{list_quota_confirmation, list_quota_ids};

    #[test]
    fn accepts_direct_ids_and_rejects_ambiguous_input() {
        assert_eq!(
            list_quota_ids(&["first".into(), "second".into()]).unwrap(),
            ["first", "second"]
        );
        assert!(list_quota_ids(&["-".into(), "first".into()]).is_err());
        assert!(list_quota_ids(&["--ids-file".into()]).is_err());
    }

    #[test]
    fn reads_newline_delimited_ids_from_file() {
        let path = std::env::temp_dir().join(format!("list-quota-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&path, "first\n\n second \n").unwrap();
        let ids = list_quota_ids(&["--ids-file".into(), path.to_str().unwrap().into()]).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(ids, ["first", "second"]);
    }

    #[test]
    fn ids_file_cannot_supply_delete_confirmation() {
        let path = std::env::temp_dir().join(format!("list-quota-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&path, "--confirm-no-live-tokens\n").unwrap();
        let args = vec!["--ids-file".into(), path.to_str().unwrap().into()];
        let (confirmed, id_args) = list_quota_confirmation(&args);
        let ids = list_quota_ids(&id_args).unwrap();
        std::fs::remove_file(path).unwrap();

        assert!(!confirmed);
        assert_eq!(ids, ["--confirm-no-live-tokens"]);
    }

    #[test]
    fn direct_confirmation_is_parsed_separately_from_ids() {
        let args = vec!["list-id".into(), "--confirm-no-live-tokens".into()];
        let (confirmed, id_args) = list_quota_confirmation(&args);

        assert!(confirmed);
        assert_eq!(list_quota_ids(&id_args).unwrap(), ["list-id"]);
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
async fn export_issuers(args: &[String]) -> Result<()> {
    use sea_orm::Database;
    let value = |name: &str| {
        args.windows(2)
            .find(|pair| pair[0] == name)
            .map(|pair| pair[1].as_str())
    };
    let url = value("--database-url")
        .map(str::to_owned)
        .or_else(|| std::env::var("DATABASE_URL").ok())
        .ok_or_else(|| eyre!("set DATABASE_URL or pass --database-url"))?;
    let output = value("--output").unwrap_or("issuers.yaml");
    let force = args.iter().any(|arg| arg == "--force");
    let db = Database::connect(url).await?;
    let credentials =
        status_list_server::outbound::sql::issuer_export::legacy_issuer_credentials(&db)
            .await
            .map_err(|err| eyre!(err.to_string()))?;
    let issuer_count = credentials.len();
    let yaml =
        status_list_server::server::auth::issuer_registry::IssuerRegistry::export_legacy_issuers(
            credentials
                .into_iter()
                .map(|row| (row.issuer, row.aggregation_id, row.public_key)),
        )?;
    write_issuer_export(output, &yaml, force)?;
    println!("exported {} issuer(s) to {}", issuer_count, output);
    Ok(())
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
fn write_issuer_export(output: &str, yaml: &str, force: bool) -> Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = options.open(output).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            eyre!("{output} already exists; pass --force to replace it")
        } else {
            eyre!(error)
        }
    })?;
    file.write_all(yaml.as_bytes())?;
    Ok(())
}

#[cfg(not(any(feature = "postgres", feature = "mysql", feature = "sqlite")))]
async fn export_issuers(_: &[String]) -> Result<()> {
    Err(eyre!("issuer export requires a SQL database feature"))
}

#[cfg(all(test, any(feature = "postgres", feature = "mysql", feature = "sqlite")))]
mod issuer_export_tests {
    use super::write_issuer_export;

    #[test]
    fn export_does_not_replace_an_existing_file_without_force() {
        let path =
            std::env::temp_dir().join(format!("issuer-export-{}.yaml", uuid::Uuid::new_v4()));
        std::fs::write(&path, "existing registry").unwrap();

        let error = write_issuer_export(path.to_str().unwrap(), "new registry", false).unwrap_err();

        assert!(error.to_string().contains("--force"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "existing registry");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn export_replaces_an_existing_file_with_force() {
        let path =
            std::env::temp_dir().join(format!("issuer-export-{}.yaml", uuid::Uuid::new_v4()));
        std::fs::write(&path, "existing registry").unwrap();

        write_issuer_export(path.to_str().unwrap(), "new registry", true).unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new registry");
        std::fs::remove_file(path).unwrap();
    }
}
