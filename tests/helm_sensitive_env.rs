use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use status_list_server::config::{ClientIpSource, Config, ServerProfile};

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("failed to create test chart directory");
    for entry in fs::read_dir(src).expect("failed to read chart directory") {
        let entry = entry.expect("failed to read chart entry");
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).expect("failed to copy chart file");
        }
    }
}

fn dependency_free_chart() -> PathBuf {
    let chart_dir = PathBuf::from(format!(
        "target/helm-sensitive-env-chart-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));

    if chart_dir.exists() {
        fs::remove_dir_all(&chart_dir).expect("failed to remove stale test chart directory");
    }
    fs::create_dir_all(&chart_dir).expect("failed to create test chart directory");
    fs::copy(
        "deploy/helm/chart/values.yaml",
        chart_dir.join("values.yaml"),
    )
    .expect("failed to copy chart values");
    fs::copy(
        "deploy/helm/chart/values.schema.json",
        chart_dir.join("values.schema.json"),
    )
    .expect("failed to copy chart values schema");
    copy_dir(
        Path::new("deploy/helm/chart/templates"),
        &chart_dir.join("templates"),
    );
    fs::write(
        chart_dir.join("Chart.yaml"),
        r#"apiVersion: v2
name: status-list-server
description: Test chart copy without remote dependencies
type: application
version: 0.1.0
appVersion: "1.0.0"
"#,
    )
    .expect("failed to write dependency-free Chart.yaml");

    chart_dir
}

fn helm_available() -> bool {
    Command::new("helm")
        .arg("version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn helm_template_with_registry(
    args: &[&str],
    disable_postgres: bool,
    registry_volume: bool,
) -> Option<Output> {
    if !helm_available() {
        if env::var_os("CI").is_some() {
            panic!("helm is required for helm_sensitive_env tests in CI");
        }
        eprintln!("skipping Helm render assertions because helm is not installed");
        return None;
    }

    let chart_dir = dependency_free_chart();
    let mut command = Command::new("helm");
    command
        .arg("template")
        .arg("status-list-server")
        .arg(&chart_dir)
        .arg("-f")
        .arg(chart_dir.join("values.yaml"))
        .args(["--namespace", "statuslist"])
        .args([
            "--set",
            "statuslist.env.APP_MANAGEMENT_AUTH__AUDIENCES=https://statuslist.test.example/api/v1",
            "--set",
            "statuslist.env.APP_ADMIN_AUTH__AUDIENCES=https://statuslist.test.example/admin",
            "--set",
            "statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=10.244.0.0/16",
        ]);
    if registry_volume {
        command.args([
            "--set",
            "statuslist.issuerRegistry.volume.configMap.name=status-list-server-issuers",
        ]);
    }
    if disable_postgres {
        command.args(["--set", "postgres.enabled=false"]);
    }
    Some(
        command
            .args(args)
            .output()
            .expect("failed to execute helm template"),
    )
}

fn helm_template(args: &[&str]) -> Option<Output> {
    helm_template_with_registry(args, true, true)
}

fn helm_template_chart_defaults(args: &[&str]) -> Option<Output> {
    helm_template_with_registry(args, false, true)
}

fn render_helm(args: &[&str]) -> Option<String> {
    let output = helm_template(args)?;

    assert!(
        output.status.success(),
        "helm template failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    Some(String::from_utf8(output.stdout).expect("helm template output should be valid UTF-8"))
}

fn render_helm_failure(args: &[&str]) -> Option<Output> {
    let output = helm_template(args)?;

    assert!(
        !output.status.success(),
        "helm template should have failed, stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    Some(output)
}

fn render_helm_chart_defaults_failure(args: &[&str]) -> Option<Output> {
    let output = helm_template_chart_defaults(args)?;

    assert!(
        !output.status.success(),
        "helm template should have failed, stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    Some(output)
}

fn rendered_env(rendered: &str) -> Vec<(String, String)> {
    let mut env = Vec::new();
    let mut current_name: Option<String> = None;
    let mut in_env = false;

    for line in rendered.lines() {
        let line = line.trim();
        if line == "env:" {
            in_env = true;
            continue;
        }
        if in_env && line == "volumeMounts:" {
            break;
        }
        if !in_env {
            continue;
        }
        if let Some(name) = line.strip_prefix("- name: ") {
            current_name = Some(name.trim_matches('"').to_string());
            continue;
        }
        if let (Some(name), Some(value)) = (current_name.take(), line.strip_prefix("value: ")) {
            env.push((name, value.trim_matches('"').to_string()));
        }
    }

    env
}

#[test]
fn rendered_chart_default_env_loads_application_config() {
    let Some(rendered) = helm_template_chart_defaults(&[]).map(|output| {
        assert!(
            output.status.success(),
            "helm template failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("helm output should be UTF-8")
    }) else {
        return;
    };

    let env = rendered_env(&rendered);
    let overrides = env
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect::<Vec<_>>();

    Config::load_from_overrides(&overrides).expect("chart default env should load as app config");
}

#[test]
fn production_chart_requires_an_explicit_management_audience() {
    for profile in ["production", "prod", " PRODUCTION "] {
        let Some(output) = render_helm_failure(&[
            "--set-string",
            &format!("statuslist.env.APP_ENV={profile}"),
            "--set-string",
            "statuslist.env.APP_MANAGEMENT_AUTH__AUDIENCES=",
        ]) else {
            return;
        };
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("APP_MANAGEMENT_AUTH__AUDIENCES is required in production")
        );
    }
}

#[test]
fn production_chart_requires_trusted_proxies_for_forwarded_client_addresses() {
    for profile in ["production", "prod", " PRODUCTION "] {
        let Some(output) = render_helm_failure(&[
            "--set-string",
            &format!("statuslist.env.APP_ENV={profile}"),
            "--set-string",
            "statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=",
        ]) else {
            return;
        };
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("APP_RATE_LIMIT__TRUSTED_PROXIES is required in production"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    for allowed in [
        [
            "statuslist.env.APP_RATE_LIMIT__CLIENT_IP_SOURCE=connect_info",
            "statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=",
        ],
        [
            "statuslist.env.APP_TELEMETRY__ENVIRONMENT=development",
            "statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=",
        ],
    ] {
        let Some(rendered) = render_helm(&["--set-string", allowed[0], "--set-string", allowed[1]])
        else {
            return;
        };
        assert!(rendered.contains("kind: Deployment"), "{allowed:?}");
    }
}

#[test]
fn production_chart_requires_an_issuer_registry_volume() {
    for profile in ["production", "prod", " PRODUCTION "] {
        let Some(output) = helm_template_with_registry(
            &["--set-string", &format!("statuslist.env.APP_ENV={profile}")],
            true,
            false,
        ) else {
            return;
        };
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("statuslist.issuerRegistry.volume is required in production")
        );
    }
}

#[test]
fn development_chart_without_registry_omits_registry_mount_and_env() {
    let Some(output) = helm_template_with_registry(
        &[
            "--set-string",
            "statuslist.env.APP_ENV=development",
            "--set-string",
            "statuslist.env.APP_TELEMETRY__ENVIRONMENT=development",
        ],
        true,
        false,
    ) else {
        return;
    };
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rendered = String::from_utf8(output.stdout).expect("helm output should be UTF-8");
    assert!(!rendered.contains("name: issuer-registry"));
    assert!(!rendered.contains("name: APP_MANAGEMENT_AUTH__ISSUERS_FILE"));
}

#[test]
fn production_chart_mounts_secret_backed_registry() {
    let Some(output) = helm_template_with_registry(
        &[
            "-f",
            "deploy/helm/chart/values-production.yaml",
            "--set",
            "statuslist.issuerRegistry.volume.secret.secretName=trusted-issuers",
        ],
        true,
        false,
    ) else {
        return;
    };
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rendered = String::from_utf8(output.stdout).expect("helm output should be UTF-8");
    assert!(rendered.contains("name: APP_MANAGEMENT_AUTH__ISSUERS_FILE"));
    assert!(rendered.contains("value: \"/etc/status-list-server/issuers.yaml\""));
    assert!(rendered.contains("name: issuer-registry"));
    assert!(rendered.contains("mountPath: \"/etc/status-list-server\""));
    assert!(rendered.contains("secretName: trusted-issuers"));
    let volume = rendered
        .rsplit_once("- name: issuer-registry\n")
        .expect("registry volume should be rendered")
        .1
        .split("- name:")
        .next()
        .unwrap();
    assert!(volume.contains("secret:\n"));
    assert!(!volume.contains("configMap:"));
}

#[test]
fn production_overlay_without_registry_source_fails_to_render() {
    let Some(output) = helm_template_with_registry(
        &["-f", "deploy/helm/chart/values-production.yaml"],
        true,
        false,
    ) else {
        return;
    };
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("statuslist.issuerRegistry.volume is required in production")
    );
}

#[test]
fn release_production_overlays_supply_the_management_audience() {
    if !helm_available() {
        assert!(env::var_os("CI").is_none(), "helm is required in CI");
        return;
    }
    let chart_dir = dependency_free_chart();
    let output = Command::new("helm")
        .args(["template", "statuslist"])
        .arg(&chart_dir)
        .args(["-f", "deploy/helm/chart/values-aws.yaml"])
        .args(["-f", "deploy/helm/chart/values-production.yaml"])
        .args(["--namespace", "statuslist"])
        .args([
            "--set",
            "statuslist.issuerRegistry.volume.configMap.name=status-list-server-issuers",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rendered = String::from_utf8(output.stdout).unwrap();
    let env = rendered_env(&rendered);
    assert!(
        env.iter()
            .any(|(name, value)| name == "APP_MANAGEMENT_AUTH__AUDIENCES"
                && value == "https://statuslist.eudi-adorsys.com/api/v1")
    );
    let overrides = env
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect::<Vec<_>>();
    let config =
        Config::load_from_overrides(&overrides).expect("production release config must load");
    assert_eq!(
        config.management_auth.audiences,
        ["https://statuslist.eudi-adorsys.com/api/v1"]
    );
    assert_eq!(
        config.rate_limit.client_ip_source,
        Some(ClientIpSource::ConnectInfo)
    );
}

#[test]
fn development_chart_can_omit_management_audiences() {
    let Some(output) = helm_template(&[
        "--set-string",
        "statuslist.env.APP_ENV=development",
        "--set-string",
        "statuslist.env.APP_TELEMETRY__ENVIRONMENT=development",
        "--set-string",
        "statuslist.env.APP_MANAGEMENT_AUTH__AUDIENCES=",
    ]) else {
        return;
    };
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rendered_chart_uses_split_database_credentials() {
    let Some(rendered) = render_helm(&[]) else {
        return;
    };

    assert!(
        !rendered.contains("APP_DATABASE__URL"),
        "rendered Helm output must not contain a fully assembled database URL env var"
    );
    assert!(
        !rendered.contains("postgres://"),
        "rendered Helm output must not contain an assembled Postgres URL"
    );
    assert!(
        !rendered.contains("$(POSTGRES_PASSWORD)"),
        "rendered Helm output must not assemble credentials with env expansion"
    );

    for expected in [
        "name: APP_DATABASE__BACKEND",
        "value: \"postgres\"",
        "name: APP_DATABASE__HOST",
        "name: APP_DATABASE__PORT",
        "name: APP_DATABASE__USERNAME",
        "name: APP_DATABASE__PASSWORD_FILE",
        "value: \"/var/run/status-list-server/database/password\"",
        "name: database-credentials",
        "secretName: statuslist-secret",
        "key: postgres-password",
        "name: APP_DATABASE__NAME",
    ] {
        assert!(
            rendered.contains(expected),
            "rendered Helm output is missing safer split credential field {expected}"
        );
    }
}

#[test]
fn rendered_chart_templates_mysql_backend_defaults() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.env.APP_DATABASE__BACKEND=mysql",
        "--set",
        "statuslist.env.APP_DATABASE__HOST=mysql.example.internal",
        "--set",
        "statuslist.networkPolicy.enabled=true",
        "--set",
        "statuslist.networkPolicy.databaseEgress[0].ipBlock.cidr=10.10.0.0/24",
        "--set",
        "statuslist.image.repository=example.com/status-list-server",
        "--set",
        "statuslist.image.tag=mysql",
    ]) else {
        return;
    };

    for expected in [
        "name: wait-for-db",
        "until nc -z mysql.example.internal 3306; do",
        "name: APP_DATABASE__BACKEND\n              value: \"mysql\"",
        "name: APP_DATABASE__HOST\n              value: \"mysql.example.internal\"",
        "name: APP_DATABASE__PORT\n              value: \"3306\"",
        "name: APP_DATABASE__USERNAME\n              value: \"mysql\"",
        "name: APP_DATABASE__NAME\n              value: \"status-list\"",
        "image: \"example.com/status-list-server:mysql\"",
        "key: postgres-password",
        "cidr: 10.10.0.0/24",
    ] {
        assert!(
            rendered.contains(expected),
            "rendered Helm output is missing MySQL backend field {expected}"
        );
    }
}

#[test]
fn rendered_chart_preserves_secret_item_mode() {
    let Some(rendered) = render_helm(&[
        "--set-json",
        r#"statuslist.secretMounts=[{"name":"database-credentials","secretName":"statuslist-secret","mountPath":"/var/run/status-list-server/database","items":[{"key":"postgres-password","path":"password","mode":256}],"fileEnv":{"APP_DATABASE__PASSWORD_FILE":"password"}}]"#,
    ]) else {
        return;
    };

    for expected in ["key: postgres-password", "path: password", "mode: 256"] {
        assert!(
            rendered.contains(expected),
            "rendered Secret volume item should preserve configured field {expected}"
        );
    }
}

#[test]
fn rendered_chart_preserves_custom_secret_mount_key_for_mysql() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.env.APP_DATABASE__BACKEND=mysql",
        "--set",
        "statuslist.env.APP_DATABASE__HOST=mysql.example.internal",
        "--set",
        "statuslist.image.repository=example.com/status-list-server",
        "--set",
        "statuslist.image.tag=mysql",
        "--set-json",
        r#"statuslist.secretMounts=[{"name":"database-credentials","secretName":"customer-db-secret","mountPath":"/var/run/status-list-server/database","items":[{"key":"postgres-password","path":"password"}],"fileEnv":{"APP_DATABASE__PASSWORD_FILE":"password"}}]"#,
    ]) else {
        return;
    };

    assert!(
        rendered.contains("secretName: customer-db-secret")
            && rendered.contains("key: postgres-password")
            && rendered.contains("path: password"),
        "custom MySQL secret mounts must keep their configured Secret key"
    );
}

#[test]
fn rendered_chart_rejects_mysql_backend_when_postgres_subchart_is_still_enabled() {
    let Some(output) = render_helm_chart_defaults_failure(&[
        "--set",
        "statuslist.env.APP_DATABASE__BACKEND=mysql",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr).contains("set postgres.enabled=false"),
        "helm template should name the required fix when MySQL backend is selected with PostgreSQL still enabled"
    );
}

#[test]
fn rendered_chart_rejects_mysql_enabled_as_a_subchart_switch() {
    let Some(output) = render_helm_failure(&[
        "--set",
        "mysql.enabled=true",
        "--set",
        "statuslist.env.APP_DATABASE__BACKEND=mysql",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr).contains(
            "mysql.enabled is not supported because this chart does not vendor a MySQL database"
        ),
        "helm template should reject mysql.enabled instead of implying this chart deploys MySQL"
    );
}

#[test]
fn rendered_chart_rejects_enabled_postgres_with_mysql_backend() {
    let Some(output) = render_helm_failure(&[
        "--set",
        "postgres.enabled=true",
        "--set",
        "statuslist.env.APP_DATABASE__BACKEND=mysql",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr).contains(
            "postgres.enabled=true requires statuslist.env.APP_DATABASE__BACKEND=postgres"
        ),
        "helm template should reject an enabled PostgreSQL backend with MySQL app config"
    );
}

#[test]
fn rendered_chart_preserves_default_secret_mount_key_for_externally_managed_mysql_secret() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.fallbackSecret.enabled=false",
        "--set",
        "externalSecret.enabled=false",
        "--set",
        "statuslist.env.APP_DATABASE__BACKEND=mysql",
        "--set",
        "statuslist.env.APP_DATABASE__HOST=mysql.example.internal",
        "--set",
        "statuslist.image.repository=example.com/status-list-server",
        "--set",
        "statuslist.image.tag=mysql",
    ]) else {
        return;
    };

    assert!(
        !rendered.contains("kind: Secret\nmetadata:\n  # Single supported fallback secret name"),
        "fallback Secret should not render in externally managed Secret mode"
    );
    assert!(
        rendered.contains("secretName: statuslist-secret")
            && rendered.contains("key: postgres-password")
            && rendered.contains("path: password")
            && !rendered.contains("key: database-password"),
        "MySQL must preserve the configured default mount key for externally managed Secrets"
    );
}

#[test]
fn rendered_chart_rejects_mysql_backend_without_explicit_image_tag_or_digest() {
    let Some(output) = render_helm_failure(&[
        "--set",
        "statuslist.env.APP_DATABASE__BACKEND=mysql",
        "--set",
        "statuslist.env.APP_DATABASE__HOST=mysql.example.internal",
        "--set",
        "statuslist.image.repository=example.com/status-list-server",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("set statuslist.image.tag or statuslist.image.digest"),
        "helm template should reject MySQL backend without an explicit image tag or digest"
    );
}

#[test]
fn rendered_chart_accepts_mysql_enabled_false_overlay() {
    let Some(rendered) = render_helm(&[
        "--set",
        "mysql.enabled=false",
        "--set",
        "statuslist.image.tag=explicit-postgres-tag",
    ]) else {
        return;
    };

    assert!(
        rendered.contains("image: \"ghcr.io/adorsys/status-list-server:explicit-postgres-tag\""),
        "mysql.enabled=false should not be treated as enabling an unsupported MySQL subchart"
    );
}

#[test]
fn rendered_chart_accepts_runtime_redis_cache_config() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.env.APP_CACHE__BACKEND=redis",
        "--set",
        "statuslist.env.APP_CACHE__HOST=redis.example.internal",
        "--set-string",
        "statuslist.env.APP_CACHE__TLS=true",
        "--set",
        "statuslist.secretEnv.APP_CACHE__PASSWORD.name=redis-password",
        "--set",
        "statuslist.secretEnv.APP_CACHE__PASSWORD.key=password",
    ]) else {
        return;
    };

    for expected in [
        "image: \"ghcr.io/adorsys/status-list-server:1.0.0-fscert\"",
        "name: APP_CACHE__BACKEND",
        "value: \"redis\"",
        "name: APP_CACHE__HOST",
        "value: \"redis.example.internal\"",
        "name: APP_CACHE__TLS",
        "value: \"true\"",
        "name: APP_CACHE__PASSWORD",
        "name: \"redis-password\"",
        "key: \"password\"",
    ] {
        assert!(
            rendered.contains(expected),
            "rendered Helm output is missing Redis cache field {expected}"
        );
    }
}

#[test]
fn rendered_chart_rejects_mysql_backend_without_explicit_host() {
    let Some(output) = render_helm_failure(&[
        "--set",
        "statuslist.env.APP_DATABASE__BACKEND=mysql",
        "--set",
        "statuslist.image.tag=mysql",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr).contains("APP_DATABASE__HOST must be set"),
        "helm template should reject external MySQL without an explicit host"
    );
}

#[test]
fn rendered_chart_rejects_mysql_network_policy_without_database_egress() {
    let Some(output) = render_helm_failure(&[
        "--set",
        "statuslist.env.APP_DATABASE__BACKEND=mysql",
        "--set",
        "statuslist.env.APP_DATABASE__HOST=mysql.example.internal",
        "--set",
        "statuslist.image.tag=mysql",
        "--set",
        "statuslist.networkPolicy.enabled=true",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("statuslist.networkPolicy.databaseEgress must be set"),
        "helm template should reject MySQL NetworkPolicy without an explicit database egress peer"
    );
}

#[test]
fn rendered_chart_allows_redis_cache_egress_network_policy() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.env.APP_CACHE__BACKEND=redis",
        "--set",
        "statuslist.env.APP_CACHE__HOST=redis.example.internal",
        "--set-string",
        "statuslist.env.APP_CACHE__TLS=true",
        "--set",
        "statuslist.networkPolicy.enabled=true",
        "--set",
        "statuslist.networkPolicy.cacheEgress[0].ipBlock.cidr=10.20.0.0/24",
    ]) else {
        return;
    };

    for expected in ["port: 6380", "cidr: 10.20.0.0/24"] {
        assert!(
            rendered.contains(expected),
            "rendered Helm output is missing cache egress field {expected}"
        );
    }
}

#[test]
fn rendered_chart_rejects_redis_network_policy_without_cache_egress() {
    let Some(output) = render_helm_failure(&[
        "--set",
        "statuslist.env.APP_CACHE__BACKEND=redis",
        "--set",
        "statuslist.env.APP_CACHE__HOST=redis.example.internal",
        "--set",
        "statuslist.networkPolicy.enabled=true",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("statuslist.networkPolicy.cacheEgress must be set"),
        "helm template should reject Redis cache NetworkPolicy without an explicit cache egress peer"
    );
}

#[test]
fn rendered_chart_rejects_otlp_endpoint_network_policy_without_telemetry_egress() {
    let Some(output) = render_helm_failure(&[
        "--set",
        "statuslist.env.OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector.monitoring.svc.cluster.local:4317",
        "--set",
        "statuslist.networkPolicy.enabled=true",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("statuslist.networkPolicy.telemetryEgress must name the Collector"),
        "helm template should reject an OTLP endpoint the NetworkPolicy would block"
    );
}

#[test]
fn rendered_chart_allows_https_otlp_endpoint_without_telemetry_egress() {
    for endpoint in [
        "https://otlp.example.com",
        "https://otlp.example.com:443/v1",
    ] {
        let Some(rendered) = render_helm(&[
            "--set",
            &format!("statuslist.env.OTEL_EXPORTER_OTLP_ENDPOINT={endpoint}"),
            "--set",
            "statuslist.networkPolicy.enabled=true",
        ]) else {
            return;
        };

        assert!(
            !rendered.contains("port: 4317"),
            "{endpoint} leaves through the HTTPS egress and needs no OTLP rule"
        );
    }
}

#[test]
fn rendered_chart_resolves_empty_database_env_values_to_helper_defaults() {
    let Some(rendered) = helm_template_chart_defaults(&[
        "--set-string",
        "statuslist.env.APP_DATABASE__BACKEND=",
        "--set-string",
        "statuslist.env.APP_DATABASE__HOST=",
    ]) else {
        return;
    };

    assert!(
        rendered.status.success(),
        "helm template failed: {}",
        String::from_utf8_lossy(&rendered.stderr)
    );
    let rendered =
        String::from_utf8(rendered.stdout).expect("helm template output should be valid UTF-8");

    for expected in [
        "until nc -z status-list-server-postgres.statuslist.svc.cluster.local 5432; do",
        "name: APP_DATABASE__BACKEND\n              value: \"postgres\"",
        "name: APP_DATABASE__HOST\n              value: \"status-list-server-postgres.statuslist.svc.cluster.local\"",
    ] {
        assert!(
            rendered.contains(expected),
            "empty database env value should resolve consistently to {expected}"
        );
    }
}

#[test]
fn rendered_chart_supports_database_password_mount_after_secret_migration() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.secretMounts[0].items[0].key=database-password",
    ]) else {
        return;
    };

    assert!(
        rendered.contains("key: database-password"),
        "operators must be able to switch the mounted password key after their Secret contains database-password"
    );
}

#[test]
fn rendered_chart_supports_database_password_secret_key_default() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.database.passwordSecretKey=database-password",
    ]) else {
        return;
    };

    assert!(
        rendered.contains("key: database-password"),
        "statuslist.database.passwordSecretKey should control the default database password mount"
    );
}

#[test]
fn rendered_chart_default_mount_is_safe_for_legacy_external_secret() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.fallbackSecret.enabled=false",
        "--set",
        "externalSecret.enabled=false",
    ]) else {
        return;
    };

    assert!(
        !rendered.contains("kind: Secret\nmetadata:\n  # Single supported fallback secret name"),
        "fallback Secret should not render in externally managed Secret mode"
    );
    assert!(
        rendered.contains("secretName: statuslist-secret")
            && rendered.contains("key: postgres-password")
            && rendered.contains("path: password"),
        "default mount must remain compatible with externally managed Secrets that only contain postgres-password"
    );
}

#[test]
fn rendered_chart_rejects_external_secret_missing_mounted_database_key() {
    let Some(output) = render_helm_failure(&[
        "--set",
        "externalSecret.enabled=true",
        "--set",
        "statuslist.fallbackSecret.enabled=false",
        "--set",
        "secretStore.enabled=true",
        "--set",
        "secretStore.provider=gcp",
        "--set",
        "secretStore.gcp.projectID=my-project-id",
        "--set-json",
        "externalSecret.spec.target.template=null",
        "--set-json",
        r#"externalSecret.spec.data=[{"secretKey":"database-password","remoteRef":{"key":"statuslist-database-password"}}]"#,
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr).contains("must emit key \"postgres-password\""),
        "helm template should reject ESO mappings that do not emit the mounted password key"
    );
}

#[test]
fn rendered_chart_accepts_external_secret_empty_template_overlay_with_data_keys() {
    let Some(rendered) = render_helm(&[
        "--set",
        "externalSecret.enabled=true",
        "--set",
        "statuslist.fallbackSecret.enabled=false",
        "--set",
        "secretStore.enabled=true",
        "--set",
        "secretStore.provider=gcp",
        "--set",
        "secretStore.gcp.projectID=my-project-id",
        "--set-json",
        r#"externalSecret.spec.target={"name":"statuslist-secret","creationPolicy":"Owner","template":{}}"#,
        "--set-json",
        r#"externalSecret.spec.data=[{"secretKey":"postgres-password","remoteRef":{"key":"statuslist-database-password"}}]"#,
    ]) else {
        return;
    };

    assert!(
        rendered.contains("secretKey: postgres-password"),
        "an empty ESO target.template overlay should not hide spec.data keys during validation"
    );
}

#[test]
fn rendered_chart_skips_external_secret_key_check_for_template_from() {
    let Some(rendered) = render_helm(&[
        "--set",
        "externalSecret.enabled=true",
        "--set",
        "statuslist.fallbackSecret.enabled=false",
        "--set",
        "secretStore.enabled=true",
        "--set",
        "secretStore.provider=gcp",
        "--set",
        "secretStore.gcp.projectID=my-project-id",
        "--set-json",
        r#"externalSecret.spec.target={"name":"statuslist-secret","creationPolicy":"Owner","template":{"templateFrom":[{"configMap":{"name":"statuslist-secret-template","items":[{"key":"secret-template"}]}}]}}"#,
        "--set-json",
        r#"externalSecret.spec.data=[{"secretKey":"raw-password","remoteRef":{"key":"statuslist-database-password"}}]"#,
    ]) else {
        return;
    };

    assert!(
        rendered.contains("templateFrom:") && rendered.contains("secretKey: raw-password"),
        "templateFrom can emit the mounted key, so the chart should not reject it as missing"
    );
}

#[test]
fn rendered_chart_rejects_external_secret_replace_template_missing_mounted_key() {
    let Some(output) = render_helm_failure(&[
        "--set",
        "externalSecret.enabled=true",
        "--set",
        "statuslist.fallbackSecret.enabled=false",
        "--set",
        "secretStore.enabled=true",
        "--set",
        "secretStore.provider=gcp",
        "--set",
        "secretStore.gcp.projectID=my-project-id",
        "--set-string",
        "statuslist.secretMounts[0].items[0].key=other-password",
        "--set-string",
        "externalSecret.spec.target.template.data.unrelated=value",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr).contains("must emit key \"other-password\""),
        "ESO template mergePolicy=Replace should validate the final Secret keys, not fetched input keys"
    );
}

#[test]
fn rendered_chart_rejects_uppercase_database_backend() {
    let Some(output) =
        render_helm_failure(&["--set", "statuslist.env.APP_DATABASE__BACKEND=MYSQL"])
    else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("statuslist.env.APP_DATABASE__BACKEND must be either postgres or mysql"),
        "helm template should reject backend values that the application enum would reject"
    );
}

#[test]
fn rendered_chart_rejects_integer_env_values() {
    let arg = "statuslist.env.APP_TOKEN_BYTES_CACHE__MAX_CAPACITY=2592000";
    let Some(output) = render_helm_failure(&["--set", arg]) else {
        return;
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("got number, want null or string")
            || stderr.contains("got number, want string")
            || stderr.contains("Expected: string, given: integer")
            || stderr.contains("Expected: [string,null], given: integer"),
        "integer APP_TOKEN_BYTES_CACHE__MAX_CAPACITY must be rejected by the string-typed env schema, or Helm renders 2592000 as 2.592e+06 and the u64 parse fails: {stderr}"
    );
    assert!(
        stderr.contains("/statuslist/env/APP_TOKEN_BYTES_CACHE__MAX_CAPACITY")
            || stderr.contains("statuslist.env.APP_TOKEN_BYTES_CACHE__MAX_CAPACITY"),
        "the schema error must name the offending env key APP_TOKEN_BYTES_CACHE__MAX_CAPACITY: {stderr}"
    );
}

#[test]
fn rendered_chart_rejects_non_chart_database_backends() {
    for backend in ["sqlite", "memory"] {
        let arg = format!("statuslist.env.APP_DATABASE__BACKEND={backend}");
        let Some(output) = render_helm_failure(&["--set", &arg]) else {
            return;
        };

        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("statuslist.env.APP_DATABASE__BACKEND must be either postgres or mysql"),
            "helm template should reject {backend} because the chart only supports postgres/mysql wiring"
        );
    }
}

#[test]
fn rendered_chart_fallback_secret_publishes_database_and_legacy_password_keys() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.fallbackSecret.stringData.database-password=fixed-password",
    ]) else {
        return;
    };

    for expected in [
        "database-password: \"fixed-password\"",
        "postgres-password: \"fixed-password\"",
    ] {
        assert!(
            rendered.contains(expected),
            "rendered fallback Secret is missing compatible password key {expected}"
        );
    }
}

#[test]
fn rendered_chart_fallback_secret_accepts_legacy_postgres_password_key() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.fallbackSecret.stringData.postgres-password=legacy-password",
    ]) else {
        return;
    };

    for expected in [
        "database-password: \"legacy-password\"",
        "postgres-password: \"legacy-password\"",
    ] {
        assert!(
            rendered.contains(expected),
            "rendered fallback Secret did not preserve legacy password compatibility for {expected}"
        );
    }
}

#[test]
fn rendered_chart_renders_database_query() {
    let Some(rendered) = render_helm(&[
        "--set-string",
        "statuslist.env.APP_DATABASE__PORT=5432",
        "--set-string",
        "statuslist.env.APP_DATABASE__QUERY=sslmode=verify-full&sslrootcert=/var/run/postgres/ca.crt",
    ]) else {
        return;
    };

    assert!(
        rendered.contains(
            "name: APP_DATABASE__QUERY\n              value: \"sslmode=verify-full&sslrootcert=/var/run/postgres/ca.crt\""
        ),
        "rendered Helm output must preserve operator-provided database query"
    );
}

#[test]
fn rendered_chart_rejects_assembled_database_url_env() {
    let Some(output) = render_helm_failure(&[
        "--set-string",
        "statuslist.env.APP_DATABASE__PORT=5432",
        "--set-string",
        "statuslist.env.APP_DATABASE__URL=postgres://user:pass@db:5432/status-list",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("statuslist.env.APP_DATABASE__URL is not supported"),
        "helm template should explain that assembled database URLs are not supported"
    );
}

#[test]
fn rendered_chart_rejects_plain_database_password_env() {
    let Some(output) = render_helm_failure(&[
        "--set-string",
        "statuslist.env.APP_DATABASE__PORT=5432",
        "--set-string",
        "statuslist.env.APP_DATABASE__PASSWORD=plain-secret",
    ]) else {
        return;
    };

    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("statuslist.env.APP_DATABASE__PASSWORD must not be set as a plain env value"),
        "helm template should explain that plain database passwords are not supported"
    );
}

#[test]
fn rendered_chart_uses_default_database_port() {
    let Some(rendered) = render_helm(&[]) else {
        return;
    };

    assert!(
        rendered.contains("name: APP_DATABASE__PORT\n              value: \"5432\""),
        "rendered Helm output must use default database port 5432 from values.yaml"
    );
}

#[test]
fn rendered_chart_does_not_duplicate_watcher_poll_interval() {
    let Some(rendered) = render_helm(&[
        "--set-string",
        "statuslist.env.APP_WATCHER__POLL_INTERVAL_SECS=45",
        "--set",
        "statuslist.watcher.pollIntervalSecs=60",
    ]) else {
        return;
    };

    assert_eq!(
        rendered
            .matches("name: APP_WATCHER__POLL_INTERVAL_SECS")
            .count(),
        1,
        "rendered Helm output must not duplicate watcher poll interval env vars"
    );
    assert!(
        rendered.contains("name: APP_WATCHER__POLL_INTERVAL_SECS\n              value: \"45\""),
        "explicit statuslist.env watcher poll interval should take precedence"
    );
}

#[test]
fn rendered_chart_rejects_zero_string_token_lifetime() {
    let Some(output) = render_helm_failure(&[
        "--set-string",
        "statuslist.env.APP_STATUS_LIST__TOKEN_EXP_SECS=0",
    ]) else {
        return;
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("TOKEN_EXP_SECS") && stderr.contains("pattern"),
        "helm should reject string APP_STATUS_LIST__TOKEN_EXP_SECS=0, stderr: {stderr}"
    );

    let Some(output) = render_helm_failure(&[
        "--set-string",
        "statuslist.env.APP_STATUS_LIST__TOKEN_TTL_SECS=0",
    ]) else {
        return;
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("TOKEN_TTL_SECS") && stderr.contains("pattern"),
        "helm should reject string APP_STATUS_LIST__TOKEN_TTL_SECS=0, stderr: {stderr}"
    );
}

#[test]
fn rendered_chart_rejects_numeric_zero_token_lifetime() {
    let Some(output) =
        render_helm_failure(&["--set", "statuslist.env.APP_STATUS_LIST__TOKEN_EXP_SECS=0"])
    else {
        return;
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("TOKEN_EXP_SECS")
            && (stderr.contains("minimum")
                || stderr.contains("Must be greater than or equal to 1")),
        "helm should reject numeric APP_STATUS_LIST__TOKEN_EXP_SECS=0, stderr: {stderr}"
    );

    let Some(output) =
        render_helm_failure(&["--set", "statuslist.env.APP_STATUS_LIST__TOKEN_TTL_SECS=0"])
    else {
        return;
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("TOKEN_TTL_SECS")
            && (stderr.contains("minimum")
                || stderr.contains("Must be greater than or equal to 1")),
        "helm should reject numeric APP_STATUS_LIST__TOKEN_TTL_SECS=0, stderr: {stderr}"
    );
}

#[test]
fn rendered_chart_accepts_string_token_lifetime() {
    let Some(rendered) = render_helm(&[
        "--set-string",
        "statuslist.env.APP_STATUS_LIST__TOKEN_EXP_SECS=1800",
        "--set-string",
        "statuslist.env.APP_STATUS_LIST__TOKEN_TTL_SECS=600",
    ]) else {
        return;
    };
    for expected in [
        "name: APP_STATUS_LIST__TOKEN_EXP_SECS\n              value: \"1800\"",
        "name: APP_STATUS_LIST__TOKEN_TTL_SECS\n              value: \"600\"",
    ] {
        assert!(
            rendered.contains(expected),
            "rendered Helm output is missing injected token lifetime env var {expected}"
        );
    }
}

#[test]
fn rendered_chart_supports_gke_workload_identity_dns_example() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.image.tag=1.2.0-gcp",
        "--set",
        "statuslist.env.APP_SERVER__CERT__DNS__PROVIDER=gcloud",
        "--set",
        "statuslist.env.APP_SERVER__CERT__DNS__GCLOUD__PROJECT_ID=dns-project-id",
        "--set",
        "serviceAccount.annotations.iam\\.gke\\.io/gcp-service-account=status-list-server@dns-project-id.iam.gserviceaccount.com",
    ]) else {
        return;
    };

    for expected in [
        "image: \"ghcr.io/adorsys/status-list-server:1.2.0-gcp\"",
        "iam.gke.io/gcp-service-account: status-list-server@dns-project-id.iam.gserviceaccount.com",
        "name: APP_SERVER__CERT__DNS__PROVIDER\n              value: \"gcloud\"",
        "name: APP_SERVER__CERT__DNS__GCLOUD__PROJECT_ID\n              value: \"dns-project-id\"",
    ] {
        assert!(
            rendered.contains(expected),
            "rendered Helm output is missing GKE Workload Identity field {expected}"
        );
    }
}

#[test]
fn rendered_chart_supports_aks_workload_identity_dns_example() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.image.tag=1.2.0-azure",
        "--set-string",
        "statuslist.podLabels.azure\\.workload\\.identity/use=true",
        "--set",
        "statuslist.env.APP_SERVER__CERT__DNS__PROVIDER=azure",
        "--set",
        "statuslist.env.APP_SERVER__CERT__DNS__AZURE__SUBSCRIPTION_ID=subscription-id",
        "--set",
        "statuslist.env.APP_SERVER__CERT__DNS__AZURE__RESOURCE_GROUP=dns-resource-group",
        "--set",
        "serviceAccount.annotations.azure\\.workload\\.identity/client-id=00000000-0000-0000-0000-000000000000",
    ]) else {
        return;
    };

    for expected in [
        "image: \"ghcr.io/adorsys/status-list-server:1.2.0-azure\"",
        "azure.workload.identity/use: \"true\"",
        "azure.workload.identity/client-id: 00000000-0000-0000-0000-000000000000",
        "name: APP_SERVER__CERT__DNS__PROVIDER\n              value: \"azure\"",
        "name: APP_SERVER__CERT__DNS__AZURE__SUBSCRIPTION_ID\n              value: \"subscription-id\"",
        "name: APP_SERVER__CERT__DNS__AZURE__RESOURCE_GROUP\n              value: \"dns-resource-group\"",
    ] {
        assert!(
            rendered.contains(expected),
            "rendered Helm output is missing AKS Workload Identity field {expected}"
        );
    }
}

fn helm_documents(rendered: &str) -> Vec<serde_json::Value> {
    rendered
        .split("\n---")
        .map(|document| serde_saphyr::from_str(document).expect("rendered YAML is valid"))
        .filter(|document: &serde_json::Value| !document.is_null())
        .collect()
}

/// The developer portal's admin callers: its server and reminders pods, never its migration job.
fn portal_admin_peer() -> serde_json::Value {
    serde_json::json!({
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "status-list-portal"}},
        "podSelector": {
            "matchLabels": {"app.kubernetes.io/name": "status-list-portal"},
            "matchExpressions": [{
                "key": "app.kubernetes.io/component",
                "operator": "In",
                "values": ["server", "reminders"]
            }]
        }
    })
}

#[test]
fn hosted_ingress_isolates_admin_with_shared_and_separate_hostnames() {
    for management_host in ["", "management.sandbox.invalid"] {
        let Some(rendered) = render_helm(&[
            "-f",
            "deploy/helm/chart/values-hosted.yaml",
            "--set",
            "statuslist.ingress.externalDnsHostname=sandbox.invalid",
            "--set",
            "statuslist.ingress.tls.secretName=sandbox-edge-tls",
            "--set",
            "statuslist.env.APP_MANAGEMENT_AUTH__AUDIENCES=https://sandbox.invalid/api/v1",
            "--set",
            &format!("statuslist.ingress.management.hostname={management_host}"),
            "--set",
            &format!(
                "statuslist.ingress.management.tls.secretName={}",
                if management_host.is_empty() {
                    ""
                } else {
                    "sandbox-management-tls"
                }
            ),
            "--set",
            "statuslist.service.managementPort=18001",
            "--set",
            "statuslist.service.adminPort=18002",
        ]) else {
            return;
        };
        let documents = helm_documents(&rendered);
        let ingresses = of_kind(&documents, "Ingress");
        let shared = management_host.is_empty();
        assert_eq!(ingresses.len(), if shared { 3 } else { 2 });
        for ingress in ingresses {
            let name = ingress["metadata"]["name"].as_str().unwrap();
            let management = name.ends_with("-management-ingress");
            let master = name.ends_with("status-list-server-ingress");
            let annotations = &ingress["metadata"]["annotations"];
            let rule = &ingress["spec"]["rules"][0];
            assert_eq!(ingress["spec"]["ingressClassName"], "hosted-sandbox");
            assert_eq!(
                rule["host"],
                if management && !shared {
                    management_host
                } else {
                    "sandbox.invalid"
                }
            );
            if shared {
                // One master owns the host and TLS; each path set is a minion.
                assert_eq!(
                    annotations["nginx.org/mergeable-ingress-type"],
                    if master { "master" } else { "minion" }
                );
            } else {
                assert!(
                    annotations
                        .get("nginx.org/mergeable-ingress-type")
                        .is_none()
                );
            }
            let paths = rule["http"]["paths"].as_array();
            if master && shared {
                assert!(paths.is_none(), "a master Ingress cannot carry paths");
            }
            for path in paths.into_iter().flatten() {
                assert_eq!(
                    path["backend"]["service"]["port"]["number"],
                    if management { 18001 } else { 8081 }
                );
                assert_eq!(
                    path["path"],
                    if management {
                        "/api/v1/(status-lists/[^/]+/(statuses|allocations)|credentials)$"
                    } else {
                        "/"
                    }
                );
            }
            // Minions inherit the master's limits unless they set their own.
            if master || management {
                assert_eq!(
                    annotations["nginx.org/limit-req-rate"],
                    if management { "10r/s" } else { "100r/s" }
                );
                assert_eq!(
                    annotations["nginx.org/limit-req-burst"],
                    if management { "50" } else { "500" }
                );
                assert_eq!(annotations["nginx.org/limit-req-no-delay"], "true");
            }
            if management {
                assert_eq!(annotations["nginx.org/path-regex"], "case_insensitive");
                assert_eq!(annotations["nginx.org/client-max-body-size"], "2m");
            }
            // Redirects only take effect on the master or a plain Ingress.
            let redirects = !shared || master;
            assert_eq!(
                annotations.get("nginx.org/ssl-redirect").is_some(),
                redirects && !management,
                "{name}"
            );
            assert!(annotations.get("nginx.org/redirect-to-https").is_none());
            let tls = &ingress["spec"]["tls"];
            if shared && !master {
                assert!(tls.is_null(), "{name}: minions must not carry TLS");
            } else {
                assert_eq!(
                    tls[0]["secretName"],
                    if management {
                        "sandbox-management-tls"
                    } else {
                        "sandbox-edge-tls"
                    }
                );
                assert_eq!(
                    tls[0]["hosts"],
                    serde_json::json!([if management {
                        management_host
                    } else {
                        "sandbox.invalid"
                    }])
                );
            }
        }
        let env = rendered_env(&rendered);
        assert!(env.contains(&("APP_SERVER__PROFILE".into(), "hosted".into())));
        assert!(env.contains(&("APP_DATABASE__BACKEND".into(), "postgres".into())));
        assert!(env.contains(&(
            "APP_ADMIN_AUTH__AUDIENCES".into(),
            "https://statuslist.test.example/admin".into()
        )));
        assert!(env.contains(&(
            "APP_RATE_LIMIT__TRUSTED_PROXIES".into(),
            "10.244.0.0/16".into()
        )));
        assert!(env.contains(&(
            "APP_RATE_LIMIT__CLIENT_IP_SOURCE".into(),
            "rightmost_x_forwarded_for".into()
        )));
        assert!(env.contains(&(
            "APP_RATE_LIMIT__PERMISSIVE_BURST_SIZE".into(),
            "1000".into()
        )));
        assert!(env.contains(&(
            "APP_SERVER__CERT__STORE__SIGNING_KEY_PATH".into(),
            "/var/run/status-list-server/signing/tls.key".into()
        )));
    }
}

#[test]
fn hosted_policy_scopes_admin_and_conditionally_allows_prometheus() {
    for monitor in ["true", "false"] {
        let Some(rendered) = render_helm(&[
            "-f",
            "deploy/helm/chart/values-hosted.yaml",
            "--set",
            "statuslist.ingress.externalDnsHostname=sandbox.invalid",
            "--set",
            "statuslist.ingress.tls.secretName=sandbox-edge-tls",
            "--set",
            "statuslist.env.APP_MANAGEMENT_AUTH__AUDIENCES=https://sandbox.invalid/api/v1",
            "--set",
            &format!("serviceMonitor.enabled={monitor}"),
        ]) else {
            return;
        };
        let documents = helm_documents(&rendered);
        let policy = documents
            .iter()
            .find(|doc| doc["kind"] == "NetworkPolicy")
            .unwrap();
        let ingress = policy["spec"]["ingress"].as_array().unwrap();
        let admin = ingress
            .iter()
            .find(|rule| rule["ports"][0]["port"] == 8002)
            .unwrap();
        let peers = admin["from"].as_array().unwrap();
        assert_eq!(peers.len(), if monitor == "true" { 2 } else { 1 });
        assert_eq!(peers[0], portal_admin_peer());
        if monitor == "true" {
            assert_eq!(
                peers[1],
                serde_json::json!({
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "prometheus"}}
                })
            );
        }
        for port in [8000, 8001] {
            let rule = ingress
                .iter()
                .find(|rule| rule["ports"][0]["port"] == port)
                .unwrap();
            assert_eq!(
                rule["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
                "ingress-nginx-hosted"
            );
            assert_eq!(
                rule["from"][0]["podSelector"]["matchLabels"]["app.kubernetes.io/component"],
                "controller"
            );
            assert_eq!(
                rule["from"][0]["podSelector"]["matchLabels"]["app.kubernetes.io/instance"],
                "hosted-sandbox-ingress"
            );
        }
        let deployment = documents
            .iter()
            .find(|doc| doc["kind"] == "Deployment")
            .unwrap();
        let probe =
            &deployment["spec"]["template"]["spec"]["containers"][0]["readinessProbe"]["httpGet"];
        assert_eq!(probe["path"], "/health/ready");
        assert_eq!(probe["port"], "admin");
    }
}

#[test]
fn hosted_edge_overwrites_untrusted_forwarded_headers() {
    let controller: serde_json::Value =
        serde_saphyr::from_str(include_str!("../deploy/helm/ingress-nginx-hosted.yaml")).unwrap();
    for key in [
        "use-forwarded-headers",
        "compute-full-forwarded-for",
        "enable-real-ip",
        "use-proxy-protocol",
    ] {
        assert_eq!(controller["controller"]["config"][key], "false");
    }
    assert_eq!(
        controller["controller"]["service"]["externalTrafficPolicy"],
        "Local"
    );
    assert_eq!(controller["controller"]["ingressClass"], "hosted-sandbox");
    assert_eq!(
        controller["controller"]["ingressClassResource"]["name"],
        "hosted-sandbox"
    );
    assert_eq!(
        controller["controller"]["ingressClassResource"]["default"],
        false
    );
    assert_eq!(
        controller["controller"]["ingressClassResource"]["controllerValue"],
        "k8s.io/hosted-sandbox-ingress-nginx"
    );
}

#[test]
fn hosted_ingress_requires_explicit_hostname_and_tls() {
    for extra in [
        vec![],
        vec![
            "--set",
            "statuslist.ingress.externalDnsHostname=sandbox.invalid",
        ],
    ] {
        let mut args = vec![
            "-f",
            "deploy/helm/chart/values-hosted.yaml",
            "--set",
            "statuslist.env.APP_MANAGEMENT_AUTH__AUDIENCES=https://sandbox.invalid/api/v1",
        ];
        args.extend(extra);
        let Some(output) = helm_template(&args) else {
            return;
        };
        assert!(
            !output.status.success(),
            "hosted ingress must reject missing site values"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("hosted ingress requires"));
    }
}

#[test]
fn hosted_separate_management_host_requires_explicit_tls_secret() {
    let Some(output) = helm_template(&[
        "-f",
        "deploy/helm/chart/values-hosted.yaml",
        "--set",
        "statuslist.ingress.externalDnsHostname=sandbox.invalid",
        "--set",
        "statuslist.ingress.tls.secretName=sandbox-edge-tls",
        "--set",
        "statuslist.ingress.management.hostname=management.sandbox.invalid",
    ]) else {
        return;
    };
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("requires statuslist.ingress.management.tls.secretName")
    );
}

#[test]
fn separate_management_host_requires_own_tls_secret_in_every_profile() {
    for overlay in ["values-aws.yaml", "values-hosted.yaml"] {
        let overlay = format!("deploy/helm/chart/{overlay}");
        let Some(output) = render_helm_failure(&[
            "-f",
            &overlay,
            "--set",
            "statuslist.env.APP_MANAGEMENT_AUTH__AUDIENCES=https://ci.invalid/api/v1",
            "--set",
            "statuslist.env.APP_ADMIN_AUTH__AUDIENCES=https://ci.invalid/admin",
            "--set",
            "statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=10.244.0.0/16",
            "--set",
            "statuslist.issuerRegistry.volume.configMap.name=ci-issuers",
            "--set",
            "statuslist.ingress.externalDnsHostname=statuslist.example.org",
            "--set",
            "statuslist.ingress.tls.secretName=statuslist-tls",
            "--set",
            "statuslist.ingress.management.enabled=true",
            "--set",
            "statuslist.ingress.management.hostname=management.example.org",
        ]) else {
            return;
        };
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("requires statuslist.ingress.management.tls.secretName"),
            "{overlay}"
        );
    }
}

#[test]
fn hosted_deployment_requires_admin_audience_and_trusted_controller_addresses() {
    for (missing, expected) in [
        (
            "statuslist.env.APP_ADMIN_AUTH__AUDIENCES=",
            "hosted deployment requires statuslist.env.APP_ADMIN_AUTH__AUDIENCES",
        ),
        (
            "statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=",
            "hosted management ingress requires statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES",
        ),
    ] {
        let Some(output) = helm_template(&[
            "-f",
            "deploy/helm/chart/values-hosted.yaml",
            "--set",
            "statuslist.ingress.externalDnsHostname=sandbox.invalid",
            "--set",
            "statuslist.ingress.tls.secretName=sandbox-edge-tls",
            "--set-string",
            missing,
        ]) else {
            return;
        };
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(expected));
    }
}

#[test]
fn hosted_edge_requires_forwarded_keying_and_edge_only_policy_peers() {
    for (flag, setting, expected) in [
        (
            "--set",
            "statuslist.env.APP_RATE_LIMIT__CLIENT_IP_SOURCE=connect_info",
            "hosted ingress requires \
             statuslist.env.APP_RATE_LIMIT__CLIENT_IP_SOURCE=rightmost_x_forwarded_for",
        ),
        (
            "--set",
            "statuslist.env.APP_RATE_LIMIT__CLIENT_IP_SOURCE=null,\
             statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=,\
             statuslist.ingress.management.enabled=false",
            "hosted ingress requires \
             statuslist.env.APP_RATE_LIMIT__CLIENT_IP_SOURCE=rightmost_x_forwarded_for",
        ),
        (
            "--set",
            "statuslist.networkPolicy.ingress=null",
            "hosted NetworkPolicy requires public edge peers",
        ),
        (
            "--set",
            "statuslist.networkPolicy.managementIngress=null",
            "hosted NetworkPolicy requires management edge peers",
        ),
        (
            "--set-json",
            "statuslist.networkPolicy.ingress=[{}]",
            "every edge peer to name a podSelector",
        ),
        (
            "--set-json",
            r#"statuslist.networkPolicy.ingress=[{"namespaceSelector":{}}]"#,
            "does not allow an unrestricted namespaceSelector",
        ),
        (
            "--set-json",
            r#"statuslist.networkPolicy.managementIngress=[{"ports":[]}]"#,
            "every edge peer to name a podSelector",
        ),
    ] {
        let Some(output) = render_helm_failure(&[
            "-f",
            "deploy/helm/chart/values-hosted.yaml",
            "--set",
            "statuslist.ingress.externalDnsHostname=sandbox.invalid",
            "--set",
            "statuslist.ingress.tls.secretName=sandbox-edge-tls",
            "--set",
            "statuslist.env.APP_MANAGEMENT_AUTH__AUDIENCES=https://sandbox.invalid/api/v1",
            flag,
            setting,
        ]) else {
            return;
        };
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{setting}: {stderr}");
    }
}

#[test]
fn hosted_scan_script_rejects_exposure_and_missing_authentication() {
    let python = Command::new("python3").arg("--version").output();
    if !python.is_ok_and(|output| output.status.success()) {
        if env::var_os("CI").is_some() {
            panic!("python3 is required for hosted scan tests in CI");
        }
        eprintln!("skipping hosted scan tests because python3 is not installed");
        return;
    }
    let output = Command::new("python3")
        .args([
            "-m",
            "unittest",
            "discover",
            "-s",
            "scripts",
            "-p",
            "test_check_hosted_sandbox.py",
        ])
        .output()
        .expect("failed to start hosted scan tests");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

const GATEWAY_MODE: [&str; 8] = [
    "--set",
    "statuslist.gateway.enabled=true",
    "--set",
    "statuslist.gateway.parentRefs[0].name=statuslist",
    "--set",
    "statuslist.gateway.parentRefs[0].namespace=envoy-gateway-system",
    "--set",
    "statuslist.gateway.parentRefs[0].sectionName=https",
];

fn render_gateway(extra: &[&str]) -> Option<Vec<serde_json::Value>> {
    let mut args = GATEWAY_MODE.to_vec();
    args.extend_from_slice(extra);
    render_helm(&args).map(|rendered| helm_documents(&rendered))
}

fn of_kind<'a>(documents: &'a [serde_json::Value], kind: &str) -> Vec<&'a serde_json::Value> {
    documents.iter().filter(|doc| doc["kind"] == kind).collect()
}

fn named<'a>(documents: &'a [serde_json::Value], kind: &str, name: &str) -> &'a serde_json::Value {
    documents
        .iter()
        .find(|doc| doc["kind"] == kind && doc["metadata"]["name"] == name)
        .unwrap_or_else(|| panic!("no {kind} named {name}"))
}

#[test]
fn gateway_mode_off_renders_no_gateway_api_resources() {
    // A shared management host renders a master plus a public and a management minion.
    for (extra, ingresses) in [
        (vec![], 1),
        (
            vec!["--set", "statuslist.ingress.management.enabled=true"],
            3,
        ),
    ] {
        let Some(rendered) = render_helm(&extra) else {
            return;
        };
        let documents = helm_documents(&rendered);
        assert!(documents.iter().all(|doc| {
            let api_version = doc["apiVersion"].as_str().unwrap_or_default();
            !api_version.starts_with("gateway.networking.k8s.io/")
                && !api_version.starts_with("gateway.envoyproxy.io/")
        }));
        assert_eq!(of_kind(&documents, "Ingress").len(), ingresses);
    }
}

#[test]
fn ingress_dns_handoff_keeps_routes_without_claiming_the_hostname() {
    let Some(rendered) = render_helm(&[
        "--set",
        "statuslist.ingress.management.enabled=true",
        "--set",
        "statuslist.ingress.externalDnsEnabled=false",
        "--set-string",
        "statuslist.ingress.externalDnsHostname=statuslist.example.com",
    ]) else {
        return;
    };
    let documents = helm_documents(&rendered);
    for ingress in of_kind(&documents, "Ingress") {
        let annotations = &ingress["metadata"]["annotations"];
        assert_eq!(
            annotations["external-dns.alpha.kubernetes.io/ingress-hostname-source"],
            "annotation-only"
        );
        assert!(
            annotations
                .get("external-dns.alpha.kubernetes.io/hostname")
                .is_none()
        );
        assert_eq!(
            ingress["spec"]["rules"][0]["host"],
            "statuslist.example.com"
        );
    }
}

#[test]
fn gateway_mode_renders_routes_and_ingresses_independently() {
    for (management, routes, ingress_count) in [("true", 2, 3), ("false", 1, 1)] {
        for ingress_enabled in ["true", "false"] {
            let Some(documents) = render_gateway(&[
                "--set",
                &format!("statuslist.ingress.enabled={ingress_enabled}"),
                "--set",
                &format!("statuslist.ingress.management.enabled={management}"),
            ]) else {
                return;
            };
            assert_eq!(
                of_kind(&documents, "Ingress").len(),
                if ingress_enabled == "true" {
                    ingress_count
                } else {
                    0
                }
            );
            let route_names: Vec<&str> = of_kind(&documents, "HTTPRoute")
                .iter()
                .map(|route| route["metadata"]["name"].as_str().unwrap())
                .collect();
            assert_eq!(route_names.len(), routes);
            for route in of_kind(&documents, "HTTPRoute") {
                assert_eq!(
                    route["spec"]["parentRefs"],
                    serde_json::json!([{
                        "name": "statuslist",
                        "namespace": "envoy-gateway-system",
                        "sectionName": "https"
                    }])
                );
            }
            let policies = of_kind(&documents, "BackendTrafficPolicy");
            assert_eq!(policies.len(), routes);
            for policy in policies {
                let name = policy["metadata"]["name"].as_str().unwrap();
                assert!(route_names.contains(&name), "{name}");
                assert_eq!(
                    policy["spec"]["targetRefs"],
                    serde_json::json!([{
                        "group": "gateway.networking.k8s.io",
                        "kind": "HTTPRoute",
                        "name": name
                    }])
                );
            }
        }
    }
}

#[test]
fn gateway_routes_never_target_the_admin_port() {
    let Some(documents) = render_gateway(&[
        "--set",
        "statuslist.ingress.management.enabled=true",
        "--set",
        "statuslist.service.managementPort=18001",
        "--set",
        "statuslist.service.adminPort=18002",
    ]) else {
        return;
    };
    let mut backends: Vec<(String, i64)> = of_kind(&documents, "HTTPRoute")
        .iter()
        .flat_map(|route| route["spec"]["rules"].as_array().unwrap())
        .flat_map(|rule| rule["backendRefs"].as_array().unwrap())
        .map(|backend| {
            (
                backend["name"].as_str().unwrap().to_owned(),
                backend["port"].as_i64().unwrap(),
            )
        })
        .collect();
    backends.sort();
    assert_eq!(
        backends,
        [
            ("status-list-server-internal-service".to_owned(), 18001),
            ("status-list-server-service".to_owned(), 8081),
        ]
    );
}

#[test]
fn gateway_routes_match_the_ingress_hosts_and_management_path() {
    for extra in [
        vec![],
        vec!["--set-string", "global.domain=Example.COM."],
        vec![
            "--set-string",
            "statuslist.ingress.externalDnsHostname=StatusList.Example.NET",
        ],
        vec![
            "--set-string",
            "statuslist.ingress.management.hostname=Mgmt.Example.com",
        ],
    ] {
        let mut args = vec!["--set", "statuslist.ingress.management.enabled=true"];
        args.extend(extra);
        let Some(ingresses) = render_helm(&args).map(|rendered| helm_documents(&rendered)) else {
            return;
        };
        let Some(routes) = render_gateway(&args) else {
            return;
        };
        for (ingress, route, path_type) in [
            (
                "status-list-server-ingress",
                "status-list-server-route",
                "PathPrefix",
            ),
            (
                "status-list-server-management-ingress",
                "status-list-server-management-route",
                "RegularExpression",
            ),
        ] {
            // On a shared host the master has no paths; the public minion carries `/`.
            let ingress = if ingress == "status-list-server-ingress"
                && of_kind(&ingresses, "Ingress")
                    .iter()
                    .any(|doc| doc["metadata"]["name"] == "status-list-server-public-ingress")
            {
                "status-list-server-public-ingress"
            } else {
                ingress
            };
            let rule = &named(&ingresses, "Ingress", ingress)["spec"]["rules"][0];
            let route = &named(&routes, "HTTPRoute", route)["spec"];
            assert_eq!(
                route["hostnames"],
                serde_json::json!([rule["host"]]),
                "{args:?}"
            );
            let path = &route["rules"][0]["matches"][0]["path"];
            assert_eq!(path["type"], path_type);
            assert_eq!(path["value"], rule["http"]["paths"][0]["path"], "{args:?}");
        }
    }
}

#[test]
fn gateway_route_host_is_the_published_server_domain() {
    for extra in [
        vec![],
        vec!["--set-string", "global.domain=Example.COM."],
        vec![
            "--set-string",
            "statuslist.ingress.externalDnsHostname=StatusList.Example.NET",
        ],
    ] {
        let Some(rendered) = render_helm(&[GATEWAY_MODE.as_slice(), &extra].concat()) else {
            return;
        };
        let domain = rendered_env(&rendered)
            .into_iter()
            .find_map(|(name, value)| (name == "APP_SERVER__DOMAIN").then_some(value))
            .expect("APP_SERVER__DOMAIN is rendered");
        let documents = helm_documents(&rendered);
        let route = named(&documents, "HTTPRoute", "status-list-server-route");
        assert_eq!(
            route["spec"]["hostnames"],
            serde_json::json!([domain]),
            "{extra:?}"
        );
    }
}

#[test]
fn gateway_429_matches_the_too_many_requests_contract() {
    let Some(documents) = render_gateway(&["--set", "statuslist.ingress.management.enabled=true"])
    else {
        return;
    };
    let openapi: serde_json::Value =
        serde_saphyr::from_str(include_str!("../docs/openapi.yaml")).unwrap();
    let error_schema =
        jsonschema::validator_for(&openapi["components"]["schemas"]["ErrorResponse"]).unwrap();
    let contract = &openapi["components"]["responses"]["TooManyRequests"];
    let retry_after = &contract["headers"]["Retry-After"];
    assert_eq!(retry_after["required"], true);
    let retry_after_schema = jsonschema::validator_for(&retry_after["schema"]).unwrap();
    let media_types: Vec<&str> = contract["content"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let policies = of_kind(&documents, "BackendTrafficPolicy");
    assert_eq!(policies.len(), 2);
    for policy in policies {
        let overrides = policy["spec"]["responseOverride"].as_array().unwrap();
        assert_eq!(overrides.len(), 1);
        let edge = &overrides[0];
        assert_eq!(
            edge["match"]["statusCodes"],
            serde_json::json!([{"type": "Value", "value": 429}])
        );
        assert_eq!(edge["source"], "Local");
        let response = &edge["response"];
        assert_eq!(media_types, [response["contentType"].as_str().unwrap()]);
        assert_eq!(response["body"]["type"], "Inline");
        let body: serde_json::Value =
            serde_json::from_str(response["body"]["inline"].as_str().unwrap()).unwrap();
        assert!(error_schema.is_valid(&body), "{body}");
        assert_eq!(body["error"], "too_many_requests");
        let header = |name: &str| {
            response["header"]["set"]
                .as_array()
                .unwrap()
                .iter()
                .find(|header| header["name"] == name)
                .and_then(|header| header["value"].as_str())
        };
        let seconds: i64 = header("Retry-After").unwrap().parse().unwrap();
        assert!(retry_after_schema.is_valid(&serde_json::json!(seconds)));
        assert_eq!(header("Cache-Control"), Some("no-store, max-age=0"));
    }
}

#[test]
fn gateway_limits_key_every_ipv4_and_ipv6_address() {
    let cases = [
        (vec![], [100, 10], None),
        (
            vec![
                "--set",
                "statuslist.gateway.rateLimit.publicRequestsPerSecond=250",
                "--set",
                "statuslist.gateway.rateLimit.managementRequestsPerSecond=25",
            ],
            [250, 25],
            None,
        ),
        (
            vec!["--set", "statuslist.gateway.rateLimit.global.enabled=true"],
            [100, 10],
            Some(true),
        ),
        (
            vec![
                "--set",
                "statuslist.gateway.rateLimit.global.enabled=true",
                "--set",
                "statuslist.gateway.rateLimit.global.shadowMode=false",
            ],
            [100, 10],
            Some(false),
        ),
    ];
    for (extra, requests, shadow_mode) in cases {
        let mut args = vec!["--set", "statuslist.ingress.management.enabled=true"];
        args.extend(extra);
        let Some(documents) = render_gateway(&args) else {
            return;
        };
        for (route, requests) in [
            "status-list-server-route",
            "status-list-server-management-route",
        ]
        .into_iter()
        .zip(requests)
        {
            let rules = |shadow_mode: Option<bool>| {
                ["0.0.0.0/0", "::/0"]
                    .into_iter()
                    .map(|cidr| {
                        let mut rule = serde_json::json!({
                            "clientSelectors": [{"sourceCIDR": {"type": "Distinct", "value": cidr}}],
                            "limit": {"requests": requests, "unit": "Second"},
                            "xRateLimitHeaders": "Off"
                        });
                        if let Some(shadow_mode) = shadow_mode {
                            rule["shadowMode"] = serde_json::json!(shadow_mode);
                        }
                        rule
                    })
                    .collect::<serde_json::Value>()
            };
            let rate_limit = &named(&documents, "BackendTrafficPolicy", route)["spec"]["rateLimit"];
            assert_eq!(rate_limit["local"]["rules"], rules(None), "{route}");
            match shadow_mode {
                None => assert!(rate_limit.get("global").is_none(), "{route}"),
                Some(shadow_mode) => {
                    assert_eq!(rate_limit["global"]["rules"], rules(Some(shadow_mode)))
                }
            }
        }
    }
}

#[test]
fn gateway_mode_rejects_missing_parent_refs_trusted_proxies_and_bad_values() {
    let gateway = |extra: &[&'static str]| [GATEWAY_MODE.as_slice(), extra].concat();
    for (args, expected) in [
        (
            vec!["--set", "statuslist.gateway.enabled=true"],
            "statuslist.gateway.parentRefs is required",
        ),
        (
            gateway(&[
                "--set-string",
                "statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=",
            ]),
            "gateway mode requires statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES",
        ),
        (
            gateway(&[
                "--set-string",
                "statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=",
                "--set-string",
                "statuslist.env.APP_ENV=development",
                "--set-string",
                "statuslist.env.APP_TELEMETRY__ENVIRONMENT=development",
            ]),
            "gateway mode requires statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES",
        ),
        (
            gateway(&["--set", "statuslist.gateway.parentRefs[0].section=https"]),
            "section",
        ),
        (
            gateway(&[
                "--set",
                "statuslist.gateway.rateLimit.publicRequestsPerSecond=0",
            ]),
            "publicRequestsPerSecond",
        ),
    ] {
        let Some(output) = render_helm_failure(&args) else {
            return;
        };
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
}

#[test]
fn envoy_gateway_overlay_admits_only_envoy_pods() {
    let envoy = serde_json::json!([{
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "envoy-gateway-system"}},
        "podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "envoy",
            "app.kubernetes.io/component": "proxy",
            "gateway.envoyproxy.io/owning-gateway-name": "statuslist",
            "gateway.envoyproxy.io/owning-gateway-namespace": "envoy-gateway-system"
        }}
    }]);
    for base in [
        vec![],
        vec![
            "-f",
            "deploy/helm/chart/values-aws.yaml",
            "-f",
            "deploy/helm/chart/values-production.yaml",
        ],
    ] {
        let mut args = base.clone();
        args.extend(["-f", "deploy/helm/chart/values-envoy-gateway.yaml"]);
        let Some(rendered) = render_helm(&args) else {
            return;
        };
        let documents = helm_documents(&rendered);
        assert!(of_kind(&documents, "Ingress").is_empty(), "{base:?}");
        assert_eq!(of_kind(&documents, "HTTPRoute").len(), 2, "{base:?}");
        let policy = of_kind(&documents, "NetworkPolicy")[0];
        let rules = policy["spec"]["ingress"].as_array().unwrap();
        let ports: Vec<i64> = rules
            .iter()
            .map(|rule| rule["ports"][0]["port"].as_i64().unwrap())
            .collect();
        assert_eq!(ports, [8000, 8001], "{base:?}");
        for rule in rules {
            assert_eq!(rule["from"], envoy, "{base:?}");
        }
        assert!(
            rendered_env(&rendered).contains(&(
                "APP_RATE_LIMIT__CLIENT_IP_SOURCE".into(),
                "rightmost_x_forwarded_for".into()
            )),
            "{base:?}"
        );
    }
}

#[test]
fn enabled_edges_combine_only_their_public_and_management_peers() {
    let base = [
        "-f",
        "deploy/helm/chart/values-aws.yaml",
        "-f",
        "deploy/helm/chart/values-production.yaml",
        "-f",
        "deploy/helm/chart/values-fscert.yaml",
        "-f",
        "deploy/helm/chart/values-datev-staging.yaml",
    ];
    let Some(nginx_render) = render_helm(&base) else {
        return;
    };
    let mut gateway_args = base.to_vec();
    gateway_args.extend(["-f", "deploy/helm/chart/values-envoy-gateway.yaml"]);
    let gateway_render = render_helm(&gateway_args).unwrap();
    let mut overlap_args = gateway_args.clone();
    overlap_args.extend(["--set", "statuslist.ingress.enabled=true"]);
    let overlap_render = render_helm(&overlap_args).unwrap();

    let policy = |render: &str| {
        let docs = helm_documents(render);
        of_kind(&docs, "NetworkPolicy")[0]["spec"].clone()
    };
    let nginx = policy(&nginx_render);
    let gateway = policy(&gateway_render);
    let overlap = policy(&overlap_render);
    for index in [0, 1] {
        let nginx_peers = nginx["ingress"][index]["from"].as_array().unwrap();
        let gateway_peers = gateway["ingress"][index]["from"].as_array().unwrap();
        let overlap_peers = overlap["ingress"][index]["from"].as_array().unwrap();
        assert_eq!(
            overlap_peers,
            &nginx_peers
                .iter()
                .chain(gateway_peers)
                .cloned()
                .collect::<Vec<_>>()
        );
    }
    assert_eq!(overlap["ingress"][2], nginx["ingress"][2]);
    assert_eq!(overlap["egress"], nginx["egress"]);
    assert_eq!(
        of_kind(&helm_documents(&overlap_render), "Ingress").len(),
        3
    );
    assert_eq!(
        of_kind(&helm_documents(&overlap_render), "HTTPRoute").len(),
        2
    );
}

#[test]
fn envoy_gateway_overlay_restores_the_permissive_defaults_over_production() {
    let permissive = |args: &[&str]| {
        render_helm(args).map(|rendered| {
            rendered_env(&rendered)
                .into_iter()
                .filter(|(name, _)| name.starts_with("APP_RATE_LIMIT__PERMISSIVE_"))
                .collect::<Vec<_>>()
        })
    };
    let Some(defaults) = permissive(&[]) else {
        return;
    };
    let Some(production) = permissive(&[
        "-f",
        "deploy/helm/chart/values-aws.yaml",
        "-f",
        "deploy/helm/chart/values-production.yaml",
        "-f",
        "deploy/helm/chart/values-envoy-gateway.yaml",
    ]) else {
        return;
    };
    assert_eq!(defaults.len(), 2);
    assert_eq!(production, defaults);
}

#[test]
fn envoy_gateway_overlay_over_production_loads_as_application_config() {
    let Some(rendered) = render_helm(&[
        "-f",
        "deploy/helm/chart/values-aws.yaml",
        "-f",
        "deploy/helm/chart/values-production.yaml",
        "-f",
        "deploy/helm/chart/values-envoy-gateway.yaml",
    ]) else {
        return;
    };
    let env = rendered_env(&rendered);
    let overrides = env
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect::<Vec<_>>();
    let config =
        Config::load_from_overrides(&overrides).expect("production gateway config must load");
    assert_eq!(
        config.rate_limit.client_ip_source,
        Some(ClientIpSource::RightmostXForwardedFor)
    );
    assert_eq!(config.rate_limit.trusted_proxies, ["10.244.0.0/16"]);
}

fn release_environment() -> serde_json::Value {
    let workflow = fs::read_to_string(".github/workflows/deploy.yml")
        .expect("failed to read the deploy workflow");
    let workflow: serde_json::Value =
        serde_saphyr::from_str(&workflow).expect("deploy workflow must be valid YAML");
    workflow["jobs"]["deploy"]["env"].clone()
}

fn release_values_args() -> Vec<String> {
    let environment = release_environment();
    let args = environment["HELM_VALUES_ARGS"]
        .as_str()
        .expect("deploy environment must define HELM_VALUES_ARGS")
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert!(
        args.iter()
            .any(|arg| arg.ends_with("values-datev-staging.yaml")),
        "unexpected HELM_VALUES_ARGS: {args:?}"
    );
    args
}

fn release_public_host() -> String {
    release_environment()["PUBLIC_HOST"]
        .as_str()
        .expect("deploy environment must define PUBLIC_HOST")
        .to_owned()
}

/// Renders the release exactly as deploy.yml does, without the audiences and
/// trusted proxies the other helpers inject.
fn render_release() -> Option<String> {
    if !helm_available() {
        if env::var_os("CI").is_some() {
            panic!("helm is required for helm_sensitive_env tests in CI");
        }
        eprintln!("skipping Helm render assertions because helm is not installed");
        return None;
    }
    let chart_dir = dependency_free_chart();
    let output = Command::new("helm")
        .arg("template")
        .arg("statuslist")
        .arg(&chart_dir)
        .arg("-f")
        .arg(chart_dir.join("values.yaml"))
        .args(["--namespace", "statuslist"])
        .args(release_values_args())
        .output()
        .expect("failed to execute helm template");
    assert!(
        output.status.success(),
        "the deploy.yml values must render on their own: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(String::from_utf8(output.stdout).expect("helm template output should be valid UTF-8"))
}

#[test]
fn release_overlays_load_as_a_hosted_application_config() {
    let Some(rendered) = render_release() else {
        return;
    };
    let env = rendered_env(&rendered);
    assert_eq!(
        env.iter()
            .find(|(name, _)| name == "APP_SERVER__CERT__EKU")
            .map(|(_, value)| value.as_str()),
        Some("1,3,6,1,5,5,7,3,45"),
    );
    let overrides = env
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect::<Vec<_>>();
    let config = Config::load_from_overrides(&overrides).expect("release config must load");
    assert_eq!(config.server.profile, ServerProfile::Hosted);
    assert_eq!(config.server.domain, release_public_host());
    assert_eq!(
        config.server.links.portal.as_deref(),
        Some("https://statuslist-portal.eudi-adorsys.com")
    );
    assert_ne!(
        config.management_auth.audiences,
        config.admin_auth.audiences
    );
    // Every client is keyed on its own address behind the edge, under the default limits.
    let defaults = Config::load_from_overrides(&[]).expect("default config must load");
    assert_eq!(
        config.rate_limit.client_ip_source,
        Some(ClientIpSource::RightmostXForwardedFor)
    );
    assert!(!config.rate_limit.trusted_proxies.is_empty());
    assert_eq!(
        config.rate_limit.permissive_burst_size,
        defaults.rate_limit.permissive_burst_size
    );
    assert_eq!(
        config.rate_limit.permissive_period,
        defaults.rate_limit.permissive_period
    );
}

#[test]
fn release_policy_admits_the_portal_and_prometheus_to_admin_and_only_the_edge_elsewhere() {
    let Some(rendered) = render_release() else {
        return;
    };
    let documents = helm_documents(&rendered);
    let policy = of_kind(&documents, "NetworkPolicy")[0];
    let ingress = policy["spec"]["ingress"].as_array().unwrap();
    let rule = |port: u64| {
        ingress
            .iter()
            .find(|rule| rule["ports"][0]["port"] == port)
            .unwrap_or_else(|| panic!("no ingress rule for port {port}"))
    };
    assert_eq!(
        rule(8002)["from"],
        serde_json::json!([
            portal_admin_peer(),
            {
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "prometheus"}}
            }
        ])
    );
    let nginx = serde_json::json!([{
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-nginx"}},
        "podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "nginx-ingress",
            "app.kubernetes.io/instance": "nginx-ingress"
        }}
    }]);
    for port in [8000, 8001] {
        assert_eq!(
            rule(port)["from"],
            nginx,
            "port {port} must admit only the edge's pods"
        );
    }
    let database = policy["spec"]["egress"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["ports"][0]["port"] == 5432)
        .expect("database egress rule");
    assert_eq!(
        database["to"],
        serde_json::json!([{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "postgres"}}}])
    );
}

#[test]
fn gateway_mode_requires_the_forwarded_client_address() {
    let production = [
        "-f",
        "deploy/helm/chart/values-aws.yaml",
        "-f",
        "deploy/helm/chart/values-production.yaml",
    ];
    for args in [
        [
            ["-f", "deploy/helm/chart/values-envoy-gateway.yaml"].as_slice(),
            &production,
        ]
        .concat(),
        [production.as_slice(), &GATEWAY_MODE].concat(),
        [
            production.as_slice(),
            &GATEWAY_MODE,
            &[
                "--set-string",
                "statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=",
            ],
        ]
        .concat(),
        [
            GATEWAY_MODE.as_slice(),
            &[
                "--set-string",
                "statuslist.env.APP_RATE_LIMIT__CLIENT_IP_SOURCE=connect_info",
                "--set-string",
                "statuslist.env.APP_ENV=development",
                "--set-string",
                "statuslist.env.APP_TELEMETRY__ENVIRONMENT=development",
            ],
        ]
        .concat(),
    ] {
        let Some(output) = render_helm_failure(&args) else {
            return;
        };
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(
                "gateway mode requires \
                 statuslist.env.APP_RATE_LIMIT__CLIENT_IP_SOURCE=rightmost_x_forwarded_for"
            ),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn hosted_gateway_mode_requires_a_public_hostname() {
    let hosted = [
        "-f",
        "deploy/helm/chart/values-hosted.yaml",
        "-f",
        "deploy/helm/chart/values-envoy-gateway.yaml",
        "--set",
        "statuslist.env.APP_MANAGEMENT_AUTH__AUDIENCES=https://sandbox.invalid/api/v1",
    ];
    let Some(output) = render_helm_failure(&hosted) else {
        return;
    };
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("hosted gateway mode requires statuslist.ingress.externalDnsHostname")
    );
    let with_host = [
        hosted.as_slice(),
        &[
            "--set",
            "statuslist.ingress.externalDnsHostname=sandbox.invalid",
        ],
    ]
    .concat();
    let Some(documents) = render_helm(&with_host).map(|rendered| helm_documents(&rendered)) else {
        return;
    };
    let routes = of_kind(&documents, "HTTPRoute");
    assert_eq!(routes.len(), 2);
    for route in routes {
        assert_eq!(
            route["spec"]["hostnames"],
            serde_json::json!(["sandbox.invalid"])
        );
    }
}

#[test]
fn envoy_gateway_platform_reference_matches_the_overlay() {
    let overlay: serde_json::Value = serde_saphyr::from_str(include_str!(
        "../deploy/helm/chart/values-envoy-gateway.yaml"
    ))
    .unwrap();
    let install: serde_json::Value =
        serde_saphyr::from_str(include_str!("../deploy/helm/envoy-gateway.yaml")).unwrap();
    let platform = helm_documents(include_str!("../deploy/helm/envoy-gateway-platform.yaml"));
    let find = |kind: &str| platform.iter().find(|doc| doc["kind"] == kind).unwrap();
    let (class, proxy, gateway, client) = (
        find("GatewayClass"),
        find("EnvoyProxy"),
        find("Gateway"),
        find("ClientTrafficPolicy"),
    );

    let parent = &overlay["statuslist"]["gateway"]["parentRefs"][0];
    assert_eq!(gateway["metadata"]["name"], parent["name"]);
    assert_eq!(gateway["metadata"]["namespace"], parent["namespace"]);
    let listener = gateway["spec"]["listeners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|listener| listener["name"] == parent["sectionName"])
        .unwrap();
    assert_eq!(listener["protocol"], "HTTPS");
    assert_eq!(listener["hostname"], "statuslist.eudi-adorsys.com");
    assert_eq!(
        listener["allowedRoutes"]["namespaces"]["selector"]["matchLabels"]["kubernetes.io/metadata.name"],
        "statuslist"
    );
    let portal_listener = gateway["spec"]["listeners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|listener| listener["name"] == "portal-https")
        .unwrap();
    assert_eq!(
        portal_listener["hostname"],
        "statuslist-portal.eudi-adorsys.com"
    );
    assert_eq!(
        portal_listener["allowedRoutes"]["namespaces"]["selector"]["matchLabels"]["kubernetes.io/metadata.name"],
        "status-list-portal"
    );
    let certificate: serde_json::Value = serde_saphyr::from_str(include_str!(
        "../deploy/helm/envoy-gateway-certificate.yaml"
    ))
    .unwrap();
    assert_eq!(
        certificate["spec"]["dnsNames"],
        serde_json::json!([
            "statuslist.eudi-adorsys.com",
            "statuslist-portal.eudi-adorsys.com"
        ])
    );
    for listener in [listener, portal_listener] {
        let certificate_ref = &listener["tls"]["certificateRefs"][0];
        assert_eq!(certificate_ref["name"], certificate["spec"]["secretName"]);
        assert!(
            certificate_ref["namespace"].is_null()
                || certificate_ref["namespace"] == gateway["metadata"]["namespace"]
        );
    }
    assert_eq!(
        certificate["metadata"]["namespace"],
        gateway["metadata"]["namespace"]
    );
    assert_eq!(
        gateway["spec"]["gatewayClassName"],
        class["metadata"]["name"]
    );
    assert_eq!(
        class["spec"]["parametersRef"],
        serde_json::json!({
            "group": "gateway.envoyproxy.io",
            "kind": "EnvoyProxy",
            "name": proxy["metadata"]["name"],
            "namespace": proxy["metadata"]["namespace"]
        })
    );
    assert_eq!(
        proxy["spec"]["provider"]["kubernetes"]["envoyService"]["externalTrafficPolicy"],
        "Local"
    );
    let kubernetes = &proxy["spec"]["provider"]["kubernetes"];
    assert_eq!(kubernetes["envoyDeployment"]["replicas"], 2);
    assert_eq!(kubernetes["envoyPDB"]["minAvailable"], 1);
    assert_eq!(
        kubernetes["envoyDeployment"]["pod"]["topologySpreadConstraints"][0]["topologyKey"],
        "kubernetes.io/hostname"
    );
    assert_eq!(
        kubernetes["envoyDeployment"]["pod"]["topologySpreadConstraints"][0]["whenUnsatisfiable"],
        "DoNotSchedule"
    );
    assert_eq!(
        kubernetes["envoyDeployment"]["pod"]["topologySpreadConstraints"][1]["topologyKey"],
        "topology.kubernetes.io/zone"
    );
    assert_eq!(
        kubernetes["envoyDeployment"]["pod"]["topologySpreadConstraints"][1]["whenUnsatisfiable"],
        "ScheduleAnyway"
    );
    let annotations = &kubernetes["envoyService"]["annotations"];
    assert_eq!(
        annotations["service.beta.kubernetes.io/aws-load-balancer-type"],
        "nlb"
    );
    assert_eq!(
        annotations["service.beta.kubernetes.io/aws-load-balancer-cross-zone-load-balancing-enabled"],
        "true"
    );
    assert_eq!(
        annotations["service.beta.kubernetes.io/aws-load-balancer-scheme"],
        "internet-facing"
    );
    assert_eq!(
        client["spec"]["targetRefs"],
        serde_json::json!([{
            "group": "gateway.networking.k8s.io",
            "kind": "Gateway",
            "name": gateway["metadata"]["name"]
        }])
    );
    assert_eq!(
        client["spec"]["clientIPDetection"],
        serde_json::json!({ "directSourceIP": {} })
    );
    assert_eq!(
        client["spec"]["headers"]["earlyRequestHeaders"]["remove"],
        serde_json::json!(["X-Forwarded-For"])
    );
    assert_eq!(
        client["spec"]["headers"]["lateResponseHeaders"]["set"][0],
        serde_json::json!({
            "name": "Strict-Transport-Security",
            "value": "max-age=15724800; includeSubDomains"
        })
    );

    for peers in ["gatewayIngress", "gatewayManagementIngress"] {
        let peer = &overlay["statuslist"]["networkPolicy"][peers][0];
        assert_eq!(
            peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            proxy["metadata"]["namespace"]
        );
        assert_eq!(
            peer["podSelector"]["matchLabels"]["gateway.envoyproxy.io/owning-gateway-name"],
            gateway["metadata"]["name"]
        );
        assert_eq!(
            peer["podSelector"]["matchLabels"]["gateway.envoyproxy.io/owning-gateway-namespace"],
            gateway["metadata"]["namespace"]
        );
    }

    let rate_limit = &install["config"]["envoyGateway"]["rateLimit"];
    assert_eq!(rate_limit["backend"]["type"], "Redis");
    assert!(
        rate_limit["backend"]["redis"]["url"]
            .as_str()
            .is_some_and(|url| !url.is_empty())
    );
    assert_eq!(rate_limit["failClosed"], false);
}
