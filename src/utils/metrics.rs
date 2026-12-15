use color_eyre::eyre::{Context, Result};
use opentelemetry::{
    KeyValue, global,
    metrics::{Counter, Gauge, MeterProvider as _},
};
use opentelemetry_otlp::MetricExporter;
use opentelemetry_prometheus::exporter;
use opentelemetry_sdk::{
    Resource,
    metrics::{PeriodicReader, SdkMeterProvider},
};
use prometheus::{Encoder, Registry, TextEncoder};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::TelemetryConfig;
use crate::domain::models::tier::{IssuerTier, IssuerUsage};

#[cfg(test)]
static METRICS_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Lets cached instrument handles notice a newly installed meter provider.
static METER_PROVIDER_GENERATION: AtomicU64 = AtomicU64::new(0);
static ROTATION_METRICS: OnceLock<Mutex<Option<(u64, RotationMetrics)>>> = OnceLock::new();
static ISSUER_REGISTRY_METRICS: OnceLock<Mutex<Option<(u64, IssuerRegistryMetrics)>>> =
    OnceLock::new();

#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
pub(crate) const TARGET_DATABASE: &str = "database";
#[cfg(any(not(feature = "acme"), test))]
pub(crate) const TARGET_TOKEN_SIGNING_KEY: &str = "token_signing_key";
pub(crate) const CERT_TIME_TO_EXPIRY_METRIC: &str = "cert_time_to_expiry_seconds";

#[derive(Clone)]
struct RotationMetrics {
    total: Counter<u64>,
    last_success_timestamp: Gauge<f64>,
    last_failure_timestamp: Gauge<f64>,
}

#[derive(Clone)]
struct IssuerRegistryMetrics {
    keys: Gauge<u64>,
    reload_failures: Counter<u64>,
    reload_failed: Gauge<u64>,
    auth_requests: Counter<u64>,
    admin_auth_requests: Counter<u64>,
}

fn issuer_registry_metrics() -> IssuerRegistryMetrics {
    cached_instruments(&ISSUER_REGISTRY_METRICS, || {
        let meter = global::meter("status-list-server");
        IssuerRegistryMetrics {
            keys: meter.u64_gauge("issuer_registry_keys").build(),
            reload_failures: meter
                .u64_counter("issuer_registry_reload_failures_total")
                .build(),
            reload_failed: meter.u64_gauge("issuer_registry_reload_failed").build(),
            auth_requests: meter.u64_counter("management_auth_requests_total").build(),
            admin_auth_requests: meter.u64_counter("admin_auth_requests_total").build(),
        }
    })
}

pub(crate) fn record_admin_auth_request(outcome: &'static str) {
    issuer_registry_metrics()
        .admin_auth_requests
        .add(1, &[KeyValue::new("outcome", outcome)]);
}

pub(crate) fn set_issuer_registry_keys(count: usize) {
    let instruments = issuer_registry_metrics();
    instruments.keys.record(count as u64, &[]);
    instruments.reload_failed.record(0, &[]);
    // Seed a baseline so increase() observes the first failed reload.
    instruments.reload_failures.add(0, &[]);
}

pub(crate) fn record_issuer_registry_reload_failure() {
    let instruments = issuer_registry_metrics();
    instruments.reload_failures.add(1, &[]);
    instruments.reload_failed.record(1, &[]);
}

pub(crate) fn record_issuer_registry_reload_success() {
    issuer_registry_metrics().reload_failed.record(0, &[]);
}

pub(crate) fn record_management_auth_request(
    issuer: Option<&str>,
    kid: Option<&str>,
    outcome: &'static str,
) {
    issuer_registry_metrics().auth_requests.add(
        1,
        &[
            KeyValue::new("issuer", issuer.unwrap_or("-").to_owned()),
            KeyValue::new("kid", kid.unwrap_or("-").to_owned()),
            KeyValue::new("outcome", outcome),
        ],
    );
}

fn list_quota_rejections() -> Counter<u64> {
    static COUNTER: InstrumentSlot<Counter<u64>> = OnceLock::new();
    cached_instruments(&COUNTER, || {
        global::meter("status-list-server")
            .u64_counter("list_quota_rejections")
            .with_description("HTTP requests rejected because an issuer's list quota is full.")
            .build()
    })
}

pub(crate) fn record_list_quota_rejection() {
    list_quota_rejections().add(1, &[]);
}

/// The current global meter-provider generation.
pub(crate) fn provider_generation() -> u64 {
    METER_PROVIDER_GENERATION.load(Ordering::Relaxed)
}

pub(crate) fn cached_instruments<T: Clone>(
    slot: &'static OnceLock<Mutex<Option<(u64, T)>>>,
    build: impl FnOnce() -> T,
) -> T {
    let generation = provider_generation();
    let cell = slot.get_or_init(|| Mutex::new(None));
    let mut guard = cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    match &*guard {
        Some((g, value)) if *g == generation => value.clone(),
        _ => {
            let value = build();
            *guard = Some((generation, value.clone()));
            value
        }
    }
}

#[cfg(test)]
pub(crate) fn metrics_test_lock() -> tokio::sync::MutexGuard<'static, ()> {
    METRICS_TEST_LOCK.blocking_lock()
}

#[cfg(test)]
pub(crate) async fn metrics_test_lock_async() -> tokio::sync::MutexGuard<'static, ()> {
    METRICS_TEST_LOCK.lock().await
}

fn rotation_metrics() -> RotationMetrics {
    cached_instruments(&ROTATION_METRICS, || {
        let meter = global::meter("status-list-server");
        RotationMetrics {
            total: meter
                .u64_counter("credential_rotation_total")
                .with_description("Credential rotation attempts by target and outcome.")
                .build(),
            last_success_timestamp: meter
                .f64_gauge("credential_rotation_last_success_timestamp")
                .with_description("Unix timestamp of the last successful credential rotation.")
                .with_unit("s")
                .build(),
            last_failure_timestamp: meter
                .f64_gauge("credential_rotation_last_failure_timestamp")
                .with_description("Unix timestamp of the last failed credential rotation.")
                .with_unit("s")
                .build(),
        }
    })
}

pub(crate) fn record_rotation(target: &'static str, success: bool) {
    let instruments = rotation_metrics();
    let outcome = if success { "success" } else { "failure" };
    let attrs = [
        KeyValue::new("target", target),
        KeyValue::new("outcome", outcome),
    ];

    instruments.total.add(1, &attrs);

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or_default();
    let gauge = if success {
        &instruments.last_success_timestamp
    } else {
        &instruments.last_failure_timestamp
    };
    gauge.record(timestamp, &[KeyValue::new("target", target)]);
}

pub(crate) type InstrumentSlot<T> = OnceLock<Mutex<Option<(u64, T)>>>;
#[cfg(feature = "history")]
static LIST_QUOTA_METRICS: InstrumentSlot<Gauge<u64>> = OnceLock::new();

/// As last read by this pod, at startup and on each publish.
#[cfg(feature = "history")]
pub(crate) fn record_list_quota_enforced(enforced: bool) {
    let gauge = cached_instruments(&LIST_QUOTA_METRICS, || {
        global::meter("status-list-server")
            .u64_gauge("list_quota_enforced")
            .with_description(
                "Whether limits.max_lists_per_issuer is enforced (1) or awaiting `list-quota enable` (0).",
            )
            .build()
    });
    gauge.record(u64::from(enforced), &[]);
}

static ISSUER_RATE_LIMITED: InstrumentSlot<Counter<u64>> = OnceLock::new();

/// Each registered issuer's tier and usage, counted from the database.
/// Replaced wholesale on startup, on every registry reload and on a fixed
/// interval, and read by observable gauges, so an issuer that leaves the
/// registry or changes tier stops being exported under its old labels.
static ISSUER_USAGE: Mutex<BTreeMap<String, (IssuerTier, IssuerUsage)>> =
    Mutex::new(BTreeMap::new());

// Labelled per issuer. Ids come from the registry or the hosted issuer store,
// never from the request, so a client cannot mint a series.
fn issuer_tier_attrs(issuer: &str, tier: IssuerTier) -> [KeyValue; 2] {
    [
        KeyValue::new("issuer", issuer.to_owned()),
        KeyValue::new("tier", tier.as_str()),
    ]
}

pub(crate) fn record_issuer_rate_limited(issuer: &str, tier: IssuerTier) {
    let counter = cached_instruments(&ISSUER_RATE_LIMITED, || {
        global::meter("status-list-server")
            // Exported as `issuer_rate_limited_total`: the exporter adds the suffix.
            .u64_counter("issuer_rate_limited")
            .with_description("Management requests rejected by the issuer's tier rate limit.")
            .build()
    });
    counter.add(1, &issuer_tier_attrs(issuer, tier));
}

static RATE_LIMITER_KEYS: InstrumentSlot<Gauge<u64>> = OnceLock::new();

pub(crate) fn record_rate_limiter_keys(limiter: &'static str, keys: usize) {
    let gauge = cached_instruments(&RATE_LIMITER_KEYS, || {
        global::meter("status-list-server")
            .u64_gauge("rate_limiter_keys")
            .with_description("Keys a rate limiter holds after its last prune.")
            .build()
    });
    gauge.record(keys as u64, &[KeyValue::new("limiter", limiter)]);
}

fn issuer_usage() -> std::sync::MutexGuard<'static, BTreeMap<String, (IssuerTier, IssuerUsage)>> {
    ISSUER_USAGE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Replaces the exported usage with one entry per registered issuer.
pub(crate) fn set_issuer_usage(usage: impl IntoIterator<Item = (String, IssuerTier, IssuerUsage)>) {
    *issuer_usage() = usage
        .into_iter()
        .map(|(issuer, tier, usage)| (issuer, (tier, usage)))
        .collect();
}

/// Name, description and the usage field one gauge exports.
type UsageGauge = (&'static str, &'static str, fn(&IssuerUsage) -> u64);

fn register_issuer_usage_observers(provider: &SdkMeterProvider) {
    let meter = provider.meter("status-list-server");
    let gauges: [UsageGauge; 4] = [
        (
            "issuer_lists",
            "Active status lists the issuer holds.",
            |usage| usage.lists,
        ),
        (
            "issuer_lists_limit",
            "The issuer's tier list quota.",
            |usage| usage.lists_limit,
        ),
        (
            "issuer_keys",
            "Active keys of the issuer whose not_after has not passed.",
            |usage| usage.keys as u64,
        ),
        (
            "issuer_keys_limit",
            "The issuer's tier key limit.",
            |usage| usage.keys_limit as u64,
        ),
    ];
    for (name, description, value) in gauges {
        meter
            .u64_observable_gauge(name)
            .with_description(description)
            .with_callback(move |observer| {
                for (issuer, (tier, usage)) in issuer_usage().iter() {
                    observer.observe(value(usage), &issuer_tier_attrs(issuer, *tier));
                }
            })
            .build();
    }
}

/// Exporters `OTEL_METRICS_EXPORTER` may name here; `prometheus` is the scrape.
const SUPPORTED_METRICS_EXPORTERS: [&str; 3] = ["otlp", "prometheus", "none"];

/// The scrape registry is always filled; this decides whether metrics are also pushed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MetricsExport {
    ScrapeOnly,
    ScrapeAndPush,
}

impl MetricsExport {
    /// Only production pushes, and only to a named Collector.
    pub(crate) fn choose(
        config: &TelemetryConfig,
        has_endpoint: bool,
        exporters: Option<&str>,
    ) -> Self {
        if config.environment.is_production() && has_endpoint && otlp_metrics_requested(exporters) {
            Self::ScrapeAndPush
        } else {
            Self::ScrapeOnly
        }
    }
}

/// `OTEL_METRICS_EXPORTER` defaults to `otlp`.
fn otlp_metrics_requested(exporters: Option<&str>) -> bool {
    match exporters.map(str::trim) {
        None | Some("") => true,
        Some(exporters) => exporters
            .split(',')
            .any(|exporter| exporter.trim().eq_ignore_ascii_case("otlp")),
    }
}

/// Worth a warning: a misspelt `otlp` turns the push off.
pub(crate) fn unsupported_metrics_exporters(exporters: Option<&str>) -> Vec<&str> {
    exporters
        .into_iter()
        .flat_map(|exporters| exporters.split(','))
        .map(str::trim)
        .filter(|exporter| {
            !exporter.is_empty()
                && !SUPPORTED_METRICS_EXPORTERS
                    .iter()
                    .any(|supported| supported.eq_ignore_ascii_case(exporter))
        })
        .collect()
}

/// Run before any instrument is created.
pub(crate) fn setup_metrics(
    registry: &Registry,
    export: MetricsExport,
    resource: Resource,
) -> Result<SdkMeterProvider> {
    let prometheus_exporter = exporter()
        .with_registry(registry.clone())
        .build()
        .wrap_err("Failed to build Prometheus exporter")?;

    let mut builder = SdkMeterProvider::builder()
        .with_resource(resource)
        .with_reader(prometheus_exporter);

    if export == MetricsExport::ScrapeAndPush {
        let otlp_exporter = MetricExporter::builder()
            .with_tonic()
            .build()
            .wrap_err("Failed to build OTLP metric exporter")?;
        builder = builder.with_reader(PeriodicReader::builder(otlp_exporter).build());
    }

    let provider = builder.build();
    register_process_observers(&provider);
    register_issuer_usage_observers(&provider);

    opentelemetry::global::set_meter_provider(provider.clone());
    METER_PROVIDER_GENERATION.fetch_add(1, Ordering::Relaxed);
    list_quota_rejections().add(0, &[]);
    Ok(provider)
}

#[derive(Clone, Copy, Debug)]
struct ProcessMetrics {
    cpu_seconds_total: Option<f64>,
    open_fds: Option<u64>,
    max_fds: Option<u64>,
    virtual_memory_bytes: Option<u64>,
    virtual_memory_max_bytes: Option<u64>,
    resident_memory_bytes: Option<u64>,
    start_time_seconds: Option<u64>,
    threads: Option<u64>,
}

struct ProcessSnapshotCache {
    last_updated: Instant,
    snapshot: ProcessMetrics,
}

static PROCESS_CACHE: Mutex<Option<ProcessSnapshotCache>> = Mutex::new(None);

fn get_process_snapshot() -> ProcessMetrics {
    let now = Instant::now();
    let mut cache = PROCESS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref c) = *cache
        && now.duration_since(c.last_updated) < Duration::from_millis(500)
    {
        return c.snapshot;
    }
    let m = metrics_process::collector::collect();
    let snapshot = ProcessMetrics {
        cpu_seconds_total: m.cpu_seconds_total,
        open_fds: m.open_fds,
        max_fds: m.max_fds,
        virtual_memory_bytes: m.virtual_memory_bytes,
        virtual_memory_max_bytes: m.virtual_memory_max_bytes,
        resident_memory_bytes: m.resident_memory_bytes,
        start_time_seconds: m.start_time_seconds,
        threads: m.threads,
    };
    *cache = Some(ProcessSnapshotCache {
        last_updated: now,
        snapshot,
    });
    snapshot
}

fn register_process_observers(provider: &SdkMeterProvider) {
    let meter = provider.meter("status-list-server");

    meter
        .f64_observable_counter("process_cpu")
        .with_description("Total user and system CPU time spent in seconds.")
        .with_unit("s")
        .with_callback(|observer| {
            if let Some(value) = get_process_snapshot().cpu_seconds_total {
                observer.observe(value, &[]);
            }
        })
        .build();

    meter
        .u64_observable_gauge("process_open_fds")
        .with_description("Number of open file descriptors.")
        .with_unit("{fd}")
        .with_callback(|observer| {
            if let Some(value) = get_process_snapshot().open_fds {
                observer.observe(value, &[]);
            }
        })
        .build();

    meter
        .u64_observable_gauge("process_max_fds")
        .with_description("Maximum number of open file descriptors.")
        .with_unit("{fd}")
        .with_callback(|observer| {
            if let Some(value) = get_process_snapshot().max_fds {
                observer.observe(value, &[]);
            }
        })
        .build();

    meter
        .u64_observable_gauge("process_virtual_memory")
        .with_description("Virtual memory size in bytes.")
        .with_unit("By")
        .with_callback(|observer| {
            if let Some(value) = get_process_snapshot().virtual_memory_bytes {
                observer.observe(value, &[]);
            }
        })
        .build();

    meter
        .u64_observable_gauge("process_virtual_memory_max")
        .with_description("Maximum amount of virtual memory available in bytes.")
        .with_unit("By")
        .with_callback(|observer| {
            if let Some(value) = get_process_snapshot().virtual_memory_max_bytes {
                observer.observe(value, &[]);
            }
        })
        .build();

    meter
        .u64_observable_gauge("process_resident_memory")
        .with_description("Resident memory size in bytes.")
        .with_unit("By")
        .with_callback(|observer| {
            if let Some(value) = get_process_snapshot().resident_memory_bytes {
                observer.observe(value, &[]);
            }
        })
        .build();

    meter
        .u64_observable_gauge("process_start_time")
        .with_description("Start time of the process since Unix epoch in seconds.")
        .with_unit("s")
        .with_callback(|observer| {
            if let Some(value) = get_process_snapshot().start_time_seconds {
                observer.observe(value, &[]);
            }
        })
        .build();

    meter
        .u64_observable_gauge("process_threads")
        .with_description("Number of OS threads in the process.")
        .with_unit("{thread}")
        .with_callback(|observer| {
            if let Some(value) = get_process_snapshot().threads {
                observer.observe(value, &[]);
            }
        })
        .build();
}

pub(crate) async fn metrics_handler(registry: Registry) -> String {
    let encoder = TextEncoder::new();
    let metric_families = registry.gather();
    let mut buffer = vec![];
    if let Err(e) = encoder.encode(&metric_families, &mut buffer) {
        tracing::error!("Failed to encode metrics: {e}");
        return String::new();
    }
    String::from_utf8(buffer).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TelemetryConfig, TelemetryEnvironment};
    use opentelemetry_sdk::Resource;

    #[test]
    fn setup_metrics_registers_process_metric_families() {
        let _metrics_guard = metrics_test_lock();
        let registry = Registry::new();

        let _meter_provider = setup_metrics(
            &registry,
            MetricsExport::ScrapeOnly,
            Resource::builder()
                .with_service_name("status-list-server-test")
                .build(),
        )
        .expect("metrics setup");

        let families = registry
            .gather()
            .into_iter()
            .map(|family| family.name().to_string())
            .collect::<std::collections::HashSet<_>>();

        let snapshot = get_process_snapshot();
        let expected = [
            (
                "process_cpu_seconds_total",
                snapshot.cpu_seconds_total.is_some(),
            ),
            ("process_open_fds", snapshot.open_fds.is_some()),
            ("process_max_fds", snapshot.max_fds.is_some()),
            (
                "process_virtual_memory_bytes",
                snapshot.virtual_memory_bytes.is_some(),
            ),
            (
                "process_virtual_memory_max_bytes",
                snapshot.virtual_memory_max_bytes.is_some(),
            ),
            (
                "process_resident_memory_bytes",
                snapshot.resident_memory_bytes.is_some(),
            ),
            (
                "process_start_time_seconds",
                snapshot.start_time_seconds.is_some(),
            ),
            ("process_threads", snapshot.threads.is_some()),
        ];

        const ALWAYS_AVAILABLE: usize = 6;
        let available = expected.iter().filter(|(_, available)| *available).count();
        assert!(
            available >= ALWAYS_AVAILABLE,
            "collector reported only {available} of {ALWAYS_AVAILABLE} \
             universally-available process metrics on this platform \
             ({snapshot:?}); the assertions below would be vacuous"
        );

        for (family, available) in expected {
            if !available {
                continue;
            }
            assert!(
                families.contains(family),
                "collector reported a value for {family} but it was not exported; \
                 got {families:?}"
            );
        }
    }

    #[test]
    fn otlp_metric_export_follows_otel_metrics_exporter() {
        for (value, expected) in [
            (None, true),
            (Some(""), true),
            (Some("otlp"), true),
            (Some(" prometheus , OTLP "), true),
            (Some("prometheus"), false),
            (Some("none"), false),
            (Some("none,otlp"), true),
            (Some("console"), false),
        ] {
            assert_eq!(
                otlp_metrics_requested(value),
                expected,
                "OTEL_METRICS_EXPORTER={value:?}"
            );
        }
    }

    #[test]
    fn only_production_with_an_endpoint_pushes_metrics() {
        let config = |environment| TelemetryConfig {
            environment,
            sampler_ratio: 1.0,
        };
        let production = config(TelemetryEnvironment::Production);
        let development = config(TelemetryEnvironment::Development);
        for (config, has_endpoint, exporters, expected) in [
            (&production, true, None, MetricsExport::ScrapeAndPush),
            (
                &production,
                true,
                Some("prometheus"),
                MetricsExport::ScrapeOnly,
            ),
            (&production, false, None, MetricsExport::ScrapeOnly),
            (&development, true, None, MetricsExport::ScrapeOnly),
        ] {
            assert_eq!(
                MetricsExport::choose(config, has_endpoint, exporters),
                expected,
                "{:?} endpoint={has_endpoint} OTEL_METRICS_EXPORTER={exporters:?}",
                config.environment
            );
        }
    }

    #[test]
    fn unsupported_metrics_exporters_are_reported() {
        for (value, expected) in [
            (None, vec![]),
            (Some(""), vec![]),
            (Some(" OTLP , prometheus,none"), vec![]),
            (Some("otpl"), vec!["otpl"]),
            (Some("prometheus, console"), vec!["console"]),
        ] {
            assert_eq!(
                unsupported_metrics_exporters(value),
                expected,
                "OTEL_METRICS_EXPORTER={value:?}"
            );
        }
    }

    #[test]
    fn rotation_metrics_are_exported_with_target_and_outcome_labels() {
        let _metrics_guard = metrics_test_lock();
        let registry = Registry::new();

        let _meter_provider = setup_metrics(
            &registry,
            MetricsExport::ScrapeOnly,
            Resource::builder()
                .with_service_name("status-list-server-test")
                .build(),
        )
        .expect("metrics setup");

        record_rotation(TARGET_TOKEN_SIGNING_KEY, true);
        record_rotation(TARGET_TOKEN_SIGNING_KEY, false);

        let rendered = tokio::runtime::Runtime::new()
            .expect("tokio runtime")
            .block_on(metrics_handler(registry));
        assert!(rendered.contains("credential_rotation_total"));
        assert!(rendered.contains("credential_rotation_last_success_timestamp_seconds{"));
        assert!(rendered.contains("credential_rotation_last_failure_timestamp_seconds{"));
        assert!(rendered.contains("target=\"token_signing_key\""));
        assert!(rendered.contains("outcome=\"success\""));
        assert!(rendered.contains("outcome=\"failure\""));
    }

    #[test]
    fn hosted_alert_metrics_track_registry_reload_state() {
        use crate::server::error::IntoApiError;
        use axum::response::IntoResponse;

        let _metrics_guard = metrics_test_lock();
        let registry = Registry::new();
        let _provider = setup_metrics(
            &registry,
            MetricsExport::ScrapeOnly,
            Resource::builder()
                .with_service_name("status-list-server-test")
                .build(),
        )
        .expect("metrics setup");
        set_issuer_registry_keys(0);
        record_issuer_registry_reload_failure();
        record_management_auth_request(None, None, "rejected");
        assert_eq!(
            crate::domain::models::status_list::StatusListError::InvalidIndex
                .into_api_error()
                .into_response()
                .status(),
            axum::http::StatusCode::BAD_REQUEST,
        );
        let error = crate::domain::models::status_list::StatusListError::QuotaExceeded {
            count: 10,
            max: 10,
        };
        assert_eq!(
            error.into_api_error().into_response().status(),
            axum::http::StatusCode::BAD_REQUEST
        );
        let rendered = tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(metrics_handler(registry.clone()));
        for name in [
            "list_quota_rejections_total{",
            "issuer_registry_reload_failures_total_total{",
            "management_auth_requests_total_total{",
            "issuer_registry_reload_failed{",
        ] {
            assert!(
                rendered
                    .lines()
                    .any(|line| line.starts_with(name) && line.ends_with(" 1")),
                "{rendered}"
            );
        }
        record_issuer_registry_reload_success();
        let recovered = tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(metrics_handler(registry));
        assert!(
            recovered
                .lines()
                .any(|line| line.starts_with("issuer_registry_reload_failed{")
                    && line.ends_with(" 0")),
            "{recovered}"
        );
    }

    #[cfg(feature = "history")]
    #[test]
    fn list_quota_enforced_is_exported() {
        let _metrics_guard = metrics_test_lock();
        let registry = Registry::new();
        let _meter_provider = setup_metrics(
            &registry,
            MetricsExport::ScrapeOnly,
            Resource::builder()
                .with_service_name("status-list-server-test")
                .build(),
        )
        .expect("metrics setup");

        record_list_quota_enforced(false);

        let rendered = tokio::runtime::Runtime::new()
            .expect("tokio runtime")
            .block_on(metrics_handler(registry));
        assert!(
            rendered
                .lines()
                .any(|line| line.starts_with("list_quota_enforced")),
            "{rendered}"
        );
    }

    #[test]
    fn issuer_usage_drops_issuers_that_left_or_changed_tier() {
        let usage = |lists, keys| IssuerUsage {
            lists,
            lists_limit: 10,
            keys,
            keys_limit: 2,
        };
        let _metrics_guard = metrics_test_lock();
        let registry = Registry::new();
        // One provider for both scrapes: series a previous collection
        // exported must disappear, not merely be absent from a fresh provider.
        let _meter_provider = setup_metrics(
            &registry,
            MetricsExport::ScrapeOnly,
            Resource::builder()
                .with_service_name("status-list-server-test")
                .build(),
        )
        .expect("metrics setup");
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        let scrape = |samples: Vec<(String, IssuerTier, IssuerUsage)>| {
            set_issuer_usage(samples);
            runtime.block_on(metrics_handler(registry.clone()))
        };
        let series = |rendered: &str, name: &str, issuer: &str, tier: &str| {
            rendered
                .lines()
                .find(|line| {
                    line.starts_with(&format!("{name}{{"))
                        && line.contains(&format!("issuer=\"{issuer}\""))
                        && line.contains(&format!("tier=\"{tier}\""))
                })
                .map(|line| line.rsplit(' ').next().unwrap().to_owned())
        };

        let before = scrape(vec![
            ("moving".into(), IssuerTier::Sandbox, usage(3, 1)),
            ("leaving".into(), IssuerTier::Standard, usage(5, 2)),
        ]);
        assert_eq!(
            series(&before, "issuer_lists", "moving", "sandbox").as_deref(),
            Some("3"),
            "{before}"
        );
        assert!(series(&before, "issuer_keys", "leaving", "standard").is_some());

        let after = scrape(vec![("moving".into(), IssuerTier::Standard, usage(3, 1))]);
        assert_eq!(
            series(&after, "issuer_lists", "moving", "standard").as_deref(),
            Some("3"),
            "{after}"
        );
        assert_eq!(series(&after, "issuer_lists", "moving", "sandbox"), None);
        assert!(
            !after.contains("issuer=\"leaving\""),
            "an issuer that left the registry must not be exported: {after}"
        );
    }
}
