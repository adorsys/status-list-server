# Observability & OpenTelemetry Guide

This document describes the telemetry, tracing, and metrics architecture in `status-list-server`, including configuration contracts, local development workflows, Kubernetes/Helm deployment wiring and Prometheus label migration.

## 1. Environment & Configuration Contract

Telemetry behavior is determined primarily by the deployment environment (`APP_ENV`), with explicit overrides available via environment variables:

| Environment Variable           | Allowed Values                     | Default                 | Description                                                                                                                        |
| ------------------------------ | ---------------------------------- | ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `APP_ENV`                      | `development`, `production`        | `development`           | Core environment selector. `development` outputs human-readable logs to stdout. `production` emits structured JSON logs to stdout. |
| `APP_TELEMETRY__ENABLED`       | `true`, `false`                    | `true`                  | Explicit toggle to enable or disable OpenTelemetry OTLP trace, metric, and log exporting.                                          |
| `APP_TELEMETRY__ENVIRONMENT`   | `development`, `production`        | (inherits `APP_ENV`)    | Explicit override for telemetry environment log formatting selection.                                                              |
| `APP_TELEMETRY__OTLP_ENDPOINT` | URL (e.g. `http://localhost:4317`) | `http://localhost:4317` | Target OTLP gRPC collector endpoint.                                                                                               |
| `APP_TELEMETRY__SAMPLER_RATIO` | Float `0.0` – `1.0`                | `1.0`                   | Trace sampling ratio (`1.0` = 100% sampling).                                                                                      |
| `OTEL_METRICS_EXPORTER`        | `otlp`, `prometheus`, `none`       | `otlp`                  | Standard OpenTelemetry exporter list. Production pushes metrics over OTLP only while it names `otlp`; `/metrics` is always served. |
| `OTEL_RESOURCE_ATTRIBUTES`     | `key=value` pairs, comma-separated | (none)                  | Standard OpenTelemetry resource attributes, such as `service.namespace`, added to traces, logs and pushed metrics.                 |

> [!NOTE]
> Reusing `APP_ENV` guarantees that applications inheriting standard environment settings automatically use pretty stdout logging in development while exporting structured JSON OTLP data in production.

## 2. Helm Deployment Architecture & Wiring

When deploying via Helm (`deploy/helm/chart`), OpenTelemetry Collector integration is provided by the official
[`open-telemetry/opentelemetry-collector`](https://github.com/open-telemetry/opentelemetry-helm-charts/tree/main/charts/opentelemetry-collector)
subchart. Configuration is under the `opentelemetry-collector` key in `values.yaml`.

### `opentelemetry-collector.enabled` ↔ `APP_TELEMETRY__ENABLED` Relationship

Setting `.Values.opentelemetry-collector.enabled=true` automatically sets `APP_TELEMETRY__ENABLED="true"`
and wires `APP_TELEMETRY__OTLP_ENDPOINT` on the status-list-server application pod to the in-cluster
collector service:

```text
http://<release>-opentelemetry-collector.<namespace>.svc.cluster.local:<otlp-grpc-port>
```

The OTLP gRPC port is read from `opentelemetry-collector.ports.otlp.servicePort` (default `4317`).

### Deployment Mode

The collector runs as a `Deployment` (one replica, `mode: deployment` in `values.yaml`). This matches
the previous custom standalone deployment topology. Sidecar mode is not used.

### Configuring Exporters

The default `values.yaml` wires the collector's pipelines to real backends out of the box:

- **Traces** → `otlp/tempo`, using `global.observability.tempo.endpoint` (default
  `tempo.monitoring.svc.cluster.local:4317`).
- **Logs** → `otlphttp/loki`, using `global.observability.loki.logsEndpoint` (default
  `http://loki-gateway.monitoring.svc.cluster.local/otlp/v1/logs`).
- **Metrics** → `debug` only. The `/metrics` ServiceMonitor scrape is the authoritative SLI
  path (see §4 and the cluster dependency notes), so metrics are deliberately not
  remote-written over OTLP to avoid double ingestion.

`debug` remains in the picture as development scaffolding (it prints telemetry to the
collector's stdout); it is not a configured backend pipeline on its own.

For production, use the supported `global.observability` endpoint overrides rather than
replacing the whole collector config. Point the existing pipelines at your infrastructure by
overriding the endpoints, for example:

```yaml
global:
  observability:
    tempo:
      # OTLP/gRPC endpoint (host:port, no scheme) for traces.
      endpoint: "tempo.observability.svc.cluster.local:4317"
    loki:
      # Full OTLP/HTTP logs URL, including the /otlp/v1/logs path.
      logsEndpoint: "http://loki-gateway.observability.svc.cluster.local/otlp/v1/logs"
```

These feed the `otlp/tempo` and `otlphttp/loki` exporters already defined in the default
`opentelemetry-collector.config`, so the configured default pipelines (traces → Tempo,
logs → Loki, metrics → debug) are preserved.

Only when you need different pipeline wiring should you override the
`opentelemetry-collector.config` block in your environment-specific values — for example, to
add a Prometheus exporter or route metrics elsewhere. If you do, keep the `batch` /
`memory_limiter` processors and the existing `otlp/tempo` and `otlphttp/loki` exporters, and
only change what your deployment actually requires:

```yaml
opentelemetry-collector:
  config:
    exporters:
      otlp/tempo:
        endpoint: "{{ .Values.global.observability.tempo.endpoint }}"
        tls:
          insecure: true
      otlphttp/loki:
        logs_endpoint: "{{ .Values.global.observability.loki.logsEndpoint }}"
      debug:
        verbosity: basic
      prometheus:
        endpoint: "0.0.0.0:8889"
    service:
      pipelines:
        traces:
          exporters: [otlp/tempo]
        metrics:
          exporters: [debug, prometheus]
        logs:
          exporters: [otlphttp/loki]
```

> [!NOTE]
> Exposing the Prometheus exporter port via `ports.prometheus` makes it reachable inside the cluster, but Prometheus still needs to discover it. Either add `prometheus.io/scrape: "true"` pod annotations (if using annotation-based discovery) or create a `ServiceMonitor` / `PodMonitor` (if using the Prometheus Operator). The default chart uses a `ServiceMonitor` for the application's own `/metrics` endpoint, not the collector's Prometheus exporter.

Default values reference: <https://github.com/open-telemetry/opentelemetry-helm-charts/blob/main/charts/opentelemetry-collector/values.yaml>

### Sending to a Shared Collector

A cluster that runs its own OpenTelemetry Collector doesn't need the bundled one. Turn the
subchart off and point the server at the shared Collector:

```yaml
statuslist:
  env:
    APP_TELEMETRY__ENABLED: "true"
    APP_TELEMETRY__OTLP_ENDPOINT: "http://otel-collector.monitoring.svc.cluster.local:4317"
    OTEL_RESOURCE_ATTRIBUTES: "service.namespace=status-list"
  networkPolicy:
    telemetryEgress:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: monitoring
        podSelector:
          matchLabels:
            app.kubernetes.io/name: opentelemetry-collector

opentelemetry-collector:
  enabled: false
```

Set `APP_TELEMETRY__ENABLED` yourself: without the bundled Collector the chart turns telemetry
off. `values-datev-staging.yaml` is a complete example.

When a ServiceMonitor scrapes `/metrics`, also set `OTEL_METRICS_EXPORTER=prometheus`, as
`values-production.yaml` does, so a Collector that forwards metrics to Prometheus doesn't store
each series twice.

### Network Policy Considerations

When `statuslist.networkPolicy.enabled=true` is set:

- **Egress** from the status-list-server pod to the bundled collector on OTLP ports `4317` (gRPC) and `4318` (HTTP) is explicitly allowed.
- **Egress** on the same ports to the peers in `statuslist.networkPolicy.telemetryEgress` is allowed, for a Collector the release doesn't deploy.
- The status-list-server pod does **not** receive inbound traffic on collector ports.

## 3. Local Development Workflow

### Running the Observability Stack

In local development, the server starts by default. The `observability`
profile adds the OpenTelemetry Collector, Prometheus, Jaeger, Alertmanager,
Grafana, and Pushgateway. Set `GRAFANA_ADMIN_PASSWORD` in your local `.env` or shell first:

```bash
APP_TELEMETRY__ENABLED=true \
  docker compose --profile observability up -d
```

To add PostgreSQL, ACME, and AWS services and enable their matching app features:

```bash
FEATURES=postgres,aws APP_TELEMETRY__ENABLED=true \
  docker compose -f docker-compose.yml -f compose/postgres.yml \
    --profile postgres --profile acme --profile aws \
    --profile observability up -d --build
```

Services provisioned for observability:

- **Status List Server (public)**: `http://localhost:8000`
- **Prometheus Metrics (admin listener)**: `http://localhost:8002/metrics`
- **Prometheus UI**: `http://localhost:9090`
- **Jaeger UI**: `http://localhost:16686`
- **OTLP Collector**: `localhost:4317` (gRPC) / `localhost:4318` (HTTP) / `localhost:8889` (Prometheus metrics exporter)

### Inspecting Traces in Jaeger

1. Open `http://localhost:16686` in your browser.
2. Select Service: `status-list-server`.
3. Click **Find Traces** to view distributed trace timelines, spans, and attributes.

## 4. Prometheus Metric Label Migration

Metrics are exported via the in-process Prometheus exporter (`opentelemetry-prometheus`).

### Scope Label (`otel_scope_name`)

Metrics recorded through OpenTelemetry include the instrumentation scope label:

```prometheus
otel_scope_name="status-list-server"
```

#### Migration Guidance for Existing Dashboards & Alerts

If you have existing Grafana dashboards or Prometheus alerting rules:

- **Aggregations**: Ensure queries grouping by labels either aggregate over `otel_scope_name` or specify `{otel_scope_name="status-list-server"}` to avoid double-counting if multiple instrumentation scopes exist.
- **Example Query Update**:

  ```promql
  # Before
  sum(rate(axum_http_requests_duration_seconds_count[5m])) by (status)

  # After
  sum(rate(axum_http_requests_duration_seconds_count{otel_scope_name="status-list-server"}[5m])) by (status)
  ```

## 5. Trace Retention & Privacy Posture

In accordance with [IETF OAuth Status List (draft-21 §12.7 - Privacy Considerations)](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html#section-12.7):

- **Attribute Scoping**: Spans record operational metadata such as `list_id` and `issuer` to facilitate debugging and error tracking. Personally identifiable information (PII) or subject identity details must not be captured in trace attributes.
- **Trace Retention**: In alignment with the historical snapshot retention guidelines, production trace storage (e.g. in Jaeger or Tempo) should apply retention policies matching data minimization principles (e.g. purging trace data past the configured operational window).
