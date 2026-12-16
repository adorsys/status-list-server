# Observability & OpenTelemetry Guide

This document describes the telemetry, tracing, and metrics architecture in `status-list-server`, including configuration contracts, local development workflows, Kubernetes/Helm deployment wiring and Prometheus label migration.

## 1. Configuration

Where telemetry goes is set with the standard OpenTelemetry variables. The server's own settings only choose the log format and how many traces are kept.

| Environment Variable           | Allowed Values                          | Default              | Description                                                                                                                                              |
| ------------------------------ | --------------------------------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `OTEL_EXPORTER_OTLP_ENDPOINT`  | URL (e.g. `http://otel-collector:4317`) | (none)               | The Collector that receives traces, logs and, in production, metrics over OTLP/gRPC. Without it nothing is exported, even with per-signal endpoints set. |
| `OTEL_METRICS_EXPORTER`        | `otlp`, `prometheus`, `none`            | `otlp`               | Production pushes metrics over OTLP only while it names `otlp`. Other names are ignored with a warning.                                                  |
| `OTEL_RESOURCE_ATTRIBUTES`     | `key=value` pairs, comma-separated      | (none)               | Resource attributes, such as `service.namespace`, added to traces, logs and pushed metrics. A `service.name` here is replaced; set `OTEL_SERVICE_NAME`.  |
| `OTEL_SERVICE_NAME`            | Any name                                | `status-list-server` | The service's name in the backends.                                                                                                                      |
| `APP_SERVER__ENABLE_METRICS`   | `true`, `false`                         | `false`              | Serves `/metrics` for a Prometheus scrape. The chart and `.env.template` turn it on.                                                                     |
| `APP_ENV`                      | `development`, `production`             | `development`        | Core environment selector.                                                                                                                               |
| `APP_TELEMETRY__ENVIRONMENT`   | `development`, `production`             | (inherits `APP_ENV`) | `development` logs human-readable text. `production` logs JSON and is the only one that pushes metrics.                                                  |
| `APP_TELEMETRY__SAMPLER_RATIO` | Float `0.0` – `1.0`                     | `1.0`                | Trace sampling ratio (`1.0` = 100% sampling).                                                                                                            |

The exporters also read the other standard `OTEL_EXPORTER_OTLP_*` variables, such as headers, timeout and compression.

The server speaks OTLP/gRPC only, so the endpoint names the Collector's gRPC port, usually `4317`,
and `OTEL_EXPORTER_OTLP_PROTOCOL` is ignored. Headers often carry a token: in Kubernetes, set
`OTEL_EXPORTER_OTLP_HEADERS` through `statuslist.secretEnv`, not `statuslist.env`.

## 2. Kubernetes

The chart deploys no Collector: the server sends to the cluster's own. Name it and let the NetworkPolicy reach it:

```yaml
statuslist:
  env:
    OTEL_EXPORTER_OTLP_ENDPOINT: "http://otel-collector.monitoring.svc.cluster.local:4317"
    OTEL_RESOURCE_ATTRIBUTES: "service.namespace=status-list"
  networkPolicy:
    telemetryEgress:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: monitoring
        podSelector:
          matchLabels:
            app.kubernetes.io/name: opentelemetry-collector
```

`values-datev-staging.yaml` is a complete example.

When a ServiceMonitor scrapes `/metrics`, also set `OTEL_METRICS_EXPORTER=prometheus`, as
`values-production.yaml` does, so a Collector that forwards metrics to Prometheus doesn't store
each series twice.

### Network Policy Considerations

When `statuslist.networkPolicy.enabled=true` is set:

- **Egress** on the OTLP/gRPC port `4317` is allowed only to the peers in
  `statuslist.networkPolicy.telemetryEgress`. With `OTEL_EXPORTER_OTLP_ENDPOINT` set on another
  port than `443` and that list empty, the render fails, since every export would be dropped.
- The status-list-server pod does **not** receive inbound traffic on collector ports.

## 3. Local Development Workflow

### Running the Observability Stack

In local development, the server starts by default. The `observability`
profile adds the OpenTelemetry Collector, Prometheus, Jaeger, Alertmanager,
Grafana, and Pushgateway. Set `GRAFANA_ADMIN_PASSWORD` in your local `.env` or shell first:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4317 \
  docker compose --profile observability up -d
```

To add PostgreSQL, ACME, and AWS services and enable their matching app features:

```bash
FEATURES=postgres,aws OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4317 \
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
