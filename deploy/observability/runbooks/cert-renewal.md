# Runbook: Certificate Renewal

Alerts:

- `SigningCertificateRotationRejected` (severity=warn) fires while the latest
  signing-key rotation attempt on a running pod is a failure.
- `CertRenewalFailures` (severity=warn) — fires when the certificate expires
  within 14 days (`cert_time_to_expiry_seconds <= 14d`): renewal is not
  refreshing the certificate and there is runway to intervene.
- `CertRenewalErrorBudgetCritical` (severity=page) — fires when the certificate
  expires within 7 days (`cert_time_to_expiry_seconds <= 7d`): imminent expiry,
  verifiers will reject new status-list tokens unless action is taken
  immediately.

## What fired

ACME renewals run on a low-frequency cycle (every few days to weeks, governed
by the renewal strategy), not a continuous stream, so a `rate()` of the
`cert_renewal_failures_total` / `cert_renewal_attempts_total` counters over a
fixed window is `0/0 = NaN` whenever no renewal happened in the window and can
never fire reliably.

The expiry alerts watch the continuous `cert_time_to_expiry_seconds` gauge.
The file-backed signer reports the earliest expiry in the mounted chain at
scrape time.

## Ranked likely causes

For the EKS `fscert` profile, inspect the dedicated cert-manager Certificate
first. The app reads its Secret and cannot renew it itself. The app's ACME
renewal counters and `cert_last_successful_renewal_timestamp` do not apply to
this profile.

```bash
kubectl get certificate statuslist-token-signing -n statuslist
kubectl describe certificate statuslist-token-signing -n statuslist
kubectl get certificaterequests -n statuslist
```

When `SigningCertificateRotationRejected` fires, look for
`event="rotation_failed"` in the app logs. A message naming `not valid before`
means the replacement is waiting for its validity window. The app keeps the
previous chain until its earliest expiry and retries the mounted chain at the
reported time. The alert clears when the replacement activates. Wait for
activation before restarting the pod. Startup rejects the mounted chain
while any certificate in it is still future-dated.

A message naming `lacks extended key usage` means the issuer produced a leaf
without the configured `APP_SERVER__CERT__EKU` (by default id-kp-oauthStatusSigning,
`1.3.6.1.5.5.7.3.45`). The app keeps signing with the previous chain until
its earliest certificate expiry. Check the leaf that the Secret holds:

```bash
kubectl get secret statuslist-token-signing -n statuslist \
  -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -ext extendedKeyUsage,keyUsage
```

1. **ACME / DNS challenge failure** — the DNS-01 or HTTP-01 challenge handler
   (Route53, Cloudflare, GCloud, Azure, acme-dns, Pebble) could not satisfy the
   CA. Bad DNS credentials, rate limits, or provider outage.
2. **Secrets/material backend outage** — the signing-key storage (Vault, cloud
   KMS) is unavailable, so the new key cannot be persisted.
3. **Rate limiting from the CA** — too many orders against the ACME directory.
4. **Renewal scheduler stopped** — the scheduler task crashed or was disabled, so
   renewal simply stopped firing.

## Diagnostics

```promql
# Remaining time before the certificate is invalid (seconds).
cert_time_to_expiry_seconds{otel_scope_name="status-list-server"}
# When the last successful renewal happened.
cert_last_successful_renewal_timestamp{otel_scope_name="status-list-server"}
# Renewal activity over the past month (informational).
sum(increase(cert_renewal_attempts_total{otel_scope_name="status-list-server"}[30d]))
sum(increase(cert_renewal_failures_total{otel_scope_name="status-list-server"}[30d]))
```

```bash
# Renewal activity via logs
docker compose logs app | grep -i -E "renew|acme|challenge"
# Manual renewal attempt triggers the scheduler
curl -f http://localhost:8002/health/ready
```

## Mitigation

For EKS `fscert`, inspect the Certificate and its CertificateRequests, Orders,
and Challenges. Restore the `letsencrypt-prod` ClusterIssuer or its Route53
DNS challenge path if issuance is failing. Confirm that the
`statuslist-token-signing` Certificate becomes Ready and the mounted Secret
updates. Confirm the app reloads the signer and check the earliest expiry in
the new chain. The app's
ACME renewal scheduler and counters are not part of this path.

For images with app-managed ACME renewal:

1. Confirm the ACME account / DNS credentials are valid and un-expired.
2. Test the DNS challenge path the handler uses; fix the provider config.
3. Ensure the material backend is reachable so the new key persists; otherwise
   the renewal will not stick.
4. After fixing, trigger a renewal (`renew_cert_if_needed`) or wait for the cron;
   confirm `cert_time_to_expiry_seconds` rises back above the alert threshold,
   which also advances `cert_last_successful_renewal_timestamp`.

## Escalation

- Warn (≤14d): no page. Root-cause and fix before the certificate expires.
- Page (≤7d): treat as imminent-expiry incident. The certificate will stop being
  valid for token verification; follow the relevant renewal path immediately
  and, if renewal cannot be restored in time, plan a manual re-issue.
