# Operator Troubleshooting Reference

This guide is an error-indexed reference for the Status List Server. Each entry maps an
exact error message or symptom to its root cause, copy-paste diagnostics, and a fix. It is
organized around the four operational areas that account for most incidents:

1. [Startup & Connection Failures](#startup--connection-failures)
2. [Secret & Token Key Rotation Failures](#secret--token-key-rotation-failures)
3. [Kubernetes & External Secrets Operator Issues](#kubernetes--external-secrets-operator-issues)
4. [Helm & Upgrade Issues](#helm--upgrade-issues)
5. [Status List Quota](#status-list-quota)

Object names below follow the production release (`statuslist` in namespace
`statuslist`). Substitute your release/namespace for other deployments.

| Standard object    | Kubernetes name                                |
| ------------------ | ---------------------------------------------- |
| Deployment         | `statuslist-status-list-server-deployment`     |
| Application Secret | `statuslist-secret`                            |
| ExternalSecret     | `statuslist-external-secret`                   |
| SecretStore        | `statuslist-secret-store`                      |
| NetworkPolicy      | `statuslist-status-list-server-network-policy` |

> **Naming caveat:** Object names above assume release `statuslist` with **no
> `fullnameOverride`** set. The Deployment (`<fullname>-deployment`) and dependent object names
> derive from the Helm `fullname` helper, which honors `fullnameOverride`; if you set it, substitute
> that value for `statuslist-status-list-server` in every command below. The application Secret name
> is fixed (`statuslist-secret`) and is not configurable.

Application errors are quoted verbatim from the source (see the `Source` line in each entry),
so they stay grep-able. Kubernetes and External Secrets Operator (ESO) symptoms are platform
behaviors and are labeled as such.

---

## Startup & Connection Failures

### Memory database refused in production

**When you see this:** Configuration loading fails with `the memory database backend cannot persist static key revocations in production`.

**Cause:** Static key revocation history is durable trust state. The in-memory database loses tombstones on restart, so production requires a SQL backend.

**Fix:** Set `APP_DATABASE__BACKEND` to `sqlite`, `postgres`, or `mysql` and configure the corresponding database connection. The memory backend remains available for development.

### `Failed to connect to database (kind=connection, backend=postgres, host=..., port=..., database=...)`

**When you see this:** At startup, immediately after config validation. The message carries a
redacted target (backend, host, port, database), never the password or URL. `kind` is the
classifier of the underlying driver failure: `connection` (TCP/auth handshake to the server)
and `connection_acquire` (could not get a pool connection within `acquire_timeout`), among a
small closed set (`connection`, `connection_acquire`, `execution`, `query`, `conversion`,
`last_insert_id`, `missing_primary_key`, `record_not_found`, `attribute_not_set`, `custom`,
`type`, `json`, `migration`, `record_not_inserted`, `record_not_updated`).

**Root cause:** One of:

- The database is unreachable on `host:port` (network policy, wrong service name, or the
  database is down).
- Invalid credentials (wrong username/password, or the secret mounted into the pod is stale
  or different from what the database expects).
- The configured `connect_timeout_secs` / `acquire_timeout_secs` are too low for the network
  in front of the database.

**Diagnostics:**

```bash
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=200
kubectl describe pod -l app.kubernetes.io/name=status-list-server -n statuslist
# What host/port is the pod actually talking to?
kubectl get pod -l app.kubernetes.io/name=status-list-server -n statuslist -o jsonpath='{.items[*].spec.containers[*].env}'
# The password is mounted as a file; confirm the mount and its key names (never the value):
kubectl get secret statuslist-secret -n statuslist \
  -o go-template='{{range $k,$v := .data}}{{println $k}}{{end}}'
```

**Fix:**

- Confirm reachability from inside the pod. The published image is scratch-based (no shell or
  `nc`), so attach a temporary debug container with a utility image instead of `exec`:

  ```bash
  kubectl debug -it deploy/statuslist-status-list-server-deployment -n statuslist \
    --image=alpine -- sh -c 'command -v nc || apk add --no-cache netcat-openbsd; nc -vz <db-host> <db-port>'
  ```

- Fix credentials: rotate the database password key mounted by the chart (`postgres-password`
  by default for upgrade safety, or `database-password` after migration), or correct the database
  `username`/`name`. See the Kubernetes section below when a `CrashLoopBackOff` wraps this.
- If the error is `kind=connection_acquire`, raise `database.pool.max_connections` headroom or
  the `acquire_timeout_secs` in your values (`APP_DATABASE__POOL__*`).

**Prevention:** Keep the pool size below the database's `max_connections` budget across all
replicas. Verify a password rotation by restarting the rollout and watching this specific message
disappear.

---

### `Failed to connect to database ... pool timed out while waiting for an open connection` while PostgreSQL is reachable and authenticates

**When you see this:** At startup, the pod crash-loops (`CrashLoopBackOff`) with the _pool_
timeout message rather than an immediate connect/auth error. Raising `APP_DATABASE__POOL__*`
timeouts (e.g. `ACQUIRE_TIMEOUT_SECS=60`, `CONNECT_TIMEOUT_SECS=60`) does **not** help: the pod
keeps exiting after roughly the same delay.

**Observed during local k3d testing (two-node cluster):** this is a **distinct** failure from the
`kind=connection` / `kind=connection_acquire` entry above. The PostgreSQL pod is `Running` and
ready, DNS resolves, raw TCP to the ClusterIP is open, and a standalone `psql` client
(`sslmode=disable`) connects and returns `SELECT 1`, yet the application's connection pool still
times out. Critically, **PostgreSQL logs (e.g. `kubectl logs <postgres-pod>`) show no connection
activity at all** and the app init container's `wait-for-db` `nc -z` probe succeeds. This
means the pool connectors are not completing a connection to the database.

**Diagnostics:**

```bash
kubectl get pods -n <namespace> -o wide
kubectl logs -l app.kubernetes.io/name=status-list-server -n <namespace> --tail=50
kubectl logs -n <namespace> <postgres-pod> --tail=100   # look for "connection authorized" / auth errors
# Confirm the target host actually resolves from the app's node:
kubectl get svc -n <namespace> <release>-postgres -o jsonpath='{.spec.clusterIP}{"/"} {.spec.ports[0].port}{"\n"}'
kubectl run pgcheck --image=postgres:16.3 --restart=Never --env="PGPASSWORD=<pw>" --command -- \
  sh -c 'timeout 15 psql "host=<release>-postgres.<ns>.svc.cluster.local port=5432 user=postgres dbname=<db> sslmode=disable connect_timeout=8" -c "SELECT 1;"'
kubectl delete pod pgcheck --ignore-not-found
```

`switching sslmode=disable via APP_DATABASE__QUERY and raising the pool timeouts` are both
confirmed **not** to resolve it here.

**Fix:** Not yet established: a maintainer must confirm whether the application's connection
pool is failing to initiate the TCP/driver handshake (e.g. driver TLS or a resolution path that
differs from `psql`) on multi-node clusters. Treat this as **upstream investigation**, not an
operator misconfiguration. If you only need a local smoke test, a single-node cluster (one server,
no agent) avoids the cross-node path.

**Prevention:** Keep PostgreSQL and the application on the same node for local/dev testing, and
verify the database truly received a connection attempt (postgres logs) before assuming an auth or
pool-tuning problem.

---

### `Database backend 'X' configured, but feature flag for it was not compiled in.`

**When you see this:** At startup, when the configured `database.backend` is `Memory` and the
`memory` feature is absent, or any backend whose compile-time feature was not enabled. There are
**two distinct messages** depending on which backend is missing; grep for either variant:

- `Database backend 'memory' configured, but 'memory' feature flag was not compiled in.`
  (the `Memory` backend when the `memory` feature is absent)
- `Database backend 'X' configured, but feature flag for it was not compiled in.`
  (a backend compiled out entirely, no SQL/memory feature present)

**Root cause:** Image **variant mismatch**: the container image you pulled was built with a
different feature set than the configuration expects (e.g. a build without `postgres`/`sqlite`/
`mysql`/`memory` being told to use that backend).

**Diagnostics:**

```bash
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=50
helm get values statuslist -n statuslist
kubectl get pod -l app.kubernetes.io/name=status-list-server -n statuslist -o jsonpath='{.items[0].spec.containers[0].image}'
```

**Fix:** Use the image variant compiled for your backend, or set `database.backend` to a backend
the image supports. The default follows the image's compiled backend support.

**Prevention:** Document which image tag/variant each backend maps to, and pin `statuslist.image`
(digest preferred) so a drifting tag cannot silently change the compiled feature set.

---

### `URL scheme does not match configured backend 'X'. Expected URL starting with ...`

**When you see this:** At startup, when validating the database connection string against the
selected `database.backend`.

**Root cause:** Backend vs scheme mismatch, e.g. `APP_DATABASE__BACKEND=postgres` with a
`mysql://` URL, or a URL using `postgresql://` where the validator only accepts the exact
prefix set. Expected prefixes: `memory:`/`memory`, `postgres://`/`postgresql://`, `mysql://`,
`sqlite:`.

**Diagnostics:**

```bash
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=50
helm get values statuslist -n statuslist
```

**Fix:** Align `database.backend` with the URL scheme (prefer the split fields; see next entry,
which avoids assembling URLs in pod metadata entirely).

**Prevention:** Use split database fields (`APP_DATABASE__HOST/PORT/USERNAME/NAME/QUERY`) with
`APP_DATABASE__BACKEND` rather than a hand-assembled `database.url`.

---

### `Ambiguous database configuration: use either database.url or split database fields, not both`

**When you see this:** At startup, when both the full `database.url` _and_ any split field
(`host`, `username`, `password`, `name`) are set.

**Root cause:** Mixed configuration: the app refuses to guess which source wins.

**Diagnostics / Fix:** Inspect the effective env (`helm get values`, or the pod env as in the
first entry). Keep exactly one source of truth: either `APP_DATABASE__URL` alone, or the split
fields with the chart-managed `APP_DATABASE__PASSWORD_FILE` mount. Remove the other.

**Prevention:** The Helm chart already rejects `APP_DATABASE__URL` (it would expose assembled
credentials in pod metadata); see the Helm section. Use the split fields on Kubernetes.

---

### `Missing required config field: database.password`

**When you see this:** At startup, when a split database field required to assemble the URL is
absent/empty. The same pattern applies to `database.host`, `database.username`, `database.name`,
and to the combined `database.url or split database fields`.

**Root cause:** A required config value is not present. In the Helm/deployment model this is
usually a **missing or empty secret mount / env**: the pod has no `APP_DATABASE__PASSWORD_FILE`
pointing at a mounted password, or `statuslist-secret` is missing the configured mounted key
(`postgres-password` by default, or `database-password` after migration).

**Diagnostics:**

```bash
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=50
# List the secret's key names (never their values):
kubectl get secret statuslist-secret -n statuslist \
  -o go-template='{{range $k,$v := .data}}{{println $k}}{{end}}'
kubectl describe pod -l app.kubernetes.io/name=status-list-server -n statuslist
```

**Fix:** Ensure the secret with the configured mounted key exists and is referenced. In ESO
mode, confirm the ExternalSecret synced it (see the Kubernetes section). In fallback mode,
confirm `statuslist.fallbackSecret.stringData` contains the key. PostgreSQL deployments should
also keep the compatibility `postgres-password` key for the bundled PostgreSQL chart.

**Prevention:** Never deliver the password as a plain env value; the chart rejects
`APP_DATABASE__PASSWORD` as a literal and mounts the secret to a file via
`APP_DATABASE__PASSWORD_FILE` instead. The file mount is what lets the watcher pick up a
rotation without a pod restart (see the rotation section below).

---

### Invalid `database.host` or `database.query` validation errors

**When you see this:** At startup. Two distinct messages:

- `Invalid database.host: expected a hostname or IP address without scheme, port, path, userinfo, query, or fragment`
- `Invalid database.query: query parameter keys must be non-empty and contain only ASCII letters, digits, '.', '_' or '-'`
- `Invalid database.query: credential-like query parameter key '...' is not allowed`

**Root cause:** `database.host` contained a scheme/port/userinfo/`@`/`?`/`#`/whitespace, or
trailing/leading `-`/`.`; or `database.query` used a forbidden credential-like key
(`password`, `passwd`, `secret`, `token`, `user`, `username`).

**Diagnostics / Fix:** Correct the offending value. Put port/user/name in their own split fields,
never inside `host`. Put TLS/driver settings such as
`sslmode=verify-full&sslrootcert=/certs/ca.crt` into `database.query` and keep credentials out of
it.

**Prevention:** Use the split fields and a strictly TLS/`sslmode`-only query string.

---

### Vault authentication errors (AppRole vs Kubernetes)

**When you see this:** At startup (the Vault client logs in during construction) or on renewal.
Several distinct strings:

- `Vault auth_method=approle requires 'role_id' to be configured`
- `Vault auth_method=kubernetes requires 'k8s_role' to be configured`
- `Vault configuration missing secret_id: provide 'secret_id' or 'secret_id_path'`
- `Failed to read Vault secret_id from file '...': ...`
- `vault AppRole login denied (HTTP 403)` / `vault Kubernetes login denied (HTTP 403)`
- `vault {AppRole|Kubernetes} login failed: HTTP <status>: <body>`
- `failed to read Kubernetes service account token from '...': ...`
- `Kubernetes service account token in '...' is empty`

**Root cause:**

- AppRole: `role_id` missing, or `secret_id`/`secret_id_path` unset/empty/unreadable, or the
  role/secret pair is rejected (403 usually means the role or secret-id revoked/wrong).
- Kubernetes: `k8s_role` missing, the SA token file at `vault.k8s_token_path` is unreadable or
  empty, or Vault denies the JWT for that role (403).
- Address typo / wrong `vault.auth_mount` / missing `X-Vault-Namespace`.

**Diagnostics:**

```bash
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=100
# List secret key names (never values):
kubectl get secret statuslist-secret -n statuslist \
  -o go-template='{{range $k,$v := .data}}{{println $k}}{{end}}'
# Confirm the service-account token volume is mounted and the expected env is present:
kubectl describe pod -l app.kubernetes.io/name=status-list-server -n statuslist
kubectl get pod -l app.kubernetes.io/name=status-list-server -n statuslist \
  -o jsonpath='{.items[*].spec.containers[*].env}'
```

The published image is scratch-based (no shell), so to inspect the mounted SA token file at
`vault.k8s_token_path` attach a temporary debug container instead of `kubectl exec`:

```bash
kubectl debug -it deploy/statuslist-status-list-server-deployment -n statuslist \
  --image=busybox -- ls -l /var/run/secrets/kubernetes.io/serviceaccount/ 2>/dev/null || true
```

**Fix:** Set the missing config (`vault.role_id` / `vault.secret_id` / `vault.secret_id_path`;
`vault.k8s_role` + `vault.k8s_token_path`). For 403s, fix the Vault role binding: role/secret_id
must match, and the Kubernetes auth role must be bound to the service account the pod runs as.
Set `vault.namespace` when the mount is tenant-scoped.

**Prevention:** Prefer the Kubernetes auth method on EKS (the SA token is rotated by the
platform) and keep the K8s role bound to the minimal ServiceAccount.

---

## Secret & Token Key Rotation Failures

> **Accuracy note:** The application reloads the database password **in-process** when it is
> delivered as a file. It watches the path named by `APP_DATABASE__PASSWORD_FILE` (the chart mounts it by default under
> `/var/run/status-list-server/database/password`) through file watching. On change it builds and
> validates a **new** pool, atomically swaps it into the repositories, then drains the old pool.
> On validation failure the old pool is retained. This replaces the historical "restart required"
> model for images with the watcher and a file-mounted password; a restart is still required only
> when the running image predates the watcher or the password is delivered as an environment
> variable rather than a file.
>
> Vault tokens are renewed/re-authenticated in-process (see the Vault entry below). The filesystem token-signing material is also watched and reloaded in-process when the
> `-fscert` image reads static certificate files from mounted Secrets.

### Database pool rotation after password-file change

**When you see this:** You rotate the configured database password key and update the Secret the pod mounts. The
running pod picks the change up without a restart once the watcher notices the mounted file
changed.

**How it works:**

- The watcher uses the OS file watcher where it is available and falls back to polling every
  `watcher.poll_interval_secs` (default `30`). With a Kubernetes Secret volume, the kubelet
  updates the mounted file when the Secret changes; the watcher sees it.
- On a change it connects a brand-new pool from the current config and `ping()`s it. If the ping
  succeeds (`rotation_succeeded`), the new pool is swapped in atomically and the old pool is
  drained and closed in the background. If validation fails (`rotation_failed`), the **old pool
  is retained** and the app keeps serving on the previous credential.
- Log markers to watch for: `rotation_started`, `rotation_succeeded`, `rotation_failed` (the
  latter two also drive `rotation_failed`/`rotation_succeeded` metrics).

**Diagnostics:**

```bash
kubectl get events -n statuslist --sort-by=.lastTimestamp | tail -40
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=100
# Confirm the password is delivered as a file the watcher can see:
kubectl get pod -l app.kubernetes.io/name=status-list-server -n statuslist \
  -o jsonpath='{.items[*].spec.containers[*].env}'
# Confirm the Secret exists and the key is present (names only):
kubectl get secret statuslist-secret -n statuslist \
  -o go-template='{{range $k,$v := .data}}{{println $k}}{{end}}'
```

**If rotation did not happen / the app still uses the old password:**

- Rotation only runs when `database.password_file` is set (the chart sets it via
  `APP_DATABASE__PASSWORD_FILE`). If the password is delivered as a literal environment
  variable or the image predates the watcher, there is nothing to watch and a restart is still
  required:

  ```bash
  kubectl rollout restart deployment/statuslist-status-list-server-deployment -n statuslist
  kubectl rollout status deployment/statuslist-status-list-server-deployment -n statuslist
  ```

- Check the pod actually mounts the Secret (a stale mount or a Secret that never changed means
  the file content is unchanged, so the watcher reports no change).
- When rotation is automated (ESO), the app Secret is rewritten by the controller; the watcher
  only fires after the kubelet propagates the new file into the pod volume.

**Prevention:** Deliver the password as a file (`APP_DATABASE__PASSWORD_FILE`, the chart
default), keep the watcher polling interval aligned with your rotation cadence, and watch for
`rotation_failed`; the old pool is retained on validation failure, so a failed rotation is
non-disruptive but leaves the app on the previous credential until the file is valid again.

---

### Token signing key / certificate mismatch or invalid PEM encoding

**When you see this:** At startup, when the `-fscert` image loads and parses static certificate
material. Strings include:

- `{certificate|signing key} material must be PEM text`
- `{certificate|signing key} material must be PEM text; file '...' is not valid UTF-8 (DER is unsupported; convert it to PEM)`
- `failed to read certificate PEM file '...': ...` / `failed to read signing key PEM file '...': ...`
- `store certificate key '...' was not found` / `store signing key '...' was not found`
- Configuration validation errors for incompatible file and storage settings

**Root cause:** The cert and signing key do not match (a rotated key paired with the old cert), a
file/key is missing or unreadable, or the stored value is not PEM text (e.g. a
secret written as plain text or DER).

**Diagnostics:**

```bash
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=50
# List the secret's key names (never values):
kubectl get secret statuslist-secret -n statuslist \
  -o go-template='{{range $k,$v := .data}}{{println $k}}{{end}}'
```

**Fix:** Replace the material with a matching PEM certificate and PEM key pair. Confirm both keys
exist and are readable at the configured path/store-key. When the signing material is file-mounted, the server reloads it in-process
on file change; a rollout is only needed to re-read a changed value when it is delivered another
way:

DER is intentionally unsupported. Convert it before configuring the server:

```bash
openssl x509 -inform DER -in certificate.der -out certificate.pem
openssl pkey -inform DER -in signing-key.der -out signing-key.pem
```

For a secret backend holding standard or URL-safe base64 DER, decode the value to a DER file
first, run the appropriate conversion above, then replace the stored value with PEM text. The
application-facing value must be PEM, not base64-encoded PEM or DER.

```bash
kubectl rollout restart deployment/statuslist-status-list-server-deployment -n statuslist
```

**Prevention:** Rotate cert and key together in one transaction, and validate the pair locally
(`openssl x509 -noout -pubkey -in cert.pem` vs `openssl pkey -pubout -in key.pem`) before
writing it to the store/mount.

---

### Signing certificate lacks the status-signing extended key usage

**When you see this:** At startup, or in a `rotation_failed` log after a file change, when the
`-fscert` image loads its certificate. Strings include:

- `signing certificate lacks extended key usage 1.3.6.1.5.5.7.3.45`
- `signing certificate lacks digitalSignature key usage`
- `signing certificate includes anyExtendedKeyUsage`
- `signing certificate is not valid before ...`
- `signing certificate expired at ...`
- `server.cert.eku '...' is not a valid object identifier`

**Root cause:** Builds without the `acme` feature require the leaf certificate (the first PEM
block) to list the OID from `APP_SERVER__CERT__EKU`, by default id-kp-oauthStatusSigning
(`1.3.6.1.5.5.7.3.45`) and include `digitalSignature`. The server rejects
`anyExtendedKeyUsage` even if the leaf also lists the required OID. A
certificate from Let's Encrypt or a CA profile without the required purpose
is rejected. An `APP_SERVER__CERT__EKU` override changes the required purpose.
Every certificate in a file or inline signing chain must be within its
validity period when loaded. A failed reload keeps the previous signing chain
active until its earliest certificate expiry.

**Diagnostics:**

```bash
openssl x509 -in tls.crt -noout -dates -ext extendedKeyUsage,keyUsage
openssl storeutl -noout -text -certs tls.crt | grep -E 'Subject:|Not (Before|After)'
```

**Fix:** Issue the signing certificate from a CA profile that adds `1.3.6.1.5.5.7.3.45` to the
extended key usage, and remove any stale `APP_SERVER__CERT__EKU` override. For a local
self-signed certificate, add `-addext keyUsage=digitalSignature -addext extendedKeyUsage=1.3.6.1.5.5.7.3.45` to
`openssl req -x509`, or use `demo/generate-dev-cert.py`.

If a mounted signing chain is rejected because a certificate is not yet valid,
the watcher keeps the active signer and re-reads the mounted certificate and
key when the latest `notBefore` in the replacement chain is reached. The
replacement must pass validation before it becomes active.

**Prevention:** Check the extended key usage of a new certificate before writing it to the
mount or store.

---

### Vault token renewal / re-authentication failures

**When you see this:** Runtime only (Vault is used as the crypto-material backend). The client
renews at 80% of TTL via `renew-self`, then re-logs-in if renewal fails. Failure
strings include:

- `Token renewal failed, re-authenticating: <err>` (renewal failed, re-login attempted)
- `vault authentication in cooldown backoff after recent failure` (5s cooldown after a failure)
- `token renewal failed: HTTP <status>: <body>`
- `vault access denied for path '<path>'` (login OK, but the token lacks the KV policy)
- `vault load failed for path '<path>': HTTP <status>` / `vault store failed ...`

**Root cause:** The Vault token or the underlying role no longer has access (403 on read/write),
the AppRole `secret_id` was revoked/rotated, the Service Account JWT was rotated and Vault no
longer honors it, or the Vault server is unreachable during renewal.

**Diagnostics:**

```bash
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=100
# Vault-side (run against your Vault/OpenBao):
vault token lookup   # confirm the client token is alive and renewable
vault policy list
```

**Fix:** Recreate the AppRole `secret_id` / K8s auth role binding, or restore Vault reachability.
Because the app re-authenticates automatically, repairing the credential is usually enough: no
restart required unless the KV policy/path prefix is wrong (fix `vault.path_prefix`, `vault.mount`).

**Prevention:** Keep `vault.secret_id` in a secret (not plaintext config), and prefer renewable
tokens with adequate `lease_duration` so the 80% renewal window has headroom. Ensure the token
policy grants the KV paths actually used.

---

## Kubernetes & External Secrets Operator Issues

### Pod `CrashLoopBackOff` waiting for database or secret mount

**When you see this:** `kubectl get pods` shows `CrashLoopBackOff`; the container is starting and
exiting with one of the startup errors in the first section.

**Root cause:** The pod cannot reach the database or cannot read a required secret at startup
(config errors above surface as a crash, not a healthy retry). Initializing containers
(`statuslist.initContainers`, e.g. a `wait-for-db` probe) may also be failing, keeping the
app from ever starting.

**Diagnostics:**

```bash
kubectl describe pod -l app.kubernetes.io/name=status-list-server -n statuslist
kubectl get events -n statuslist --sort-by=.lastTimestamp | tail -40
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=200 --previous
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=200
```

**Fix:** Resolve the underlying startup error (see Section 1). If an init container is the
gate, confirm the DB service name/DNS (`<release>-postgres.<ns>.svc.cluster.local`) is correct
and reachable.

**Prevention:** Verify the manifest renders with `helm template --validate` before applying, and
confirm the DB/Secret exist ahead of the rollout.

---

### ExternalSecret sync errors (`Synced=False` / `SecretSyncedError`)

**When you see this:** The app Secret (`statuslist-secret`) is missing or stale, so the pod
fails readiness/startup. This is a **platform scenario**: the `ExternalSecret` CR reports a sync
condition: the term `SecretSyncedError` appears as the `Condition.Reason` on the ExternalSecret,
not as an application log line.

**Root cause:** The ESO controller could not reconcile the ExternalSecret to the SecretStore:
provider auth failure, wrong `secretStoreRef` name/kind, a `refreshInterval` not yet elapsed, or
the SecretStore itself is unhealthy.

**Diagnostics:**

```bash
kubectl get externalsecret statuslist-external-secret -n statuslist
kubectl describe externalsecret statuslist-external-secret -n statuslist
kubectl get secretstore statuslist-secret-store -n statuslist
kubectl describe secretstore statuslist-secret-store -n statuslist
kubectl get externalsecret statuslist-external-secret -n statuslist \
  -o jsonpath='{.status.conditions[?(@.type=="Ready")]}'
# List app-secret key names (never values):
kubectl get secret statuslist-secret -n statuslist \
  -o go-template='{{range $k,$v := .data}}{{println $k}}{{end}}'
```

Check the `Ready`/`Synced` conditions and the `Message` for the specific provider error. Confirm
`spec.secretStoreRef.name` = `statuslist-secret-store` and `kind` = `SecretStore` (they are
validated at render time; see the Helm section).

**Fix:** Depends on the reported provider error, e.g.:

- AWS: the ESO SecretStore needs an explicit `region` (ESO does not read pod instance metadata).
- Vault: verify the provider `auth` block and that the policy grants the KV path.
- Azure WorkloadIdentity: `secretStore.azure.serviceAccountRef.name` must reference the **ESO
  controller** ServiceAccount, not the app one.

After fixing the provider, force a refresh if you do not want to wait `refreshInterval`:

```bash
kubectl annotate externalsecret statuslist-external-secret -n statuslist \
  force-sync=$(date +%s) --overwrite
```

**Prevention:** Deliver the SecretStore provider credentials correctly up front, and monitor the
`ExternalSecret` `Ready=True` condition as the source of truth that the app Secret will be
present.

---

### Pod `Running` but never binds the HTTP port: `connection refused` on the liveness probe (ACME provisioning blocks startup)

**When you see this:** The pod reaches `Running` but stays `NotReady` and keeps restarting; the
liveness probe fails with `Get "http://<pod-ip>:<port>/health/live": connect: connection refused`,
and `curl` against the service/NodePort returns `000`/empty reply. The application log stops
immediately after `telemetry initialized` with no further startup lines: the HTTP server never
binds its `APP_SERVER__PORT` (e.g. `8000`).

**Root cause:** ACME-enabled image variants perform automated DNS-01 certificate issuance at
startup. That requires a DNS provider and valid credentials (see `dns-providers.md`). Without
those credentials, the container can block before binding the HTTP port. The base chart defaults
to the provider-neutral `-fscert` image, which is compiled without ACME and expects static
certificate and signing-key files mounted into the container; AWS Route53 values are present only
when an AWS overlay or custom values file selects them explicitly.

**Diagnostics:**

```bash
kubectl get pod -n <namespace> -o wide
kubectl describe pod -n <namespace> -l app.kubernetes.io/name=status-list-server | grep -iA3 "liveness probe failed\|connection refused"
kubectl logs -n <namespace> -l app.kubernetes.io/name=status-list-server --tail=20
# Check whether a DNS provider was configured for an ACME-enabled variant:
kubectl get deploy -n <namespace> <release>-status-list-server-deployment \
  -o jsonpath='{.spec.template.spec.containers[0].env}' | grep 'APP_SERVER__CERT__DNS__PROVIDER'
```

**Fix (two options):**

- Point the DNS provider at a local/dev ACME server, e.g. set `APP_SERVER__CERT__DNS__PROVIDER`
  to `pebble` and `APP_SERVER__CERT__DNS_CHALLENGE_SERVER_URL` at your Pebble instance (dev only),
  **or**
- Use the `-fscert` image and provide matching certificate + signing-key files through
  `statuslist.secretMounts`, setting `APP_SERVER__CERT__STORE__CERTIFICATE_PATH` and
  `APP_SERVER__CERT__STORE__SIGNING_KEY_PATH` from that mounted Secret. See the [local Helm quick start](LOCAL_DEPLOYMENT.md#4-deploy) for the install command
  that supplies the development certificate and key, and `values.yaml` for the generic
  `secretMounts` shape.

**Prevention:** For any local/dev run, decide up front whether you want automated ACME issuance
or static certificate files. Use an ACME-enabled image only when DNS credentials are configured;
otherwise use `-fscert` with certificate and signing-key files mounted into the pod.

---

### Readiness probe failures (`/health/ready`)

**When you see this:** Pods are `Running` but `NotReady`; the Deployment's readiness probe on
`/health/ready` returns `503` (`NOT_READY`) while `/health/live` keeps returning `200` (`OK`).
Liveness is deliberately decoupled from downstream dependencies; readiness flips only when a
critical dependency check fails or times out (5s), with results cached 1s.

**Root cause:** One of the registered readiness checks fails: database connectivity, cryptographic
material storage reachability, or configured certificate-file availability.

**Diagnostics:**

```bash
kubectl describe pod -l app.kubernetes.io/name=status-list-server -n statuslist
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=200
# Replicate the probe against a running pod (or a local instance).
# Readiness is served on the ADMIN listener (default :8002), not the public one.
curl -s -o /dev/null -w '%{http_code}\n' http://<pod-ip>:8002/health/ready
curl -s http://<pod-ip>:8002/health/ready
```

The detailed failure reasons are logged at `WARN` (`readiness check failed`) rather than
exposed in the unauthenticated response: read the pod logs.

**Fix:** Address the failing dependency: DB reachable/auth OK, or the cert store reachable /
cert files present and readable. In filesystem mode, a missing or unreadable cert or key path
fails readiness independently of whether the key parses as PEM.

**Prevention:** Treat `/health/ready` as the only gate for the readiness probe, and alert on the
`ready=false` transition rather than process liveness.

---

### Network policy egress blocks DB, Vault, or OTLP collector

**When you see this:** The app logs timeout/connection errors to Postgres, Vault, or the OTLP
collector, or readiness fails on `database unreachable`, while the services are verifiably up.

_Source (chart): `deploy/helm/chart/templates/network-policy.yaml`_

**Root cause:** When `statuslist.networkPolicy.enabled`, the rendered `NetworkPolicy` scopes
egress as follows:

- the `postgres` pods (selector `app.kubernetes.io/name=postgres`) plus anything appended via
  `statuslist.networkPolicy.egressInternal`, on the database port only;
- **any destination** on TCP `443` and TCP/UDP `53` (DNS/HTTPS); this egress rule has no
  destination selector, so it is not limited to the pod selectors;
- the peers in `statuslist.networkPolicy.telemetryEgress`, the Collector that
  `OTEL_EXPORTER_OTLP_ENDPOINT` names, on `4317`.

Any other egress, e.g. a Vault/OpenBao server on a non-443 port, a different DB service name, an OTLP
collector on a different port, or a `podSelector` that does not match the target labels, is
silently dropped. Note that a Vault server exposing 443 may actually be reachable (the 443/53 rule
is open to all destinations); if it is blocked, it is usually on a non-443 port or because egress
`ipBlock`/`podSelector` coverage is missing.

**Diagnostics:**

```bash
kubectl get networkpolicy statuslist-status-list-server-network-policy -n statuslist -o yaml
kubectl describe networkpolicy statuslist-status-list-server-network-policy -n statuslist
kubectl get pods -l app.kubernetes.io/name=postgres -n statuslist
kubectl get pods -l app.kubernetes.io/name=opentelemetry-collector -n monitoring
```

**Fix:** Understand the chart's current limitation before changing anything:
`statuslist.networkPolicy.egressInternal` only appends destination `to` selectors **beneath the
existing database-port rule** (`network-policy.yaml:33-39`): it cannot open a new port. There is
no chart value today for arbitrary extra egress rules. So:

- A **database** whose pods/labels differ from `app.kubernetes.io/name=postgres` can be reached by
  adding its selector under `statuslist.networkPolicy.egressInternal` (the port stays the
  database port).
- A **Vault/OpenBao or other backend on a non-443 port** (e.g. `8200`) **cannot** be unblocked
  with `egressInternal`. Realistic options:
  - expose Vault so the app can reach it on an already-allowed port (e.g. `443`, the `443/53`
    rule has no destination selector, so it is open to all destinations); or
  - set `statuslist.networkPolicy.enabled=false` and provide your own `NetworkPolicy` that opens
    the ports your deployment actually needs; or
  - extend the chart to render configurable extra egress rules (a chart change, not a values
    change).

Confirm target pods carry the selector labels the policy expects: `postgres`, and the
Collector's labels and namespace in `statuslist.networkPolicy.telemetryEgress`.

**Prevention:** Enumerate every runtime dependency (DB, Vault/secret backend, OTLP) up front and
make sure each is reachable on an allowed port under the default policy. If you need a port the
chart does not open (Vault on a non-443 port), plan on providing your own `NetworkPolicy`
(`statuslist.networkPolicy.enabled=false`) rather than relying on `egressInternal`.

---

## Helm & Upgrade Issues

### Values schema validation rejections

**When you see this:** `helm upgrade`/`helm install` fails at validation with a schema/render
error. Validation comes from two layers: the JSON Schema at `deploy/helm/chart/values.schema.json` and
explicit `fail` guards in the templates.

Template `fail` messages you may hit include (from the chart source):

- `externalSecret.enabled requires secretStore.enabled: ...` (`external-secrets.yaml:3`)
- `externalSecret.spec.target.name must be 'statuslist-secret' to match ...` (`external-secrets.yaml:6`)
- `secretStore.provider '<p>' is not supported. Supported providers: aws, vault, gcp, azure, raw` (`secret-store.yaml:10`)
- For `vault`/`gcp`/`azure`: missing `server`, `projectID`, `vaultUrl`, `tenantId`, identity fields (`secret-store.yaml:17-42`)
- `statuslist.image.digest must be sha256:<64 hex chars>, got ...` (`deployment.yaml:75`)
- `statuslist.env.APP_DATABASE__URL is not supported ...` / `...APP_DATABASE__PASSWORD must not be set as a plain env value...` (`deployment.yaml:104-109`)
- `statuslist.env.APP_DATABASE__PORT is required ...` (`deployment.yaml:110-112`)
- `externalSecret.enabled and statuslist.fallbackSecret.enabled cannot both be true ...` (`deployment.yaml:2-4`)

**Root cause:** Values violate the schema or a template invariant (wrong provider, missing
required secret fields, a digest not in `sha256:<64 hex>` form, mutually exclusive features both
enabled).

**Diagnostics / Fix:**

```bash
helm lint deploy/helm/chart -f <your-values>.yaml
helm template statuslist deploy/helm/chart -f <your-values>.yaml --namespace statuslist \
  --debug --validate
# Show just the failing assertion when present:
helm template statuslist deploy/helm/chart -f <your-values>.yaml --namespace statuslist 2>&1 | head -40
```

Correct the flagged value. Fixes are implied by each message: pick one, mutually-exclusive mode;
provide the provider-required fields; use split DB env (never `APP_DATABASE__URL`/literal
`APP_DATABASE__PASSWORD`); set `APP_DATABASE__PORT`; give a real digest.

**Prevention:** Validate locally with `helm template --validate` before applying, and keep the
values file schema-conformant. The chart deliberately fails at render time instead of producing
a cluster that later shows `ImagePullBackOff`/`CrashLoopBackOff`.

---

### Image pull errors on variant tags

**When you see this:** Pods report `ErrImagePull` / `ImagePullBackOff` after a release.

**Observed with the default chart install:** the chart's `appVersion` is the provider-neutral
`1.0.1-fscert` variant (`Chart.yaml`), so with `statuslist.image.tag` empty the Deployment
resolves the image `ghcr.io/adorsys/status-list-server:1.0.1-fscert`. Only **variant-suffixed** tags are published
(`latest-aws`, `latest-gcp`, `latest-azure`, `latest-vault`, `latest-fscert`, and matching
`<version>-<variant>` / `sha-…-<variant>` tags); there is no unsuffixed `latest` or `1.0.1`.
If `1.0.1-fscert` gives `ErrImagePull`, that exact `appVersion` may simply not have been promoted
for the variant yet. The result is this symptom:

```text
Failed to pull image "ghcr.io/adorsys/status-list-server:1.0.1-fscert":
rpc error: code = NotFound ... ghcr.io/adorsys/status-list-server:1.0.1-fscert: not found
```

To proceed, pin an image tag that actually exists, e.g.
`--set statuslist.image.tag=latest-fscert` or the cloud variant you intentionally selected. See
the runbook's "Pinning the image".

**Root cause:** The image reference does not exist or is not pullable: wrong tag, a typo in the
repository/tag, `pullPolicy` behavior, or variant tags differing across builds. In the chart,
`statuslist.image.digest` (when set) takes precedence over `statuslist.image.tag`; an empty tag
falls back to `appVersion` (`deployment.yaml:69-82`). A digest not matching `sha256:<64 hex>`
fails at template time, so a pull-backoff here means the reference was validly shaped but not
present/permitted.

**Diagnostics:**

```bash
kubectl get pod -l app.kubernetes.io/name=status-list-server -n statuslist -o yaml | grep -A3 'image:'
kubectl describe pod -l app.kubernetes.io/name=status-list-server -n statuslist | grep -i -A3 'pulled\|image'
kubectl get events -n statuslist --sort-by=.lastTimestamp | tail -20
helm history statuslist -n statuslist
```

**Fix:** Set a valid, present tag/digest. Because digest precedence means a stored digest wins
over a changed tag, when re-promoting a digest-only change you must pass the new digest (or clear
it with `--set statuslist.image.digest=null`); a plain tag change under `--reuse-values` will
"succeed" and change nothing.

```bash
helm upgrade statuslist deploy/helm/chart -n statuslist \
  --reuse-values \
  --set statuslist.image.repository=<repo> \
  --set statuslist.image.tag=<tag> \
  --set statuslist.image.digest=<sha256:... or null>
```

**Prevention:** Pin `statuslist.image.digest` to the exact scanned artifact (the release workflow
does this) and keep the tag human-readable in `helm history`. Use `--rollback-on-failure --wait` so a pull
failure rolls back instead of wedging the release.

---

## Status List Quota

Each issuer may publish at most `limits.max_lists_per_issuer` status lists (default `1000`,
env `APP_LIMITS__MAX_LISTS_PER_ISSUER`). The count lives in `issuers.list_count` and is
maintained by the publish transaction itself. An operator can retire a list to release a slot;
retired lists stay readable but reject writes and disappear from aggregation. The cap cannot be set above `1000`, the aggregation page size (see
[below](#startup-refused-max_lists_per_issuer-exceeds-the-aggregation-page-size)).

A fresh install enforces it from the first start. On a database a release without the quota has
served, pods refuse to start until it is enabled, unless the operator opts into the transition (see
[Upgrading to the list quota](#upgrading-to-the-list-quota)). The memory backend enforces it from
startup. Each pod exports `list_quota_enforced` (`1` or `0`) as a metric.

The quota applied to an issuer is its tier's `max_lists` (`APP_TIERS__STANDARD__MAX_LISTS`, which
defaults to `limits.max_lists_per_issuer`, or `APP_TIERS__SANDBOX__MAX_LISTS`, default `10`); the
global setting is the cap for both. While the quota is not enforced, no tier's `max_lists` is
enforced either, including `sandbox`. `list-quota enable` checks every issuer against the global cap
only. The `issuer_lists` and `issuer_lists_limit` metrics show each issuer's count and its tier's
quota.

Operators manage it with the server binary, run with the same configuration as the pods (for
example `kubectl exec deploy/<release> -- /app/status-list-server list-quota status`):

| Command                                 | Does                                                                            |
| --------------------------------------- | ------------------------------------------------------------------------------- |
| `status-list-server list-quota status`  | Prints enforcement and each issuer's active and retired counts                   |
| `status-list-server list-quota recount` | Recomputes every `list_count` from active lists; refused while enforced        |
| `status-list-server list-quota enable`  | Enforces the quota; refused while any issuer is over the cap or miscounted      |
| `status-list-server list-quota disable` | Stops enforcing the quota                                                       |
| `status-list-server list-quota retire <list_id>...` | Retires lists and releases quota slots in one transaction |
| `status-list-server list-quota unretire <list_id>...` | Restores lists if the issuer stays within the cap |
| `status-list-server list-quota delete <IDs from arguments, file, or stdin> --confirm-no-live-tokens` | Permanently deletes eligible retired lists and their snapshots |

For retire, unretire, and delete, pass `--ids-file <path>` or `-` to read one list ID per line
from a file or standard input. Duplicate IDs in one batch are processed once. Keep
`--confirm-no-live-tokens` on the delete command line; it is not read from the ID file. Retirement
commands print each changed list ID, its issuer, and that issuer's resulting active count; delete
prints each deleted ID.

The delete command uses `snapshot_retention_secs` from the process configuration. Run it in a
server pod as shown above, or provide the deployment's exact
`APP_STATUS_LIST__SNAPSHOT_RETENTION_SECS` value when running it elsewhere. A local default can be
shorter than the deployment's historical-read window and allow deletion too early.

### Status-list retirement and deletion

The issuer must confirm that no live Referenced Token points to a list before the operator
retires it. The server cannot verify token expiry. Retirement keeps the list URI and retained
`?time=` snapshots readable; `snapshot_retention_secs` continues to prune old snapshots.
`unretire` reverses an early retirement, but fails when it would exceed the configured quota.
These operator commands apply to SQL backends; the memory backend has no durable retirement state.

Physical deletion is explicit and irreversible. The server cannot know whether an issuer's
Referenced Tokens still point to a list, so the operator must confirm with the issuer that none
remain and pass `--confirm-no-live-tokens`. A list can be deleted no earlier than 90 days after its
recorded `retired_at`, or `snapshot_retention_secs` after it when that is longer. The 90 days leave
time to notice a mistaken retirement and unretire the list; the longer bound preserves the configured
`?time=` history window. Neither bound is a claim about token lifetimes.

Deletion removes the list, its allocations, and every historical snapshot. A durable ID registry
keeps the list ID reserved permanently and records its issuer, retirement time, and deletion time.
The ID cannot be published again by that or another issuer. After deletion, direct GET and
historical `?time=` requests return `404`, and `issuer_lists` is unchanged because retired lists
already release their quota slot. The command prints every deleted ID. There is no automatic
deletion job.

If a list is deleted in error, do not restore a production backup over the live database. That can
lose later revocations and allocations; see [the backup recovery warning](deployment-runbook.md#restoring-a-backup-taken-before-the-upgrade)
and [#633](https://github.com/adorsys/status-list-server/issues/633). Restore a backup taken after
the list was retired to an isolated database: a retired list takes no writes, so that backup holds
its final statuses and allocations. Copy back the list's `status_lists` row with its `retired_at`,
then its `status_list_allocations` and `status_list_history` rows, and set `deleted_at` back to null
on its `status_list_id_registry` row. The list returns as retired and does not change issuer quota.

### Upgrading to the list quota

**When you see this:** A pod refuses to start with:

```text
Startup aborted: the list quota is not enforced: limits.max_lists_per_issuer is not enforced on this database, which a release without the list quota has served. For the rollout from that release, set APP_LIMITS__LIST_QUOTA_TRANSITION=true; once no pod of it is left, run `list-quota recount` and `list-quota enable`, then remove the setting
```

It happens on the first rollout of a release with the quota onto an existing database, and when
rolling forward from a release that predates it. The rollout stops at its first new pod; pods of
the previous release keep serving.

**Root cause:** Pods of a release that predates the quota publish without incrementing
`issuers.list_count`. While any of them serves traffic the counter cannot be trusted, so the
quota starts off on such a database, and a pod does not serve without it unless told to.

**Fix:**

1. Deploy with `APP_LIMITS__LIST_QUOTA_TRANSITION=true`. Pods then start with the quota off and log
   `limits.max_lists_per_issuer is NOT enforced` at `ERROR` on every start; `list_quota_enforced`
   reads `0`. Until step 2, tokens carry no `aggregation_uri`.
2. Once the rollout has finished and **no pod of an older release is left**, retire lists whose
   issuers have confirmed that no live token still points to them, if needed to get below the cap.
3. Run `status-list-server list-quota recount`, then `status-list-server list-quota enable`.
4. Remove `APP_LIMITS__LIST_QUOTA_TRANSITION` and roll again. While it is still set on an enforced
   database, pods warn `limits.list_quota_transition is set, but the list quota is already enforced`.

No pod of an older release can start once a new pod has migrated the database: it finds a migration
it has no file for and exits. Only pods already running can still write, which is why step 2 waits
for them to be gone. To start one anyway, see
[Rolling back across migrations](deployment-runbook.md#rolling-back-across-migrations).

The `list_quota_enforced` gauge updates at startup and on each publish, so the `ListQuotaNotEnforced`
alert can keep firing for a short while after `list-quota enable` on a quiet environment — it clears
on the next publish or a pod restart.

`enable` checks every issuer against the lists that exist and the configured cap. If any issuer
has more lists than the cap, or a `list_count` that differs from its lists, it leaves the quota off
and names them:

```text
refusing to enable the list quota
  1 issuer(s) have more than 1000 active status lists; retire lists or raise limits.max_lists_per_issuer:
    https://issuer.example (1003 lists)
```

- **Over the cap:** raise `APP_LIMITS__MAX_LISTS_PER_ISSUER` (up to `1000`) and roll the
  Deployment, or follow steps 2–4 above: finish the rollout and stop every older pod, retire
  lists that no live token uses, recount, enable, remove the transition setting, and restart.
  An issuer with more than 1000 active lists must retire enough lists to fit one aggregation
  page before enforcement can resume.
- **`list_count` does not match:** a pod of an older release published after the recount, or the
  recount was skipped. Make sure none is left, then run `recount` and `enable` again.

`enable` and `recount` wait for publishes that are in flight and hold off new ones until they
finish, so a publish is either counted by the check or refused by the enforced quota.

Older pods ignore retirement and can still write to retired lists or advertise them in aggregation.
Stop them before retiring lists or enabling enforcement.

**Rolling back** to a release that predates the quota: run `list-quota disable` first, then follow
[Rolling back across migrations](deployment-runbook.md#rolling-back-across-migrations). Its pods
publish without counting, and an enforced quota would then undercount. Rolling forward again is
the upgrade above.

**Fresh installs** need none of this: a pod that finds no migration applied enforces the quota as
soon as it has migrated. A pod that crashes partway through that first migration leaves a database
the next start treats as an upgrade; follow the steps above.

### Resolving issuer aggregation ID conflicts

**When you see this:** The ownership migration stops with a message such as
`issuer <issuer> has credentials aggregation ID <credential-id> but issuer aggregation ID <registry-id>`.

**Root cause:** On the old schema, the same issuer has different IDs in
`credentials` and `issuer_aggregations`. The ownership schema stores one ID per
issuer, so it cannot preserve both mappings. After migration, aggregation URLs
using the ID you do not keep will return `404`.

**Diagnostics:** Before retrying the upgrade, take a database backup and list
the mismatches:

```sql
SELECT c.issuer,
       a.aggregation_id AS registry_id,
       c.aggregation_id AS credential_id
FROM credentials c
JOIN issuer_aggregations a ON a.issuer = c.issuer
WHERE c.aggregation_id IS NOT NULL
  AND a.aggregation_id IS NOT NULL
  AND c.aggregation_id <> a.aggregation_id;
```

**Fix:** Keep the ID whose aggregation URL must continue working, usually the
one already present in tokens or issuer metadata. If both IDs have been given
to clients, pause the upgrade and decide which URL can be retired; this schema
cannot keep both. Update the other table to the chosen ID in a transaction.
Run exactly one of these updates for each affected issuer:

```sql
-- Keep the registry mapping's ID.
UPDATE credentials
SET aggregation_id = (
    SELECT aggregation_id FROM issuer_aggregations
    WHERE issuer = credentials.issuer
)
WHERE issuer = '<issuer>';

-- Or keep the credentials mapping's ID.
UPDATE issuer_aggregations
SET aggregation_id = (
    SELECT aggregation_id FROM credentials
    WHERE issuer = issuer_aggregations.issuer
)
WHERE issuer = '<issuer>';
```

Commit only after confirming the selected ID is not assigned to another issuer.
Then retry the upgrade. Do not replace an ID that appears in a URL that must
remain valid.

### A credential has no issuer-owner row

The ownership migration creates an `issuers` row for every credential and registry-only issuer.
If an out-of-band write or an interrupted older deployment left a credential without an owner,
publishing fails because credentials and status lists must reference `issuers`. Stop old pods and
disable the list quota before repairing the rows:

```sql
INSERT INTO issuers (issuer, aggregation_id, list_count)
SELECT c.issuer,
       c.aggregation_id,
       (SELECT COUNT(*) FROM status_lists s WHERE s.issuer = c.issuer)
FROM credentials c
WHERE NOT EXISTS (SELECT 1 FROM issuers a WHERE a.issuer = c.issuer);

UPDATE issuers
SET list_count = (SELECT COUNT(*) FROM status_lists s WHERE s.issuer = issuers.issuer);
```

If the insert reports a duplicate aggregation ID, inspect both issuer records and resolve the
conflict before retrying; do not change an ID that appears in an issued token. Run
`status-list-server list-quota enable` after the repair to verify counts and restore enforcement.

---

### Publish rejected with `400` `list_quota_exceeded`

**When you see this:** `PUT /api/v1/status-lists/{list_id}/statuses` returns `400` with
`"error": "list_quota_exceeded"` and `issuer already has N status lists; the configured maximum is M`.
The request was well-formed; the issuer's quota is full. Retrying never succeeds, which is why the
response carries no `Retry-After`.

**Root cause:** The issuer has published its tier's `max_lists` lists (`M` in the message). Because
nothing deletes lists, an issuer that reaches the quota stays there until an operator acts.

**Diagnostics:** Compare the stored counter with the lists that actually exist:

```sql
SELECT a.issuer,
       a.list_count,
       (SELECT COUNT(*) FROM status_lists s WHERE s.issuer = a.issuer) AS actual
FROM issuers a
WHERE a.issuer = '<issuer>';
```

If `list_count` and `actual` differ, the counter has drifted; recompute it as described under
[Recomputing issuer list counts](#recomputing-issuer-list-counts).

**Fix:** Either:

- **Raise the quota**, if it is below `1000`. Set the tier's `APP_TIERS__<TIER>__MAX_LISTS` (and
  `APP_LIMITS__MAX_LISTS_PER_ISSUER` if the cap is in the way) and roll the Deployment. The limit
  applies to every issuer of that tier, not only this one. A `sandbox` issuer can also be moved to
  `standard` in the issuer registry.
- **Retire lists the issuer no longer needs** with `status-list-server list-quota retire <list_id>...`.
  First confirm with the issuer that no live Referenced Token points to them. Retirement releases
  quota slots without deleting the lists or their history. Direct reads continue to work.

Lowering `APP_LIMITS__MAX_LISTS_PER_ISSUER` below an issuer's count is not checked: that issuer
keeps its lists and every further publish is refused. Run `list-quota disable` and then
`list-quota enable` to check the new cap against every issuer.

**Prevention:** Size `max_lists_per_issuer` from how many lists your largest issuer needs, and
watch the `list_count` of your biggest issuers.

---

### Startup refused: max_lists_per_issuer exceeds the aggregation page size

**When you see this:** A pod exits at startup with:

```text
limits.max_lists_per_issuer (2000) must not exceed AGGREGATION_DEFAULT_LIMIT (1000), the aggregation page size: an issuer's aggregation would no longer fit in one response, and clients that do not page would silently see part of it
```

**Root cause:** Each issuer's Status List Aggregation must fit in the first page of
`GET /api/v1/aggregation/{aggregation_id}`, because a relying party that follows draft-21 §9.3
reads only `status_lists` and does not page. The quota is what keeps an issuer within that page, so
it cannot be larger than the page.

**Fix:** Set `APP_LIMITS__MAX_LISTS_PER_ISSUER` to `1000` or less and roll the Deployment. Issuers
that already hold more lists keep them, and their aggregation spans several pages, but every
further publish is refused until they are back under the cap. While one holds more than 1000, its
own tokens carry no `aggregation_uri`, other issuers' tokens keep it, and pods name it at startup:

```text
server.aggregation_uri is not advertised in the tokens of 1 issuer(s) that have more status lists than one aggregation page (1000); retire lists until none does, then restart:
    https://issuer.example (1003 lists)
```

---

### Recomputing issuer list counts

Recomputes every issuer's counter from active lists. Needed before
[enabling the quota](#upgrading-to-the-list-quota) and after any manual `DELETE` from `status_lists`.
Because a recount racing enforced publishes could miss one, it only runs with the quota off:

1. `status-list-server list-quota disable`
2. `status-list-server list-quota recount`
3. `status-list-server list-quota enable`

While the quota is off, an issuer at the cap can publish past it, and pods that started with it
enforced keep advertising `aggregation_uri` until they restart. A request for that issuer's
aggregation without `limit` then gets `409 paging_required` instead of part of it. If `enable`
refuses, roll the Deployment with `APP_LIMITS__LIST_QUOTA_TRANSITION=true`.

`recount` runs this statement. The original ownership migration has its own pre-retirement
backfill; both are portable across PostgreSQL, MySQL and SQLite:

```sql
UPDATE issuers SET list_count = (SELECT COUNT(*) FROM status_lists WHERE status_lists.issuer = issuers.issuer AND status_lists.retired_at IS NULL);
```

Run by hand instead of through `recount`, it can miss a publish that commits while it runs; the
next `enable` then refuses, naming the issuer.

---

## Index of exact error strings

For quick grep, the application emits these verbatim:

- `Failed to connect to database (kind=..., ...)`
- `Database backend '...' configured, but feature flag for it was not compiled in.`
  (and `Database backend 'memory' configured, but 'memory' feature flag was not compiled in.`)
- `URL scheme does not match configured backend '...'`
- `Ambiguous database configuration: use either database.url or split database fields, not both`
- `Missing required config field: database.password` (and `database.host`, `database.username`, `database.name`, `database.url or split database fields`)
- `Invalid database.host: expected a hostname or IP address without scheme, port, ...`
- `Invalid database.query: ...` (two variants)
- `Vault auth_method=approle requires 'role_id' to be configured` / `...'k8s_role'...`
- `Vault configuration missing secret_id: provide 'secret_id' or 'secret_id_path'`
- `Failed to read Vault secret_id from file '...'`
- `vault AppRole|Kubernetes login denied (HTTP 403)` / `vault ... login failed: HTTP <status>`
- `failed to read Kubernetes service account token from '...'` / `Kubernetes service account token in '...' is empty`
- `Token renewal failed, re-authenticating: ...` / `token renewal failed: HTTP <status>` / `vault authentication in cooldown backoff after recent failure`
- `vault access denied for path '...'` / `vault load|store|delete failed for path '...'`
- `... material must be PEM text`
- `failed to read certificate|signing key PEM file '...'`
- `store certificate key '...' was not found` / `store signing key '...' was not found`
- `signing certificate lacks extended key usage ...` / `server.cert.eku '...' is not a valid object identifier`
- `signing certificate lacks digitalSignature key usage` / `signing certificate includes anyExtendedKeyUsage`
- `signing certificate is not valid before ...` / `signing certificate expired at ...`
- `readiness check failed` (WARN)
- `list_quota_exceeded` / `issuer already has N status lists; the configured maximum is M`
- `limits.max_lists_per_issuer must be greater than 0`
- `limits.max_lists_per_issuer (N) must not exceed AGGREGATION_DEFAULT_LIMIT (1000), the aggregation page size: ...`
- `server.aggregation_uri is not a valid URL: ...` / `server.aggregation_uri must be an http or https URL` / `server.aggregation_uri must use https in production` / `server.aggregation_uri must not contain credentials` / `server.aggregation_uri path '...' does not match the aggregation route '...'` / `server.aggregation_uri must not have a query or fragment`
- `Startup aborted: the list quota is not enforced: ...`
- `limits.max_lists_per_issuer is NOT enforced: limits.list_quota_transition is set. ...` (ERROR) / `limits.list_quota_transition is set, but the list quota is already enforced; ...` (WARN)
- `server.aggregation_uri is not advertised in tokens: the list quota is not enforced` / `server.aggregation_uri is not advertised in the tokens of N issuer(s) that have more status lists than one aggregation page (1000); ...` (WARN)
- `refusing to enable the list quota` / ``the list quota is enforced; run `list-quota disable` before recounting``

Platform-only (no matching application string): `ImagePullBackOff`, `ErrImagePull`,
`CrashLoopBackOff`, `SecretSyncedError` / `Synced=False`, and all Helm `fail` guards listed in
the Helm section.

Local-k3d `ErrImagePull` with the default chart install is caused by an unpublished
`appVersion` variant tag such as `1.0.1-fscert` (pin a real published tag such as
`latest-fscert`, or the cloud variant you intentionally selected); a pod stuck `Running` but never
binding its HTTP port with `connection refused` on `/health/live` is usually a certificate startup
block: either an ACME-enabled image is waiting on DNS-01 credentials, or the `-fscert` image is
missing mounted certificate/signing-key files.
