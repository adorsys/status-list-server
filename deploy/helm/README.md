# Status List Server: Helm Deployment

This guide shows you how to deploy the Status List Server on Kubernetes with the Helm chart in this directory ([`chart/`](chart/)).

## Prerequisites

* A Kubernetes cluster (EKS, GKE, AKS, or any standard `apps/v1` cluster) running version 1.24 or newer.
* [Helm](https://helm.sh/docs/intro/install/) and [`kubectl`](https://kubernetes.io/docs/tasks/tools/).
* An ingress controller and [cert-manager](https://cert-manager.io/docs/installation/) if you expose the server over HTTPS, or [Envoy Gateway](https://gateway.envoyproxy.io/) v1.10.0 on Kubernetes v1.34–v1.37 for [Gateway API mode](#gateway-api-mode).
* Access to the public images at `ghcr.io/adorsys/status-list-server`.
* [External Secrets Operator (ESO)](https://external-secrets.io/latest/) if you enable `externalSecret.enabled=true`. With ESO enabled, the chart renders `ExternalSecret` and `SecretStore` resources with `apiVersion: external-secrets.io/v1`; verify that the installed ESO CRDs serve `v1` (the minimum ESO release is v0.16.1; v0.16.0 added `v1` with an install bug). A `ClusterSecretStore` referenced through `externalSecret.spec.secretStoreRef` is cluster-scoped and must already exist (and serve the same API group) before installing or upgrading this chart.
* (Optional) The `AlertmanagerConfig` CRD if you use alert configuration. It is provided by [kube-prometheus-stack](https://github.com/prometheus-community/helm-charts/tree/main/charts/kube-prometheus-stack) or the [standalone Prometheus Operator](https://github.com/prometheus-operator/prometheus-operator).

## Choose Your Image Variant

The server is published as provider-specific PostgreSQL image variants. Published GHCR images currently only support PostgreSQL; operators deploying with MySQL must build and supply their own container image through `statuslist.image.repository` plus `statuslist.image.tag` or `statuslist.image.digest`.

| Image suffix      | Database   | Signing-credential backend             | Best for                             |
| ----------------- | ---------- | -------------------------------------- | ------------------------------------ |
| `-aws`            | PostgreSQL | AWS Secrets Manager + Route53 DNS-01   | Running on EKS / using AWS           |
| `-gcp`            | PostgreSQL | GCP Secret Manager + Google Cloud DNS  | Running on GKE / using GCP           |
| `-azure`          | PostgreSQL | Azure Key Vault + Azure DNS            | Running on AKS / using Azure         |
| `-vault`          | PostgreSQL | HashiCorp Vault / OpenBao KV v2        | Operating your own Vault             |
| `-fscert`         | PostgreSQL | File-based signing key and certificate | Delivering signing material as files |

No unsuffixed image (`latest`, `1.2.0`) is published. Use a variant-suffixed tag, for example `1.2.0-aws`.

If `statuslist.image.tag` and `statuslist.image.digest` are both empty, the chart derives a PostgreSQL tag from the chart appVersion and `statuslist.image.variant`, preserving the historical shape such as `<version>-fscert`. Cloud-specific variants, including `aws`, are selected explicitly through values overlays such as [`chart/values-aws.yaml`](chart/values-aws.yaml) and [`chart/values-production.yaml`](chart/values-production.yaml).

For production, pin the exact artifact by digest rather than tag. A digest is validated as `sha256:` followed by 64 hex characters.

## Key Values

* [`chart/values.yaml`](chart/values.yaml): provider-neutral defaults.
* [`chart/values-local.yaml`](chart/values-local.yaml): local development overrides.
* [`chart/values-aws.yaml`](chart/values-aws.yaml): AWS/EKS overlay that keeps Ingress as the public entry point.
* [`chart/values-fscert.yaml`](chart/values-fscert.yaml): reusable file-backed signing profile — the `fscert` image variant and the ACME settings cleared for file-backed signing. Environment overlays supply the certificate/key mounts.
* [`chart/values-datev-staging.yaml`](chart/values-datev-staging.yaml): the existing EKS release's file-backed settings: the hosted profile, a single replica with a per-pod memory cache, `Recreate`, the cert-manager certificate and Secret mounts, the shared F5 NGINX Ingress Controller as its edge with client-address rate limits, and the portal and Prometheus admin peers. Apply after the AWS, production, and fscert overlays; see the [EKS release prerequisites](../../docs/deployment-runbook.md#existing-eks-release-with-file-backed-signing).
* [`chart/values-aws-nlb.yaml`](chart/values-aws-nlb.yaml): optional AWS/EKS direct Network Load Balancer overlay.
* [`chart/values-envoy-gateway.yaml`](chart/values-envoy-gateway.yaml): [Gateway API mode](#gateway-api-mode) behind the reference Envoy Gateway setup.
* [`chart/values-production.yaml`](chart/values-production.yaml): production delta applied after `values-aws.yaml` by release deployments.
* `global.domain`: chart-wide public DNS suffix. When set, Ingress and TLS defaults derive the exact `statuslist.<global.domain>` hostname from this value. Rendered hostnames are normalized to lowercase.
* `postgres.persistence.storageClass`: leave as `""` to use the cluster default StorageClass; set explicitly in environment overlays when needed.
* `mysql.auth.username`, `mysql.auth.database`, `mysql.service.port`: connection defaults for an external MySQL database after `APP_DATABASE__HOST` is set.
* `statuslist.image.variant`: selected image variant when no explicit `tag` or `digest` is set (`fscert`, `aws`, `gcp`, `azure`, or `vault`).
* `statuslist.image.digest`: takes precedence over `statuslist.image.tag` and renders `repository@digest`.
* `tokenSigningCertificate`: optionally renders a cert-manager Certificate for file-backed token signing. Set `enabled`, `dnsName`, and `issuerName`. The `name` sets both the Certificate name and the signing Secret name. The optional `usages` list overrides cert-manager's default key usages. The `issuerKind` defaults to `ClusterIssuer`, `issuerGroup` defaults to `cert-manager.io`, and `renewBefore` defaults to 30 days. Set `duration` to request a particular leaf lifetime. See the [deployment runbook](../../docs/deployment-runbook.md).

## Configure Your Secrets

Static-key revocations are recorded in the configured SQL database, shared by all replicas and included in the normal database backup and migration process. No additional writable volume is required.

The application Secret is always named `statuslist-secret`. The chart-managed fallback Secret and default ExternalSecret publish the database password under both `database-password` and the legacy `postgres-password` key.

There are two secret delivery modes, and the chart rejects enabling both at once.

Attach Workload Identity / IRSA role annotations through `serviceAccount.annotations`, for example on EKS:

```yaml
serviceAccount:
  create: true
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/status-list-server
```

For GCP or Azure Workload Identity, set the provider-specific annotation instead. Use `serviceAccount.labels` for any additional labels. The Kubernetes API token is not mounted by default (`serviceAccount.automountServiceAccountToken=false`) because the server never calls the Kubernetes API; Workload Identity uses its own projected token, so it is not affected.

GKE Workload Identity for Cloud DNS:

```yaml
statuslist:
  image:
    tag: "1.2.0-gcp"
  env:
    APP_SERVER__CERT__DNS__PROVIDER: "gcloud"
    APP_SERVER__CERT__DNS__GCLOUD__PROJECT_ID: "dns-project-id"
serviceAccount:
  create: true
  annotations:
    iam.gke.io/gcp-service-account: status-list-server@dns-project-id.iam.gserviceaccount.com
```

* `serviceAccount.create`: render a ServiceAccount (default `true`). When `false` and `serviceAccount.name` is empty, pods run as the namespace's `default` ServiceAccount.
* `serviceAccount.name`: override the ServiceAccount name (default: the chart fullname).
* `serviceAccount.automountServiceAccountToken`: default `false`. Set it to `true` only if something in the pod needs the Kubernetes API.

### Pod labels and Azure Workload Identity

Azure Workload Identity requires the pod label `azure.workload.identity/use: "true"` in addition to the ServiceAccount annotation. Add it (and any other pod labels) via `statuslist.podLabels`:

```yaml
statuslist:
  image:
    tag: "1.2.0-azure"
  podLabels:
    azure.workload.identity/use: "true"
  env:
    APP_SERVER__CERT__DNS__PROVIDER: "azure"
    APP_SERVER__CERT__DNS__AZURE__SUBSCRIPTION_ID: "subscription-id"
    APP_SERVER__CERT__DNS__AZURE__RESOURCE_GROUP: "dns-resource-group"
serviceAccount:
  create: true
  annotations:
    azure.workload.identity/client-id: "00000000-0000-0000-0000-000000000000"
```

The ServiceAccount annotation alone is not sufficient for Azure; both the annotation and this pod label must be present.

## AWS Configuration and Static Credentials vs. Workload Identity

The base chart mounts no AWS credentials (`statuslist.aws.mountCredentials=false`), so on EKS you give the pod credentials through Workload Identity / IRSA; see [Use Workload Identity Instead of Mounted Credentials](#use-workload-identity-instead-of-mounted-credentials). The AWS overlay [`chart/values-aws.yaml`](chart/values-aws.yaml) uses the static-credentials path instead: it turns on ESO mode and `mountCredentials`.

```yaml
statuslist:
  aws:
    mountCredentials: false # default; true mounts the ESO-provisioned aws-credentials-secret under /home/nobody/.aws
    region: "" # plain, non-secret; renders APP_AWS__REGION when secretStore.provider=aws
    credentialsSecret:
      remoteKey: "statuslist-aws-credentials" # SecretStore key holding both AWS shared files
      credentialsProperty: "CREDENTIALS" # property in remoteKey with the credentials file
      configProperty: "CONFIG" # property in remoteKey with the config file
```

Don't combine mounted credentials with IRSA: the AWS SDK reads shared credential files before the web-identity token, so the long-lived static keys would win.

`statuslist.aws.region` is a plain (non-secret) value. `APP_AWS__REGION` is rendered only when `secretStore.provider=aws` and an effective region is set. Leave both region values empty to let the AWS SDK discover the region.

**Upgrade compatibility:** The effective `APP_AWS__REGION` resolves as `statuslist.aws.region`, falling back to the legacy `secretStore.aws.region`. Installations that previously set only `secretStore.aws.region` keep that region for the application across upgrade. The AWS `SecretStore` also falls back to `eu-central-1`, but that value never reaches the pod.

When `statuslist.aws.mountCredentials=true` **and** `externalSecret.enabled=true` (both set by `values-aws.yaml`), the chart itself renders a second `ExternalSecret` that provisions `aws-credentials-secret`, the exact Secret the Deployment's credential volume references. It synchronizes two keys into that Secret:

* `credentials` ← `remoteKey`/`credentialsProperty` (the AWS shared credentials file, INI format, e.g. `[default]\naws_access_key_id=...\naws_secret_access_key=...`)
* `config` ← `remoteKey`/`configProperty` (the AWS shared config file)

The chart mounts that Secret at `/home/nobody/.aws` and sets `AWS_SHARED_CREDENTIALS_FILE` / `AWS_CONFIG_FILE`. Because the chart now owns provisioning of `aws-credentials-secret`, a first release never mounts a Secret that nothing created. The application ExternalSecret target template is not reused for this dedicated AWS credentials Secret; use `statuslist.aws.credentialsSecret.targetTemplate` only if the AWS Secret itself needs templating. In the no-ESO fallback mode (`externalSecret.enabled=false`), the mounted path is not wired automatically; operators must create `aws-credentials-secret` themselves or use Workload Identity.

### Least-privilege IAM policy for the application role

Attach a least-privilege policy to the IRSA role in `serviceAccount.annotations` (`eks.amazonaws.com/role-arn`), scoped to the resources the server uses. The role's trust policy is covered under [Use Workload Identity Instead of Mounted Credentials](#use-workload-identity-instead-of-mounted-credentials).

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Route53DNS01",
      "Effect": "Allow",
      "Action": [
        "route53:ChangeResourceRecordSets",
        "route53:ListResourceRecordSets",
        "route53:GetChange"
      ],
      "Resource": [
        "arn:aws:route53:::hostedzone/<HOSTED_ZONE_ID>",
        "arn:aws:route53:::change/*"
      ]
    },
    {
      "Sid": "SecretsManager",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:GetSecretValue",
        "secretsmanager:DescribeSecret"
      ],
      "Resource": "arn:aws:secretsmanager:<REGION>:<ACCOUNT_ID>:secret:status-list/*"
    }
  ]
}
```

Replace `<HOSTED_ZONE_ID>`, `<REGION>`, and `<ACCOUNT_ID>` with your values. The Route53 statement is only needed for ACME DNS-01 issuance; drop it if you don't use ACME.

## SecretStore Providers

External Secret Operator's `SecretStore` is provider-neutral via `secretStore.provider` (`aws` | `vault` | `gcp` | `azure` | `raw`). It has no default; the chart fails if you enable a SecretStore without choosing one. A `SecretStore` is rendered **only** when `externalSecret.enabled=true` **and** `secretStore.enabled=true`. In the no-ESO fallback mode it is never emitted, so a cluster without ESO CRDs accepts the release.

This chart uses the ESO API group/version `external-secrets.io/v1` for the resources it renders (`ExternalSecret`, `SecretStore`). The minimum ESO release is v0.16.1; v0.16.0 added `v1` but had an install bug. The chart only uses fields that are identical in `v1beta1` and `v1` (`refreshInterval`, `creationPolicy`, `secretStoreRef` and the provider config), so the CRD upgrade is the only requirement. Before installing with ESO enabled, verify that the installed CRDs serve `v1` for `externalsecrets.external-secrets.io`, `secretstores.external-secrets.io`, and `clustersecretstores.external-secrets.io`. Keep the controller and its CRDs in lockstep; mismatched controller/CRD versions can cause Kubernetes to reject the rendered resources or ESO reconciliation to fail.

```yaml
secretStore:
  enabled: true
  provider: aws
  aws:
    service: SecretsManager # SecretsManager | ParameterStore
    region: "eu-central-1" # the AWS SecretStore's region; also APP_AWS__REGION when statuslist.aws.region is empty
  vault:
    server: ""
    path: "secret"
    auth: {}
  gcp:
    projectID: ""
    auth: {}
  azure:
    tenantId: ""
    vaultUrl: ""
    authType: "" # ServicePrincipal | ManagedIdentity | WorkloadIdentity
    environmentType: "" # optional: PublicCloud (default) | USGovernmentCloud | ChinaCloud | GermanCloud
    identityId: "" # ManagedIdentity: select one of multiple managed identities
    serviceAccountRef:
      name: "" # WorkloadIdentity: ESO's own least-privilege identity
      namespace: ""
    authSecretRef: {} # ServicePrincipal: clientId/clientSecret/tenantId secret selectors
  raw: {} # provider body passthrough (rendered directly under spec.provider)
```

* **aws** (`SecretsManager` or `ParameterStore`): `service` and `region`. An empty `region` falls back to `statuslist.aws.region`, then `eu-central-1`.
* **vault** (Vault / OpenBao-compatible): `server`, `path`, and an optional `auth` block.
* **gcp**: `projectID` plus an optional `auth` block (use Workload Identity for ambient auth).
* **azure**: `tenantId`, `vaultUrl`, and an `authType` validated as an enum per the ESO `AzureKVProvider` CRD: `ServicePrincipal | ManagedIdentity | WorkloadIdentity` (there is **no** `ClientSecret` authType). For Workload Identity use `authType: WorkloadIdentity` and bind `serviceAccountRef` to **External Secrets Operator's own identity** (least privilege), **not** the application ServiceAccount. Managed-identity selection uses `identityId`; ServicePrincipal client credentials go under the `authSecretRef` block. `environmentType` is optional.
* **raw**: pass the concrete provider body through `secretStore.raw`, **rendered directly under `spec.provider`** for unsupported ESO providers without editing the chart. `secretStore.raw` holds only the provider body (no extra top-level `provider` key); an empty `raw: {}` is **rejected** so this path never silently emits a weakened SecretStore.

Provider selection is fail-closed: an unsupported `secretStore.provider` value is rejected by the chart's `values.schema.json` and a Helm `fail`, and contradictory mode combinations (ESO disabled while a SecretStore is requested) do not render the ESO CR.

## File-Based Secret Mounts and Rotation

`statuslist.secretMounts` mounts operator-managed Kubernetes Secrets as read-only files. Add `fileEnv` to a mount to expose a file path through the application environment:

```yaml
statuslist:
  secretMounts:
    - name: database-credentials
      secretName: statuslist-db-credentials
      mountPath: /etc/secrets/database
      items:
        - key: password
          path: password
      fileEnv:
        APP_DATABASE__PASSWORD_FILE: password
```

`fileEnv` values are relative to `mountPath`, and they work with or without `items`. For upgrade safety, the default mount keeps the legacy `postgres-password` key from `statuslist-secret` at `/var/run/status-list-server/database/password` and exposes that path through `APP_DATABASE__PASSWORD_FILE`. This avoids breaking customer-managed Secrets or custom ESO mappings that have not yet added `database-password`, because Kubernetes refuses to mount a listed Secret key that does not exist. After your secret-delivery path guarantees `database-password` exists, switch `statuslist.secretMounts[0].items[0].key` or `statuslist.database.passwordSecretKey` to `database-password`. Existing fallback Secrets that only contain `postgres-password` are read during Helm upgrade and rendered back with both keys.

Since v1.1.1 the server watches mounted secret files and reloads them without a restart: it reconnects the database pool when the file behind `APP_DATABASE__PASSWORD_FILE` changes, and reloads the token signing certificate and key when the files behind `APP_SERVER__CERT__STORE__CERTIFICATE_PATH` and `APP_SERVER__CERT__STORE__SIGNING_KEY_PATH` change. It polls every `statuslist.watcher.pollIntervalSecs` seconds (30 by default). The `checksum/secret` annotation only reacts to Helm-rendered ExternalSecret template or value changes; it does not change when External Secrets Operator later syncs new data from Vault, AWS, GCP, or Azure into a Kubernetes Secret, so picking up those changes is the watcher's job.

For mounted Secrets that should be created by ESO, define them under `externalSecret.spec.extraExternalSecrets` and set each `target.name` to the `secretMounts[].secretName` value. If customer-side provisioning is used instead, the prerequisite Kubernetes Secret names and keys must exist before Helm deploys, otherwise Kubernetes cannot mount the volumes.

**Fallback Secret (default).** Without ESO, the chart renders a plain Kubernetes Secret inline:

```yaml
externalSecret:
  enabled: false
statuslist:
  fallbackSecret:
    enabled: true
    stringData:
      database-password: ""
```

The default chart uses this mode, so a plain `helm install` creates `statuslist-secret`. Leave `database-password` empty to have Helm generate a random password; on upgrades, Helm reuses an existing `database-password` value, or falls back to an existing legacy `postgres-password` value when it can read the cluster Secret. If both existing keys are present with different values, the chart fails instead of silently choosing one and undoing a rotation. The rendered Secret always contains both keys with the same value. Set a concrete value only for local or disposable environments.

GitOps caveat: tools such as Argo CD and Flux render charts with `helm template`, where Helm's live `lookup` function cannot read the existing Secret. If `database-password` is left empty, each render generates a new password while PostgreSQL may keep the old password in its PVC. GitOps deployments should set an explicit fallback password from their secret-management flow or use ESO mode instead. The fallback Secret is annotated with `helm.sh/resource-policy: keep` so Helm does not delete it on uninstall.

**External Secrets Operator.** ESO syncs `statuslist-secret` from a configured `SecretStore` or pre-existing `ClusterSecretStore`. Enable ESO mode explicitly:

```yaml
externalSecret:
  enabled: true
secretStore:
  enabled: true
  provider: aws # aws | vault | gcp | azure | raw
statuslist:
  fallbackSecret:
    enabled: false
```

Provider selection is fail-closed through `values.schema.json` and render-time checks. Unsupported providers, empty `raw: {}`, ESO without a SecretStore, and custom `externalSecret.spec.target.name` values fail before Kubernetes receives manifests.

Common non-secret values under `statuslist.env` are the split database fields (`APP_DATABASE__BACKEND`, `APP_DATABASE__HOST`, `APP_DATABASE__PORT`, `APP_DATABASE__USERNAME`, `APP_DATABASE__NAME`) and server values (`APP_SERVER__HOST`, `APP_SERVER__PORT`, `APP_SERVER__DOMAIN`). Do not set `APP_DATABASE__PASSWORD` in Helm values; the chart wires the password from the Secret as `APP_DATABASE__PASSWORD_FILE`.

### Rotation runbook

These steps assume the mounts from `values-rotation-example.yaml`.

#### Database credentials

1. Create the new credential in PostgreSQL while the old one is still valid. Keep both valid for at least the ESO `refreshInterval`, plus the watcher's poll interval, plus your validation time.
2. Test the new credential directly against PostgreSQL.
3. Update the external secret store (for example Vault). ESO syncs it into `statuslist-db-credentials`.
4. On its next poll the server reconnects with the new password, without a restart.
5. Check that new connections succeed and that the logs show the reload.
6. Revoke the old credential only after every replica is healthy on the new pool. To roll back, restore the old value in the secret store while the old credential is still valid.

#### Signing certificate and key

1. Create the new key and certificate, for example `openssl req -x509 -newkey rsa:4096 -keyout new.key -out new.crt -addext keyUsage=digitalSignature -addext extendedKeyUsage=1.3.6.1.5.5.7.3.45`.
2. Replace them in the external secret store. ESO syncs them to `statuslist-token-keys` and Kubernetes updates the mounted files; data-only syncs don't trigger a rollout.
3. On its next poll the server reloads both files.
4. Check the mounted files: `kubectl exec <pod> -- ls -la /etc/secrets/token-keys/`.

#### Compromised credentials

1. Create or revoke credentials according to your incident plan. If the old credentials must be revoked right away, existing connections fail until each replica reloads.
2. Update the external secret store immediately.
3. If the incident calls for replacing all in-memory state, restart: `kubectl rollout restart deployment/statuslist-status-list-server-deployment`.
4. Check that every pod uses the new credentials.

#### Useful checks

```sh
kubectl exec <pod> -- ls -la /etc/secrets/
kubectl get externalsecret statuslist-external-secret
kubectl describe externalsecret statuslist-external-secret
kubectl get clustersecretstore vault-cluster-store
kubectl describe clustersecretstore vault-cluster-store
kubectl rollout status deployment/statuslist-status-list-server-deployment
kubectl logs -l app.kubernetes.io/name=status-list-server | grep -i "credential\|secret\|reload"
```

## Use Workload Identity Instead of Mounted Credentials

If your cluster uses Workload Identity (EKS IRSA, GCP Workload Identity, or Azure Workload Identity), let the pod authenticate with ambient short-lived credentials instead of mounted credential files.

```yaml
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/status-list-server
statuslist:
  aws:
    mountCredentials: false
```

`mountCredentials: false` is already the base default; set it explicitly when you layer `values-aws.yaml`, which turns it on.

For Azure Workload Identity, also add the pod label `azure.workload.identity/use: "true"` via `statuslist.podLabels`.

The annotation is only half of the setup. The cloud side must trust the pod's ServiceAccount, whose name defaults to the chart fullname (or `serviceAccount.name`):

* **EKS:** the IAM role's trust policy allows the cluster's OIDC provider with `sub` = `system:serviceaccount:<namespace>:<serviceaccount>`. EKS Pod Identity is an alternative: associate the role with the ServiceAccount instead of annotating it.
* **GKE:** grant `roles/iam.workloadIdentityUser` on the Google service account to `serviceAccount:<project>.svc.id.goog[<namespace>/<serviceaccount>]`.
* **AKS:** add a federated identity credential on the managed identity with the subject `system:serviceaccount:<namespace>:<serviceaccount>`.

Renaming the ServiceAccount breaks the trust until the cloud side is updated to match.

When `statuslist.aws.mountCredentials=true` and `externalSecret.enabled=true`, the chart renders a second `ExternalSecret` for `aws-credentials-secret`, the Secret mounted at `/home/nobody/.aws`.

## AWS Ingress and Direct NLB Exposure

The general AWS overlay selects the AWS image, AWS Secrets Manager/Route53 settings, ESO mode, and keeps `statuslist.service.type=ClusterIP` so Ingress remains the only public HTTP entry point:

```bash
helm install statuslist ./chart --namespace statuslist -f chart/values-aws.yaml
```

Use the direct NLB overlay only when the Service itself should be public. It disables the inherited Ingress to avoid exposing the app through a second plaintext path:

```bash
helm install statuslist ./chart --namespace statuslist \
  -f chart/values-aws.yaml \
  -f chart/values-aws-nlb.yaml
```

## Gateway API Mode

`statuslist.gateway.enabled=true` renders Gateway API resources for
[Envoy Gateway](https://gateway.envoyproxy.io/). `statuslist.ingress.enabled`
independently controls the Ingresses. When both are enabled, NetworkPolicy
combines their configured public and management peer selectors. The production
deploy workflow selects committed overlays through `HELM_VALUES_ARGS`, and the
portal URL comes from the site values file.

* An HTTPRoute for the public listener and, when
  `statuslist.ingress.management.enabled` is true, one for the management
  listener. They use the Ingresses' hostnames and management path regex, attach
  to the Gateway listener in `statuslist.gateway.parentRefs`, and never route to
  the admin port.
* A BackendTrafficPolicy per route that limits each client address, IPv4 and
  IPv6, and answers over-limit requests with the API's `429` JSON body,
  `Retry-After: 1` and `Cache-Control: no-store, max-age=0`. The server's own
  `429`s pass through unchanged, and Envoy adds no `X-RateLimit-*` headers.

| Value | Default | Meaning |
| --- | --- | --- |
| `statuslist.gateway.enabled` | `false` | Render routes and policies independently of the Ingresses |
| `statuslist.ingress.enabled` | `true` | Render the nginx Ingresses independently of Gateway mode |
| `statuslist.ingress.externalDnsEnabled` | `true` | Let ExternalDNS claim the Ingress hostname; set false before another DNS writer takes ownership |
| `statuslist.networkPolicy.gatewayIngress` | `[]` | Gateway proxy peers for the public port |
| `statuslist.networkPolicy.gatewayManagementIngress` | `[]` | Gateway proxy peers for the management port |
| `statuslist.gateway.parentRefs` | `[]` | The Gateway listener the routes attach to; required |
| `statuslist.gateway.rateLimit.publicRequestsPerSecond` | `100` | Per client address and Envoy replica |
| `statuslist.gateway.rateLimit.managementRequestsPerSecond` | `10` | Per client address and Envoy replica |
| `statuslist.gateway.rateLimit.global.enabled` | `false` | Also count each address across Envoy replicas |
| `statuslist.gateway.rateLimit.global.shadowMode` | `true` | Count and report without rejecting |

Global rules need the Envoy Gateway rate-limit service and a dedicated Redis.
The cluster platform owner manages both, while this application chart only
renders the policies. Enable global rules in
shadow mode first, verify both policies are accepted and routes stay healthy,
then disable shadow mode in a reviewed values change. The
[runbook](../../docs/deployment-runbook.md#enable-global-per-address-rate-limits)
has the verification steps.

The routes take `statuslist.ingress.externalDnsHostname` (or `global.domain`),
`management.hostname` and `management.path` from the Ingress values; the hosted
profile requires `externalDnsHostname`, as its Ingress does. The other
Ingress settings do not apply: `className`, the nginx and cert-manager
annotations, and `tls`, since TLS terminates at the Gateway listener. The
management route waits 60 seconds for the server, as ingress-nginx does; the
public route keeps Envoy's 15-second default. Request bodies stay bounded by the
server's `APP_LIMITS__MAX_BODY_SIZE_BYTES`.

The management limit applies per client address, so issuers behind one shared
address share it. It also caps bursts: at 10 per second an issuer can send at
most 10 requests in any second, while its tier allows a burst of 100 and then one
request a second. One `PATCH` can change up to 5000 statuses, so most issuers
stay well below the limit; raise `managementRequestsPerSecond` if yours do not.

Follow the [deployment runbook](../../docs/deployment-runbook.md#expose-the-service-through-envoy-gateway)
for the topology, values, global rules, replica cap and Redis outage checks.
[`scripts/check-envoy-gateway-kind.sh`](../../scripts/check-envoy-gateway-kind.sh)
checks the edge limits, routing and `429` responses in a throwaway kind cluster.

## Configure Signing Credentials

Before the server reports ready it needs its token-signing key and issuer certificate. For a self-contained deployment with no cloud dependency, use the default `-fscert` image with file-based signing material stored in a Kubernetes Secret:

```bash
openssl genpkey -algorithm ED25519 -out signing-key.pem
openssl req -new -x509 -key signing-key.pem -out issuer-cert.pem -days 365 \
  -subj "/CN=statuslist.example.com" \
  -addext keyUsage=digitalSignature -addext extendedKeyUsage=1.3.6.1.5.5.7.3.45

kubectl -n statuslist create secret generic signing-credentials \
  --from-file=certificate=issuer-cert.pem \
  --from-file=signing-key=signing-key.pem
```

```yaml
statuslist:
  image:
    tag: "1.2.0-fscert"
  secretMounts:
    - name: signing-keys
      secretName: signing-credentials
      mountPath: /etc/status-list-signing
      items:
        - key: certificate
          path: certificate.pem
        - key: signing-key
          path: signing-key.pem
      fileEnv:
        APP_SERVER__CERT__STORE__CERTIFICATE_PATH: certificate.pem
        APP_SERVER__CERT__STORE__SIGNING_KEY_PATH: signing-key.pem
  env:
    APP_SERVER__DOMAIN: "statuslist.example.com"
```

With ACME or a cloud secret backend, configure `APP_SERVER__DOMAIN`, the DNS provider, and the backend credentials instead.

## Deploy With Helm

Render and validate your values first so schema errors surface before anything touches the cluster:

```bash
helm template statuslist deploy/helm/chart --namespace statuslist --values my-values.yaml
```

Then deploy:

```bash
helm upgrade --install statuslist deploy/helm/chart \
  --namespace statuslist --create-namespace \
  --values my-values.yaml \
  --wait --timeout 10m
```

The chart bundles PostgreSQL. To point at an external database, disable the bundled PostgreSQL subchart and set the split `APP_DATABASE__*` fields under `statuslist.env`. For MySQL, set `postgres.enabled=false`, `statuslist.env.APP_DATABASE__BACKEND=mysql`, `statuslist.env.APP_DATABASE__HOST`, and an explicit `statuslist.image.tag` or `statuslist.image.digest`; if port, username, or database name are omitted, the chart defaults them from the `mysql:` values block (`3306`, `mysql.auth.username`, and `mysql.auth.database`). This chart does not vendor a MySQL subchart, so provide that MySQL Service through your platform, operator, or an overlay. If `statuslist.networkPolicy.enabled=true`, also set `statuslist.networkPolicy.databaseEgress` to the peer that reaches your external MySQL target. Published GHCR images currently only support PostgreSQL, so MySQL deployments must build and supply their own container image. Starting in chart `0.5.0`, the Helm chart intentionally accepts only `postgres` and `mysql` backends; use non-Helm local/custom deployment paths for `sqlite` or `memory`.

## Verify the Deployment

```bash
kubectl get pods -n statuslist
kubectl rollout status deployment/statuslist-status-list-server-deployment -n statuslist
kubectl logs -l app.kubernetes.io/name=status-list-server -n statuslist --tail=100

curl -s https://<your-host>/health/live
# Readiness lives on the admin listener and is never exposed via the public
# Ingress; reach it through the internal Service's admin port.
kubectl port-forward svc/<release>-status-list-server-internal-service -n statuslist 8002:8002
curl -s http://localhost:8002/health/ready
```

`/health/ready` (admin listener, port 8002) reflects dependency health (database reachable, certificate material loadable) and is the readiness gate for a release.

For local development with a local cluster, follow the [local Helm quick start](../../docs/LOCAL_DEPLOYMENT.md), which supplies the development signing certificate and key.

## Alerting

The chart ships an `AlertmanagerConfig` CRD (`monitoring.coreos.com/v1alpha1`) that wires
SLO alerts into **kube-prometheus-stack**'s Alertmanager. This is the Kubernetes equivalent
of the Docker Compose `ALERTMANAGER_PLATFORM` + `generate-alertmanager-config.sh` setup: the
same six platforms are supported and no webhook URL is committed to source control.

> **API version:** the pinned kube-prometheus-stack 91.4.0 AlertmanagerConfig CRD
> (prometheus-operator v0.94.0) serves only `monitoring.coreos.com/v1alpha1`. The rendered
> CR (`templates/alertmanagerconfig.yaml`) stays on `v1alpha1`; do **not** bump it to
> `v1beta1` unless the operator CRD is upgraded to a version that serves it, otherwise this
> optional route is rejected by the API server on a fresh cluster.

Enable it in `values.yaml` (or `values-production.yaml`):

```yaml
alerting:
  enabled: true
  platform: discord   # slack | discord | teams | mattermost | webhook | email
  labels:
    release: kube-prometheus-stack  # must match your Prometheus Operator's labelSelector
```

### Credential Model

Two modes are available:

**Inline (development / quick-start only):**

```yaml
alerting:
  enabled: true
  platform: discord
  webhookUrl: "https://discord.com/api/webhooks/XXXX/YYYY"  # never commit real tokens
```

The chart renders its own `Secret` from the inline value. Suitable for local or staging only.

**Pre-existing Secret (recommended for production):**

```yaml
alerting:
  enabled: true
  platform: discord
  existingSecret: statuslist-alerting-credentials  # chart does NOT render its own Secret
```

Create or sync the Secret externally (e.g. via ESO):

```yaml
# Secret keys per platform:
#   webhook-based (discord/slack/teams/mattermost/webhook): "webhook-url"
#   email SMTP auth (optional): "smtp-password"
#   dead-man's-switch (optional for any platform): "dms-webhook-url"
#
# Email `to`, `smtpHost`, and `smtpFrom` are plain CRD string fields and are set
# from `alerting.email.*` values, NOT from the Secret. Only the optional SMTP
# password is read from the Secret (key "smtp-password") for SMTP AUTH.
```

### Route Tree

| Matcher           | Receiver                                   | Repeat   |
| ----------------- | ------------------------------------------ | -------- |
| `severity=none`   | `deadmansswitch` (DMS ping or silent noop) | n/a      |
| `severity=page`   | `human` (your platform)                    | 4 h      |
| `severity=warn`   | `human` (your platform)                    | 24 h     |
| _(anything else)_ | `noop` (silently absorbed)                 | n/a      |

Inhibition rule: a `warn` for the same `sli`+`service` as a firing `page` is suppressed.

### Dead-Man's-Switch (Watchdog)

The always-firing `Watchdog` alert (`severity=none`) routes to the `deadmansswitch` receiver.
Set `alerting.dmsWebhookUrl` (inline) or include a `dms-webhook-url` key in `existingSecret`
to point it at a hosted dead-man's-switch (e.g. [Healthchecks.io](https://healthchecks.io) or
[Dead Man's Snitch](https://deadmanssnitch.com/)). When the URL is not set, the Watchdog is
silently absorbed and never reaches a human channel.

### Supported Platforms

| `alerting.platform` | Required Secret key                                  | Notes                                                                                |
| ------------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `discord`           | `webhook-url`                                        | Native `discordConfigs` receiver                                                     |
| `slack`             | `webhook-url`                                        | Native `slackConfigs` receiver (optional `alerting.slack.channel`)                   |
| `teams`             | `webhook-url`                                        | Generic `webhookConfigs` (no native Teams receiver in Alertmanager)                  |
| `mattermost`        | `webhook-url`                                        | Generic `webhookConfigs`                                                             |
| `webhook`           | `webhook-url`                                        | Generic `webhookConfigs` (standard Alertmanager JSON payload)                        |
| `email`             | `smtp-password` (optional, SMTP AUTH)                | Native `emailConfigs` receiver; `to`/`smtpHost`/`smtpFrom` are plain values          |

### Prerequisites

The `AlertmanagerConfig` CRD must be installed in the cluster (see the top-level
[Prerequisites](#prerequisites)). The `alerting.labels` must match the
`alertmanagerConfigSelector` configured on your Alertmanager instance
(typically `release: kube-prometheus-stack`).

## Further Reading

* [`chart/values.yaml`](chart/values.yaml): the source of truth for every Helm value.
* [Deployment runbook](../../docs/deployment-runbook.md): how to deploy and how CI/CD deploys to production.
* [Troubleshooting reference](../../docs/troubleshooting.md): error-indexed fixes for startup, secrets, Kubernetes/ESO, and Helm/upgrade issues.
* [Container supply chain](../../docs/supply-chain.md): image scanning, SBOM, and SLSA.
* [Project README](../../README.md): overview and local-development quick start.

## Hosted sandbox

Use [values-hosted.yaml](chart/values-hosted.yaml) for a dedicated hosted release, or follow the guide's [existing release](../../docs/hosted-sandbox.md#hosted-profile-on-an-existing-release) steps to switch a running one.
The [hosted sandbox guide](../../docs/hosted-sandbox.md) covers required site
values, signing material, the dedicated ingress-controller configuration, network
selectors, alerts, and the first-deployment check.
