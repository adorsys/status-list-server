# Status List Server: Developer Guide and Architecture Documentation

## Introduction

- **Purpose**: The Status List Server is a service that provides **Status List Tokens** to Relying Parties for verifying the status of Referenced Tokens (e.g., OAuth 2.0 tokens). It enables efficient and scalable token status management.
- **Key Features**:
  - Serve Status List Tokens in JWT or CWT format.
  - Support for high-frequency status updates.
  - Scalable and secure architecture.
- **Audience**: This guide is intended for developers integrating with the Status List Server, including Relying Parties and Token Issuers.

## Architecture Overview

**High-Level Diagram**:

![High-level architecture](assets/arc.png)

- **Components**:
  1. **Token Issuer**: Issues Referenced Tokens with a `status` claim pointing to the Status List Server.
  2. **Status List Server**: Hosts and serves Status List Tokens containing token statuses.
  3. **Relying Party**: Requests and uses Status List Tokens to verify the status of Referenced Tokens.

## Workflows

- **Token Issuance**:
  1. The **Token Issuer** creates a Referenced Token with a `status` claim containing:
     - `status_list.url`: The URL of the Status List Server.
     - `status_list.index`: The index of the token's status in the Status List Token.
  2. The Referenced Token is sent to the client.

- **Status List Token Retrieval**:
  1. The **Relying Party** extracts the `status` claim from the Referenced Token.
  2. It sends an HTTP GET request to the `status_list.url` with an optional `Accept` header (`application/statuslist+jwt` or `application/statuslist+cwt`).
  3. The **Status List Server** responds with the gzip compressed Status List Token in the requested format.

- **Token Status Verification**:
  1. The **Relying Party** decompresses and decodes the Status List Token (JWT or CWT).
  2. It uses the `status_list.index` to locate the token's status in the Status List Token.
  3. The status is used to determine if the Referenced Token is valid, revoked, or expired.

## Data Formats

- **Referenced Token**:

  ```json
  {
    "iss": "https://issuer.example.com",
    "sub": "user123",
    "status": {
      "status_list": {
        "url": "https://statuslist.example.com/api/v1/status-lists/1",
        "index": 42
      }
    }
  }
  ```

- **Status List Token (JWT Example)**:

  ```json
  {
    "iss": "https://issuer.example.com",
    "sub": "https://statuslist.example.com/api/v1/status-lists/1",
    "status_list": {
      "bits": 1,
      "lst": "eyJhbGciOiJFUzI1NiIsImtpZCI6IjEyIiwidHlwIjoic3RhdHVzbGlzdCtqd3QifQ..."
    },
    "exp": 2291720170,
    "ttl": 43200
  }
  ```

- **Status List Token (CWT Example)**:

  ```hex
  d2845820a2012610781a6170706c69636174696f6e2f7374617475736c6973742b63
  7774a1044231325850a502782168747470733a2f2f6578616d706c652e636f6d2f73
  74617475736c697374732f31061a648c5bea041a8898dfea19fffe19a8c019fffda2
  646269747301636c73744a78dadbb918000217015d5840251d844ecc6541b8b2fd24
  e681836c1a072cad61716fb174d57b162b4b392c1ea08b875a493ca8d1cf4328eee1
  b14f33aa899e532844778ba2fff80b5c1e56e5
  ```

## Application Design

This section provides an overview of the **technology stack** and **design principles** used to build the Status List Server.

### Tech Stack

The Status List Server is built using modern, performant, and scalable technologies. Below is the tech stack used:

#### Web Framework

- **Axum**: web application framework that focuses on ergonomics and modularity

#### Data Serialization

- **Serde**: A powerful serialization framework for Rust, used to serialize and deserialize JSON data (e.g., Status List Tokens, credentials).

#### Token Encoding/Decoding

- **jsonwebtoken**: Used for encoding and decoding Status List Tokens in JWT (JSON Web Token) format.
- **coset**: Used for encoding and decoding Status List Tokens in CWT (CBOR Web Token) format.

#### Storage

- **Database**: Relational database storage for status lists (keyed by `list_id`) and issuer credentials (keyed by `issuer`) using SeaORM. See the [Database Overview](../src/outbound/sql/README.md) for full schema details.

### Architecture & Project Structure

The project strictly follows **Hexagonal Architecture (Ports and Adapters)**:

| Layer                 | Directory               | Responsibility                                                                                                                                         |
| --------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Domain Models**     | `src/domain/models/`    | Pure types (`StatusListRecord`, `Credential`, etc.) and co-located domain errors (`StatusListError`, `CredentialError`).                               |
| **Domain Ports**      | `src/domain/ports.rs`   | Secondary port traits (`StatusListRepo`, `CredentialRepo`, `StatusListCache`, `StatusListHistoryRepo`, `CertificateProvider`) returning domain errors. |
| **Service Container** | `src/domain/service.rs` | Lightweight `Service` container holding `Arc<dyn Port>` references injected into handlers.                                                             |
| **Outbound Adapters** | `src/outbound/`         | Infrastructure implementations (`SqlStatusListRepo`, `MokaStatusListCache`, `AcmeCertificateProvider`, etc.) of domain ports.                          |
| **Inbound Server**    | `src/server/`           | Web server module (`AppState`, HTTP handlers, `auth` middleware, and `ApiError` mapping via `IntoApiError`).                                           |
| **Composition Root**  | `src/setup.rs`          | Factory functions building outbound adapters and initializing `AppState` and `Service`.                                                                |

#### HTTP listeners

The HTTP surface is split into three structurally separate listeners (`src/startup.rs`), each built from its own route set so a route is only reachable on the listener that owns it (a request for it on any other listener returns `404`):

- **Public** (`server.host:server.port`, default `localhost:8000`): status-list reads, aggregation reads, liveness (`/health`, `/health/live`), and the JSON service document (`GET /`).
- **Management** (`server.management.host:server.management.port`, default `localhost:8001`): authenticated issuer writes (`PUT`/`PATCH .../statuses`, `POST .../allocations`) and issuer identity lookup (`GET /api/v1/credentials`).
- **Admin** (`server.admin.host:server.admin.port`, default `localhost:8002`): readiness (`/health/ready`), metrics (`/metrics` when `server.enable_metrics`), and the admin issuer API: registry-protected reads (`GET /admin/v1/issuers` and `GET /admin/v1/issuers/{issuer_id}`) plus hosted-profile issuer suspension, resumption, and key revocation (`PATCH` on the same paths), all guarded by admin JWTs with `issuers:read` or `issuers:write`.

See [Admin issuer reads](admin-api.md) for authentication, pagination, quota
reporting, and ETag semantics.

#### Deployment profiles

`server.profile` (`APP_SERVER__PROFILE`, default `private`) selects one of two
deployment profiles (ADR 0002). A profile only adds trust sources and limits; it
never relaxes a rule:

- **private** (default): only issuers an operator has listed in the operator
  trust registry are trusted. The hosted issuer store is not constructed, so a
  registry-only deployment is unaffected by the hosted key resolution path.
- **hosted**: the server also trusts issuer keys held in the SQL hosted issuer
  store (see [database-backends.md](database-backends.md)). The composite key resolver
  serves static keys first, then the hosted store, and fails closed on any
  cross-source collision.

Both profiles share the same three listeners; the profile changes which trust
sources back the management listener's authentication, not which routes exist.

### Data Flow

The data flow in the Status List Server is as follows:

1. **Token Issuer**:
   - Issues a Referenced Token with a `status` claim containing the Status List URL and index.
   - signs and update status list token to corresponding jwt or cwt before sending to status list server
   - Sends a request to update the token status when necessary.

2. **Relying Party**:
   - Receives the Referenced Token and extracts the `status` claim.
   - Requests the Status List Token from the Status List Server.
   - Validates the status list.
   - Decodes the Status List Token and verifies the token's status.

3. **Status List Server**:
   - Receives requests from Token Issuers and Relying Parties.
   - Updates token statuses in the Status List.
   - Serves Status List Tokens to Relying Parties.

## Security Considerations

- **HTTPS**: All communication with the Status List Server must use HTTPS to ensure data integrity and confidentiality.
- **Token Signing**: Status List Tokens must be signed (e.g., using JWT or CWT) to prevent tampering.
- **CORS**: The Status List Server supports Cross-Origin Resource Sharing (CORS) for browser-based clients.
- **Bearer Authentication**: Management endpoints (`PUT`/`PATCH /api/v1/status-lists/{list_id}/statuses`) are protected by a JWT Bearer middleware (`auth`). It resolves the registered public JWK by the token's `kid`, verifies the signature using the key's registered algorithm, and checks that the verified `iss` matches the key's owning issuer. It also validates the management token type, configured audience, and time claims. Missing credentials return `401 missing_token`; invalid credentials, including an unknown `kid`, return uniform `401 invalid_token` responses.
- **Rate Limiting & Request Bounds**: The server applies layered defense-in-depth controls to prevent abuse. See [Rate Limiting & Request Bounds](#rate-limiting--request-bounds) below.

## Rate Limiting & Request Bounds

The server enforces two complementary layers of abuse protection, both
operator-configurable through environment variables prefixed with `APP_`.

### Rate-limiting tiers (`APP_RATE_LIMIT__*`)

Token buckets (`governor`) are applied per route group, with each tier keyed
and tuned independently. Each bucket allows a burst, then one request per
period, and every tier is keyed on the client address:

| Tier           | Routes                                                                                                              | Defaults                                                                       |
| -------------- | ------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| **writes**     | every authenticated management route: `PUT`/`PATCH .../statuses`, `POST .../allocations`, `GET /api/v1/credentials` | `strict_burst_size` 10, then one every `strict_period_secs` (60 s)             |
| **admission**  | the same routes, before `auth`                                                                                      | `admission_burst_size` 1000, then `admission_per_second` 100 (one every 10 ms) |
| **permissive** | `GET /api/v1/aggregation/{aggregation_id}`, `GET /api/v1/aggregation`, `GET /api/v1/status-lists/{list_id}`         | `permissive_burst_size` 1000, then one every `permissive_period_secs` (5 ms)   |
| **admin**      | authenticated `/admin/v1` routes on the admin listener                                                              | `admin_burst_size` 100, then one every `admin_period_secs` (1 s)               |

The writes tier is a gate around the `auth` middleware that counts
**rejected authentications** only. Each request `auth` answers with `401`
spends one token of the client address's bucket. Once an address has spent its
bucket, each further rejected authentication from it is answered with `429`
instead of `401`, until the next token is replenished. A request that
authenticates spends nothing and is never refused by that budget, so a client
sending bad tokens cannot lock out a verified issuer behind the same address.
Per-issuer budgets come from the issuer's tier (see
[Issuer tiers](#issuer-tiers-app_tiers__)), applied after `auth`.

Before `auth` resolves a key or verifies a signature, the gate also spends one
token of the address's **admission** budget, `admission_burst_size` (1000)
refilled at `admission_per_second` (100). Every management request spends it,
so a flood of bad tokens cannot drive unbounded key lookups or signature
checks. It is a coarse bound shared by every issuer behind one address, and
startup fails unless `admission_burst_size` is at least
`tiers.standard.write_burst_size`, so it never refuses a single standard
issuer before that issuer's own budget does.

The public and management client address comes from `rate_limit.client_ip_source`
(`APP_RATE_LIMIT__CLIENT_IP_SOURCE`), which production must set.
`connect_info` keys on the TCP peer. `rightmost_x_forwarded_for` reads
`X-Forwarded-For` only when the peer is listed in `rate_limit.trusted_proxies`
(`APP_RATE_LIMIT__TRUSTED_PROXIES`, a comma-separated list of addresses or CIDR
networks), from the right: it skips entries that are themselves trusted
proxies and keys on the first one that is not. When the last proxy appends the
observed client address and the client is outside the trusted ranges, the
client cannot choose that entry; anything it puts further left is ignored, as
are `X-Real-Ip` and `Forwarded`. A caller inside a trusted range can make the
server skip its address and use a forged entry; reserve those ranges for proxy
pods or prove such callers cannot reach this route. Every `X-Forwarded-For`
header line counts, in order, and an unparsable entry, including one that
carries a port, ends the walk at the nearest trusted address. IPv6 addresses are
keyed by their /64, since one subscriber usually holds a whole /64.

Production refuses to start without a source, or with
`rightmost_x_forwarded_for` and no trusted proxies. Every environment refuses
`connect_info` with trusted proxies listed. Outside production an unset source
is `rightmost_x_forwarded_for` when `trusted_proxies` lists proxies and
`connect_info` otherwise.

Behind an ingress or load balancer, use `rightmost_x_forwarded_for` and list
its addresses (for example the pod CIDR of the ingress controller). Otherwise
every client shares the ingress address, and so every budget. The first
`X-Forwarded-For` received from an untrusted peer is logged as a warning.
Clients behind one NAT address still share their buckets. Idle buckets are
dropped every 60 seconds, and the `rate_limiter_keys` gauge reports how many
each limiter still holds, labelled by `limiter`. The admin listener always
uses the TCP peer address for its bucket, even if the peer is in a trusted
proxy range.

The order on management routes is: writes gate (admission, then `auth`,
then failure accounting), issuer limit, handler. When any bucket is
exhausted the server returns `429 Too Many Requests` with the JSON body
`{"error": "too_many_requests", ...}` and a `Retry-After` header giving the
whole seconds until the next token, rounded up.

> **Note:** Rate-limit state is held in memory per replica. In a horizontally
> scaled deployment each instance maintains its own token buckets, so the
> effective cluster-wide rate limit is `burst_size × replica_count`. Rate-limit
> state is not shared between instances. A limit that holds across replicas
> belongs at the edge; see [Edge and server layers](#edge-and-server-layers).

### Edge and server layers

The chart's Gateway API mode (see
[the Helm guide](../deploy/helm/README.md#gateway-api-mode)) puts Envoy Gateway
in front of the server. Each layer limits what it can identify:

- **Edge.** Envoy limits each client address on the public and management
  routes, by default to 100 and 10 requests per second, before a request
  reaches the server. Its `429` carries the same JSON body as the server's,
  with `Retry-After: 1` because its limits are per second. Each Envoy replica
  counts on its own; optional global rules count each address across replicas
  through a rate limit service backed by Redis, and let requests pass when that
  service cannot answer. No route leads to the admin listener.
- **Server.** The tiers above stay as a safety net. Behind Envoy they key on the
  address Envoy appends to `X-Forwarded-For` after removing the caller's
  forwarding header, which needs
  `rate_limit.client_ip_source=rightmost_x_forwarded_for` and
  `rate_limit.trusted_proxies` covering the Envoy pods. Only the server can
  apply an issuer's budget, because only the server verifies the issuer.

Envoy listens on IPv4 only unless its `EnvoyProxy` enables IPv6. With IPv6
enabled, the edge keys each IPv6 address on its own and holds at most 10,000
addresses per route in each replica, so a client that changes address within
its /64 escapes the edge limit. The server, which keys IPv6 by /64, still
limits it.

### Issuer tiers (`APP_TIERS__*`)

Every issuer in the registry has a `tier`, `standard` (the default) or
`sandbox`. The tier selects the issuer's rate limit, list quota and
request bounds. Each value is set as `tiers.<tier>.<key>`, for example
`APP_TIERS__SANDBOX__MAX_LISTS=5`.

| Key                        | `standard` default                | `sandbox` default |
| -------------------------- | --------------------------------- | ----------------- |
| `max_lists`                | `limits.max_lists_per_issuer`     | 10                |
| `max_status_index`         | `limits.max_status_index`         | 10000             |
| `max_statuses_per_request` | `limits.max_statuses_per_request` | 1000              |
| `max_keys`                 | 5                                 | 2                 |
| `write_burst_size`         | 100                               | 10                |
| `write_period_secs`        | 1                                 | 6                 |

An unset `sandbox` value is lowered to the resolved `standard` value when the
default would exceed it, so lowering a `limits.*` cap never breaks startup.
Values that are set explicitly are never adjusted. A pod refuses to start
unless:

- every value is greater than 0;
- each tier's `max_lists`, `max_status_index` and `max_statuses_per_request`
  is at most its `limits.*` cap, and `max_lists` is at most the aggregation
  page size (1000);
- every `sandbox` value is at most the `standard` value. `write_period_secs`
  is the exception: a longer period is stricter, so `sandbox` must be at
  least the `standard` period.

The issuer rate limit covers every authenticated management route:
`PUT`/`PATCH .../statuses`, `POST .../allocations` and `GET /credentials`,
which share one bucket. Each issuer gets a bucket of `write_burst_size`
tokens, one replenished every `write_period_secs`. An issuer over its budget
still has its token verified before it gets `429`, because the bucket is only
known once `auth` has identified the issuer. The bucket is keyed on the issuer
identity that `auth` verified, so issuers behind one IP have independent
budgets, and a request with a forged `iss` fails authentication without
touching any issuer bucket. Each tier keeps its own buckets, so an issuer
moved to another tier starts with a full bucket of the new tier.

Tier bounds limit growth. `max_status_index` applies to publishing and to
updates that would grow a list; an update to an index the list already holds
is always accepted, so an issuer moved to a tier with a lower bound can still
revoke the statuses it issued.

`max_keys` is enforced on the issuer registry: a registry in which an issuer
holds more keys whose `not_after` has not passed than its tier allows stops a
pod from starting, and a reload with such a registry is refused and keeps the
previous one. `status-list-server issuer-registry` applies the same check
before a deployment. A hosted issuer gets the same limit from its stored tier
when a key is added: an active key whose `not_after` has not passed is refused
once the issuer holds `max_keys` of them. Hosted issuers already over the limit
keep authenticating and are logged as a warning at startup.

Rate-limit state is per replica: the effective cluster-wide budget of an
issuer is `write_burst_size × replica_count`, and the same holds for the IP
tiers. A global cap belongs at the edge (ingress or API gateway). The list
quota is different: it is enforced in the database, so it holds across all
replicas. While the list quota awaits `list-quota enable` (see
[troubleshooting](troubleshooting.md#upgrading-to-the-list-quota)), no tier's
`max_lists` is enforced either.

### Request & persistence bounds (`APP_LIMITS__*`)

Beyond rate limiting, hard bounds cap incoming request size and the size of
persisted status lists:

| Bound                      | Default | Exceeded response                         | Where enforced                                 |
| -------------------------- | ------- | ----------------------------------------- | ---------------------------------------------- |
| `max_body_size_bytes`      | 2 MiB   | `413 Payload Too Large`                   | `RequestBodyLimitLayer` (all routes)           |
| `max_status_index`         | 100000  | `400 Bad Request` — `index` too large     | publish / update handlers                      |
| `max_statuses_per_request` | 5000    | `400 Bad Request` — too many entries      | publish / update handlers                      |
| `max_serialized_list_size` | 1 MiB   | `422 Unprocessable Entity`                | application services                           |
| `max_lists_per_issuer`     | 1000    | `400 Bad Request` — `list_quota_exceeded` | publish transaction (`issuers.list_count`) |

`max_status_index`, `max_statuses_per_request` and `max_lists_per_issuer` are
global caps. The bound applied to a request is the issuer's tier value (see
[Issuer tiers](#issuer-tiers-app_tiers__)), which is at most the cap.

These bounds protect the server from oversized payloads and unbounded list
growth. The default schema maximums (`StatusEntry.index.maximum`,
`StatusUpdateRequest.statuses.maxItems`) document the defaults; operators who
lower a bound via configuration should treat the documented maximums as
defaults, not guarantees.

`max_lists_per_issuer` is enforced exactly, including under concurrent
publishes: each publish increments `issuers.list_count` with a guarded
`UPDATE` in the same transaction as its `INSERT`, so a publish that fails
gives its slot back.

A pod that finds no migration applied (a fresh install) enforces the quota as
soon as it has migrated. On a database a release without the quota has served,
that release's pods publish without counting, so the quota starts off and a pod
refuses to start while it is off, unless `APP_LIMITS__LIST_QUOTA_TRANSITION` is
set for that rollout. Once no such pod is left, the operator runs
`status-list-server list-quota recount` and then `list-quota enable` (see
[troubleshooting](troubleshooting.md#upgrading-to-the-list-quota)). `enable`
refuses, naming the issuers, while any issuer has more lists than the cap or a
`list_count` that differs from its lists, so once enabled no issuer is over the
cap. Each publish reads the `list_quota` switch in its transaction, and while
the switch is off re-reads it under a shared lock; `enable` holds the row's
exclusive lock while it checks, so a publish in flight is either counted by
the check or refused by the enforced quota. The memory backend enforces the
quota from startup.

It bounds active lists **per issuer**, not in total. Only the operator can add an
issuer, so the registry bounds the number of issuers. An operator can retire a
list after its issuer confirms no live Referenced Token points to it. Retirement
removes the list from aggregation and releases its quota slot, but preserves
direct and historical reads. It rejects subsequent writes. An operator can
unretire it when the issuer remains within the quota (see
[troubleshooting](troubleshooting.md#status-list-quota)).

### Status list aggregation

`GET /api/v1/aggregation/{aggregation_id}` returns one issuer's status list URIs
(draft-21 §9). The operator-managed registry assigns each issuer a random
`aggregation_id`; the authenticated `GET /api/v1/credentials` returns that ID
and its URI to the issuer. Legacy issuers without an ID receive the registry's
ID when migrated or first looked up. Public URIs name the issuer by that ID, so
tokens never disclose the issuer identifier, which may be an internal tenant
name. With `server.aggregation_uri` set, each status list token carries its
issuer's URI, `<aggregation_uri>/<aggregation_id>`.

The ID is a path segment rather than a query parameter so that a cache or CDN
that ignores query strings still keeps issuers apart, and so that the relative
`Link` to the next page keeps the issuer without repeating it.

A relying party that reads only `status_lists`, as draft-21 §9.3 defines it,
takes one response as the whole aggregation. The server refuses to start while
`limits.max_lists_per_issuer` exceeds the default page size (1000), so the list
quota normally keeps every issuer within one page. Changes must preserve:

1. An unpaged scoped request never gets part of an aggregation: it is complete,
   or `409 paging_required`. Sending `limit` opts in to paging.
2. Tokens advertise `aggregation_uri` only while the quota is enforced, and
   never for an issuer that exceeded one page at startup. The credentials
   responses carry it only when the issuer's tokens do.
3. A cursor only works on the aggregation that issued it, so one replayed
   elsewhere cannot skip lists.

How an issuer can still outgrow a page (quota transition, `list-quota disable`)
is covered in the [runbook](deployment-runbook.md#status-list-aggregation) and
[troubleshooting](troubleshooting.md). Pages are read by a keyset scan on
`(issuer, list_id)` and there is no total count.

An `aggregation_id` that was never registered is a `404`, so a relying party
finds out instead of caching an empty aggregation. Removing a registry-only
issuer does not remove its durable mapping, so already-issued aggregation URLs
continue resolving. Responses carry a weak `ETag` and answer a matching
`If-None-Match` with `304`.

Serving a status list token needs its issuer's aggregation ID, so
`CachingCredentialRepo` keeps found IDs in memory; an ID never changes once
assigned.

Without an ID, `GET /api/v1/aggregation` still returns every issuer's lists, for
tokens issued before issuer scoping. It is deprecated. No token this release
serves points there, so it can be removed once `token_exp_secs` has passed since
the rollout and `aggregation_pages_total{scope="all"}` stays at zero; the metric
catches relying parties that stored the URI instead of reading it from each
token.

**Privacy.** Anyone holding one of an issuer's tokens can list all of that
issuer's status lists, and from them count its lists and the share of its
credentials that are revoked or suspended. Draft-21 §9 intends this, but on a
server shared by several issuers it is per-tenant information the unscoped
listing did not attribute. Tell tenants before setting `server.aggregation_uri`.

### Error response summary

| Status | Meaning                                                                                             |
| ------ | --------------------------------------------------------------------------------------------------- |
| `400`  | Malformed/invalid request, an enforced count/index bound exceeded, or the issuer list quota is full |
| `401`  | Missing or invalid Bearer token                                                                     |
| `403`  | Authenticated issuer does not own the list                                                          |
| `404`  | Status list not found                                                                               |
| `406`  | Unsupported `Accept` value                                                                          |
| `409`  | List/credentials already exist, or a concurrent update won the race                                 |
| `413`  | Request body exceeds `max_body_size_bytes`                                                          |
| `422`  | Serialized list exceeds `max_serialized_list_size`, or unparsable JWK                               |
| `429`  | Rate-limit quota exhausted; `Retry-After` gives the wait in seconds                                 |
| `500`  | Internal server error                                                                               |
| `503`  | Service temporarily unavailable                                                                     |

Authentication and handler-level errors use the shared JSON error shape
`{"error": "<code>", "error_description": "<human-readable text>"}`. The body
carries `Cache-Control: no-store, max-age=0` so error states are not cached.

## Developer Integration

- **Step 1**: Configure the Token Issuer to include the `status` claim in Referenced Tokens.
- **Step 2**: Implement the Relying Party to:
  1. Extract the `status` claim from the Referenced Token.
  2. Request the Status List Token from the Status List Server.
  3. Decode and verify the Status List Token.
  4. Use the `index` to check the token's status.
- **Step 3**: Test the integration using sample Referenced Tokens and Status List Tokens.

## Troubleshooting

- **Common Issues**:
  - Invalid `status_list.url` in the Referenced Token.
  - Incorrect `Accept` header in the request.
  - Expired or invalid Status List Token.
- **Debugging Tips**:
  - Check HTTP response codes and headers.
  - Validate the structure of the Referenced Token and Status List Token.

## References

- [IETF Draft: OAuth Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)
- [JWT (JSON Web Token) RFC 7519](https://tools.ietf.org/html/rfc7519)
- [CWT (CBOR Web Token) RFC 8392](https://tools.ietf.org/html/rfc8392)
