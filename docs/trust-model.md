# Status List Token trust model

The server signs Status List Tokens with its configured token-signing key and
certificate chain. Registered issuer public keys authenticate management writes;
they are not the server's token-signing keys. An authenticated issuer controls
its own lists, while the server acts as the status provider publishing those
lists to relying parties.

## Sandbox trust boundary

The hosted sandbox is a non-production trust domain. Its status lists, issuers,
and tokens are test-only. Production relying parties must not trust the sandbox
signing certificate or key, even if its transport TLS certificate chains to a
publicly trusted CA. A valid signature proves possession of a signing key; it
does not authorize that key to assert production credential status.

Use a dedicated sandbox hostname, signing key and certificate chain, registry,
management-token audience, namespace, and database storage. Never copy production
private keys or issuer trust registries into the sandbox. `server.profile=hosted`
adds SQL-backed issuers to key resolution; it does not itself create these
infrastructure boundaries.

JWT status tokens carry `x5c`; CWT tokens carry the certificate chain in COSE.
Relying parties must validate the signature and chain against an explicitly
approved status-signing identity for the referenced list URL. Do not trust a
chain merely because it was embedded in a token. Bind acceptance to the expected
status provider and URL, validate token time claims, and keep sandbox trust
configuration separate from production.

The signing leaf certificate carries the extended key usage
id-kp-oauthStatusSigning (`1.3.6.1.5.5.7.3.45`), which delegates Status List
Token signing to its key. Builds without the `acme` feature refuse a leaf
without it (`APP_SERVER__CERT__EKU`). ACME builds request it, but Let's Encrypt
does not issue it, so their tokens lack this delegation. Relying parties
should check the purpose on the leaf in addition to the chain. The adorsys
signing profile will distribute the root and its SHA-256 fingerprint
independently of tokens. See the [deployment runbook](deployment-runbook.md)
for the rollout requirements.

The status token's `sub` names the public status-list URL. The referenced
credential points to that URL and its status index; that index selects an entry
in the list. Do not interpret the URL or possession of a token as permission to
write or to administer an issuer. Management JWTs have their own required type,
issuer ownership, audience, lifetime, and registered public-key checks.

## Hosted profile on an existing release

An existing release can switch to the hosted profile instead of a dedicated
sandbox release. It then keeps its hostname, signing key and certificate chain,
issuer registry, management audience, namespace, and database, and shares all
of them with the issuers the portal registers. Anyone the portal admits can
publish lists under that hostname, signed by that identity, so the release
becomes the hosted trust domain as a whole: its registry issuers' lists are no
longer distinguishable from portal issuers' lists by signer or hostname.

Switch only a release whose signing identity no production relying party
trusts, and tell its relying parties before the switch. A release that serves
production status assertions must stay on the private profile; a hosted
deployment beside it needs the dedicated boundaries above. Registry issuers keep
their identifiers and keys, and the server resolves registry keys before portal
keys, so a portal registration cannot take over a registry issuer's identity or
key material.

## Portal ownership

In the hosted profile, an admin principal with `issuers:write` can create or
change any portal issuer, regardless of its `owner` value. The Status List
Server authenticates that admin principal but does not authenticate individual
portal users. The portal backend must bind each user's login identity to the
`owner` it submits and restrict issuer reads and writes to that owner. Server
tests can verify issuer-to-list ownership on management routes; isolation
between portal users depends on the portal backend and its own tests.

## Rotation

Filesystem deployments load the signing key and chain from the configured store
paths; cloud builds can use their configured secrets backend and ACME certificate
management. Rotate through the selected backend's supported mechanism, preserving
the match between private key and certificate. See
[secret backends](secrets-backends.md) and [DNS providers](dns-providers.md).

Coordinate relying-party trust updates before changing signing identities.
Relying parties must retain an approved previous verification identity for tokens
that may remain valid or cached, then retire it according to their token validity
and cache policy. Certificate renewal and key rotation do not automatically grant
trust to a new status provider. There is no automatic distribution of relying-party
trust configuration; operators must arrange it with consumers. Sandbox rotation
must never introduce a production signing identity.

See the [hosted deployment guide](hosted-sandbox.md) for certificate mounts,
ingress separation, and deployment verification.
