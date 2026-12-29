# Demo Workflows with the Status List Server

Typical scenarios for interacting with the Status List Server are showcased
by means of plain Python scripts. To run them, you will need a Python environment
and a live server. The setup works on macOS, Linux, and Windows.

## Catalog of workflow scripts

Set `MANAGEMENT_AUDIENCE` to an audience accepted by the target server; the
local default is `status-list-server-management`. Tokens use the required
management type, registered key ID, and a five-minute lifetime. The RSA example
uses PS256. Management writes require exactly one Authorization header;
duplicate headers return `401 invalid_token`.
An operator-retired list remains readable but disappears from aggregation;
PATCH and allocation requests for it return `409 status_list_retired`.

You'll find the following scenarios in the `./workflows` directory:

- [A Token Issuer maintains a Token Status List at the Status List Server](./workflows/01-an-issuer-maintains-a-status-list.py)
- [Token Issuers can maintain multiple Token Status Lists](./workflows/02-issuers-can-maintain-multiple-status-lists.py)
- [Issuer B cannot update Issuer A's list](./workflows/03-issuer-b-cannot-update-issuer-a-list.py)
- [Unregistered issuers cannot publish lists](./workflows/04-unregistered-issuers-cannot-publish-lists.py)

## Set up the Python environment

Run the commands in this section from the `demo` directory. Both options create
the environment in `demo/.venv`.

### Option 1: uv (recommended)

[uv](https://docs.astral.sh/uv/) installs the Python version pinned in
`.python-version` and the exact dependencies locked in `uv.lock`.

Install uv on macOS or Linux:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

On macOS, `brew install uv` works as well.

Install uv on Windows (PowerShell):

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

On Windows, `winget install --id=astral-sh.uv -e` works as well.

Create the environment:

```bash
uv sync
```

If behind a TLS-intercepting proxy, set `UV_SYSTEM_CERTS=1`.

### Option 2: pip

Python 3.10, 3.11, or 3.12 is required. Create and activate a virtual
environment, then install the dependencies. If your default interpreter is
newer, name a supported one explicitly, for example `python3.12` instead of
`python3`, or `py -3.12` instead of `py`.

macOS or Linux (bash / zsh):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Windows (PowerShell):

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell refuses to run the activation script, run
`Set-ExecutionPolicy -Scope Process RemoteSigned` and try again.

Windows (cmd):

```bat
py -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
```

`requirements.txt` pins every package by hash, so pip rejects any extra package
listed in the same install command. Install additional packages with a separate
`pip install` command.

With this option, drop the `uv run` prefix from the commands below and run them
inside the activated environment.

## Start a live Status List Server

The server signs status list tokens, so it needs a certificate and a matching
signing key. Generate a self-signed pair for local development once, from the
`demo` directory:

```bash
uv run python generate-dev-cert.py
```

This writes `tls.crt` and `tls.key` to the root of the repository; both are
ignored by Git. Existing files are kept unless you pass `--force`.

The workflows use fixed issuer identities that must be trusted before the
server starts. Generate the local public-key registry fixture, also from the
`demo` directory:

```bash
uv run python -c "from workflows.helpers.fixtures import write_registry_fixture; write_registry_fixture()"
```

This writes `demo/issuer-registry/issuers.yaml`, which is ignored by Git. The
fixture contains public keys only. Its private keys are demo material and must
never be used outside local development.

Then start the server with in-memory storage from the root of the repository;
no `.env` file or database is needed.

The server limits rejected authentications per client IP address: by default
10, then one more per minute. Workflows 03 and 04 send three requests with
missing or unregistered credentials on purpose, so only a few full runs fit
back to back. The commands below raise the limit to 100 for this local server,
enough for many runs. Verified requests are limited per issuer instead, by the
issuer's tier, which the workflows stay well within.

macOS or Linux (bash / zsh):

```bash
APP_SERVER__CERT__STORE__CERTIFICATE_PATH=tls.crt \
APP_SERVER__CERT__STORE__SIGNING_KEY_PATH=tls.key \
APP_MANAGEMENT_AUTH__ISSUERS_FILE=demo/issuer-registry/issuers.yaml \
APP_RATE_LIMIT__STRICT_BURST_SIZE=100 \
cargo run
```

Windows (PowerShell):

```powershell
$env:APP_SERVER__CERT__STORE__CERTIFICATE_PATH = "tls.crt"
$env:APP_SERVER__CERT__STORE__SIGNING_KEY_PATH = "tls.key"
$env:APP_MANAGEMENT_AUTH__ISSUERS_FILE = "demo/issuer-registry/issuers.yaml"
$env:APP_RATE_LIMIT__STRICT_BURST_SIZE = "100"
cargo run
```

Windows (cmd):

```bat
set APP_SERVER__CERT__STORE__CERTIFICATE_PATH=tls.crt
set APP_SERVER__CERT__STORE__SIGNING_KEY_PATH=tls.key
set APP_MANAGEMENT_AUTH__ISSUERS_FILE=demo/issuer-registry/issuers.yaml
set APP_RATE_LIMIT__STRICT_BURST_SIZE=100
cargo run
```

To run the server with Docker Compose instead, mount the fixture with the
issuer-registry override, from the `demo` directory:

```bash
ISSUER_REGISTRY_DIR="$PWD/issuer-registry" \
  docker compose -f ../docker-compose.yml -f ../compose/issuer-registry.yml up -d --build
```

If a workflow still fails with HTTP `429` where it expects `401`, restart the
server. The limit refills slowly, so waiting a minute only allows one more
rejected request.

The workflow scripts connect to `http://localhost:8000` by default. If
`APP_SERVER__PORT` is set in the environment, or in a `.env` file at the root of
the repository, the scripts use that port instead.

## Run the workflows

Each workflow is a plain Python script in `./workflows`. With a live server
running (see above), execute one from the `demo` directory:

```bash
uv run python workflows/01-an-issuer-maintains-a-status-list.py
```

Each script uses fresh random status list IDs, so a run never depends on
state left behind by an earlier one. An assertion failure exits
non-zero and names the failing script.

To use an IDE instead, select the interpreter in `demo/.venv` as the Python
interpreter for the `demo` directory.

## Update dependencies

After changing the dependencies in `pyproject.toml`, refresh the lock file and
the pip fallback, then commit both:

```bash
uv lock
uv export --format requirements-txt -o requirements.txt
```

## Admin issuer reads

Configure an admin principal, `issuers:read`, and a distinct admin audience as
explained in the [operator guide](../docs/admin-api.md). For a local trial,
follow its key and token example; other deployments use operator tooling.
From the `demo` directory, run:

```bash
uv run python workflows/05-admin-issuer-reads.py --url http://localhost:8002
uv run python workflows/05-admin-issuer-reads.py --url http://localhost:8002 --issuer example
```

The script prompts for the token without echoing it. The first command walks
all pages; the second displays one issuer and its ETag. Tokens are never printed.

## Hosted issuer creation and renewal

With the hosted profile and an admin principal granted `issuers:write`, use a
public JWK file without a `kid` or private fields:

```bash
uv run python workflows/06-admin-issuer-writes.py create --display-name Sandbox --owner 'github|5821374' --public-key public.jwk --alg ES256
uv run python workflows/06-admin-issuer-writes.py renew --issuer ISSUER_ID --days 7
```

Both commands prompt for the admin token without echoing it. Creation assigns
issuer and key identifiers. Renewal reads the current ETag before sending the
write and accepts a new expiry within the configured sandbox maximum (30 days
by default).

## Hosted issuer emergency actions

In the hosted profile, an operator uses the admin listener with a registry admin
JWT carrying `issuers:write`. Read the issuer and its `ETag` with
`GET /admin/v1/issuers/{issuer_id}`, then send
`PATCH /admin/v1/issuers/{issuer_id}` with `If-Match: "<ETag>"` and
`{"state":"suspended"}`; the issuer's next management request is blocked. A
missing `If-Match` returns `428 precondition_required`; a stale `ETag` returns
`412 precondition_failed`, so re-read the issuer and retry.
To renew a sandbox issuer, send the same PATCH with `{"expires_at":<unix-seconds>}`;
the new expiry must be after now and within 30 days. A renewed expired issuer
becomes active unless it is suspended.
`PATCH /admin/v1/issuers/{issuer_id}/keys/{kid}` with `If-Match` and
`{"state":"revoked"}` permanently revokes one key; revoking an already revoked
key returns `200` unchanged. The public status-list endpoint remains readable
after either action.
