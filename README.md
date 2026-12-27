<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo_dark.jpg">
  <source media="(prefers-color-scheme: light)" srcset="docs/logo_light.jpg">
  <img alt="gcpg - Secure connections to AlloyDB and Cloud SQL dbs" src="docs/logo_light.jpg" width="280">
</picture>

# gcpg

[![govulncheck](https://github.com/ryboe/gcpg/actions/workflows/govulncheck.yml/badge.svg?branch=main)](https://github.com/ryboe/gcpg/actions/workflows/govulncheck.yml?query=branch%3Amain)

Securely connect to **Google Cloud SQL** or **AlloyDB** Postgres dbs that have
a _private IP only_. Authenticate using your **IAM identity** (e.g. `peter.parker@company.com`).

## The Problem

You shouldn't give your db instance a public IP because that exposes it to
constant hacking attempts from the public internet. But without a public IP, how
can you connect to it from your laptop?

Google has a few options for you but they are all a pain in the ass to set up.
`gcpg` helps with this. It automates the _least worst_ method of tunneling into
your VPC and forwarding traffic to the private db. First, it will create a
hardened relay server on Cloud Run (`gcpg relay create`). Then it will create an
encrypted tunnel from your machine, through the relay, to the db (`gcpg connect`).
It will drop you into a `psql` session by default, but you can use it with any
Postgres client (including GUIs). You'll be authenticated as your IAM identity,
so if you break anything there's an audit trail.

For details, read the [How It Works](#how-it-works) section below.

## Features

- **minimal configuration** - tiny config file at `~/.config/gcpg/config.yaml`
- **minimal infra** - one locked-down Cloud Run service per VPC/region (scales to zero), a zero-role service account, scoped firewall rules, and IAM bindings
- **no public database IPs**
- **end-to-end mTLS**
- **IAM auth with Postgres** - so you can tell who's been messing with the db
- **no bastion VMs**
- **no SSH**
- **no static passwords**
- **Postgres only**

## Quick Start

```bash
# TODO: not currently available on any package manager
brew install gcpg # or apt-get, pacman, etc.

# create ADC creds
gcloud auth application-default login

# enable all APIs required for relay creation.
# you can omit either sqladmin or alloydb if you're not using it
gcloud services enable \
  run.googleapis.com \
  compute.googleapis.com \
  iam.googleapis.com \
  cloudresourcemanager.googleapis.com \
  sqladmin.googleapis.com \
  alloydb.googleapis.com \
  --project=my-project

# store db info in the config (i.e. ~/.config/gcpg/config.yaml)
gcpg config add my-cloud-sql-db \
  --connection-uri=my-project:us-central1:staging-01 \
  --db-name=app-staging
gcpg config add my-alloydb \
  --connection-uri=projects/my-project/locations/us-central1/clusters/cluster-01/instances/primary

# discovers the VPC and subnet from the connection URI (pass --subnet=<name>
# if the VPC has multiple eligible subnets, or --vpc=<name> for multi-VPC PSC).
# you should already have set up PSC or PSA for the db instance
gcpg relay create my-cloud-sql-db # creates gcpg-relay-<vpc> in the DB's region
gcpg relay create my-alloydb # reconciles the existing relay if in the same VPC/region (no-op if up to date)

# verify creds, DB config, relay, firewalls, and IAM permissions
gcpg status

# drop into a psql session
gcpg connect my-cloud-sql-db

# ...or use another client
gcpg connect my-cloud-sql-db -- pgcli -c 'SELECT 1;'

# ...or bring your own client. works for GUI clients like DataGrip and DBeaver
gcpg proxy my-cloud-sql-db # binds a stable per-target port on 127.0.0.1 (or pass --port=15432)
```

## Requirements

1. **OS:** macOS (Apple Silicon) or Linux (`amd64` / `arm64`).
2. **Database & VPC:** A **Cloud SQL** or **AlloyDB** PostgreSQL instance with a
   private IP (PSA or PSC) in a VPC containing an eligible subnet (`/26` or
   larger IPv4 range) for Cloud Run Direct VPC Egress.
3. **IAM database authentication flag enabled:**
   - **Cloud SQL:** `cloudsql.iam_authentication=on` _(covers both individual
     and group IAM auth)_.
   - **AlloyDB:** `alloydb.iam_authentication=on` _(plus
     `alloydb.iam_group_authentication=on` for group IAM auth)_.
   - Enable these in Terraform/IaC or the Cloud Console (**WARNING:** toggling
     database flags restarts the instance, and `gcloud --database-flags`
     replaces all existing flags rather than merging them).
4. **IAM group (strongly recommended) or individual user created in the
   database, with PostgreSQL privileges granted:**
   - **Cloud SQL:**
     `gcloud sql users create <GROUP_EMAIL> --instance=<INST> --project=<PROJECT_ID> --type=CLOUD_IAM_GROUP`
     _(or `--type=CLOUD_IAM_USER` for an individual user)_.
   - **AlloyDB:**
     `gcloud alloydb users create <GROUP_EMAIL> --cluster=<CLUSTER> --region=<REGION> --project=<PROJECT_ID> --type=IAM_GROUP`
     _(or `--type=IAM_BASED` for an individual user)_.
   - Grant the required PostgreSQL privileges inside the database
     (`GRANT USAGE ON SCHEMA ...`, `GRANT SELECT ...`, etc. on the group role or
     user).
5. **GCP APIs:** Required APIs enabled in the GCP project hosting your
   database(s) and relay. See [Required GCP APIs](#required-gcp-apis).
6. **IAM roles:** Appropriate GCP IAM roles granted for relay administration
   and database access. See [Required IAM Roles](#required-iam-roles).
7. **Local tools:** Google Cloud credentials (`gcloud auth application-default login`,
   `GOOGLE_APPLICATION_CREDENTIALS`, or an ADC / Service Account JSON path configured
   via `gcpg config add --credentials-path`), plus `psql` (or another Postgres CLI/GUI
   client).

### Strongly Recommended

- **Enable IAM Group Authentication:** Rather than creating, granting, and
  revoking individual PostgreSQL users on every instance as teammates join or
  leave, bind GCP IAM roles to `--member=group:<GROUP_EMAIL>` and use **IAM
  Group Authentication** on the database (see Requirements 3 and 4 above).
  Access is managed centrally in Google Workspace / Cloud Identity groups, new
  group members get database access automatically on first login, and every
  session is still authenticated and audited under the developer's individual
  IAM identity.

## How It Works

![Diagram of how gcpg connects your laptop to a private PostgreSQL database through a zero-role Cloud Run relay and scoped VPC egress firewall](docs/architecture.jpg)

1. **`gcpg` on your laptop** starts a loopback TCP listener on `127.0.0.1` for
   `psql` (or any Postgres GUI/CLI client).
2. **Outer HTTPS/WebSocket tunnel:** `gcpg` opens an IAM-authenticated WebSocket
   (`Authorization: Bearer <OIDC ID token>`) to a tiny, zero-privilege,
   scale-to-zero **Cloud Run relay** (`gcpg-relay-<vpc>`) attached to the
   database's VPC via Direct VPC Egress.
3. **Scoped VPC Egress Firewall + SSRF allowlist:** The relay container only
   dials exact discovered DB endpoints on ports `3307` (Cloud SQL) and `5433`
   (AlloyDB), blocks metadata/loopback/public IPs inside `net.Dialer.Control`,
   and is locked down at the VPC layer by priority `100` allow + priority `110`
   deny-all IPv4/IPv6 egress firewall rules.
4. **End-to-end mTLS + IAM Auth:** `cloudsqlconn` / `alloydbconn` runs on your
   laptop and negotiates mutual TLS and ephemeral IAM database tokens directly
   with the database _through_ the relay. The Cloud Run relay never sees
   plaintext SQL traffic and holds **zero IAM roles**.

---

## Required GCP APIs

Enable these APIs in the GCP project hosting your database(s) and relay.

| API                                   | Purpose                                                                                                                                                                     | When Required                                                                                                          |
| :------------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------- |
| `run.googleapis.com`                  | Create, patch, list, inspect, and delete `gcpg-relay-<vpc>` Cloud Run v2 services; discover relay URI, verify readiness & `customAudiences`, and test relay IAM permissions | Always                                                                                                                 |
| `compute.googleapis.com`              | List VPC subnets & PSC forwarding rules; create, patch, inspect, and delete scoped VPC egress firewalls                                                                     | Always                                                                                                                 |
| `cloudresourcemanager.googleapis.com` | Resolve project number for numeric-ID VPC `selfLink` matching and run project-level `testIamPermissions` in `gcpg status`                                                   | Always                                                                                                                 |
| `iam.googleapis.com`                  | Idempotently create the zero-role `gcpg-relay@<project>.iam.gserviceaccount.com` runtime service account                                                                    | Relay creation (`gcpg relay create`)                                                                                   |
| `sqladmin.googleapis.com`             | Discover Cloud SQL PostgreSQL endpoints/metadata (for `GCPG_ALLOWED_TARGETS` and firewalls) and mint ephemeral mTLS certificates & IAM login tokens                         | Cloud SQL targets _(also queried when enabled to discover sibling DBs on the same VPC)_                                |
| `alloydb.googleapis.com`              | Discover AlloyDB PostgreSQL endpoints/metadata (for `GCPG_ALLOWED_TARGETS` and firewalls) and mint ephemeral mTLS certificates & IAM auth                                   | AlloyDB targets _(also queried when enabled to discover sibling DBs on the same VPC)_                                  |
| `artifactregistry.googleapis.com`     | Host a private mirror of the `gcpg-relay` container image                                                                                                                   | Optional _(only if mirroring your own image with `--image=...` instead of using the default prebuilt `ghcr.io` image)_ |

> **Note:** Google's global authentication endpoints (`oauth2.googleapis.com`
> and `openidconnect.googleapis.com`) are always available and do not require
> per-project enablement.

---

## Required IAM Roles

### 1. IAM Roles for Creating / Removing the Relay (One-Time Admin / Bootstrap)

These roles are needed only by the administrator or automation that runs
`gcpg relay create` or `gcpg relay destroy`.

| IAM Role                                                    | Scope                                                                                                                  | Purpose                                                                                                                                                                                                           |
| :---------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `roles/run.admin`                                           | Project                                                                                                                | Create, update (`PATCH`), list, and delete `gcpg-relay-<vpc>` Cloud Run v2 services                                                                                                                               |
| `roles/compute.securityAdmin`                               | Project                                                                                                                | Create, patch, inspect, and delete scoped VPC egress firewall rules (`gcpg-allow-db-egress-*`, `gcpg-deny-all-egress-*`)                                                                                          |
| `roles/compute.networkViewer` _(or `roles/compute.viewer`)_ | Project                                                                                                                | List VPC subnetworks (`compute.subnetworks.list`) and PSC forwarding rules (`compute.forwardingRules.list`)                                                                                                       |
| `roles/iam.serviceAccountAdmin`                             | Project                                                                                                                | Create the dedicated zero-role runtime SA `gcpg-relay@<project>.iam.gserviceaccount.com`                                                                                                                          |
| `roles/iam.serviceAccountUser`                              | **Resource-scoped on `gcpg-relay@<project>.iam.gserviceaccount.com`** _(never project-wide)_                           | Attach `gcpg-relay@<project>.iam.gserviceaccount.com` as the Cloud Run service's runtime identity (`iam.serviceAccounts.actAs`)                                                                                   |
| `roles/cloudsql.viewer`                                     | Project _(when `sqladmin.googleapis.com` is enabled)_                                                                  | List and inspect Cloud SQL instances in the VPC (`cloudsql.instances.list`) for `GCPG_ALLOWED_TARGETS` and firewall reconciliation _(note: `roles/cloudsql.client` lacks `*.list`)_                               |
| `roles/alloydb.viewer`                                      | Project _(when `alloydb.googleapis.com` is enabled)_                                                                   | List and inspect AlloyDB clusters/instances in the VPC (`alloydb.clusters.list`, `alloydb.instances.list`) for `GCPG_ALLOWED_TARGETS` and firewall reconciliation _(note: `roles/alloydb.client` lacks `*.list`)_ |
| `roles/serviceusage.serviceUsageConsumer`                   | Project _(required for `authorized_user` ADC)_                                                                         | Quota/billing attribution via `X-Goog-User-Project`                                                                                                                                                               |
| `roles/browser` _(or `roles/viewer`)_                       | Project _(optional if already granted via `roles/compute.viewer` or `roles/cloudsql.viewer` / `roles/alloydb.viewer`)_ | Read project number (`resourcemanager.projects.get`) when VPC `selfLink`s use numeric project IDs                                                                                                                 |

> **Security note:** The runtime service account
> `gcpg-relay@<project>.iam.gserviceaccount.com` created by `gcpg` intentionally
> has **zero IAM roles** attached. Do not grant it any permissions.
>
> **First-run least-privilege bootstrap:** `gcpg relay create` automatically
> creates `gcpg-relay@<project>.iam.gserviceaccount.com`, but intentionally does
> not modify its IAM policy. If the admin running `gcpg relay create` does not
> hold project-wide `roles/iam.serviceAccountUser`, run `gcpg relay create` once
> to create the SA, apply the resource-scoped binding below, and re-run
> `gcpg relay create` (idempotent).
>
> **Automation / Service Account bootstrap note:** Running `gcpg relay create`
> with a Service Account JSON key does not add a human OAuth `client_id` to the
> Cloud Run service's `customAudiences`. If developers will connect with
> `gcloud auth application-default login` (`authorized_user` ADC), have an
> authorized user run `gcpg relay create` once (idempotent) to merge their ADC
> `client_id` into `customAudiences`.

```bash
# Optional (only if the admin does not hold project-wide roles/iam.serviceAccountUser):
# scope roles/iam.serviceAccountUser ONLY to gcpg-relay after `gcpg relay create` creates it
gcloud iam service-accounts add-iam-policy-binding \
  gcpg-relay@<PROJECT_ID>.iam.gserviceaccount.com \
  --project=<PROJECT_ID> \
  --member=user:<ADMIN_EMAIL> \
  --role=roles/iam.serviceAccountUser
```

### 2. IAM Roles for Connecting to a Database (Everyday Developer / CI Access)

#### Shared Relay & Network Roles (Required for Both Cloud SQL and AlloyDB)

| IAM Role                                  | Scope                                                            | Purpose                                                                                                                                                                                                                                                                                                                                  |
| :---------------------------------------- | :--------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `roles/run.invoker`                       | **Resource-scoped on each `gcpg-relay-<vpc>` Cloud Run service** | Invoke the authenticated relay HTTPS/WebSocket endpoint (`run.routes.invoke`) without exposing other VPCs' relays                                                                                                                                                                                                                        |
| `roles/run.viewer`                        | **Resource-scoped on each `gcpg-relay-<vpc>` Cloud Run service** | Read relay URI, `customAudiences`, and readiness status (`run.services.get`) _(project-level `roles/run.viewer` is needed for `gcpg relay list`)_                                                                                                                                                                                        |
| `roles/compute.viewer`                    | Project                                                          | Discover PSC forwarding-rule endpoint IPs (`compute.forwardingRules.list`), read project number (`resourcemanager.projects.get`), and check subnets/egress firewalls (`compute.subnetworks.list`, `compute.firewalls.get`, `compute.networks.get`, `compute.networks.getEffectiveFirewalls`, `compute.networks.getRegionEffectiveFirewalls`) |
| `roles/serviceusage.serviceUsageConsumer` | Project _(required for `authorized_user` ADC and for AlloyDB)_   | Quota/billing attribution (`serviceusage.services.use`)                                                                                                                                                                                                                                                                                  |

#### Cloud SQL PostgreSQL Database Roles (Add to Shared Roles Above)

| IAM Role                      | Scope   | Purpose                                                                                                              |
| :---------------------------- | :------ | :------------------------------------------------------------------------------------------------------------------- |
| `roles/cloudsql.client`       | Project | Read instance metadata and mint ephemeral mTLS certificates (`cloudsql.instances.get`, `cloudsql.instances.connect`) |
| `roles/cloudsql.instanceUser` | Project | Authenticate via IAM database login (`cloudsql.instances.login`)                                                     |

#### AlloyDB PostgreSQL Database Roles (Add to Shared Roles Above)

| IAM Role                     | Scope   | Purpose                                                                                                                                            |
| :--------------------------- | :------ | :------------------------------------------------------------------------------------------------------------------------------------------------- |
| `roles/alloydb.client`       | Project | Read cluster/instance metadata and mint ephemeral mTLS certificates (`alloydb.clusters.get`, `alloydb.instances.get`, `alloydb.instances.connect`) |
| `roles/alloydb.databaseUser` | Project | Authenticate via IAM database login (`alloydb.users.login`)                                                                                        |

```bash
# Grant relay access scoped to a single Cloud Run relay service
for role in roles/run.invoker roles/run.viewer; do
  gcloud run services add-iam-policy-binding gcpg-relay-<VPC> \
    --project=<PROJECT_ID> \
    --region=<REGION> \
    --member=user:<DEV_EMAIL> \
    --role="$role"
done

# Grant shared project-level read/quota roles
for role in roles/compute.viewer roles/serviceusage.serviceUsageConsumer; do
  gcloud projects add-iam-policy-binding <PROJECT_ID> \
    --member=user:<DEV_EMAIL> \
    --role="$role"
done

# Grant Cloud SQL roles (for Cloud SQL targets)
for role in roles/cloudsql.client roles/cloudsql.instanceUser; do
  gcloud projects add-iam-policy-binding <PROJECT_ID> \
    --member=user:<DEV_EMAIL> \
    --role="$role"
done

# Grant AlloyDB roles (for AlloyDB targets)
for role in roles/alloydb.client roles/alloydb.databaseUser; do
  gcloud projects add-iam-policy-binding <PROJECT_ID> \
    --member=user:<DEV_EMAIL> \
    --role="$role"
done
```

---

## CLI Reference

| Command                                                                            | Description                                                                                                                                          |
| :--------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------- |
| `gcpg config add <name> --connection-uri=<uri> [...]`                              | Add a Cloud SQL or AlloyDB PostgreSQL target (`--db-name`, `--credentials-path`, `--pg-options`) to `~/.config/gcpg/config.yaml`                     |
| `gcpg config update <target> [...]`                                                | Update an existing target (friendly name or URI) in `config.yaml` (preserves YAML comments/formatting)                                               |
| `gcpg config remove <target> [--if-exists]`                                        | Remove a target (friendly name or URI) from `config.yaml` (`--if-exists` succeeds as a no-op if absent)                                              |
| `gcpg config list [--json]`                                                        | List configured targets and their deterministic proxy ports                                                                                          |
| `gcpg status [target] [--json]`                                                    | Run all 5 preflight checks (`credentials`, `database`, `relay`, `firewalls`, `iam`) with deduplicated copy-pasteable fix commands                    |
| `gcpg connect <target> [--db-name=<db>] [--pg-options=<opts>] [-- <cmd>]`          | Start an ephemeral local proxy and launch `psql` (or `<cmd>`) with isolated `PG*` env vars (`--pg-options=""` clears configured `pg_options`)        |
| `gcpg proxy <target> [--port=<port>] [--db-name=<db>] [--pg-options=<opts>]`       | Run a persistent local `127.0.0.1` proxy on a deterministic per-target port (20000-31999) for GUI clients (enforces IAM user & `pg_options` locally) |
| `gcpg relay create <target> [--vpc=<v>] [--subnet=<s>] [--image=<ref@sha256:...>]` | Idempotently provision/reconcile the Cloud Run relay, zero-role SA, and scoped dual-stack VPC egress firewalls                                       |
| `gcpg relay list [--project=<p>] [--json]`                                         | List `managed-by=gcpg` relays                                                                                                                        |
| `gcpg relay status (<target> \| --project=<p> --region=<r> --vpc=<v>) [--json]`    | Inspect relay image pin, `customAudiences`, `GCPG_ALLOWED_TARGETS`, firewalls, and shadowing rules (supports orphaned relays by VPC)                 |
| `gcpg relay destroy (<target> \| --project=<p> --region=<r> --vpc=<v>) [--force]`  | Idempotently destroy a relay (confirms unless `--force`, warns if shared) and prune/delete VPC firewalls while retaining SA                          |

> **Note on `pg_options` (e.g. `default_transaction_read_only=on`):** `pg_options`
> accepts space-separated PostgreSQL GUC `key=value` pairs (without `-c` flags)
> and injects them into the `StartupMessage` for both `gcpg connect` and
> `gcpg proxy` (pass `--pg-options=""` to clear configured options for a single
> session). Setting `default_transaction_read_only=on` is a **guardrail
> against accidental writes**, not hard access control—a user whose PostgreSQL
> role has write privileges can still run `SET default_transaction_read_only = off;`
> inside a session. For strict read-only access, enforce it with a read-only
> PostgreSQL role (`GRANT SELECT`).

---

## Development & Testing

### Build `gcpg` From Source

Supported targets: Apple Silicon macOS (`darwin/arm64`, M1+ via
`GOARM64=v8.4,crypto`) and Linux (`linux/amd64`, `linux/arm64`).

Source builds embed an unset placeholder relay image digest by default; either
stamp a digest-pinned image via `-ldflags="-X main.relayImage=<repo>@sha256:<64-hex>"`
or pass `--image=<repo>@sha256:<64-hex>` when running `gcpg relay create`.

```bash
RELAY_IMAGE="ghcr.io/ryboe/gcpg-relay@sha256:<64-hex>"

# macOS (Apple Silicon)
GOOS=darwin GOARCH=arm64 GOARM64=v8.4,crypto go build -ldflags="-X main.relayImage=${RELAY_IMAGE}" -o gcpg ./cmd/gcpg

# Linux (amd64)
# use GOAMD64=v3 for Haswell/Zen 1+ or GOAMD64=v4 for Skylake-X/Zen 4+
GOOS=linux GOARCH=amd64 GOAMD64=v2 go build -ldflags="-X main.relayImage=${RELAY_IMAGE}" -o gcpg ./cmd/gcpg

# Linux (arm64)
GOOS=linux GOARCH=arm64 go build -ldflags="-X main.relayImage=${RELAY_IMAGE}" -o gcpg ./cmd/gcpg
```

### Build Relay Image From Source

`Dockerfile` compiles `cmd/gcpg-relay` directly inside its multi-stage builder
image and copies only the static binary into `FROM scratch`. Push the image to
Artifact Registry (or GHCR) and use its immutable `@sha256:` digest with
`gcpg relay create --image`:

```bash
IMAGE_TAG="<region>-docker.pkg.dev/<project>/gcpg/gcpg-relay:v0.0.3"
docker image build --platform linux/amd64 -t "${IMAGE_TAG}" .
docker push "${IMAGE_TAG}"
DIGEST_REF="$(docker inspect --format='{{index .RepoDigests 0}}' "${IMAGE_TAG}")"
gcpg relay create <target> --image="${DIGEST_REF}"
```

### Testing, Static Analysis, and Linting

```bash
go vet ./...
go vet -tags=e2e ./...
golangci-lint run ./...
golangci-lint run --build-tags=e2e ./...

# Full offline unit, integration, and property (rapid) test suite
go test -race -count=1 ./...

# Optional live E2E test suite against a sandbox GCP project
GCPG_E2E_CLOUDSQL_URI=<project>:<region>:<instance> \
GCPG_E2E_ALLOYDB_URI=projects/<project>/locations/<region>/clusters/<cluster>/instances/<instance> \
GCPG_E2E_SUBNET=<subnet-name> \
GCPG_E2E_IMAGE=<region>-docker.pkg.dev/<project>/gcpg/gcpg-relay@sha256:<64-hex> \
  go test -tags=e2e -race -v -count=1 -run=TestLiveCloudSQLAndAlloyDBE2E .
```
