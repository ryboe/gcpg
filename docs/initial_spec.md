# GCPG SPECIFICATION

## MISSION

Build `gcpg`, a single-binary CLI tool in Go (plus an accompanying minimal
static Go WebSocket relay container, `cmd/gcpg-relay`) for securely connecting
to **private-IP** Google Cloud SQL for PostgreSQL and AlloyDB for PostgreSQL
databases (both Private Services Access and Private Service Connect) on Apple
Silicon macOS (`darwin/arm64`, M1+) and Linux.

`gcpg` automates the full connection path with zero manual tunnel plumbing:

1. Auto-discovers the target database's connectivity mode (PSA or PSC), consumer
   VPC, subnet, and region from its Cloud SQL / AlloyDB Admin API (and PSC
   forwarding rules when PSC-only) using its connection URI.
2. Discovers the private (`--no-allow-unauthenticated`), zero-egress Cloud Run
   relay service (`gcpg-relay-<vpc>`) deployed in that `(VPC, region)` with
   Direct VPC Egress (`ALL_TRAFFIC`), a dedicated zero-privilege runtime service
   account, an explicit DB-endpoint allowlist (`GCPG_ALLOWED_TARGETS`), and
   egress-only VPC firewall rules narrowed to discovered DB `/32` (and `/128`)
   endpoints (`tcp:3307,5433`).
3. Authenticates over HTTPS/WebSocket (`wss://<service-host>/tunnel`) using a
   Google-signed OIDC ID token (`Authorization: Bearer <id_token>`) derived from
   ADC — either the `id_token` returned when refreshing an `authorized_user` ADC
   credential (matched against Cloud Run `customAudiences`) or an OIDC ID token
   exchanged via a service account JSON JWT assertion targeting `service.uri`.
4. Routes the official Cloud SQL / AlloyDB Go language connector
   (`WithDialFunc`, `WithIAMAuthN`) over the `coder/websocket` `net.Conn` through
   the Cloud Run relay to the database's private endpoint (Cloud SQL `:3307`,
   AlloyDB `:5433`), providing end-to-end mTLS encryption and automatic IAM
   database authentication without a redundant SSH tunnel or bastion VM.
5. Exposes the connection locally on `127.0.0.1` either by spawning a Postgres
   CLI client (`gcpg connect`, using an ephemeral port) or by binding a
   foreground listener (`gcpg proxy`, default port `5432`) for GUI clients and
   external local apps.

If any prerequisite is missing (missing credentials, disabled GCP APIs, missing
IAM permissions, missing relay service, or misconfigured firewall rules), `gcpg`
fails fast with a clear, dead-simple explanation and exact copy-pasteable
`gcloud` or `gcpg` commands pre-filled with the user's real email, project ID,
region, and resource names.

---

## VALUES

- **Very high security:** zero secrets written to disk, zero unauthenticated
  Cloud Run invocations (`allUsers` / `invokerIamDisabled` forbidden), zero
  outbound internet access from the relay container, zero IAM roles on the relay
  runtime service account, strict `GCPG_ALLOWED_TARGETS` DB-endpoint allowlist
  plus SSRF filtering on resolved destination IPs and ports (`3307`/`5433`),
  narrowed `/32` (`/128`) egress firewall rules, strict end-to-end DB mTLS,
  least-privilege IAM.
- **Minimal dependencies:** lean `go.mod`, preferring stdlib, thin `net/http` +
  `encoding/json/v2` REST clients for GCP control-plane APIs, and small
  third-party libraries.
- **Minimal configuration ("no knobs"):** sacrifice niche use cases for secure,
  opinionated defaults and automatic discovery.
- **One canonical way to do it:** every action has one unambiguous command
  syntax; no duplicate invocation styles.
- **Exhaustive testing and verification:** deterministic offline coverage of
  every protocol layer, SSRF guard, config invariant, and failure path.

---

## ARCHITECTURE & DATA PATH

### End-to-End Topology & Encryption Layers

```mermaid
flowchart LR
    subgraph Laptop["Developer Laptop (macOS / Linux)"]
        client["psql / pgcli / GUI client"]
        subgraph gcpg["gcpg single binary (in-memory only, no secrets on disk)"]
            local["Loopback TCP Listener (connect: 127.0.0.1:0 | proxy: 127.0.0.1:5432)"]
            dbconn["cloudsqlconn / alloydbconn (mTLS + Auto IAM AuthN)"]
            wsclient["coder/websocket Client (net.Conn + 30s Ping/Pong)"]
        end
    end

    subgraph GCPControl["Google Cloud Edge & Control Plane (HTTPS :443)"]
        apis["GCP REST v1/v2 APIs (oauth2/token, userinfo, SQL, AlloyDB, Compute, Cloud Run, IAM)"]
        edge["Cloud Run IAM Edge (wss://gcpg-relay-....run.app, OIDC ID token + roles/run.invoker)"]
    end

    subgraph VPC["Customer VPC (Direct VPC Egress, Zero Internet Egress)"]
        relay["gcpg-relay-vpc Cloud Run v2 (FROM scratch, zero-role SA, ALL_TRAFFIC, GCPG_ALLOWED_TARGETS only)"]
        fw_out["Egress FW (prio 100/110): Allow DB /32 & /128 TCP 3307/5433, Deny all else"]
    end

    subgraph Producer["Private DB Endpoint (PSA Peering or PSC Forwarding Rule)"]
        db["Cloud SQL :3307 | AlloyDB :5433"]
    end

    client -->|"1. Plaintext PG wire (local SSLRequest/GSSENCRequest & StartupMessage check)"| local
    local --> dbconn
    dbconn -->|"WithDialFunc"| wsclient
    gcpg -.->|"Thin net/http + json/v2 control plane (discovery, OIDC ID token, relay reconcile)"| apis
    wsclient -->|"2. WSS + Authorization: Bearer id_token"| edge
    edge -->|"IAM verified"| relay
    relay -->|"3. Opaque mTLS bytes only (no SQL or creds visible)"| fw_out
    fw_out -->|"PSA / PSC"| db
```

### Connection Lifecycle (`gcpg connect` Example: AlloyDB)

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant gcpg as gcpg CLI
    participant APIs as GCP REST APIs (oauth2 / userinfo / AlloyDB / Cloud Run)
    participant Edge as Cloud Run IAM Edge (*.run.app)
    participant Relay as gcpg-relay Container (Direct VPC Egress)
    participant AlloyDB as AlloyDB Instance (Private :5433)
    participant psql as psql (child process)

    User->>gcpg: gcpg connect my-alloydb
    Note over gcpg: Validate config.yaml (YAML 1.2), verify client executable, load ADC

    rect rgb(235, 243, 255)
        Note over gcpg,APIs: Phase 1: Discovery & OIDC ID Token (HTTPS REST)
        gcpg->>APIs: OIDC userinfo (Bearer), AlloyDB get (parallel)
        APIs-->>gcpg: IAM email, VPC/PSC + region + Private IP/DNS
        gcpg->>APIs: Cloud Run services.get for gcpg-relay-<vpc>
        APIs-->>gcpg: Cloud Run service.uri + customAudiences
        Note over gcpg: Refresh authorized_user ADC for id_token (or exchange SA JWT targeting service.uri)
    end

    rect rgb(235, 250, 238)
        Note over gcpg,psql: Phase 2: Local Listener, Authenticated WebSocket Tunnel & psql Session
        Note over gcpg: Bind 127.0.0.1:0 (ephemeral port) and strip all inherited PG* env vars
        gcpg->>psql: Spawn psql (PGHOST=127.0.0.1, PGPORT=ephemeral, PGUSER=ryan@example.com, PGDATABASE=postgres, PGSSLMODE=disable)
        psql->>gcpg: TCP connect to 127.0.0.1:ephemeral
        gcpg->>APIs: alloydbconn: generateClientCertificate (ephemeral mTLS cert, telemetry disabled)
        APIs-->>gcpg: Ephemeral client cert + server CA
        gcpg->>Edge: WSS GET /tunnel?host=<ip-or-psc-dns>&port=5433 (Authorization: Bearer id_token)
        Edge->>Edge: Verify OIDC signature, aud (service.uri or customAudiences), and roles/run.invoker
        Edge->>Relay: Forward HTTP Upgrade request
        Relay->>Relay: Validate host/port, enforce GCPG_ALLOWED_TARGETS + Dialer.Control private-IP check, TCP connect :5433
        Relay-->>gcpg: 101 Switching Protocols (bidirectional WebSocket net.Conn)
        gcpg->>AlloyDB: End-to-end mTLS handshake + scoped alloydb.login IAM exchange
        AlloyDB-->>gcpg: Authenticated Postgres session ready
        psql->>AlloyDB: SQL queries (end-to-end mTLS through Cloud Run Relay)
        AlloyDB-->>psql: Query results (end-to-end mTLS through Cloud Run Relay)
    end

    rect rgb(252, 238, 238)
        Note over User,psql: Phase 3: Clean Teardown
        User->>psql: Exit psql (Ctrl-D)
        psql-->>gcpg: Process exits (code 0)
        gcpg->>Relay: Close WebSocket (relay closes DB TCP socket)
        Note over gcpg: Close 127.0.0.1 listener, dialer, discard in-memory tokens/certs, exit with psql code
    end
```

### Transport & Protocol Requirements

- **Private connectivity (PSA & PSC auto-detected):**
  - Inspect the database instance via its Admin REST API.
  - **PSA:** when `settings.ipConfiguration.privateNetwork` (Cloud SQL) or
    `networkConfig.network` / legacy `network` (AlloyDB) is set, dial with
    `cloudsqlconn.WithDefaultDialOptions(cloudsqlconn.WithPrivateIP())` (note:
    `WithPrivateIP()` is a `DialOption`, not a `cloudsqlconn.Option`) or
    AlloyDB's default private IP mode.
  - **PSC:** when `privateNetwork` is empty and a PSC service attachment link
    (`pscServiceAttachmentLink` / `pscInstanceConfig.serviceAttachmentLink`) is
    present, query Compute `forwardingRules.list` in `(project, region)` for
    rules whose `target` matches the service attachment link to discover the
    consumer VPC, subnet, and endpoint IP (IPv4 or internal IPv6). If multiple
    consumer VPCs have forwarding rules for the same DB, fail cleanly listing
    them (or select the unique VPC that already has a `gcpg` relay). Dial
    using `cloudsqlconn.WithPSC()` / `alloydbconn.WithPSC()`. Inside
    `WithDialFunc`, when a unique consumer PSC forwarding-rule endpoint IP
    (`IPAddress` from `forwardingRules.list`) was discovered for the target in
    the selected VPC, **rewrite the DB's PSC DNS hostname** (matched from Cloud
    SQL `dnsName` / `dnsNames` or AlloyDB `pscInstanceConfig` / auto-PSC DNS
    names) **directly to that discovered endpoint IP** before opening `/tunnel`
    (Go connectors verify server identity via mTLS certs rather than DNS,
    eliminating manual-PSC `NXDOMAIN` (`502`) failures when Private DNS zones
    are absent and skipping DNS lookups in `cmd/gcpg-relay`; fall back to
    forwarding the PSC DNS name resolved by `169.254.169.254` only if multiple
    forwarding rules exist in the same VPC).
  - Resolve numeric project numbers in VPC self-links
    (`projects/<project-number>/global/networks/<vpc>`) against the target
    project's numeric ID before checking same-project ownership (do not compare
    project numbers as strings against project IDs).
  - Verify Cloud SQL `databaseVersion` starts with `POSTGRES_` and fail clearly
    on MySQL or SQL Server instances.
- **OIDC ID token authentication (Cloud Run edge IAM):**
  - `gcpg` authenticates to the Cloud Run relay using a Google-signed OIDC
    `id_token` in the `Authorization: Bearer <id_token>` HTTP header during
    WebSocket upgrade (`wss://<service-host>/tunnel`), caching the token in
    memory until shortly before `exp` (with a 60s skew buffer and singleflight /
    `sync.Mutex` deduplication so concurrent `gcpg proxy` dials share a single
    refresh instead of stampeding `oauth2.googleapis.com/token`) and never
    passing tokens in URL query strings.
  - **Human ADC (`authorized_user`):** refresh the stored `refresh_token`,
    `client_id`, and `client_secret` via `https://oauth2.googleapis.com/token`
    (`golang.org/x/oauth2`), extract `id_token` from the token response extras,
    decode its JWT payload to verify `id_token` is present,
    `email_verified == true`, `exp` is unexpired (beyond the 60s skew buffer),
    and `aud` matches one of the relay service's `customAudiences` (failing
    clearly with the exact `gcpg relay create` / `gcloud` remediation if
    missing or unmatched), and cache it in memory. _(Security note: using
    Google's shared ADC `client_id` widens the OIDC `aud` compared to a
    per-service audience; Cloud Run still enforces `roles/run.invoker` on the
    verified `email` claim, and end-to-end DB mTLS + scoped DB IAM auth
    provide a second independent boundary. Teams wanting a private `client_id`
    can use `gcloud auth application-default login --client-id-file=...`.)_
  - **Service account JSON (`service_account`):** build a self-signed RS256
    JWT assertion (`iss`/`sub` = `client_email`, `aud` =
    `https://oauth2.googleapis.com/token`, `target_audience` = Cloud Run
    `service.uri`) using stdlib `crypto/rsa` + `crypto/sha256` and exchange it
    at `https://oauth2.googleapis.com/token`
    (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`) for an OIDC
    `id_token` scoped directly to `service.uri`.
  - **Host-bound delivery & redirect blocking:** validate `service.uri`
    strictly uses `https://` with a `.run.app` hostname (and no userinfo,
    query, or fragment) before sending `id_token`. Set `CheckRedirect` on both
    the GCP control-plane HTTP client and the `coder/websocket`
    `DialOptions.HTTPClient` to fail closed on any HTTP `3xx` redirect so
    `Authorization: Bearer` tokens (`access_token` / `id_token`) are never
    forwarded off-host. Never log or print tokens, `client_secret`, or
    `Authorization` headers.
- **Cloud Run WebSocket client (`github.com/coder/websocket`):**
  - Connect inside `WithDialFunc` to
    `wss://<service-host>/tunnel?host=<url-encoded-host>&port=<3307|5433>` with
    `Authorization: Bearer <id_token>` and a dial timeout `>= 30s` (covering
    Direct VPC Egress cold starts, nested inside an outer `dialer.Dial` timeout
    `>= 45s` so the `>= 30s` WebSocket dial, `10s` relay DB TCP dial, and mTLS
    handshake never trip a premature deadline).
  - Wrap the accepted WebSocket in an in-process `net.Conn` via
    `websocket.NetConn(ctx, ws, websocket.MessageBinary)` and return it directly
    to `cloudsqlconn` / `alloydbconn`.
  - Classify HTTP upgrade errors cleanly (`401`/`403` → actionable IAM /
    `customAudiences` fix commands; `400`/`403` from relay → target validation /
    SSRF explanation; `502` → DB unreachable / egress firewall diagnostic).
  - **WebSocket Ping/Pong keepalives:** send periodic `ws.Ping(ctx)` frames
    every `30s` with a `10s` Pong deadline in a background goroutine tied to the
    connection's lifetime; if a Ping fails or times out, force-close the
    WebSocket `net.Conn` so blocked `io.Copy` pairs tear down immediately.
- **Hardened Cloud Run relay server (`cmd/gcpg-relay`):**
  - Minimal static Go HTTP/WebSocket server (`CGO_ENABLED=0`, `FROM scratch`,
    non-root `USER 65532:65532`, zero OS packages, zero shell, zero CA bundle)
    listening on `0.0.0.0:$PORT` (default `8080`).
  - `GET /healthz` returns `200 ok`.
  - `GET /tunnel` parses `host` and `port` query params:
    - Require `GCPG_ALLOWED_TARGETS` (comma-separated `<host>:<port>` entries)
      to be configured and non-empty at startup (fail closed with `500` /
      `403` if unset or empty).
    - Validate `host` strictly (non-empty, `<= 253` chars, no `/`, `@`,
      whitespace, or control characters; allow `:` only when `netip.ParseAddr`
      parses `host` as a valid IPv6 literal with empty zone and `!Is4In6()`) and
      reject any `port` other than `3307` or `5433` with `400 Bad Request`.
    - Canonicalize `host` (canonical `netip.Addr` string for IP literals;
      lowercased DNS name without trailing dot for hostnames) and verify
      `net.JoinHostPort(canonicalHost, port)` is explicitly listed in
      `GCPG_ALLOWED_TARGETS`; reject unlisted targets with `403 Forbidden`
      **before** calling `DialContext`.
    - Dial the target `net.JoinHostPort(canonicalHost, port)` **before** calling
      `websocket.Accept` (10s dial timeout, `KeepAlive: 30s`) so invalid,
      blocked, or unreachable targets return clean HTTP errors (`400`, `403`, or
      `502`) rather than an opaque WebSocket disconnect.
    - **SSRF & DNS-rebinding defense-in-depth:** configure `net.Dialer.Control`
      using `netip.ParseAddrPort` (never legacy `net.IP`) on the resolved
      socket address right before `connect(2)`: require `addr.IsValid()`,
      `addr.Zone() == ""`, and `!addr.Is4In6()`, and allow **only** private IPv4
      (`addr.IsPrivate()` — `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` —
      plus `100.64.0.0/10`) and GCP internal IPv6 ULA (`fd20::/20` excluding
      `fd20:ce::254`), explicitly denying `169.254.0.0/16` / `169.254.169.254`
      (IPv4 link-local & metadata), `fd20:ce::254` (IPv6 metadata), `fe80::/10`
      (IPv6 link-local), loopback (`127.0.0.0/8`, `::1`), unspecified
      (`0.0.0.0/8`, `::`), IPv4-mapped IPv6, zone IDs, multicast, and public IPs
      (`403 Forbidden`).
    - On successful TCP dial, call `websocket.Accept(w, r, nil)` with
      `coder/websocket`'s default strict Origin verification (never set
      `AcceptOptions.InsecureSkipVerify: true`, rejecting cross-origin browser
      upgrades to prevent CSWSH), convert to `net.Conn` via
      `websocket.NetConn(..., websocket.MessageBinary)`, and bridge
      bidirectionally with `io.Copy` + `sync.WaitGroup`: immediately close both
      sockets on any non-EOF error or when `tcp -> ws` finishes, and on clean
      `ws -> tcp` `EOF` call `tcpConn.CloseWrite()` with a brief `2s` drain
      grace before closing so final server packets flush cleanly.
    - Never read, parse, or trust caller identity/claims from incoming
      `Authorization` or `X-Serverless-Authorization` headers inside
      `cmd/gcpg-relay` (Cloud Run enforces IAM at its edge and strips JWT
      signatures to `SIGNATURE_REMOVED_BY_GOOGLE`), and never log request
      headers.
  - Enforce bounded HTTP server header timeouts (`ReadHeaderTimeout: 10s`) and
    disable request `WriteTimeout` / `IdleTimeout` interference on hijacked
    WebSocket streams so Cloud Run's `3600s` request timeout governs stream
    lifetime.
- **Go language connectors (`cloudsqlconn` & `alloydbconn`):**
  - Create and reuse a **single** `cloudsqlconn.Dialer` or `alloydbconn.Dialer`
    per `gcpg` process (`defer dialer.Close()` — never instantiate per
    connection).
  - Pass credentials backed by `gcpg`'s resolved ADC credential JSON:
    - Always propagate the target quota project to the connector dataplane too
      (matching `X-Goog-User-Project: <targetProject>` so an unrelated
      `quota_project_id` embedded in user ADC JSON never causes `403
USER_PROJECT_DENIED` on multi-project configs): use
      `cloudsqlconn.WithQuotaProject(targetProject)` for Cloud SQL, and for
      `alloydbconn` (which lacks `WithQuotaProject`) pass an in-memory ADC JSON
      copy via `WithCredentialsJSON` with `quota_project_id` set to
      `targetProject` (for `authorized_user`, or stripped/overridden when
      present). Alternatively pass explicitly separated admin + login token
      sources via `WithIAMAuthNTokenSources` / `WithIAMAuthNTokenSource`.
    - Pass alongside `WithIAMAuthN()` — **never** combine
      `cloudsqlconn.WithIAMAuthN()` with `cloudsqlconn.WithTokenSource()` (hard
      runtime error) and never send a raw `cloud-platform` token in AlloyDB's
      `MetadataExchangeRequest` (connectors must scope dataplane login tokens to
      `sqlservice.login` / `alloydb.login`).
  - **Disable built-in Cloud Monitoring telemetry** on both connectors
    (`cloudsqlconn.WithBuiltInMetrics(false)` and
    `alloydbconn.WithOptOutOfBuiltInTelemetry()`) so developer laptops do not
    block on `169.254.169.254`, require `roles/monitoring.metricWriter`, or
    stall on `dialer.Close()`.
  - Pass `WithLazyRefresh()` for **both** `gcpg connect` and `gcpg proxy`
    sessions to unify dialer initialization and avoid spawning background
    certificate-refresh goroutines that poll GCP APIs while laptops sit idle
    or asleep (connectors refresh expired certs synchronously on the next
    `Dial`).
- **Local loopback listener, `SSLRequest`, signals & resource hygiene:**
  - Both `gcpg connect` and `gcpg proxy` share one local TCP listener
    implementation bound strictly to `127.0.0.1` (never `0.0.0.0` or `::`).
    _(Threat model note: this assumes a single-user trusted host, since the
    local loopback listener delegates IAM authentication to `gcpg`.)_
  - Before calling `dialer.Dial` (with a 5s initial read deadline cleared once
    validated), read the incoming Postgres greeting on the shared local
    listener: answer up to 2 pre-startup probes (`SSLRequest`
    `0x00000008 0x04d2162f` and `GSSENCRequest` `0x00000008 0x04d21630`)
    locally with `'N'` so GUI/`libpq` clients defaulting to `sslmode=prefer`
    connect cleanly without hanging, then verify the next 8 bytes are a valid
    Postgres v3 `StartupMessage` (`length` in `[8, 10000]`,
    `code & 0xffff0000 == 0x00030000`) or `CancelRequest` (`length == 16`,
    `code == 0x04d2162e`). Close non-Postgres connections (such as cross-protocol
    browser `fetch`/`WebSocket` probes) immediately before dialing Cloud Run or
    the database, and prepend the validated 8-byte header via `io.MultiReader`
    when bridging upstream.
  - For every accepted local TCP connection, track the bidirectional `io.Copy`
    pair with a `sync.WaitGroup`: immediately close **both** connections on any
    non-EOF error or when `remote -> local` returns, while on a clean
    `local -> remote` `EOF` (such as a client sending `CancelRequest` or
    `Terminate` and calling `SHUT_WR`) avoid killing `remote` prematurely—call
    `CloseWrite()` if supported and wait up to a brief `2s` drain deadline for
    `remote -> local` before closing both (preventing truncated
    `CancelRequest` / `ErrorResponse` frames as well as half-closed FD/goroutine
    leaks).
  - `gcpg connect`: bind `127.0.0.1:0` to allocate an OS-assigned ephemeral
    port. Strip **all** inherited `PG*` environment variables from the spawned
    child process environment, then set only:
    - `PGHOST=127.0.0.1`
    - `PGPORT=<ephemeral-port>`
    - `PGUSER=<resolved-iam-db-username>`
    - `PGDATABASE=<db-name>`
    - `PGSSLMODE=disable` (local loopback hop only; upstream traffic is
      end-to-end mTLS inside the Go connector)
  - While the child process is running, use `signal.Notify` to **catch and
    discard `SIGINT` in `gcpg`** (**never** `signal.Ignore`, because POSIX
    `execve` inherits `SIG_IGN` into child processes and breaks `Ctrl-C` in
    `pg_dump`/scripts!) so `Ctrl-C` cancels queries inside `psql` without
    killing the tunnel. Forward `SIGTERM` to the child process. Reap via
    `cmd.Wait()`, close all listeners, connections, dialer, and WebSockets
    cleanly, and exit with the child's exit code (mapping signal termination to
    POSIX `128 + sig`, never `-1`).
  - `gcpg proxy`: bind `127.0.0.1:<port>` (default `5432`; `--port=0` selects an
    ephemeral port; on address-in-use error, suggest `--port=5433` or
    `--port=0`). Print `host`, `port`, `user`, `dbname`, and `sslmode=disable`,
    remain in the foreground until `SIGINT` or `SIGTERM`, then drain and close
    everything cleanly.

### Connection Resilience & Timeout Behavior

- **Dead-link detection & keepalives:**
  - `gcpg` sends WebSocket `Ping` frames every `30s` (`10s` pong deadline) and
    `gcpg-relay` sets `KeepAlive: 30s` on outbound DB TCP sockets so idle
    sessions survive intermediate ~10-minute VPC/proxy idle sweeps up to Cloud
    Run's `3600s` (60-minute) maximum request duration.
  - On Ping timeout, Wi-Fi/cell drop, or revision rollover, `gcpg` force-closes
    the WebSocket `net.Conn` and `io.Copy` pair immediately so the client sees
    EOF promptly rather than hanging.
- **Resilient local listener & automatic redial:**
  - Cloud Run enforces a hard `3600s` (60-minute) max WebSocket request timeout.
  - `gcpg`'s local `127.0.0.1` listener remains bound across individual
    WebSocket disconnects (sleeps, network switches, 60-minute cap, or Cloud Run
    revisions). Every new DB connection through `WithDialFunc` refreshes the
    in-memory OIDC `id_token` if needed and opens a fresh WebSocket tunnel;
    in `gcpg proxy` (or after `\c` in `psql`), new queries reconnect seamlessly.

---

## RELAY INFRASTRUCTURE

One Cloud Run v2 service (`gcpg-relay-<vpc>`) per **`(VPC, region)`**, managed
exclusively via `gcpg relay`. Same-project VPCs only (Shared VPC is explicitly
out of scope).

### Naming & Labels

- **Canonical name:** `gcpg-relay-<vpc>` (sanitized to lowercase RFC 1035
  `[a-z]([-a-z0-9]{0,61}[a-z0-9])?`). Because Cloud Run services are scoped to
  `(project, region)` in GCP, this name never collides across two regions of the
  same VPC or across two VPCs in the same region.
- **Deterministic length bounds (applied per resource limit):**
  - **Cloud Run service names** have a **49-character limit**. Whenever
    `gcpg-relay-<sanitized-vpc>` would exceed 49 characters, truncate
    `<sanitized-vpc>`, strip any trailing hyphens, and append
    `-<first-8-hex-chars-of-sha256(raw_vpc_name)>`.
  - **Compute resources** (network tag `gcpg-relay-<vpc>` and each firewall
    rule such as `gcpg-allow-db-egress-v6-<vpc>`) have a **63-character
    limit**. Whenever `<prefix><sanitized-vpc>` would exceed 63 characters, apply
    the same truncation + `-<8hex>` deterministic suffix.
- **Labels & service discovery:**
  - Attach `managed-by=gcpg` and `gcpg-vpc=<sanitized-vpc-label>` via top-level
    `labels` on the Cloud Run v2 `Service`.
  - `gcpg relay list` queries Cloud Run v2 `projects.locations.services.list` in
    each relevant region (using `projects.locations.list` when `--project` is
    specified, since `locations/-` is not supported by Cloud Run v2
    `services.list`), matching the `gcpg-relay-` prefix and confirming
    `labels["managed-by"] == "gcpg"`.

### Cloud Run v2 Service & Direct VPC Egress

- **Placement & Subnet Selection:**
  - Deploy the Cloud Run v2 service in the database's region.
  - **Subnet selection:** list subnets in `(project, region)` attached to the
    target VPC. Unconditionally reject `IPV6_ONLY` subnets, IPv4 subnets
    smaller than **`/26`** (prefix length `> 26`, because Direct VPC Egress
    requires an IPv4 subnet of `/26` or larger), and any subnet with
    `ipv6AccessType == EXTERNAL` (both during auto-selection and when passed
    explicitly via `--subnet=<name>`, preventing external GUA IPv6 allocation on
    relay instances and avoiding `roles/compute.publicIpAdmin` requirements).
    - For PSC targeting an internal IPv6 endpoint, additionally require
      `stackType == IPV4_IPV6` with `ipv6AccessType == INTERNAL`.
    - For PSA or IPv4 PSC, accept `IPV4_ONLY` or `IPV4_IPV6` with
      `ipv6AccessType == INTERNAL`.
    - If `--subnet=<name>` targets an ineligible subnet (wrong VPC/region,
      `IPV6_ONLY`, `< /26`, `ipv6AccessType == EXTERNAL`, or missing `INTERNAL`
      IPv6 for an IPv6 PSC endpoint), fail cleanly explaining the exact reason.
    - If 0 eligible subnets exist, fail with a clear explanation (including the
      `/26` and no-`EXTERNAL`-IPv6 requirements; `/26` guarantees 60 usable IPs
      for Direct VPC Egress's `2×` active-instance / `4×` rollout IP
      allocation); if 1 exists, select it automatically; if multiple exist,
      fail cleanly listing them and require `--subnet=<name>`.
- **Container Image & Release Distribution:**
  - Built from `cmd/gcpg-relay` in this repository (`FROM scratch`, static
    binary, `USER 65532:65532`) and published to a public `ghcr.io` repository.
  - Release CI signs every published `ghcr.io` image digest with **Cosign**
    (keyless GitHub Actions OIDC signing) and attaches **SLSA build
    provenance**, with documented verification steps so security teams can
    cryptographically verify upstream images before mirroring them internally.
  - `gcpg` embeds and pins the official
    `ghcr.io/<owner>/gcpg-relay@sha256:<digest>` release digest by default
    (pulled by Cloud Run's control plane without local Docker, Cloud Build, or
    Artifact Registry setup).
  - Support `--image=<ref>` on `gcpg relay create` so organizations using VPC
    Service Controls, Binary Authorization, or private Artifact Registry
    mirrors can specify an internal registry image. `--image` **must** include
    an immutable `@sha256:<64-lowercase-hex>` digest suffix (reject bare tags
    like `:latest` or `:v0.1.0` and untagged refs at CLI validation time).
- **Zero-Privilege Runtime Service Account:**
  - Create/reuse a single dedicated per-project runtime service account
    `gcpg-relay@<project>.iam.gserviceaccount.com` (via `iam.googleapis.com/v1`,
    `accountId: "gcpg-relay"`) with **zero IAM roles** attached.
  - Always bind `template.serviceAccount` to this dedicated SA (never omit
    `serviceAccount`, which causes Cloud Run to default to the over-privileged
    Compute Engine default SA).
- **Cloud Run v2 Service Configuration:**
  - `ingress`: `"INGRESS_TRAFFIC_ALL"`
  - `invokerIamDisabled`: `false` (enforce `roles/run.invoker` at Cloud Run's
    edge; never allow `allUsers`)
  - `customAudiences`: read `client_id` from the caller's `authorized_user` ADC
    JSON (falling back to
    `764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com`
    when running with a Service Account JSON). On reconcile, **merge**
    (union/deduplicate) that `client_id` with any existing `customAudiences` on
    the Cloud Run service rather than overwriting existing entries.
  - `template.timeout`: `"3600s"` (60-minute Cloud Run maximum)
  - `template.maxInstanceRequestConcurrency`: `50`
  - `template.scaling`: `minInstanceCount: 0`, `maxInstanceCount: 4` (caps
    steady-state Direct VPC Egress footprint at 8 IPs / 16 during rolling
    revisions so `/26+` subnets are not exhausted, while supporting up to 200
    concurrent tunnels)
  - `template.containers[0]`:
    - `image`: pinned official `ghcr.io` release digest (or validated
      digest-pinned `--image` override / preserved custom mirror digest)
    - `env`: `GCPG_ALLOWED_TARGETS=<comma-separated-sorted-endpoints>` listing
      every discovered PostgreSQL Cloud SQL (`:3307`) and AlloyDB (`:5433`)
      private IP and/or PSC DNS name + PSC forwarding-rule endpoint IP
      attached to `(project, VPC, region)` (discovered via `sqladmin`, `alloydb`,
      and Compute `forwardingRules.list`; require the target DB's Admin API and
      query the sibling DB Admin API opportunistically, treating
      `SERVICE_DISABLED` as 0 instances while failing on `403
PERMISSION_DENIED` on an enabled sibling API so existing DBs are never
      silently dropped).
    - `resources`: `limits: {cpu: "1000m", memory: "256Mi"}`, `cpuIdle: true`,
      `startupCpuBoost: true` (ample headroom for 50 concurrent WebSocket/TCP
      relay pairs)
    - `startupProbe`: HTTP `GET /healthz` (omit `livenessProbe` so Cloud Run with
      `cpuIdle: true` neither wastes CPU probing idle containers nor abruptly
      kills active 60-minute WebSocket streams on transient spikes)
  - `template.vpcAccess`:
    - `egress`: `"ALL_TRAFFIC"`
    - `networkInterfaces`: `[{network: "projects/<project>/global/networks/<vpc>", subnetwork: "projects/<project>/regions/<region>/subnetworks/<subnet>", tags: ["gcpg-relay-<vpc>"]}]`
- **Idempotent & reconciling updates (`gcpg relay create <target>`):**
  - Implement one pure desired-state planner shared across `gcpg relay create`,
    `gcpg relay remove`, `gcpg relay status`, and `gcpg status` that maps
    `(project, VPC, region)` + discovered DB endpoints → desired Cloud Run
    `Service` (`GCPG_ALLOWED_TARGETS`, `customAudiences`, mirror-preserving image
    selection, subnet) and `(project, VPC)` → desired scoped egress firewall
    rules (`IPv4 /32`, `IPv6 /128`).
  - Idempotently creates `gcpg-relay@<project>.iam.gserviceaccount.com` if
    absent, creates (`POST`) or updates (`PATCH`) the Cloud Run v2 service when
    the spec (image digest, runtime SA, `invokerIamDisabled`, `customAudiences`,
    `GCPG_ALLOWED_TARGETS`, Direct VPC Egress network/subnet/tag, timeout,
    scaling, or `ingress`) has drifted (waiting for the Long-Running
    Operation and `reconciling == false` with
    `terminalCondition.status == "TRUE"`), and reconciles the VPC egress
    firewall rules.
  - On `PATCH`, always include an explicit **`updateMask`** (updating only
    drifted top-level paths such as `customAudiences`, `labels`,
    `invokerIamDisabled`, and/or `template`, avoiding unnecessary revision
    rollouts when only `customAudiences` or `labels` changed) and pass the
    service's **`etag`** for optimistic concurrency (retrying boundedly on
    `409`/`412` conflicts so concurrent `gcpg relay create` runs never overwrite
    each other's `GCPG_ALLOWED_TARGETS` or `customAudiences`). Ensure Go zero
    targets such as `invokerIamDisabled: false` and `minInstanceCount: 0` are
    always serialized when reconciling drift (never silently dropped by
    `omitzero`).
  - **Custom mirror preservation on reconcile:** if an existing
    `gcpg-relay-<vpc>` service already runs an image outside the official
    `ghcr.io/<owner>/gcpg-relay` repository and `--image` is omitted:
    - If that existing image has a valid `@sha256:<64-lowercase-hex>` digest,
      **preserve it** untouched while reconciling the rest of the service
      (`GCPG_ALLOWED_TARGETS`, `customAudiences`, runtime SA, scaling, Direct VPC
      Egress, firewalls) and print a clear notice that the custom mirror image
      was kept (`pass --image=<new-ref> to update it`).
    - If that existing custom image lacks a `@sha256:` digest (e.g., manually
      edited to a mutable tag), fail cleanly and require passing a
      digest-pinned `--image=<ref>@sha256:...`.
    - When the existing service uses `ghcr.io/<owner>/gcpg-relay` and
      `--image` is omitted, reconcile it to `gcpg`'s current pinned release
      digest. When `--image=<ref>` is explicitly passed, reconcile to `<ref>`.

### Scoped VPC Egress Firewall Rules (Dual-Stack `/32` & `/128`, Priority `100` / `110`)

Because Cloud Run terminates inbound HTTPS at Google's IAM-authenticated edge,
**zero VPC ingress firewall rules are needed**. `gcpg relay create`
creates/reconciles (and `gcpg relay remove` updates or deletes when removing the
**last** regional `gcpg` relay for `<vpc>`) up to 4 VPC-wide egress firewall
rules scoped to the relay network tag (`gcpg-relay-<vpc>`), narrowed to the
union of discovered DB private IPv4 `/32`s and IPv6 `/128`s across all active
`gcpg` relay regions on `<vpc>`:

| Rule Name Pattern               | Direction | Priority | Action | Destination                                                                                   | Protocol / Ports |
| :------------------------------ | :-------- | :------- | :----- | :-------------------------------------------------------------------------------------------- | :--------------- |
| `gcpg-allow-db-egress-<vpc>`    | EGRESS    | 100      | ALLOW  | Discovered DB private IPv4 `/32`s + PSC IPv4 `/32`s on `<vpc>` _(only if `>= 1` IPv4 exists)_ | `tcp:3307,5433`  |
| `gcpg-deny-all-egress-<vpc>`    | EGRESS    | 110      | DENY   | Dest `0.0.0.0/0`                                                                              | `all`            |
| `gcpg-allow-db-egress-v6-<vpc>` | EGRESS    | 100      | ALLOW  | Discovered DB/PSC internal IPv6 `/128`s on `<vpc>` _(only if `>= 1` IPv6 exists)_             | `tcp:3307,5433`  |
| `gcpg-deny-all-egress-v6-<vpc>` | EGRESS    | 110      | DENY   | Dest `::/0`                                                                                   | `all`            |

**Critical GCP firewall safety rule:** never create or patch an `EGRESS`
`ALLOW` rule with empty or omitted `destinationRanges` (Compute Engine defaults
empty `destinationRanges` to `0.0.0.0/0` / `::/0`). If `<vpc>` has 0 endpoints
for an IP family (most commonly IPv6), omit/delete that `ALLOW` rule so the
matching `DENY` rule blocks all outbound traffic for that family. When adding a
new DB in an existing `(VPC, region)`, re-run `gcpg relay create <new-db>` to
reconcile `GCPG_ALLOWED_TARGETS` and the narrowed firewall `/32`s / `/128`s.

_(GCE's internal DNS resolver at `169.254.169.254` bypasses VPC egress firewall
rules. `gcpg status` inspects `compute.networks.getEffectiveFirewalls` to warn
if any higher-priority `0`–`99` VPC or hierarchical egress firewall rule shadows
the relay's rules, and checks that the DB's private IP `/32` or `/128` is
explicitly covered by the allowed egress destinations.)_

---

## AUTHENTICATION, CREDENTIALS & IAM

- **Credential precedence (applies to ALL GCP-calling commands: `connect`,
  `proxy`, `status`, `relay`):**
  1. `GOOGLE_APPLICATION_CREDENTIALS` environment variable (overrides config if
     set).
  2. Instance's `credentials_path` in `config.yaml` (tilde `~` expanded).
  3. Default ADC path: `$CLOUDSDK_CONFIG/application_default_credentials.json`
     if `CLOUDSDK_CONFIG` is set, else
     `~/.config/gcloud/application_default_credentials.json`.
- **Unified in-memory credential loader (`auth`):**
  - Read and parse the resolved ADC JSON (`authorized_user` or
    `service_account`) once into a single in-memory `Credentials` helper (with
    synchronized `id_token` caching) supplying control-plane tokens
    (`X-Goog-User-Project: <targetProject>`), OIDC `id_token` minting,
    `PrincipalEmail`, `client_id`, and Go connector configuration.
  - Reject `impersonated_service_account` ADC JSON files with a clear error
    (service account impersonation is out of scope).
- **Quota project handling:**
  - Always set `X-Goog-User-Project: <targetProject>` on control-plane REST
    requests (for `authorized_user` / when overriding an unrelated
    `quota_project_id` embedded in the user's ADC JSON) **and** mirror
    `<targetProject>` into the dataplane Go connectors (`WithQuotaProject` for
    Cloud SQL; in-memory `quota_project_id` override on `WithCredentialsJSON` for
    AlloyDB) so multi-project configs never hit `403 USER_PROJECT_DENIED` or
    blamed-wrong-project `SERVICE_DISABLED` errors.
- **Principal email & Postgres username (`PGUSER`):**
  - For human ADC (`authorized_user`), resolve the authenticated email via
    `GET https://openidconnect.googleapis.com/v1/userinfo` using an
    `Authorization: Bearer <access_token>` header (never pass an access or ID
    token in a URL query string). `PGUSER` is the full email (e.g.,
    `ryan@ryanboehning.com`).
  - For service account JSON files (via either `GOOGLE_APPLICATION_CREDENTIALS`
    or `credentials_path`), read `client_email` directly from the JSON and strip
    `.gserviceaccount.com` per Cloud SQL and AlloyDB IAM rules (e.g.,
    `sa@proj.iam`). Warn clearly if the resulting username exceeds PostgreSQL's
    63-byte identifier limit.
- **"No secrets on disk" & credential file hygiene:** `gcpg` itself must never
  write OAuth access tokens, refresh tokens, ID tokens, or ephemeral mTLS certs
  to disk, and neither `gcpg` nor `cmd/gcpg-relay` may log or print tokens,
  `client_secret`, or `Authorization` headers in stdout, stderr, errors, or
  `--json`. Reading user-managed ADC JSON files is expected; when reading a
  credential file (`GOOGLE_APPLICATION_CREDENTIALS`, `credentials_path`, or
  default ADC), inspect `file.Stat()` on the open descriptor and emit a
  non-blocking warning (and exact `chmod 600 <path>` remediation) if it is
  group- or world-accessible (`mode.Perm()&0o077 != 0`).
- **Required GCP APIs & Minimal IAM Roles:**
  - **Cloud SQL connect/status:** API `sqladmin.googleapis.com`; roles
    `roles/cloudsql.client`, `roles/cloudsql.instanceUser` (plus
    `roles/serviceusage.serviceUsageConsumer` when using `authorized_user` ADC
    with `X-Goog-User-Project`).
  - **AlloyDB connect/status:** API `alloydb.googleapis.com`; roles
    `roles/alloydb.client`, `roles/alloydb.databaseUser`,
    `roles/serviceusage.serviceUsageConsumer`.
  - **Relay connect/status:** APIs `run.googleapis.com`,
    `compute.googleapis.com`, `cloudresourcemanager.googleapis.com`; roles
    `roles/run.invoker` and `roles/run.viewer` (scoped to each specific Cloud
    Run relay service `gcpg-relay-<vpc>` rather than project-wide, isolating
    access per `(VPC, region)`), `roles/compute.viewer` (plus
    `roles/serviceusage.serviceUsageConsumer` when using user ADC with
    `X-Goog-User-Project`). Separate prod and dev databases across distinct
    VPCs so relays stay isolated.
  - **Relay create/remove (admin bootstrap roles):** APIs `run.googleapis.com`,
    `compute.googleapis.com`, `iam.googleapis.com`; roles `roles/run.admin`,
    `roles/compute.securityAdmin`, `roles/iam.serviceAccountAdmin`,
    `roles/iam.serviceAccountUser` **scoped directly on the
    `gcpg-relay@<project>.iam.gserviceaccount.com` service account resource**
    rather than granted project-wide (blocking unintended `actAs` access to
    privileged Compute/Terraform service accounts; on initial creation,
    `roles/iam.serviceAccountAdmin` allows creating `gcpg-relay` and binding
    resource-level `Service Account User`), plus `roles/cloudsql.viewer` /
    `roles/alloydb.viewer` on enabled DB APIs so `relay create` / `remove` can
    enumerate sibling DB endpoints for `GCPG_ALLOWED_TARGETS` and `/32`
    firewall reconciliation (`roles/cloudsql.client` and `roles/alloydb.client`
    alone omit `*.list` permissions).
  - **Resource-level IAM checking:** in `gcpg status`, test Cloud Run invoker
    and viewer permissions via
    `run.googleapis.com/v2/projects/{project}/locations/{region}/services/{service}:testIamPermissions`
    (checking `run.routes.invoke` and `run.services.get`) so resource-scoped and
    conditional IAM bindings on the relay service do not trigger false
    negatives.
  - **Safe copy-pasteable `gcloud` remediation:** every credential, API, or IAM
    failure prints a plain-English explanation followed by exact `gcloud`
    command(s) populated with the user's real email, project ID, region, and
    resource names (recommending resource-level bindings on each relay service
    or the `gcpg-relay` SA rather than project-wide `run.invoker` or
    `iam.serviceAccountUser`). Strip ASCII control characters and ANSI escape
    sequences and POSIX single-quote-escape every dynamic argument (including
    emails, resource IDs, file paths, and API-returned `databaseFlags`
    keys/values) before printing any copy-pasteable CLI command (`gcloud`,
    `gcpg`, or `chmod`) so malformed upstream metadata cannot inject shell
    arguments or terminal escapes. For Cloud SQL IAM flag fixes, **merge all
    existing `databaseFlags`** from `instances.get` into the sanitized `gcloud
sql instances patch` command so running it never wipes existing production
    flags; when any merged flag key or value contains a comma (e.g.,
    `shared_preload_libraries`), select an unused `gcloud` caret custom
    delimiter (such as `^:^`, `^;^`, or `^|^` not present in any key/value) and
    POSIX single-quote the `--database-flags=...` argument so commas inside
    values never split flags or corrupt config.

---

## CONFIGURATION FILE

- **Location:**
  1. Global `--config=<path>` flag if provided (`~` expanded).
  2. `$XDG_CONFIG_HOME/gcpg/config.yaml` if `XDG_CONFIG_HOME` is set (on both
     macOS and Linux).
  3. `~/.config/gcpg/config.yaml` otherwise.
- **Parsing, Validation & Editing:**
  - Before reading or parsing an existing `config.yaml`, eliminate `os.Stat`
    TOCTOU and symlink hazards on macOS/Linux:
    - Open `config.yaml` directly with `os.O_RDONLY|syscall.O_NOFOLLOW` (fail
      clearly if the file is a symlink, telling the caller to use a regular file
      or pass `--config=<real-path>`).
    - Inspect `file.Stat()` on the already-open `*os.File` descriptor and
      `os.Stat` on its parent directory: require `config.yaml` to be a regular
      file (`mode.IsRegular()`), owned by `os.Geteuid()`, and neither group- nor
      world-writable (`mode.Perm()&0o022 == 0`); require the parent directory to
      be owned by `os.Geteuid()` or `0` and not group- or world-writable unless
      the sticky bit (`os.ModeSticky`) is set. Fail fast with an exact
      remediation (`chmod 600 <path>` / `chmod 700 <dir>`) if overly permissive,
      protecting `default_postgres_client` and instance configs from local
      tampering.
    - Read the YAML payload directly from that already-validated `*os.File`
      descriptor rather than re-opening by path.
  - Use `oneyaml.dev/go` with **strict YAML 1.2 Core schema** (unquoted
    `yes`/`no`/`on`/`off` are never coerced to booleans).
  - Because `oneyaml.Parse()` does not reject duplicate keys on its own, always
    validate the full file via `Unmarshal`/`Decode` with `KnownFields()`
    enabled (rejecting unknown fields and duplicate mapping keys) **in addition
    to** lossless document parsing before executing any command.
  - Validate the entire `config.yaml` upfront: syntax, schema, valid Cloud
    SQL/AlloyDB URIs, valid friendly name slugs, no duplicate `name` values, no
    duplicate `connection_uri` values, non-empty required fields.
  - Perform all config writes atomically (temp file in the same directory with
    `0600` permissions, `fsync`, atomic rename) while preserving existing user
    comments and formatting via `oneyaml.dev/go`. Never modify `config.yaml`
    during read-only commands (`list`, `status`, `connect`, `proxy`, `relay`).
  - Store `credentials_path` as supplied (preserving `~` rather than expanding
    when saving); expand `~` at runtime when reading credentials.
- **Bundled JSON Schema:**
  - Ship a real JSON Schema file in the repository at
    `schema/config.schema.json` matching the YAML schema below. Do **not**
    auto-inject a fake/placeholder `$schema` URL comment into `config.yaml`.

### Schema (`snake_case` keys)

```yaml
default_postgres_client: psql # optional (YAML-only setting); defaults to "psql"

instances:
  - name: awesome-alloydb
    connection_uri: projects/my-project/locations/us-central1/clusters/my-cluster/instances/my-instance
    credentials_path: ~/.config/gcloud/adc_work.json # optional
    default_db_name: postgres # optional; defaults to "postgres"
  - name: awesome-cloudsql
    connection_uri: other-project:us-west1:my-sql-instance
    default_db_name: production
```

---

## TARGETS & CONNECTION URIS

- **Cloud SQL URI:** strictly 3-segment `<project>:<region>:<instance>` (where
  `<project>` is a standard GCP project ID containing neither `:` nor `/`;
  reject legacy 4-segment `domain:project:region:instance` URIs clearly).
- **AlloyDB URI:**
  `projects/<project>/locations/<region>/clusters/<cluster>/instances/<instance>`
- **Friendly Name:** `^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$` (starts with a
  lowercase letter, no trailing hyphen, contains neither `:` nor `/`), and must
  not be a YAML 1.2 reserved literal (`true`, `false`, `null`).
- **Resolution:** For commands taking `<target>` (`update`, `remove`, `connect`,
  `proxy`, `status`, `relay create|status|remove`), if `<target>` contains `:`
  or `/`, parse it as a raw Cloud SQL or AlloyDB connection URI; otherwise look
  up the friendly name in `config.yaml`.
  - When a raw URI is passed to `connect`, `proxy`, `status`, or `relay`, if it
    matches an instance in `config.yaml`, inherit that entry's
    `credentials_path` and `default_db_name` unless overridden; otherwise run
    ad-hoc using default ADC and `postgres` without requiring `config.yaml` to
    exist.

---

## CLI SPECIFICATION

All CLI flags use **`kebab-case`**. Global flags `--config=<path>` and
`--version` (prints build version/commit injected via `-ldflags`) work at the
root. Read-only inspection commands support `--json` (marshaled via
`encoding/json/v2`).

### Empty/Missing Config Behavior

- When `config.yaml` does not exist or `instances` is empty:
  - `gcpg list`, `gcpg status` (no target), and `gcpg relay list` (no
    `--project`) exit `0` with an empty table (or `[]` with `--json`), printing
    a short hint to `stderr` in human mode only (never polluting `stdout` in
    `--json` mode).
  - Commands requesting a specific friendly name `<target>` fail non-zero with a
    clear error.

### Config Management (Top-Level)

- **`gcpg add --name=<name> --connection-uri=<uri> [--db-name=<db>] [--credentials-path=<path>]`**
  - If `config.yaml` does not exist, create parent directories (`0700`) and file
    (`0600`), add the instance, and print the created file path.
  - If an instance with `--name` or `--connection-uri` already exists, fail with
    a clear error and print the equivalent `gcpg update <target> ...` command.
- **`gcpg update <target> [--name=<new-name>] [--connection-uri=<new-uri>] [--db-name=<db>] [--credentials-path=<path>]`**
  - Locates the existing entry by `<target>` (friendly name or connection URI).
    Fails clearly if not found, printing the equivalent `gcpg add ...` command.
  - Updates any provided fields; rejects renames or URI changes that collide
    with another existing entry. Passing an empty string (`--db-name=""` or
    `--credentials-path=""`) clears that optional field back to its default.
  - If all requested values already match, reports no update needed and exits
    `0`.
- **`gcpg remove <target>`**
  - Removes the matching instance (by friendly name or connection URI) from
    `config.yaml`. Fails clearly if not found.
- **`gcpg list [--json]`**
  - Prints a clean aligned table (or JSON array with `--json`) with columns:
    `NAME`, `TYPE` (`cloudsql` | `alloydb`), `PROJECT`, `REGION`, `CLUSTER` (`-`
    for Cloud SQL), `INSTANCE`, `DB`, `CREDS` (`default` or configured path).

### Preflight Health & Status

- **`gcpg status [target] [--json]`**
  - If `<target>` is omitted, checks all instances in `config.yaml`
    (concurrently with bounded parallelism). If `<target>` is given, checks only
    that target.
  - Performs a **full preflight readiness check** per target:
    1. ADC credentials valid, principal email resolvable, and OIDC `id_token`
       mintable (for `authorized_user`, verifying `id_token` is returned on
       refresh), plus a non-blocking warning (`detail` + `fix_commands`:
       `chmod 600 <path>`) if the active credential file mode allows
       group/other access (`mode.Perm()&0o077 != 0`).
    2. Database instance reachable via Admin API, `POSTGRES_*` engine, state is
       healthy (`RUNNABLE`/`READY`), private IP or consumer PSC forwarding-rule
       endpoint IP present (`forwardingRules.list`), and IAM authentication
       enabled.
    3. Cloud Run relay service (`gcpg-relay-<vpc>`) exists for `(VPC, region)`,
       `terminalCondition` is `Ready=TRUE`, `invokerIamDisabled` is `false`,
       `service.uri` is present and valid (`https://*.run.app`),
       `customAudiences` includes the caller's ADC `client_id` (when using
       `authorized_user`), surfacing all present `customAudiences` entries and
       flagging any extra/unrecognized entries beyond the expected `client_id`
       (the caller's `client_id` for `authorized_user`, or Google's shared ADC
       `client_id` when invoked with a `service_account` JSON which has no
       `client_id`) as informational audit output so stale client IDs remain
       visible, `GCPG_ALLOWED_TARGETS` includes the target DB's
       endpoint IP (and any PSC DNS names), `template.containers[0].image` is digest-pinned
       (`@sha256:...`), `template.serviceAccount` is the dedicated
       `gcpg-relay@<project>.iam.gserviceaccount.com` (never empty or the
       default Compute Engine SA), and Direct VPC Egress points to an eligible
       `/26+` subnet in `(VPC, region)` with `ipv6AccessType != EXTERNAL` (and
       `INTERNAL` IPv6 for internal IPv6 PSC targets), surfacing any
       `terminalCondition` / `conditions` IP-exhaustion message clearly.
    4. Expected scoped relay egress firewall rules exist (both deny-all rules,
       plus allow rule(s) matching discovered DB `/32` or `/128` destinations
       with no empty-`destinationRanges` allow rule), no higher-priority
       `getEffectiveFirewalls` rule shadows them, and the DB's private IP `/32`
       or `/128` is covered by the egress allow rule.
    5. Caller holds all required IAM permissions (resource-level Cloud Run
       `testIamPermissions` for `run.routes.invoke` and `run.services.get`, plus
       project-level DB/Compute checks).
  - Note clearly in output/docs that `status` checks GCP/IAM readiness and
    cannot verify in-Postgres role grants (`CREATE USER` / `GRANT`) without
    connecting.
  - Exits `0` if every checked target is ready; exits non-zero if any check
    fails. In human mode, prints a table plus copy-pasteable `gcloud` / `gcpg`
    fix commands; in `--json` mode, always writes valid structured JSON
    (including per-check failures and `fix_commands`) to `stdout` even when
    exiting non-zero.

### Connecting & Proxying

- **`gcpg connect <target> [--db-name=<db>] [-- <cmd> [args...]]`**
  - Fails clearly if no `<target>` is provided.
  - Explicit client command requires `--` (reject bare trailing positional args
    without `--` — explicitly guard against `kong`'s `passthrough` behavior and
    strip the leading literal `"--"`). Defaults to `default_postgres_client`
    from `config.yaml`, else `psql`.
  - Verifies the client executable exists (accepting either an explicit file
    path such as `/opt/homebrew/opt/libpq/bin/psql` or a binary in `$PATH`)
    **before** opening any network tunnels; fails early if missing.
  - Discovers the Cloud Run relay and DB endpoint, binds `127.0.0.1:0` (with
    `WithDialFunc` dialing the Cloud Run WebSocket + Go connector mTLS), spawns
    the client directly via `exec.CommandContext` with an explicit argument
    slice (never via `sh -c` or shell expansion) and sanitized `PG*` env vars
    with inherited stdin/stdout/stderr (catching/discarding `SIGINT` via
    `signal.Notify`, forwarding `SIGTERM`), cleans up all connections on child
    exit, and exits with the child's exit code (`128 + sig` if
    signal-terminated).
- **`gcpg proxy <target> [--db-name=<db>] [--port=<port>]`**
  - Opens the same Cloud Run WebSocket → Go connector tunnel and binds a
    foreground TCP listener strictly on `127.0.0.1:<port>` (default `5432`; `0`
    for ephemeral).
  - Intercepts Postgres `SSLRequest`/`GSSENCRequest` (`'N'`) and validates a
    Postgres `StartupMessage`/`CancelRequest` header locally before dialing
    upstream so `sslmode=prefer` GUI clients work seamlessly and non-Postgres
    probes are rejected locally.
  - Prints host, port, IAM Postgres username, database name, and
    `sslmode=disable` and runs until `SIGINT`/`SIGTERM`.

### Relay Management

- **`gcpg relay create <target> [--subnet=<name>] [--image=<ref>]`**
  - Resolves project, connectivity mode (PSA/PSC), VPC, and region from
    `<target>`.
  - Idempotently ensures the zero-role runtime SA
    (`gcpg-relay@<project>.iam.gserviceaccount.com`) exists, discovers all
    PostgreSQL DB endpoints in `(project, VPC, region)` for
    `GCPG_ALLOWED_TARGETS` and VPC DB endpoints for narrowed `/32` (`/128`)
    egress rules, creates or reconciles the Cloud Run v2 service
    (`gcpg-relay-<vpc>`, using validated digest-pinned `--image` if provided,
    preserving an existing digest-pinned custom mirror image on reconcile when
    `--image` is omitted, else `gcpg`'s pinned `ghcr.io` digest; Direct VPC
    Egress `ALL_TRAFFIC`, `customAudiences` merging the caller's ADC
    `client_id`, `GCPG_ALLOWED_TARGETS`, `timeout: 3600s`,
    `invokerIamDisabled: false`) and the scoped egress firewall rules.
  - Waits for the Cloud Run Long-Running Operation and service readiness
    (`reconciling == false` and `terminalCondition.status == "TRUE"`).
- **`gcpg relay list [--project=<project-id>] [--json]`**
  - Lists all `managed-by=gcpg` Cloud Run relay services (columns: `PROJECT`,
    `VPC`, `REGION`, `SERVICE`, `URI`, `IMAGE`, `STATUS`, `SUBNET`,
    `SERVICE_ACCOUNT`).
  - If `--project` is omitted, scans all unique `(project, region,
credentials_path)` tuples present in `config.yaml` and deduplicates relays
    by `(project, region, service)`.
- **`gcpg relay status <target> [--json]`**
  - Reports detailed status for the relay serving `<target>`'s `(VPC, region)`:
    Cloud Run service health & `terminalCondition`, `uri`, deployed `image` +
    digest-pin check & `image_up_to_date` comparison against `gcpg`'s pinned
    digest (noting clearly when a custom mirror repository is in use), subnet &
    Direct VPC Egress settings, runtime SA, `customAudiences`,
    `GCPG_ALLOWED_TARGETS`, IAM invoker check state, extra/unrecognized
    `customAudiences` audit highlights (comparing against the caller's
    `authorized_user` `client_id`, or against Google's shared ADC `client_id`
    when invoked with a `service_account` JSON), and status of the scoped
    egress firewall rules plus `getEffectiveFirewalls` shadow checks.
- **`gcpg relay remove <target> [--force]`**
  - Resolves `(project, VPC, region)` for `<target>` and checks **both**
    other entries in `config.yaml` in the same `(project, region)` (using each
    instance's own `credentials_path`) **and** live shared dependents on GCP
    (inspecting the live Cloud Run service's `GCPG_ALLOWED_TARGETS` plus
    sibling DB discovery in `(project, VPC, region)` via the shared relay
    planner so targets on teammates' laptops that are absent from local
    `config.yaml` are still caught).
  - If any other local or live target depends on the relay — **or if another
    instance's credentials/API or sibling DB Admin API cannot be queried to
    verify dependency (fail-safe)** — prints a clear warning listing the
    dependent, live `GCPG_ALLOWED_TARGETS` / sibling DB endpoints, or
    unverifiable targets and prompts for interactive confirmation (`y/N`),
    failing safely on non-interactive stdin unless `--force` is passed.
  - Deletes the Cloud Run v2 service; if other regional `gcpg` relays remain on
    `<vpc>`, reconciles the VPC egress firewall rules to prune endpoints from
    the removed region; if no other regional `gcpg` relay remains on `<vpc>`,
    deletes the VPC egress firewall rules. Leaves the shared zero-role
    `gcpg-relay@<project>.iam.gserviceaccount.com` service account intact to
    avoid GCP's 30-day SA soft-delete unique-ID collision on future `gcpg relay
create` runs.

### `--json` Output Schemas (`snake_case`, RFC 3339 UTC Timestamps)

- **`gcpg list --json`:** array of objects with fields `name`, `type`,
  `project`, `region`, `cluster` (`""` for Cloud SQL), `instance`,
  `default_db_name`, `credentials_path` (`""` when default).
- **`gcpg status --json`:** array of objects with fields `target`, `name`,
  `type`, `project`, `region`, `vpc`, `connectivity` (`psa` | `psc`), `ready`,
  and `checks` (array of `{name, ok, detail, fix_commands}`).
- **`gcpg relay list --json`:** array of objects with fields `project`, `vpc`,
  `region`, `service`, `uri`, `image`, `status`, `subnet`, `service_account`.
- **`gcpg relay status --json`:** single object with fields `project`, `vpc`,
  `region`, `service`, `uri`, `image`, `image_up_to_date`, `status`, `subnet`,
  `service_account`, `custom_audiences`, `allowed_targets`,
  `invoker_iam_enabled`, `firewalls` (array of `{name, status, detail}`), and
  `shadowing_rules` (array of strings).

---

## TOOLCHAIN, DEPENDENCIES & CODE STYLE

- **Go version:** target **Go 1.27+** (latest stable; `encoding/json/v2` is GA
  without `GOEXPERIMENT`; Apple Silicon macOS 13+ / Linux).
- **JSON:** use `encoding/json/v2` (and `encoding/json/jsontext`) exclusively.
  Note v2 semantics: exact `camelCase` tags for GCP REST JSON (case-sensitive by
  default), `omitzero` only for optional fields where omission means unset
  (never on reconcile target fields whose desired value is `false` or `0`, such
  as `invokerIamDisabled: false` or `minInstanceCount: 0`), and nil slices
  marshal as `[]`.
- **Approved direct dependencies:**
  - CLI parsing: `github.com/alecthomas/kong` (minimal deps; interspersed flags
    and `--` passthrough)
  - YAML 1.2 lossless parser/editor: `oneyaml.dev/go`
  - WebSocket client & relay server: `github.com/coder/websocket` (zero
    transitive deps)
  - DB connectors (dataplane only): `cloud.google.com/go/cloudsqlconn`,
    `cloud.google.com/go/alloydbconn`
  - OAuth2 / ADC: `golang.org/x/oauth2` (plus `golang.org/x/oauth2/google`)
  - Control-plane GCP APIs (Cloud Run v2, IAM v1, Compute v1, SQL Admin, AlloyDB
    Admin, CRM, OIDC `userinfo`): thin, typed `net/http` + `encoding/json/v2`
    REST clients implemented directly in `gcpg` (avoiding ~150+ transitive
    modules from generated GCP SDKs)
  - Property-based testing: `pgregory.net/rapid`
- **Container & build artifacts:**
  - `cmd/gcpg`: main developer CLI binary. Release builds target **Apple
    Silicon macOS only** (`GOOS=darwin GOARCH=arm64 GOARM64=v8.4,crypto` for M1
    or newer — ARMv8.4-A with LSE atomics and hardware crypto extensions) plus
    Linux (`linux/amd64`, `linux/arm64`). **Never** build or publish
    Intel/x86_64 macOS (`darwin/amd64`) or universal fat macOS binaries.
  - `cmd/gcpg-relay`: static relay server binary (`CGO_ENABLED=0`,
    `linux/amd64`) packaged in a multi-stage `Dockerfile` (`FROM scratch`,
    `USER 65532:65532`), built, signed (Cosign keyless + SLSA provenance), and
    published to public `ghcr.io` by release CI.
- **Code style:** prefer small, single-purpose functions and clean package
  boundaries (`config`, `uri`, `auth`, `gcp`, `relay`, `tunnel`, `cli`), using
  one unified `auth.Credentials` loader and one shared pure `relay` desired-state
  planner across commands; extract helpers for clarity even if used once.

---

## TESTING & VERIFICATION

All offline tests must pass cleanly under `go test -race ./...` and
`go vet ./...` without network access or live GCP credentials.

1. **Unit & Fake GCP REST API Tests (`httptest.Server`):** Serve fake REST v1/v2
   endpoints for Cloud Run v2 (`services`, `locations`, `operations`,
   `testIamPermissions`), IAM v1 (`serviceAccounts`), Compute (`Firewalls`,
   `networks.getEffectiveFirewalls`, `Subnetworks`, `ForwardingRules`), Cloud
   SQL Admin, AlloyDB Admin, CRM `testIamPermissions`, OIDC `userinfo`, and
   `oauth2.googleapis.com/token` (both `authorized_user` refresh returning
   `id_token` and service account JWT exchange returning `id_token`).
   Exhaustively test every command's happy path, PSA & PSC discovery, numeric
   project-number VPC self-links, `/26` subnet filtering and rejection of
   `ipv6AccessType == EXTERNAL` subnets (both auto-selected and via
   `--subnet`), digest-pinned `--image` validation (plus test asserting the
   embedded `ghcr.io` image ref itself is `@sha256:` pinned), reconciling
   `relay create` updates (including preserving digest-pinned custom mirror
   images when `--image` is omitted, rejecting unpinned custom images unless
   `--image` is passed, upgrading older official `ghcr.io` images, sending Cloud
   Run `PATCH` `updateMask` + `etag` conflict retries while explicitly
   serializing `invokerIamDisabled: false` / `minInstanceCount: 0` on drift
   reconcile, and merging `customAudiences` without clobbering existing
   entries, reading `client_id` from `authorized_user` ADC JSON, computing
   `GCPG_ALLOWED_TARGETS` across Cloud SQL/AlloyDB/PSC with disabled vs `403`
   sibling APIs, and reconciling narrowed `/32` + `/128` egress firewalls while
   omitting/deleting allow rules when an IP family has 0 endpoints),
   quota-project override consistency between control-plane
   `X-Goog-User-Project` and dataplane connectors (`WithQuotaProject` /
   sanitized AlloyDB `quota_project_id`), `relay remove` shared-VPC (including
   live `GCPG_ALLOWED_TARGETS` / sibling DB dependents absent from local
   `config.yaml`) + fail-safe credential warnings + multi-region firewall
   pruning + retention of the shared zero-role `gcpg-relay` SA, empty/missing
   config handling, rejection of symlinked, wrong-owner, non-regular,
   group/world-writable `config.yaml` files and non-sticky group/world-writable
   parent directories (via `O_NOFOLLOW` + `file.Stat()`), non-blocking
   permission warnings on group/world-accessible ADC / SA key files (`0o077 !=
0`), `customAudiences` extra-entry audit visibility in `status` (including
   `service_account` callers recognizing Google's shared default ADC
   `client_id`), exact `--json` schemas, sanitized/POSIX-quoted copy-pasteable
   `gcloud`/`chmod` fix commands (including merged Cloud SQL
   `databaseFlags` containing commas escaped with `^DELIM^`, spaces, quotes,
   metacharacters, and ANSI control bytes), and exact pre-filled `gcloud` fix
   commands for every missing API/IAM permission.
2. **Real In-Process End-to-End Tunnel & Relay Integration Tests:** Spin up the
   real `cmd/gcpg-relay` handler inside an `httptest.TLSServer` fronted by an
   auth middleware simulating Cloud Run's IAM gate (validating `Authorization:
Bearer <id_token>`, verifying `aud` matches either `service.uri` or
   `customAudiences`, and rejecting missing tokens, raw access tokens, and
   mismatched audiences with `401`), connected to a fake upstream TCP server.
   Verify:
   - Bidirectional data transfer through `127.0.0.1` for both `connect`
     (ephemeral port) and `proxy` (including rewriting single-rule unresolvable
     PSC DNS hosts directly to the discovered PSC endpoint IP inside
     `WithDialFunc` as well as multi-rule PSC DNS fallback), clean `SHUT_WR` /
     `CancelRequest` drain preservation without truncating upstream responses
     before teardown, plus `SSLRequest`/`GSSENCRequest` → `'N'`
     interception and immediate local rejection (without dialing Cloud Run) of
     non-Postgres HTTP/browser payloads (`GET`/`POST`/`OPTIONS`) and slowloris
     timeouts on `127.0.0.1`.
   - Relay `GCPG_ALLOWED_TARGETS` & SSRF protections: fail closed when
     `GCPG_ALLOWED_TARGETS` is unset or empty; accept allowlisted private IPv4 /
     ULA IPv6 / PSC DNS targets on `:3307` / `:5433`; reject unlisted VPC IPs on
     `3307`/`5433` (`403`); reject invalid ports or malformed `host` strings
     (`400`); reject cross-origin browser `Origin` headers on WebSocket upgrade
     (`403`); reject loopback / `169.254.169.254` / `fd20:ce::254` / IPv4-mapped
     IPv6 / zone IDs / public IPs including via `net.Dialer.Control` (`403`);
     and return `502` on unreachable upstreams.
   - WebSocket Ping/Pong dead-link detection (shortened test interval) closing
     the `net.Conn` and `io.Copy` pair immediately on lost peer.
   - Transparent recovery after WebSocket drop / simulated 60-minute close /
     expired `id_token` refresh (including `sync.Mutex`/singleflight
     deduplication so parallel concurrent `proxy` dials fire only one token
     refresh) while the local `127.0.0.1` listener stays up and serves
     subsequent connections via `WithDialFunc`.
   - Client-side OIDC `id_token` validation (`email_verified == true`,
     unexpired `exp`, matching `aud`), `service.uri` `https://*.run.app`
     enforcement, and `CheckRedirect` refusal of HTTP `3xx` redirects on
     Bearer-authenticated requests.
   - `PG*` env var sanitization against pre-populated shell `PG*` vars, direct
     `exec.CommandContext` client execution (no shell expansion),
     `signal.Notify` `SIGINT` passthrough (verifying child inherits `SIG_DFL`,
     not `SIG_IGN`), clean `SIGINT`/`SIGTERM` shutdown on `proxy`, and zero
     leaked goroutines/open connections after teardown.
3. **Property-Based Tests (`pgregory.net/rapid`):**
   - Lossless YAML 1.2 config round-trips via `oneyaml.dev/go` (comments and key
     order preserved across `add`/`update`/`remove`, plus duplicate/unknown key
     rejection via `KnownFields()`).
   - Cloud SQL (3-segment, rejecting legacy 4-segment `domain:project` URIs) and
     AlloyDB URI parsing, formatting, validation, and strict disjointness from
     friendly name slugs.
   - Deterministic relay resource naming (`<= 49` chars for Cloud Run services,
     `<= 63` chars for network tags and firewall rules, RFC 1035 validity, no
     trailing hyphen before `-<8hex>`, collision-free hashing for long VPC
     names).
   - Relay SSRF IP/CIDR classifier invariants across arbitrary `netip.Addr`
     values (including `fd20:ce::254`, IPv4-mapped IPv6, zone IDs, link-local,
     and unspecified addresses).
4. **Native Go Fuzz Tests (`Fuzz*`):**
   - Strict YAML 1.2 config parser and validator.
   - Connection URI and target resolver.
   - Relay `/tunnel` query validator, `GCPG_ALLOWED_TARGETS` matcher, and SSRF
     IP filter.
   - OIDC `id_token` JWT payload / audience parser.
   - Local Postgres startup header validator.
5. **Live GCP E2E Smoke Suite (`//go:build e2e`):** Optional integration tests
   gated behind the `e2e` build tag (skipped by default) to validate real
   Cloud Run relay lifecycle, ADC `id_token` authentication with
   `customAudiences`, Direct VPC Egress firewall enforcement, and
   AlloyDB/Cloud SQL connections against a sandbox GCP project.

---

## DO NOTS

- Do not support MySQL or SQL Server (PostgreSQL only).
- Do not support Windows or Intel/x86_64 macOS (`darwin/amd64` or universal
  fat macOS binaries) — Apple Silicon (`darwin/arm64`, M1+ /
  `GOARM64=v8.4,crypto`) and Linux only.
- Do not support Public IP database connections or Shared VPCs.
- Do not support service account impersonation.
- Do not add a `gcpg iam` subcommand.
- Do not add a `gcpg relay upgrade` subcommand (`gcpg relay create` reconciles
  idempotently instead).
- Do not shell out to `gcloud` at runtime.
- Do not deploy Compute Engine bastion VMs, SSH, OS Login, IAP tunnels, or
  SOCKS5 proxies.
- Do not allow unauthenticated Cloud Run invocations (`allUsers`,
  `--allow-unauthenticated`, or `invokerIamDisabled: true`).
- Do not attach the Compute Engine default service account to the Cloud Run
  relay, grant any IAM roles to the relay's runtime service account, accept
  mutable/unpinned container images (`--image` without `@sha256:...`),
  silently overwrite an existing custom mirror image back to `ghcr.io` when
  `--image` is omitted, attach Direct VPC Egress to a subnet with
  `ipv6AccessType == EXTERNAL`, or allow outbound internet egress from the relay
  container.
- Do not set `websocket.AcceptOptions{InsecureSkipVerify: true}`, parse or trust
  incoming `Authorization` headers inside `cmd/gcpg-relay`, or log request
  headers.
- Do not allow the relay to dial any target outside `GCPG_ALLOWED_TARGETS`, any
  port other than `3307`/`5433`, or any non-private IP (`169.254.0.0/16` /
  `169.254.169.254`, `fd20:ce::254`, `fe80::/10`, loopback, unspecified,
  IPv4-mapped IPv6, zone IDs, multicast, public IPs), and do not create
  `EGRESS` `ALLOW` firewall rules with empty `destinationRanges` or broad RFC
  1918 / ULA CIDRs.
- Do not grant `roles/run.invoker` project-wide when VPCs require isolation;
  bind invoker permissions on each specific Cloud Run relay service. Do not
  grant or recommend project-wide `roles/iam.serviceAccountUser` for relay
  administration when binding directly on the `gcpg-relay` service account
  suffices, and never interpolate unquoted/unsanitized API strings or ANSI
  control bytes into printed remediation commands.
- Do not pass OAuth2 access tokens or OIDC ID tokens in URL query strings,
  follow HTTP `3xx` redirects on Bearer-authenticated requests, log/print
  tokens or `Authorization` headers, or send Cloud Run ID tokens to any host
  other than a verified `https://*.run.app` `service.uri`.
- Do not load symlinked, wrong-owner, group/world-writable, or
  non-sticky-permissive-parent `config.yaml` files, follow `config.yaml` via
  separate `os.Stat`+`os.ReadFile` (open with `O_NOFOLLOW` and check
  `file.Stat()`), or spawn `default_postgres_client` or explicit client
  commands through a shell (`sh -c`).
- Do not store secrets, tokens, keys, or certificates on disk.
- Do not read `PGDATABASE`, `PGPORT`, or any other inherited `PG*` environment
  variables.
- Do not use `encoding/json` (v1) — use `encoding/json/v2` only.
- Do not use `stretchr/testify`.
- Do not create a TUI.
- Do not mimic the CLI interface of any other utility — keep `gcpg`'s CLI
  simple, minimal, and internally consistent.
