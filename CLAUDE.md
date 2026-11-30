# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A distributed image inference + semantic-search system. Images are ingested, tagged and embedded by
ML models (ONNX), stored in Postgres + pgvector, and served through a full-stack search app. It can
run locally (podman + filesystem/HTTP storage) or serverlessly (Cloudflare + GCP, R2 object storage).

## Toolchain & prerequisites

- **Rust nightly** (pinned in `rust-toolchain.toml`), edition 2024, workspace resolver 3. Many crates
  rely on nightly features (`portable_simd`, `iterator_try_collect`, etc.).
- ONNX runtime is loaded dynamically via `ort` with `load-dynamic`. Inference and the search server
  require these env vars at runtime: `ORT_DYLIB_PATH=/path/to/libonnxruntime.so` and
  `ORT_CUDA_VERSION=<cuda major>` (CUDA builds; macOS uses WebGPU instead).
- A reachable Postgres with the **pgvector** extension is required not only at runtime but **at compile
  time** — `sqlx` macros verify queries against a live DB (`DATABASE_URL`) unless offline data exists.
- ML model files are not in the repo; download per `README.md` into `models/`.

## Common commands

```sh
# Build / check the whole workspace
cargo check --workspace
cargo build --release -p embed          # build a single crate

# sqlx: queries are checked at compile time. After changing any SQL, regenerate offline data:
cargo sqlx prepare --workspace          # writes .sqlx/ — required for CI / SQLX_OFFLINE builds
cargo sqlx migrate run                  # apply migrations in migrations/

# Run the inference pipeline against a local image dir
ORT_CUDA_VERSION=13 ORT_DYLIB_PATH=/path/to/libonnxruntime.so \
  cargo run --release -p embed -- -s fs:path/to/images

# Run the search full-stack app (leptos SSR + wasm hydrate, Standalone Mode on :3000)
cargo leptos serve                      # needs cargo-leptos installed

# Run worker / Policy v3 / E2E tests (see tests/e2e/README.md)
cargo test -p user_worker
cargo test --manifest-path admin_dashboard_worker/Cargo.toml   # separate Cargo workspace
cargo test -p gateway_worker
npm run test:worker-policy              # Miniflare Policy v3 / security / geo tests
npm run test:e2e                        # Full isolated standalone + managed + 3-Worker E2E suite

# Examples (per-crate, run model inference / DB import)
cargo run --example infer_text          # siglip2
cargo run --example infer_tag           # wd_tagger
cargo run --example images2db           # db: import image records
cargo run --example translations2db     # db: import tag translations
```

CI builds with `SQLX_OFFLINE=true`, relying on committed `.sqlx/` data — keep it in sync.

## Local dev infra (podman)

```sh
podman run -d --name pgvector -p 5432:5432 -v ./pgdata:/var/lib/postgresql \
  -e POSTGRES_PASSWORD=postgres docker.io/pgvector/pgvector:pg18-trixie
# GreptimeDB receives OTLP telemetry from `embed` (OTEL_EXPORTER_OTLP_ENDPOINT)
```

## Architecture

The workspace splits into ML model wrappers, an ingestion pipeline, a search stack, and edge/gateway
pieces. Three independent ONNX models drive everything: **wd_tagger** (image → tags),
**siglip2** (CLIP text+vision, used for text→vision search), **dinov3** (vision embeddings).

### Ingestion pipeline — `embed/`
`embed/src/cli.rs` is the heart of the system: a 4-stage Tokio pipeline connected by bounded mpsc
channels:
1. `fetch_batch` — pulls a batch of un-embedded image rows from Postgres using
   `SELECT ... FOR UPDATE SKIP LOCKED`, so many worker nodes can run concurrently without coordination.
   Claiming stamps `claimed_at`. A row left in `processing` for longer than `--reclaim-after-secs`
   (default 30 min) counts as stranded by a crashed or failed worker, and any node can claim it again.
2. `convert_image` — streams image bytes from an **OpenDAL** `Operator` (storage is chosen by the
   `-s/--storage` URL scheme: `fs:`, `http(s)://`, or S3/R2 from env vars when omitted).
3. `infer` (blocking) — runs all three ONNX models, producing tags + `HalfVector` embeddings.
4. `record` — upserts results back to Postgres.

Images in flight (claimed → recorded) are capped by a [`starve-not`](https://crates.io/crates/starve-not)
`Gate`: `fetch_batch` gets a `Ticket` per claimed image, the tickets travel with the images (merged
into batches by `infer` and `record`), and `record` completes the successes and releases the rest;
a dropped ticket (failed write, panic) also returns its permits. A `Pacer` with the `DrainBounded`
policy resizes the gate every 2s from an `IdleProbe` around `infer`'s input wait: the limit doubles
while `infer` starves with the gate ≥ 90% full (each raise is checked, and taken back if
departures don't rise), and shrinks while `infer` is busy and the measured residence (in flight ÷
departures over a window of ≥ 20 departures, ≈ SIGINT drain time) exceeds
`max(--max-drain-secs, 1.5 × fastest seen)`; it never goes below two batches. There are no per-stage concurrency flags; only `--batch-size`.
`RUST_LOG=embed=debug,opendal=warn` logs each decision with the policy's diagnostics (starve-not's
`diagnostics` feature). Keep `opendal=warn` in any `RUST_LOG`: the default filter
(`embed=info,opendal=warn`) applies only when it's unset, and opendal's retries and timeouts are
otherwise invisible.

Telemetry (`embed/src/telemetry.rs`) exports traces/metrics/logs over OTLP to GreptimeDB; also samples
host + NVML GPU stats. A `phase::Tracker` travels with each image next to its `Ticket` through eight
phases (`claim → download → decode_queue → decode → infer_queue → infer → record_queue → write`),
exporting images per phase (`embed.items`) and time per phase (`embed.phase.duration`); the phases
add up to the gate's `in_flight`, so a stall shows as the phase that fills up. Each unit of work
(claim query, download, decode, `infer batch`, write with one child span per SQL statement) is its
own short trace. Pacer decisions are exported as `embed.pacer.*` gauges. The "Pipeline" group in
`assets/dashboard.json` (a Perses dashboard) charts all of these per host; its `hostname` variable
filters every panel, since many worker nodes run at once.

### Data layer — `db/`
Thin crate of `sqlx` types and bulk-upsert functions (`upsert_metas`, `upsert_translations`). Note the
large CTE-based upserts that fan a single `meta[]` array into posts/images/authors/tags and their join
tables in one statement. Postgres composite types (`image`, `meta`, `translation`) mirror the Rust
structs. Schema lives in `migrations/`.

### Search stack — `lets-embed-web/` + `search_engine/` + `search_types/`
- `search_engine/` — query engine. `LazyModel` lazily loads ONNX sessions and reaps them after an idle
  timeout (saves GPU memory in serverless). Does text→vision (siglip2) and image→vision (dinov3)
  similarity search over pgvector, with a `moka` result cache.
- `lets-embed-web/` is a **Leptos 0.8** full-stack app, split into the standard three crates:
  `app` (shared UI/components, compiles to both SSR and `hydrate`), `server` (axum SSR binary `lets-embed-web`,
  exposes Leptos `/api/*` endpoints, serves `/images` + `/videos` static dirs), `frontend`
  (wasm cdylib hydration entry). `cargo-leptos` config is in the root `Cargo.toml`
  (`[[workspace.metadata.leptos]]`), wasm uses the `wasm-release` profile.
- `search_types/` — plain shared types (Post/Image/Author/Tag/Video), `serde` behind a feature so the
  wasm frontend can avoid pulling server deps.

### Edge / access control
- `site_access/` — shared Policy v3 schema, RFC 5869 HKDF-SHA256 `SITE_SECRET` key derivation (`KeyDomain`), and signed token/assertion codecs (`GatewayAssertion` `ga3.`, `MediaCapability` `mc3.`, `AdminAssertion` `aa2.`, `GuestSessionToken`).
- `lets-embed-ui/` — shared Leptos UI component library reused across `lets-embed-web`, `user_worker/web`, and `admin_dashboard_worker/web`.
- `gateway/` — a **Pingora** reverse proxy bundled into the `lets-embed-web` container images (`:8080` → `127.0.0.1:3000`). Cloudflare-Access JWT validation (`TEAM_NAME`, `POLICY_AUD` — must be set as container/process env vars, not only in `/app/.env`) lives behind the `validate-jwt` feature (`gateway/src/jwt.rs`), and immutable caching applies strictly to content-hashed `/pkg/*` assets.
- `gateway_worker/` (`lets-embed-gateway-worker`) — public **Cloudflare Worker** (`axum`, proxy + Policy v3 enforcement only, no D1/KV). Enforces Policy v3 safety and geo-blocking (`451`) via `SitePolicyDO`, verifies revocable `v2` sessions and media capabilities (`/media/{image,video,preview}/{id}?cap=...`), mints `X-Gateway-Assertion` (`ga3.`) for Managed Mode `lets-embed-web` (and probes `{API_UPSTREAM}/health` for `/_gw/ready`), routes `/user/*` to `USER_WORKER` (retiring `/user/admin*` with `404`), and verifies Cloudflare Access on `/admin*` before forwarding signed `AdminAssertion` (`aa2.`) requests to `ADMIN_DASHBOARD_WORKER` (`props = { gallery_admin = true }`).
- `user_worker/` (`lets-embed-user-worker`) — **Cloudflare Worker** (`axum` + D1 + 3 SQLite Durable Objects: `UserAccount`, `AuthChallengeDO`, `SitePolicyDO`) owning multi-provider auth (SIWE, SIWS, OAuth2, Email OTP, Telegram, OIDC Age Assurance), revocable `v2` sessions (`__Host-ue_session`), points-based **billing v2** (PAYG + optional 5h-window plans, no auto-renew), multi-chain crypto top-ups (ETH/ERC-20 + SOL/SPL via Chainlink feeds), likes/favorites, per-user hidden/disliked items, account fusion, and `/user/api/policy`. D1 migrations live in `user_worker/migrations/` (`0001`–`0008`).
- `admin_dashboard_worker/` (`lets-embed-admin-dashboard-worker`, standalone Cargo workspace) — **Cloudflare Worker** (`axum` + Leptos CSR SPA built via `./build-web.sh`) serving `/admin` and `/admin/*` exclusively via `gateway_worker`'s `ADMIN_DASHBOARD_WORKER` service binding (`workers_dev = false`). Binds D1 (`DB`) plus `USER_ACCOUNT` and `SITE_POLICY` DOs from `lets-embed-user-worker`, and optionally calls `POST {APP_ORIGIN}/internal/validate-safety-catalog` on publish.
- **3-Worker deploy order**: deploy `user_worker` → `admin_dashboard_worker` → `gateway_worker` so Durable Objects and service bindings exist in order. All three Workers and Managed Mode `lets-embed-web` share one `SITE_SECRET` (`>= 32` bytes). Full guide in `README.md`, `user_worker/README.md`, and `gateway_worker/README.md`.

### Utilities
- `img2webp/` — converts source images to `.webp` (libvips) between object stores (used as a GCP Cloud
  Run job in the serverless path).
- `tsv/` — scripts to download models to a bucket.

## Deployment

`Dockerfile` is multi-target (`--target=`): `embed-cpu|cuda12|cuda13`, `lets-embed-web-cpu|cuda12|cuda13`,
`img2webp`. `cloudbuild.yaml` builds and pushes all of them to a GCP Artifact Registry. In serverless
production, `lets-embed-web` runs in **Managed Mode** (`DEPLOYMENT_MODE=managed`, `PUBLIC_URL`,
`POLICY_URL`, `SITE_SECRET`, `/health` readiness endpoint) behind Pingora (`TEAM_NAME` and `POLICY_AUD`
as container/process env vars) and the 3-Worker Cloudflare edge stack; the full topology is documented in `README.md`.
