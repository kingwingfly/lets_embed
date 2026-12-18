# Usage

Model download
```sh
mkdir -p models/wd-eva02-large-tagger-v3/onnx
# download wd-tagger ONNX
wget -O models/wd-eva02-large-tagger-v3/onnx/model.onnx https://huggingface.co/SmilingWolf/wd-eva02-large-tagger-v3/resolve/main/model.onnx?download=true
wget -O models/wd-eva02-large-tagger-v3/selected_tags.csv https://huggingface.co/SmilingWolf/wd-eva02-large-tagger-v3/resolve/main/selected_tags.csv?download=true

mkdir -p models/siglip2-so400m-patch14-384/onnx
# download google/siglip2-so400m-patch14-384 ONNX
wget -O models/siglip2-so400m-patch14-384/onnx/text_model.onnx https://huggingface.co/onnx-community/siglip2-so400m-patch14-384-ONNX/resolve/main/onnx/text_model.onnx?download=true
wget -O models/siglip2-so400m-patch14-384/onnx/text_model.onnx_data https://huggingface.co/onnx-community/siglip2-so400m-patch14-384-ONNX/resolve/main/onnx/text_model.onnx_data?download=true
wget -O models/siglip2-so400m-patch14-384/tokenizer.json https://huggingface.co/onnx-community/siglip2-so400m-patch14-384-ONNX/resolve/main/tokenizer.json?download=true
wget -O models/siglip2-so400m-patch14-384/onnx/vision_model.onnx https://huggingface.co/onnx-community/siglip2-so400m-patch14-384-ONNX/resolve/main/onnx/vision_model.onnx?download=true

mkdir -p models/dinov3-vitb16-pretrain-lvd1689m/onnx
# download facebook/dinov3-vitb16-pretrain-lvd1689m ONNX
wget -O models/dinov3-vitb16-pretrain-lvd1689m/onnx/model.onnx https://huggingface.co/onnx-community/dinov3-vitb16-pretrain-lvd1689m-ONNX/resolve/main/onnx/model.onnx?download=true
wget -O models/dinov3-vitb16-pretrain-lvd1689m/onnx/model.onnx_data https://huggingface.co/onnx-community/dinov3-vitb16-pretrain-lvd1689m-ONNX/resolve/main/onnx/model.onnx_data?download=true
```

Try infer
```sh
# set `ORT_CUDA_VERSION` you cuda version
ORT_CUDA_VERSION=13 ORT_DYLIB_PATH=/path/to/libonnxruntime.so cargo run --example infer_text
ORT_CUDA_VERSION=13 ORT_DYLIB_PATH=/path/to/libonnxruntime.so cargo run --example infer_vision
ORT_CUDA_VERSION=13 ORT_DYLIB_PATH=/path/to/libonnxruntime.so cargo run --example infer_tag
```

# Distributed inference

Based on `wd-tagger`, `dinov3` and `siglip2`, the tags and vision embeddings are stored into db.

## Control node

```sh
# set up pgdb
mkdir -p pgdata
podman run -d --name pgvector -p 5432:5432 -v ./pgdata:/var/lib/postgresql -e POSTGRES_PASSWORD=postgres docker.io/pgvector/pgvector:pg18-trixie
# - migrate
cargo install sqlx-cli --no-default-features --features native-tls,postgres
cargo sqlx migrate run
# - import image records
cargo run --release --example images2db
# set up greptime db for telemetry
mkdir -p gtdata
podman run -d --name greptime -p 4000:4000 -v ./gtdata:/greptimedb_data docker.io/greptime/greptimedb:v1.0.2 standalone start --http-addr=0.0.0.0:4000
# (option) set up grafana, or you can use greptimedb's `127.0.0.1:4000/dashboard` directly
podman run -d --name grafana -p 3000:3000 docker.io/greptime/grafana-greptimedb:11.2.5-greptime-v2.1.7
```

## Worker node

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4000/v1/otlp \
DATABASE_URL=postgres://postgres:postgres@postgres:5432/postgres \
ORT_CUDA_VERSION=13 \
ORT_DYLIB_PATH=/path/to/libonnxruntime.so \
cargo run --release -p embed -- -s fs:path/to/images
```

## Telemetry

Visit `127.0.0.1:4000/dashboard` to see the training process.

Moreover, `greptime db` [dashboard config file](assets/dashboard.json) is provided.

# Wd-tags Translation

Add translations/alias_names to wd_tags.

```sh
# (optional) use scraper to get translations (aliases) of wd tagger selected tags
cargo run --example translate
# import translations into db (use assets/translations.json)
cargo run --example translations2db
```

# Search (full-stack app based on axum/sqlx and **leptos**)

After inferring/embedding, you can run the search server locally in **Standalone Mode** (`--mode standalone`, the default — requires zero Cloudflare configuration or secrets):

```sh
cargo binstall --locked cargo-leptos

ORT_CUDA_VERSION=13 \
ORT_DYLIB_PATH=/path/to/libonnxruntime.so \
cargo leptos serve

# browser: http://127.0.0.1:3000
```

When running the compiled `lets-embed-web` binary directly:
- **Standalone Mode** (default, `--mode standalone` or `DEPLOYMENT_MODE=standalone`): optional positional `[prefix]` directory mounts `/images` and `/videos` (guarded by Policy v3 if `--policy-file <path>` enables `safety_enabled`), `--public-url <origin>` sets canonical URLs, and `--trust-proxy` honors `X-Forwarded-Host` / `X-Forwarded-Proto` when `PUBLIC_URL` is unset.
- **Managed Mode** (`--mode managed` or `DEPLOYMENT_MODE=managed`): used behind `lets-embed-gateway-worker` in serverless production. Fails fast on startup unless `PUBLIC_URL`, `POLICY_URL`, and `SITE_SECRET` (or explicit domain overrides) are configured, verifies signed `X-Gateway-Assertion` (`ga3.`) headers, pins canonical URLs to `PUBLIC_URL`, and refuses raw `/images` & `/videos` mounts even if `[prefix]` is passed.

# Dev

```sh
mkdir -p pgdata
podman run -d --name pgvector -p 5432:5432 -v ./pgdata:/var/lib/postgresql -e POSTGRES_PASSWORD=postgres docker.io/pgvector/pgvector:pg18-trixie
# so that sqlx can compile against a live DB

# regenerate .sqlx/ offline query cache for CI and Docker builds (SQLX_OFFLINE=true)
cargo sqlx prepare --workspace
```

For local multi-worker development (Miniflare 3-Worker edge + Managed Mode origin) and headless Chromium end-to-end tests, see [`tests/e2e/README.md`](tests/e2e/README.md):

```sh
npm ci
npm run test:worker-policy   # Worker-level Policy v3 / security / geo tests
npm run dev:workers          # Local 3-Worker Miniflare edge on http://127.0.0.1:8787
npm run test:e2e             # Full isolated standalone + managed + 3-Worker E2E suite
```

# Serverless Deployment

This project can be deployed serverlessly using **Cloudflare** (3-Worker edge stack, D1, Durable Objects, R2, Cloudflare Access) + **Google Cloud Platform** (Artifact Registry, Cloud Build, Cloud Run, PostgreSQL + pgvector).

## Architecture Overview

```text
Browser / Client
  │
  ▼  https://gallery.example.com  (public; Cloudflare Access ONLY on /admin and /admin/*)
lets-embed-gateway-worker         [gateway_worker/]
  ├── /user/*              ──► lets-embed-user-worker            [user_worker/]
  │                              ├── D1 (DB: lets-embed)
  │                              └── SQLite DOs: UserAccount, AuthChallengeDO, SitePolicyDO
  ├── /admin, /admin/*     ──► lets-embed-admin-dashboard-worker [admin_dashboard_worker/]
  │                              (via service binding with gallery_admin = true;
  │                               binds D1 + USER_ACCOUNT & SITE_POLICY DOs)
  ├── /user/admin*         ──► 404 Not Found (retired)
  ├── /media/{image,video,preview}/{id}?cap=...
  │                        ──► R2 / Private Media Origins (IMAGE_UPSTREAM, VIDEO_UPSTREAM)
  │                              (protected by Cloudflare Access Service Token)
  └── /, /api/*, SSR       ──► Cloud Run: lets-embed-web (Managed Mode)
                                 ├── Pingora gateway sidecar (:8080, verifies Access JWT)
                                 ├── lets-embed-web (:3000, verifies X-Gateway-Assertion)
                                 └── PostgreSQL + pgvector
```

Batch / ingestion components:
- `img2webp` ([`img2webp/README.md`](img2webp/README.md)) — converts uploaded source images in R2 to `.webp` (e.g., via Cloud Run Jobs + Cloudflare Queues).
- `./tsv` — Storage Transfer Service manifests for downloading ONNX model files to a bucket.
- `embed` ([`embed/README.md`](embed/README.md)) — runs `wd_tagger`, `siglip2`, and `dinov3` against R2/S3 and writes tags, safety metadata, and `HalfVector` embeddings to PostgreSQL.

## Prerequisites

Install the toolchain and CLI tools required by `user_worker/build-web.sh`, `admin_dashboard_worker/build-web.sh`, `cloudflare.config.ts`, `wrangler.config.ts`, and migrations:

```sh
# Rust nightly is pinned in rust-toolchain.toml; add the wasm32 target
rustup target add wasm32-unknown-unknown

# wasm-bindgen-cli MUST match the pinned wasm-bindgen version in Cargo.lock (0.2.130)
cargo install --locked wasm-bindgen-cli --version 0.2.130

# Cloudflare Workers Rust builder (also auto-installed by each worker's `build.command`)
cargo install "worker-build@^0.9"

# Database migrations & local Leptos builds
cargo install sqlx-cli --no-default-features --features native-tls,postgres
cargo binstall --locked cargo-leptos

# Node.js / Cloudflare CLI (`cf` + Wrangler bundler delegate, from repository root)
npm ci
```

## Step 1: PostgreSQL + pgvector & Policy v3 Migrations

1. Provision PostgreSQL with the `pgvector` extension (VM or managed Postgres), set credentials, configure `pg_hba.conf` to permit connections from your Cloud Run / VPC CIDR, and open the VPC firewall for Cloud Run.
2. Apply all migrations in `migrations/` (including Policy v3 `facts_rev` triggers and WD-Tagger v3 coverage tracking):

   ```sh
   DATABASE_URL="postgres://<user>:<password>@<host>:5432/<db>" cargo sqlx migrate run
   ```

3. Prepare media and embeddings:
   - Convert source images to `.webp` in R2 using `img2webp` (Cloud Run Job or VM; see [`img2webp/README.md`](img2webp/README.md)).
   - Load ONNX models into a bucket using the manifests in `./tsv` and mount them as needed.
   - Run `embed` on a GPU or CPU host/job to populate tags and embeddings (see [`embed/README.md`](embed/README.md)).
4. **Upgrading an existing deployment to Policy v3**: backfill WD-Tagger v3 category-9 rating tags (`general`, `sensitive`, `questionable`, `explicit`) and safety tag coverage on already-`completed` images without recomputing CLIP or DINOv3 embeddings:

   ```sh
   DATABASE_URL="postgres://<user>:<password>@<host>:5432/<db>" \
   ORT_DYLIB_PATH=/path/to/libonnxruntime.so \
   cargo run --release -p embed -- --retag-safety
   ```

   (Or invoke the `embed` container image with `--retag-safety` and your `R2_ENDPOINT`, `R2_BUCKET`, `R2_KEY_ID`, `R2_SECRET_KEY`, and optional `R2_REGION` environment variables.)

## Step 2: Build Images & Deploy `lets-embed-web` (Managed Mode on Cloud Run)

1. Create a Docker Artifact Registry repository and build/push all 7 targets (`embed:{cpu,cuda12,cuda13}`, `lets-embed-web:{cpu,cuda12,cuda13}`, `img2webp:latest`) with [`cloudbuild.yaml`](cloudbuild.yaml):

   ```sh
   gcloud artifacts repositories create images \
     --repository-format=docker --location=us-central1

   gcloud builds submit --config=cloudbuild.yaml \
     --substitutions=_REPO="us-central1-docker.pkg.dev/<PROJECT_ID>/images" .
   ```

   For CPU-only builds (`embed:cpu`, `lets-embed-web:cpu`, and `img2webp:latest`, skipping all CUDA images), use [`cloudbuild-cpu.yaml`](cloudbuild-cpu.yaml):

   ```sh
   gcloud builds submit --config=cloudbuild-cpu.yaml \
     --substitutions=_REPO="us-central1-docker.pkg.dev/<PROJECT_ID>/images" .
   ```

   To build only a single target (for example, `lets-embed-web-cpu`) without building the CUDA and utility images:

   ```sh
   docker build --target=lets-embed-web-cpu \
     -t "us-central1-docker.pkg.dev/<PROJECT_ID>/images/lets-embed-web:cpu" .
   docker push "us-central1-docker.pkg.dev/<PROJECT_ID>/images/lets-embed-web:cpu"
   ```

2. Deploy `lets-embed-web:cpu` (or `:cuda12` / `:cuda13`) as a Cloud Run service listening on container port **`8080`**.
   - Inside the container, `start.sh` launches `lets-embed-web "$@"` on `127.0.0.1:3000`, polls `GET http://127.0.0.1:3000/health` for up to 60 seconds, and then starts the bundled Pingora `gateway` sidecar on `0.0.0.0:8080` (verifying `Cf-Access-Jwt-Assertion` and setting immutable `Cache-Control` headers strictly on content-hashed `/pkg/*` assets; see [`gateway/README.md`](gateway/README.md)).
   - Configure the following environment variables. Cloud Run secret files mounted at `/app/.env` are loaded only by `lets-embed-web` (via `dotenvy`, with process env vars taking precedence); **they are NOT read by the sibling Pingora `gateway` process**. Therefore `TEAM_NAME` and `POLICY_AUD` **MUST** be configured as container/process environment variables (not only in `/app/.env`), or Pingora will fail to start:

   | Variable | Required | Purpose |
   | :--- | :--- | :--- |
   | `DATABASE_URL` | Yes | PostgreSQL connection URL |
   | `DEPLOYMENT_MODE` | Yes | Must be `managed` on Cloud Run behind `gateway_worker` |
   | `PUBLIC_URL` | Yes | Canonical public gallery origin (e.g. `https://gallery.example.com`) used for canonical/OG tags, `robots.txt`, and `sitemap.xml` |
   | `POLICY_URL` | Yes | `https://` URL of the authoritative Policy v3 endpoint (e.g. `https://gallery.example.com/user/api/policy`) |
   | `SITE_SECRET` | Yes* | Shared master secret (`>= 32` bytes) deriving `GatewayAssertion`, `MediaCap`, and `InternalApi` keys via HKDF-SHA256 |
   | `GATEWAY_ASSERTION_SECRET`, `MEDIA_CAP_SECRET`, `INTERNAL_API_SECRET` | Optional* | Explicit per-domain overrides (take precedence over `SITE_SECRET`; if `SITE_SECRET` is omitted, all three are required) |
   | `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET` | Optional | Cloudflare Access service token sent when fetching `POLICY_URL`, if `POLICY_URL` is behind Access |
   | `TEAM_NAME` | Yes (Pingora process env) | **Must be a container/process env var (not only `/app/.env`).** Cloudflare Zero Trust team name for `gateway` JWT cert lookup (`https://<TEAM_NAME>.cloudflareaccess.com/cdn-cgi/access/certs`) |
   | `POLICY_AUD` | Yes (Pingora process env) | **Must be a container/process env var (not only `/app/.env`).** Cloudflare Access Application AUD tag protecting the private Cloud Run API origin hostname |

   Pass model paths or idle timeout as container args if your mounted ONNX paths differ from the defaults (`--clip-text-model`, `--tokenizer`, `--dinov3-model`, `--idle-timeout`).

3. **Health & Readiness Probe (`/health`)**:
   - `lets-embed-web` exposes `GET /health` returning `200 OK` (`"ok"`, `Cache-Control: private, no-store`) without requiring `X-Gateway-Assertion`. (Moved from `/healthz` because Google Front End / Cloud Run reserves `/healthz`.)
   - `lets-embed-gateway-worker` probes `{API_UPSTREAM}/health` (sending its Cloudflare Access service token headers and a BIC-safe `User-Agent`) to power cold-start wakeups and `/_gw/ready` polling.
   - For Cloud Run's startup probe on container port `8080`, use a **TCP probe on port `8080`** (Pingora enforces `Cf-Access-Jwt-Assertion` on `:8080` and `start.sh` only binds `:8080` after `127.0.0.1:3000/health` returns `200`, or after its 60s timeout). If running `lets-embed-web` directly without the Pingora sidecar, point HTTP startup/readiness probes at `/health`.

4. Map a private custom domain (e.g. `api.example.com`) to the Cloud Run service via Cloud Run domain mappings and protect it with a Cloudflare Access Service Auth policy (Step 4).

## Step 3: Cloudflare D1 Setup & Migrations

1. Create the D1 database and set its `id` in [`cloudflare.config.ts`](cloudflare.config.ts) (`D1_DATABASE`, bound as `DB` on both `--mode user` and `--mode admin`):

   ```sh
   npx cf d1 create --name lets-embed
   ```

2. Apply all SQL migrations in `user_worker/migrations/` in sorted lexical order:
   - `0001_users.sql` — legacy `users`, `payments`, `likes`
   - `0002_site_settings.sql` — versioned `site_settings`
   - `0003_identities_safety.sql` — `users_v2`, `user_identities`, `provider_secrets`, `content_reports`, and idempotent backfill from `users`
   - `0004_policy_v3.sql` — `pref_version`, Safe Mode removal, `admin_assertion_nonces`, two-phase `activation_status`
   - `0005_versioned_provider_secrets.sql` — revision-scoped AES-256-GCM `provider_secret_versions`
   - `0006_account_merges.sql` — `users_v2.merged_into` tombstone and `account_merges` audit ledger
   - `0007_user_hidden_items.sql` — per-user hidden / disliked (blurred) items (`user_hidden_items`)
   - `0008_pending_unlink_revocations.sql` — durable D1 outbox for retryable DO session revocations after identity unlink (`pending_unlink_revocations`)

   On a **fresh** database, apply every SQL migration in `user_worker/migrations/` in sorted order (pass your D1 database UUID; covers `0010+` and stops immediately on any SQL error):

   ```sh
   npx cf d1 migrations apply <DATABASE_ID> --dir user_worker/migrations
   ```

   > **Upgrading an existing database** (not yet tracked in `d1_migrations`): apply only migration files newer than your last applied file — SQLite `ALTER TABLE ... ADD COLUMN` statements (such as in `0004_policy_v3.sql` and `0006_account_merges.sql`) cannot be re-executed on a database that already has those columns:
   >
   > ```sh
   > npx cf d1 query <DATABASE_ID> --sql "$(cat user_worker/migrations/<file>.sql)"
   > ```

3. Verify D1 connectivity and the current settings revision:

   ```sh
   npx cf d1 query <DATABASE_ID> \
     --sql 'SELECT MAX(revision) AS revision FROM site_settings'
   ```

## Step 4: Shared `SITE_SECRET`, Worker Config & Cloudflare Access

### 1. Shared Master `SITE_SECRET` (HKDF-SHA256)

Generate **one** high-entropy master secret (`>= 32` bytes) and configure the **exact same value** across all three Workers **and** the Cloud Run `lets-embed-web` service:

```sh
openssl rand -base64 48

npx cf workers secrets update SITE_SECRET -m user --type secret_text
npx cf workers secrets update SITE_SECRET -m admin --type secret_text
npx cf workers secrets update SITE_SECRET -m gateway --type secret_text
```

`site_access::kdf` derives cryptographically isolated 256-bit keys via RFC 5869 HKDF-SHA256 for `Session`, `MediaCap`, `GatewayAssertion`, `InternalApi`, `AdminAssertion`, `ProviderSecrets`, and `GuestSession`.

- Optional per-domain overrides (take precedence over `SITE_SECRET`): `SESSION_SECRET` / `SESSION_V2_SECRET`, `MEDIA_CAP_SECRET`, `GATEWAY_ASSERTION_SECRET`, `INTERNAL_API_SECRET`, `GUEST_SESSION_SECRET`, `ADMIN_ASSERTION_SECRET`, `PROVIDER_SECRETS_KEY`, `PROVIDER_SECRETS_KEY_PREV` (or `SITE_SECRET_PREV`), and legacy `JWT_SECRET` (cutover only).
  - **Single active key vs. dual-key rotation:** all signing/auth per-domain overrides (`Session`, `MediaCap`, `GatewayAssertion`, `InternalApi`, `GuestSession`, `AdminAssertion`) use a **single active key** and require coordinated cutover across services. Zero-downtime dual-key rotation applies **only** to AES-256-GCM encrypted provider secrets via `PROVIDER_SECRETS_KEY_PREV` (or `SITE_SECRET_PREV`) + `POST /admin/api/secrets/rotate`.
  - **Session override precedence:** `gateway_worker` prefers `SESSION_V2_SECRET` over `SESSION_SECRET`, whereas `user_worker` prefers `SESSION_SECRET` over `SESSION_V2_SECRET`. Prefer relying on shared `SITE_SECRET` alone; if you override session signing, set only one name consistently or set both `SESSION_SECRET` and `SESSION_V2_SECRET` to the exact same value on both Workers.
- **Security invariant:** never bind `PROVIDER_SECRETS_KEY`, `PROVIDER_SECRETS_KEY_PREV`, `SITE_SECRET_PREV`, or legacy `SETTINGS_ENCRYPTION_KEY*` to `lets-embed-gateway-worker` — encrypted provider secrets stay isolated to `lets-embed-user-worker` and `lets-embed-admin-dashboard-worker`.

### 2. Worker Environment Variable Configuration

Update `bindings.text(...)` values in [`cloudflare.config.ts`](cloudflare.config.ts) for your domain and RPC endpoints:
- `--mode user` (`userWorker`): `SIWE_DOMAIN`, `PUBLIC_URL`, `DEPLOYMENT_ID`, `RPC_URL`, `CHAIN_ID`, `SOL_RPC_URL`.
- `--mode admin` (`adminDashboardWorker`): `SIWE_DOMAIN`, `PUBLIC_URL`, `DEPLOYMENT_ID`, optional `ADMIN_DOMAIN` (split-host CSRF origin), and optional `APP_ORIGIN` (origin URL or service binding for publish-time catalog validation via `POST {APP_ORIGIN}/internal/validate-safety-catalog`).
- `--mode gateway` (`gatewayWorker`): `API_UPSTREAM`, `IMAGE_UPSTREAM`, `VIDEO_UPSTREAM`, `CF_ACCESS_AUD`, and optional `ADMIN_ALLOWED_EMAILS` (comma-separated, case-insensitive allowlist; when non-empty, only listed emails can access `/admin*` or receive `LiveAdmin` privileges).

### 3. Cloudflare Access Policies & Service Tokens

1. **Private upstreams (`API_UPSTREAM`, `IMAGE_UPSTREAM`, `VIDEO_UPSTREAM`)**:
   - Protect each private origin hostname (e.g. `api.example.com`, `image.example.com`, `video.example.com`) with a Cloudflare Access **Service Auth** policy using a Service Token.
   - Store the Service Token credentials as Worker secrets on `lets-embed-gateway-worker` (and on `lets-embed-admin-dashboard-worker` if `APP_ORIGIN` sits behind Access):

     ```sh
     npx cf workers secrets update CF_ACCESS_CLIENT_ID -m gateway --type secret_text
     npx cf workers secrets update CF_ACCESS_CLIENT_SECRET -m gateway --type secret_text
     # Optional: if admin_dashboard_worker uses APP_ORIGIN behind Access
     npx cf workers secrets update CF_ACCESS_CLIENT_ID -m admin --type secret_text
     npx cf workers secrets update CF_ACCESS_CLIENT_SECRET -m admin --type secret_text
     ```

   - Put the API origin Access application's AUD tag in `POLICY_AUD` (and your Zero Trust team name in `TEAM_NAME`) on Cloud Run for the Pingora sidecar.
2. **Public gallery & `/admin` protection**:
   - Attach your public gallery hostname (e.g. `gallery.example.com`) to `lets-embed-gateway-worker` via a Cloudflare Custom Domain or Zone Route (`workersDev: false`). Leave public gallery routes **unprotected** by Cloudflare Access.
   - Create an **interactive administrator Cloudflare Access application** scoped **strictly** to `/admin` and `/admin/*` on your gallery hostname (or dedicated `ADMIN_DOMAIN`). Put its AUD tag in `CF_ACCESS_AUD` (and staff emails in `ADMIN_ALLOWED_EMAILS`) under `gatewayWorker` in [`cloudflare.config.ts`](cloudflare.config.ts).
   - Do **not** configure Access on `/user/admin` — `/user/admin` and `/user/admin/*` are retired and unconditionally return `404 Not Found`.

## Step 5: Deploy the 3-Worker Stack (Required Order)

Always deploy in this order so Durable Objects and service bindings exist before dependents reference them:

1. **`user_worker`** (`lets-embed-user-worker` — hosts `UserAccount`, `AuthChallengeDO`, `SitePolicyDO`)
2. **`admin_dashboard_worker`** (`lets-embed-admin-dashboard-worker` — binds `USER_ACCOUNT` + `SITE_POLICY` DOs)
3. **`gateway_worker`** (`lets-embed-gateway-worker` — binds `USER_WORKER`, `ADMIN_DASHBOARD_WORKER`, and DOs)

From the repository root (each Worker's `build.command` in [`wrangler.config.ts`](wrangler.config.ts) automatically runs `./build-web.sh` where present and `worker-build --profile wasm-release`):

```sh
npm ci
npm run deploy:user
npm run deploy:admin
npm run deploy:gateway
```

(Direct CLI equivalents: `npx cf deploy -m user`, `npx cf deploy -m admin`, `npx cf deploy -m gateway`; run `npm run build:user` / `build:admin` / `build:gateway` to build locally into `.cloudflare/output/v1/`.)

You can also run `(cd user_worker && ./build-web.sh)` and `(cd admin_dashboard_worker && ./build-web.sh)` independently to verify the Leptos CSR SPA builds into `assets/pkg/`.

> **Upgrading from legacy `user-worker` / `gateway-worker` script names:** see the Durable Object transfer migration note in [`user_worker/README.md`](user_worker/README.md#setup--deployment-policy-v3--3-worker-stack).

## Step 6: First-Time Admin Dashboard Bootstrap (`/admin`)

1. Open `https://<your-gallery-domain>/admin` and authenticate through Cloudflare Access.
2. Configure the dashboard tabs for your site:
   - **Content Safety** — Policy v3 rating/tag rules, blurred previews, and switchers
   - **Auth Providers** — Ethereum/Solana wallets, OAuth2 (Google/GitHub/X/Discord), Email OTP, Telegram, OIDC Age Assurance
   - **Access & Pricing** — wallet-required vs. public browsing, daily free allowances, point prices, subscription plans, and Ethereum/Solana receiving addresses (fresh deployments start with deposits closed)
   - **Geo-Blocking** and **Age & Legal** — country blocks (`451`) and legal documents (`/terms`, `/privacy`, `/dmca`, `/content-policy`)
3. Publish **revision #1** right away to activate Policy v3 rules in `SitePolicyDO`. Note that a fresh install bootstraps at revision **`0`** with `safety_enabled = false` (it does **not** fail closed with `503` before revision #1; `503` occurs only when `SitePolicyDO` is unreachable, corrupted, or holds a legacy non-v3 policy), so publish revision #1 before opening public traffic.
4. Use **View gallery** (`/admin/browse`, which issues a 15-minute billing-waived browse pass that never bypasses content safety) and verify both a normal user account and a signed-out private browser session.

### Further Reading

- [`user_worker/README.md`](user_worker/README.md) — Identity, billing v2, payment rails, and D1/DO operations
- [`gateway_worker/README.md`](gateway_worker/README.md) — Edge Policy v3 enforcement pipeline, bindings, and Access setup
- [`gateway/README.md`](gateway/README.md) — Pingora origin sidecar (`TEAM_NAME`, `POLICY_AUD`, `/pkg/*` caching)
- [`img2webp/README.md`](img2webp/README.md) — Incremental R2-to-WebP conversion via Cloudflare Queues
- [`tests/e2e/README.md`](tests/e2e/README.md) — Local 3-Worker Miniflare dev & headless Chromium E2E harness
