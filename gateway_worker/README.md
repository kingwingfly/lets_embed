# Gallery gateway (`lets-embed-gateway-worker`)

The edge gateway enforces Policy v3 content safety, authoritative geo-blocking, Cloudflare Access staff routing with request-bound `AdminAssertion` v2, HKDF `SITE_SECRET` key derivation, revocable `v2` sessions, capability-based media redemption with authoritative `facts_rev` verification, locked server-side blurred previews, guest click-to-reveal cookies (`__Host-le_guest_sid`), and search/view metering in front of `lets-embed-web`, `lets-embed-user-worker`, `lets-embed-admin-dashboard-worker`, and private media origins.

## Enforcement Pipeline

1. **Canonical path check**: Rejects traversal-bearing or non-canonical request paths (`400 Bad Request`).
2. **`/admin` & `/admin/*` (geo-exempt, `SITE_POLICY`-outage-exempt)**:
   - Verified via live Cloudflare Access (`CF_ACCESS_AUD` + identity email, checked against optional `ADMIN_ALLOWED_EMAILS`).
   - Lazily resolves `KeyDomain::AdminAssertion` (`ADMIN_ASSERTION_SECRET` override or `SITE_SECRET` HKDF) ONLY on the `/admin*` branch so rolling out an override key never breaks gallery traffic.
   - Signs request-bound `AdminAssertionClaims` v2 (`aa2.`, binding `m`, `p`, `bh = sha256_hex(body)`, random 128-bit `jti`, `email`, `aud`, `exp`) in `X-Gallery-Admin-Assertion` and forwards to `ADMIN_DASHBOARD_WORKER` (`props = { gallery_admin = true }`) with `Cache-Control: private, no-store`.
   - `GET /admin/browse` issues the 15-minute `__Host-ue_admin_view` browsing pass (strictly limited to billing & guest-wall waiver — NEVER grants `LiveAdmin` bypass or Switcher unlocks) and redirects to `/`.
3. **Authoritative Policy v3 & geo-block (`SitePolicyDO`)**:
   - Loads `{ policy, digest }` from singleton `SITE_POLICY` DO (`"global"`, `GET /policy`) and strictly decodes with `site_access::decode_active_policy_v3` + digest verification (failing closed with `503` on outage, unsupported schema, legacy `"rules"`, malformed policy, or digest mismatch). Note that a fresh install bootstraps at revision `0` with `safety_enabled = false`.
   - Evaluates `policy.geo.is_blocked(request.cf().country())` (never trusting incoming `CF-IPCountry`). Blocked visitors receive `451 Unavailable For Legal Reasons`.
   - Both the `SitePolicyDO` `503` check and Step 0 geo `451` check execute **before** step 4 (`/user/admin*` `404` and `/user/*` forwarding).
4. **`/user/admin*` retired (`404`) & `/user/*` routing**:
   - After step 3's policy (`503`) and geo (`451`) checks pass, `/user/admin` and `/user/admin/*` return `404 Not Found`. All other `/user/*` routes forward to `USER_WORKER` with all privileged headers and untrusted client `cf-ipcountry` stripped, injecting trusted `cf-ipcountry` from Cloudflare runtime `request.cf().country()` when present.
5. **Raw `/images/*`, `/videos/*`, and `/internal/*` blocked (`404`)**:
   - Media bytes are only served via signed Policy v3 capability URLs at `/media/{image,video,preview}/{id}?cap=...`.
   - Strictly verifies `MediaCapability` v3 (`mc3.`, rejecting all v1/v2 tokens!), `(kind, asset_id)`, expiry, and `min_enforce_rev <= cap.policy_rev <= active_rev` BEFORE billing, cache delivery, or upstream fetch on `GET`, `HEAD`, and `Range` requests.
   - Resolves live `ActorBinding` (`User` > live staff `LiveAdmin` > signed `__Host-le_guest_sid` `GuestSession` > `Anon`) and evaluates `site_access::compute_policy_access` using live `SessionContext`, live verified staff email (NEVER browse cookie), and runtime `cf.country`.
   - When `policy.safety_enabled == true`, queries `{API_UPSTREAM}/internal/facts-rev/{image|video}/{id}` (authenticated with `X-Internal-Api-Secret` + `X-Gateway-Assertion` v3 + optional `CF-Access-Client-*` service token headers; client-supplied `X-Internal-Api-Secret` is always stripped on forwarded traffic) to enforce `cap.facts_rev == current_facts_rev` (failing closed `503` on origin error or rejected internal auth, `403` on 404/mismatch — including for previously public `Anon` caps!).
   - Authorizes via `site_access::authorize_media_capability_v3` (`granted = live_direct_grants ∪ (cap.revealed_refs ∩ live_click_eligible)`) BEFORE any billing or preview-budget check (denied requests incur zero charge).
   - `Preview` rejects `HEAD` (`405`), checks `POST /preview-budget` (`preview:{id}`), requires `policy.fixed_blur_enabled == true` (fails closed `403` when disabled), strips `Range`/`If-Range`, attaches hardcoded Worker `cf.image` parameters (`blur: 80, width: 360, quality: 30, format: "webp"`), and fails closed with `502` if Cloudflare Images transform confirmation (`cf-resized: internal=ok...`) is missing or failed — NEVER serving clear original bytes.
   - `Image`/`Video` settle against canonical `MediaBillingKey` (`media:image:{id}` / `media:video:{id}`, with canonical `media_path` for `free_media_folders` scope checks): `HEAD` performs a non-mutating check (`can-charge` for signed-in users, `guest` with `head: true` for guests), while `GET` uses two-phase holds (`reserve` / `reserve-guest` before the upstream fetch, then `commit` / `commit-guest` on `200`/`206`/`304` or `release` / `release-guest` on upstream failure so failed fetches never burn points or quota; metered `POST /api/search_*` routes follow the same `reserve`/`commit`/`release` flow). Per-account `allow_paid_media` defaults to `false` in `UserAccount` DO, so PAYG point charges for `Image`/`Video` views require explicit opt-in (refused with `402` once free/plan allowances are exhausted).
   - Upstream media fetches use `redirect: "manual"` (rejecting any `3xx` with `502`), `cf.cacheTtl = 0`, and `Cache-Control: private, no-store`.
6. **Gallery / web forwarding (`API_UPSTREAM`) & `POST /api/safety/reveal`**:
   - Strips all `site_access::is_privileged_request_header` headers and `STRIPPED_ORIGIN_COOKIES`, and attaches a freshly signed short-lived `X-Gateway-Assertion` v3 (`ga3.`, 30s TTL, audience `"lets-embed-web"`) carrying `{ actor, rev, min_enforce_rev, digest, direct_grants, click_eligible, is_billing_waived, caller_age_verified, caller_terms_accepted }`.
   - `__Host-ue_admin_view` waives ONLY the login wall and quota/payment metering (`is_billing_waived: true`); it NEVER grants `LiveAdmin` bypass or Switcher unlocks and still enforces geo, CSRF, and media capability verification.
   - `POST /api/safety/reveal` enforces same-origin + `X-Requested-With: fetch`; if caller has no `User`/`LiveAdmin` actor and no valid `__Host-le_guest_sid` cookie, mints a fresh signed `GuestSessionToken` (`__Host-le_guest_sid`, `Path=/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure`), passes `ActorBinding::GuestSession` in `X-Gateway-Assertion`, forwards to `API_UPSTREAM`, and attaches `Set-Cookie` + `Cache-Control: private, no-store`.

## Bindings & Secrets (`cloudflare.config.ts` — `--mode gateway`)

- **Service bindings**:
  - `USER_WORKER` -> `lets-embed-user-worker` (no `gallery_admin` prop)
  - `ADMIN_DASHBOARD_WORKER` -> `lets-embed-admin-dashboard-worker` (`props = { gallery_admin = true }`)
- **Durable Objects**:
  - `USER_ACCOUNT` -> `UserAccount` on `lets-embed-user-worker`
  - `SITE_POLICY` -> `SitePolicyDO` on `lets-embed-user-worker`
- **Recommended master secret**:
  - `SITE_SECRET` — single >= 32-byte secret deriving isolated HKDF-SHA256 subkeys for `Session`, `MediaCap`, `GatewayAssertion`, `InternalApi`, `GuestSession`, and (lazily on `/admin*`) `AdminAssertion`.
- **Optional overrides & allowlist** (single active key per override — coordinated cutover required):
  - `JWT_SECRET`, `SESSION_V2_SECRET` (preferred over `SESSION_SECRET` in `gateway_worker`; opposite of `user_worker` — prefer shared `SITE_SECRET` or set both identically), `MEDIA_CAP_SECRET`, `GATEWAY_ASSERTION_SECRET`, `INTERNAL_API_SECRET`, `GUEST_SESSION_SECRET`, `ADMIN_ASSERTION_SECRET`
  - `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`
  - `ADMIN_ALLOWED_EMAILS` (comma-separated, case-insensitive)
- **Variables (`bindings.text`)**:
  - `CF_ACCESS_AUD` — Cloudflare Access Application AUD tag protecting `/admin` and `/admin/*`
  - `ADMIN_ALLOWED_EMAILS` — optional comma-separated, case-insensitive list of allowlisted staff emails (can also be set as a secret)
  - `API_UPSTREAM`, `IMAGE_UPSTREAM`, `VIDEO_UPSTREAM` — private origin URLs proxied by the gateway (trailing slashes trimmed at runtime)
- **Never bound**: `PROVIDER_SECRETS_KEY`, `PROVIDER_SECRETS_KEY_PREV`, and `SITE_SECRET_PREV` must never be bound to `gateway_worker`.

## Cloudflare Access and Deployment

1. **Interactive admin Access policy**: protect **only** `/admin` and `/admin/*` on your public gallery hostname (never attach interactive Access to `/` or `/user/*`). Put the Access application's AUD tag in `CF_ACCESS_AUD` and optionally restrict staff emails via `ADMIN_ALLOWED_EMAILS`. (`/user/admin` and `/user/admin/*` are retired and return `404` once policy and geo checks pass.)
2. **Private upstream Service Tokens**: protect `API_UPSTREAM`, `IMAGE_UPSTREAM`, and `VIDEO_UPSTREAM` with Cloudflare Access Service Auth policies and configure `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET` as Worker secrets on `lets-embed-gateway-worker` (`npx cf workers secrets update <NAME> -m gateway --type secret_text`). The gateway attaches those headers when proxying to private upstreams and when probing `{API_UPSTREAM}/health` for cold-start wakeups (`/_gw/ready`).
3. **3-Worker deploy order**: deploy `user_worker`, then `admin_dashboard_worker`, then `gateway_worker` from the repository root (`workersDev: false`; attach your gallery hostname via a Custom Domain or Zone Route in Cloudflare):

   ```sh
   npm ci
   npm run deploy:user
   npm run deploy:admin
   npm run deploy:gateway
   ```

See the root [`README.md`](../README.md#serverless-deployment) for the full end-to-end deployment guide (Cloud Run Managed Mode, D1 migrations, and shared `SITE_SECRET` setup).

## Verification

```bash
cargo test -p gateway_worker
cargo clippy -p gateway_worker --target wasm32-unknown-unknown -- -D warnings
(cd gateway_worker && worker-build --release)
npm run test:worker-policy
```
