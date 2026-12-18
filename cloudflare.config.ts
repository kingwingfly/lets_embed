import { bindings, defineConfig, exports, type WorkerConfig } from "cf/config";

const USER_WORKER_NAME = "lets-embed-user-worker";
const ADMIN_DASHBOARD_WORKER_NAME = "lets-embed-admin-dashboard-worker";
const GATEWAY_WORKER_NAME = "lets-embed-gateway-worker";

const D1_DATABASE = {
  id: "ee6985fc-ed13-414f-8f85-8727c86f3b48",
  name: "lets-embed",
} as const;

const userWorker: WorkerConfig = {
  name: USER_WORKER_NAME,
  entrypoint: "./user_worker/build/index.js",
  compatibilityDate: "2026-06-01",
  workersDev: false,
  previewUrls: false,
  assets: {
    runWorkerFirst: true,
    htmlHandling: "none",
  },
  observability: {
    logs: {
      enabled: true,
      invocationLogs: true,
    },
  },
  exports: {
    UserAccount: exports.durableObject({ storage: "sqlite" }),
    AuthChallengeDO: exports.durableObject({ storage: "sqlite" }),
    SitePolicyDO: exports.durableObject({ storage: "sqlite" }),
  },
  env: {
    ASSETS: bindings.assets(),

    // Public hostname the SIWE/SIWS messages and same-origin CSRF checks bind to.
    SIWE_DOMAIN: bindings.text("lets-embed.louisfly.icu"),
    // Pinned canonical origin used for OAuth/OIDC callbacks and email login links (L2).
    PUBLIC_URL: bindings.text("https://lets-embed.louisfly.icu"),
    // Deployment identifier bound into AES-256-GCM AAD for `provider_secrets` (M3).
    DEPLOYMENT_ID: bindings.text("lets-embed-prod"),
    // Ethereum JSON-RPC endpoint(s) (comma-separated fallback list) used for ETH/ERC-20 top-ups + Chainlink prices.
    RPC_URL: bindings.text(
      "https://ethereum-rpc.publicnode.com,https://eth.drpc.org,https://1rpc.io/eth",
    ),
    CHAIN_ID: bindings.text("1"),
    // Solana JSON-RPC endpoint(s) (comma-separated fallback list) used to verify SOL / SPL top-ups.
    SOL_RPC_URL: bindings.text(
      "https://api.mainnet-beta.solana.com,https://solana-rpc.publicnode.com",
    ),

    // Worker secrets (configure via `npx cf workers secrets update <NAME> -m user --type secret_text`).
    // Recommended single-secret setup (RFC 5869 HKDF-SHA256 via `site_access::kdf`):
    //   SITE_SECRET                 — Single high-entropy master secret (>= 32 bytes; e.g. `openssl rand -base64 48`).
    //                                 Derives cryptographically isolated keys for:
    //                                 - Session (`KeyDomain::Session`)
    //                                 - InternalApi (`KeyDomain::InternalApi`)
    //                                 - ProviderSecrets AES-256-GCM (`KeyDomain::ProviderSecrets`)
    //
    // Optional per-purpose overrides (take precedence over SITE_SECRET when set):
    //   SESSION_SECRET              — Dedicated secret for revocable `v2.` session cookies (legacy alias: SESSION_V2_SECRET)
    //   INTERNAL_API_SECRET         — Dedicated secret for internal worker-to-worker API calls
    //   PROVIDER_SECRETS_KEY        — Optional dedicated 32-byte AES-256-GCM key (base64 or 64-char hex, optional "<kid>:" prefix)
    //                                 for decrypting `provider_secrets` (defaults to HKDF from SITE_SECRET)
    //   PROVIDER_SECRETS_KEY_PREV   — Optional previous 32-byte AES-256-GCM key during zero-downtime key rotation
    //   JWT_SECRET                  — Optional legacy HS256 wallet session secret (only needed during legacy cutover)
    //   GOOGLE_CLIENT_SECRET / GITHUB_CLIENT_SECRET / X_CLIENT_SECRET / DISCORD_CLIENT_SECRET /
    //   OIDC_AGE_CLIENT_SECRET / TELEGRAM_BOT_TOKEN / EMAIL_API_KEY — optional env fallbacks if not stored in D1
    //
    // Runtime fails closed if neither SITE_SECRET nor explicit per-purpose overrides are configured.
    // SITE_SECRET: bindings.secret(),

    DB: bindings.d1(D1_DATABASE),
    USER_ACCOUNT: bindings.durableObject({
      worker: USER_WORKER_NAME,
      exportName: "UserAccount",
    }),
    AUTH_CHALLENGE: bindings.durableObject({
      worker: USER_WORKER_NAME,
      exportName: "AuthChallengeDO",
    }),
    SITE_POLICY: bindings.durableObject({
      worker: USER_WORKER_NAME,
      exportName: "SitePolicyDO",
    }),
  },
};

const adminDashboardWorker: WorkerConfig = {
  name: ADMIN_DASHBOARD_WORKER_NAME,
  entrypoint: "./admin_dashboard_worker/build/index.js",
  compatibilityDate: "2026-06-01",
  // Public *.workers.dev and preview URLs MUST stay disabled; reachable ONLY via
  // gateway_worker's privileged `ADMIN_DASHBOARD_WORKER` service binding (`gallery_admin = true`).
  workersDev: false,
  previewUrls: false,
  observability: {
    logs: {
      enabled: true,
      invocationLogs: true,
    },
  },
  // Mandatory: runWorkerFirst = true ensures static /admin HTML/JS/WASM assets NEVER
  // serve before the Worker verifies `X-Gallery-Admin-Assertion` (`aa2.`) + `x-gallery-admin-email`.
  // htmlHandling = "none" prevents Cloudflare Assets from issuing 307 redirects on `/index.html`.
  assets: {
    runWorkerFirst: true,
    htmlHandling: "none",
  },
  env: {
    ASSETS: bindings.assets(),

    // Optional dedicated admin hostname (split-host deployments). When set, ONLY
    // `https://{ADMIN_DOMAIN}` is trusted as a CSRF Origin for `/admin/api/*` mutations.
    // ADMIN_DOMAIN: bindings.text("admin.lets-embed.louisfly.icu"),
    // Public hostname fallback for same-origin CSRF verification when ADMIN_DOMAIN is unset.
    SIWE_DOMAIN: bindings.text("lets-embed.louisfly.icu"),
    // Canonical public origin (optional; takes precedence over SIWE_DOMAIN when set).
    PUBLIC_URL: bindings.text("https://lets-embed.louisfly.icu"),
    // Deployment identifier bound into AES-256-GCM AAD for `provider_secrets`.
    DEPLOYMENT_ID: bindings.text("lets-embed-prod"),
    // Optional origin URL for publish-time catalog validation (`POST {APP_ORIGIN}/internal/validate-safety-catalog`)
    // of `post_tag:` and `author:` predicates. Can also be provided as a service binding named `APP_ORIGIN`.
    // APP_ORIGIN: bindings.text("https://origin.lets-embed.louisfly.icu"),

    // Worker secrets (configured via `npx cf workers secrets update <NAME> -m admin --type secret_text`):
    //
    // RECOMMENDED SINGLE SECRET:
    //   SITE_SECRET                  — High-entropy (>= 32 bytes) master secret shared across
    //                                  gateway_worker, user_worker, admin_dashboard_worker, and
    //                                  lets-embed-web. RFC 5869 HKDF-SHA256 automatically derives
    //                                  cryptographically isolated keys for:
    //                                    - KeyDomain::AdminAssertion   (`aa2.` verification)
    //                                    - KeyDomain::InternalApi      (`/internal/validate-safety-catalog`)
    //                                    - KeyDomain::ProviderSecrets  (32-byte AES-256-GCM key)
    //
    // OPTIONAL PER-DOMAIN OVERRIDES (take precedence over `SITE_SECRET` for independent rotation):
    //   ADMIN_ASSERTION_SECRET       — explicit override for `X-Gallery-Admin-Assertion` (`aa2.`) HMAC verification.
    //   INTERNAL_API_SECRET          — explicit override for origin `/internal/*` calls.
    //   PROVIDER_SECRETS_KEY         — optional explicit 32-byte base64/hex AES-256-GCM key override for `provider_secrets`.
    //   PROVIDER_SECRETS_KEY_PREV    — optional previous 32-byte key during zero-downtime secret rotation (or `SITE_SECRET_PREV`).
    //   CF_ACCESS_CLIENT_ID          — optional Cloudflare Access service token ID for `APP_ORIGIN`.
    //   CF_ACCESS_CLIENT_SECRET      — optional Cloudflare Access service token secret for `APP_ORIGIN`.
    SITE_SECRET: bindings.secret(),

    DB: bindings.d1(D1_DATABASE),
    USER_ACCOUNT: bindings.durableObject({
      worker: USER_WORKER_NAME,
      exportName: "UserAccount",
    }),
    SITE_POLICY: bindings.durableObject({
      worker: USER_WORKER_NAME,
      exportName: "SitePolicyDO",
    }),
  },
};

const gatewayWorker: WorkerConfig = {
  name: GATEWAY_WORKER_NAME,
  entrypoint: "./gateway_worker/build/index.js",
  compatibilityDate: "2026-06-01",
  // Public *.workers.dev and preview URLs stay disabled; bind your gallery hostname
  // via a Custom Domain or Zone Route in Cloudflare Dashboard (or `domains` / `triggers`).
  workersDev: false,
  previewUrls: false,
  observability: {
    logs: {
      enabled: true,
      invocationLogs: true,
    },
  },
  env: {
    // Recommended single master secret (`npx cf workers secrets update SITE_SECRET -m gateway --type secret_text`):
    //   SITE_SECRET — high-entropy (>= 32 bytes) master secret shared across workers &
    //     lets-embed-web. Generate with `openssl rand -base64 48`.
    //     Cryptographically isolated 256-bit domain subkeys are derived via RFC 5869
    //     HKDF-SHA256 (`site_access::kdf`):
    //       - KeyDomain::Session          (`ue_session` v2/legacy verification, guest IP hashing, browse pass)
    //       - KeyDomain::MediaCap         (`/media/{image,video,preview}/{id}?cap=...` v3 `mc3.` tokens)
    //       - KeyDomain::GatewayAssertion (`X-Gateway-Assertion` v3 `ga3.` header)
    //       - KeyDomain::InternalApi      (internal origin API authentication)
    //       - KeyDomain::GuestSession     (`__Host-le_guest_sid` signed guest click-to-reveal cookie)
    //       - KeyDomain::AdminAssertion   (`X-Gallery-Admin-Assertion` v2 `aa2.`, loaded LAZILY on `/admin*` only)
    //
    // Optional explicit per-purpose secret overrides (each takes precedence over SITE_SECRET;
    // single active signing key per override — coordinated cutover required, unlike
    // `PROVIDER_SECRETS_KEY_PREV` in user/admin workers):
    //   JWT_SECRET, SESSION_V2_SECRET (preferred over SESSION_SECRET in gateway_worker;
    //   prefer shared SITE_SECRET or set both identically), MEDIA_CAP_SECRET,
    //   GATEWAY_ASSERTION_SECRET, INTERNAL_API_SECRET, GUEST_SESSION_SECRET, ADMIN_ASSERTION_SECRET
    //
    // Optional Cloudflare Access service token (attached when private upstreams sit behind Access):
    //   CF_ACCESS_CLIENT_ID, CF_ACCESS_CLIENT_SECRET
    //
    // Optional staff allowlist (`bindings.text(...)` or secret):
    //   ADMIN_ALLOWED_EMAILS — comma-separated, case-insensitive list of staff emails.
    //     When non-empty, ONLY listed emails qualify for `/admin*` access AND `live_admin_email`.
    //
    // SECURITY: gateway_worker MUST NEVER hold PROVIDER_SECRETS_KEY
    // (provider secrets stay strictly isolated to lets-embed-user-worker and lets-embed-admin-dashboard-worker).
    SITE_SECRET: bindings.secret(),

    USER_WORKER: bindings.worker({ worker: USER_WORKER_NAME }),
    // Only the gateway's Cloudflare Access-verified `/admin` path selects this binding.
    ADMIN_DASHBOARD_WORKER: bindings.worker({
      worker: ADMIN_DASHBOARD_WORKER_NAME,
      props: { gallery_admin: true },
    }),

    // Audience of the Cloudflare Access application protecting `/admin` and its descendants.
    CF_ACCESS_AUD: bindings.text(
      "5700459f509f888154922a3f93bbf18d7dbd6b4be7fa472716693eb2fefb6ba5",
    ),
    // Optional comma-separated staff email allowlist (empty = any email passing CF_ACCESS_AUD).
    // ADMIN_ALLOWED_EMAILS: bindings.text("ops@example.com,admin@example.com"),
    // Upstream origins proxied by the gateway (trailing slashes are trimmed at runtime).
    API_UPSTREAM: bindings.text("https://lets-embed-web.louisfly.icu"),
    IMAGE_UPSTREAM: bindings.text("https://lets-embed-image.louisfly.icu"),
    VIDEO_UPSTREAM: bindings.text("https://lets-embed-video.louisfly.icu"),

    USER_ACCOUNT: bindings.durableObject({
      worker: USER_WORKER_NAME,
      exportName: "UserAccount",
    }),
    SITE_POLICY: bindings.durableObject({
      worker: USER_WORKER_NAME,
      exportName: "SitePolicyDO",
    }),
  },
};

export default defineConfig(({ mode }) => {
  switch (mode) {
    case "user":
      return { worker: userWorker };
    case "admin":
      return { worker: adminDashboardWorker };
    case "gateway":
      return { worker: gatewayWorker };
    case undefined:
      // Allow account-scoped `cf` commands (e.g. `cf d1 ...`, `cf queues ...`,
      // `cf workers secrets ... --worker <name>`) to load project settings from
      // the repository root without forcing `--mode`. Worker build/dev/deploy
      // commands require an explicit `--mode` (enforced by `wrangler.config.ts`).
      return {};
    default:
      throw new Error(
        `Unknown --mode "${mode}". Expected one of: "user", "admin", "gateway".`,
      );
  }
});
