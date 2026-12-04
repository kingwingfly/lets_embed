//! Hardened edge gateway Worker (`lets-embed-gateway-worker`).
//!
//! Enforces Policy v3 end-to-end:
//! - Canonical path validation
//! - Cloudflare Access-verified `/admin*` routing (with optional `ADMIN_ALLOWED_EMAILS`),
//!   lazy `KeyDomain::AdminAssertion` loading, and request-bound `AdminAssertion` v2 (`aa2.`)
//! - Fail-closed strict `decode_active_policy_v3` sync from singleton `SITE_POLICY` DO
//! - Step 0 authoritative geo-blocking via `request.cf().country()` (exempting `/admin*`)
//! - Unconditional `404` retirement of `/user/admin*` and blocking of raw `/images/*`,
//!   `/videos/*`, and `/internal/*`
//! - HKDF `SITE_SECRET` key derivation with optional per-purpose overrides
//! - Zero implicit admin auto-unlock (`ADMIN_VIEW_COOKIE` strictly limited to billing/wall waiver)
//! - Revocable `v2` sessions + legacy cutover with live `USER_ACCOUNT` DO `/session-context`
//! - Policy v3 `compute_policy_access` + `ActorBinding` + `GatewayAssertion` v3 (`ga3.`)
//! - Object-bound click-to-reveal (`POST /api/safety/reveal`) with signed `le_guest_sid` cookie
//! - `MediaCapability` v3 (`mc3.`) redemption with authoritative `/internal/facts-rev/{kind}/{id}`
//!   checks, `authorize_media_capability_v3`, authorize-before-bill canonical metering,
//!   and fail-closed locked Cloudflare Images preview blur (`cf-resized: internal=ok`)

mod auth;
mod http_util;
mod media;

use std::sync::Arc;

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Redirect, Response},
    routing::any,
};
use site_access::{
    ADMIN_ASSERTION_AUDIENCE, ADMIN_ASSERTION_HEADER, ADMIN_ASSERTION_TTL,
    ADMIN_ASSERTION_VERSION, ADMIN_HEADER, ADMIN_VIEW_COOKIE, ActorBinding, AdminAssertionClaims,
    GATEWAY_ASSERTION_AUDIENCE, GATEWAY_ASSERTION_HEADER, GATEWAY_ASSERTION_TTL,
    GATEWAY_ASSERTION_VERSION, GUEST_SESSION_COOKIE, GUEST_SESSION_VERSION, GatewayAssertion,
    GuestReq, GuestSessionToken, HoldReq, HoldResp, MEDIA_CAP_AUDIENCE, MediaCapKind,
    PolicyAccessResult, PolicyCallerContext, PublicSitePolicy, SESSION_COOKIE, SessionContext,
    authorize_media_capability_v3, compute_policy_access, compute_policy_digest,
    decode_active_policy_v3, is_privileged_request_header, sign_admin_assertion,
    sign_gateway_assertion, sign_guest_session, verify_media_capability, verify_session_any,
};
use tower_cookies::{CookieManagerLayer, Cookies};
use tower_service::Service;
use worker::{
    Context, Env, Fetch, HttpRequest, Request, RequestInit, Result, event, js_sys::Uint8Array,
    wasm_bindgen::JsValue,
};

use crate::auth::{
    GUEST_SESSION_TTL, GatewaySecretInputs, LiveSession, SessionContextReq,
    clear_session_cookie_header, filter_allowed_admin_email, guest_session_set_cookie_header,
    parse_admin_allowed_emails, resolve_actor_binding, resolve_admin_assertion_secret,
    resolve_gateway_secrets,
};
use crate::http_util::{
    CookieLookup, GALLERY_ALLOWED_METHODS, MAX_ADMIN_BODY_BYTES, MAX_GATEWAY_BODY_BYTES,
    MAX_REVEAL_BODY_BYTES, MEDIA_ALLOWED_METHODS, USER_ALLOWED_METHODS, Upstreams, browse_route,
    build_api_health_target, build_api_upstream_target, build_sitemap_cache_key,
    cache_control_allows_edge_cache, checked_gallery_method, checked_media_method,
    checked_user_method, extract_single_cookie, guest_id, has_reveal_csrf_header, has_wake_cookie,
    if_none_match_matches, is_always_public_path, is_canonical_path, is_hop_by_hop,
    is_https_request, is_public_cacheable_path, is_same_origin, is_segment_prefix,
    is_sitemap_path, is_transient_cold_start_status, login_response, metered_item,
    method_not_allowed, payment_required, private_no_store, request_host, sanitize_origin_cookie,
    sanitize_user_worker_cookie, select_health_probe_user_agent, should_serve_waking_interstitial,
    should_strip_api_request_header, strip_cf_access_set_cookies, wake_clear_cookie_header,
    wake_set_cookie_header, waking_interstitial_response,
};
use crate::media::{
    PreviewBlurConfig, PreviewBudgetReq, build_facts_rev_target, build_media_upstream_target,
    extract_media_cap_query, is_allowed_media_request_header,
    is_verified_preview_transform_response, parse_facts_rev_response, parse_media_route,
    resolve_preview_blur,
};

// ---------------------------------------------------------------------------
// Strict Policy v3 Snapshot Decoding
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SitePolicySnapshot {
    policy: PublicSitePolicy,
    digest: String,
}

/// Strictly parses the `SitePolicyDO` `GET /policy` JSON envelope
/// (`{"policy": ..., "digest": "..."}`) using [`decode_active_policy_v3`].
///
/// Fails closed on unsupported `schema_version`, legacy `"rules"` field,
/// malformed JSON, invalid Policy v3 invariants, or digest mismatch.
fn parse_site_policy_envelope_v3(
    raw_envelope: &str,
) -> std::result::Result<SitePolicySnapshot, String> {
    let envelope: serde_json::Value = serde_json::from_str(raw_envelope)
        .map_err(|e| format!("malformed SITE_POLICY JSON: {e}"))?;
    let obj = envelope
        .as_object()
        .ok_or_else(|| "SITE_POLICY response must be a JSON object".to_string())?;
    let policy_val = obj
        .get("policy")
        .ok_or_else(|| "SITE_POLICY response missing 'policy' field".to_string())?;
    let envelope_digest = obj
        .get("digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "SITE_POLICY response missing string 'digest' field".to_string())?;

    let policy_json = serde_json::to_string(policy_val)
        .map_err(|e| format!("serialize SITE_POLICY policy object: {e}"))?;
    let mut policy = decode_active_policy_v3(&policy_json)
        .map_err(|e| format!("invalid active policy v3: {e}"))?;

    let computed = compute_policy_digest(&policy);
    if envelope_digest != computed {
        return Err("SITE_POLICY envelope digest mismatch".to_string());
    }
    if policy.policy_digest.is_empty() {
        policy.policy_digest = computed.clone();
    } else if policy.policy_digest != computed {
        return Err("policy_digest mismatch".to_string());
    }
    Ok(SitePolicySnapshot {
        policy,
        digest: computed,
    })
}

// ---------------------------------------------------------------------------
// Gateway Configuration & Backend Abstraction (enables full host E2E tests)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct GatewayConfig {
    jwt_secret: Arc<Vec<u8>>,
    session_v2_secret: Arc<Vec<u8>>,
    gateway_assertion_secret: Arc<Vec<u8>>,
    media_cap_secret: Arc<Vec<u8>>,
    internal_api_secret: Arc<Vec<u8>>,
    guest_session_secret: Arc<Vec<u8>>,
    admin_email: Option<String>,
    admin_allowed_emails: Option<Arc<Vec<String>>>,
    visitor_country: Option<String>,
    cf_access_service_token: Option<Arc<(String, String)>>,
    upstreams: Arc<Upstreams>,
}

impl GatewayConfig {
    /// Returns the live verified staff CF Access email ONLY if it passes the
    /// optional `ADMIN_ALLOWED_EMAILS` allowlist.
    ///
    /// NEVER populated from `ADMIN_VIEW_COOKIE`.
    fn live_admin_email(&self) -> Option<&str> {
        filter_allowed_admin_email(
            self.admin_email.as_deref(),
            self.admin_allowed_emails.as_deref().map(Vec::as_slice),
        )
    }
}

#[derive(Clone)]
struct AppState {
    env: Arc<Env>,
    ctx: Arc<Context>,
    cfg: GatewayConfig,
}

/// Edge TTL (seconds) for policy-digest-keyed `/sitemap.xml` index in Cloudflare
/// Workers' `caches.default` (1 hour; policy changes still invalidate immediately via `?pd=`).
const SITEMAP_ROOT_EDGE_CACHE_TTL_SECS: u32 = 3_600;
/// Edge TTL (seconds) for policy-digest-keyed ID-bucketed `/sitemap/{page}.xml` chunks
/// in Cloudflare Workers' `caches.default` (6 hours; historical buckets are stable).
const SITEMAP_PAGE_EDGE_CACHE_TTL_SECS: u32 = 21_600;
/// Diagnostic response header indicating whether the Workers sitemap edge cache served the response.
const SITEMAP_CACHE_STATUS_HEADER: &str = "x-sitemap-cache";
/// Maximum buffered sitemap XML size eligible for Workers edge caching (16 MiB).
const MAX_CACHED_SITEMAP_BYTES: usize = 16 * 1024 * 1024;
/// Internal header preserving the origin's client-facing `Cache-Control` while the
/// Workers Cache API stores the entry with `public, max-age=<ttl>` for edge TTL.
const SITEMAP_CACHE_CLIENT_CC_HEADER: &str = "x-gw-client-cache-control";

fn sitemap_edge_cache_ttl_secs(path: &str) -> u32 {
    if path == "/sitemap.xml" {
        SITEMAP_ROOT_EDGE_CACHE_TTL_SECS
    } else {
        SITEMAP_PAGE_EDGE_CACHE_TTL_SECS
    }
}
/// Maximum edge wait budget (ms) before serving the 503 waking interstitial to
/// interactive browser HTML navigations while GCP Cloud Run cold-starts.
const COLD_START_TIMEOUT_MS: u64 = 2_000;
/// Total end-to-end Worker latency budget (ms) for initial cold-start HTML
/// navigations so cold DO hops are deducted before waiting on upstream.
const COLD_START_TOTAL_BUDGET_MS: u64 = 2_200;
/// Floor (ms) on the initial cold-start upstream timeout so slow DO hops never
/// false-trigger the waking screen against a warm Cloud Run origin.
const MIN_COLD_START_UPSTREAM_TIMEOUT_MS: u64 = 800;
/// Generous upstream timeout (ms) for post-ready HTML reloads carrying the
/// `__le_gw_wake=1` cookie so cold PolicyStore sync + first SSR completes cleanly.
const POST_WAKE_TIMEOUT_MS: u64 = 15_000;
/// Per-poll timeout (ms) for `/_gw/ready` probing `{API_UPSTREAM}/health`.
const READY_PROBE_TIMEOUT_MS: u64 = 3_500;

fn compute_cold_start_upstream_timeout_ms(elapsed_ms: u64) -> u64 {
    COLD_START_TOTAL_BUDGET_MS
        .saturating_sub(elapsed_ms)
        .clamp(MIN_COLD_START_UPSTREAM_TIMEOUT_MS, COLD_START_TIMEOUT_MS)
}

enum UpstreamFetchOutcome {
    Response(Response),
    TimedOut,
}

#[derive(Debug, Clone)]
struct CachedSitemapEntry {
    content_type: String,
    etag: Option<String>,
    client_cache_control: String,
    body: Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceTarget {
    UserWorker,
    AdminDashboard,
}

impl ServiceTarget {
    const fn binding_name(self) -> &'static str {
        match self {
            Self::UserWorker => "USER_WORKER",
            Self::AdminDashboard => "ADMIN_DASHBOARD_WORKER",
        }
    }

    const fn target_origin(self) -> &'static str {
        match self {
            Self::UserWorker => "https://lets-embed-user-worker",
            Self::AdminDashboard => "https://lets-embed-admin-dashboard-worker",
        }
    }
}

#[derive(Debug)]
struct ForwardedServiceReq {
    path_and_query: String,
    method: worker::Method,
    headers: Vec<(String, String)>,
    body: Bytes,
}

#[derive(Debug)]
struct UpstreamFetchReq {
    url: worker::Url,
    method: worker::Method,
    headers: Vec<(String, String)>,
    body: Bytes,
    no_cache: bool,
    preview_blur: Option<PreviewBlurConfig>,
}

#[derive(Debug)]
struct BackendError(String);

impl From<worker::Error> for BackendError {
    fn from(err: worker::Error) -> Self {
        Self(format!("{err:?}"))
    }
}

#[allow(async_fn_in_trait)]
trait GatewayBackend {
    fn now_secs(&self) -> u64;
    fn now_ms(&self) -> u64;
    /// Generates a cryptographically random 128-bit lowercase hex string (32 chars).
    fn random_hex_128(&self) -> std::result::Result<String, BackendError>;
    /// Lazily resolves `KeyDomain::AdminAssertion` ONLY when handling `/admin*` routes.
    fn load_admin_assertion_secret(&self) -> std::result::Result<Vec<u8>, BackendError>;
    async fn load_site_policy(&self) -> std::result::Result<SitePolicySnapshot, BackendError>;
    async fn load_session_context(
        &self,
        do_key: &str,
        sid: Option<&str>,
    ) -> std::result::Result<SessionContext, BackendError>;
    async fn account_call(
        &self,
        do_key: &str,
        operation: &str,
        payload: serde_json::Value,
    ) -> std::result::Result<u16, BackendError>;
    async fn account_reserve(
        &self,
        do_key: &str,
        operation: &str,
        payload: serde_json::Value,
    ) -> std::result::Result<(u16, Option<String>), BackendError>;
    async fn forward_service(
        &self,
        target: ServiceTarget,
        req: ForwardedServiceReq,
    ) -> std::result::Result<Response, BackendError>;
    async fn fetch_upstream(
        &self,
        req: UpstreamFetchReq,
    ) -> std::result::Result<Response, BackendError>;
    async fn fetch_upstream_with_timeout(
        &self,
        req: UpstreamFetchReq,
        timeout_ms: u64,
    ) -> std::result::Result<UpstreamFetchOutcome, BackendError>;
    /// Probes an upstream endpoint (e.g. `/health`) with a timeout, draining/cancelling
    /// its response body cleanly before returning its status code (or `None` on timeout).
    async fn probe_upstream_status_with_timeout(
        &self,
        req: UpstreamFetchReq,
        timeout_ms: u64,
    ) -> std::result::Result<Option<StatusCode>, BackendError>;
    fn spawn_origin_wakeup(&self, req: UpstreamFetchReq);
    async fn fetch_facts_rev(
        &self,
        req: UpstreamFetchReq,
    ) -> std::result::Result<(u16, String), BackendError>;
    async fn get_sitemap_cache(
        &self,
        cache_key: &str,
    ) -> std::result::Result<Option<CachedSitemapEntry>, BackendError>;
    fn put_sitemap_cache(&self, cache_key: &str, entry: CachedSitemapEntry, ttl_secs: u32);
}

// ---------------------------------------------------------------------------
// Cloudflare Workers Runtime Backend
// ---------------------------------------------------------------------------

struct WorkerBackend<'a> {
    env: &'a Env,
    ctx: &'a Context,
}

fn optional_env_str(env: &Env, name: &str) -> Option<String> {
    env.secret(name)
        .ok()
        .map(|s| s.to_string())
        .or_else(|| env.var(name).ok().map(|v| v.to_string()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn optional_cf_access_service_token(env: &Env) -> Result<Option<(String, String)>> {
    let id = optional_env_str(env, "CF_ACCESS_CLIENT_ID");
    let secret = optional_env_str(env, "CF_ACCESS_CLIENT_SECRET");
    match (id, secret) {
        (Some(id), Some(secret)) => Ok(Some((id, secret))),
        (None, None) => Ok(None),
        _ => Err(worker::Error::RustError(
            "CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET must both be set or both unset"
                .into(),
        )),
    }
}

fn build_cf_object(
    no_cache: bool,
    cache_everything: bool,
    blur: Option<PreviewBlurConfig>,
) -> Option<worker::js_sys::Object> {
    if !no_cache && !cache_everything && blur.is_none() {
        return None;
    }
    let cf = worker::js_sys::Object::new();
    if no_cache {
        let _ = worker::js_sys::Reflect::set(&cf, &"cacheTtl".into(), &JsValue::from_f64(0.0));
        let _ = worker::js_sys::Reflect::set(&cf, &"cacheEverything".into(), &JsValue::FALSE);
    } else if cache_everything {
        // Explicitly allow Cloudflare edge caching for public `.wasm`, `.txt`, and `.xml` assets.
        let _ = worker::js_sys::Reflect::set(&cf, &"cacheEverything".into(), &JsValue::TRUE);
    }
    if let Some(cfg) = blur {
        let img = worker::js_sys::Object::new();
        let _ = worker::js_sys::Reflect::set(
            &img,
            &"blur".into(),
            &JsValue::from_f64(f64::from(cfg.blur)),
        );
        let _ = worker::js_sys::Reflect::set(
            &img,
            &"width".into(),
            &JsValue::from_f64(cfg.width as f64),
        );
        let _ = worker::js_sys::Reflect::set(
            &img,
            &"quality".into(),
            &JsValue::from_f64(f64::from(cfg.quality)),
        );
        let _ = worker::js_sys::Reflect::set(&img, &"format".into(), &JsValue::from_str(cfg.format));
        let _ = worker::js_sys::Reflect::set(&cf, &"image".into(), &img);
    }
    Some(cf)
}

fn build_worker_upstream_request(
    req: UpstreamFetchReq,
) -> std::result::Result<Request, BackendError> {
    let mut init = RequestInit::new();
    let has_body = !matches!(req.method, worker::Method::Get | worker::Method::Head);
    init.with_method(req.method);
    init.with_redirect(worker::RequestRedirect::Manual);
    if has_body && !req.body.is_empty() {
        init.with_body(Some(Uint8Array::from(&req.body[..]).into()));
    }
    for (name, val) in &req.headers {
        let _ = init.headers.append(name, val);
    }
    let js_init: worker::web_sys::RequestInit = (&init).into();
    if let Some(cf) = build_cf_object(req.no_cache, !req.no_cache, req.preview_blur) {
        let _ = worker::js_sys::Reflect::set(js_init.as_ref(), &"cf".into(), &cf);
    }
    let web_req = worker::web_sys::Request::new_with_str_and_init(req.url.as_str(), &js_init)
        .map_err(|e| BackendError(format!("build upstream request failed: {e:?}")))?;
    Ok(Request::from(web_req))
}

async fn cancel_worker_response_body(resp: worker::Response) {
    let raw: worker::web_sys::Response = resp.into();
    if let Some(body) = raw.body() {
        let _ = worker::js_sys::futures::JsFuture::from(body.cancel()).await;
    }
}

impl GatewayBackend for WorkerBackend<'_> {
    fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }

    fn now_ms(&self) -> u64 {
        worker::js_sys::Date::now() as u64
    }

    fn random_hex_128(&self) -> std::result::Result<String, BackendError> {
        use worker::{
            js_sys::{Function, Reflect, Uint8Array, global},
            wasm_bindgen::JsCast,
        };
        let crypto = Reflect::get(&global(), &"crypto".into())
            .map_err(|e| BackendError(format!("global crypto unavailable: {e:?}")))?;
        let get_random_values: Function = Reflect::get(&crypto, &"getRandomValues".into())
            .map_err(|e| BackendError(format!("crypto.getRandomValues unavailable: {e:?}")))?
            .dyn_into()
            .map_err(|_| BackendError("crypto.getRandomValues is not a function".into()))?;
        let buf = Uint8Array::new_with_length(16);
        get_random_values
            .call1(&crypto, buf.as_ref())
            .map_err(|e| BackendError(format!("crypto.getRandomValues failed: {e:?}")))?;
        let mut bytes = [0u8; 16];
        buf.copy_to(&mut bytes);
        Ok(bytes.iter().fold(String::with_capacity(32), |mut acc, b| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{b:02x}");
            acc
        }))
    }

    fn load_admin_assertion_secret(&self) -> std::result::Result<Vec<u8>, BackendError> {
        let explicit = optional_env_str(self.env, "ADMIN_ASSERTION_SECRET");
        let site_secret = optional_env_str(self.env, "SITE_SECRET");
        resolve_admin_assertion_secret(explicit.as_deref(), site_secret.as_deref())
            .map_err(|e| BackendError(e.to_string()))
    }

    async fn load_site_policy(&self) -> std::result::Result<SitePolicySnapshot, BackendError> {
        let req = Request::new("https://site-policy/policy", worker::Method::Get)?;
        let stub = self
            .env
            .durable_object("SITE_POLICY")?
            .id_from_name("global")?
            .get_stub()?;
        let mut resp = stub.fetch_with_request(req).await?;
        let status = resp.status_code();
        if status != 200 {
            return Err(BackendError(format!("SITE_POLICY returned HTTP {status}")));
        }
        let raw = resp.text().await?;
        parse_site_policy_envelope_v3(&raw).map_err(BackendError)
    }

    async fn load_session_context(
        &self,
        do_key: &str,
        sid: Option<&str>,
    ) -> std::result::Result<SessionContext, BackendError> {
        let body = serde_json::to_string(&SessionContextReq {
            sid: sid.map(str::to_string),
        })
        .map_err(|e| BackendError(format!("serialize session-context req: {e}")))?;
        let mut init = RequestInit::new();
        init.with_method(worker::Method::Post);
        init.with_body(Some(JsValue::from_str(&body)));
        init.headers.set("content-type", "application/json")?;
        let req = Request::new_with_init("https://do/session-context", &init)?;

        let stub = self
            .env
            .durable_object("USER_ACCOUNT")?
            .id_from_name(do_key)?
            .get_stub()?;
        let mut resp = stub.fetch_with_request(req).await?;
        let status = resp.status_code();
        if status != 200 {
            return Err(BackendError(format!(
                "USER_ACCOUNT /session-context returned HTTP {status}"
            )));
        }
        Ok(resp.json().await?)
    }

    async fn account_call(
        &self,
        do_key: &str,
        operation: &str,
        payload: serde_json::Value,
    ) -> std::result::Result<u16, BackendError> {
        let body = serde_json::to_string(&payload)
            .map_err(|e| BackendError(format!("serialize DO payload: {e}")))?;
        let mut init = RequestInit::new();
        init.with_method(worker::Method::Post);
        init.with_body(Some(JsValue::from_str(&body)));
        init.headers.set("content-type", "application/json")?;
        let req = Request::new_with_init(&format!("https://do/{operation}"), &init)?;

        let stub = self
            .env
            .durable_object("USER_ACCOUNT")?
            .id_from_name(do_key)?
            .get_stub()?;
        Ok(stub.fetch_with_request(req).await?.status_code())
    }

    async fn account_reserve(
        &self,
        do_key: &str,
        operation: &str,
        payload: serde_json::Value,
    ) -> std::result::Result<(u16, Option<String>), BackendError> {
        let body = serde_json::to_string(&payload)
            .map_err(|e| BackendError(format!("serialize DO reserve payload: {e}")))?;
        let mut init = RequestInit::new();
        init.with_method(worker::Method::Post);
        init.with_body(Some(JsValue::from_str(&body)));
        init.headers.set("content-type", "application/json")?;
        let req = Request::new_with_init(&format!("https://do/{operation}"), &init)?;

        let stub = self
            .env
            .durable_object("USER_ACCOUNT")?
            .id_from_name(do_key)?
            .get_stub()?;
        let mut resp = stub.fetch_with_request(req).await?;
        let status = resp.status_code();
        if status == 200 {
            let hold: HoldResp = resp.json().await?;
            Ok((status, hold.hold_id))
        } else {
            Ok((status, None))
        }
    }

    async fn forward_service(
        &self,
        target: ServiceTarget,
        req: ForwardedServiceReq,
    ) -> std::result::Result<Response, BackendError> {
        let url = format!("{}{}", target.target_origin(), req.path_and_query);
        let mut init = RequestInit::new();
        let has_body = !matches!(req.method, worker::Method::Get | worker::Method::Head);
        init.with_method(req.method);
        init.with_redirect(worker::RequestRedirect::Manual);
        if has_body && !req.body.is_empty() {
            init.with_body(Some(Uint8Array::from(&req.body[..]).into()));
        }
        for (name, val) in &req.headers {
            let _ = init.headers.append(name, val);
        }
        let worker_req = Request::new_with_init(&url, &init)?;
        let resp = self
            .env
            .service(target.binding_name())?
            .fetch_request(worker_req)
            .await?;
        Ok(resp.map(axum::body::Body::new))
    }

    async fn fetch_upstream(
        &self,
        req: UpstreamFetchReq,
    ) -> std::result::Result<Response, BackendError> {
        let worker_req = build_worker_upstream_request(req)?;
        let resp = Fetch::Request(worker_req).send().await?;
        Ok(Response::from(resp))
    }

    async fn fetch_upstream_with_timeout(
        &self,
        req: UpstreamFetchReq,
        timeout_ms: u64,
    ) -> std::result::Result<UpstreamFetchOutcome, BackendError> {
        let worker_req = build_worker_upstream_request(req)?;
        let controller = worker::AbortController::default();
        let signal = controller.signal();
        let fetch = Fetch::Request(worker_req);
        let fetch_fut = std::pin::pin!(fetch.send_with_signal(&signal));
        let delay_fut = std::pin::pin!(worker::Delay::from(std::time::Duration::from_millis(
            timeout_ms
        )));
        match futures::future::select(fetch_fut, delay_fut).await {
            futures::future::Either::Left((res, _)) => {
                let resp = res?;
                Ok(UpstreamFetchOutcome::Response(Response::from(resp)))
            }
            futures::future::Either::Right(((), _)) => {
                controller.abort();
                Ok(UpstreamFetchOutcome::TimedOut)
            }
        }
    }

    async fn probe_upstream_status_with_timeout(
        &self,
        req: UpstreamFetchReq,
        timeout_ms: u64,
    ) -> std::result::Result<Option<StatusCode>, BackendError> {
        let worker_req = build_worker_upstream_request(req)?;
        let controller = worker::AbortController::default();
        let signal = controller.signal();
        let fetch = Fetch::Request(worker_req);
        let fetch_fut = std::pin::pin!(fetch.send_with_signal(&signal));
        let delay_fut = std::pin::pin!(worker::Delay::from(std::time::Duration::from_millis(
            timeout_ms
        )));
        match futures::future::select(fetch_fut, delay_fut).await {
            futures::future::Either::Left((res, _)) => {
                let resp = res?;
                let status =
                    StatusCode::from_u16(resp.status_code()).unwrap_or(StatusCode::BAD_GATEWAY);
                cancel_worker_response_body(resp).await;
                Ok(Some(status))
            }
            futures::future::Either::Right(((), _)) => {
                controller.abort();
                Ok(None)
            }
        }
    }

    fn spawn_origin_wakeup(&self, req: UpstreamFetchReq) {
        let Ok(worker_req) = build_worker_upstream_request(req) else {
            return;
        };
        self.ctx.wait_until(async move {
            match Fetch::Request(worker_req).send().await {
                Ok(resp) => {
                    let status = resp.status_code();
                    cancel_worker_response_body(resp).await;
                    if status != 200 {
                        log_health_probe_issue(
                            "origin wakeup /health non-200",
                            &status.to_string(),
                        );
                    }
                }
                Err(_) => {
                    log_health_probe_issue("origin wakeup /health", "error");
                }
            }
        });
    }

    async fn fetch_facts_rev(
        &self,
        req: UpstreamFetchReq,
    ) -> std::result::Result<(u16, String), BackendError> {
        let worker_req = build_worker_upstream_request(req)?;
        let mut resp = Fetch::Request(worker_req).send().await?;
        let status = resp.status_code();
        if status == 200 {
            let text = resp.text().await?;
            Ok((status, text))
        } else {
            Ok((status, String::new()))
        }
    }

    async fn get_sitemap_cache(
        &self,
        cache_key: &str,
    ) -> std::result::Result<Option<CachedSitemapEntry>, BackendError> {
        let cache = worker::Cache::default();
        let Some(mut resp) = cache.get(cache_key, false).await? else {
            return Ok(None);
        };
        if resp.status_code() != 200 {
            return Ok(None);
        }
        let headers = resp.headers();
        let content_type = headers
            .get("content-type")?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "application/xml; charset=utf-8".to_string());
        let etag = headers
            .get("etag")?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let client_cache_control = headers
            .get(SITEMAP_CACHE_CLIENT_CC_HEADER)?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "public, max-age=0, must-revalidate".to_string());
        let body = Bytes::from(resp.bytes().await?);
        Ok(Some(CachedSitemapEntry {
            content_type,
            etag,
            client_cache_control,
            body,
        }))
    }

    fn put_sitemap_cache(&self, cache_key: &str, entry: CachedSitemapEntry, ttl_secs: u32) {
        let key = cache_key.to_string();
        self.ctx.wait_until(async move {
            let cache = worker::Cache::default();
            let headers = worker::Headers::new();
            let _ = headers.set("content-type", &entry.content_type);
            let _ = headers.set("cache-control", &format!("public, max-age={ttl_secs}"));
            let _ = headers.set(SITEMAP_CACHE_CLIENT_CC_HEADER, &entry.client_cache_control);
            if let Some(etag) = entry.etag.as_deref() {
                let _ = headers.set("etag", etag);
            }
            match worker::Response::from_bytes(entry.body.to_vec()) {
                Ok(resp) => {
                    let resp = resp.with_headers(headers);
                    if let Err(err) = cache.put(key, resp).await {
                        worker::console_error!("sitemap edge cache put failed: {err:?}");
                    }
                }
                Err(err) => {
                    worker::console_error!("sitemap edge cache response build failed: {err:?}");
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Entry Point & Cloudflare Access Extraction
// ---------------------------------------------------------------------------

async fn access_admin(ctx: &Context, env: &Env) -> Result<Option<String>> {
    use worker::{
        js_sys::{Function, Promise, Reflect, futures::JsFuture},
        wasm_bindgen::JsCast,
    };
    let access = Reflect::get(ctx.as_ref(), &"access".into())?;
    if !access.is_object() {
        return Ok(None);
    }
    let Some(expected) = optional_env_str(env, "CF_ACCESS_AUD") else {
        return Ok(None);
    };
    let aud = Reflect::get(&access, &"aud".into())?.as_string();
    if aud.as_deref() != Some(expected.as_str()) {
        return Ok(None);
    }
    let get: Function = Reflect::get(&access, &"getIdentity".into())?.dyn_into()?;
    let identity = JsFuture::from(Promise::resolve(&get.call0(&access)?)).await?;
    if !identity.is_object() {
        return Ok(None);
    }
    Ok(Reflect::get(&identity, &"email".into())?
        .as_string()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

async fn router(env: Env, ctx: Context, visitor_country: Option<String>) -> Result<Router> {
    let site_secret = optional_env_str(&env, "SITE_SECRET");
    let jwt_secret = optional_env_str(&env, "JWT_SECRET");
    let session_v2_secret = optional_env_str(&env, "SESSION_V2_SECRET");
    let session_secret = optional_env_str(&env, "SESSION_SECRET");
    let media_cap_secret = optional_env_str(&env, "MEDIA_CAP_SECRET");
    let gateway_assertion_secret = optional_env_str(&env, "GATEWAY_ASSERTION_SECRET");
    let internal_api_secret = optional_env_str(&env, "INTERNAL_API_SECRET");
    let guest_session_secret = optional_env_str(&env, "GUEST_SESSION_SECRET");

    // NOTE: AdminAssertion is intentionally NOT resolved here — it is loaded lazily
    // ONLY on `/admin*` inside `handle_admin_route` so rolling out an override key
    // can never break gallery traffic!
    let resolved = resolve_gateway_secrets(&GatewaySecretInputs {
        site_secret: site_secret.as_deref(),
        jwt_secret: jwt_secret.as_deref(),
        session_v2_secret: session_v2_secret.as_deref(),
        session_secret: session_secret.as_deref(),
        media_cap_secret: media_cap_secret.as_deref(),
        gateway_assertion_secret: gateway_assertion_secret.as_deref(),
        internal_api_secret: internal_api_secret.as_deref(),
        guest_session_secret: guest_session_secret.as_deref(),
    })
    .map_err(|e| worker::Error::RustError(e.to_string()))?;

    let cf_access_service_token = optional_cf_access_service_token(&env)?.map(Arc::new);
    let admin_allowed_emails =
        parse_admin_allowed_emails(optional_env_str(&env, "ADMIN_ALLOWED_EMAILS").as_deref())
            .map(Arc::new);
    let upstreams = Upstreams::from_env(&env)?;
    let admin_email = access_admin(&ctx, &env).await?;

    let state = AppState {
        env: Arc::new(env),
        ctx: Arc::new(ctx),
        cfg: GatewayConfig {
            jwt_secret: Arc::new(resolved.jwt_secret),
            session_v2_secret: Arc::new(resolved.session_v2_secret),
            gateway_assertion_secret: Arc::new(resolved.gateway_assertion_secret),
            media_cap_secret: Arc::new(resolved.media_cap_secret),
            internal_api_secret: Arc::new(resolved.internal_api_secret),
            guest_session_secret: Arc::new(resolved.guest_session_secret),
            admin_email,
            admin_allowed_emails,
            visitor_country,
            cf_access_service_token,
            upstreams: Arc::new(upstreams),
        },
    };

    Ok(Router::new()
        .fallback(any(gateway))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_GATEWAY_BODY_BYTES))
        .layer(CookieManagerLayer::new())
        .with_state(state))
}

#[event(fetch)]
async fn fetch(req: HttpRequest, env: Env, ctx: Context) -> Result<Response> {
    // Authoritative Cloudflare runtime country (from `request.cf.country`).
    // NEVER read the spoofable `CF-IPCountry` header.
    let visitor_country = req
        .extensions()
        .get::<worker::Cf>()
        .and_then(|cf| cf.country());
    Ok(router(env, ctx, visitor_country).await?.call(req).await?)
}

#[worker::send]
async fn gateway(
    State(st): State<AppState>,
    uri: Uri,
    method: Method,
    headers: HeaderMap,
    cookies: Cookies,
    body: Bytes,
) -> Response {
    let backend = WorkerBackend {
        env: &st.env,
        ctx: &st.ctx,
    };
    handle_gateway_request(&backend, &st.cfg, uri, method, headers, cookies, body).await
}

// ---------------------------------------------------------------------------
// Core Hardened Policy v3 Request Pipeline
// ---------------------------------------------------------------------------

enum SessionResolution {
    Authenticated(LiveSession),
    Unauthenticated { clear_cookie: bool },
    Banned,
    BackendUnavailable,
}

async fn resolve_live_session(
    backend: &impl GatewayBackend,
    cfg: &GatewayConfig,
    headers: &HeaderMap,
    now: u64,
) -> SessionResolution {
    let raw_cookie = match extract_single_cookie(headers, SESSION_COOKIE) {
        CookieLookup::Missing => {
            return SessionResolution::Unauthenticated {
                clear_cookie: false,
            };
        }
        CookieLookup::Duplicate => {
            return SessionResolution::Unauthenticated { clear_cookie: true };
        }
        CookieLookup::Single(val) => val,
    };
    let Ok(verified) = verify_session_any(
        raw_cookie,
        &cfg.session_v2_secret,
        Some(&cfg.jwt_secret),
        now,
    ) else {
        return SessionResolution::Unauthenticated { clear_cookie: true };
    };

    match backend
        .load_session_context(verified.do_key(), verified.sid())
        .await
    {
        Ok(ctx) => {
            if !ctx.active || ctx.banned || ctx.suspended {
                return SessionResolution::Banned;
            }
            if !ctx.sid_valid {
                return SessionResolution::Unauthenticated { clear_cookie: true };
            }
            SessionResolution::Authenticated(LiveSession {
                session: verified,
                ctx,
            })
        }
        Err(err) => {
            log_backend_error("session-context check failed", &err);
            SessionResolution::BackendUnavailable
        }
    }
}

fn maybe_clear_session_cookie(mut response: Response, clear_cookie: bool) -> Response {
    if clear_cookie {
        response.headers_mut().append(
            "set-cookie",
            clear_session_cookie_header()
                .parse()
                .expect("ASCII Set-Cookie"),
        );
        response = private_no_store(response);
    }
    response
}

fn log_backend_error(context: &str, err: &BackendError) {
    #[cfg(target_arch = "wasm32")]
    worker::console_error!("{context}: {}", err.0);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (context, err.0.as_str());
}

async fn settle_metered_response(
    backend: &impl GatewayBackend,
    account_key: &str,
    guest: bool,
    hold_id: String,
    response: Response,
) -> Response {
    let commit = response.status().is_success() || response.status() == StatusCode::NOT_MODIFIED;
    let operation = match (guest, commit) {
        (false, true) => "commit",
        (true, true) => "commit-guest",
        (false, false) => "release",
        (true, false) => "release-guest",
    };
    let payload = serde_json::to_value(HoldReq { hold_id }).expect("serialize HoldReq");
    // A lost reply can be retried with the same lease. The DO alarm handles failed releases.
    let attempts = if commit { 3 } else { 1 };
    for _ in 0..attempts {
        let err = match backend
            .account_call(account_key, operation, payload.clone())
            .await
        {
            Ok(200) => return response,
            Ok(status) => BackendError(format!("HTTP {status}")),
            Err(err) => err,
        };
        log_backend_error(operation, &err);
    }
    if commit {
        private_no_store(
            (StatusCode::SERVICE_UNAVAILABLE, "Unable to confirm billing").into_response(),
        )
    } else {
        response
    }
}

fn log_health_probe_issue(context: &str, detail: &str) {
    #[cfg(target_arch = "wasm32")]
    worker::console_error!("{context}: {detail}");
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (context, detail);
}

fn append_cf_access_service_headers(out: &mut Vec<(String, String)>, cfg: &GatewayConfig) {
    if let Some((client_id, client_secret)) = cfg.cf_access_service_token.as_deref() {
        out.push(("CF-Access-Client-Id".to_string(), client_id.clone()));
        out.push(("CF-Access-Client-Secret".to_string(), client_secret.clone()));
    }
}

fn build_service_headers(
    headers: &HeaderMap,
    target: ServiceTarget,
    admin_auth: Option<(&str, &str)>,
    visitor_country: Option<&str>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in headers {
        let name = k.as_str();
        if is_hop_by_hop(name)
            || is_privileged_request_header(name)
            || name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("x-forwarded-host")
            || name.eq_ignore_ascii_case("x-forwarded-proto")
            || name.eq_ignore_ascii_case("forwarded")
            || name.eq_ignore_ascii_case("cf-ipcountry")
            || name.eq_ignore_ascii_case("x-internal-api-secret")
            || name.eq_ignore_ascii_case("x-internal-secret")
            || name.eq_ignore_ascii_case("cookie")
        {
            continue;
        }
        if let Ok(val) = v.to_str() {
            out.push((name.to_string(), val.to_string()));
        }
    }

    match target {
        ServiceTarget::UserWorker => {
            if let Some(cookie) = sanitize_user_worker_cookie(headers) {
                out.push(("cookie".to_string(), cookie));
            }
            if let Some(country) = visitor_country
                .map(str::trim)
                .filter(|c| !c.is_empty() && !c.chars().any(char::is_control))
            {
                out.push(("cf-ipcountry".to_string(), country.to_string()));
            }
        }
        ServiceTarget::AdminDashboard => {
            // Preserve admin SPA cookies (e.g., CSRF cookie) while stripping all
            // sensitive origin/auth cookies (`STRIPPED_ORIGIN_COOKIES`).
            if let Some(cookie) = sanitize_origin_cookie(headers) {
                out.push(("cookie".to_string(), cookie));
            }
            if let Some((email, signed_assertion)) = admin_auth {
                out.push((ADMIN_HEADER.to_string(), email.to_string()));
                out.push((
                    ADMIN_ASSERTION_HEADER.to_string(),
                    signed_assertion.to_string(),
                ));
            }
        }
    }
    out
}

fn build_api_headers(
    uri: &Uri,
    worker_method: &worker::Method,
    headers: &HeaderMap,
    cfg: &GatewayConfig,
    signed_assertion: &str,
    allow_public_cache: bool,
) -> Vec<(String, String)> {
    let is_api_post =
        *worker_method == worker::Method::Post && uri.path().starts_with("/api/");
    let mut out = Vec::new();
    for (k, v) in headers {
        let name = k.as_str();
        if should_strip_api_request_header(name) {
            continue;
        }
        // Prevent `leptos_axum` HTML-form redirect rewriting (`Accept: text/html` + `Referer` ->
        // `302 Found` with full JSON body) on `POST /api/*` server functions (Cycle 5 J1).
        if is_api_post
            && (name.eq_ignore_ascii_case("accept") || name.eq_ignore_ascii_case("referer"))
        {
            continue;
        }
        if let Ok(val) = v.to_str() {
            out.push((name.to_string(), val.to_string()));
        }
    }
    if is_api_post {
        out.push(("accept".to_string(), "application/json".to_string()));
    }
    if let Some(host) = request_host(uri, headers) {
        let proto = if is_https_request(uri) {
            "https"
        } else {
            "http"
        };
        out.push(("x-forwarded-host".to_string(), host.to_string()));
        out.push(("x-forwarded-proto".to_string(), proto.to_string()));
    }
    if !allow_public_cache
        && let Some(cookie) = sanitize_origin_cookie(headers)
    {
        out.push(("cookie".to_string(), cookie));
    }
    append_cf_access_service_headers(&mut out, cfg);
    out.push((
        GATEWAY_ASSERTION_HEADER.to_string(),
        signed_assertion.to_string(),
    ));
    out
}

fn build_facts_rev_headers(cfg: &GatewayConfig, signed_assertion: &str) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(5);
    out.push(("accept".to_string(), "application/json".to_string()));
    append_cf_access_service_headers(&mut out, cfg);
    out.push((
        GATEWAY_ASSERTION_HEADER.to_string(),
        signed_assertion.to_string(),
    ));
    if let Ok(internal_str) = std::str::from_utf8(&cfg.internal_api_secret)
        && !internal_str.is_empty()
    {
        out.push(("x-internal-api-secret".to_string(), internal_str.to_string()));
    }
    out
}

fn build_media_headers(
    kind: MediaCapKind,
    headers: &HeaderMap,
    cfg: &GatewayConfig,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in headers {
        let name = k.as_str();
        if is_allowed_media_request_header(kind, name)
            && !is_privileged_request_header(name)
            && let Ok(val) = v.to_str()
        {
            out.push((name.to_string(), val.to_string()));
        }
    }
    append_cf_access_service_headers(&mut out, cfg);
    out
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AssertionFlags {
    is_billing_waived: bool,
    caller_age_verified: bool,
    caller_terms_accepted: bool,
}

fn caller_assertion_flags(
    auth: Option<&LiveSession>,
    policy: &PublicSitePolicy,
    is_billing_waived: bool,
) -> AssertionFlags {
    AssertionFlags {
        is_billing_waived,
        caller_age_verified: auth
            .is_some_and(|live| live.ctx.satisfies_age_18(policy.age_policy)),
        caller_terms_accepted: auth.is_some_and(|live| live.ctx.satisfies_terms(&policy.legal)),
    }
}

fn sign_assertion_v3(
    cfg: &GatewayConfig,
    snapshot: &SitePolicySnapshot,
    now: u64,
    actor: ActorBinding,
    access: PolicyAccessResult,
    flags: AssertionFlags,
) -> std::result::Result<String, site_access::TokenError> {
    let assertion = GatewayAssertion {
        v: GATEWAY_ASSERTION_VERSION,
        aud: GATEWAY_ASSERTION_AUDIENCE.to_string(),
        actor,
        rev: snapshot.policy.revision,
        min_enforce_rev: snapshot.policy.min_enforce_rev,
        digest: snapshot.digest.clone(),
        direct_grants: access.direct_grants,
        click_eligible: access.click_eligible,
        is_billing_waived: flags.is_billing_waived,
        caller_age_verified: flags.caller_age_verified,
        caller_terms_accepted: flags.caller_terms_accepted,
        exp: now.saturating_add(GATEWAY_ASSERTION_TTL),
    };
    sign_gateway_assertion(&assertion, &cfg.gateway_assertion_secret)
}

fn assertion_sign_error_response() -> Response {
    private_no_store(
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to sign gateway assertion",
        )
            .into_response(),
    )
}

fn build_health_request(
    cfg: &GatewayConfig,
    incoming_headers: &HeaderMap,
) -> Option<UpstreamFetchReq> {
    let url = build_api_health_target(&cfg.upstreams).ok()?;
    let mut headers = Vec::with_capacity(4);
    headers.push(("accept".to_string(), "text/plain".to_string()));
    headers.push((
        "user-agent".to_string(),
        select_health_probe_user_agent(incoming_headers),
    ));
    append_cf_access_service_headers(&mut headers, cfg);
    Some(UpstreamFetchReq {
        url,
        method: worker::Method::Get,
        headers,
        body: Bytes::new(),
        no_cache: true,
        preview_blur: None,
    })
}

fn trigger_origin_wakeup(
    backend: &impl GatewayBackend,
    cfg: &GatewayConfig,
    headers: &HeaderMap,
) {
    if let Some(req) = build_health_request(cfg, headers) {
        backend.spawn_origin_wakeup(req);
    }
}

async fn handle_ready_probe(
    backend: &impl GatewayBackend,
    cfg: &GatewayConfig,
    uri: &Uri,
    headers: &HeaderMap,
    is_head: bool,
) -> Response {
    let ready = match build_health_request(cfg, headers) {
        Some(req) => match backend
            .probe_upstream_status_with_timeout(req, READY_PROBE_TIMEOUT_MS)
            .await
        {
            Ok(Some(StatusCode::OK)) => true,
            Ok(Some(status)) => {
                log_health_probe_issue(
                    "origin /health readiness probe non-200",
                    &status.as_u16().to_string(),
                );
                false
            }
            Ok(None) => {
                log_health_probe_issue("origin /health readiness probe", "timeout");
                false
            }
            Err(_) => {
                log_health_probe_issue("origin /health readiness probe", "error");
                false
            }
        },
        None => false,
    };

    let (status, json_body) = if ready {
        (StatusCode::OK, r#"{"ready":true}"#)
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, r#"{"ready":false}"#)
    };

    let mut resp = if is_head {
        (status, Bytes::new()).into_response()
    } else {
        (status, json_body).into_response()
    };
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if let Ok(len) = HeaderValue::from_str(&json_body.len().to_string()) {
        h.insert(header::CONTENT_LENGTH, len);
    }
    if ready {
        h.append(
            header::SET_COOKIE,
            HeaderValue::from_static(wake_set_cookie_header(is_https_request(uri))),
        );
    }
    private_no_store(resp)
}

#[allow(clippy::too_many_arguments)]
async fn proxy_to_api(
    backend: &impl GatewayBackend,
    cfg: &GatewayConfig,
    uri: &Uri,
    worker_method: worker::Method,
    headers: &HeaderMap,
    body: Bytes,
    signed_assertion: &str,
    allow_public_cache: bool,
    allow_waking_interstitial: bool,
    started_at_ms: u64,
) -> Response {
    let Ok(target_url) = build_api_upstream_target(uri, &cfg.upstreams) else {
        return private_no_store((StatusCode::BAD_REQUEST, "invalid request URI").into_response());
    };
    let has_wake = allow_waking_interstitial && has_wake_cookie(headers);
    let req = UpstreamFetchReq {
        url: target_url,
        headers: build_api_headers(
            uri,
            &worker_method,
            headers,
            cfg,
            signed_assertion,
            allow_public_cache,
        ),
        method: worker_method,
        body,
        no_cache: !allow_public_cache,
        preview_blur: None,
    };
    let outcome = if allow_waking_interstitial {
        let timeout_ms = if has_wake {
            POST_WAKE_TIMEOUT_MS
        } else {
            let elapsed_ms = backend.now_ms().saturating_sub(started_at_ms);
            compute_cold_start_upstream_timeout_ms(elapsed_ms)
        };
        backend.fetch_upstream_with_timeout(req, timeout_ms).await
    } else {
        backend
            .fetch_upstream(req)
            .await
            .map(UpstreamFetchOutcome::Response)
    };
    match outcome {
        Ok(UpstreamFetchOutcome::Response(mut resp)) => {
            strip_cf_access_set_cookies(resp.headers_mut());
            if allow_waking_interstitial && is_transient_cold_start_status(resp.status()) {
                trigger_origin_wakeup(backend, cfg, headers);
                return waking_interstitial_response();
            }
            if has_wake && !resp.status().is_server_error() {
                resp.headers_mut().append(
                    header::SET_COOKIE,
                    HeaderValue::from_static(wake_clear_cookie_header(is_https_request(uri))),
                );
            }
            if allow_public_cache
                && (resp.status().is_success() || resp.status() == StatusCode::NOT_MODIFIED)
                && !resp.headers().contains_key("set-cookie")
            {
                resp
            } else {
                private_no_store(resp)
            }
        }
        Ok(UpstreamFetchOutcome::TimedOut) => {
            trigger_origin_wakeup(backend, cfg, headers);
            waking_interstitial_response()
        }
        Err(err) => {
            log_backend_error("upstream API fetch failed", &err);
            if allow_waking_interstitial {
                trigger_origin_wakeup(backend, cfg, headers);
                waking_interstitial_response()
            } else {
                private_no_store((StatusCode::BAD_GATEWAY, "upstream fetch failed").into_response())
            }
        }
    }
}

async fn handle_admin_route(
    backend: &impl GatewayBackend,
    cfg: &GatewayConfig,
    uri: &Uri,
    method: &Method,
    headers: &HeaderMap,
    body: Bytes,
) -> Response {
    let Some(worker_method) = checked_user_method(method) else {
        return method_not_allowed(USER_ALLOWED_METHODS);
    };
    let Some(email) = cfg.live_admin_email() else {
        return private_no_store(
            (StatusCode::FORBIDDEN, "Administrator access required").into_response(),
        );
    };

    let path = uri.path();
    let browse_entry = *method == Method::GET && path == "/admin/browse";
    let mut response = if browse_entry {
        Redirect::to("/").into_response()
    } else {
        let has_body = !matches!(*method, Method::GET | Method::HEAD);
        if has_body && body.len() > MAX_ADMIN_BODY_BYTES {
            return private_no_store(
                (StatusCode::PAYLOAD_TOO_LARGE, "Admin request body too large").into_response(),
            );
        }

        // Load KeyDomain::AdminAssertion lazily ONLY on the `/admin*` branch.
        let admin_assertion_secret = match backend.load_admin_assertion_secret() {
            Ok(secret) => secret,
            Err(err) => {
                log_backend_error("admin assertion secret unavailable", &err);
                return private_no_store(
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "admin assertion secret unavailable",
                    )
                        .into_response(),
                );
            }
        };

        let pq = uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/admin")
            .to_string();
        if pq.len() > 2048 {
            return private_no_store(
                (StatusCode::URI_TOO_LONG, "Admin request URI too long").into_response(),
            );
        }
        let effective_body = if has_body { body } else { Bytes::new() };
        let bh = site_access::sha256_hex(&effective_body);
        let Ok(jti) = backend.random_hex_128() else {
            return private_no_store(
                (StatusCode::INTERNAL_SERVER_ERROR, "admin nonce failed").into_response(),
            );
        };

        let admin_assertion = AdminAssertionClaims {
            v: ADMIN_ASSERTION_VERSION,
            aud: ADMIN_ASSERTION_AUDIENCE.to_string(),
            email: email.to_string(),
            m: method.as_str().to_ascii_uppercase(),
            p: pq.clone(),
            bh,
            jti,
            exp: backend.now_secs().saturating_add(ADMIN_ASSERTION_TTL),
        };
        let Ok(signed_admin_assertion) =
            sign_admin_assertion(&admin_assertion, &admin_assertion_secret)
        else {
            return private_no_store(
                (StatusCode::INTERNAL_SERVER_ERROR, "admin assertion failed").into_response(),
            );
        };
        let req = ForwardedServiceReq {
            path_and_query: pq,
            method: worker_method,
            headers: build_service_headers(
                headers,
                ServiceTarget::AdminDashboard,
                Some((email, &signed_admin_assertion)),
                None,
            ),
            body: effective_body,
        };
        match backend
            .forward_service(ServiceTarget::AdminDashboard, req)
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                log_backend_error("lets-embed-admin-dashboard-worker fetch failed", &err);
                (StatusCode::BAD_GATEWAY, "admin service unavailable").into_response()
            }
        }
    };

    response = private_no_store(response);
    if *method == Method::GET
        && (browse_entry
            || (!is_segment_prefix(path, "/admin/api") && response.status().is_success()))
    {
        let pass = site_access::admin_view_pass(
            &cfg.jwt_secret,
            backend.now_secs().saturating_add(site_access::VIEW_TTL),
        );
        let cookie = format!(
            "{ADMIN_VIEW_COOKIE}={pass}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Lax",
            site_access::VIEW_TTL
        );
        response
            .headers_mut()
            .append("set-cookie", cookie.parse().expect("ASCII signed pass"));
    }
    response
}

#[allow(clippy::too_many_arguments)]
async fn handle_media_route(
    backend: &impl GatewayBackend,
    cfg: &GatewayConfig,
    snapshot: &SitePolicySnapshot,
    uri: &Uri,
    method: &Method,
    worker_method: worker::Method,
    headers: &HeaderMap,
    is_billing_waived: bool,
    now: u64,
) -> Response {
    let Some((kind, id)) = parse_media_route(uri.path()) else {
        return private_no_store((StatusCode::NOT_FOUND, "Not Found").into_response());
    };
    // Preview blur invokes Cloudflare Images on every request and is non-range,
    // `private, no-store`; disallow `HEAD` so callers cannot trigger unmetered transforms (Cycle 2 D-7).
    if kind == MediaCapKind::Preview && *method == Method::HEAD {
        return method_not_allowed("GET");
    }
    // Fail closed BEFORE billing, origin calls, or upstream fetch when fixed server-side
    // preview blur is disabled, preventing `/media/preview/*` from ever leaking clear bytes.
    if kind == MediaCapKind::Preview && !snapshot.policy.fixed_blur_enabled {
        return private_no_store(
            (StatusCode::FORBIDDEN, "Server-side preview blur is disabled").into_response(),
        );
    }
    let Some(cap_token) = extract_media_cap_query(uri.query()) else {
        return private_no_store(
            (StatusCode::FORBIDDEN, "Missing or invalid media capability").into_response(),
        );
    };

    // Step 1: Strictly verify Policy v3 `MediaCapability` (`mc3.`, rejecting v1/v2!)
    // BEFORE billing, cache delivery, or upstream fetch on GET, HEAD, AND Range requests.
    let Ok(cap) = verify_media_capability(
        &cap_token,
        &cfg.media_cap_secret,
        MEDIA_CAP_AUDIENCE,
        kind,
        id,
        now,
        snapshot.policy.min_enforce_rev,
        snapshot.policy.revision,
    ) else {
        return private_no_store(
            (StatusCode::FORBIDDEN, "Invalid or expired media capability").into_response(),
        );
    };

    // Step 2: Resolve live caller session, ActorBinding, and PolicyAccessResult.
    let (auth, clear_cookie) = match resolve_live_session(backend, cfg, headers, now).await {
        SessionResolution::Authenticated(live) => (Some(live), false),
        SessionResolution::Unauthenticated { clear_cookie } => (None, clear_cookie),
        SessionResolution::Banned => {
            return private_no_store(
                (StatusCode::FORBIDDEN, "Account suspended").into_response(),
            );
        }
        SessionResolution::BackendUnavailable => {
            return private_no_store(
                (StatusCode::BAD_GATEWAY, "Access service unavailable").into_response(),
            );
        }
    };

    let live_admin_email = if clear_cookie {
        None
    } else {
        cfg.live_admin_email()
    };
    let guest_cookie = match extract_single_cookie(headers, GUEST_SESSION_COOKIE) {
        CookieLookup::Single(val) => Some(val),
        CookieLookup::Missing | CookieLookup::Duplicate => None,
    };
    let live_actor = resolve_actor_binding(
        auth.as_ref(),
        clear_cookie,
        live_admin_email,
        guest_cookie,
        &cfg.guest_session_secret,
        now,
    );
    let live_access = compute_policy_access(
        &snapshot.policy,
        &PolicyCallerContext {
            session: auth.as_ref().map(|l| l.ctx.clone()),
            session_revoked_or_invalid: clear_cookie,
            live_admin_email: live_admin_email.map(str::to_string),
            country: cfg.visitor_country.clone(),
        },
    );

    // Step 3: Fast pre-check actor & entitlement match BEFORE hitting origin `/internal/facts-rev`
    // or billing DO. If this fails, no `facts_rev` value could ever authorize the capability.
    if !authorize_media_capability_v3(
        &cap,
        &live_actor,
        &live_access,
        &snapshot.policy,
        Some(cap.facts_rev),
    ) {
        return maybe_clear_session_cookie(
            private_no_store((StatusCode::FORBIDDEN, "Media access denied").into_response()),
            clear_cookie,
        );
    }

    // Step 4: When `policy.safety_enabled == true`, query authoritative `facts_rev` from
    // `APP_ORIGIN/internal/facts-rev/{kind}/{id}` (applies to previously public `Anon` caps too!).
    if snapshot.policy.safety_enabled {
        let Ok(facts_url) = build_facts_rev_target(kind, id, &cfg.upstreams) else {
            return maybe_clear_session_cookie(
                private_no_store((StatusCode::FORBIDDEN, "Invalid media target").into_response()),
                clear_cookie,
            );
        };
        let Ok(signed_assertion) = sign_assertion_v3(
            cfg,
            snapshot,
            now,
            live_actor.clone(),
            live_access.clone(),
            caller_assertion_flags(auth.as_ref(), &snapshot.policy, is_billing_waived),
        ) else {
            return maybe_clear_session_cookie(assertion_sign_error_response(), clear_cookie);
        };
        let facts_req = UpstreamFetchReq {
            url: facts_url,
            method: worker::Method::Get,
            headers: build_facts_rev_headers(cfg, &signed_assertion),
            body: Bytes::new(),
            no_cache: true,
            preview_blur: None,
        };
        let current_facts_rev = match backend.fetch_facts_rev(facts_req).await {
            Ok((200, body_text)) => match parse_facts_rev_response(&body_text) {
                Ok(rev) => rev,
                Err(reason) => {
                    log_backend_error(
                        "invalid facts-rev response from origin",
                        &BackendError(reason.to_string()),
                    );
                    return maybe_clear_session_cookie(
                        private_no_store(
                            (StatusCode::SERVICE_UNAVAILABLE, "Media verification unavailable")
                                .into_response(),
                        ),
                        clear_cookie,
                    );
                }
            },
            Ok((404, _)) => {
                return maybe_clear_session_cookie(
                    private_no_store(
                        (StatusCode::FORBIDDEN, "Media asset unavailable").into_response(),
                    ),
                    clear_cookie,
                );
            }
            Ok((status, _)) => {
                log_backend_error(
                    "facts-rev lookup returned error status",
                    &BackendError(format!("HTTP {status}")),
                );
                return maybe_clear_session_cookie(
                    private_no_store(
                        (StatusCode::SERVICE_UNAVAILABLE, "Media verification unavailable")
                            .into_response(),
                    ),
                    clear_cookie,
                );
            }
            Err(err) => {
                log_backend_error("facts-rev origin lookup failed", &err);
                return maybe_clear_session_cookie(
                    private_no_store(
                        (StatusCode::SERVICE_UNAVAILABLE, "Media verification unavailable")
                            .into_response(),
                    ),
                    clear_cookie,
                );
            }
        };

        if !authorize_media_capability_v3(
            &cap,
            &live_actor,
            &live_access,
            &snapshot.policy,
            Some(current_facts_rev),
        ) {
            return maybe_clear_session_cookie(
                private_no_store((StatusCode::FORBIDDEN, "Media capability stale").into_response()),
                clear_cookie,
            );
        }
    }

    // Step 5: Validate canonical upstream URL BEFORE any billing check.
    let Ok(target_url) = build_media_upstream_target(kind, &cap.immutable_locator, &cfg.upstreams)
    else {
        return maybe_clear_session_cookie(
            private_no_store((StatusCode::FORBIDDEN, "Invalid media target").into_response()),
            clear_cookie,
        );
    };

    // Step 6: Billing / preview budget (ONLY after full authorization passes; waived by browse pass or live staff).
    // Clear media GET uses reserve -> commit/release holds so failed upstream fetches never burn points/quota (Cycle 2 D-11).
    let mut media_hold: Option<(String, bool, String)> = None;
    if !is_billing_waived {
        let guest = auth.is_none();
        let billing_status = match kind {
            MediaCapKind::Preview => {
                let do_key = match auth.as_ref() {
                    Some(live) => live.session.do_key().to_string(),
                    None => guest_id(&cfg.jwt_secret, headers),
                };
                let req = PreviewBudgetReq {
                    key: site_access::MediaBillingKey::preview_budget_key(id),
                    head: false,
                    guest,
                };
                backend
                    .account_call(
                        &do_key,
                        "preview-budget",
                        serde_json::to_value(&req).expect("serialize PreviewBudgetReq"),
                    )
                    .await
            }
            MediaCapKind::Image | MediaCapKind::Video => {
                let charge_req = cap
                    .billing_key()
                    .expect("image/video is billable")
                    .to_charge_req_with_locator(&cap.immutable_locator);
                if *method == Method::HEAD {
                    if let Some(live) = auth.as_ref() {
                        backend
                            .account_call(
                                live.session.do_key(),
                                "can-charge",
                                serde_json::to_value(&charge_req).expect("serialize ChargeReq"),
                            )
                            .await
                    } else {
                        let g_id = guest_id(&cfg.jwt_secret, headers);
                        let guest_req = GuestReq {
                            item: Some(charge_req),
                            head: true,
                        };
                        backend
                            .account_call(
                                &g_id,
                                "guest",
                                serde_json::to_value(&guest_req).expect("serialize GuestReq"),
                            )
                            .await
                    }
                } else if let Some(live) = auth.as_ref() {
                    let do_key = live.session.do_key().to_string();
                    match backend
                        .account_reserve(
                            &do_key,
                            "reserve",
                            serde_json::to_value(&charge_req).expect("serialize ChargeReq"),
                        )
                        .await
                    {
                        Ok((status, hold_id)) => {
                            if status == 200
                                && let Some(hid) = hold_id
                            {
                                media_hold = Some((do_key, false, hid));
                            }
                            Ok(status)
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    let g_id = guest_id(&cfg.jwt_secret, headers);
                    let guest_req = GuestReq {
                        item: Some(charge_req),
                        head: false,
                    };
                    match backend
                        .account_reserve(
                            &g_id,
                            "reserve-guest",
                            serde_json::to_value(&guest_req).expect("serialize GuestReq"),
                        )
                        .await
                    {
                        Ok((status, hold_id)) => {
                            if status == 200
                                && let Some(hid) = hold_id
                            {
                                media_hold = Some((g_id, true, hid));
                            }
                            Ok(status)
                        }
                        Err(e) => Err(e),
                    }
                }
            }
        };

        match billing_status {
            Ok(200) => {}
            Ok(401) => {
                return maybe_clear_session_cookie(login_response(uri, method), clear_cookie);
            }
            Ok(402) => {
                return maybe_clear_session_cookie(payment_required(headers, guest), clear_cookie);
            }
            Ok(403) => {
                return maybe_clear_session_cookie(
                    private_no_store((StatusCode::FORBIDDEN, "Account suspended").into_response()),
                    clear_cookie,
                );
            }
            Ok(429) => {
                return maybe_clear_session_cookie(
                    private_no_store(
                        (StatusCode::TOO_MANY_REQUESTS, "Preview rate limit exceeded")
                            .into_response(),
                    ),
                    clear_cookie,
                );
            }
            other => {
                if let Err(err) = &other {
                    log_backend_error("media billing call failed", err);
                }
                return maybe_clear_session_cookie(
                    private_no_store(
                        (StatusCode::BAD_GATEWAY, "Access service unavailable").into_response(),
                    ),
                    clear_cookie,
                );
            }
        }
    }

    // Step 7: Upstream media fetch with locked blur (for Preview), no shared cache,
    // manual redirects, and fail-closed transform verification.
    let preview_blur = resolve_preview_blur(kind, &snapshot.policy);
    if kind == MediaCapKind::Preview && preview_blur.is_none() {
        return maybe_clear_session_cookie(
            private_no_store(
                (StatusCode::FORBIDDEN, "Server-side preview blur is disabled").into_response(),
            ),
            clear_cookie,
        );
    }
    let fetch_req = UpstreamFetchReq {
        url: target_url,
        method: worker_method,
        headers: build_media_headers(kind, headers, cfg),
        body: Bytes::new(),
        no_cache: true,
        preview_blur,
    };

    let response = match backend.fetch_upstream(fetch_req).await {
        Ok(mut resp) => {
            if kind == MediaCapKind::Preview {
                // Fail closed (502) unless Cloudflare Images explicitly confirmed
                // transformation (`cf-resized: internal=ok...`) on a 200 OK response!
                if !is_verified_preview_transform_response(resp.status(), resp.headers()) {
                    private_no_store(
                        (StatusCode::BAD_GATEWAY, "Preview blur transform unavailable")
                            .into_response(),
                    )
                } else {
                    resp.headers_mut().remove("set-cookie");
                    private_no_store(resp)
                }
            } else if resp.status() == StatusCode::NOT_MODIFIED {
                resp.headers_mut().remove("set-cookie");
                private_no_store(resp)
            } else if resp.status().is_redirection() {
                private_no_store(
                    (StatusCode::BAD_GATEWAY, "Upstream redirect rejected").into_response(),
                )
            } else {
                resp.headers_mut().remove("set-cookie");
                private_no_store(resp)
            }
        }
        Err(err) => {
            log_backend_error("media upstream fetch failed", &err);
            private_no_store((StatusCode::BAD_GATEWAY, "upstream fetch failed").into_response())
        }
    };

    let response = if let Some((account_key, is_guest, hold_id)) = media_hold {
        // Clear media delivers 200, 206 or a conditional 304. Release any other upstream result.
        let response = if response.status().is_success()
            && !matches!(
                response.status(),
                StatusCode::OK | StatusCode::PARTIAL_CONTENT
            ) {
            private_no_store(
                (StatusCode::BAD_GATEWAY, "Unexpected upstream media status").into_response(),
            )
        } else {
            response
        };
        settle_metered_response(backend, &account_key, is_guest, hold_id, response).await
    } else {
        response
    };
    maybe_clear_session_cookie(response, clear_cookie)
}

fn sitemap_response_from_cache(
    entry: &CachedSitemapEntry,
    method: &worker::Method,
    req_headers: &HeaderMap,
    allow_public_cache: bool,
) -> Response {
    if let Some(etag) = entry.etag.as_deref()
        && if_none_match_matches(req_headers, etag)
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(val) = HeaderValue::from_str(etag) {
            resp.headers_mut().insert(header::ETAG, val);
        }
        resp.headers_mut().insert(
            SITEMAP_CACHE_STATUS_HEADER,
            HeaderValue::from_static("HIT"),
        );
        if allow_public_cache {
            if let Ok(val) = HeaderValue::from_str(&entry.client_cache_control) {
                resp.headers_mut().insert(header::CACHE_CONTROL, val);
            }
            return resp;
        }
        return private_no_store(resp);
    }

    let body = if *method == worker::Method::Head {
        axum::body::Body::empty()
    } else {
        axum::body::Body::from(entry.body.clone())
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    if let Ok(val) = HeaderValue::from_str(&entry.content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, val);
    }
    resp.headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(entry.body.len()));
    if let Some(etag) = entry.etag.as_deref()
        && let Ok(val) = HeaderValue::from_str(etag)
    {
        resp.headers_mut().insert(header::ETAG, val);
    }
    resp.headers_mut().insert(
        SITEMAP_CACHE_STATUS_HEADER,
        HeaderValue::from_static("HIT"),
    );
    if allow_public_cache {
        if let Ok(val) = HeaderValue::from_str(&entry.client_cache_control) {
            resp.headers_mut().insert(header::CACHE_CONTROL, val);
        }
        resp
    } else {
        private_no_store(resp)
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_gallery_request(
    backend: &impl GatewayBackend,
    cfg: &GatewayConfig,
    snapshot: &SitePolicySnapshot,
    uri: &Uri,
    worker_method: worker::Method,
    headers: &HeaderMap,
    body: Bytes,
    now: u64,
    started_at_ms: u64,
    mut actor: ActorBinding,
    access: PolicyAccessResult,
    flags: AssertionFlags,
    is_reveal_route: bool,
    clear_cookie: bool,
    allow_public_cache: bool,
) -> Response {
    // On `POST /api/safety/reveal`, ensure guests without User/LiveAdmin/le_guest_sid
    // receive a freshly minted signed `le_guest_sid` cookie so reveal capabilities are
    // NEVER bound to `ActorBinding::Anon`.
    let mut minted_guest_cookie: Option<String> = None;
    if is_reveal_route && actor.is_anon() && !clear_cookie {
        let Ok(rand_hex) = backend.random_hex_128() else {
            return private_no_store(
                (StatusCode::INTERNAL_SERVER_ERROR, "Failed to mint guest session")
                    .into_response(),
            );
        };
        let gid = format!("gs_{rand_hex}");
        let guest_claims = GuestSessionToken {
            v: GUEST_SESSION_VERSION,
            gid: gid.clone(),
            iat: now,
            exp: now.saturating_add(GUEST_SESSION_TTL),
        };
        let Ok(signed_guest) = sign_guest_session(&guest_claims, &cfg.guest_session_secret) else {
            return private_no_store(
                (StatusCode::INTERNAL_SERVER_ERROR, "Failed to sign guest session")
                    .into_response(),
            );
        };
        actor = ActorBinding::GuestSession { gid };
        minted_guest_cookie = Some(guest_session_set_cookie_header(&signed_guest));
    }

    // Policy-digest-keyed Workers Cache API (`caches.default`) for XML sitemaps:
    // already authorized past Step 0 geo + auth/`login_required` gates, and always
    // rendered strictly as `ActorBinding::Anon`, so both anonymous crawlers and
    // signed-in/admin callers share the edge cache without waking Cloud Run.
    // Signed-in/admin responses still emit `Cache-Control: private, no-store` to clients.
    let use_sitemap_edge_cache = actor.is_anon()
        && !is_reveal_route
        && !clear_cookie
        && minted_guest_cookie.is_none()
        && matches!(worker_method, worker::Method::Get | worker::Method::Head)
        && is_sitemap_path(uri.path());
    let sitemap_cache_key = if use_sitemap_edge_cache {
        build_sitemap_cache_key(uri, headers, &cfg.upstreams, &snapshot.digest)
    } else {
        None
    };

    if let Some(ref cache_key) = sitemap_cache_key {
        match backend.get_sitemap_cache(cache_key).await {
            Ok(Some(entry)) => {
                return sitemap_response_from_cache(
                    &entry,
                    &worker_method,
                    headers,
                    allow_public_cache,
                );
            }
            Ok(None) => {}
            Err(err) => {
                log_backend_error("sitemap edge cache lookup failed", &err);
            }
        }
    }

    let Ok(signed_assertion) = sign_assertion_v3(cfg, snapshot, now, actor, access, flags) else {
        return assertion_sign_error_response();
    };

    let allow_waking_interstitial = worker_method == worker::Method::Get
        && should_serve_waking_interstitial(&Method::GET, uri.path(), headers);

    let upstream_allow_public_cache =
        (allow_public_cache || use_sitemap_edge_cache) && minted_guest_cookie.is_none();
    let mut resp = proxy_to_api(
        backend,
        cfg,
        uri,
        worker_method.clone(),
        headers,
        body,
        &signed_assertion,
        upstream_allow_public_cache,
        allow_waking_interstitial,
        started_at_ms,
    )
    .await;

    if let Some(ref cache_key) = sitemap_cache_key {
        if worker_method == worker::Method::Get
            && resp.status() == StatusCode::OK
            && !resp.headers().contains_key(header::SET_COOKIE)
            && cache_control_allows_edge_cache(resp.headers())
        {
            let content_len_ok = resp
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .is_none_or(|len| len <= MAX_CACHED_SITEMAP_BYTES);
            if content_len_ok {
                let (mut parts, resp_body) = resp.into_parts();
                match axum::body::to_bytes(resp_body, MAX_CACHED_SITEMAP_BYTES).await {
                    Ok(bytes) => {
                        // `to_bytes` reads the decoded stream in workerd; drop any stale
                        // upstream `Content-Encoding` / `Transfer-Encoding` and set exact length.
                        parts.headers.remove(header::CONTENT_ENCODING);
                        parts.headers.remove(header::TRANSFER_ENCODING);
                        parts
                            .headers
                            .insert(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
                        let content_type = parts
                            .headers
                            .get(header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("application/xml; charset=utf-8")
                            .to_string();
                        let etag = parts
                            .headers
                            .get(header::ETAG)
                            .and_then(|v| v.to_str().ok())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                        let client_cache_control = parts
                            .headers
                            .get(header::CACHE_CONTROL)
                            .and_then(|v| v.to_str().ok())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("public, max-age=0, must-revalidate")
                            .to_string();
                        backend.put_sitemap_cache(
                            cache_key,
                            CachedSitemapEntry {
                                content_type,
                                etag,
                                client_cache_control,
                                body: bytes.clone(),
                            },
                            sitemap_edge_cache_ttl_secs(uri.path()),
                        );
                        resp = Response::from_parts(parts, axum::body::Body::from(bytes));
                    }
                    Err(err) => {
                        log_backend_error(
                            "sitemap upstream body read failed",
                            &BackendError(err.to_string()),
                        );
                        return private_no_store(
                            (StatusCode::BAD_GATEWAY, "upstream fetch failed").into_response(),
                        );
                    }
                }
            }
        }
        resp.headers_mut().insert(
            SITEMAP_CACHE_STATUS_HEADER,
            HeaderValue::from_static("MISS"),
        );
        if !allow_public_cache {
            resp = private_no_store(resp);
        }
    }

    if let Some(cookie_hdr) = minted_guest_cookie
        && resp.status().is_success()
    {
        resp.headers_mut().append(
            "set-cookie",
            cookie_hdr.parse().expect("ASCII le_guest_sid Set-Cookie"),
        );
        resp = private_no_store(resp);
    }
    resp
}

async fn handle_gateway_request(
    backend: &impl GatewayBackend,
    cfg: &GatewayConfig,
    uri: Uri,
    method: Method,
    headers: HeaderMap,
    cookies: Cookies,
    body: Bytes,
) -> Response {
    let started_at_ms = backend.now_ms();
    let path = uri.path();
    if !is_canonical_path(path) {
        return private_no_store((StatusCode::BAD_REQUEST, "Invalid request path").into_response());
    }

    // `/admin` and `/admin/*` are explicitly exempt from Step 0 geo-block and
    // `SITE_POLICY` availability so administrators can never lock themselves out.
    if is_segment_prefix(path, "/admin") {
        return handle_admin_route(backend, cfg, &uri, &method, &headers, body).await;
    }

    let now = backend.now_secs();
    // On gallery routes that will always inspect live session context after Step 0 geo,
    // overlap `SITE_POLICY` DO fetch with the read-only `USER_ACCOUNT` `/session-context`
    // lookup (which only fires if a valid HMAC-signed session cookie is present; guests
    // incur zero DO calls here and `POST /guest` still runs strictly after geo-block).
    // Step 0 geo-block (451) and `SITE_POLICY` outage (503) are STILL evaluated FIRST.
    let should_prefetch_session = path != "/_gw/ready"
        && !is_segment_prefix(path, "/user")
        && !is_segment_prefix(path, "/media")
        && checked_gallery_method(&method).is_some()
        && !is_segment_prefix(path, "/images")
        && !is_segment_prefix(path, "/videos")
        && !is_segment_prefix(path, "/internal")
        && !(matches!(method, Method::GET | Method::HEAD) && is_always_public_path(path));

    // Load authoritative Policy v3 from singleton `SITE_POLICY` DO (fail closed!).
    let (policy_res, prefetched_session) = if should_prefetch_session {
        let (policy_res, session_res) = futures::future::join(
            backend.load_site_policy(),
            resolve_live_session(backend, cfg, &headers, now),
        )
        .await;
        (policy_res, Some(session_res))
    } else {
        (backend.load_site_policy().await, None)
    };
    let snapshot = match policy_res {
        Ok(snapshot) => snapshot,
        Err(err) => {
            log_backend_error("SITE_POLICY unavailable", &err);
            return private_no_store(
                (StatusCode::SERVICE_UNAVAILABLE, "Policy service unavailable").into_response(),
            );
        }
    };

    // Step 0: Authoritative Geo Enforcement — runs BEFORE admin browse pass,
    // routing, or caching. Uses Cloudflare runtime `request.cf().country()` only.
    if snapshot.policy.geo.is_blocked(cfg.visitor_country.as_deref()) {
        return private_no_store(
            (
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
                "Unavailable in your region",
            )
                .into_response(),
        );
    }

    // Edge origin readiness endpoint polled by the 503 waking interstitial.
    // Runs after canonical path + Step 0 geo checks and before auth so public
    // legal pages also work when `login_required=true`, while exposing only a
    // boolean readiness bit from `{API_UPSTREAM}/health`.
    if path == "/_gw/ready" {
        if !matches!(method, Method::GET | Method::HEAD) {
            return method_not_allowed("GET, HEAD");
        }
        return handle_ready_probe(backend, cfg, &uri, &headers, method == Method::HEAD).await;
    }

    // `/user/admin` & `/user/admin/*` retired unconditionally -> 404.
    if is_segment_prefix(path, "/user") {
        if is_segment_prefix(path, "/user/admin") {
            return private_no_store((StatusCode::NOT_FOUND, "Not Found").into_response());
        }
        let Some(worker_method) = checked_user_method(&method) else {
            return method_not_allowed(USER_ALLOWED_METHODS);
        };
        let pq = uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/user")
            .to_string();
        let req = ForwardedServiceReq {
            path_and_query: pq,
            method: worker_method,
            headers: build_service_headers(
                &headers,
                ServiceTarget::UserWorker,
                None,
                cfg.visitor_country.as_deref(),
            ),
            body,
        };
        return match backend.forward_service(ServiceTarget::UserWorker, req).await {
            Ok(resp) => {
                // Preserve public Cache-Control on immutable/static `/user/assets/*` files
                // while forcing `private, no-store` on all auth/account/API responses.
                if matches!(method, Method::GET | Method::HEAD)
                    && is_segment_prefix(path, "/user/assets")
                    && (resp.status().is_success() || resp.status() == StatusCode::NOT_MODIFIED)
                    && !resp.headers().contains_key("set-cookie")
                {
                    resp
                } else {
                    private_no_store(resp)
                }
            }
            Err(err) => {
                log_backend_error("lets-embed-user-worker fetch failed", &err);
                private_no_store(
                    (StatusCode::BAD_GATEWAY, "user service unavailable").into_response(),
                )
            }
        };
    }

    let live_admin_email = cfg.live_admin_email();
    let admin_pass = cookies
        .get(ADMIN_VIEW_COOKIE)
        .is_some_and(|c| site_access::valid_admin_view(&cfg.jwt_secret, c.value(), now));
    // `ADMIN_VIEW_COOKIE` is STRICTLY limited to billing & guest login-wall waiver;
    // it NEVER populates `live_admin_email` or grants content bypass!
    let is_billing_waived = admin_pass || live_admin_email.is_some();

    // Capability-gated `/media/{image,video,preview}/{id}?cap=...` route.
    if is_segment_prefix(path, "/media") {
        let Some(worker_method) = checked_media_method(&method) else {
            return method_not_allowed(MEDIA_ALLOWED_METHODS);
        };
        return handle_media_route(
            backend,
            cfg,
            &snapshot,
            &uri,
            &method,
            worker_method,
            &headers,
            is_billing_waived,
            now,
        )
        .await;
    }

    let Some(worker_method) = checked_gallery_method(&method) else {
        return method_not_allowed(GALLERY_ALLOWED_METHODS);
    };

    // Block raw `/images/*`, `/videos/*`, and `/internal/*` unconditionally.
    if is_segment_prefix(path, "/images")
        || is_segment_prefix(path, "/videos")
        || is_segment_prefix(path, "/internal")
    {
        return private_no_store((StatusCode::NOT_FOUND, "Not Found").into_response());
    }

    // Always-public static/SEO/legal paths (`GET`/`HEAD`): `/robots.txt`,
    // `/favicon.ico`, `/terms`, `/privacy`, `/dmca`, `/content-policy`, `/pkg/*`.
    if matches!(method, Method::GET | Method::HEAD) && is_always_public_path(path) {
        let Ok(signed) = sign_assertion_v3(
            cfg,
            &snapshot,
            now,
            ActorBinding::Anon,
            PolicyAccessResult::default(),
            AssertionFlags::default(),
        ) else {
            return assertion_sign_error_response();
        };
        let allow_public_cache = is_public_cacheable_path(path, true);
        let allow_waking_interstitial = should_serve_waking_interstitial(&method, path, &headers);
        return proxy_to_api(
            backend,
            cfg,
            &uri,
            worker_method,
            &headers,
            body,
            &signed,
            allow_public_cache,
            allow_waking_interstitial,
            started_at_ms,
        )
        .await;
    }

    // Resolve live caller session via `USER_ACCOUNT` DO (`POST /session-context`).
    let session_res = match prefetched_session {
        Some(res) => res,
        None => resolve_live_session(backend, cfg, &headers, now).await,
    };
    let (auth, clear_cookie) = match session_res {
        SessionResolution::Authenticated(live) => (Some(live), false),
        SessionResolution::Unauthenticated { clear_cookie } => (None, clear_cookie),
        SessionResolution::Banned => {
            return private_no_store(
                (StatusCode::FORBIDDEN, "Account suspended").into_response(),
            );
        }
        SessionResolution::BackendUnavailable => {
            return private_no_store(
                (StatusCode::BAD_GATEWAY, "Access service unavailable").into_response(),
            );
        }
    };

    let is_reveal_route = path == "/api/safety/reveal";
    if is_reveal_route && method != Method::POST {
        return maybe_clear_session_cookie(method_not_allowed("POST"), clear_cookie);
    }

    let browse = browse_route(&method, path);
    if auth.is_none() && !browse {
        return maybe_clear_session_cookie(login_response(&uri, &method), clear_cookie);
    }

    // Search metering validation runs for ALL callers (including `ADMIN_VIEW_COOKIE`).
    let item = match metered_item(&method, path, &headers, &body) {
        Ok(item) => item,
        Err(err) => return maybe_clear_session_cookie(err.into_response(), clear_cookie),
    };

    // Same-origin CSRF check runs for ALL POST requests to `API_UPSTREAM`
    // (both metered and unmetered), for ALL callers including `ADMIN_VIEW_COOKIE`.
    if method == Method::POST && !is_same_origin(&uri, &headers) {
        return maybe_clear_session_cookie(
            private_no_store(
                (StatusCode::FORBIDDEN, "Cross-origin POST request rejected").into_response(),
            ),
            clear_cookie,
        );
    }

    // Additional CSRF & size defense on `POST /api/safety/reveal`.
    if is_reveal_route {
        if !has_reveal_csrf_header(&headers) {
            return maybe_clear_session_cookie(
                private_no_store(
                    (StatusCode::FORBIDDEN, "Missing X-Requested-With: fetch header")
                        .into_response(),
                ),
                clear_cookie,
            );
        }
        if body.len() > MAX_REVEAL_BODY_BYTES {
            return maybe_clear_session_cookie(
                private_no_store(
                    (StatusCode::PAYLOAD_TOO_LARGE, "Reveal request body too large")
                        .into_response(),
                ),
                clear_cookie,
            );
        }
    }

    let metered_post = method == Method::POST && item.is_some();

    // Compute live Policy v3 ActorBinding, PolicyAccessResult & caller verification flags.
    // Sitemaps are always projected strictly as the anonymous safe view.
    let effective_live_admin = if clear_cookie { None } else { live_admin_email };
    let (actor, access, assertion_flags) = if is_sitemap_path(path) {
        (
            ActorBinding::Anon,
            PolicyAccessResult::default(),
            AssertionFlags::default(),
        )
    } else {
        let guest_cookie = match extract_single_cookie(&headers, GUEST_SESSION_COOKIE) {
            CookieLookup::Single(val) => Some(val),
            CookieLookup::Missing | CookieLookup::Duplicate => None,
        };
        let resolved_actor = resolve_actor_binding(
            auth.as_ref(),
            clear_cookie,
            effective_live_admin,
            guest_cookie,
            &cfg.guest_session_secret,
            now,
        );
        let resolved_access = compute_policy_access(
            &snapshot.policy,
            &PolicyCallerContext {
                session: auth.as_ref().map(|l| l.ctx.clone()),
                session_revoked_or_invalid: clear_cookie,
                live_admin_email: effective_live_admin.map(str::to_string),
                country: cfg.visitor_country.clone(),
            },
        );
        let flags = caller_assertion_flags(auth.as_ref(), &snapshot.policy, is_billing_waived);
        (resolved_actor, resolved_access, flags)
    };

    // Browse pass / live staff waives login wall & quota/payment metering ONLY —
    // geo, CSRF, Policy v3 access evaluation (with zero implicit auto-unlock), and
    // capability verification already executed above.
    if is_billing_waived {
        let resp = forward_gallery_request(
            backend,
            cfg,
            &snapshot,
            &uri,
            worker_method,
            &headers,
            body,
            now,
            started_at_ms,
            actor,
            access,
            assertion_flags,
            is_reveal_route,
            clear_cookie,
            false,
        )
        .await;
        return maybe_clear_session_cookie(resp, clear_cookie);
    }

    let guest = auth.is_none();
    if metered_post {
        let Ok(signed_assertion) =
            sign_assertion_v3(cfg, &snapshot, now, actor, access, assertion_flags)
        else {
            return maybe_clear_session_cookie(assertion_sign_error_response(), clear_cookie);
        };
        let item = item.expect("metered_post implies item is Some");
        let (account_key, reserve_res) = match auth.as_ref() {
            Some(live) => {
                let do_key = live.session.do_key().to_string();
                let res = backend
                    .account_reserve(
                        &do_key,
                        "reserve",
                        serde_json::to_value(&item).expect("serialize ChargeReq"),
                    )
                    .await;
                (do_key, res)
            }
            None => {
                let id = guest_id(&cfg.jwt_secret, &headers);
                let res = backend
                    .account_reserve(
                        &id,
                        "reserve-guest",
                        serde_json::to_value(&GuestReq {
                            item: Some(item),
                            head: false,
                        })
                        .expect("serialize GuestReq"),
                    )
                    .await;
                (id, res)
            }
        };

        let resp = match reserve_res {
            Ok((200, hold_id)) => {
                let mut response = proxy_to_api(
                    backend,
                    cfg,
                    &uri,
                    worker_method,
                    &headers,
                    body,
                    &signed_assertion,
                    false,
                    false,
                    started_at_ms,
                )
                .await;
                // Never forward an upstream 3xx response (and its body) alongside a
                // released/refunded billing hold on metered search routes (Cycle 5 J1).
                if response.status().is_redirection() {
                    response = private_no_store(
                        (StatusCode::BAD_GATEWAY, "Upstream redirect rejected").into_response(),
                    );
                }
                if let Some(hold_id) = hold_id {
                    settle_metered_response(backend, &account_key, guest, hold_id, response).await
                } else {
                    response
                }
            }
            Ok((401, _)) => login_response(&uri, &method),
            Ok((402, _)) => payment_required(&headers, guest),
            Ok((403, _)) => {
                private_no_store((StatusCode::FORBIDDEN, "Account suspended").into_response())
            }
            other => {
                if let Err(err) = &other {
                    log_backend_error("access reserve failed", err);
                }
                private_no_store(
                    (StatusCode::BAD_GATEWAY, "Access service unavailable").into_response(),
                )
            }
        };
        return maybe_clear_session_cookie(resp, clear_cookie);
    }

    // Authenticated non-metered gallery request: already verified live via `/session-context`.
    if auth.is_some() {
        let resp = forward_gallery_request(
            backend,
            cfg,
            &snapshot,
            &uri,
            worker_method,
            &headers,
            body,
            now,
            started_at_ms,
            actor,
            access,
            assertion_flags,
            is_reveal_route,
            clear_cookie,
            false,
        )
        .await;
        return maybe_clear_session_cookie(resp, clear_cookie);
    }

    // Guest non-metered gallery request: check `USER_ACCOUNT` guest gate (`login_required`).
    let g_id = guest_id(&cfg.jwt_secret, &headers);
    let decision = backend
        .account_call(
            &g_id,
            "guest",
            serde_json::to_value(&GuestReq {
                item: None,
                head: method == Method::HEAD,
            })
            .expect("serialize GuestReq"),
        )
        .await;
    let resp = match decision {
        Ok(200) => {
            let allow_public_cache = is_public_cacheable_path(path, true) && !clear_cookie;
            forward_gallery_request(
                backend,
                cfg,
                &snapshot,
                &uri,
                worker_method,
                &headers,
                body,
                now,
                started_at_ms,
                actor,
                access,
                assertion_flags,
                is_reveal_route,
                clear_cookie,
                allow_public_cache,
            )
            .await
        }
        Ok(401) => login_response(&uri, &method),
        Ok(402) => payment_required(&headers, true),
        Ok(403) => private_no_store((StatusCode::FORBIDDEN, "Account suspended").into_response()),
        other => {
            if let Err(err) = &other {
                log_backend_error("access decision failed", err);
            }
            private_no_store(
                (StatusCode::BAD_GATEWAY, "Access service unavailable").into_response(),
            )
        }
    };
    maybe_clear_session_cookie(resp, clear_cookie)
}

// ---------------------------------------------------------------------------
// Comprehensive Host Unit & End-to-End Mock-Backend Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::{HashMap, VecDeque};
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context as TaskContext, Poll, Waker};

    use axum::http::header::CONTENT_TYPE;
    use site_access::{
        AgeGateTrigger, AgeVerificationPolicy, AssuranceLevel, ChargeKind, ContentPolicy,
        GeoPolicy, KeyDomain, LegacySessionClaims, MEDIA_CAP_VERSION, MediaBillingKey,
        MediaCapability, PlaceholderPreset, PolicyAction, PolicyBypass, PolicyRef,
        SESSION_V2_VERSION, SessionV2Claims, builtin_safety_presets, canonical_policy_json,
        derive_domain_secret, sign_legacy_session, sign_media_capability, sign_session_v2,
        verify_admin_assertion, verify_gateway_assertion, verify_guest_session,
    };

    use super::*;
    use crate::auth::ResolvedGatewaySecrets;
    use crate::http_util::{
        HEALTH_PROBE_FALLBACK_USER_AGENT, MeterError, form_field, is_crawler_user_agent,
        is_html_navigation, is_waking_interstitial_path, parse_upstream_origin,
        require_form_urlencoded, sha256_hex,
    };
    use crate::media::{LOCKED_PREVIEW_BLUR, encode_canonical_cap_path};

    const TEST_NOW: u64 = 1_700_000_000;
    const TEST_SITE_SECRET: &str = "test-master-site-secret-at-least-32-bytes-long!!";
    const ETH_WALLET: &str = "0x1111111111111111111111111111111111111111";

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = pin!(fut);
        let waker = Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("mock backend futures must complete synchronously"),
        }
    }

    fn test_upstreams() -> Upstreams {
        Upstreams {
            api: "https://api.gallery.test".into(),
            image: "https://image.gallery.test".into(),
            video: "https://video.gallery.test".into(),
        }
    }

    fn test_resolved_secrets() -> ResolvedGatewaySecrets {
        resolve_gateway_secrets(&GatewaySecretInputs {
            site_secret: Some(TEST_SITE_SECRET),
            ..GatewaySecretInputs::default()
        })
        .expect("resolve from SITE_SECRET")
    }

    fn test_admin_secret() -> Vec<u8> {
        resolve_admin_assertion_secret(None, Some(TEST_SITE_SECRET))
            .expect("resolve AdminAssertion from SITE_SECRET")
    }

    fn test_cfg() -> GatewayConfig {
        let secrets = test_resolved_secrets();
        GatewayConfig {
            jwt_secret: Arc::new(secrets.jwt_secret),
            session_v2_secret: Arc::new(secrets.session_v2_secret),
            gateway_assertion_secret: Arc::new(secrets.gateway_assertion_secret),
            media_cap_secret: Arc::new(secrets.media_cap_secret),
            internal_api_secret: Arc::new(secrets.internal_api_secret),
            guest_session_secret: Arc::new(secrets.guest_session_secret),
            admin_email: None,
            admin_allowed_emails: None,
            visitor_country: Some("US".to_string()),
            cf_access_service_token: Some(Arc::new((
                "svc-id".to_string(),
                "svc-secret".to_string(),
            ))),
            upstreams: Arc::new(test_upstreams()),
        }
    }

    fn sample_safety_policy() -> PublicSitePolicy {
        let mut p = PublicSitePolicy {
            revision: 5,
            min_enforce_rev: 3,
            safety_enabled: true,
            fixed_blur_enabled: true,
            policies: builtin_safety_presets(),
            age_policy: AgeVerificationPolicy::SelfAttestation,
            age_gate_trigger: AgeGateTrigger::JustInTime,
            geo: GeoPolicy {
                blocked_countries: vec!["KP".to_string()],
                block_unknown: false,
                block_tor: true,
            },
            ..PublicSitePolicy::default()
        };
        // `r18` already enables `require_age_18 = true` in builtin presets; keep
        // `sensitive` open to anonymous click-to-reveal in this test fixture so
        // gateway unit tests exercise `le_guest_sid` / `ActorBinding::GuestSession`.
        p.policies[1].bypass.require_gallery_login = false;
        p.policies[1].bypass.require_age_18 = false;
        p.policies[1].bypass.require_current_terms = false;
        p.policies[1].bypass.exclude_anonymous = false;
        p.refresh_policy_digest();
        p
    }

    fn policy_envelope_json(policy: &PublicSitePolicy) -> String {
        let mut cloned = policy.clone();
        cloned.refresh_policy_digest();
        let canonical = canonical_policy_json(&cloned);
        let digest = compute_policy_digest(&cloned);
        format!(r#"{{"policy":{canonical},"digest":"{digest}"}}"#)
    }

    fn form_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_TYPE,
            "application/x-www-form-urlencoded; charset=utf-8"
                .parse()
                .unwrap(),
        );
        h
    }

    #[derive(Debug, Clone)]
    struct RecordedAccountCall {
        do_key: String,
        operation: String,
        payload: serde_json::Value,
    }

    #[derive(Debug, Clone)]
    struct RecordedServiceCall {
        target: ServiceTarget,
        method: worker::Method,
        path_and_query: String,
        headers: Vec<(String, String)>,
        body: Bytes,
    }

    #[derive(Debug, Clone)]
    struct RecordedUpstreamCall {
        url: String,
        method: worker::Method,
        headers: Vec<(String, String)>,
        no_cache: bool,
        preview_blur: Option<PreviewBlurConfig>,
    }

    struct MockBackend {
        now: u64,
        clock_offset_ms: Cell<u64>,
        policy_delay_ms: u64,
        session_delay_ms: u64,
        account_delay_ms: u64,
        rng_counter: Cell<u64>,
        admin_secret_result: std::result::Result<Vec<u8>, String>,
        admin_secret_loads: Cell<usize>,
        policy_envelope: std::result::Result<String, String>,
        session_contexts: HashMap<String, SessionContext>,
        account_statuses: HashMap<String, u16>,
        account_replies: RefCell<VecDeque<std::result::Result<u16, BackendError>>>,
        default_account_status: u16,
        reserve_hold_id: Option<String>,
        facts_rev_responses: HashMap<String, std::result::Result<(u16, String), String>>,
        default_facts_rev: std::result::Result<(u16, String), String>,
        upstream_status: StatusCode,
        upstream_body: &'static str,
        upstream_content_type: Option<&'static str>,
        upstream_etag: Option<&'static str>,
        upstream_content_encoding: Option<&'static str>,
        upstream_cache_control: Option<&'static str>,
        upstream_set_cookie: Option<&'static str>,
        upstream_set_cookies: Vec<&'static str>,
        upstream_cf_resized: Option<&'static str>,
        upstream_error: Option<&'static str>,
        upstream_timed_out: bool,
        health_status: Option<StatusCode>,
        health_timed_out: bool,
        health_error: Option<&'static str>,
        health_body_drained: Cell<usize>,
        sitemap_cache: RefCell<HashMap<String, CachedSitemapEntry>>,
        sitemap_cache_ttls: RefCell<HashMap<String, u32>>,
        account_calls: RefCell<Vec<RecordedAccountCall>>,
        session_calls: RefCell<Vec<(String, Option<String>)>>,
        service_calls: RefCell<Vec<RecordedServiceCall>>,
        upstream_calls: RefCell<Vec<RecordedUpstreamCall>>,
        timeout_calls: RefCell<Vec<(String, u64)>>,
        wakeup_calls: RefCell<Vec<RecordedUpstreamCall>>,
    }

    impl MockBackend {
        fn with_policy(policy: PublicSitePolicy) -> Self {
            let env_json = policy_envelope_json(&policy);
            Self {
                now: TEST_NOW,
                clock_offset_ms: Cell::new(0),
                policy_delay_ms: 0,
                session_delay_ms: 0,
                account_delay_ms: 0,
                rng_counter: Cell::new(1),
                admin_secret_result: Ok(test_admin_secret()),
                admin_secret_loads: Cell::new(0),
                policy_envelope: Ok(env_json),
                session_contexts: HashMap::new(),
                account_statuses: HashMap::new(),
                account_replies: RefCell::default(),
                default_account_status: 200,
                reserve_hold_id: Some("hold-1".to_string()),
                facts_rev_responses: HashMap::new(),
                default_facts_rev: Ok((200, r#"{"facts_rev":7}"#.to_string())),
                upstream_status: StatusCode::OK,
                upstream_body: "upstream body",
                upstream_content_type: None,
                upstream_etag: None,
                upstream_content_encoding: None,
                upstream_cache_control: Some("public, max-age=3600"),
                upstream_set_cookie: None,
                upstream_set_cookies: Vec::new(),
                upstream_cf_resized: Some("internal=ok/q=30 t=0.05"),
                upstream_error: None,
                upstream_timed_out: false,
                health_status: None,
                health_timed_out: false,
                health_error: None,
                health_body_drained: Cell::new(0),
                sitemap_cache: RefCell::new(HashMap::new()),
                sitemap_cache_ttls: RefCell::new(HashMap::new()),
                account_calls: RefCell::new(Vec::new()),
                session_calls: RefCell::new(Vec::new()),
                service_calls: RefCell::new(Vec::new()),
                upstream_calls: RefCell::new(Vec::new()),
                timeout_calls: RefCell::new(Vec::new()),
                wakeup_calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl GatewayBackend for MockBackend {
        fn now_secs(&self) -> u64 {
            self.now
        }

        fn now_ms(&self) -> u64 {
            self.now
                .saturating_mul(1000)
                .saturating_add(self.clock_offset_ms.get())
        }

        fn random_hex_128(&self) -> std::result::Result<String, BackendError> {
            let n = self.rng_counter.get();
            self.rng_counter.set(n + 1);
            Ok(format!("{n:032x}"))
        }

        fn load_admin_assertion_secret(&self) -> std::result::Result<Vec<u8>, BackendError> {
            self.admin_secret_loads
                .set(self.admin_secret_loads.get() + 1);
            self.admin_secret_result
                .clone()
                .map_err(BackendError)
        }

        async fn load_site_policy(&self) -> std::result::Result<SitePolicySnapshot, BackendError> {
            self.clock_offset_ms
                .set(self.clock_offset_ms.get().saturating_add(self.policy_delay_ms));
            match &self.policy_envelope {
                Ok(raw) => parse_site_policy_envelope_v3(raw).map_err(BackendError),
                Err(msg) => Err(BackendError(msg.clone())),
            }
        }

        async fn load_session_context(
            &self,
            do_key: &str,
            sid: Option<&str>,
        ) -> std::result::Result<SessionContext, BackendError> {
            self.clock_offset_ms
                .set(self.clock_offset_ms.get().saturating_add(self.session_delay_ms));
            self.session_calls
                .borrow_mut()
                .push((do_key.to_string(), sid.map(str::to_string)));
            self.session_contexts
                .get(do_key)
                .cloned()
                .ok_or_else(|| BackendError(format!("missing session context for {do_key}")))
        }

        async fn account_call(
            &self,
            do_key: &str,
            operation: &str,
            payload: serde_json::Value,
        ) -> std::result::Result<u16, BackendError> {
            self.clock_offset_ms
                .set(self.clock_offset_ms.get().saturating_add(self.account_delay_ms));
            self.account_calls.borrow_mut().push(RecordedAccountCall {
                do_key: do_key.to_string(),
                operation: operation.to_string(),
                payload,
            });
            if let Some(reply) = self.account_replies.borrow_mut().pop_front() {
                return reply;
            }
            Ok(*self
                .account_statuses
                .get(operation)
                .unwrap_or(&self.default_account_status))
        }

        async fn account_reserve(
            &self,
            do_key: &str,
            operation: &str,
            payload: serde_json::Value,
        ) -> std::result::Result<(u16, Option<String>), BackendError> {
            self.account_calls.borrow_mut().push(RecordedAccountCall {
                do_key: do_key.to_string(),
                operation: operation.to_string(),
                payload,
            });
            let status = *self
                .account_statuses
                .get(operation)
                .unwrap_or(&self.default_account_status);
            Ok((
                status,
                if status == 200 {
                    self.reserve_hold_id.clone()
                } else {
                    None
                },
            ))
        }

        async fn forward_service(
            &self,
            target: ServiceTarget,
            req: ForwardedServiceReq,
        ) -> std::result::Result<Response, BackendError> {
            self.service_calls.borrow_mut().push(RecordedServiceCall {
                target,
                method: req.method,
                path_and_query: req.path_and_query,
                headers: req.headers,
                body: req.body,
            });
            Ok((StatusCode::OK, "service ok").into_response())
        }

        async fn fetch_upstream(
            &self,
            req: UpstreamFetchReq,
        ) -> std::result::Result<Response, BackendError> {
            let is_preview = req.preview_blur.is_some();
            self.upstream_calls.borrow_mut().push(RecordedUpstreamCall {
                url: req.url.to_string(),
                method: req.method,
                headers: req.headers,
                no_cache: req.no_cache,
                preview_blur: req.preview_blur,
            });
            if let Some(err) = self.upstream_error {
                return Err(BackendError(err.to_string()));
            }
            let mut resp = (self.upstream_status, self.upstream_body).into_response();
            if let Some(ct) = self.upstream_content_type {
                resp.headers_mut()
                    .insert("content-type", ct.parse().unwrap());
            }
            if let Some(etag) = self.upstream_etag {
                resp.headers_mut().insert("etag", etag.parse().unwrap());
            }
            if let Some(ce) = self.upstream_content_encoding {
                resp.headers_mut()
                    .insert("content-encoding", ce.parse().unwrap());
            }
            if let Some(cc) = self.upstream_cache_control {
                resp.headers_mut()
                    .insert("cache-control", cc.parse().unwrap());
            }
            if let Some(sc) = self.upstream_set_cookie {
                resp.headers_mut().append("set-cookie", sc.parse().unwrap());
            }
            for sc in &self.upstream_set_cookies {
                resp.headers_mut().append("set-cookie", sc.parse().unwrap());
            }
            if is_preview && let Some(cf_resized) = self.upstream_cf_resized {
                resp.headers_mut()
                    .insert("cf-resized", cf_resized.parse().unwrap());
            }
            Ok(resp)
        }

        async fn fetch_upstream_with_timeout(
            &self,
            req: UpstreamFetchReq,
            timeout_ms: u64,
        ) -> std::result::Result<UpstreamFetchOutcome, BackendError> {
            let url_str = req.url.to_string();
            let is_health = req.url.path() == "/health";
            self.timeout_calls.borrow_mut().push((url_str.clone(), timeout_ms));
            if is_health {
                self.upstream_calls.borrow_mut().push(RecordedUpstreamCall {
                    url: url_str,
                    method: req.method,
                    headers: req.headers,
                    no_cache: req.no_cache,
                    preview_blur: req.preview_blur,
                });
                if self.health_timed_out {
                    return Ok(UpstreamFetchOutcome::TimedOut);
                }
                if let Some(err) = self.health_error {
                    return Err(BackendError(err.to_string()));
                }
                let status = self.health_status.unwrap_or(self.upstream_status);
                let mut resp = (status, "ok").into_response();
                if let Some(sc) = self.upstream_set_cookie {
                    resp.headers_mut().append("set-cookie", sc.parse().unwrap());
                }
                return Ok(UpstreamFetchOutcome::Response(resp));
            }
            if self.upstream_timed_out {
                self.upstream_calls.borrow_mut().push(RecordedUpstreamCall {
                    url: url_str,
                    method: req.method,
                    headers: req.headers,
                    no_cache: req.no_cache,
                    preview_blur: req.preview_blur,
                });
                return Ok(UpstreamFetchOutcome::TimedOut);
            }
            self.fetch_upstream(req)
                .await
                .map(UpstreamFetchOutcome::Response)
        }

        async fn probe_upstream_status_with_timeout(
            &self,
            req: UpstreamFetchReq,
            timeout_ms: u64,
        ) -> std::result::Result<Option<StatusCode>, BackendError> {
            match self.fetch_upstream_with_timeout(req, timeout_ms).await? {
                UpstreamFetchOutcome::Response(resp) => {
                    let status = resp.status();
                    let _ = axum::body::to_bytes(resp.into_body(), 4096).await;
                    self.health_body_drained
                        .set(self.health_body_drained.get() + 1);
                    Ok(Some(status))
                }
                UpstreamFetchOutcome::TimedOut => Ok(None),
            }
        }

        fn spawn_origin_wakeup(&self, req: UpstreamFetchReq) {
            self.wakeup_calls.borrow_mut().push(RecordedUpstreamCall {
                url: req.url.to_string(),
                method: req.method,
                headers: req.headers,
                no_cache: req.no_cache,
                preview_blur: req.preview_blur,
            });
        }

        async fn fetch_facts_rev(
            &self,
            req: UpstreamFetchReq,
        ) -> std::result::Result<(u16, String), BackendError> {
            let path = req.url.path().to_string();
            self.upstream_calls.borrow_mut().push(RecordedUpstreamCall {
                url: req.url.to_string(),
                method: req.method,
                headers: req.headers,
                no_cache: req.no_cache,
                preview_blur: req.preview_blur,
            });
            let outcome = self
                .facts_rev_responses
                .get(&path)
                .unwrap_or(&self.default_facts_rev);
            outcome.clone().map_err(BackendError)
        }

        async fn get_sitemap_cache(
            &self,
            cache_key: &str,
        ) -> std::result::Result<Option<CachedSitemapEntry>, BackendError> {
            Ok(self.sitemap_cache.borrow().get(cache_key).cloned())
        }

        fn put_sitemap_cache(&self, cache_key: &str, entry: CachedSitemapEntry, ttl_secs: u32) {
            self.sitemap_cache
                .borrow_mut()
                .insert(cache_key.to_string(), entry);
            self.sitemap_cache_ttls
                .borrow_mut()
                .insert(cache_key.to_string(), ttl_secs);
        }
    }

    fn cookies_from_headers(headers: &HeaderMap) -> Cookies {
        use axum::http::Request as HttpReq;
        use std::sync::Mutex;
        use tower_service::Service as _;

        let extracted = Arc::new(Mutex::new(None));
        let sink = extracted.clone();
        let mut app = Router::new()
            .fallback(any(move |c: Cookies| {
                let sink = sink.clone();
                async move {
                    *sink.lock().unwrap() = Some(c);
                    StatusCode::OK
                }
            }))
            .layer(CookieManagerLayer::new());

        let mut req_builder = HttpReq::builder().uri("/");
        for v in headers.get_all("cookie") {
            req_builder = req_builder.header("cookie", v);
        }
        let req = req_builder.body(axum::body::Body::empty()).unwrap();
        let _ = block_on(app.call(req)).unwrap();
        extracted.lock().unwrap().take().unwrap()
    }

    fn dispatch(
        backend: &MockBackend,
        cfg: &GatewayConfig,
        method: Method,
        uri: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let cookies = cookies_from_headers(&headers);
        let parsed_uri: Uri = uri.parse().expect("valid test URI");
        block_on(handle_gateway_request(
            backend, cfg, parsed_uri, method, headers, cookies, body,
        ))
    }

    fn make_v2_cookie(cfg: &GatewayConfig, user_id: &str, do_key: &str, sid: &str) -> String {
        let tok = sign_session_v2(
            &SessionV2Claims {
                v: SESSION_V2_VERSION,
                sub: user_id.to_string(),
                do_key: do_key.to_string(),
                sid: sid.to_string(),
                iat: TEST_NOW - 60,
                exp: TEST_NOW + 3600,
            },
            &cfg.session_v2_secret,
        )
        .unwrap();
        format!("{SESSION_COOKIE}={tok}")
    }

    fn make_guest_cookie(cfg: &GatewayConfig, gid: &str) -> String {
        let tok = sign_guest_session(
            &GuestSessionToken {
                v: GUEST_SESSION_VERSION,
                gid: gid.to_string(),
                iat: TEST_NOW - 10,
                exp: TEST_NOW + 3600,
            },
            &cfg.guest_session_secret,
        )
        .unwrap();
        format!("{GUEST_SESSION_COOKIE}={tok}")
    }

    fn make_admin_view_cookie(cfg: &GatewayConfig) -> String {
        let pass = site_access::admin_view_pass(&cfg.jwt_secret, TEST_NOW + site_access::VIEW_TTL);
        format!("{ADMIN_VIEW_COOKIE}={pass}")
    }

    fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    // -----------------------------------------------------------------------
    // 1. HKDF Master Secret (`SITE_SECRET`) & Lazy AdminAssertion Key Loading
    // -----------------------------------------------------------------------

    #[test]
    fn site_secret_hkdf_derives_distinct_domain_keys_and_honors_overrides() {
        let derived = resolve_gateway_secrets(&GatewaySecretInputs {
            site_secret: Some(TEST_SITE_SECRET),
            ..GatewaySecretInputs::default()
        })
        .expect("SITE_SECRET alone must resolve all non-admin domains");

        assert_eq!(
            derived.jwt_secret,
            derive_domain_secret(TEST_SITE_SECRET, KeyDomain::Session).into_bytes()
        );
        assert_eq!(
            derived.session_v2_secret,
            derive_domain_secret(TEST_SITE_SECRET, KeyDomain::Session).into_bytes()
        );
        assert_eq!(
            derived.media_cap_secret,
            derive_domain_secret(TEST_SITE_SECRET, KeyDomain::MediaCap).into_bytes()
        );
        assert_eq!(
            derived.gateway_assertion_secret,
            derive_domain_secret(TEST_SITE_SECRET, KeyDomain::GatewayAssertion).into_bytes()
        );
        assert_eq!(
            derived.internal_api_secret,
            derive_domain_secret(TEST_SITE_SECRET, KeyDomain::InternalApi).into_bytes()
        );
        assert_eq!(
            derived.guest_session_secret,
            derive_domain_secret(TEST_SITE_SECRET, KeyDomain::GuestSession).into_bytes()
        );
        // All distinct domains derive distinct secrets
        assert_ne!(derived.session_v2_secret, derived.media_cap_secret);
        assert_ne!(derived.media_cap_secret, derived.gateway_assertion_secret);
        assert_ne!(derived.gateway_assertion_secret, derived.internal_api_secret);
        assert_ne!(derived.internal_api_secret, derived.guest_session_secret);

        let admin_derived = resolve_admin_assertion_secret(None, Some(TEST_SITE_SECRET)).unwrap();
        assert_eq!(
            admin_derived,
            derive_domain_secret(TEST_SITE_SECRET, KeyDomain::AdminAssertion).into_bytes()
        );
        assert_ne!(admin_derived, derived.gateway_assertion_secret);

        // Explicit per-purpose overrides win over SITE_SECRET
        let overridden = resolve_gateway_secrets(&GatewaySecretInputs {
            site_secret: Some(TEST_SITE_SECRET),
            session_v2_secret: Some("override-sess-v2"),
            media_cap_secret: Some("override-media"),
            gateway_assertion_secret: Some("override-gw"),
            internal_api_secret: Some("override-internal"),
            guest_session_secret: Some("override-guest"),
            jwt_secret: Some("override-jwt"),
            session_secret: None,
        })
        .unwrap();
        assert_eq!(overridden.jwt_secret, b"override-jwt");
        assert_eq!(overridden.session_v2_secret, b"override-sess-v2");
        assert_eq!(overridden.media_cap_secret, b"override-media");
        assert_eq!(overridden.gateway_assertion_secret, b"override-gw");
        assert_eq!(overridden.internal_api_secret, b"override-internal");
        assert_eq!(overridden.guest_session_secret, b"override-guest");
        assert_eq!(
            resolve_admin_assertion_secret(Some("override-admin"), Some(TEST_SITE_SECRET)).unwrap(),
            b"override-admin"
        );

        // Missing both SITE_SECRET and overrides fails closed
        assert!(resolve_gateway_secrets(&GatewaySecretInputs::default()).is_err());
        assert!(resolve_admin_assertion_secret(None, None).is_err());

        // Lazy AdminAssertion loading: gallery routes NEVER touch admin_assertion_secret!
        let mut backend = MockBackend::with_policy(sample_safety_policy());
        backend.admin_secret_result = Err("ADMIN_ASSERTION_SECRET missing".to_string());
        let mut cfg = test_cfg();
        let gallery_resp = dispatch(&backend, &cfg, Method::GET, "/", HeaderMap::new(), Bytes::new());
        assert_eq!(gallery_resp.status(), StatusCode::OK);
        assert_eq!(
            backend.admin_secret_loads.get(),
            0,
            "gallery traffic must NEVER load AdminAssertion secret"
        );

        // `/admin` DOES load AdminAssertion lazily and fails closed (500) if missing!
        cfg.admin_email = Some("ops@gallery.test".to_string());
        let admin_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "/admin/api/settings",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(admin_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(backend.admin_secret_loads.get(), 1);
    }

    // -----------------------------------------------------------------------
    // 2. Zero Implicit Admin Auto-Unlock, ADMIN_ALLOWED_EMAILS & Browse-Pass Isolation
    // -----------------------------------------------------------------------

    #[test]
    fn zero_implicit_admin_auto_unlock_and_browse_pass_isolation() {
        let mut policy = sample_safety_policy();
        // Add an explicit `include_live_admin: true` policy to distinguish browse pass vs live staff
        policy.policies.push(ContentPolicy {
            id: "staff_bypass".into(),
            grant_generation: 1,
            enabled: true,
            priority: 40,
            name: "Staff Bypass".into(),
            preset: PlaceholderPreset::Custom,
            match_expr: "tag:blood".into(),
            except_expr: None,
            default_tag_min: 0.45,
            action: PolicyAction::Block,
            bypass: PolicyBypass {
                include_live_admin: true,
                ..PolicyBypass::default()
            },
        });
        policy.refresh_policy_digest();

        let mut backend = MockBackend::with_policy(policy.clone());
        backend.account_statuses.insert("guest".to_string(), 401);
        let mut cfg = test_cfg();

        // 1. ADMIN_VIEW_COOKIE (browse pass) waives guest wall & billing (`is_billing_waived: true`),
        //    but grants ZERO `direct_grants` and NEVER sets `ActorBinding::LiveAdmin`!
        let mut h = HeaderMap::new();
        h.insert("cookie", make_admin_view_cookie(&cfg).parse().unwrap());
        let resp = dispatch(&backend, &cfg, Method::GET, "/", h, Bytes::new());
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(backend.account_calls.borrow().is_empty(), "browse pass waives guest DO call");
        {
            let up = backend.upstream_calls.borrow();
            let raw = header_value(&up[0].headers, GATEWAY_ASSERTION_HEADER).unwrap();
            let ga = verify_gateway_assertion(
                raw,
                &cfg.gateway_assertion_secret,
                GATEWAY_ASSERTION_AUDIENCE,
                TEST_NOW,
                5,
            )
            .unwrap();
            assert!(ga.is_billing_waived);
            assert_eq!(ga.actor, ActorBinding::Anon);
            assert!(
                ga.direct_grants.is_empty(),
                "ADMIN_VIEW_COOKIE MUST NOT grant ANY direct_grants (not even include_live_admin!)"
            );
            assert_eq!(ga.click_eligible, vec![PolicyRef::new("sensitive", 1)]);
        }

        // 2. Live CF Access staff identity (without gallery session):
        //    - Gets `ActorBinding::LiveAdmin { email }`
        //    - Grants ONLY `staff_bypass` (explicit `include_live_admin: true`),
        //      and NEVER implicitly unlocks `r18` or `blood` (`include_live_admin: false`)!
        backend.upstream_calls.borrow_mut().clear();
        cfg.admin_email = Some("Staff@Gallery.Test".to_string());
        let resp2 = dispatch(&backend, &cfg, Method::GET, "/", HeaderMap::new(), Bytes::new());
        assert_eq!(resp2.status(), StatusCode::OK);
        {
            let up = backend.upstream_calls.borrow();
            let raw = header_value(&up[0].headers, GATEWAY_ASSERTION_HEADER).unwrap();
            let ga = verify_gateway_assertion(
                raw,
                &cfg.gateway_assertion_secret,
                GATEWAY_ASSERTION_AUDIENCE,
                TEST_NOW,
                5,
            )
            .unwrap();
            assert!(ga.is_billing_waived);
            assert_eq!(
                ga.actor,
                ActorBinding::LiveAdmin {
                    email: "Staff@Gallery.Test".into()
                }
            );
            assert_eq!(ga.direct_grants, vec![PolicyRef::new("staff_bypass", 1)]);
            assert!(!ga.direct_grants.contains(&PolicyRef::new("r18", 1)));
            assert!(!ga.direct_grants.contains(&PolicyRef::new("blood", 1)));
        }
    }

    #[test]
    fn admin_allowed_emails_restricts_admin_routes_and_live_admin_email() {
        let mut policy = sample_safety_policy();
        policy.policies[2].bypass.include_live_admin = true;
        policy.refresh_policy_digest();

        let backend = MockBackend::with_policy(policy);
        let mut cfg = test_cfg();
        cfg.admin_allowed_emails = parse_admin_allowed_emails(Some(
            "  Alice@Gallery.Test , bob@gallery.test ",
        ))
        .map(Arc::new);

        // Malformed non-empty allowlist (e.g. ",,,") fails closed!
        assert_eq!(
            filter_allowed_admin_email(
                Some("alice@gallery.test"),
                parse_admin_allowed_emails(Some(",,,")).as_deref()
            ),
            None
        );

        // Non-listed CF Access email -> rejected (403) on `/admin` AND denied `live_admin_email`!
        cfg.admin_email = Some("eve@gallery.test".to_string());
        assert_eq!(cfg.live_admin_email(), None);
        assert_eq!(
            dispatch(&backend, &cfg, Method::GET, "/admin", HeaderMap::new(), Bytes::new()).status(),
            StatusCode::FORBIDDEN
        );
        let r_gallery = dispatch(&backend, &cfg, Method::GET, "/", HeaderMap::new(), Bytes::new());
        assert_eq!(r_gallery.status(), StatusCode::OK);
        {
            let up = backend.upstream_calls.borrow();
            let raw = header_value(&up[0].headers, GATEWAY_ASSERTION_HEADER).unwrap();
            let ga = verify_gateway_assertion(
                raw,
                &cfg.gateway_assertion_secret,
                GATEWAY_ASSERTION_AUDIENCE,
                TEST_NOW,
                5,
            )
            .unwrap();
            assert_eq!(ga.actor, ActorBinding::Anon);
            assert!(!ga.is_billing_waived);
            assert!(ga.direct_grants.is_empty());
        }

        // Case-insensitive match in `ADMIN_ALLOWED_EMAILS` -> allowed on `/admin` AND `LiveAdmin`!
        cfg.admin_email = Some("ALICE@gallery.test".to_string());
        assert_eq!(cfg.live_admin_email(), Some("ALICE@gallery.test"));
        assert_eq!(
            dispatch(&backend, &cfg, Method::GET, "/admin", HeaderMap::new(), Bytes::new()).status(),
            StatusCode::OK
        );
        backend.upstream_calls.borrow_mut().clear();
        let r_staff = dispatch(&backend, &cfg, Method::GET, "/", HeaderMap::new(), Bytes::new());
        assert_eq!(r_staff.status(), StatusCode::OK);
        let up = backend.upstream_calls.borrow();
        let raw = header_value(&up[0].headers, GATEWAY_ASSERTION_HEADER).unwrap();
        let ga = verify_gateway_assertion(
            raw,
            &cfg.gateway_assertion_secret,
            GATEWAY_ASSERTION_AUDIENCE,
            TEST_NOW,
            5,
        )
        .unwrap();
        assert_eq!(
            ga.actor,
            ActorBinding::LiveAdmin {
                email: "ALICE@gallery.test".into()
            }
        );
        assert_eq!(ga.direct_grants, vec![PolicyRef::new("blood", 1)]);
    }

    // -----------------------------------------------------------------------
    // 3. Strict Policy v3 Decoding, Geo-Block & `/internal/*` Protection
    // -----------------------------------------------------------------------

    #[test]
    fn site_policy_rejects_legacy_schema_rules_malformed_and_bad_digest_fail_closed() {
        let cfg = test_cfg();

        let bad_envelopes = [
            // Missing schema_version + legacy rules
            r#"{"policy":{"revision":1,"safety_enabled":true,"rules":[]},"digest":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
            // schema_version: 2
            r#"{"policy":{"schema_version":2,"revision":1,"safety_enabled":true},"digest":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
            // Tampered envelope digest
            &policy_envelope_json(&sample_safety_policy())
                .replace(&compute_policy_digest(&sample_safety_policy()), &"0".repeat(64)),
            // Malformed JSON
            "not-json",
        ];

        for raw in bad_envelopes {
            let mut backend = MockBackend::with_policy(sample_safety_policy());
            backend.policy_envelope = Ok(raw.to_string());
            let resp = dispatch(&backend, &cfg, Method::GET, "/", HeaderMap::new(), Bytes::new());
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                resp.headers().get("cache-control").unwrap(),
                "private, no-store"
            );
        }
    }

    #[test]
    fn geo_block_enforces_cf_country_ignores_spoofed_header_and_exempts_admin() {
        let mut policy = sample_safety_policy();
        policy.geo = GeoPolicy {
            blocked_countries: vec!["KP".to_string()],
            block_unknown: true,
            block_tor: true,
        };
        policy.refresh_policy_digest();
        let backend = MockBackend::with_policy(policy);

        let mut cfg = test_cfg();
        cfg.visitor_country = Some("KP".to_string());
        let mut hdrs = HeaderMap::new();
        hdrs.insert("cf-ipcountry", "US".parse().unwrap());
        hdrs.insert("cookie", make_admin_view_cookie(&cfg).parse().unwrap());
        let resp = dispatch(&backend, &cfg, Method::GET, "/", hdrs, Bytes::new());
        assert_eq!(resp.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert_eq!(
            resp.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        assert!(backend.upstream_calls.borrow().is_empty());

        for country in [Some("T1"), Some("XX"), None] {
            cfg.visitor_country = country.map(str::to_string);
            let mut h = HeaderMap::new();
            h.insert("cf-ipcountry", "US".parse().unwrap());
            let r = dispatch(&backend, &cfg, Method::GET, "/robots.txt", h, Bytes::new());
            assert_eq!(r.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        }

        // `/admin` exempt from geo-block
        cfg.visitor_country = Some("KP".to_string());
        cfg.admin_email = Some("ops@gallery.test".to_string());
        let admin_resp =
            dispatch(&backend, &cfg, Method::GET, "/admin", HeaderMap::new(), Bytes::new());
        assert_eq!(admin_resp.status(), StatusCode::OK);
    }

    #[test]
    fn raw_images_videos_and_internal_routes_blocked_with_404() {
        let backend = MockBackend::with_policy(sample_safety_policy());
        let mut cfg = test_cfg();
        cfg.admin_email = Some("ops@gallery.test".to_string());

        for (m, p) in [
            (Method::GET, "/images/a.webp"),
            (Method::GET, "/videos/clip.mp4"),
            (Method::GET, "/internal/facts-rev/image/42"),
            (Method::POST, "/internal/validate-safety-catalog"),
            (Method::GET, "/user/admin"),
            (Method::POST, "/user/admin/settings"),
        ] {
            let mut h = HeaderMap::new();
            h.insert("cookie", make_admin_view_cookie(&cfg).parse().unwrap());
            let r = dispatch(&backend, &cfg, m, p, h, Bytes::new());
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "must 404 {p}");
            assert_eq!(
                r.headers().get("cache-control").unwrap(),
                "private, no-store"
            );
        }
        assert!(backend.upstream_calls.borrow().is_empty());
    }

    // -----------------------------------------------------------------------
    // 4. `POST /api/safety/reveal` CSRF & `le_guest_sid` Minting
    // -----------------------------------------------------------------------

    #[test]
    fn safety_reveal_enforces_csrf_mints_guest_session_and_reuses_existing_cookie() {
        let policy = sample_safety_policy();
        let mut backend = MockBackend::with_policy(policy);
        backend.account_statuses.insert("guest".to_string(), 200);
        let cfg = test_cfg();

        let body = Bytes::from_static(br#"{"kind":"image","asset_id":42,"policy_rev":5}"#);

        // 1. Missing Origin -> 403
        let mut no_origin = HeaderMap::new();
        no_origin.insert("x-requested-with", "fetch".parse().unwrap());
        assert_eq!(
            dispatch(
                &backend,
                &cfg,
                Method::POST,
                "https://gallery.test/api/safety/reveal",
                no_origin,
                body.clone(),
            )
            .status(),
            StatusCode::FORBIDDEN
        );

        // 2. Missing X-Requested-With: fetch -> 403
        let mut no_xrw = HeaderMap::new();
        no_xrw.insert("origin", "https://gallery.test".parse().unwrap());
        assert_eq!(
            dispatch(
                &backend,
                &cfg,
                Method::POST,
                "https://gallery.test/api/safety/reveal",
                no_xrw,
                body.clone(),
            )
            .status(),
            StatusCode::FORBIDDEN
        );

        // 3. GET /api/safety/reveal -> 405
        assert_eq!(
            dispatch(
                &backend,
                &cfg,
                Method::GET,
                "https://gallery.test/api/safety/reveal",
                HeaderMap::new(),
                Bytes::new(),
            )
            .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert!(backend.upstream_calls.borrow().is_empty());

        // 4. Valid guest POST /api/safety/reveal without le_guest_sid (even with spoofed X-Forwarded-Proto: http!):
        //    mints fresh le_guest_sid, passes ActorBinding::GuestSession in ga3., sets HttpOnly Secure cookie,
        //    and ignores untrusted X-Forwarded-Proto: http (forwards x-forwarded-proto: https)!
        let mut ok_hdrs = HeaderMap::new();
        ok_hdrs.insert("origin", "https://gallery.test".parse().unwrap());
        ok_hdrs.insert("x-requested-with", "fetch".parse().unwrap());
        ok_hdrs.insert("x-forwarded-proto", "http".parse().unwrap());
        let resp = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "https://gallery.test/api/safety/reveal",
            ok_hdrs.clone(),
            body.clone(),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("cache-control").unwrap(), "private, no-store");
        let sc = resp
            .headers()
            .get("set-cookie")
            .expect("must set le_guest_sid")
            .to_str()
            .unwrap();
        assert!(sc.starts_with("__Host-le_guest_sid=gs1."));
        assert!(sc.contains("HttpOnly"));
        assert!(sc.contains("SameSite=Lax"));
        assert!(sc.contains("Path=/"));
        assert!(sc.contains("Secure"));

        let cookie_pair = sc.split(';').next().unwrap();
        let raw_guest_tok = cookie_pair.strip_prefix("__Host-le_guest_sid=").unwrap();
        let verified_guest =
            verify_guest_session(raw_guest_tok, &cfg.guest_session_secret, TEST_NOW).unwrap();

        {
            let up = backend.upstream_calls.borrow();
            assert_eq!(up.len(), 1);
            assert_eq!(
                header_value(&up[0].headers, "x-forwarded-proto"),
                Some("https"),
                "untrusted X-Forwarded-Proto: http on HTTPS request must never spoof forwarded proto"
            );
            let ga = verify_gateway_assertion(
                header_value(&up[0].headers, GATEWAY_ASSERTION_HEADER).unwrap(),
                &cfg.gateway_assertion_secret,
                GATEWAY_ASSERTION_AUDIENCE,
                TEST_NOW,
                5,
            )
            .unwrap();
            assert_eq!(
                ga.actor,
                ActorBinding::GuestSession {
                    gid: verified_guest.gid.clone()
                }
            );
            assert!(ga.direct_grants.is_empty());
            assert_eq!(ga.click_eligible, vec![PolicyRef::new("sensitive", 1)]);
        }

        // 5. Subsequent reveal with existing valid `le_guest_sid` reuses same gid and does NOT re-mint Set-Cookie
        backend.upstream_calls.borrow_mut().clear();
        ok_hdrs.insert("cookie", cookie_pair.parse().unwrap());
        let resp2 = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "https://gallery.test/api/safety/reveal",
            ok_hdrs,
            body,
        );
        assert_eq!(resp2.status(), StatusCode::OK);
        assert!(resp2.headers().get("set-cookie").is_none());
        let up = backend.upstream_calls.borrow();
        let ga2 = verify_gateway_assertion(
            header_value(&up[0].headers, GATEWAY_ASSERTION_HEADER).unwrap(),
            &cfg.gateway_assertion_secret,
            GATEWAY_ASSERTION_AUDIENCE,
            TEST_NOW,
            5,
        )
        .unwrap();
        assert_eq!(
            ga2.actor,
            ActorBinding::GuestSession {
                gid: verified_guest.gid
            }
        );
        // le_guest_sid must be stripped from forwarded Cookie header to APP_ORIGIN
        assert_eq!(header_value(&up[0].headers, "cookie"), None);
    }

    // -----------------------------------------------------------------------
    // 5. MediaCapability v3 Redemption, `facts_rev`, `revealed_refs`, and Preview Blur
    // -----------------------------------------------------------------------

    #[test]
    fn media_cap_v3_rejects_v1_and_enforces_facts_rev_even_on_anon_caps_and_range() {
        let policy = sample_safety_policy();
        let mut backend = MockBackend::with_policy(policy);
        let cfg = test_cfg();

        // 1. Reject legacy v1 token BEFORE any origin or DO call
        let legacy_v1 = "eyJ2IjoxLCJraW5kIjoiaW1hZ2UiLCJpZCI6NDJ9.fake_sig";
        assert_eq!(
            dispatch(
                &backend,
                &cfg,
                Method::GET,
                &format!("/media/image/42?cap={legacy_v1}"),
                HeaderMap::new(),
                Bytes::new(),
            )
            .status(),
            StatusCode::FORBIDDEN
        );
        assert!(backend.upstream_calls.borrow().is_empty());
        assert!(backend.account_calls.borrow().is_empty());

        // 2. Public Anon cap (matched_blocks=[], matched_blurs=[]):
        //    STILL queries `/internal/facts-rev/image/42` when safety_enabled == true!
        let anon_cap = MediaCapability {
            v: MEDIA_CAP_VERSION,
            aud: MEDIA_CAP_AUDIENCE.into(),
            kind: MediaCapKind::Image,
            asset_id: 42,
            immutable_locator: "2026/01/pic_42.webp".into(),
            facts_rev: 7,
            policy_rev: 5,
            actor_binding: ActorBinding::Anon,
            matched_blocks: vec![],
            matched_blurs: vec![],
            revealed_refs: vec![],
            exp: TEST_NOW + 300,
        };
        let anon_tok = sign_media_capability(&anon_cap, &cfg.media_cap_secret).unwrap();

        // 2a. facts_rev mismatch (8 != 7) on Anon cap (even with Range header!) -> 403, ZERO billing!
        backend.default_facts_rev = Ok((200, r#"{"facts_rev":8}"#.to_string()));
        let mut range_hdrs = HeaderMap::new();
        range_hdrs.insert("range", "bytes=0-1023".parse().unwrap());
        let stale_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &format!("/media/image/42?cap={anon_tok}"),
            range_hdrs.clone(),
            Bytes::new(),
        );
        assert_eq!(stale_resp.status(), StatusCode::FORBIDDEN);
        assert!(backend.account_calls.borrow().is_empty());
        {
            let up = backend.upstream_calls.borrow();
            assert_eq!(up.len(), 1);
            assert_eq!(up[0].method, worker::Method::Get);
            assert!(up[0].no_cache);
            assert_eq!(
                up[0].url,
                "https://api.gallery.test/internal/facts-rev/image/42"
            );
            // Verify facts-rev request carries valid ga3. X-Gateway-Assertion + CF Access service token
            assert!(
                header_value(&up[0].headers, GATEWAY_ASSERTION_HEADER)
                    .unwrap()
                    .starts_with("ga3.")
            );
            assert_eq!(header_value(&up[0].headers, "cf-access-client-id"), Some("svc-id"));
        }

        // 2b. Origin 404 on facts-rev -> 403
        backend.default_facts_rev = Ok((404, String::new()));
        assert_eq!(
            dispatch(
                &backend,
                &cfg,
                Method::HEAD,
                &format!("/media/image/42?cap={anon_tok}"),
                HeaderMap::new(),
                Bytes::new(),
            )
            .status(),
            StatusCode::FORBIDDEN
        );

        // 2c. Origin 500 or transport error on facts-rev -> fail closed 503
        backend.default_facts_rev = Ok((500, String::new()));
        assert_eq!(
            dispatch(
                &backend,
                &cfg,
                Method::GET,
                &format!("/media/image/42?cap={anon_tok}"),
                HeaderMap::new(),
                Bytes::new(),
            )
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        backend.default_facts_rev = Err("timeout".to_string());
        assert_eq!(
            dispatch(
                &backend,
                &cfg,
                Method::GET,
                &format!("/media/image/42?cap={anon_tok}"),
                HeaderMap::new(),
                Bytes::new(),
            )
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(backend.account_calls.borrow().is_empty());

        // 2d. Matching facts_rev == 7 -> 200 OK with Range forwarded and private, no-store!
        backend.default_facts_rev = Ok((200, r#"{"facts_rev":7}"#.to_string()));
        backend.upstream_calls.borrow_mut().clear();
        let ok = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &format!("/media/image/42?cap={anon_tok}"),
            range_hdrs,
            Bytes::new(),
        );
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers().get("cache-control").unwrap(), "private, no-store");
        // Media GET uses reserve-guest -> commit-guest hold with canonical media_path (Cycle 2 D-1/D-11)
        {
            let calls = backend.account_calls.borrow();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0].operation, "reserve-guest");
            assert_eq!(calls[0].payload["item"]["path"], "media:image:42");
            assert_eq!(
                calls[0].payload["item"]["media_path"],
                "/images/2026/01/pic_42.webp"
            );
            assert_eq!(calls[1].operation, "commit-guest");
        }
        assert_eq!(backend.upstream_calls.borrow().len(), 2);
        assert_eq!(
            backend.upstream_calls.borrow()[1].url,
            "https://image.gallery.test/2026/01/pic_42.webp"
        );
        assert_eq!(
            header_value(&backend.upstream_calls.borrow()[1].headers, "range"),
            Some("bytes=0-1023")
        );
    }

    #[test]
    fn media_cap_v3_enforces_revealed_refs_intersect_live_click_eligible_and_preview_fail_closed() {
        let mut policy = sample_safety_policy();
        policy.policies[1].bypass.exclude_countries = vec!["GB".into()];
        policy.refresh_policy_digest();

        let mut backend = MockBackend::with_policy(policy.clone());
        let mut cfg = test_cfg();

        let gid = "gs_0123456789abcdef0123456789abcdef";
        let blur_ref = PolicyRef::new("sensitive", 1);
        let revealed_cap = MediaCapability {
            v: MEDIA_CAP_VERSION,
            aud: MEDIA_CAP_AUDIENCE.into(),
            kind: MediaCapKind::Image,
            asset_id: 88,
            immutable_locator: "2026/01/blur_88.webp".into(),
            facts_rev: 7,
            policy_rev: 5,
            actor_binding: ActorBinding::GuestSession { gid: gid.into() },
            matched_blocks: vec![],
            matched_blurs: vec![blur_ref.clone()],
            revealed_refs: vec![blur_ref.clone()],
            exp: TEST_NOW + 600,
        };
        let tok = sign_media_capability(&revealed_cap, &cfg.media_cap_secret).unwrap();

        let mut guest_hdrs = HeaderMap::new();
        guest_hdrs.insert("cookie", make_guest_cookie(&cfg, gid).parse().unwrap());

        // 1. Country US + matching le_guest_sid + facts_rev 7 -> 200 OK
        let ok = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &format!("/media/image/88?cap={tok}"),
            guest_hdrs.clone(),
            Bytes::new(),
        );
        assert_eq!(ok.status(), StatusCode::OK);

        // 2. Country switches to excluded GB -> `live_click_eligible` no longer contains `sensitive@1`
        //    -> previously minted revealed cap IMMEDIATELY DENIED (403, ZERO billing)!
        backend.account_calls.borrow_mut().clear();
        cfg.visitor_country = Some("GB".into());
        let geo_denied = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &format!("/media/image/88?cap={tok}"),
            guest_hdrs.clone(),
            Bytes::new(),
        );
        assert_eq!(geo_denied.status(), StatusCode::FORBIDDEN);
        assert!(backend.account_calls.borrow().is_empty());

        // 3. Different guest session cookie -> actor mismatch -> 403
        cfg.visitor_country = Some("US".into());
        let mut other_guest = HeaderMap::new();
        other_guest.insert(
            "cookie",
            make_guest_cookie(&cfg, "gs_ffffffffffffffffffffffffffffffff")
                .parse()
                .unwrap(),
        );
        assert_eq!(
            dispatch(
                &backend,
                &cfg,
                Method::GET,
                &format!("/media/image/88?cap={tok}"),
                other_guest,
                Bytes::new(),
            )
            .status(),
            StatusCode::FORBIDDEN
        );

        // 4. Preview capability checks:
        let preview_cap = MediaCapability {
            v: MEDIA_CAP_VERSION,
            aud: MEDIA_CAP_AUDIENCE.into(),
            kind: MediaCapKind::Preview,
            asset_id: 88,
            immutable_locator: "2026/01/blur_88.webp".into(),
            facts_rev: 7,
            policy_rev: 5,
            actor_binding: ActorBinding::GuestSession { gid: gid.into() },
            matched_blocks: vec![],
            matched_blurs: vec![blur_ref],
            revealed_refs: vec![],
            exp: TEST_NOW + 600,
        };
        let ptok = sign_media_capability(&preview_cap, &cfg.media_cap_secret).unwrap();

        // 4a. With fixed_blur_enabled == true and cf-resized: internal=ok -> 200 OK, locked blur,
        //     Range/If-Range and conditional validator headers stripped!
        backend.upstream_calls.borrow_mut().clear();
        let mut preview_hdrs = guest_hdrs.clone();
        preview_hdrs.insert("range", "bytes=0-100".parse().unwrap());
        preview_hdrs.insert("if-range", "\"etag-1\"".parse().unwrap());
        preview_hdrs.insert("if-none-match", "\"etag-1\"".parse().unwrap());
        preview_hdrs.insert(
            "if-modified-since",
            "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap(),
        );
        preview_hdrs.insert("if-match", "\"etag-1\"".parse().unwrap());
        preview_hdrs.insert(
            "if-unmodified-since",
            "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap(),
        );
        preview_hdrs.insert("accept", "image/webp,*/*".parse().unwrap());
        let p_ok = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &format!("/media/preview/88?cap={ptok}&blur=0"),
            preview_hdrs,
            Bytes::new(),
        );
        assert_eq!(p_ok.status(), StatusCode::OK);
        {
            let up = backend.upstream_calls.borrow();
            // Preview queries /internal/facts-rev/image/88 (NOT /preview/88!)
            assert_eq!(up[0].url, "https://api.gallery.test/internal/facts-rev/image/88");
            assert_eq!(up[1].preview_blur, Some(LOCKED_PREVIEW_BLUR));
            for stripped in [
                "range",
                "if-range",
                "if-none-match",
                "if-modified-since",
                "if-match",
                "if-unmodified-since",
            ] {
                assert_eq!(
                    header_value(&up[1].headers, stripped),
                    None,
                    "Preview must strip {stripped}"
                );
            }
            assert_eq!(
                header_value(&up[1].headers, "accept"),
                Some("image/webp,*/*")
            );
        }

        // 4b. Transform unavailable (missing cf-resized) or error (`err=9524`) -> 502 Bad Gateway!
        backend.upstream_cf_resized = None;
        let p_no_hdr = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &format!("/media/preview/88?cap={ptok}"),
            guest_hdrs.clone(),
            Bytes::new(),
        );
        assert_eq!(p_no_hdr.status(), StatusCode::BAD_GATEWAY);

        backend.upstream_cf_resized = Some("err=9524");
        let p_err = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &format!("/media/preview/88?cap={ptok}"),
            guest_hdrs.clone(),
            Bytes::new(),
        );
        assert_eq!(p_err.status(), StatusCode::BAD_GATEWAY);

        // 4c. When fixed_blur_enabled == false -> immediate 403 with ZERO origin/DO calls!
        policy.fixed_blur_enabled = false;
        policy.refresh_policy_digest();
        backend.policy_envelope = Ok(policy_envelope_json(&policy));
        backend.account_calls.borrow_mut().clear();
        backend.upstream_calls.borrow_mut().clear();
        let p_disabled = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &format!("/media/preview/88?cap={ptok}"),
            guest_hdrs,
            Bytes::new(),
        );
        assert_eq!(p_disabled.status(), StatusCode::FORBIDDEN);
        assert!(backend.account_calls.borrow().is_empty());
        assert!(backend.upstream_calls.borrow().is_empty());
    }

    // -----------------------------------------------------------------------
    // 6. AdminAssertion v2 Signing & Method/Target/Body-Hash/Nonce Binding
    // -----------------------------------------------------------------------

    #[test]
    fn admin_route_signs_v2_assertion_bound_to_method_target_body_hash_and_unique_jti() {
        let backend = MockBackend::with_policy(sample_safety_policy());
        let mut cfg = test_cfg();
        cfg.admin_email = Some("ops@gallery.test".to_string());

        let body = Bytes::from_static(br#"{"safety_enabled":true,"revision":6}"#);
        let mut hdrs = HeaderMap::new();
        // Client attempts to smuggle spoofed admin assertion — must be stripped & replaced with single valid aa2.!
        hdrs.insert(ADMIN_ASSERTION_HEADER, "aa2.forged.sig".parse().unwrap());
        hdrs.insert("content-type", "application/json".parse().unwrap());

        let r1 = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "/admin/api/policy?draft=1",
            hdrs.clone(),
            body.clone(),
        );
        assert_eq!(r1.status(), StatusCode::OK);

        let r2 = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "/admin/api/policy?draft=1",
            hdrs,
            body.clone(),
        );
        assert_eq!(r2.status(), StatusCode::OK);

        let aa1 = {
            let calls = backend.service_calls.borrow();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0].target, ServiceTarget::AdminDashboard);
            assert_eq!(calls[0].method, worker::Method::Post);
            assert_eq!(calls[0].path_and_query, "/admin/api/policy?draft=1");
            assert_eq!(calls[0].body, body);

            // Exactly ONE X-Gallery-Admin-Assertion header forwarded
            let count_aa = calls[0]
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(ADMIN_ASSERTION_HEADER))
                .count();
            assert_eq!(count_aa, 1);

            let aa1 = header_value(&calls[0].headers, ADMIN_ASSERTION_HEADER)
                .unwrap()
                .to_string();
            let aa2 = header_value(&calls[1].headers, ADMIN_ASSERTION_HEADER)
                .unwrap()
                .to_string();
            assert!(aa1.starts_with("aa2."));

            let secret = test_admin_secret();
            let c1 = verify_admin_assertion(
                &aa1,
                &secret,
                ADMIN_ASSERTION_AUDIENCE,
                "POST",
                "/admin/api/policy?draft=1",
                &body,
                TEST_NOW,
                5,
            )
            .expect("valid AdminAssertion v2");
            let c2 = verify_admin_assertion(
                &aa2,
                &secret,
                ADMIN_ASSERTION_AUDIENCE,
                "POST",
                "/admin/api/policy?draft=1",
                &body,
                TEST_NOW,
                5,
            )
            .expect("valid second AdminAssertion v2");

            assert_eq!(c1.email, "ops@gallery.test");
            assert_eq!(c1.m, "POST");
            assert_eq!(c1.p, "/admin/api/policy?draft=1");
            assert_eq!(c1.bh, site_access::sha256_hex(&body));
            assert_eq!(c1.jti.len(), 32);
            assert_ne!(c1.jti, c2.jti, "each admin request must mint a unique jti nonce");

            // Wrong method / wrong target / tampered body must all fail verification!
            assert!(
                verify_admin_assertion(
                    &aa1,
                    &secret,
                    ADMIN_ASSERTION_AUDIENCE,
                    "DELETE",
                    "/admin/api/policy?draft=1",
                    &body,
                    TEST_NOW,
                    5,
                )
                .is_err()
            );
            assert!(
                verify_admin_assertion(
                    &aa1,
                    &secret,
                    ADMIN_ASSERTION_AUDIENCE,
                    "POST",
                    "/admin/api/policy?draft=2",
                    &body,
                    TEST_NOW,
                    5,
                )
                .is_err()
            );
            assert!(
                verify_admin_assertion(
                    &aa1,
                    &secret,
                    ADMIN_ASSERTION_AUDIENCE,
                    "POST",
                    "/admin/api/policy?draft=1",
                    br#"{"safety_enabled":false}"#,
                    TEST_NOW,
                    5,
                )
                .is_err()
            );
            aa1
        };

        // Non-`/admin` routes strip spoofed `X-Gallery-Admin-Assertion`!
        let mut spoof = HeaderMap::new();
        spoof.insert(ADMIN_ASSERTION_HEADER, aa1.parse().unwrap());
        let user_resp = dispatch(&backend, &cfg, Method::GET, "/user/account", spoof.clone(), Bytes::new());
        assert_eq!(user_resp.status(), StatusCode::OK);
        assert_eq!(
            header_value(&backend.service_calls.borrow().last().unwrap().headers, ADMIN_ASSERTION_HEADER),
            None
        );
        let gallery_resp = dispatch(&backend, &cfg, Method::GET, "/", spoof, Bytes::new());
        assert_eq!(gallery_resp.status(), StatusCode::OK);
        assert_eq!(
            header_value(&backend.upstream_calls.borrow().last().unwrap().headers, ADMIN_ASSERTION_HEADER),
            None
        );
    }

    // -----------------------------------------------------------------------
    // 7. Retained Core Session, Metering, Routing & Sanitization Tests
    // -----------------------------------------------------------------------

    #[test]
    fn restricted_user_media_enforces_age_terms_generation_ban_suspended_and_zero_charge() {
        let mut policy = sample_safety_policy();
        policy.age_policy = AgeVerificationPolicy::StrictProviderVerified18;
        policy.refresh_policy_digest();
        let terms_v = policy.legal.terms_version;
        let terms_d = policy.legal.terms_digest.clone();

        let do_key = "usr:550e8400-e29b-41d4-a716-446655440000";
        let user_id = "user-42";
        let sid = "sid-live-1";
        let cfg = test_cfg();

        let restricted_cap = MediaCapability {
            v: MEDIA_CAP_VERSION,
            aud: MEDIA_CAP_AUDIENCE.into(),
            kind: MediaCapKind::Image,
            asset_id: 99,
            immutable_locator: "restricted/item 99.webp".into(),
            facts_rev: 7,
            policy_rev: 5,
            actor_binding: ActorBinding::User {
                sub: user_id.into(),
                sid: sid.into(),
            },
            matched_blocks: vec![PolicyRef::new("r18", 1)],
            matched_blurs: vec![],
            revealed_refs: vec![],
            exp: TEST_NOW + 300,
        };
        let cap_tok = sign_media_capability(&restricted_cap, &cfg.media_cap_secret).unwrap();
        let uri = format!("/media/image/99?cap={cap_tok}");

        let make_hdrs = |cookie: String| {
            let mut h = HeaderMap::new();
            h.insert("cookie", cookie.parse().unwrap());
            h
        };

        let base_ctx = SessionContext {
            active: true,
            banned: false,
            suspended: false,
            sid_valid: true,
            assurance_level: AssuranceLevel::Verified18,
            strict_age_ok: true,
            terms_version_accepted: Some(terms_v),
            terms_digest_accepted: Some(terms_d),
            enabled_switchers: vec![PolicyRef::new("r18", 1)],
            pref_version: 1,
        };

        let denied_cases: Vec<(&str, SessionContext)> = vec![
            (
                "stale grant_generation",
                SessionContext {
                    enabled_switchers: vec![PolicyRef::new("r18", 2)],
                    ..base_ctx.clone()
                },
            ),
            (
                "suspended user",
                SessionContext {
                    suspended: true,
                    ..base_ctx.clone()
                },
            ),
            (
                "banned user",
                SessionContext {
                    banned: true,
                    ..base_ctx.clone()
                },
            ),
            (
                "revoked sid",
                SessionContext {
                    sid_valid: false,
                    ..base_ctx.clone()
                },
            ),
            (
                "insufficient age assurance",
                SessionContext {
                    assurance_level: AssuranceLevel::SelfAttestation,
                    strict_age_ok: false,
                    ..base_ctx.clone()
                },
            ),
            (
                "mismatched terms version",
                SessionContext {
                    terms_version_accepted: Some(terms_v + 1),
                    ..base_ctx.clone()
                },
            ),
        ];

        for (label, ctx) in denied_cases {
            let mut backend = MockBackend::with_policy(policy.clone());
            backend.session_contexts.insert(do_key.to_string(), ctx.clone());
            let resp = dispatch(
                &backend,
                &cfg,
                Method::GET,
                &uri,
                make_hdrs(make_v2_cookie(&cfg, user_id, do_key, sid)),
                Bytes::new(),
            );
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "case: {label}");
            assert!(
                backend.account_calls.borrow().is_empty(),
                "case {label} MUST NOT charge"
            );
            assert!(
                backend.upstream_calls.borrow().is_empty(),
                "case {label} MUST NOT hit origin"
            );
        }

        // Authorized caller -> HEAD uses can-charge, GET uses charge with canonical media:image:99
        let mut backend = MockBackend::with_policy(policy);
        backend.session_contexts.insert(do_key.to_string(), base_ctx);
        let head_r = dispatch(
            &backend,
            &cfg,
            Method::HEAD,
            &uri,
            make_hdrs(make_v2_cookie(&cfg, user_id, do_key, sid)),
            Bytes::new(),
        );
        assert_eq!(head_r.status(), StatusCode::OK);
        assert_eq!(backend.account_calls.borrow()[0].do_key, do_key);
        assert_eq!(backend.account_calls.borrow()[0].operation, "can-charge");
        assert_eq!(
            backend.account_calls.borrow()[0].payload["path"],
            MediaBillingKey::image(99).canonical_key()
        );

        let get_r = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &uri,
            make_hdrs(make_v2_cookie(&cfg, user_id, do_key, sid)),
            Bytes::new(),
        );
        assert_eq!(get_r.status(), StatusCode::OK);
        assert_eq!(backend.account_calls.borrow()[1].operation, "reserve");
        assert_eq!(
            backend.account_calls.borrow()[1].payload["media_path"],
            "/images/restricted/item 99.webp"
        );
        assert_eq!(backend.account_calls.borrow()[2].operation, "commit");
        assert_eq!(
            backend.upstream_calls.borrow().last().unwrap().url,
            "https://image.gallery.test/restricted/item%2099.webp"
        );

        // Upstream 500 on media GET MUST release the hold instead of burning balance (Cycle 2 D-11).
        backend.account_calls.borrow_mut().clear();
        backend.upstream_status = StatusCode::INTERNAL_SERVER_ERROR;
        let err_r = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &uri,
            make_hdrs(make_v2_cookie(&cfg, user_id, do_key, sid)),
            Bytes::new(),
        );
        assert_eq!(err_r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(backend.account_calls.borrow()[0].operation, "reserve");
        assert_eq!(backend.account_calls.borrow()[1].operation, "release");
    }

    #[test]
    fn legacy_session_cutover_and_revoked_v2_session_handling() {
        let policy = sample_safety_policy();
        let mut backend = MockBackend::with_policy(policy);
        backend.session_contexts.insert(
            ETH_WALLET.to_string(),
            SessionContext {
                active: true,
                banned: false,
                suspended: false,
                sid_valid: true,
                ..SessionContext::default()
            },
        );
        let cfg = test_cfg();

        let legacy_tok = sign_legacy_session(
            &LegacySessionClaims {
                sub: ETH_WALLET.to_string(),
                iat: TEST_NOW - 10,
                exp: TEST_NOW + 3600,
            },
            &cfg.jwt_secret,
        )
        .unwrap();
        let mut h = HeaderMap::new();
        h.insert("cookie", format!("{SESSION_COOKIE}={legacy_tok}").parse().unwrap());
        let resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "/api/like_previews?items=post:1",
            h,
            Bytes::new(),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            backend.session_calls.borrow().as_slice(),
            &[(ETH_WALLET.to_string(), None)]
        );
        let ga = verify_gateway_assertion(
            header_value(&backend.upstream_calls.borrow()[0].headers, GATEWAY_ASSERTION_HEADER)
                .unwrap(),
            &cfg.gateway_assertion_secret,
            GATEWAY_ASSERTION_AUDIENCE,
            TEST_NOW,
            5,
        )
        .unwrap();
        assert_eq!(
            ga.actor,
            ActorBinding::User {
                sub: ETH_WALLET.to_string(),
                sid: "legacy".to_string()
            }
        );

        // Revoked v2 session on authenticated route -> 401 + Set-Cookie clearing ue_session!
        backend.session_contexts.insert(
            ETH_WALLET.to_string(),
            SessionContext {
                active: true,
                banned: false,
                suspended: false,
                sid_valid: false,
                ..SessionContext::default()
            },
        );
        let mut h2 = HeaderMap::new();
        h2.insert(
            "cookie",
            make_v2_cookie(&cfg, ETH_WALLET, ETH_WALLET, "revoked-sid")
                .parse()
                .unwrap(),
        );
        let revoked = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "/api/like_previews?items=post:1",
            h2,
            Bytes::new(),
        );
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
        let sc = revoked.headers().get("set-cookie").unwrap().to_str().unwrap();
        assert!(sc.starts_with("__Host-ue_session=;"));
        assert!(sc.contains("Max-Age=0"));
    }

    #[test]
    fn public_legal_seo_static_paths_and_cache_control_rules() {
        let mut backend = MockBackend::with_policy(sample_safety_policy());
        backend.account_statuses.insert("guest".to_string(), 401);
        let cfg = test_cfg();

        for path in [
            "/robots.txt",
            "/pkg/app.wasm",
            "/favicon.ico",
            "/terms",
            "/privacy",
            "/dmca",
            "/content-policy",
        ] {
            let r = dispatch(&backend, &cfg, Method::GET, path, HeaderMap::new(), Bytes::new());
            assert_eq!(r.status(), StatusCode::OK, "expected 200 on {path}");
            let cc = r.headers().get("cache-control").unwrap().to_str().unwrap();
            if path == "/robots.txt" || path.starts_with("/pkg/") {
                assert_eq!(cc, "public, max-age=3600");
            } else {
                assert_eq!(cc, "private, no-store");
            }
        }
        assert_eq!(
            dispatch(&backend, &cfg, Method::GET, "/sitemap.xml", HeaderMap::new(), Bytes::new())
                .status(),
            StatusCode::SEE_OTHER
        );

        backend.account_statuses.insert("guest".to_string(), 200);
        let sitemap = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "/sitemap/1.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(sitemap.status(), StatusCode::OK);
        assert_eq!(
            sitemap.headers().get("cache-control").unwrap(),
            "public, max-age=3600"
        );
        let home = dispatch(&backend, &cfg, Method::GET, "/", HeaderMap::new(), Bytes::new());
        assert_eq!(home.status(), StatusCode::OK);
        assert_eq!(
            home.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
    }

    #[test]
    fn metered_search_retries_the_same_commit_without_refetching() {
        let cfg = test_cfg();
        let mut backend = MockBackend::with_policy(sample_safety_policy());
        let do_key = "usr:550e8400-e29b-41d4-a716-446655440000";
        backend.session_contexts.insert(
            do_key.into(),
            SessionContext {
                active: true,
                sid_valid: true,
                ..SessionContext::default()
            },
        );
        backend.account_replies.get_mut().extend([
            Err(BackendError("connection lost".into())),
            Ok(503),
            Ok(200),
        ]);
        let mut headers = form_headers();
        headers.insert("origin", "https://gallery.test".parse().unwrap());
        headers.insert(
            "cookie",
            make_v2_cookie(&cfg, "user-42", do_key, "sid-1")
                .parse()
                .unwrap(),
        );
        let response = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "https://gallery.test/api/search_by_desc",
            headers,
            Bytes::from_static(b"q=ocean"),
        );
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            block_on(axum::body::to_bytes(response.into_body(), 1024)).unwrap(),
            backend.upstream_body
        );
        let calls = backend.account_calls.borrow();
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[0].operation, "reserve");
        for call in &calls[1..] {
            assert_eq!(call.do_key, do_key);
            assert_eq!(call.operation, "commit");
            assert_eq!(call.payload["hold_id"], "hold-1");
        }
        assert_eq!(backend.upstream_calls.borrow().len(), 1);
    }

    #[test]
    fn metered_media_withholds_the_body_after_persistent_guest_commit_failure() {
        let cfg = test_cfg();
        let policy = sample_safety_policy();
        let cap = MediaCapability {
            v: MEDIA_CAP_VERSION,
            aud: MEDIA_CAP_AUDIENCE.into(),
            kind: MediaCapKind::Image,
            asset_id: 42,
            immutable_locator: "2026/01/pic_42.webp".into(),
            facts_rev: 7,
            policy_rev: policy.revision,
            actor_binding: ActorBinding::Anon,
            matched_blocks: vec![],
            matched_blurs: vec![],
            revealed_refs: vec![],
            exp: TEST_NOW + 300,
        };
        let token = sign_media_capability(&cap, &cfg.media_cap_secret).unwrap();
        let mut backend = MockBackend::with_policy(policy);
        backend.upstream_status = StatusCode::PARTIAL_CONTENT;
        backend.account_statuses.insert("commit-guest".into(), 503);
        let response = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &format!("/media/image/42?cap={token}"),
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["cache-control"], "private, no-store");
        assert_eq!(
            block_on(axum::body::to_bytes(response.into_body(), 1024)).unwrap(),
            "Unable to confirm billing"
        );
        let calls = backend.account_calls.borrow();
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[0].operation, "reserve-guest");
        for call in &calls[1..] {
            assert_eq!(call.do_key, calls[0].do_key);
            assert_eq!(call.operation, "commit-guest");
            assert_eq!(call.payload["hold_id"], "hold-1");
        }
    }

    #[test]
    fn metered_post_search_reserves_commits_on_2xx_and_releases_on_error() {
        let policy = sample_safety_policy();
        let mut backend = MockBackend::with_policy(policy);
        let do_key = "usr:550e8400-e29b-41d4-a716-446655440000";
        backend.session_contexts.insert(
            do_key.to_string(),
            SessionContext {
                active: true,
                banned: false,
                suspended: false,
                sid_valid: true,
                ..SessionContext::default()
            },
        );
        let cfg = test_cfg();

        let mut h = form_headers();
        h.insert("origin", "https://gallery.test".parse().unwrap());
        h.insert(
            "cookie",
            make_v2_cookie(&cfg, "user-42", do_key, "sid-1")
                .parse()
                .unwrap(),
        );

        let ok = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "https://gallery.test/api/search_by_desc",
            h.clone(),
            Bytes::from_static(b"q=ocean"),
        );
        assert_eq!(ok.status(), StatusCode::OK);
        {
            let calls = backend.account_calls.borrow();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0].operation, "reserve");
            assert_eq!(calls[1].operation, "commit");
        }

        backend.account_statuses.insert("commit".into(), 409);
        let unconfirmed = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "https://gallery.test/api/search_by_desc",
            h.clone(),
            Bytes::from_static(b"q=ocean"),
        );
        assert_eq!(unconfirmed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            block_on(axum::body::to_bytes(unconfirmed.into_body(), 1024)).unwrap(),
            "Unable to confirm billing"
        );

        backend.account_calls.borrow_mut().clear();
        backend.upstream_status = StatusCode::INTERNAL_SERVER_ERROR;
        backend.account_statuses.insert("release".into(), 503);
        let err = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "https://gallery.test/api/search_by_desc",
            h,
            Bytes::from_static(b"q=ocean"),
        );
        assert_eq!(err.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let calls = backend.account_calls.borrow();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].operation, "reserve");
        assert_eq!(calls[1].operation, "release");
    }

    #[test]
    fn http_util_canonicalization_sanitization_and_metering_helpers() {
        assert_eq!(
            parse_upstream_origin("  https://api.gallery.test/  ").unwrap(),
            "https://api.gallery.test"
        );
        assert!(parse_upstream_origin("http://api.gallery.test").is_err());
        assert!(is_canonical_path("/media/image/42"));
        assert!(!is_canonical_path("/x/%2e%2e/api/search_advanced_clip"));
        assert!(!is_canonical_path("/%61pi/search_by_image"));
        assert!(!is_canonical_path("/%69nternal/validate-safety-catalog"));
        assert!(!is_canonical_path("/%73itemap.xml"));
        assert!(!is_canonical_path("/api/%2561"));
        assert!(!is_canonical_path("/api/foo%00bar"));
        assert!(should_strip_api_request_header("x-internal-secret"));
        assert!(should_strip_api_request_header("Authorization"));
        assert_eq!(
            encode_canonical_cap_path("Demo album/a(1).webp").as_deref(),
            Some("/Demo%20album/a%281%29.webp")
        );
        assert!(build_media_upstream_target(MediaCapKind::Image, "../x.webp", &test_upstreams()).is_err());

        let mut h = HeaderMap::new();
        h.append(
            "cookie",
            "pref=dark; __Host-ue_session=s1; ue_session=legacy; __Host-le_guest_sid=g1; le_guest_sid=g0; __Host-ue_admin_view=a1"
                .parse()
                .unwrap(),
        );
        h.append(
            "cookie",
            "gw_token=old; gw_app=old2; __Host-auth_tx=tx; CF_Authorization=cf; keep=yes"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            sanitize_origin_cookie(&h).as_deref(),
            Some("pref=dark; keep=yes")
        );

        let form = form_headers();
        assert_eq!(
            form_field(&Bytes::from_static(b"limit=20&%71=cat+ears"), "q").as_deref(),
            Some("cat ears")
        );
        let mut mixed_dup = form_headers();
        mixed_dup.append(CONTENT_TYPE, "application/json".parse().unwrap());
        assert!(require_form_urlencoded(&mixed_dup).is_err());

        let sim = metered_item(
            &Method::POST,
            "/api/search_similar",
            &form,
            &Bytes::from_static(b"q=+42+"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(sim.kind, ChargeKind::EmbedSearch);
        assert_eq!(sim.path, format!("search:sim:{}", &sha256_hex("42")[..32]));

        let over_32k = Bytes::from(vec![b'a'; 32 * 1024 + 1]);
        assert_eq!(
            metered_item(&Method::POST, "/api/search_by_desc", &form, &over_32k).unwrap_err(),
            MeterError::PayloadTooLarge
        );
        assert!(browse_route(&Method::POST, "/api/safety/reveal"));
        assert!(!browse_route(&Method::GET, "/api/safety/reveal"));
        assert!(is_https_request(&"https://gallery.test/api/safety/reveal".parse().unwrap()));
        assert!(is_https_request(&"/api/safety/reveal".parse().unwrap()));
        assert!(!is_https_request(&"http://localhost:8787/api/safety/reveal".parse().unwrap()));
        assert_eq!(checked_media_method(&Method::GET), Some(worker::Method::Get));
        assert_eq!(checked_media_method(&Method::POST), None);
    }

    #[test]
    fn hold_wire_types_round_trip() {
        let req = HoldReq {
            hold_id: "hold-123".into(),
        };
        let decoded: HoldReq = serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert_eq!(decoded.hold_id, "hold-123");

        let resp = HoldResp {
            hold_id: Some("hold-123".into()),
        };
        let decoded_resp: HoldResp =
            serde_json::from_str(&serde_json::to_string(&resp).unwrap()).unwrap();
        assert_eq!(decoded_resp.hold_id.as_deref(), Some("hold-123"));
    }

    // -----------------------------------------------------------------------
    // 8. GatewayAssertion v3 Caller Age/Terms Flags & Trusted `cf-ipcountry`
    // -----------------------------------------------------------------------

    #[test]
    fn gateway_assertion_populates_caller_age_verified_and_caller_terms_accepted() {
        let do_key = "usr:550e8400-e29b-41d4-a716-446655440000";
        let user_id = "user-age-terms";
        let sid = "sid-age-terms";

        let decode_last_ga = |backend: &MockBackend, cfg: &GatewayConfig| -> GatewayAssertion {
            let up = backend.upstream_calls.borrow();
            let raw = header_value(&up.last().expect("upstream call").headers, GATEWAY_ASSERTION_HEADER)
                .expect("X-Gateway-Assertion header");
            verify_gateway_assertion(
                raw,
                &cfg.gateway_assertion_secret,
                GATEWAY_ASSERTION_AUDIENCE,
                TEST_NOW,
                5,
            )
            .expect("valid GatewayAssertion v3")
        };

        let mut policy = sample_safety_policy();
        policy.age_policy = AgeVerificationPolicy::SelfAttestation;
        policy.refresh_policy_digest();
        let terms_v = policy.legal.terms_version;
        let terms_d = policy.legal.terms_digest.clone();

        let mut backend = MockBackend::with_policy(policy.clone());
        let mut cfg = test_cfg();

        // 1. Unauthenticated anonymous guest -> false / false
        let resp_anon = dispatch(&backend, &cfg, Method::GET, "/", HeaderMap::new(), Bytes::new());
        assert_eq!(resp_anon.status(), StatusCode::OK);
        let ga_anon = decode_last_ga(&backend, &cfg);
        assert_eq!(ga_anon.actor, ActorBinding::Anon);
        assert!(!ga_anon.caller_age_verified);
        assert!(!ga_anon.caller_terms_accepted);

        // 2. Guest session cookie (`le_guest_sid`) -> false / false
        let mut guest_hdrs = HeaderMap::new();
        guest_hdrs.insert(
            "cookie",
            make_guest_cookie(&cfg, "gs_0123456789abcdef0123456789abcdef")
                .parse()
                .unwrap(),
        );
        let resp_guest = dispatch(&backend, &cfg, Method::GET, "/", guest_hdrs, Bytes::new());
        assert_eq!(resp_guest.status(), StatusCode::OK);
        let ga_guest = decode_last_ga(&backend, &cfg);
        assert!(!ga_guest.caller_age_verified);
        assert!(!ga_guest.caller_terms_accepted);

        // 3. Browse pass (`ADMIN_VIEW_COOKIE`) without user session -> false / false
        let mut pass_hdrs = HeaderMap::new();
        pass_hdrs.insert("cookie", make_admin_view_cookie(&cfg).parse().unwrap());
        let resp_pass = dispatch(&backend, &cfg, Method::GET, "/", pass_hdrs, Bytes::new());
        assert_eq!(resp_pass.status(), StatusCode::OK);
        let ga_pass = decode_last_ga(&backend, &cfg);
        assert!(ga_pass.is_billing_waived);
        assert!(!ga_pass.caller_age_verified);
        assert!(!ga_pass.caller_terms_accepted);

        // 4. Live CF Access staff without gallery session -> false / false
        cfg.admin_email = Some("staff@gallery.test".into());
        let resp_staff = dispatch(&backend, &cfg, Method::GET, "/", HeaderMap::new(), Bytes::new());
        assert_eq!(resp_staff.status(), StatusCode::OK);
        let ga_staff = decode_last_ga(&backend, &cfg);
        assert_eq!(
            ga_staff.actor,
            ActorBinding::LiveAdmin {
                email: "staff@gallery.test".into()
            }
        );
        assert!(!ga_staff.caller_age_verified);
        assert!(!ga_staff.caller_terms_accepted);
        cfg.admin_email = None;

        let make_user_hdrs = || {
            let mut h = HeaderMap::new();
            h.insert(
                "cookie",
                make_v2_cookie(&cfg, user_id, do_key, sid).parse().unwrap(),
            );
            h
        };

        // 5. Authenticated user with AssuranceLevel::None and no terms -> false / false
        let base_ctx = SessionContext {
            active: true,
            banned: false,
            suspended: false,
            sid_valid: true,
            assurance_level: AssuranceLevel::None,
            strict_age_ok: false,
            terms_version_accepted: None,
            terms_digest_accepted: None,
            enabled_switchers: vec![],
            pref_version: 1,
        };
        backend.session_contexts.insert(do_key.into(), base_ctx.clone());
        let resp_unattested = dispatch(&backend, &cfg, Method::GET, "/", make_user_hdrs(), Bytes::new());
        assert_eq!(resp_unattested.status(), StatusCode::OK);
        let ga_unattested = decode_last_ga(&backend, &cfg);
        assert!(!ga_unattested.caller_age_verified);
        assert!(!ga_unattested.caller_terms_accepted);

        // 6. SelfAttestation policy: SelfAttestation + current terms -> true / true
        let self_attested_ctx = SessionContext {
            assurance_level: AssuranceLevel::SelfAttestation,
            terms_version_accepted: Some(terms_v),
            terms_digest_accepted: Some(terms_d.clone()),
            ..base_ctx.clone()
        };
        backend
            .session_contexts
            .insert(do_key.into(), self_attested_ctx.clone());
        let resp_self = dispatch(&backend, &cfg, Method::GET, "/", make_user_hdrs(), Bytes::new());
        assert_eq!(resp_self.status(), StatusCode::OK);
        let ga_self = decode_last_ga(&backend, &cfg);
        assert!(ga_self.caller_age_verified);
        assert!(ga_self.caller_terms_accepted);

        // 7. SelfAttestation + stale terms version OR wrong terms digest -> true / false
        for (label, stale_ctx) in [
            (
                "stale terms version",
                SessionContext {
                    terms_version_accepted: Some(terms_v + 1),
                    ..self_attested_ctx.clone()
                },
            ),
            (
                "wrong terms digest",
                SessionContext {
                    terms_digest_accepted: Some("0".repeat(64)),
                    ..self_attested_ctx.clone()
                },
            ),
        ] {
            backend.session_contexts.insert(do_key.into(), stale_ctx);
            let r = dispatch(&backend, &cfg, Method::GET, "/", make_user_hdrs(), Bytes::new());
            assert_eq!(r.status(), StatusCode::OK, "case: {label}");
            let ga = decode_last_ga(&backend, &cfg);
            assert!(ga.caller_age_verified, "case: {label}");
            assert!(!ga.caller_terms_accepted, "case: {label}");
        }

        // 8. StrictProviderVerified18 policy:
        //    - SelfAttestation -> false / true
        //    - Verified18 with strict_age_ok=false -> false / true
        //    - Verified18 with strict_age_ok=true -> true / true
        policy.age_policy = AgeVerificationPolicy::StrictProviderVerified18;
        policy.refresh_policy_digest();
        backend.policy_envelope = Ok(policy_envelope_json(&policy));

        backend
            .session_contexts
            .insert(do_key.into(), self_attested_ctx.clone());
        assert_eq!(
            dispatch(&backend, &cfg, Method::GET, "/", make_user_hdrs(), Bytes::new()).status(),
            StatusCode::OK
        );
        let ga_strict_self = decode_last_ga(&backend, &cfg);
        assert!(!ga_strict_self.caller_age_verified);
        assert!(ga_strict_self.caller_terms_accepted);

        backend.session_contexts.insert(
            do_key.into(),
            SessionContext {
                assurance_level: AssuranceLevel::Verified18,
                strict_age_ok: false,
                ..self_attested_ctx.clone()
            },
        );
        assert_eq!(
            dispatch(&backend, &cfg, Method::GET, "/", make_user_hdrs(), Bytes::new()).status(),
            StatusCode::OK
        );
        let ga_strict_flag_false = decode_last_ga(&backend, &cfg);
        assert!(!ga_strict_flag_false.caller_age_verified);
        assert!(ga_strict_flag_false.caller_terms_accepted);

        let strict_verified_ctx = SessionContext {
            assurance_level: AssuranceLevel::Verified18,
            strict_age_ok: true,
            enabled_switchers: vec![PolicyRef::new("r18", 1)],
            ..self_attested_ctx.clone()
        };
        backend
            .session_contexts
            .insert(do_key.into(), strict_verified_ctx.clone());
        assert_eq!(
            dispatch(&backend, &cfg, Method::GET, "/", make_user_hdrs(), Bytes::new()).status(),
            StatusCode::OK
        );
        let ga_strict_ok = decode_last_ga(&backend, &cfg);
        assert!(ga_strict_ok.caller_age_verified);
        assert!(ga_strict_ok.caller_terms_accepted);

        // 9. Metered POST search carries caller_age_verified & caller_terms_accepted
        let mut post_hdrs = form_headers();
        post_hdrs.insert("origin", "https://gallery.test".parse().unwrap());
        post_hdrs.insert(
            "cookie",
            make_v2_cookie(&cfg, user_id, do_key, sid).parse().unwrap(),
        );
        let post_resp = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "https://gallery.test/api/search_by_desc",
            post_hdrs,
            Bytes::from_static(b"q=nebula"),
        );
        assert_eq!(post_resp.status(), StatusCode::OK);
        let ga_post = decode_last_ga(&backend, &cfg);
        assert!(ga_post.caller_age_verified);
        assert!(ga_post.caller_terms_accepted);

        // 10. Sitemap path stays strictly anonymous safe view (false / false) even for verified user
        let sitemap_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "/sitemap/1.xml",
            make_user_hdrs(),
            Bytes::new(),
        );
        assert_eq!(sitemap_resp.status(), StatusCode::OK);
        let ga_sitemap = decode_last_ga(&backend, &cfg);
        assert_eq!(ga_sitemap.actor, ActorBinding::Anon);
        assert!(!ga_sitemap.caller_age_verified);
        assert!(!ga_sitemap.caller_terms_accepted);

        // 11. Media `/internal/facts-rev/*` assertion also carries caller_age_verified & caller_terms_accepted
        backend.upstream_calls.borrow_mut().clear();
        let cap = MediaCapability {
            v: MEDIA_CAP_VERSION,
            aud: MEDIA_CAP_AUDIENCE.into(),
            kind: MediaCapKind::Image,
            asset_id: 77,
            immutable_locator: "2026/01/pic_77.webp".into(),
            facts_rev: 7,
            policy_rev: policy.revision,
            actor_binding: ActorBinding::User {
                sub: user_id.into(),
                sid: sid.into(),
            },
            matched_blocks: vec![PolicyRef::new("r18", 1)],
            matched_blurs: vec![],
            revealed_refs: vec![],
            exp: TEST_NOW + 300,
        };
        let cap_tok = sign_media_capability(&cap, &cfg.media_cap_secret).unwrap();
        let media_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            &format!("/media/image/77?cap={cap_tok}"),
            make_user_hdrs(),
            Bytes::new(),
        );
        assert_eq!(media_resp.status(), StatusCode::OK);
        {
            let up = backend.upstream_calls.borrow();
            let facts_call = up
                .iter()
                .find(|c| c.url.contains("/internal/facts-rev/"))
                .expect("facts-rev upstream call");
            let ga_facts = verify_gateway_assertion(
                header_value(&facts_call.headers, GATEWAY_ASSERTION_HEADER).unwrap(),
                &cfg.gateway_assertion_secret,
                GATEWAY_ASSERTION_AUDIENCE,
                TEST_NOW,
                5,
            )
            .unwrap();
            assert!(ga_facts.caller_age_verified);
            assert!(ga_facts.caller_terms_accepted);
        }

        // 12. AgeVerificationPolicy::Off -> caller_age_verified MUST be false even for Verified18!
        for rule in &mut policy.policies {
            rule.bypass.require_age_18 = false;
        }
        policy.age_policy = AgeVerificationPolicy::Off;
        policy.age_gate_trigger = AgeGateTrigger::Off;
        policy.refresh_policy_digest();
        backend.policy_envelope = Ok(policy_envelope_json(&policy));
        assert_eq!(
            dispatch(&backend, &cfg, Method::GET, "/", make_user_hdrs(), Bytes::new()).status(),
            StatusCode::OK
        );
        let ga_off = decode_last_ga(&backend, &cfg);
        assert!(!ga_off.caller_age_verified);
        assert!(ga_off.caller_terms_accepted);

        // 13. Revoked session -> false / false
        backend.session_contexts.insert(
            do_key.into(),
            SessionContext {
                sid_valid: false,
                ..strict_verified_ctx
            },
        );
        let revoked_resp = dispatch(&backend, &cfg, Method::GET, "/", make_user_hdrs(), Bytes::new());
        assert_eq!(revoked_resp.status(), StatusCode::OK);
        let ga_revoked = decode_last_ga(&backend, &cfg);
        assert_eq!(ga_revoked.actor, ActorBinding::Anon);
        assert!(!ga_revoked.caller_age_verified);
        assert!(!ga_revoked.caller_terms_accepted);
    }

    #[test]
    fn user_worker_forwarding_strips_spoofed_cf_ipcountry_and_sets_trusted_cf_country() {
        let backend = MockBackend::with_policy(sample_safety_policy());
        let mut cfg = test_cfg();
        cfg.visitor_country = Some("GB".into());

        // Spoofed (including duplicate) client cf-ipcountry headers are stripped and replaced
        // with the single authoritative Cloudflare runtime `cf.country` value on `/user/*`.
        let mut spoofed = HeaderMap::new();
        spoofed.append("cf-ipcountry", "FR".parse().unwrap());
        spoofed.append("cf-ipcountry", "JP".parse().unwrap());
        let resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "/user/account",
            spoofed.clone(),
            Bytes::new(),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        {
            let calls = backend.service_calls.borrow();
            let last = calls.last().expect("USER_WORKER service call");
            assert_eq!(last.target, ServiceTarget::UserWorker);
            let country_headers: Vec<&str> = last
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("cf-ipcountry"))
                .map(|(_, v)| v.as_str())
                .collect();
            assert_eq!(country_headers, vec!["GB"]);
        }

        // Absent or blank `cf.country` -> spoofed client header stripped and NO `cf-ipcountry` set.
        for absent in [None, Some(""), Some("   ")] {
            cfg.visitor_country = absent.map(str::to_string);
            let r = dispatch(
                &backend,
                &cfg,
                Method::GET,
                "/user/account",
                spoofed.clone(),
                Bytes::new(),
            );
            assert_eq!(r.status(), StatusCode::OK);
            let calls = backend.service_calls.borrow();
            let last = calls.last().expect("USER_WORKER service call");
            assert_eq!(
                header_value(&last.headers, "cf-ipcountry"),
                None,
                "absent/blank cf.country must not forward cf-ipcountry"
            );
        }

        // Non-USER_WORKER targets (`/admin` and `API_UPSTREAM`) still NEVER receive `cf-ipcountry`.
        cfg.visitor_country = Some("US".into());
        cfg.admin_email = Some("ops@gallery.test".into());
        let admin_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "/admin",
            spoofed.clone(),
            Bytes::new(),
        );
        assert_eq!(admin_resp.status(), StatusCode::OK);
        assert_eq!(
            header_value(
                &backend.service_calls.borrow().last().unwrap().headers,
                "cf-ipcountry"
            ),
            None
        );

        let gallery_resp = dispatch(&backend, &cfg, Method::GET, "/", spoofed, Bytes::new());
        assert_eq!(gallery_resp.status(), StatusCode::OK);
        assert_eq!(
            header_value(
                &backend.upstream_calls.borrow().last().unwrap().headers,
                "cf-ipcountry"
            ),
            None
        );
    }

    #[test]
    fn clear_media_commits_304_and_releases_unexpected_upstream_responses() {
        let policy = sample_safety_policy();
        let cfg = test_cfg();
        let cap = MediaCapability {
            v: MEDIA_CAP_VERSION,
            aud: MEDIA_CAP_AUDIENCE.into(),
            kind: MediaCapKind::Image,
            asset_id: 99,
            immutable_locator: "2026/01/pic_99.webp".into(),
            facts_rev: 7,
            policy_rev: policy.revision,
            actor_binding: ActorBinding::Anon,
            matched_blocks: vec![],
            matched_blurs: vec![],
            revealed_refs: vec![],
            exp: TEST_NOW + 300,
        };
        let cap_tok = sign_media_capability(&cap, &cfg.media_cap_secret).unwrap();

        let mut backend_304 = MockBackend::with_policy(policy.clone());
        backend_304.upstream_status = StatusCode::NOT_MODIFIED;
        let mut cond_hdrs = HeaderMap::new();
        cond_hdrs.insert("if-none-match", "\"etag-99\"".parse().unwrap());
        let resp_304 = dispatch(
            &backend_304,
            &cfg,
            Method::GET,
            &format!("/media/image/99?cap={cap_tok}"),
            cond_hdrs.clone(),
            Bytes::new(),
        );
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);

        assert_eq!(backend_304.account_calls.borrow()[1].operation, "commit-guest");
        for status in [StatusCode::FOUND, StatusCode::NON_AUTHORITATIVE_INFORMATION] {
            let mut backend = MockBackend::with_policy(policy.clone());
            backend.upstream_status = status;
            let response = dispatch(
                &backend,
                &cfg,
                Method::GET,
                &format!("/media/image/99?cap={cap_tok}"),
                cond_hdrs.clone(),
                Bytes::new(),
            );
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(backend.account_calls.borrow()[1].operation, "release-guest");
        }
    }

    #[test]
    fn sanitize_user_worker_cookie_drops_percent_encoded_and_duplicate_auth_cookies() {
        let mut hdrs = HeaderMap::new();
        let raw = format!(
            "__Host-ue_session=real; %5F_Host-ue_session=evil; __Host%2Dauth_tx=evil_tx; %43F_Authorization=cf_tok; {}=1; theme=dark",
            site_access::ADMIN_VIEW_COOKIE
        );
        hdrs.insert("cookie", raw.parse().unwrap());
        assert_eq!(
            http_util::sanitize_user_worker_cookie(&hdrs).as_deref(),
            Some("__Host-ue_session=real; theme=dark")
        );

        let mut dup = HeaderMap::new();
        dup.insert(
            "cookie",
            "__Host-ue_session=a; __Host-ue_session=b; __Host-auth_tx=ok"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            http_util::sanitize_user_worker_cookie(&dup).as_deref(),
            Some("__Host-auth_tx=ok")
        );

        // Cycle 5 J2: Non-ASCII UTF-8 bytes in another cookie MUST NOT bypass sanitization,
        // and nameless tokens without '=' are dropped cleanly rather than causing false drops.
        let mut utf8_and_valueless = HeaderMap::new();
        utf8_and_valueless.insert(
            "cookie",
            axum::http::HeaderValue::from_str(
                "pad=é; __Host-ue_session; __Host-ue_session=real; %5F_Host-ue_session=evil",
            )
            .unwrap(),
        );
        assert_eq!(
            http_util::sanitize_user_worker_cookie(&utf8_and_valueless).as_deref(),
            Some("pad=é; __Host-ue_session=real")
        );
    }

    #[test]
    fn metered_post_normalizes_accept_strips_referer_and_rejects_upstream_3xx_body() {
        let policy = sample_safety_policy();
        let cfg = test_cfg();

        // 1. Metered POST /api/search_by_desc with `Accept: text/html` + `Referer`
        //    must strip `referer` and force `accept: application/json` upstream so
        //    `leptos_axum` never rewrites 200 -> 302 (Cycle 5 J1).
        let backend_ok = MockBackend::with_policy(policy.clone());
        let mut hdrs = HeaderMap::new();
        hdrs.insert("host", "gallery.test".parse().unwrap());
        hdrs.insert("origin", "https://gallery.test".parse().unwrap());
        hdrs.insert("sec-fetch-site", "same-origin".parse().unwrap());
        hdrs.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        hdrs.insert("accept", "text/html,application/xhtml+xml".parse().unwrap());
        hdrs.insert("referer", "https://gallery.test/".parse().unwrap());
        let ok_resp = dispatch(
            &backend_ok,
            &cfg,
            Method::POST,
            "/api/search_by_desc",
            hdrs.clone(),
            Bytes::from_static(b"q=sunset&limit=10&offset=0"),
        );
        assert_eq!(ok_resp.status(), StatusCode::OK);
        {
            let up = backend_ok.upstream_calls.borrow();
            assert_eq!(up.len(), 1);
            assert_eq!(
                header_value(&up[0].headers, "accept"),
                Some("application/json")
            );
            assert_eq!(header_value(&up[0].headers, "referer"), None);
        }

        // 2. If upstream still unexpectedly returns 302 Found with a body on a metered
        //    search POST, gateway MUST reject with 502 Bad Gateway (never leaking body
        //    while releasing/refunding the hold).
        let mut backend_302 = MockBackend::with_policy(policy);
        backend_302.upstream_status = StatusCode::FOUND;
        let resp_302 = dispatch(
            &backend_302,
            &cfg,
            Method::POST,
            "/api/search_by_desc",
            hdrs,
            Bytes::from_static(b"q=sunset&limit=10&offset=0"),
        );
        assert_eq!(resp_302.status(), StatusCode::BAD_GATEWAY);
        let calls = backend_302.account_calls.borrow();
        assert!(calls.iter().any(|c| c.operation == "reserve-guest"));
        assert!(calls.iter().any(|c| c.operation == "release-guest"));
    }

    #[test]
    fn cf_access_set_cookies_are_stripped_and_preserve_public_cache_while_unknown_cookies_fail_closed()
    {
        let mut backend = MockBackend::with_policy(sample_safety_policy());
        backend.upstream_set_cookies = vec![
            "CF_Authorization=eyJ.svc.token; Expires=Thu, 26 Nov 2026 05:45:39 GMT; Path=/; Secure; HttpOnly; SameSite=none",
            "CF_AppSession=sess123; Path=/; Secure; HttpOnly",
        ];
        let cfg = test_cfg();

        // 1. Public-cacheable routes strip CF Access cookies, preserve public Cache-Control,
        //    and omit arbitrary client cookies from upstream requests.
        let mut client_hdrs = HeaderMap::new();
        client_hdrs.insert("cookie", "pref=dark".parse().unwrap());
        for path in ["/robots.txt", "/pkg/app.wasm", "/sitemap.xml"] {
            backend.upstream_calls.borrow_mut().clear();
            let resp = dispatch(&backend, &cfg, Method::GET, path, client_hdrs.clone(), Bytes::new());
            assert_eq!(resp.status(), StatusCode::OK, "expected 200 on {path}");
            assert!(
                resp.headers().get("set-cookie").is_none(),
                "CF Access Set-Cookie must never leak on {path}"
            );
            assert_eq!(
                resp.headers().get("cache-control").unwrap(),
                "public, max-age=3600",
                "public Cache-Control must survive stripped CF Access cookie on {path}"
            );
            let up = backend.upstream_calls.borrow();
            assert_eq!(up.len(), 1);
            assert_eq!(
                header_value(&up[0].headers, "cookie"),
                None,
                "public-cacheable route {path} should not forward client Cookie upstream"
            );
        }

        // 2. Non-public gallery HTML still strips CF_Authorization (never leaking the JWT),
        //    keeps `private, no-store`, and forwards non-sensitive client cookies.
        backend.upstream_calls.borrow_mut().clear();
        let home = dispatch(&backend, &cfg, Method::GET, "/", client_hdrs, Bytes::new());
        assert_eq!(home.status(), StatusCode::OK);
        assert!(home.headers().get("set-cookie").is_none());
        assert_eq!(
            home.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        assert_eq!(
            header_value(&backend.upstream_calls.borrow()[0].headers, "cookie"),
            Some("pref=dark")
        );

        // 3. Mixed CF_Authorization + unexpected origin app cookie: CF_Authorization is stripped,
        //    unexpected cookie is kept, and gateway fails closed to `private, no-store` (no caching).
        backend.sitemap_cache.borrow_mut().clear();
        backend.upstream_set_cookies = vec![
            "CF_Authorization=eyJ.svc.token; Path=/; Secure; HttpOnly",
            "origin_sid=secret; Path=/; HttpOnly",
        ];
        let mixed = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "/sitemap/1.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(mixed.status(), StatusCode::OK);
        assert_eq!(
            mixed.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        let cookies: Vec<&str> = mixed
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["origin_sid=secret; Path=/; HttpOnly"]);
        assert!(
            backend.sitemap_cache.borrow().is_empty(),
            "response with non-CF-Access Set-Cookie must never be cached"
        );
    }

    #[test]
    fn sitemap_edge_cache_serves_hits_head_304_invalidates_on_policy_change_and_enforces_gates() {
        let mut policy = sample_safety_policy();
        let mut backend = MockBackend::with_policy(policy.clone());
        backend.upstream_body =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><sitemapindex></sitemapindex>";
        backend.upstream_content_type = Some("application/xml; charset=utf-8");
        backend.upstream_etag = Some("\"sm-etag-v1\"");
        backend.upstream_content_encoding = Some("gzip");
        backend.upstream_cache_control = Some("public, max-age=0, must-revalidate");
        backend.upstream_set_cookies =
            vec!["CF_Authorization=eyJ.svc.token; Path=/; Secure; HttpOnly"];
        let cfg = test_cfg();

        // 1. First GET misses edge cache, fetches upstream once, strips CF_Authorization and
        //    stale Content-Encoding, sets exact Content-Length, and populates edge cache.
        let r1 = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(backend.upstream_calls.borrow().len(), 1);
        assert!(r1.headers().get("set-cookie").is_none());
        assert!(r1.headers().get("content-encoding").is_none());
        assert_eq!(
            r1.headers().get("cache-control").unwrap(),
            "public, max-age=0, must-revalidate"
        );
        assert_eq!(r1.headers().get("etag").unwrap(), "\"sm-etag-v1\"");
        assert_eq!(
            r1.headers().get("content-length").unwrap(),
            &backend.upstream_body.len().to_string()
        );
        let r1_body = block_on(axum::body::to_bytes(r1.into_body(), 4096)).unwrap();
        assert_eq!(&r1_body[..], backend.upstream_body.as_bytes());
        assert_eq!(backend.sitemap_cache.borrow().len(), 1);

        // 2. Second GET (including query-string cache-busting attempt) hits edge cache directly.
        let r2 = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap.xml?random=123",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(backend.upstream_calls.borrow().len(), 1);
        assert_eq!(r2.headers().get("etag").unwrap(), "\"sm-etag-v1\"");
        assert_eq!(
            r2.headers().get("cache-control").unwrap(),
            "public, max-age=0, must-revalidate"
        );
        let r2_body = block_on(axum::body::to_bytes(r2.into_body(), 4096)).unwrap();
        assert_eq!(&r2_body[..], backend.upstream_body.as_bytes());

        // 3. HEAD hits edge cache with Content-Length + ETag and empty body.
        let head_resp = dispatch(
            &backend,
            &cfg,
            Method::HEAD,
            "https://gallery.test/sitemap.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(head_resp.status(), StatusCode::OK);
        assert_eq!(backend.upstream_calls.borrow().len(), 1);
        assert_eq!(
            head_resp.headers().get("content-length").unwrap(),
            &backend.upstream_body.len().to_string()
        );
        let head_body = block_on(axum::body::to_bytes(head_resp.into_body(), 4096)).unwrap();
        assert!(head_body.is_empty());

        // 4. Conditional GET with matching weak ETag returns 304 Not Modified from edge cache.
        let mut inm_hdrs = HeaderMap::new();
        inm_hdrs.insert("if-none-match", "W/\"sm-etag-v1\"".parse().unwrap());
        let r304 = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap.xml",
            inm_hdrs,
            Bytes::new(),
        );
        assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(backend.upstream_calls.borrow().len(), 1);
        assert_eq!(r304.headers().get("etag").unwrap(), "\"sm-etag-v1\"");
        assert_eq!(
            r304.headers().get("cache-control").unwrap(),
            "public, max-age=0, must-revalidate"
        );
        assert!(
            block_on(axum::body::to_bytes(r304.into_body(), 4096))
                .unwrap()
                .is_empty()
        );

        // 5. `login_required` gate (`guest` 401) STILL blocks BEFORE checking warm edge cache.
        backend.account_statuses.insert("guest".to_string(), 401);
        let blocked_login = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(blocked_login.status(), StatusCode::SEE_OTHER);
        assert_eq!(backend.upstream_calls.borrow().len(), 1);
        backend.account_statuses.insert("guest".to_string(), 200);

        // 6. Step 0 geo-block STILL returns 451 BEFORE checking warm edge cache.
        let mut geo_cfg = test_cfg();
        geo_cfg.visitor_country = Some("KP".to_string());
        let mut geo_policy = policy.clone();
        geo_policy.geo.blocked_countries = vec!["KP".to_string()];
        geo_policy.refresh_policy_digest();
        backend.policy_envelope = Ok(policy_envelope_json(&geo_policy));
        let geo_blocked = dispatch(
            &backend,
            &geo_cfg,
            Method::GET,
            "https://gallery.test/sitemap.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(geo_blocked.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert_eq!(backend.upstream_calls.borrow().len(), 1);

        // 7. Policy digest change IMMEDIATELY bypasses old cached sitemap and hits upstream.
        policy.revision += 1;
        policy.legal.noindex_restricted = !policy.legal.noindex_restricted;
        policy.refresh_policy_digest();
        backend.policy_envelope = Ok(policy_envelope_json(&policy));
        backend.upstream_body =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><urlset></urlset>";
        backend.upstream_etag = Some("\"sm-etag-v2\"");
        let after_policy = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(after_policy.status(), StatusCode::OK);
        assert_eq!(backend.upstream_calls.borrow().len(), 2);
        assert_eq!(after_policy.headers().get("etag").unwrap(), "\"sm-etag-v2\"");
        let v2_body = block_on(axum::body::to_bytes(after_policy.into_body(), 4096)).unwrap();
        assert_eq!(&v2_body[..], backend.upstream_body.as_bytes());

        // 8. Non-200 or `private, no-store` upstream responses are NEVER cached.
        backend.sitemap_cache.borrow_mut().clear();
        backend.upstream_status = StatusCode::INTERNAL_SERVER_ERROR;
        let err_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap/2.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(backend.sitemap_cache.borrow().is_empty());

        backend.upstream_status = StatusCode::OK;
        backend.upstream_cache_control = Some("private, no-store");
        let private_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap/2.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(private_resp.status(), StatusCode::OK);
        assert!(backend.sitemap_cache.borrow().is_empty());

        // 9. Differentiated TTLs (1h for `/sitemap.xml`, 6h for `/sitemap/{page}.xml`)
        //    AND authenticated/admin callers share the edge cache (`x-sitemap-cache: HIT`)
        //    while still receiving `Cache-Control: private, no-store`.
        backend.sitemap_cache.borrow_mut().clear();
        backend.sitemap_cache_ttls.borrow_mut().clear();
        backend.upstream_calls.borrow_mut().clear();
        backend.upstream_cache_control = Some("public, max-age=0, must-revalidate");
        backend.upstream_body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><urlset></urlset>";
        backend.upstream_etag = Some("\"sm-page-v1\"");

        // Admin pass populates edge cache for `/sitemap/1.xml` on first MISS,
        // receives `private, no-store` and `x-sitemap-cache: MISS`, and stores 6h TTL.
        let admin_pass = site_access::admin_view_pass(&cfg.jwt_secret, TEST_NOW + 600);
        let mut admin_hdrs = HeaderMap::new();
        admin_hdrs.insert(
            "cookie",
            format!("{ADMIN_VIEW_COOKIE}={admin_pass}").parse().unwrap(),
        );
        let admin_miss = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap/1.xml",
            admin_hdrs.clone(),
            Bytes::new(),
        );
        assert_eq!(admin_miss.status(), StatusCode::OK);
        assert_eq!(backend.upstream_calls.borrow().len(), 1);
        assert_eq!(admin_miss.headers().get("x-sitemap-cache").unwrap(), "MISS");
        assert_eq!(
            admin_miss.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        assert_eq!(
            backend
                .sitemap_cache_ttls
                .borrow()
                .values()
                .copied()
                .collect::<Vec<_>>(),
            vec![SITEMAP_PAGE_EDGE_CACHE_TTL_SECS]
        );

        // Second admin request hits edge cache directly without calling upstream,
        // keeping `private, no-store` for the admin client.
        let admin_hit = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap/1.xml",
            admin_hdrs,
            Bytes::new(),
        );
        assert_eq!(admin_hit.status(), StatusCode::OK);
        assert_eq!(backend.upstream_calls.borrow().len(), 1);
        assert_eq!(admin_hit.headers().get("x-sitemap-cache").unwrap(), "HIT");
        assert_eq!(
            admin_hit.headers().get("cache-control").unwrap(),
            "private, no-store"
        );

        // Anonymous visitor immediately hits the exact same cached entry with public Cache-Control.
        let anon_hit = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap/1.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(anon_hit.status(), StatusCode::OK);
        assert_eq!(backend.upstream_calls.borrow().len(), 1);
        assert_eq!(anon_hit.headers().get("x-sitemap-cache").unwrap(), "HIT");
        assert_eq!(
            anon_hit.headers().get("cache-control").unwrap(),
            "public, max-age=0, must-revalidate"
        );

        // Root `/sitemap.xml` stores 1h TTL.
        backend.sitemap_cache_ttls.borrow_mut().clear();
        let root_miss = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/sitemap.xml",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(root_miss.status(), StatusCode::OK);
        assert_eq!(root_miss.headers().get("x-sitemap-cache").unwrap(), "MISS");
        assert_eq!(
            backend
                .sitemap_cache_ttls
                .borrow()
                .values()
                .copied()
                .collect::<Vec<_>>(),
            vec![SITEMAP_ROOT_EDGE_CACHE_TTL_SECS]
        );
    }

    #[test]
    fn login_and_payment_redirects_preserve_reason_and_allowance_contract() {
        // 1. HTML login redirect includes both `next` and `reason=login_required`.
        let uri: Uri = "/details/42?mode=similar".parse().unwrap();
        let login_resp = login_response(&uri, &Method::GET);
        assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            login_resp.headers().get("location").unwrap(),
            "/user/login?next=/details/42%3Fmode=similar&reason=login_required"
        );

        // 2. HTML navigation 402 redirects to `/user/upgrade` with guest vs signed-in reason.
        let mut nav_headers = HeaderMap::new();
        nav_headers.insert("sec-fetch-mode", "navigate".parse().unwrap());
        let guest_nav = payment_required(&nav_headers, true);
        assert_eq!(guest_nav.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            guest_nav.headers().get("location").unwrap(),
            "/user/upgrade?reason=free_limit"
        );
        let user_nav = payment_required(&nav_headers, false);
        assert_eq!(user_nav.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            user_nav.headers().get("location").unwrap(),
            "/user/upgrade?reason=quota"
        );

        // 3. Subresource/API 402 keeps exact `location: /user/upgrade` and
        // `server-timing: gallery-allowance` required by `assets/gallery-allowance.js`,
        // with clear JSON error copy for both guest and signed-in callers.
        let api_headers = HeaderMap::new();
        let guest_api = payment_required(&api_headers, true);
        assert_eq!(guest_api.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(
            guest_api.headers().get("location").unwrap(),
            site_access::UPGRADE_PATH
        );
        assert_eq!(
            guest_api.headers().get("server-timing").unwrap(),
            "gallery-allowance"
        );
        let guest_json: serde_json::Value = serde_json::from_slice(
            &block_on(axum::body::to_bytes(guest_api.into_body(), 4096)).unwrap(),
        )
        .unwrap();
        assert!(
            guest_json["error"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("allowance")
        );
        assert_eq!(guest_json["redirect_to"], site_access::UPGRADE_PATH);

        let user_api = payment_required(&api_headers, false);
        assert_eq!(user_api.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(
            user_api.headers().get("location").unwrap(),
            site_access::UPGRADE_PATH
        );
        let user_json: serde_json::Value = serde_json::from_slice(
            &block_on(axum::body::to_bytes(user_api.into_body(), 4096)).unwrap(),
        )
        .unwrap();
        assert!(
            user_json["error"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("out of points")
        );
    }

    #[test]
    fn cold_start_waking_interstitial_helpers_gate_strictly() {
        // Path allowlist: only interactive gallery & legal HTML routes.
        for allowed in [
            "/",
            "/details/42",
            "/details/post/99",
            "/terms",
            "/privacy",
            "/dmca",
            "/content-policy",
        ] {
            assert!(
                is_waking_interstitial_path(allowed),
                "expected waking path: {allowed}"
            );
        }
        for denied in [
            "/details",
            "/details/",
            "/api/search_by_desc",
            "/api/site_config",
            "/media/image/42",
            "/pkg/lets-embed-web.js",
            "/robots.txt",
            "/favicon.ico",
            "/sitemap.xml",
            "/sitemap/1.xml",
            "/user/login",
            "/admin",
            "/_gw/ready",
        ] {
            assert!(
                !is_waking_interstitial_path(denied),
                "unexpected waking path: {denied}"
            );
        }

        // HTML navigation detection: Sec-Fetch-* takes precedence over Accept.
        let mut nav = HeaderMap::new();
        nav.insert("sec-fetch-mode", "navigate".parse().unwrap());
        assert!(is_html_navigation(&nav));

        let mut xhr_with_html_accept = HeaderMap::new();
        xhr_with_html_accept.insert("sec-fetch-mode", "cors".parse().unwrap());
        xhr_with_html_accept.insert("sec-fetch-dest", "empty".parse().unwrap());
        xhr_with_html_accept.insert("accept", "text/html,application/json".parse().unwrap());
        assert!(!is_html_navigation(&xhr_with_html_accept));

        let mut accept_html = HeaderMap::new();
        accept_html.insert(
            "accept",
            "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"
                .parse()
                .unwrap(),
        );
        assert!(is_html_navigation(&accept_html));

        let mut accept_zero_q = HeaderMap::new();
        accept_zero_q.insert("accept", "text/html;q=0, application/json".parse().unwrap());
        assert!(!is_html_navigation(&accept_zero_q));

        // Crawler UA exclusion (all known bots, case-insensitive).
        for bot in [
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (compatible; bingbot/2.0)",
            "Mozilla/5.0 (compatible; Yahoo! Slurp)",
            "DuckDuckBot/1.0",
            "Baiduspider/2.0",
            "YandexBot/3.0",
            "Twitterbot/1.0",
            "facebookexternalhit/1.1",
            "Mozilla/5.0 (compatible; Discordbot/2.0)",
            "Slackbot-LinkExpanding 1.0",
        ] {
            let mut h = accept_html.clone();
            h.insert("user-agent", bot.parse().unwrap());
            assert!(is_crawler_user_agent(&h), "expected crawler UA: {bot}");
            assert!(!should_serve_waking_interstitial(&Method::GET, "/", &h));
        }

        let mut browser = accept_html.clone();
        browser.insert(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        assert!(!is_crawler_user_agent(&browser));
        assert!(should_serve_waking_interstitial(&Method::GET, "/", &browser));
        assert!(!should_serve_waking_interstitial(
            &Method::HEAD,
            "/",
            &browser
        ));
        assert!(!should_serve_waking_interstitial(
            &Method::POST,
            "/",
            &browser
        ));
    }

    #[test]
    fn cold_start_waking_interstitial_and_ready_probe_end_to_end() {
        let html_nav_headers = || {
            let mut h = HeaderMap::new();
            h.insert("sec-fetch-mode", "navigate".parse().unwrap());
            h.insert("sec-fetch-dest", "document".parse().unwrap());
            h.insert("accept", "text/html,application/xhtml+xml".parse().unwrap());
            h.insert(
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0".parse().unwrap(),
            );
            h
        };

        let policy = sample_safety_policy();
        let cfg = test_cfg();
        let mut backend = MockBackend::with_policy(policy.clone());
        backend.upstream_body = "<html><body>Warm Gallery</body></html>";

        // 1. Warm HTML navigation passes through directly with 0 wakeup calls.
        let warm = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            html_nav_headers(),
            Bytes::new(),
        );
        assert_eq!(warm.status(), StatusCode::OK);
        assert!(backend.wakeup_calls.borrow().is_empty());
        assert_eq!(
            backend.timeout_calls.borrow().last().unwrap(),
            &("https://api.gallery.test/".to_string(), COLD_START_TIMEOUT_MS)
        );
        let warm_body = block_on(axum::body::to_bytes(warm.into_body(), 4096)).unwrap();
        assert_eq!(&warm_body[..], b"<html><body>Warm Gallery</body></html>");

        // 2. Cold timeout on `/`, `/details/42`, and `/terms` returns 503 waking HTML
        //    AND triggers background `/health` wakeup with BIC-safe User-Agent + CF-Access headers only.
        backend.upstream_timed_out = true;
        for path in ["/", "/details/42", "/terms"] {
            backend.wakeup_calls.borrow_mut().clear();
            let resp = dispatch(
                &backend,
                &cfg,
                Method::GET,
                &format!("https://gallery.test{path}"),
                html_nav_headers(),
                Bytes::new(),
            );
            assert_eq!(
                resp.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "expected 503 waking screen on {path}"
            );
            assert_eq!(
                resp.headers().get("content-type").unwrap(),
                "text/html; charset=utf-8"
            );
            assert_eq!(resp.headers().get("retry-after").unwrap(), "3");
            assert_eq!(
                resp.headers().get("cache-control").unwrap(),
                "private, no-store"
            );
            assert!(
                resp.headers().get("content-security-policy").is_none(),
                "interstitial must not emit a CSP blocking inline style/script"
            );
            let body_bytes = block_on(axum::body::to_bytes(resp.into_body(), 65536)).unwrap();
            let html = std::str::from_utf8(&body_bytes).unwrap();
            assert!(html.contains("/_gw/ready"));
            assert!(html.contains(r#"<meta http-equiv="refresh" content="6">"#));
            assert!(html.contains("Retry now"));

            let wakeups = backend.wakeup_calls.borrow();
            assert_eq!(wakeups.len(), 1, "expected 1 wakeup call on {path}");
            assert_eq!(wakeups[0].url, "https://api.gallery.test/health");
            assert_eq!(wakeups[0].method, worker::Method::Get);
            assert!(wakeups[0].no_cache);
            assert_eq!(
                header_value(&wakeups[0].headers, "user-agent"),
                Some("Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0")
            );
            assert!(
                wakeups[0]
                    .headers
                    .iter()
                    .any(|(k, v)| k == "CF-Access-Client-Id" && v == "svc-id")
            );
            assert!(
                wakeups[0]
                    .headers
                    .iter()
                    .any(|(k, v)| k == "CF-Access-Client-Secret" && v == "svc-secret")
            );
            assert!(
                !wakeups[0]
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case(GATEWAY_ASSERTION_HEADER)
                        || k.eq_ignore_ascii_case("cookie"))
            );
        }

        // 3. Stale session cookie is STILL cleared on a 503 waking interstitial response.
        let mut stale_cookie_headers = html_nav_headers();
        stale_cookie_headers.insert(
            "cookie",
            format!("{SESSION_COOKIE}=invalid.token").parse().unwrap(),
        );
        let stale_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            stale_cookie_headers,
            Bytes::new(),
        );
        assert_eq!(stale_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            stale_resp
                .headers()
                .get_all("set-cookie")
                .iter()
                .any(|v| v.to_str().unwrap_or("").contains("Max-Age=0"))
        );

        // 4. Transient upstream 502 / 503 / 504 and BackendError also serve waking screen.
        backend.upstream_timed_out = false;
        for status in [
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            backend.wakeup_calls.borrow_mut().clear();
            backend.upstream_status = status;
            let resp = dispatch(
                &backend,
                &cfg,
                Method::GET,
                "https://gallery.test/",
                html_nav_headers(),
                Bytes::new(),
            );
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                resp.headers().get("content-type").unwrap(),
                "text/html; charset=utf-8"
            );
            assert_eq!(backend.wakeup_calls.borrow().len(), 1);
        }
        backend.upstream_status = StatusCode::OK;
        backend.upstream_error = Some("tcp connection reset");
        backend.wakeup_calls.borrow_mut().clear();
        let err_nav = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            html_nav_headers(),
            Bytes::new(),
        );
        assert_eq!(err_nav.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            err_nav.headers().get("content-type").unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(backend.wakeup_calls.borrow().len(), 1);

        // 5. Non-HTML, XHR, crawler UA, HEAD, POST /api/*, /pkg/*, /robots.txt, /sitemap.xml
        //    NEVER get the waking interstitial.
        backend.upstream_error = None;
        backend.upstream_status = StatusCode::BAD_GATEWAY;
        backend.upstream_body = "origin 502";
        backend.wakeup_calls.borrow_mut().clear();

        let mut crawler_headers = html_nav_headers();
        crawler_headers.insert("user-agent", "Googlebot/2.1".parse().unwrap());
        let crawler_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            crawler_headers,
            Bytes::new(),
        );
        assert_eq!(crawler_resp.status(), StatusCode::BAD_GATEWAY);

        let mut xhr_headers = HeaderMap::new();
        xhr_headers.insert("sec-fetch-mode", "cors".parse().unwrap());
        xhr_headers.insert("sec-fetch-dest", "empty".parse().unwrap());
        xhr_headers.insert("accept", "text/html".parse().unwrap());
        let xhr_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            xhr_headers,
            Bytes::new(),
        );
        assert_eq!(xhr_resp.status(), StatusCode::BAD_GATEWAY);

        let head_resp = dispatch(
            &backend,
            &cfg,
            Method::HEAD,
            "https://gallery.test/",
            html_nav_headers(),
            Bytes::new(),
        );
        assert_eq!(head_resp.status(), StatusCode::BAD_GATEWAY);

        for non_interstitial in ["/pkg/app.js", "/robots.txt", "/sitemap.xml"] {
            let resp = dispatch(
                &backend,
                &cfg,
                Method::GET,
                &format!("https://gallery.test{non_interstitial}"),
                html_nav_headers(),
                Bytes::new(),
            );
            assert_eq!(
                resp.status(),
                StatusCode::BAD_GATEWAY,
                "{non_interstitial} must bypass waking interstitial"
            );
        }

        let mut post_headers = form_headers();
        post_headers.insert("origin", "https://gallery.test".parse().unwrap());
        post_headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        post_headers.insert("accept", "text/html".parse().unwrap());
        let post_resp = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "https://gallery.test/api/search_by_desc",
            post_headers,
            Bytes::from_static(b"q=sky"),
        );
        assert_eq!(post_resp.status(), StatusCode::BAD_GATEWAY);
        assert!(backend.wakeup_calls.borrow().is_empty());

        // 6. Precedence: Step 0 geo-block (451), banned user (403), and login_required (303)
        //    ALL run BEFORE upstream / waking screen (0 upstream & 0 wakeup calls).
        backend.upstream_timed_out = true;
        backend.upstream_calls.borrow_mut().clear();
        backend.wakeup_calls.borrow_mut().clear();

        let mut geo_cfg = test_cfg();
        geo_cfg.visitor_country = Some("KP".to_string());
        let geo_home = dispatch(
            &backend,
            &geo_cfg,
            Method::GET,
            "https://gallery.test/",
            html_nav_headers(),
            Bytes::new(),
        );
        assert_eq!(geo_home.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        let geo_ready = dispatch(
            &backend,
            &geo_cfg,
            Method::GET,
            "https://gallery.test/_gw/ready",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(
            geo_ready.status(),
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
        );
        assert!(backend.upstream_calls.borrow().is_empty());
        assert!(backend.wakeup_calls.borrow().is_empty());

        // login_required (guest DO returns 401) redirects 303 -> /user/login before waking screen.
        backend.account_statuses.insert("guest".to_string(), 401);
        let login_redir = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            html_nav_headers(),
            Bytes::new(),
        );
        assert_eq!(login_redir.status(), StatusCode::SEE_OTHER);
        assert!(
            login_redir
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("/user/login?")
        );
        assert!(backend.upstream_calls.borrow().is_empty());
        assert!(backend.wakeup_calls.borrow().is_empty());

        // 7. `/_gw/ready` endpoint: works even while `login_required = true`,
        //    rejects POST with 405, strips upstream Set-Cookie, and never leaks errors.
        backend.account_calls.borrow_mut().clear();
        backend.upstream_calls.borrow_mut().clear();
        backend.timeout_calls.borrow_mut().clear();
        backend.upstream_set_cookie = Some("CF_Authorization=secret-jwt; Path=/; Secure");
        backend.health_status = Some(StatusCode::OK);

        let ready_post = dispatch(
            &backend,
            &cfg,
            Method::POST,
            "https://gallery.test/_gw/ready",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(ready_post.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(ready_post.headers().get("allow").unwrap(), "GET, HEAD");
        assert!(backend.upstream_calls.borrow().is_empty());

        let ready_ok = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/_gw/ready",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(ready_ok.status(), StatusCode::OK);
        assert_eq!(
            ready_ok.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        assert_eq!(
            ready_ok.headers().get("content-type").unwrap(),
            "application/json; charset=utf-8"
        );
        let ready_set_cookies: Vec<&str> = ready_ok
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(
            ready_set_cookies,
            vec!["__le_gw_wake=1; Path=/; Max-Age=30; SameSite=Lax; HttpOnly; Secure"]
        );
        assert!(backend.health_body_drained.get() >= 1);
        let ok_body = block_on(axum::body::to_bytes(ready_ok.into_body(), 1024)).unwrap();
        assert_eq!(&ok_body[..], br#"{"ready":true}"#);
        assert!(backend.account_calls.borrow().is_empty());
        assert_eq!(
            backend.timeout_calls.borrow().last().unwrap(),
            &(
                "https://api.gallery.test/health".to_string(),
                READY_PROBE_TIMEOUT_MS
            )
        );
        let probe_call = backend.upstream_calls.borrow().last().unwrap().clone();
        assert_eq!(probe_call.url, "https://api.gallery.test/health");
        assert_eq!(
            header_value(&probe_call.headers, "user-agent"),
            Some(HEALTH_PROBE_FALLBACK_USER_AGENT)
        );
        assert!(
            probe_call
                .headers
                .iter()
                .any(|(k, v)| k == "CF-Access-Client-Id" && v == "svc-id")
        );
        assert!(
            probe_call
                .headers
                .iter()
                .any(|(k, v)| k == "CF-Access-Client-Secret" && v == "svc-secret")
        );
        assert!(
            !probe_call
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(GATEWAY_ASSERTION_HEADER)
                    || k.eq_ignore_ascii_case("cookie"))
        );

        // Browser Mozilla UA is forwarded to `/health`; curl UA falls back to BIC-safe gateway UA.
        let mut browser_ready_hdrs = HeaderMap::new();
        browser_ready_hdrs.insert(
            "user-agent",
            "  Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15  "
                .parse()
                .unwrap(),
        );
        let ready_browser = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/_gw/ready",
            browser_ready_hdrs,
            Bytes::new(),
        );
        assert_eq!(ready_browser.status(), StatusCode::OK);
        let browser_probe_call = backend.upstream_calls.borrow().last().unwrap().clone();
        assert_eq!(browser_probe_call.url, "https://api.gallery.test/health");
        assert_eq!(
            header_value(&browser_probe_call.headers, "user-agent"),
            Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15")
        );

        let mut curl_ready_hdrs = HeaderMap::new();
        curl_ready_hdrs.insert("user-agent", "curl/8.7.1".parse().unwrap());
        let ready_curl = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/_gw/ready",
            curl_ready_hdrs,
            Bytes::new(),
        );
        assert_eq!(ready_curl.status(), StatusCode::OK);
        let curl_probe_call = backend.upstream_calls.borrow().last().unwrap().clone();
        assert_eq!(
            header_value(&curl_probe_call.headers, "user-agent"),
            Some(HEALTH_PROBE_FALLBACK_USER_AGENT)
        );

        let ready_head = dispatch(
            &backend,
            &cfg,
            Method::HEAD,
            "https://gallery.test/_gw/ready",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(ready_head.status(), StatusCode::OK);
        assert_eq!(
            ready_head.headers().get("content-length").unwrap(),
            &br#"{"ready":true}"#.len().to_string()
        );
        let head_body = block_on(axum::body::to_bytes(ready_head.into_body(), 1024)).unwrap();
        assert!(head_body.is_empty());

        // Non-200 (403/404/503), timeout, and BackendError on `/health` all return 503 `{"ready":false}`
        // and MUST NOT set the `__le_gw_wake` cookie.
        for non_ok in [
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            backend.health_status = Some(non_ok);
            let ready_fail = dispatch(
                &backend,
                &cfg,
                Method::GET,
                "https://gallery.test/_gw/ready",
                HeaderMap::new(),
                Bytes::new(),
            );
            assert_eq!(ready_fail.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(ready_fail.headers().get("set-cookie").is_none());
            let body_fail = block_on(axum::body::to_bytes(ready_fail.into_body(), 1024)).unwrap();
            assert_eq!(&body_fail[..], br#"{"ready":false}"#);
        }

        backend.health_status = Some(StatusCode::OK);
        backend.health_timed_out = true;
        let ready_timeout = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/_gw/ready",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(ready_timeout.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(ready_timeout.headers().get("set-cookie").is_none());
        let body_to = block_on(axum::body::to_bytes(ready_timeout.into_body(), 1024)).unwrap();
        assert_eq!(&body_to[..], br#"{"ready":false}"#);

        backend.health_timed_out = false;
        backend.health_error = Some("secret-internal-host-error");
        let ready_err = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/_gw/ready",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(ready_err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(ready_err.headers().get("set-cookie").is_none());
        let body_err = block_on(axum::body::to_bytes(ready_err.into_body(), 1024)).unwrap();
        assert_eq!(&body_err[..], br#"{"ready":false}"#);
    }

    #[test]
    fn health_probe_target_and_bic_safe_user_agent_selection() {
        let upstreams = test_upstreams();
        let target = build_api_health_target(&upstreams).expect("valid /health target");
        assert_eq!(target.as_str(), "https://api.gallery.test/health");
        assert_eq!(target.path(), "/health");

        let bad_upstreams = Upstreams {
            api: "http://insecure.example".into(),
            ..upstreams
        };
        assert!(build_api_health_target(&bad_upstreams).is_err());

        // Missing, empty, curl, lowercase, over-length, control-char, and duplicate UAs all use fallback.
        assert_eq!(
            select_health_probe_user_agent(&HeaderMap::new()),
            HEALTH_PROBE_FALLBACK_USER_AGENT
        );
        for fallback_ua in [
            "",
            "   ",
            "curl/8.7.1",
            "mozilla/5.0 (Linux)",
            "CustomBot/1.0",
            "Mozilla/5.0\twith-tab",
            &format!("Mozilla/{}", "a".repeat(505)), // 513 chars > 512
        ] {
            let mut h = HeaderMap::new();
            h.insert("user-agent", fallback_ua.parse().unwrap());
            assert_eq!(
                select_health_probe_user_agent(&h),
                HEALTH_PROBE_FALLBACK_USER_AGENT,
                "expected fallback UA for {fallback_ua:?}"
            );
        }

        let mut dup = HeaderMap::new();
        dup.append("user-agent", "Mozilla/5.0 First".parse().unwrap());
        dup.append("user-agent", "Mozilla/5.0 Second".parse().unwrap());
        assert_eq!(
            select_health_probe_user_agent(&dup),
            HEALTH_PROBE_FALLBACK_USER_AGENT
        );

        // Valid Mozilla/ browser UAs (including trimmed and exact 512-char boundary) are forwarded.
        let max_valid = format!("Mozilla/{}", "a".repeat(504)); // exact 512 chars
        assert_eq!(max_valid.len(), 512);
        let mut h_max = HeaderMap::new();
        h_max.insert("user-agent", max_valid.parse().unwrap());
        assert_eq!(select_health_probe_user_agent(&h_max), max_valid);

        let mut h_trim = HeaderMap::new();
        h_trim.insert(
            "user-agent",
            "  Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/131.0  "
                .parse()
                .unwrap(),
        );
        assert_eq!(
            select_health_probe_user_agent(&h_trim),
            "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/131.0"
        );

        // `build_health_request` (and `spawn_origin_wakeup` for non-Mozilla HTML nav) always hits `/health`
        // with a non-empty BIC-safe User-Agent.
        let cfg = test_cfg();
        let req_curl = build_health_request(&cfg, &{
            let mut h = HeaderMap::new();
            h.insert("user-agent", "curl/8.7.1".parse().unwrap());
            h
        })
        .expect("health request");
        assert_eq!(req_curl.url.as_str(), "https://api.gallery.test/health");
        assert_eq!(
            header_value(&req_curl.headers, "user-agent"),
            Some(HEALTH_PROBE_FALLBACK_USER_AGENT)
        );

        let policy = sample_safety_policy();
        let mut backend = MockBackend::with_policy(policy);
        backend.upstream_timed_out = true;
        let mut non_mozilla_nav = HeaderMap::new();
        non_mozilla_nav.insert("accept", "text/html".parse().unwrap());
        non_mozilla_nav.insert("user-agent", "CustomClient/2.0".parse().unwrap());
        let resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            non_mozilla_nav,
            Bytes::new(),
        );
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let wakeups = backend.wakeup_calls.borrow();
        assert_eq!(wakeups.len(), 1);
        assert_eq!(wakeups[0].url, "https://api.gallery.test/health");
        assert_eq!(
            header_value(&wakeups[0].headers, "user-agent"),
            Some(HEALTH_PROBE_FALLBACK_USER_AGENT)
        );
    }

    #[test]
    fn cold_start_elapsed_timeout_deducts_do_latency_and_clamps() {
        assert_eq!(compute_cold_start_upstream_timeout_ms(0), COLD_START_TIMEOUT_MS);
        assert_eq!(compute_cold_start_upstream_timeout_ms(199), COLD_START_TIMEOUT_MS);
        assert_eq!(compute_cold_start_upstream_timeout_ms(200), COLD_START_TIMEOUT_MS);
        assert_eq!(compute_cold_start_upstream_timeout_ms(500), 1_700);
        assert_eq!(compute_cold_start_upstream_timeout_ms(1_100), 1_100);
        assert_eq!(
            compute_cold_start_upstream_timeout_ms(1_400),
            MIN_COLD_START_UPSTREAM_TIMEOUT_MS
        );
        assert_eq!(
            compute_cold_start_upstream_timeout_ms(2_500),
            MIN_COLD_START_UPSTREAM_TIMEOUT_MS
        );
        assert_eq!(
            compute_cold_start_upstream_timeout_ms(u64::MAX),
            MIN_COLD_START_UPSTREAM_TIMEOUT_MS
        );

        let html_nav_headers = || {
            let mut h = HeaderMap::new();
            h.insert("sec-fetch-mode", "navigate".parse().unwrap());
            h.insert("sec-fetch-dest", "document".parse().unwrap());
            h.insert("accept", "text/html".parse().unwrap());
            h
        };

        let policy = sample_safety_policy();
        let cfg = test_cfg();
        let mut backend = MockBackend::with_policy(policy);
        backend.policy_delay_ms = 600;
        backend.account_delay_ms = 500; // 1_100ms total DO latency before upstream fetch

        let resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            html_nav_headers(),
            Bytes::new(),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            backend.timeout_calls.borrow().last().unwrap(),
            &("https://api.gallery.test/".to_string(), 1_100)
        );

        // Extreme DO latency clamps at MIN_COLD_START_UPSTREAM_TIMEOUT_MS (800ms)
        backend.policy_delay_ms = 2_400;
        backend.account_delay_ms = 600;
        let resp2 = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            html_nav_headers(),
            Bytes::new(),
        );
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(
            backend.timeout_calls.borrow().last().unwrap(),
            &(
                "https://api.gallery.test/".to_string(),
                MIN_COLD_START_UPSTREAM_TIMEOUT_MS
            )
        );
    }

    #[test]
    fn wake_cookie_parsing_stripping_clearing_and_post_wake_timeout() {
        // 1. Parsing helper
        assert!(!has_wake_cookie(&HeaderMap::new()));

        let mut h = HeaderMap::new();
        h.insert("cookie", "__le_gw_wake=1".parse().unwrap());
        assert!(has_wake_cookie(&h));

        let mut h_multi = HeaderMap::new();
        h_multi.insert("cookie", "theme=dark; __le_gw_wake=1; lang=en".parse().unwrap());
        assert!(has_wake_cookie(&h_multi));

        let mut h_wrong_val = HeaderMap::new();
        h_wrong_val.insert("cookie", "__le_gw_wake=0".parse().unwrap());
        assert!(!has_wake_cookie(&h_wrong_val));

        let mut h_dup = HeaderMap::new();
        h_dup.insert("cookie", "__le_gw_wake=1; __le_gw_wake=1".parse().unwrap());
        assert!(!has_wake_cookie(&h_dup));

        // 2. Stripping helper removes __le_gw_wake for both origin and user_worker
        assert_eq!(
            sanitize_origin_cookie(&h_multi).as_deref(),
            Some("theme=dark; lang=en")
        );
        assert_eq!(sanitize_origin_cookie(&h), None);
        assert_eq!(
            sanitize_user_worker_cookie(&h_multi).as_deref(),
            Some("theme=dark; lang=en")
        );
        assert_eq!(sanitize_user_worker_cookie(&h), None);

        // 3. `/_gw/ready` emits Secure on https:// and omits Secure on http://
        let policy = sample_safety_policy();
        let cfg = test_cfg();
        let mut backend = MockBackend::with_policy(policy);
        backend.health_status = Some(StatusCode::OK);
        backend.upstream_set_cookie = Some("CF_Authorization=should-not-leak; Path=/; HttpOnly");

        let ready_http = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "http://127.0.0.1:8787/_gw/ready",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(ready_http.status(), StatusCode::OK);
        assert_eq!(
            ready_http.headers().get("set-cookie").unwrap(),
            "__le_gw_wake=1; Path=/; Max-Age=30; SameSite=Lax; HttpOnly"
        );

        let ready_https = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/_gw/ready",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(ready_https.status(), StatusCode::OK);
        assert_eq!(
            ready_https.headers().get("set-cookie").unwrap(),
            "__le_gw_wake=1; Path=/; Max-Age=30; SameSite=Lax; HttpOnly; Secure"
        );

        // 4. Reloaded HTML navigation with `__le_gw_wake=1` uses POST_WAKE_TIMEOUT_MS (15_000ms)
        //    even after slow DO hops, strips `__le_gw_wake` upstream, and clears cookie on non-5xx.
        let nav_with_wake = || {
            let mut hdrs = HeaderMap::new();
            hdrs.insert("sec-fetch-mode", "navigate".parse().unwrap());
            hdrs.insert("sec-fetch-dest", "document".parse().unwrap());
            hdrs.insert("accept", "text/html".parse().unwrap());
            hdrs.insert("cookie", "theme=dark; __le_gw_wake=1".parse().unwrap());
            hdrs
        };

        backend.policy_delay_ms = 1_800;
        backend.upstream_status = StatusCode::OK;
        backend.upstream_set_cookie = None;
        let ok_https = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            nav_with_wake(),
            Bytes::new(),
        );
        assert_eq!(ok_https.status(), StatusCode::OK);
        assert_eq!(
            backend.timeout_calls.borrow().last().unwrap(),
            &("https://api.gallery.test/".to_string(), POST_WAKE_TIMEOUT_MS)
        );
        let upstream_calls = backend.upstream_calls.borrow();
        let forwarded_cookie = header_value(&upstream_calls.last().unwrap().headers, "cookie");
        assert_eq!(forwarded_cookie, Some("theme=dark"));
        drop(upstream_calls);
        assert_eq!(
            ok_https.headers().get("set-cookie").unwrap(),
            "__le_gw_wake=; Path=/; Max-Age=0; SameSite=Lax; HttpOnly; Secure"
        );

        // Plain http clears without `; Secure`
        let ok_http = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "http://127.0.0.1:8787/terms",
            nav_with_wake(),
            Bytes::new(),
        );
        assert_eq!(ok_http.status(), StatusCode::OK);
        assert_eq!(
            backend.timeout_calls.borrow().last().unwrap(),
            &(
                "https://api.gallery.test/terms".to_string(),
                POST_WAKE_TIMEOUT_MS
            )
        );
        assert_eq!(
            ok_http.headers().get("set-cookie").unwrap(),
            "__le_gw_wake=; Path=/; Max-Age=0; SameSite=Lax; HttpOnly"
        );

        // Non-5xx (404) clears cookie; 500 and 503 waking screen do NOT clear cookie.
        backend.upstream_status = StatusCode::NOT_FOUND;
        let resp_404 = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/details/999",
            nav_with_wake(),
            Bytes::new(),
        );
        assert_eq!(resp_404.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp_404.headers().get("set-cookie").unwrap(),
            "__le_gw_wake=; Path=/; Max-Age=0; SameSite=Lax; HttpOnly; Secure"
        );

        backend.upstream_status = StatusCode::INTERNAL_SERVER_ERROR;
        let resp_500 = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            nav_with_wake(),
            Bytes::new(),
        );
        assert_eq!(resp_500.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(resp_500.headers().get("set-cookie").is_none());

        backend.upstream_status = StatusCode::SERVICE_UNAVAILABLE;
        let resp_503 = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            nav_with_wake(),
            Bytes::new(),
        );
        assert_eq!(resp_503.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(resp_503.headers().get("set-cookie").is_none());

        // Non-waking public cacheable route (`/robots.txt`) strips cookie upstream and
        // does NOT emit Set-Cookie clearing header (preserving public cacheability).
        backend.upstream_status = StatusCode::OK;
        let robots = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/robots.txt",
            nav_with_wake(),
            Bytes::new(),
        );
        assert_eq!(robots.status(), StatusCode::OK);
        assert!(robots.headers().get("set-cookie").is_none());
        assert_eq!(
            robots.headers().get("cache-control").unwrap(),
            "public, max-age=3600"
        );
    }

    #[test]
    fn session_policy_overlap_preserves_geo_block_and_policy_outage_precedence() {
        let policy = sample_safety_policy();
        let cfg = test_cfg();
        let do_key = "usr:550e8400-e29b-41d4-a716-446655440000";
        let cookie_hdr = make_v2_cookie(&cfg, "user-42", do_key, "sid-1");

        let mut backend = MockBackend::with_policy(policy);
        backend.session_contexts.insert(
            do_key.to_string(),
            SessionContext {
                active: true,
                banned: false,
                suspended: false,
                sid_valid: true,
                ..SessionContext::default()
            },
        );

        // 1. Authenticated gallery GET succeeds via overlapped policy + session lookup
        let mut authed_hdrs = HeaderMap::new();
        authed_hdrs.insert("cookie", cookie_hdr.parse().unwrap());
        let ok = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            authed_hdrs.clone(),
            Bytes::new(),
        );
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(backend.session_calls.borrow().len(), 1);
        assert!(backend.account_calls.borrow().is_empty());

        // 2. Geo-blocked country STILL returns 451 even when session is banned or revoked,
        //    with ZERO Set-Cookie leak and ZERO upstream calls.
        backend.upstream_calls.borrow_mut().clear();
        backend.session_contexts.insert(
            do_key.to_string(),
            SessionContext {
                active: true,
                banned: true,
                suspended: false,
                sid_valid: false,
                ..SessionContext::default()
            },
        );
        let mut blocked_cfg = test_cfg();
        blocked_cfg.visitor_country = Some("KP".to_string());
        let geo_resp = dispatch(
            &backend,
            &blocked_cfg,
            Method::GET,
            "https://gallery.test/",
            authed_hdrs.clone(),
            Bytes::new(),
        );
        assert_eq!(geo_resp.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert!(geo_resp.headers().get("set-cookie").is_none());
        assert!(backend.upstream_calls.borrow().is_empty());

        // 3. SITE_POLICY outage STILL returns 503 even with a valid/banned session cookie.
        backend.policy_envelope = Err("SITE_POLICY DO down".to_string());
        let outage_resp = dispatch(
            &backend,
            &cfg,
            Method::GET,
            "https://gallery.test/",
            authed_hdrs,
            Bytes::new(),
        );
        assert_eq!(outage_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(outage_resp.headers().get("set-cookie").is_none());
        assert!(backend.upstream_calls.borrow().is_empty());
    }

    #[test]
    fn private_no_store_preserves_no_transform_only_when_requested() {
        let plain = private_no_store(
            (
                StatusCode::OK,
                [
                    ("cache-control", "public, max-age=60"),
                    ("cdn-cache-control", "public, max-age=60"),
                ],
                "ok",
            )
                .into_response(),
        );
        assert_eq!(
            plain.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        assert!(plain.headers().get("cdn-cache-control").is_none());

        let html = private_no_store(
            (
                StatusCode::OK,
                [
                    ("cache-control", "private, no-store, no-transform"),
                    ("cdn-cache-control", "max-age=60"),
                ],
                "<!doctype html>",
            )
                .into_response(),
        );
        assert_eq!(
            html.headers().get("cache-control").unwrap(),
            "private, no-store, no-transform"
        );
        assert!(html.headers().get("cdn-cache-control").is_none());
    }
}
