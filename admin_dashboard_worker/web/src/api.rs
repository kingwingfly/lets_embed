//! Typed browser fetch client for `/admin/api/*` (Policy v3 + Two-Phase Activation).
//!
//! Attaches `X-Admin-CSRF: 1` (`site_access::ADMIN_CSRF_HEADER`) and same-origin
//! credentials on every mutation request.

use std::collections::HashMap;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use site_access::{
    ADMIN_CSRF_HEADER, AgeGateTrigger, AgeVerificationPolicy, AuthProviderId,
    AuthProviderPublicConfig, ContentPolicy, GeoPolicy, LegalDocConfig, PolicyRef,
    SimilarityDefaults, UnclassifiedMode,
};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, Request, RequestCredentials, RequestInit, RequestMode, Response};

// ---------------------------------------------------------------------------
// Shared Wire DTOs (mirrors admin_dashboard_worker/src/api.rs)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FieldValidationError {
    #[serde(default)]
    pub policy_id: Option<String>,
    pub field: String,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ApiErrorBody {
    error: String,
    #[serde(default)]
    field_errors: Vec<FieldValidationError>,
}

#[derive(Debug, Clone)]
pub struct ApiCallError {
    pub message: String,
    pub field_errors: Vec<FieldValidationError>,
}

impl ApiCallError {
    pub fn plain(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            field_errors: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PendingActivationResp {
    pub ok: bool,
    pub pending_activation: bool,
    #[serde(default)]
    pub activation_status: String,
    pub revision: u64,
    #[serde(default)]
    pub min_enforce_rev: u64,
    pub policy_digest: String,
    pub error: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RetryActivationResp {
    pub ok: bool,
    pub pending_activation: bool,
    pub activation_status: String,
    pub revision: u64,
    pub min_enforce_rev: u64,
    pub policy_digest: String,
}

/// Outcome of a settings save or retry-activation endpoint supporting two-phase DO activation.
#[derive(Debug, Clone)]
pub enum ActivationResult<T> {
    Active(T),
    PendingActivation(PendingActivationResp),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemPricing {
    pub price: i64,
    pub daily_free: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanTerms {
    pub price: i64,
    pub views: Option<i64>,
    pub searches: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPolicy {
    pub login_required: bool,
    pub free_media_folders: Vec<String>,
    pub items: [ItemPricing; 5],
    pub plans: [PlanTerms; 2],
    pub signup_points: i64,
    pub points_per_usd: i64,
    pub minimum_topup: i64,
    pub eth_deposit: String,
    pub sol_deposit: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountsSummary {
    pub total: i64,
    pub active: i64,
    pub banned: i64,
    #[serde(default)]
    pub merged: i64,
    pub basic: i64,
    pub pro: i64,
    pub eth: i64,
    pub sol: i64,
    pub multi_auth: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PaymentsSummary {
    pub total_count: i64,
    pub credited_count: i64,
    pub total_points: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyOverview {
    pub safety_enabled: bool,
    pub policy_count: usize,
    pub active_switcher_count: usize,
    pub active_blur_count: usize,
    pub age_policy: AgeVerificationPolicy,
    pub age_gate_trigger: AgeGateTrigger,
    pub blocked_country_count: usize,
    pub fixed_blur_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewResp {
    pub admin_email: String,
    pub schema_version: u32,
    pub revision: u64,
    pub min_enforce_rev: u64,
    pub policy_digest: String,
    pub vocab_digest: String,
    pub activation_status: String,
    pub access: AccessPolicy,
    pub safety: SafetyOverview,
    pub accounts_summary: AccountsSummary,
    pub payments_summary: PaymentsSummary,
    pub open_report_count: i64,
    pub legacy_unclassified_note: String,
    #[serde(default)]
    pub legacy_upgrade_notice: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveAccessReq {
    pub revision: u64,
    pub access: AccessPolicy,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveAccessResp {
    pub ok: bool,
    #[serde(default)]
    pub unchanged: bool,
    pub pending_activation: bool,
    pub activation_status: String,
    pub revision: u64,
    pub min_enforce_rev: u64,
    pub policy_digest: String,
    pub digest: String,
    pub access: AccessPolicy,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DoStatusResp {
    pub address: String,
    pub balance: i64,
    pub plan: Option<String>,
    pub period_end: u64,
    pub views_remaining: Option<i64>,
    pub searches_remaining: Option<i64>,
    pub window_reset: u64,
    pub banned: bool,
    pub total_views: i64,
    #[serde(default)]
    pub allow_paid_media: bool,
    #[serde(default)]
    pub daily_free_used: HashMap<String, i64>,
    #[serde(default)]
    pub daily_free_reset: u64,
    #[serde(default)]
    pub self_attested_18: bool,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub merged_into: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DoAdminInspectBalanceSplit {
    pub balance: i64,
    pub paid_balance: i64,
    pub airdrop_balance: i64,
    pub free_balance: i64,
    pub merged_paid_in: i64,
    pub plan_paid: i64,
    pub plan_paid_real: i64,
    pub prorated_refund_total: i64,
    pub prorated_refund_paid: i64,
    pub initialized: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DoAdminInspectWindow {
    pub views_per_window: Option<i64>,
    pub searches_per_window: Option<i64>,
    pub win_start: u64,
    pub win_views_used: i64,
    pub win_searches_used: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DoAdminInspectDailyFreeItem {
    pub kind: String,
    pub label: String,
    pub used: i64,
    pub limit: i64,
    pub price: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DoAdminInspectHoldSummary {
    pub hold_id: String,
    pub kind: String,
    pub source: String,
    pub cost: i64,
    pub path: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DoAdminInspectHolds {
    pub active_count: usize,
    pub reserved_points: i64,
    pub items: Vec<DoAdminInspectHoldSummary>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DoAdminInspectDedupe {
    pub today_count: usize,
    pub yesterday_count: usize,
    pub total_24h: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DoAdminInspectPreviewBudget {
    pub unique_used: u32,
    pub max_unique: u32,
    pub total_hits: u32,
    pub max_total_hits: u32,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DoAdminInspectSession {
    pub sid: String,
    pub auth_method: String,
    pub identity_key: String,
    pub assurance_level: String,
    pub strict_age_ok: bool,
    pub created_at: u64,
    pub expires_at: u64,
    pub revoked_at: Option<u64>,
    pub active: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DoAdminInspectSafetyState {
    #[serde(default)]
    pub enabled_switchers: Vec<PolicyRef>,
    #[serde(default)]
    pub pref_version: u64,
    #[serde(default)]
    pub terms_version: Option<u32>,
    #[serde(default)]
    pub terms_digest: Option<String>,
    #[serde(default)]
    pub terms_accepted_at: Option<u64>,
    #[serde(default)]
    pub self_attested_18: bool,
    #[serde(default)]
    pub revoked_all_before: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DoAdminInspectEvent {
    pub id: i64,
    pub action: String,
    pub actor: String,
    pub detail_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DoAdminInspectResp {
    pub status: DoStatusResp,
    pub window: DoAdminInspectWindow,
    pub credits: DoAdminInspectBalanceSplit,
    pub daily_free: Vec<DoAdminInspectDailyFreeItem>,
    pub daily_free_reset: u64,
    pub holds: DoAdminInspectHolds,
    pub dedupe: DoAdminInspectDedupe,
    pub preview_budget: DoAdminInspectPreviewBudget,
    pub active_session_count: usize,
    pub revoked_all_before: u64,
    pub sessions: Vec<DoAdminInspectSession>,
    pub safety_state: DoAdminInspectSafetyState,
    pub admin_events: Vec<DoAdminInspectEvent>,
    #[serde(default)]
    pub total_sessions_count: Option<u64>,
    #[serde(default)]
    pub total_admin_events_count: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentitySummary {
    pub provider_id: String,
    pub issuer: String,
    pub subject: String,
    pub purpose: String,
    pub label: Option<String>,
    pub verified_email: Option<String>,
    pub assurance_level: String,
    pub assurance_method: Option<String>,
    pub assurance_verified_at: Option<i64>,
    pub assurance_expires_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountEntryResp {
    pub id: String,
    pub account_do_key: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub created_at: i64,
    pub last_login: i64,
    pub plan: Option<String>,
    pub banned: bool,
    #[serde(default)]
    pub merged_into: Option<String>,
    pub terms_version_accepted: Option<i64>,
    pub terms_accepted_at: Option<i64>,
    pub topup_count: i64,
    pub topup_points: String,
    pub like_count: i64,
    pub identities: Vec<IdentitySummary>,
    pub live_status: Option<DoStatusResp>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LikesBreakdown {
    pub post: i64,
    pub image: i64,
    pub video: i64,
    pub total: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccountMergeRecord {
    pub merge_id: String,
    pub preserved_user_id: String,
    pub abandoned_user_id: String,
    pub preserved_do_key: String,
    pub abandoned_do_key: String,
    pub favorites_mode: String,
    pub paid_credits_moved: i64,
    pub plan_refund_moved: i64,
    pub free_credits_forfeited: i64,
    pub identities_moved: i64,
    pub status: String,
    pub created_at: i64,
    pub completed_at: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccountDetailResp {
    pub account: AccountEntryResp,
    pub inspect: Option<DoAdminInspectResp>,
    #[serde(default)]
    pub inspect_fallback: bool,
    pub likes: LikesBreakdown,
    pub payments: Vec<PaymentRecordResp>,
    pub merges: Vec<AccountMergeRecord>,
    pub reports: Vec<ContentReportItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccountsListResp {
    pub summary: AccountsSummary,
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    #[serde(default)]
    pub live_sort_capped: bool,
    #[serde(default)]
    pub live_sort_scan_limit: usize,
    pub accounts: Vec<AccountEntryResp>,
    pub selected: Option<AccountEntryResp>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminPlanMutationReq {
    pub user_id: String,
    pub plan: String,
    pub days: Option<u32>,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdminPlanMutationResp {
    pub user_id: String,
    pub plan: Option<String>,
    pub period_end: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminCreditMutationReq {
    pub user_id: String,
    pub points: i64,
    pub credit_type: String,
    pub reason: String,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdminCreditMutationResp {
    pub user_id: String,
    pub balance: i64,
    pub applied: bool,
    #[serde(default)]
    pub credit_type: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminBanMutationReq {
    pub user_id: String,
    pub banned: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdminBanMutationResp {
    pub user_id: String,
    pub banned: bool,
    pub sessions_revoked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminSessionRevokeReq {
    pub user_id: String,
    pub sid: Option<String>,
    pub revoke_all: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdminSessionRevokeResp {
    pub user_id: String,
    pub sid: Option<String>,
    pub revoked: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminBillingPrefsReq {
    pub user_id: String,
    pub allow_paid_media: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdminBillingPrefsResp {
    pub user_id: String,
    pub allow_paid_media: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PaymentRecordResp {
    pub tx_hash: String,
    pub address: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    pub chain: String,
    pub token: String,
    pub amount: String,
    pub points: String,
    pub status: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PaymentsListResp {
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
    pub payments: Vec<PaymentRecordResp>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SafetyConfigResp {
    pub schema_version: u32,
    pub revision: u64,
    pub min_enforce_rev: u64,
    pub policy_digest: String,
    pub vocab_digest: String,
    pub activation_status: String,
    pub safety_enabled: bool,
    pub policies: Vec<ContentPolicy>,
    pub presets: Vec<ContentPolicy>,
    pub unclassified_mode: UnclassifiedMode,
    pub fixed_blur_enabled: bool,
    pub age_policy: AgeVerificationPolicy,
    pub age_gate_trigger: AgeGateTrigger,
    pub similarity: SimilarityDefaults,
    pub geo: GeoPolicy,
    pub legal: LegalDocConfig,
    pub legacy_unclassified_note: String,
    #[serde(default)]
    pub legacy_upgrade_notice: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveSafetyReq {
    pub revision: u64,
    pub safety_enabled: bool,
    pub policies: Vec<ContentPolicy>,
    pub unclassified_mode: UnclassifiedMode,
    pub fixed_blur_enabled: bool,
    pub age_policy: AgeVerificationPolicy,
    pub age_gate_trigger: AgeGateTrigger,
    pub similarity: SimilarityDefaults,
    pub geo: GeoPolicy,
    pub legal: LegalDocConfig,
    pub confirm_policy_v3_migration: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveSafetyResp {
    pub ok: bool,
    #[serde(default)]
    pub unchanged: bool,
    pub pending_activation: bool,
    pub activation_status: String,
    pub revision: u64,
    pub min_enforce_rev: u64,
    pub tightened: bool,
    pub terms_bumped: bool,
    pub auto_disabled_providers: Vec<AuthProviderId>,
    pub policy_digest: String,
    pub vocab_digest: String,
    pub policies: Vec<ContentPolicy>,
    pub legal: LegalDocConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderView {
    pub config: AuthProviderPublicConfig,
    pub supports_strict_age_verification: bool,
    pub allowed_under_age_policy: bool,
    pub secret_field_name: Option<String>,
    pub has_client_secret: bool,
    pub kid: Option<String>,
    pub updated_at: Option<i64>,
    pub updated_by: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProvidersResp {
    pub ok: bool,
    #[serde(default)]
    pub unchanged: bool,
    pub pending_activation: bool,
    pub activation_status: String,
    pub revision: u64,
    pub min_enforce_rev: u64,
    pub policy_digest: String,
    pub digest: String,
    pub age_policy: AgeVerificationPolicy,
    pub current_kid: String,
    pub has_prev_key: bool,
    #[serde(default)]
    pub public_origin: String,
    pub providers: Vec<ProviderView>,
}

pub type SaveProvidersResp = ProvidersResp;

#[derive(Debug, Clone, Serialize)]
pub struct ProviderUpdateItem {
    pub id: AuthProviderId,
    pub enabled: bool,
    pub display_name: Option<String>,
    pub issuer: Option<String>,
    pub public_client_id: Option<String>,
    pub soft_birthday_check: bool,
    pub secret_value: Option<String>,
    pub clear_secret: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveProvidersReq {
    pub revision: u64,
    pub providers: Vec<ProviderUpdateItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RotateSecretsResp {
    pub current_kid: String,
    pub total_rows: usize,
    pub rotated: usize,
    pub skipped_current: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReportCounts {
    pub open: i64,
    pub reviewing: i64,
    pub resolved: i64,
    pub dismissed: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ContentReportItem {
    pub id: String,
    pub reporter_key: String,
    pub reporter_user_id: Option<String>,
    pub target_kind: String,
    pub target_id: i64,
    pub reason: String,
    pub note: Option<String>,
    pub status: String,
    pub created_at: i64,
    pub resolved_at: Option<i64>,
    pub resolved_by: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReportsListResp {
    pub status: String,
    pub counts: ReportCounts,
    pub reports: Vec<ContentReportItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolveReportReq {
    pub status: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResolveReportResp {
    pub id: String,
    pub status: String,
    pub resolved_at: Option<i64>,
    pub resolved_by: Option<String>,
}

// ---------------------------------------------------------------------------
// Low-level Fetch Helpers
// ---------------------------------------------------------------------------

async fn send_raw(
    method: &str,
    url: &str,
    body_json: Option<String>,
) -> Result<(u16, String), ApiCallError> {
    let window =
        web_sys::window().ok_or_else(|| ApiCallError::plain("Browser window unavailable"))?;

    let init = RequestInit::new();
    init.set_method(method);
    init.set_mode(RequestMode::SameOrigin);
    init.set_credentials(RequestCredentials::SameOrigin);

    let headers = Headers::new()
        .map_err(|e| ApiCallError::plain(format!("Failed to construct headers: {e:?}")))?;
    headers
        .set("Accept", "application/json")
        .map_err(|e| ApiCallError::plain(format!("Header error: {e:?}")))?;

    if method != "GET" && method != "HEAD" {
        headers
            .set(ADMIN_CSRF_HEADER, "1")
            .map_err(|e| ApiCallError::plain(format!("CSRF header error: {e:?}")))?;
        headers
            .set("Content-Type", "application/json")
            .map_err(|e| ApiCallError::plain(format!("Content-Type header error: {e:?}")))?;
    }

    init.set_headers(&headers);
    if let Some(json) = body_json {
        init.set_body(&wasm_bindgen::JsValue::from_str(&json));
    }

    let request = Request::new_with_str_and_init(url, &init)
        .map_err(|e| ApiCallError::plain(format!("Failed to build request: {e:?}")))?;

    let resp_val = JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|e| ApiCallError::plain(format!("Network request failed: {e:?}")))?;
    let resp: Response = resp_val
        .dyn_into()
        .map_err(|_| ApiCallError::plain("Unexpected response object"))?;

    let status = resp.status();
    let text_promise = resp
        .text()
        .map_err(|e| ApiCallError::plain(format!("Failed to read response body: {e:?}")))?;
    let text = JsFuture::from(text_promise)
        .await
        .map_err(|e| ApiCallError::plain(format!("Failed to await response text: {e:?}")))?
        .as_string()
        .unwrap_or_default();

    Ok((status, text))
}

fn decode_api_error(status: u16, text: &str) -> ApiCallError {
    if let Ok(api_err) = serde_json::from_str::<ApiErrorBody>(text) {
        return ApiCallError {
            message: format!("HTTP {status}: {}", api_err.error),
            field_errors: api_err.field_errors,
        };
    }
    let msg = if text.trim().is_empty() {
        format!("HTTP {status}")
    } else {
        format!("HTTP {status}: {}", text.trim())
    };
    ApiCallError::plain(msg)
}

pub async fn get_json<T: DeserializeOwned>(url: &str) -> Result<T, String> {
    let (status, text) = send_raw("GET", url, None).await.map_err(|e| e.message)?;
    if !(200..300).contains(&status) {
        return Err(decode_api_error(status, &text).message);
    }
    serde_json::from_str::<T>(&text)
        .map_err(|e| format!("Failed to decode JSON response: {e}"))
}

pub async fn post_json<B: Serialize, T: DeserializeOwned>(
    url: &str,
    body: &B,
) -> Result<T, String> {
    let encoded =
        serde_json::to_string(body).map_err(|e| format!("Failed to serialize request: {e}"))?;
    let (status, text) = send_raw("POST", url, Some(encoded))
        .await
        .map_err(|e| e.message)?;
    if !(200..300).contains(&status) {
        return Err(decode_api_error(status, &text).message);
    }
    serde_json::from_str::<T>(&text)
        .map_err(|e| format!("Failed to decode JSON response: {e}"))
}

/// Posts a settings/activation request and distinguishes:
/// - `Ok(ActivationResult::Active(T))` on 2xx activation ACK
/// - `Ok(ActivationResult::PendingActivation(PendingActivationResp))` when D1 saved
///   as `pending_do_ack` and `SitePolicyDO` failed to acknowledge
/// - `Err(ApiCallError)` on validation/conflict/network errors (preserving `field_errors`).
pub async fn post_json_activatable<B: Serialize, T: DeserializeOwned>(
    url: &str,
    body: &B,
) -> Result<ActivationResult<T>, ApiCallError> {
    let encoded = serde_json::to_string(body)
        .map_err(|e| ApiCallError::plain(format!("Failed to serialize request: {e}")))?;
    let (status, text) = send_raw("POST", url, Some(encoded)).await?;

    if (200..300).contains(&status) {
        let parsed = serde_json::from_str::<T>(&text)
            .map_err(|e| ApiCallError::plain(format!("Failed to decode JSON response: {e}")))?;
        return Ok(ActivationResult::Active(parsed));
    }

    if let Ok(pending) = serde_json::from_str::<PendingActivationResp>(&text)
        && pending.pending_activation
    {
        return Ok(ActivationResult::PendingActivation(pending));
    }

    Err(decode_api_error(status, &text))
}

pub fn url_encode_component(raw: &str) -> String {
    js_sys::encode_uri_component(raw)
        .as_string()
        .unwrap_or_default()
}

/// Copies `text` to the system clipboard using the async Clipboard API first,
/// falling back to a temporary `<textarea>` + `document.execCommand("copy")`
/// for non-secure HTTP LAN contexts.
pub async fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    let Some(window) = web_sys::window() else {
        return Err("Browser window unavailable".to_string());
    };

    let nav = window.navigator();
    let clip_prop = js_sys::Reflect::get(nav.as_ref(), &"clipboard".into()).ok();
    if clip_prop
        .as_ref()
        .is_some_and(|v| !v.is_undefined() && !v.is_null())
    {
        let promise = nav.clipboard().write_text(text);
        if JsFuture::from(promise).await.is_ok() {
            return Ok(());
        }
    }

    let document = window
        .document()
        .ok_or_else(|| "Document unavailable".to_string())?;
    let body = document
        .body()
        .ok_or_else(|| "Document body unavailable".to_string())?;
    let ta: web_sys::HtmlTextAreaElement = document
        .create_element("textarea")
        .map_err(|_| "Failed to create temporary textarea".to_string())?
        .dyn_into()
        .map_err(|_| "Failed to cast textarea".to_string())?;
    ta.set_value(text);
    let _ = ta.set_attribute("readonly", "");
    let _ = ta.set_attribute(
        "style",
        "position:fixed;top:-9999px;left:-9999px;opacity:0;pointer-events:none;",
    );
    let _ = body.append_child(&ta);
    ta.select();
    let html_doc: web_sys::HtmlDocument = document
        .dyn_into()
        .map_err(|_| "HtmlDocument unavailable".to_string())?;
    let copied = html_doc.exec_command("copy").unwrap_or(false);
    let _ = body.remove_child(&ta);
    if copied {
        Ok(())
    } else {
        Err("Clipboard write was blocked by the browser".to_string())
    }
}

pub fn format_ts_utc(secs: i64) -> String {
    if secs <= 0 {
        return "—".to_string();
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02} UTC")
}

pub fn now_epoch_secs() -> u64 {
    (js_sys::Date::now() / 1000.0).max(0.0) as u64
}

pub fn format_integer_commas(digits: &str) -> String {
    let trimmed = digits.trim_start_matches('0');
    let s = if trimmed.is_empty() { "0" } else { trimmed };
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 3);
    let len = bytes.len();
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

pub fn format_number(n: i64) -> String {
    if n < 0 {
        format!("-{}", format_integer_commas(&n.unsigned_abs().to_string()))
    } else {
        format_integer_commas(&n.to_string())
    }
}

pub fn format_points_str(raw: &str) -> String {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('-')
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return format!("-{}", format_integer_commas(rest));
    }
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        return format_integer_commas(s);
    }
    s.to_string()
}

pub fn format_usd_from_points(points: i64, points_per_usd: i64) -> Option<String> {
    if points_per_usd <= 0 {
        return None;
    }
    let usd = (points as f64) / (points_per_usd as f64);
    if usd < 0.0 {
        Some(format!("-${:.2}", usd.abs()))
    } else {
        Some(format!("${usd:.2}"))
    }
}

pub fn format_usd_from_points_str(points_str: &str, points_per_usd: i64) -> Option<String> {
    if points_per_usd <= 0 {
        return None;
    }
    let pts = points_str.trim().parse::<f64>().ok()?;
    let usd = pts / (points_per_usd as f64);
    if usd < 0.0 {
        Some(format!("-${:.2}", usd.abs()))
    } else {
        Some(format!("${usd:.2}"))
    }
}

pub fn format_token_amount(chain: &str, token: &str, raw_amount: &str) -> String {
    let token_lower = token.trim().to_ascii_lowercase();
    let sym = token_lower.to_ascii_uppercase();
    let decimals: usize = match (chain.trim().to_ascii_lowercase().as_str(), token_lower.as_str()) {
        (_, "eth") => 18,
        (_, "sol") => 9,
        (_, "usdt" | "usdc") => 6,
        ("ethereum", _) => 18,
        ("solana", _) => 9,
        _ => return format!("{} {sym}", raw_amount.trim()),
    };
    let raw = raw_amount.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return if sym.is_empty() {
            raw.to_string()
        } else {
            format!("{raw} {sym}")
        };
    }
    let digits = raw.trim_start_matches('0');
    if digits.is_empty() {
        return if matches!(token_lower.as_str(), "usdt" | "usdc") {
            format!("0.00 {sym}")
        } else {
            format!("0 {sym}")
        };
    }
    let (whole_raw, frac_full) = if digits.len() <= decimals {
        let mut frac = String::with_capacity(decimals);
        for _ in 0..(decimals - digits.len()) {
            frac.push('0');
        }
        frac.push_str(digits);
        ("0", frac)
    } else {
        let split = digits.len() - decimals;
        (&digits[..split], digits[split..].to_string())
    };
    let whole = format_integer_commas(whole_raw);
    let is_stable = matches!(token_lower.as_str(), "usdt" | "usdc");
    let max_frac = 6usize;
    let frac_trimmed = frac_full.trim_end_matches('0');
    if frac_trimmed.is_empty() {
        return if is_stable {
            format!("{whole}.00 {sym}")
        } else {
            format!("{whole} {sym}")
        };
    }
    if frac_trimmed.len() > max_frac {
        let prefix = &frac_full[..max_frac];
        let prefix_trimmed = prefix.trim_end_matches('0');
        if prefix_trimmed.is_empty() {
            if whole_raw == "0" {
                return format!("<0.000001 {sym}");
            }
            return format!("{whole} {sym}");
        }
        return format!("{whole}.{prefix_trimmed} {sym}");
    }
    if is_stable && frac_trimmed.len() < 2 {
        format!("{whole}.{frac_trimmed:0<2} {sym}")
    } else {
        format!("{whole}.{frac_trimmed} {sym}")
    }
}

/// Generate an RFC 4122 UUID v4 string using `window.crypto.getRandomValues`
/// when available (with a `Math.random` fallback).
pub fn generate_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    let mut filled = false;
    if let Some(win) = web_sys::window()
        && let Ok(crypto) =
            js_sys::Reflect::get(win.as_ref(), &wasm_bindgen::JsValue::from_str("crypto"))
        && !crypto.is_undefined()
        && !crypto.is_null()
        && let Ok(get_random_fn) =
            js_sys::Reflect::get(&crypto, &wasm_bindgen::JsValue::from_str("getRandomValues"))
        && let Ok(func) = get_random_fn.dyn_into::<js_sys::Function>()
    {
        let arr = js_sys::Uint8Array::new_with_length(16);
        if func.call1(&crypto, &arr).is_ok() {
            arr.copy_to(&mut bytes);
            filled = true;
        }
    }
    if !filled {
        for b in &mut bytes {
            *b = (js_sys::Math::random() * 256.0) as u8;
        }
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn base58_val(b: u8) -> Option<u8> {
    match b {
        b'1'..=b'9' => Some(b - b'1'),
        b'A'..=b'H' => Some(9 + (b - b'A')),
        b'J'..=b'N' => Some(17 + (b - b'J')),
        b'P'..=b'Z' => Some(22 + (b - b'P')),
        b'a'..=b'k' => Some(33 + (b - b'a')),
        b'm'..=b'z' => Some(44 + (b - b'm')),
        _ => None,
    }
}

/// Returns `true` iff `input` is canonical Base58 that decodes to exactly 64 bytes
/// (Solana Ed25519 transaction signature length).
pub fn is_valid_solana_signature(input: &str) -> bool {
    if input.is_empty() || input.len() > 88 {
        return false;
    }
    let zeros = input.bytes().take_while(|&b| b == b'1').count();
    if zeros > 64 {
        return false;
    }
    let mut out = [0u8; 65];
    let mut len = 0usize;
    for b in input.bytes() {
        let Some(val) = base58_val(b) else {
            return false;
        };
        let mut carry = val as u32;
        for byte in out[..len].iter_mut() {
            carry += (*byte as u32) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            if len >= 65 {
                return false;
            }
            out[len] = (carry & 0xff) as u8;
            len += 1;
            carry >>= 8;
        }
    }
    zeros + len == 64
}

pub fn tx_explorer_url(chain: &str, tx_hash: &str) -> Option<String> {
    let hash = tx_hash.trim();
    match chain.trim().to_ascii_lowercase().as_str() {
        "ethereum" => {
            if hash.len() == 66
                && (hash.starts_with("0x") || hash.starts_with("0X"))
                && hash[2..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                Some(format!("https://etherscan.io/tx/{hash}"))
            } else {
                None
            }
        }
        "solana" => {
            if is_valid_solana_signature(hash) {
                Some(format!("https://solscan.io/tx/{hash}"))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn truncate_middle(raw: &str, head: usize, tail: usize) -> String {
    let count = raw.chars().count();
    if count <= head + tail + 3 {
        return raw.to_string();
    }
    let start: String = raw.chars().take(head).collect();
    let end: String = raw.chars().skip(count.saturating_sub(tail)).collect();
    format!("{start}…{end}")
}

pub fn format_countdown(target_secs: u64, now_secs: u64) -> Option<String> {
    if target_secs <= now_secs {
        return None;
    }
    let diff = target_secs - now_secs;
    let days = diff / 86_400;
    let hours = (diff % 86_400) / 3_600;
    let mins = (diff % 3_600) / 60;
    if days > 0 {
        Some(format!("{days}d {hours}h"))
    } else if hours > 0 {
        Some(format!("{hours}h {mins}m"))
    } else if mins > 0 {
        Some(format!("{mins}m"))
    } else {
        Some("<1m".to_string())
    }
}

pub fn format_duration_secs(secs: u64) -> String {
    let mins = secs / 60;
    let rem = secs % 60;
    if mins > 0 {
        format!("{mins}m {rem}s")
    } else {
        format!("{rem}s")
    }
}

#[cfg(test)]
mod tests {
    use super::{is_valid_solana_signature, tx_explorer_url};

    #[test]
    fn solana_signature_validation_checks_exact_64_bytes() {
        // 64 leading '1's = 64 zero bytes (valid 64-byte signature)
        let all_zeros = "1".repeat(64);
        assert!(is_valid_solana_signature(&all_zeros));
        assert!(tx_explorer_url("solana", &all_zeros).is_some());

        // Real 64-byte Ed25519 Solana signature (88 Base58 chars)
        let real_sig = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW";
        assert!(is_valid_solana_signature(real_sig));
        assert_eq!(
            tx_explorer_url("solana", real_sig).as_deref(),
            Some("https://solscan.io/tx/5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW")
        );

        // 32-byte Solana pubkey (44 chars) must be rejected
        assert!(!is_valid_solana_signature("11111111111111111111111111111111"));
        assert!(tx_explorer_url("solana", "So11111111111111111111111111111111111111112").is_none());

        // 63 bytes and 65 bytes must be rejected
        assert!(!is_valid_solana_signature(&"1".repeat(63)));
        assert!(!is_valid_solana_signature(&"1".repeat(65)));
        assert!(!is_valid_solana_signature(&format!("{}2", "1".repeat(64))));

        // Invalid Base58 characters must be rejected
        assert!(!is_valid_solana_signature(&format!("0{}", "1".repeat(63))));
        assert!(!is_valid_solana_signature(&format!("O{}", "1".repeat(63))));
    }
}
