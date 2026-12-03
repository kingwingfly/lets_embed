//! Typed HTTP client & DTOs for `user_worker` APIs and `/api/like_previews`.
#![allow(dead_code)]

use std::collections::VecDeque;

use leptos::prelude::*;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use site_access::{AssuranceLevel, AuthProviderPublicConfig, PolicyRef, PublicSitePolicy};
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, Request, RequestCredentials, RequestInit, RequestMode, Response};

pub const SAFETY_INVALIDATE_STORAGE_KEY: &str = "lets-embed:safety-invalidate";
pub const HIDDEN_CHANGE_STORAGE_KEY: &str = "lets-embed:hidden-change";
const HIDDEN_CACHE_NAMESPACE: &str = "lets-embed:hidden:";
const MAX_SEEN_EVENT_NONCES: usize = 64;

#[derive(Clone, Debug)]
pub struct ApiErr {
    pub status: u16,
    pub message: String,
    pub body: String,
}

impl ApiErr {
    pub fn display(&self) -> String {
        if self.message.is_empty() {
            format!("Request failed (HTTP {})", self.status)
        } else {
            self.message.clone()
        }
    }
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(default)]
    error: Option<String>,
}

async fn send_request(
    method: &str,
    url: &str,
    json_body: Option<String>,
) -> Result<(u16, String), ApiErr> {
    let win = web_sys::window().ok_or_else(|| ApiErr {
        status: 0,
        message: "Browser window unavailable.".into(),
        body: String::new(),
    })?;
    let init = RequestInit::new();
    init.set_method(method);
    init.set_mode(RequestMode::SameOrigin);
    init.set_credentials(RequestCredentials::SameOrigin);

    let headers = Headers::new().map_err(|_| ApiErr {
        status: 0,
        message: "Failed to construct request headers.".into(),
        body: String::new(),
    })?;
    let _ = headers.set("Accept", "application/json");
    let _ = headers.set("X-Requested-With", "fetch");
    let _ = headers.set(site_access::USER_CSRF_HEADER, "1");
    if let Some(body) = json_body {
        let _ = headers.set("Content-Type", "application/json");
        init.set_body(&wasm_bindgen::JsValue::from_str(&body));
    }
    init.set_headers(&headers);

    let req = Request::new_with_str_and_init(url, &init).map_err(|_| ApiErr {
        status: 0,
        message: "Failed to build HTTP request.".into(),
        body: String::new(),
    })?;
    let resp_val = JsFuture::from(win.fetch_with_request(&req))
        .await
        .map_err(|_| ApiErr {
            status: 0,
            message: "Network error — please check your connection.".into(),
            body: String::new(),
        })?;
    let resp: Response = resp_val.dyn_into().map_err(|_| ApiErr {
        status: 0,
        message: "Invalid HTTP response.".into(),
        body: String::new(),
    })?;
    let status = resp.status();
    let text = match resp.text() {
        Ok(p) => JsFuture::from(p)
            .await
            .ok()
            .and_then(|v| v.as_string())
            .unwrap_or_default(),
        Err(_) => String::new(),
    };
    if !(200..300).contains(&status) {
        let msg = serde_json::from_str::<ErrorEnvelope>(&text)
            .ok()
            .and_then(|e| e.error)
            .unwrap_or_else(|| {
                if text.trim().is_empty() {
                    format!("Request failed (HTTP {status})")
                } else {
                    text.trim().chars().take(200).collect()
                }
            });
        return Err(ApiErr {
            status,
            message: msg,
            body: text,
        });
    }
    Ok((status, text))
}

pub async fn get_json<T: DeserializeOwned>(url: &str) -> Result<T, ApiErr> {
    let (status, text) = send_request("GET", url, None).await?;
    serde_json::from_str(&text).map_err(|e| ApiErr {
        status,
        message: format!("Failed to decode response: {e}"),
        body: text,
    })
}

pub async fn post_json<B: Serialize, T: DeserializeOwned>(url: &str, body: &B) -> Result<T, ApiErr> {
    let payload = serde_json::to_string(body).map_err(|e| ApiErr {
        status: 0,
        message: format!("Failed to encode request: {e}"),
        body: String::new(),
    })?;
    let (status, text) = send_request("POST", url, Some(payload)).await?;
    serde_json::from_str(&text).map_err(|e| ApiErr {
        status,
        message: format!("Failed to decode response: {e}"),
        body: text,
    })
}

pub async fn post_empty(url: &str) -> Result<(), ApiErr> {
    let _ = send_request("POST", url, None).await?;
    Ok(())
}

pub async fn post_json_empty<B: Serialize>(url: &str, body: &B) -> Result<(), ApiErr> {
    let payload = serde_json::to_string(body).map_err(|e| ApiErr {
        status: 0,
        message: format!("Failed to encode request: {e}"),
        body: String::new(),
    })?;
    let _ = send_request("POST", url, Some(payload)).await?;
    Ok(())
}

pub async fn delete_json<B: Serialize, T: DeserializeOwned>(
    url: &str,
    body: &B,
) -> Result<T, ApiErr> {
    let payload = serde_json::to_string(body).map_err(|e| ApiErr {
        status: 0,
        message: format!("Failed to encode request: {e}"),
        body: String::new(),
    })?;
    let (status, text) = send_request("DELETE", url, Some(payload)).await?;
    serde_json::from_str(&text).map_err(|e| ApiErr {
        status,
        message: format!("Failed to decode response: {e}"),
        body: text,
    })
}

pub async fn delete_json_empty<B: Serialize>(url: &str, body: &B) -> Result<(), ApiErr> {
    let payload = serde_json::to_string(body).map_err(|e| ApiErr {
        status: 0,
        message: format!("Failed to encode request: {e}"),
        body: String::new(),
    })?;
    let _ = send_request("DELETE", url, Some(payload)).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// API Wire DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
pub struct BootstrapResp {
    pub siwe_domain: String,
    pub public_url: String,
    pub chain_id: u64,
    pub policy: PublicSitePolicy,
    pub policy_digest: String,
    pub signed_in: bool,
    pub deposit_open: bool,
    pub points_per_usd: i64,
    pub minimum_topup: i64,
    #[serde(default)]
    pub signup_points: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct NonceResp {
    pub nonce: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct IdentityView {
    pub provider_id: String,
    pub issuer: String,
    pub subject: String,
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub verified_email: Option<String>,
    #[serde(default)]
    pub assurance_level: AssuranceLevel,
    #[serde(default)]
    pub assurance_method: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PlanView {
    pub id: String,
    pub price_points: i64,
    pub views_per_window: Option<i64>,
    pub searches_per_window: i64,
    pub period_days: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PricingItemView {
    pub kind: String,
    pub label: String,
    pub price: i64,
    pub daily_free: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PricingSummary {
    pub points_per_usd: i64,
    pub minimum_topup: i64,
    pub signup_points: i64,
    pub dedupe_hours: u64,
    pub eth_deposit: String,
    pub sol_deposit: String,
    pub plans: Vec<PlanView>,
    pub items: Vec<PricingItemView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SwitcherEligibility {
    pub id: String,
    pub grant_generation: u64,
    pub opted_in: bool,
    pub effective: bool,
    pub country_excluded: bool,
    #[serde(default)]
    pub missing_requirements: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MeResp {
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
    pub daily_free_used: std::collections::HashMap<String, i64>,
    #[serde(default)]
    pub daily_free_reset: u64,
    pub user_id: String,
    pub account_do_key: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub identities: Vec<IdentityView>,
    pub linked_eth_address: Option<String>,
    pub linked_solana_address: Option<String>,
    #[serde(default)]
    pub enabled_switchers: Vec<PolicyRef>,
    #[serde(default)]
    pub effective_switchers: Vec<PolicyRef>,
    #[serde(default)]
    pub switcher_statuses: Vec<SwitcherEligibility>,
    #[serde(default = "default_pref_version")]
    pub pref_version: u64,
    pub terms_version_accepted: Option<u32>,
    pub terms_digest_accepted: Option<String>,
    pub terms_accepted_at: Option<u64>,
    pub terms_up_to_date: bool,
    #[serde(default)]
    pub accepted_current_terms: bool,
    pub assurance_level: AssuranceLevel,
    pub strict_age_ok: bool,
    pub session_auth_time: Option<u64>,
    pub can_link_identity_now: bool,
    pub available_providers: Vec<AuthProviderPublicConfig>,
    pub policy: PublicSitePolicy,
    pub pricing: PricingSummary,
}

fn default_pref_version() -> u64 {
    1
}

#[derive(Clone, Debug, Deserialize)]
pub struct QrMatrix {
    pub size: usize,
    pub bits: String,
}

impl QrMatrix {
    pub fn to_svg(&self) -> String {
        let quiet = 4usize;
        let dim = self.size + quiet * 2;
        let mut rects = String::new();
        let bytes = self.bits.as_bytes();
        for y in 0..self.size {
            let row_start = y * self.size;
            for x in 0..self.size {
                if bytes.get(row_start + x).is_some_and(|&b| b == b'1' || b == b'#') {
                    let rx = x + quiet;
                    let ry = y + quiet;
                    rects.push_str(&format!(
                        r##"<rect x="{rx}" y="{ry}" width="1" height="1" fill="#0c4a6e"/>"##
                    ));
                }
            }
        }
        format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" shape-rendering="crispEdges"><rect width="{dim}" height="{dim}" fill="#ffffff"/>{rects}</svg>"##
        )
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct TelegramStartResp {
    pub auth_url: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct HandoffStartResp {
    pub session_id: String,
    pub poll_secret: String,
    pub verify_code: String,
    pub approve_url: String,
    pub expires_in: u64,
    pub qr: Option<QrMatrix>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct HandoffInfoResp {
    pub status: String,
    pub verify_code: String,
    pub approve_nonce: String,
    pub expires_in: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct HandoffPollResp {
    pub status: String,
    #[serde(default)]
    pub address: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TransferCreateResp {
    pub code: String,
    pub expires_in: u64,
    pub qr: Option<QrMatrix>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EmailStartResp {
    pub sent: bool,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EmailVerifyResp {
    pub user_id: String,
    pub action: String,
    pub next: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AcceptTermsConflictResp {
    pub error: String,
    pub terms_version: u32,
    pub terms_digest: String,
    pub terms_md: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AcceptTermsOkResp {
    pub terms_version_accepted: u32,
    pub terms_digest_accepted: String,
    pub terms_accepted_at: u64,
    pub assurance_level: AssuranceLevel,
    pub strict_age_ok: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AgeConfirmResp {
    pub ok: bool,
    pub assurance_level: AssuranceLevel,
    pub strict_age_ok: bool,
    pub age_verified: bool,
    #[serde(default)]
    pub effective_switchers: Vec<PolicyRef>,
    #[serde(default)]
    pub switcher_statuses: Vec<SwitcherEligibility>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PreferencesResp {
    #[serde(default)]
    pub enabled_switchers: Vec<PolicyRef>,
    #[serde(default)]
    pub effective_switchers: Vec<PolicyRef>,
    #[serde(default = "default_pref_version")]
    pub pref_version: u64,
    #[serde(default)]
    pub switcher_statuses: Vec<SwitcherEligibility>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BillingPreferencesResp {
    pub allow_paid_media: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PreferencesConflictResp {
    pub error: String,
    pub pref_version: u64,
    #[serde(default)]
    pub enabled_switchers: Vec<PolicyRef>,
    #[serde(default)]
    pub effective_switchers: Vec<PolicyRef>,
    #[serde(default)]
    pub switcher_statuses: Vec<SwitcherEligibility>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RevealResponse {
    pub clear_url: String,
    #[serde(default)]
    pub policy_rev: u64,
    #[serde(default)]
    pub expires_at: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LinkStartResp {
    pub authorize_url: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MergeAccountSummary {
    pub user_id: String,
    pub display_address: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub identities: Vec<IdentityView>,
    pub balance: i64,
    pub paid_balance: i64,
    #[serde(default)]
    pub airdrop_balance: i64,
    pub free_balance: i64,
    pub plan: Option<String>,
    pub period_end: u64,
    pub plan_refund_paid: i64,
    #[serde(default)]
    pub plan_refund_airdrop: i64,
    pub favorites_count: i64,
    pub payments_count: i64,
    pub total_views: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MergeTransferPreview {
    pub paid_balance_moved: i64,
    #[serde(default)]
    pub airdrop_balance_moved: i64,
    pub plan_refund_moved: i64,
    #[serde(default)]
    pub plan_refund_airdrop_moved: i64,
    pub total_credits_added: i64,
    pub free_credits_forfeited: i64,
    pub resulting_balance: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MergePreviewResp {
    pub merge_ticket: String,
    pub expires_at: u64,
    pub current_account: MergeAccountSummary,
    pub other_account: MergeAccountSummary,
    pub keep_current: MergeTransferPreview,
    pub keep_other: MergeTransferPreview,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StartWalletMergeResp {
    Linked {
        provider_id: String,
        subject: String,
    },
    MergeRequired {
        merge_ticket: String,
        preview: Box<MergePreviewResp>,
    },
}

#[derive(Clone, Debug, Deserialize)]
pub struct ConfirmMergeResp {
    pub merge_id: String,
    pub preserved_user_id: String,
    pub abandoned_user_id: String,
    pub paid_balance_moved: i64,
    #[serde(default)]
    pub airdrop_balance_moved: i64,
    pub plan_refund_moved: i64,
    #[serde(default)]
    pub plan_refund_airdrop_moved: i64,
    pub total_credits_added: i64,
    pub free_credits_forfeited: i64,
    pub new_balance: i64,
    pub favorites_count: i64,
    pub identities_count: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PaymentRow {
    pub tx_hash: String,
    pub chain: String,
    pub token: String,
    pub amount: String,
    pub points: String,
    pub status: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RatesResp {
    pub eth_usd: f64,
    pub sol_usd: f64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PrepareCheckoutResp {
    pub sender: String,
    pub recipient: String,
    pub network: String,
    pub transaction: serde_json::Value,
    pub estimated_points: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TopupResp {
    pub credited_points: i64,
    pub balance: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LikeRow {
    pub kind: String,
    pub target_id: i64,
    pub created_at: i64,
}

fn deserialize_opt_cursor<'de, D>(de: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawCursor {
        Str(String),
        Int(i64),
    }
    Ok(Option::<RawCursor>::deserialize(de)?.map(|c| match c {
        RawCursor::Str(s) => s,
        RawCursor::Int(n) => n.to_string(),
    }))
}

#[derive(Clone, Debug, Deserialize)]
pub struct LikesResp {
    pub items: Vec<LikeRow>,
    #[serde(default, deserialize_with = "deserialize_opt_cursor")]
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct HiddenRow {
    pub kind: String,
    pub target_id: i64,
    #[serde(default)]
    pub reason: Option<String>,
    pub created_at: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct HiddenListResp {
    pub items: Vec<HiddenRow>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub total: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct HiddenStatusResp {
    #[serde(default)]
    pub hidden: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct HiddenToggleResp {
    pub hidden: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BulkUnhideResp {
    #[serde(default)]
    pub removed: usize,
}

// ---------------------------------------------------------------------------
// Browser Navigation & Query Helpers
// ---------------------------------------------------------------------------

pub fn current_pathname() -> String {
    web_sys::window()
        .and_then(|w| w.location().pathname().ok())
        .unwrap_or_else(|| "/user/login".to_string())
}

pub fn current_search_param(name: &str) -> Option<String> {
    let search = web_sys::window()?.location().search().ok()?;
    let params = web_sys::UrlSearchParams::new_with_str(&search).ok()?;
    params.get(name).filter(|s| !s.trim().is_empty())
}

pub fn current_hash() -> String {
    web_sys::window()
        .and_then(|w| w.location().hash().ok())
        .unwrap_or_default()
}

fn try_scroll_into_view(id: &str) -> bool {
    if let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(id))
    {
        el.scroll_into_view();
        true
    } else {
        false
    }
}

pub fn scroll_to_element(id: &str) {
    let _ = try_scroll_into_view(id);
    if web_sys::window().is_some() {
        let target_id = id.to_string();
        leptos::prelude::request_animation_frame(move || {
            let _ = try_scroll_into_view(&target_id);
        });
    }
}

pub fn clear_hash_if_matches(expected_hash: &str) {
    let Some(win) = web_sys::window() else {
        return;
    };
    let current = win.location().hash().unwrap_or_default();
    if !current.eq_ignore_ascii_case(expected_hash) {
        return;
    }
    let path = win.location().pathname().unwrap_or_default();
    let search = win.location().search().unwrap_or_default();
    let clean_url = format!("{path}{search}");
    if let Ok(hist) = win.history() {
        let _ = hist.replace_state_with_url(&JsValue::NULL, "", Some(&clean_url));
    }
}

pub fn set_hash(hash: &str) {
    let Some(win) = web_sys::window() else {
        return;
    };
    let path = win.location().pathname().unwrap_or_default();
    let search = win.location().search().unwrap_or_default();
    let trimmed = hash.trim();
    let next_url = if trimmed.is_empty() {
        format!("{path}{search}")
    } else if trimmed.starts_with('#') {
        format!("{path}{search}{trimmed}")
    } else {
        format!("{path}{search}#{trimmed}")
    };
    if let Ok(hist) = win.history() {
        let _ = hist.replace_state_with_url(&JsValue::NULL, "", Some(&next_url));
    }
}

pub fn use_hash_change_listener(on_hash: impl Fn(String) + Clone + 'static) {
    if let Some(win) = web_sys::window() {
        let cb = Closure::<dyn Fn(web_sys::Event)>::new(move |_ev: web_sys::Event| {
            on_hash(current_hash());
        });
        let _ = win.add_event_listener_with_callback("hashchange", cb.as_ref().unchecked_ref());
        let win_clean = win.clone();
        let _ = StoredValue::new_local(LocalCleanup(Some(Box::new(move || {
            let _ = win_clean
                .remove_event_listener_with_callback("hashchange", cb.as_ref().unchecked_ref());
            drop(cb);
        }))));
    }
}

pub fn current_origin() -> String {
    web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .unwrap_or_default()
}

pub fn sanitize_next(raw: Option<&str>) -> String {
    let Some(s) = raw.map(str::trim) else {
        return "/".to_string();
    };
    if !s.starts_with('/')
        || s.starts_with("//")
        || s.contains('\\')
        || s.chars().any(char::is_control)
        || s.len() > 512
    {
        return "/".to_string();
    }
    let origin = current_origin();
    if !origin.is_empty() {
        match web_sys::Url::new_with_base(s, &origin) {
            Ok(resolved) if resolved.origin() == origin => {}
            _ => return "/".to_string(),
        }
    }
    s.to_string()
}

pub fn navigate_hard(url: &str) {
    if let Some(win) = web_sys::window() {
        let _ = win.location().assign(url);
    }
}

pub fn clear_search_param(name: &str) {
    let Some(win) = web_sys::window() else {
        return;
    };
    let search = win.location().search().unwrap_or_default();
    let Ok(params) = web_sys::UrlSearchParams::new_with_str(&search) else {
        return;
    };
    if !params.has(name) {
        return;
    }
    params.delete(name);
    let path = win.location().pathname().unwrap_or_default();
    let hash = win.location().hash().unwrap_or_default();
    let next_search: String = params.to_string().into();
    let clean_url = if next_search.is_empty() {
        format!("{path}{hash}")
    } else {
        format!("{path}?{next_search}{hash}")
    };
    if let Ok(hist) = win.history() {
        let _ = hist.replace_state_with_url(&JsValue::NULL, "", Some(&clean_url));
    }
}

pub fn format_number(n: i64) -> String {
    let neg = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + usize::from(neg));
    if neg {
        out.push('-');
    }
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (digits.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub fn format_points(n: i64) -> String {
    if n == 1 {
        "1 point".to_string()
    } else {
        format!("{} points", format_number(n))
    }
}

/// Format remaining time until `epoch_secs` (e.g. `"in 2h 15m"`, `"in 18m"`).
/// Returns `None` if `epoch_secs == 0` or already elapsed.
pub fn format_time_until(epoch_secs: u64) -> Option<String> {
    if epoch_secs == 0 {
        return None;
    }
    let now_secs = (js_sys::Date::now() / 1000.0).floor().max(0.0) as u64;
    if epoch_secs <= now_secs {
        return None;
    }
    let rem = epoch_secs - now_secs;
    let hours = rem / 3600;
    let mins = (rem % 3600) / 60;
    if hours > 0 && mins > 0 {
        Some(format!("in {hours}h {mins}m"))
    } else if hours > 0 {
        Some(format!("in {hours}h"))
    } else if mins > 0 {
        Some(format!("in {mins}m"))
    } else {
        Some("in under 1m".to_string())
    }
}

/// Format a UNIX epoch timestamp (seconds) as `YYYY-MM-DD` (UTC).
pub fn format_epoch_date(epoch_secs: u64) -> String {
    let ms = (epoch_secs as f64) * 1000.0;
    let d = js_sys::Date::new(&JsValue::from_f64(ms));
    let y = d.get_utc_full_year();
    let m = d.get_utc_month() + 1;
    let day = d.get_utc_date();
    format!("{y:04}-{m:02}-{day:02}")
}

// ---------------------------------------------------------------------------
// Cross-Tab Safety & Session Invalidation (`BroadcastChannel` + `localStorage`)
// ---------------------------------------------------------------------------

struct LocalCleanup(Option<Box<dyn FnOnce()>>);

impl Drop for LocalCleanup {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

/// Parse `SAFETY_INVALIDATE_STORAGE_KEY` (`"{reason}:{ts}"` or `"{reason}:{ts}:{nonce}"`)
/// into `(reason, dedupe_key)` so `BroadcastChannel` and `storage` deliveries of the same
/// invalidation event share one exact dedupe key while staying backwards-compatible with
/// older `{reason}:{ts}` payloads.
pub(crate) fn parse_safety_invalidation_storage_value(raw: &str) -> (String, String) {
    let mut parts = raw.splitn(3, ':');
    let reason = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("invalidate")
        .to_string();
    let ts_part = parts.next().map(str::trim).filter(|s| !s.is_empty());
    let nonce_part = parts.next().map(str::trim).filter(|s| !s.is_empty());
    let dedupe_key = if let Some(n) = nonce_part {
        format!("inv:{n}")
    } else if let Some(t) = ts_part {
        format!("inv:{reason}:{t}")
    } else {
        String::new()
    };
    (reason, dedupe_key)
}

pub(crate) fn safety_invalidation_channel_dedupe_key(
    reason: &str,
    ts: Option<f64>,
    nonce: Option<&str>,
) -> String {
    if let Some(n) = nonce.map(str::trim).filter(|s| !s.is_empty()) {
        return format!("inv:{n}");
    }
    if let Some(t) = ts.filter(|v| v.is_finite()) {
        return format!("inv:{reason}:{t:.0}");
    }
    String::new()
}

/// Broadcast a cross-tab invalidation event (`logout`, `account_change`,
/// `opt_out`, `prefs_change`, `policy_change`) via both
/// `BroadcastChannel("lets_embed_safety")` and `localStorage` fallback with a shared
/// dedupe `nonce` so receiving tabs process each event at most once.
pub fn broadcast_safety_invalidation(reason: &str) {
    let ts = js_sys::Date::now();
    let nonce = next_event_nonce();
    let sender = local_tab_sender_id();
    if let Ok(ch) =
        web_sys::BroadcastChannel::new(lets_embed_ui::browser::SAFETY_CHANNEL_NAME)
    {
        let payload = js_sys::Object::new();
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("type"),
            &JsValue::from_str("invalidate"),
        );
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("reason"),
            &JsValue::from_str(reason),
        );
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("ts"),
            &JsValue::from_f64(ts),
        );
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("nonce"),
            &JsValue::from_str(&nonce),
        );
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("sender"),
            &JsValue::from_str(&sender),
        );
        let _ = ch.post_message(&payload);
        ch.close();
    }
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item(
            SAFETY_INVALIDATE_STORAGE_KEY,
            &format!("{reason}:{ts:.0}:{nonce}"),
        );
    }
}

/// Subscribe to cross-tab safety invalidation events (`BroadcastChannel("lets_embed_safety")`
/// + `storage` events on `SAFETY_INVALIDATE_STORAGE_KEY`), deduplicating dual channel +
/// storage deliveries per listener instance. Cleans up automatically on unmount.
pub fn use_safety_invalidation_listener(on_invalidate: impl Fn(String) + Clone + 'static) {
    let seen: std::rc::Rc<std::cell::RefCell<VecDeque<String>>> =
        std::rc::Rc::new(std::cell::RefCell::new(VecDeque::new()));
    let record_unique = move |seen_ref: &std::rc::Rc<std::cell::RefCell<VecDeque<String>>>,
                              key: &str|
          -> bool {
        if key.is_empty() {
            return true;
        }
        let mut q = seen_ref.borrow_mut();
        if q.iter().any(|existing| existing == key) {
            return false;
        }
        if q.len() >= MAX_SEEN_EVENT_NONCES {
            q.pop_front();
        }
        q.push_back(key.to_string());
        true
    };

    if let Ok(ch) =
        web_sys::BroadcastChannel::new(lets_embed_ui::browser::SAFETY_CHANNEL_NAME)
    {
        let on_bc = on_invalidate.clone();
        let seen_bc = std::rc::Rc::clone(&seen);
        let cb = Closure::<dyn Fn(web_sys::MessageEvent)>::new(move |ev: web_sys::MessageEvent| {
            let data = ev.data();
            if !data.is_object() {
                return;
            }
            let kind = js_sys::Reflect::get(&data, &JsValue::from_str("type"))
                .ok()
                .and_then(|v| v.as_string())
                .unwrap_or_default();
            if matches!(
                kind.as_str(),
                "invalidate" | "logout" | "account_change" | "opt_out" | "prefs_change" | "policy_change"
            ) {
                let reason = js_sys::Reflect::get(&data, &JsValue::from_str("reason"))
                    .ok()
                    .and_then(|v| v.as_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(kind);
                let ts = js_sys::Reflect::get(&data, &JsValue::from_str("ts"))
                    .ok()
                    .and_then(|v| v.as_f64());
                let nonce = js_sys::Reflect::get(&data, &JsValue::from_str("nonce"))
                    .ok()
                    .and_then(|v| v.as_string());
                let dedupe_key =
                    safety_invalidation_channel_dedupe_key(&reason, ts, nonce.as_deref());
                if !record_unique(&seen_bc, &dedupe_key) {
                    return;
                }
                on_bc(reason);
            }
        });
        ch.set_onmessage(Some(cb.as_ref().unchecked_ref()));
        let _ = StoredValue::new_local(LocalCleanup(Some(Box::new(move || {
            ch.set_onmessage(None);
            ch.close();
            drop(cb);
        }))));
    }

    if let Some(win) = web_sys::window() {
        let on_st = on_invalidate;
        let seen_st = seen;
        let cb = Closure::<dyn Fn(web_sys::StorageEvent)>::new(move |ev: web_sys::StorageEvent| {
            if ev.key().as_deref() == Some(SAFETY_INVALIDATE_STORAGE_KEY)
                && let Some(raw) = ev.new_value()
            {
                let (reason, dedupe_key) = parse_safety_invalidation_storage_value(&raw);
                if !record_unique(&seen_st, &dedupe_key) {
                    return;
                }
                on_st(reason);
            }
        });
        let _ = win.add_event_listener_with_callback("storage", cb.as_ref().unchecked_ref());
        let win_clean = win.clone();
        let _ = StoredValue::new_local(LocalCleanup(Some(Box::new(move || {
            let _ = win_clean
                .remove_event_listener_with_callback("storage", cb.as_ref().unchecked_ref());
            drop(cb);
        }))));
    }
}

/// Scroll the browser viewport smoothly/immediately back to top-left `(0, 0)`.
pub fn scroll_to_top() {
    if let Some(win) = web_sys::window() {
        win.scroll_to_with_x_and_y(0.0, 0.0);
    }
}

/// Purge ALL `lets-embed:hidden:*` caches from `sessionStorage` and clear the
/// cross-tab sync ping key from `localStorage` (must run on logout / revoke-all).
pub fn purge_hidden_session_caches() {
    if let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten())
        && let Ok(len) = storage.length()
    {
        let mut to_remove = Vec::new();
        for i in 0..len {
            if let Ok(Some(k)) = storage.key(i)
                && k.starts_with(HIDDEN_CACHE_NAMESPACE)
            {
                to_remove.push(k);
            }
        }
        for k in to_remove {
            let _ = storage.remove_item(&k);
        }
    }
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.remove_item(HIDDEN_CHANGE_STORAGE_KEY);
    }
}

pub(crate) fn parse_target_id_str(raw: &str) -> Option<i64> {
    raw.trim().parse::<i64>().ok().filter(|&id| id > 0)
}

fn parse_js_target_id(val: &JsValue) -> Option<i64> {
    if let Some(s) = val.as_string() {
        return parse_target_id_str(&s);
    }
    val.as_f64()
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(|n| n as i64)
}

fn random_hex_token() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        let mut bytes = [0u8; 16];
        let mut filled = false;
        if let Some(win) = web_sys::window()
            && let Ok(crypto) = js_sys::Reflect::get(win.as_ref(), &JsValue::from_str("crypto"))
            && !crypto.is_undefined()
            && !crypto.is_null()
            && let Ok(fn_val) =
                js_sys::Reflect::get(&crypto, &JsValue::from_str("getRandomValues"))
            && let Ok(func) = fn_val.dyn_into::<js_sys::Function>()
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
        let mut out = String::with_capacity(32);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        format!("host-{n:016x}")
    }
}

fn local_tab_sender_id() -> String {
    thread_local! {
        static SENDER_ID: std::cell::OnceCell<String> = const { std::cell::OnceCell::new() };
    }
    SENDER_ID.with(|cell| cell.get_or_init(random_hex_token).clone())
}

fn next_event_nonce() -> String {
    thread_local! {
        static NONCE_SEQ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    let seq = NONCE_SEQ.with(|c| {
        let next = c.get().wrapping_add(1);
        c.set(next);
        next
    });
    format!("{}:{seq}:{}", local_tab_sender_id(), random_hex_token())
}

fn record_and_check_new_nonce(nonce: &str) -> bool {
    if nonce.trim().is_empty() {
        return true;
    }
    thread_local! {
        static SEEN: std::cell::RefCell<VecDeque<String>> = const { std::cell::RefCell::new(VecDeque::new()) };
    }
    SEEN.with(|cell| {
        let mut q = cell.borrow_mut();
        if q.iter().any(|existing| existing == nonce) {
            return false;
        }
        if q.len() >= MAX_SEEN_EVENT_NONCES {
            q.pop_front();
        }
        q.push_back(nonce.to_string());
        true
    })
}

/// Cross-tab hidden/blurred update delivered via `BroadcastChannel` (exact item deltas)
/// or `localStorage` fallback ping (no raw hidden IDs stored on disk).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HiddenSyncEvent {
    Items {
        user_id: Option<String>,
        items: Vec<(String, i64, bool)>,
    },
    Ping {
        user_id: Option<String>,
    },
}

impl HiddenSyncEvent {
    pub fn user_id(&self) -> Option<&str> {
        match self {
            Self::Items { user_id, .. } | Self::Ping { user_id } => user_id.as_deref(),
        }
    }
}

/// Broadcast per-user hidden/blurred item mutations across open tabs via
/// `BroadcastChannel("lets_embed_safety")` (`type: "hidden_change"`, with string `target_id`s
/// and per-tab `sender`/`nonce`/`user_id`) plus a minimal `localStorage` sync ping
/// (`{ sender, nonce, ts, user_id }`, storing zero raw hidden IDs).
pub fn broadcast_hidden_change(user_id: Option<&str>, items: &[(&str, i64, bool)]) {
    if items.is_empty() {
        return;
    }
    let ts = js_sys::Date::now();
    let sender = local_tab_sender_id();
    let nonce = next_event_nonce();
    let _ = record_and_check_new_nonce(&nonce);

    if let Ok(ch) =
        web_sys::BroadcastChannel::new(lets_embed_ui::browser::SAFETY_CHANNEL_NAME)
    {
        let payload = js_sys::Object::new();
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("type"),
            &JsValue::from_str("hidden_change"),
        );
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("sender"),
            &JsValue::from_str(&sender),
        );
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("nonce"),
            &JsValue::from_str(&nonce),
        );
        if let Some(uid) = user_id {
            let _ = js_sys::Reflect::set(
                &payload,
                &JsValue::from_str("user_id"),
                &JsValue::from_str(uid),
            );
        }
        let arr = js_sys::Array::new();
        for &(kind, target_id, hidden) in items {
            let id_str = target_id.to_string();
            let entry = js_sys::Object::new();
            let _ = js_sys::Reflect::set(
                &entry,
                &JsValue::from_str("kind"),
                &JsValue::from_str(kind),
            );
            let _ = js_sys::Reflect::set(
                &entry,
                &JsValue::from_str("target_id"),
                &JsValue::from_str(&id_str),
            );
            let _ = js_sys::Reflect::set(
                &entry,
                &JsValue::from_str("hidden"),
                &JsValue::from_bool(hidden),
            );
            arr.push(&entry);
        }
        let _ = js_sys::Reflect::set(&payload, &JsValue::from_str("items"), &arr);
        if items.len() == 1 {
            let (kind, target_id, hidden) = items[0];
            let id_str = target_id.to_string();
            let _ = js_sys::Reflect::set(
                &payload,
                &JsValue::from_str("kind"),
                &JsValue::from_str(kind),
            );
            let _ = js_sys::Reflect::set(
                &payload,
                &JsValue::from_str("target_id"),
                &JsValue::from_str(&id_str),
            );
            let _ = js_sys::Reflect::set(
                &payload,
                &JsValue::from_str("hidden"),
                &JsValue::from_bool(hidden),
            );
        }
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("ts"),
            &JsValue::from_f64(ts),
        );
        let _ = ch.post_message(&payload);
        ch.close();
    }

    // Store ONLY a minimal sync ping (no raw hidden item IDs) in `localStorage`.
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let encoded = serde_json::json!({
            "sender": sender,
            "nonce": nonce,
            "ts": ts,
            "user_id": user_id,
        })
        .to_string();
        let _ = storage.set_item(HIDDEN_CHANGE_STORAGE_KEY, &encoded);
    }
}

/// Subscribe to cross-tab `"hidden_change"` events on
/// `BroadcastChannel("lets_embed_safety")` + `localStorage["lets-embed:hidden-change"]`.
/// Automatically ignores self-originated events and deduplicates channel+storage delivery.
pub fn use_hidden_change_listener(on_change: impl Fn(HiddenSyncEvent) + Clone + 'static) {
    let my_sender = local_tab_sender_id();

    if let Ok(ch) =
        web_sys::BroadcastChannel::new(lets_embed_ui::browser::SAFETY_CHANNEL_NAME)
    {
        let on_bc = on_change.clone();
        let my_sender_bc = my_sender.clone();
        let cb = Closure::<dyn Fn(web_sys::MessageEvent)>::new(move |ev: web_sys::MessageEvent| {
            let data = ev.data();
            if !data.is_object() {
                return;
            }
            let msg_type = js_sys::Reflect::get(&data, &JsValue::from_str("type"))
                .ok()
                .and_then(|v| v.as_string())
                .unwrap_or_default();
            if msg_type != "hidden_change" {
                return;
            }
            let sender = js_sys::Reflect::get(&data, &JsValue::from_str("sender"))
                .ok()
                .and_then(|v| v.as_string());
            if sender.as_deref() == Some(my_sender_bc.as_str()) {
                return;
            }
            let nonce = js_sys::Reflect::get(&data, &JsValue::from_str("nonce"))
                .ok()
                .and_then(|v| v.as_string());
            if let Some(ref n) = nonce
                && !record_and_check_new_nonce(n)
            {
                return;
            }
            let user_id = js_sys::Reflect::get(&data, &JsValue::from_str("user_id"))
                .ok()
                .and_then(|v| v.as_string())
                .filter(|s| !s.trim().is_empty());

            let mut parsed = Vec::new();
            if let Ok(arr_val) = js_sys::Reflect::get(&data, &JsValue::from_str("items"))
                && js_sys::Array::is_array(&arr_val)
            {
                let arr = js_sys::Array::from(&arr_val);
                for idx in 0..arr.length() {
                    let entry = arr.get(idx);
                    if let Some(k) = js_sys::Reflect::get(&entry, &JsValue::from_str("kind"))
                        .ok()
                        .and_then(|v| v.as_string())
                        && matches!(k.as_str(), "post" | "image" | "video")
                        && let Some(id) =
                            js_sys::Reflect::get(&entry, &JsValue::from_str("target_id"))
                                .ok()
                                .and_then(|v| parse_js_target_id(&v))
                        && let Some(h) = js_sys::Reflect::get(&entry, &JsValue::from_str("hidden"))
                            .ok()
                            .and_then(|v| v.as_bool())
                    {
                        parsed.push((k, id, h));
                    }
                }
            } else if let Some(k) = js_sys::Reflect::get(&data, &JsValue::from_str("kind"))
                .ok()
                .and_then(|v| v.as_string())
                && matches!(k.as_str(), "post" | "image" | "video")
                && let Some(id) = js_sys::Reflect::get(&data, &JsValue::from_str("target_id"))
                    .ok()
                    .and_then(|v| parse_js_target_id(&v))
                && let Some(h) = js_sys::Reflect::get(&data, &JsValue::from_str("hidden"))
                    .ok()
                    .and_then(|v| v.as_bool())
            {
                parsed.push((k, id, h));
            }
            if !parsed.is_empty() {
                on_bc(HiddenSyncEvent::Items {
                    user_id,
                    items: parsed,
                });
            }
        });
        ch.set_onmessage(Some(cb.as_ref().unchecked_ref()));
        let _ = StoredValue::new_local(LocalCleanup(Some(Box::new(move || {
            ch.set_onmessage(None);
            ch.close();
            drop(cb);
        }))));
    }

    if let Some(win) = web_sys::window() {
        let on_st = on_change;
        let cb = Closure::<dyn Fn(web_sys::StorageEvent)>::new(move |ev: web_sys::StorageEvent| {
            if ev.key().as_deref() == Some(HIDDEN_CHANGE_STORAGE_KEY)
                && let Some(raw) = ev.new_value()
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            {
                let sender = val.get("sender").and_then(|v| v.as_str());
                if sender == Some(my_sender.as_str()) {
                    return;
                }
                let nonce = val.get("nonce").and_then(|v| v.as_str());
                if let Some(n) = nonce
                    && !record_and_check_new_nonce(n)
                {
                    return;
                }
                let user_id = val
                    .get("user_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(ToOwned::to_owned);
                on_st(HiddenSyncEvent::Ping { user_id });
            }
        });
        let _ = win.add_event_listener_with_callback("storage", cb.as_ref().unchecked_ref());
        let win_clean = win.clone();
        let _ = StoredValue::new_local(LocalCleanup(Some(Box::new(move || {
            let _ = win_clean
                .remove_event_listener_with_callback("storage", cb.as_ref().unchecked_ref());
            drop(cb);
        }))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_contracts_deserialize_string_cursor_and_airdrop_merge_fields() {
        let hidden: HiddenListResp = serde_json::from_str(
            r#"{"items":[],"next_cursor":"1700000000:post:42","total":12}"#,
        )
        .expect("HiddenListResp parses string cursor");
        assert_eq!(hidden.next_cursor.as_deref(), Some("1700000000:post:42"));
        assert_eq!(hidden.total, 12);

        let likes_comp: LikesResp = serde_json::from_str(
            r#"{"items":[],"next_cursor":"1700000000:image:9007199254740993"}"#,
        )
        .expect("LikesResp parses composite string cursor");
        assert_eq!(
            likes_comp.next_cursor.as_deref(),
            Some("1700000000:image:9007199254740993")
        );
        let likes_legacy: LikesResp = serde_json::from_str(
            r#"{"items":[],"next_cursor":1700000000}"#,
        )
        .expect("LikesResp parses legacy integer cursor");
        assert_eq!(likes_legacy.next_cursor.as_deref(), Some("1700000000"));

        let preview: MergeTransferPreview = serde_json::from_str(
            r#"{"paid_balance_moved":1000,"airdrop_balance_moved":500,"plan_refund_moved":200,"plan_refund_airdrop_moved":50,"total_credits_added":1750,"free_credits_forfeited":100,"resulting_balance":2750}"#,
        )
        .expect("MergeTransferPreview parses airdrop fields");
        assert_eq!(preview.airdrop_balance_moved, 500);
        assert_eq!(preview.plan_refund_airdrop_moved, 50);

        let confirmed: ConfirmMergeResp = serde_json::from_str(
            r#"{"merge_id":"m1","preserved_user_id":"u1","abandoned_user_id":"u2","paid_balance_moved":1000,"airdrop_balance_moved":500,"plan_refund_moved":200,"plan_refund_airdrop_moved":50,"total_credits_added":1750,"free_credits_forfeited":100,"new_balance":2750,"favorites_count":5,"identities_count":2}"#,
        )
        .expect("ConfirmMergeResp parses airdrop fields");
        assert_eq!(confirmed.airdrop_balance_moved, 500);
        assert_eq!(confirmed.plan_refund_airdrop_moved, 50);
    }

    #[test]
    fn target_id_string_parsing_and_nonce_dedupe_work_for_large_i64() {
        let large_id = 9_007_199_254_740_997_i64;
        assert_eq!(parse_target_id_str(&large_id.to_string()), Some(large_id));
        assert_eq!(parse_target_id_str(&i64::MAX.to_string()), Some(i64::MAX));
        assert_eq!(parse_target_id_str("0"), None);

        let nonce = next_event_nonce();
        assert!(record_and_check_new_nonce(&nonce));
        assert!(!record_and_check_new_nonce(&nonce));

        // Channel and storage deliveries of the same safety invalidation share an exact dedupe key.
        let raw_with_nonce = format!("account_change:1764000000000:{nonce}");
        let (reason, storage_key) = parse_safety_invalidation_storage_value(&raw_with_nonce);
        let chan_key = safety_invalidation_channel_dedupe_key(
            "account_change",
            Some(1_764_000_000_000.0),
            Some(&nonce),
        );
        assert_eq!(reason, "account_change");
        assert_eq!(storage_key, chan_key);
        assert_eq!(storage_key, format!("inv:{nonce}"));

        // Legacy `{reason}:{ts}` payloads without nonce still deduplicate across transports.
        let (legacy_reason, legacy_st_key) =
            parse_safety_invalidation_storage_value("logout:1764000000123");
        let legacy_ch_key =
            safety_invalidation_channel_dedupe_key("logout", Some(1_764_000_000_123.0), None);
        assert_eq!(legacy_reason, "logout");
        assert_eq!(legacy_st_key, legacy_ch_key);
    }
}
