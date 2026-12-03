//! Client helpers for the `UserAccount` Durable Object.
//! All internal DO requests use the synthetic origin `https://do` — only the path is meaningful.

use serde::{Deserialize, Serialize};
use site_access::{AssuranceLevel, PolicyRef, SessionContext};
use worker::{Env, Method, Request, RequestInit, Response, Result};

use crate::types::{BalanceResp, CreditReq, InitReq, StatusResp};

pub const DO_BINDING: &str = "USER_ACCOUNT";

// ---------------------------------------------------------------------------
// Session, Preferences, Terms & Preview Budget DO Wire Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionContextReq {
    #[serde(default)]
    pub sid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionIssueReq {
    pub sid: String,
    pub auth_method: String,
    pub identity_key: String,
    #[serde(default)]
    pub binding_id: String,
    pub assurance_level: AssuranceLevel,
    pub strict_age_ok: bool,
    pub expires_at: u64,
    /// Optional preserved original authentication timestamp (e.g. for cross-device
    /// transfers so claiming a transfer never refreshes `created_at` / recent-auth checks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionIssueResp {
    pub sid: String,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRevokeReq {
    pub sid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionRevokeAllReq {
    pub identity_key: Option<String>,
    pub strict_only: bool,
    /// Optional specific caller `sid` to revoke atomically alongside other filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_sid: Option<String>,
    /// When `true`, also bumps `revoked_all_before` so legacy cutover cookies
    /// (`sid: None`) are invalidated atomically.
    #[serde(default)]
    pub invalidate_legacy: bool,
    /// Optional admin actor email recorded in DO `admin_events` audit log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Optional idempotency operation ID persisted in DO `session_revoke_ops` so
    /// replaying a lost-ack revocation returns the stored receipt without revoking
    /// newly issued sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRevokeAllResp {
    pub revoked: u64,
    /// `true` when `revoked_all_before` transitioned from `0` to a nonzero cutoff,
    /// invalidating legacy (`sid: None`) cutover cookies for the first time even when
    /// zero active v2 sessions existed.
    #[serde(default)]
    pub legacy_invalidated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfoResp {
    pub sid: String,
    pub auth_method: String,
    pub identity_key: String,
    #[serde(default)]
    pub binding_id: String,
    pub assurance_level: AssuranceLevel,
    pub strict_age_ok: bool,
    pub created_at: u64,
    pub expires_at: u64,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefsUpdateReq {
    pub enabled_switchers: Vec<PolicyRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pref_version: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoPrefsConflictResp {
    pub error: String,
    pub pref_version: u64,
    pub enabled_switchers: Vec<PolicyRef>,
}

#[derive(Debug, Clone)]
pub enum DoPrefsUpdateOutcome {
    Updated(SessionContext),
    Conflict(DoPrefsConflictResp),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TermsAcceptReq {
    pub terms_version: u32,
    pub terms_digest: String,
    pub accepted_at: Option<u64>,
    #[serde(default)]
    pub self_attestation: Option<bool>,
    #[serde(default)]
    pub sid: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgeConfirmReq {
    #[serde(default)]
    pub sid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingPrefsReq {
    pub allow_paid_media: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BillingPrefsResp {
    pub allow_paid_media: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewBudgetReq {
    #[serde(default, alias = "path")]
    pub key: String,
    #[serde(default)]
    pub head: bool,
    #[serde(default)]
    pub guest: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewBudgetResp {
    pub allowed: bool,
    pub remaining: u32,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeCreditBreakdown {
    pub balance: i64,
    pub paid_balance_transfer: i64,
    #[serde(default)]
    pub airdrop_balance_transfer: i64,
    pub free_balance_forfeited: i64,
    pub plan_refund_total: i64,
    pub plan_refund_paid: i64,
    #[serde(default)]
    pub plan_refund_airdrop: i64,
    pub plan_free_forfeited: i64,
    pub total_transferable: i64,
    pub total_free_forfeited: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergePreviewDoReq {
    pub legacy_paid_deposits: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergePreviewDoResp {
    pub balance: i64,
    pub plan: Option<String>,
    pub period_end: u64,
    pub total_views: i64,
    pub banned: bool,
    pub suspended: bool,
    pub merged_into: Option<String>,
    #[serde(default)]
    pub drained_merge_id: Option<String>,
    pub credits: MergeCreditBreakdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeDrainDoReq {
    pub merge_id: String,
    pub preserved_do_key: String,
    pub legacy_paid_deposits: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeDrainDoResp {
    pub merge_id: String,
    pub credits: MergeCreditBreakdown,
    pub total_views_transferred: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeDrainRejectResp {
    pub error: String,
    pub permanent: bool,
}

#[derive(Debug, Clone)]
pub enum MergeDrainOutcome {
    Drained(MergeDrainDoResp),
    PermanentReject(String),
    TransientErr(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeReceiveDoReq {
    pub merge_id: String,
    pub paid_points: i64,
    #[serde(default)]
    pub airdrop_points: i64,
    /// Credited D1 `payments` total reassigned from the abandoned user to the preserved user
    /// during Phase 3, subtracted from `merged_paid_in` so chained merges never double-count.
    #[serde(default)]
    pub reassigned_d1_paid_deposits: i64,
    pub total_views: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeReceiveDoResp {
    pub balance: i64,
    pub total_views: i64,
    pub applied: bool,
}

// ---------------------------------------------------------------------------
// Read-Only Deep Admin Inspection (`GET /admin-inspect`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInspectBalanceSplit {
    pub balance: i64,
    pub paid_balance: i64,
    pub airdrop_balance: i64,
    pub free_balance: i64,
    pub merged_paid_in: i64,
    pub plan_paid: i64,
    pub plan_paid_real: i64,
    #[serde(default)]
    pub plan_paid_airdrop: i64,
    pub prorated_refund_total: i64,
    pub prorated_refund_paid: i64,
    #[serde(default)]
    pub prorated_refund_airdrop: i64,
    pub initialized: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInspectWindow {
    pub views_per_window: Option<i64>,
    pub searches_per_window: Option<i64>,
    pub win_start: u64,
    pub win_views_used: i64,
    pub win_searches_used: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInspectDailyFreeItem {
    pub kind: String,
    pub label: String,
    pub used: i64,
    pub limit: i64,
    pub price: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInspectHoldSummary {
    pub hold_id: String,
    pub kind: String,
    pub source: String,
    pub cost: i64,
    pub path: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInspectHolds {
    pub active_count: usize,
    pub reserved_points: i64,
    pub items: Vec<AdminInspectHoldSummary>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInspectDedupe {
    pub today_count: usize,
    pub yesterday_count: usize,
    pub total_24h: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInspectPreviewBudget {
    pub unique_used: u32,
    pub max_unique: u32,
    pub total_hits: u32,
    pub max_total_hits: u32,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInspectSession {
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInspectSafetyState {
    pub enabled_switchers: Vec<PolicyRef>,
    pub pref_version: u64,
    pub terms_version: Option<u32>,
    pub terms_digest: Option<String>,
    pub terms_accepted_at: Option<u64>,
    pub self_attested_18: bool,
    pub revoked_all_before: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInspectEvent {
    pub id: i64,
    pub action: String,
    pub actor: String,
    pub detail_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminInspectResp {
    pub status: StatusResp,
    pub window: AdminInspectWindow,
    pub credits: AdminInspectBalanceSplit,
    pub daily_free: Vec<AdminInspectDailyFreeItem>,
    pub daily_free_reset: u64,
    pub holds: AdminInspectHolds,
    pub dedupe: AdminInspectDedupe,
    pub preview_budget: AdminInspectPreviewBudget,
    pub active_session_count: usize,
    #[serde(default)]
    pub total_sessions_count: Option<u64>,
    pub revoked_all_before: u64,
    pub sessions: Vec<AdminInspectSession>,
    pub safety_state: AdminInspectSafetyState,
    #[serde(default)]
    pub total_admin_events_count: Option<u64>,
    pub admin_events: Vec<AdminInspectEvent>,
}

// ---------------------------------------------------------------------------
// Low-level & Typed DO Clients
// ---------------------------------------------------------------------------

/// Low-level call to a user's Durable Object keyed by `do_key` (`users_v2.account_do_key`).
pub async fn call_do<B: Serialize>(
    env: &Env,
    do_key: &str,
    method: Method,
    path: &str,
    body: Option<&B>,
) -> Result<Response> {
    let stub = env
        .durable_object(DO_BINDING)?
        .id_from_name(do_key)?
        .get_stub()?;
    let mut init = RequestInit::new();
    init.with_method(method);
    if let Some(b) = body {
        let json = serde_json::to_string(b).map_err(|e| worker::Error::RustError(e.to_string()))?;
        init.headers.set("content-type", "application/json")?;
        init.with_body(Some(json.into()));
    }
    let req = Request::new_with_init(&format!("https://do{path}"), &init)?;
    stub.fetch_with_request(req).await
}

fn expect_ok(resp: &Response, what: &str) -> Result<()> {
    match resp.status_code() {
        200 => Ok(()),
        code => Err(worker::Error::RustError(format!("{what} failed: {code}"))),
    }
}

pub async fn do_status(env: &Env, do_key: &str) -> Result<StatusResp> {
    let mut resp = call_do::<()>(env, do_key, Method::Get, "/status", None).await?;
    expect_ok(&resp, "do status")?;
    resp.json().await
}

/// Idempotent: applies the free grant on first touch, no-op afterwards.
pub async fn do_init(env: &Env, do_key: &str) -> Result<StatusResp> {
    let body = InitReq {
        address: do_key.to_string(),
    };
    let mut resp = call_do(env, do_key, Method::Post, "/init", Some(&body)).await?;
    expect_ok(&resp, "do init")?;
    resp.json().await
}

pub async fn do_credit(env: &Env, do_key: &str, req: &CreditReq) -> Result<BalanceResp> {
    let mut resp = call_do(env, do_key, Method::Post, "/credit", Some(req)).await?;
    expect_ok(&resp, "do credit")?;
    resp.json().await
}

pub async fn payment_applied(env: &Env, do_key: &str, hash: &str) -> Result<bool> {
    let mut resp = call_do(env, do_key, Method::Post, "/payment-applied", Some(&hash)).await?;
    expect_ok(&resp, "payment lookup")?;
    resp.json().await
}

pub async fn do_session_context(
    env: &Env,
    do_key: &str,
    sid: Option<&str>,
) -> Result<SessionContext> {
    let req = SessionContextReq {
        sid: sid.map(str::to_string),
    };
    let mut resp = call_do(env, do_key, Method::Post, "/session-context", Some(&req)).await?;
    expect_ok(&resp, "do session-context")?;
    resp.json().await
}

pub async fn do_session_issue(
    env: &Env,
    do_key: &str,
    req: &SessionIssueReq,
) -> Result<SessionIssueResp> {
    let mut resp = call_do(env, do_key, Method::Post, "/session-issue", Some(req)).await?;
    expect_ok(&resp, "do session-issue")?;
    resp.json().await
}

pub async fn do_session_revoke(env: &Env, do_key: &str, sid: &str) -> Result<()> {
    let req = SessionRevokeReq {
        sid: sid.to_string(),
        actor: None,
    };
    let resp = call_do(env, do_key, Method::Post, "/session-revoke", Some(&req)).await?;
    expect_ok(&resp, "do session-revoke")
}

pub async fn do_session_revoke_all(
    env: &Env,
    do_key: &str,
    req: &SessionRevokeAllReq,
) -> Result<SessionRevokeAllResp> {
    let mut resp = call_do(env, do_key, Method::Post, "/session-revoke-all", Some(req)).await?;
    expect_ok(&resp, "do session-revoke-all")?;
    resp.json().await
}

pub async fn do_session_info(
    env: &Env,
    do_key: &str,
    sid: &str,
) -> Result<Option<SessionInfoResp>> {
    let req = SessionRevokeReq {
        sid: sid.to_string(),
        actor: None,
    };
    let mut resp = call_do(env, do_key, Method::Post, "/session-info", Some(&req)).await?;
    match resp.status_code() {
        200 => Ok(Some(resp.json().await?)),
        404 => Ok(None),
        code => Err(worker::Error::RustError(format!(
            "do session-info failed: {code}"
        ))),
    }
}

pub async fn do_prefs_update(
    env: &Env,
    do_key: &str,
    req: &PrefsUpdateReq,
) -> Result<DoPrefsUpdateOutcome> {
    let mut resp = call_do(env, do_key, Method::Post, "/prefs-update", Some(req)).await?;
    match resp.status_code() {
        200 => Ok(DoPrefsUpdateOutcome::Updated(resp.json().await?)),
        409 => Ok(DoPrefsUpdateOutcome::Conflict(resp.json().await?)),
        code => Err(worker::Error::RustError(format!(
            "do prefs-update failed: {code}"
        ))),
    }
}

pub async fn do_terms_accept(env: &Env, do_key: &str, req: &TermsAcceptReq) -> Result<()> {
    let resp = call_do(env, do_key, Method::Post, "/terms-accept", Some(req)).await?;
    expect_ok(&resp, "do terms-accept")
}

pub async fn do_age_confirm(env: &Env, do_key: &str, req: &AgeConfirmReq) -> Result<()> {
    let resp = call_do(env, do_key, Method::Post, "/age-confirm", Some(req)).await?;
    expect_ok(&resp, "do age-confirm")
}

pub async fn do_billing_prefs(
    env: &Env,
    do_key: &str,
    allow_paid_media: bool,
) -> Result<BillingPrefsResp> {
    let req = BillingPrefsReq {
        allow_paid_media,
        actor: None,
    };
    let mut resp = call_do(env, do_key, Method::Post, "/billing-prefs", Some(&req)).await?;
    expect_ok(&resp, "do billing-prefs")?;
    resp.json().await
}

pub async fn do_merge_preview(
    env: &Env,
    do_key: &str,
    legacy_paid_deposits: i64,
) -> Result<MergePreviewDoResp> {
    let req = MergePreviewDoReq {
        legacy_paid_deposits,
    };
    let mut resp = call_do(env, do_key, Method::Post, "/merge-preview", Some(&req)).await?;
    expect_ok(&resp, "do merge-preview")?;
    resp.json().await
}

pub fn classify_merge_drain_http_error(code: u16, body: &str) -> MergeDrainOutcome {
    if matches!(code, 403 | 409 | 410)
        && let Ok(rej) = serde_json::from_str::<MergeDrainRejectResp>(body)
        && rej.permanent
    {
        return MergeDrainOutcome::PermanentReject(rej.error);
    }
    MergeDrainOutcome::TransientErr(format!("do merge-drain failed ({code}): {body}"))
}

pub async fn do_merge_drain(
    env: &Env,
    do_key: &str,
    req: &MergeDrainDoReq,
) -> Result<MergeDrainOutcome> {
    let mut resp = call_do(env, do_key, Method::Post, "/merge-drain", Some(req)).await?;
    match resp.status_code() {
        200 => Ok(MergeDrainOutcome::Drained(resp.json().await?)),
        code => {
            let body = resp.text().await.unwrap_or_default();
            Ok(classify_merge_drain_http_error(code, &body))
        }
    }
}

pub async fn do_merge_receive(
    env: &Env,
    do_key: &str,
    req: &MergeReceiveDoReq,
) -> Result<MergeReceiveDoResp> {
    let mut resp = call_do(env, do_key, Method::Post, "/merge-receive", Some(req)).await?;
    match resp.status_code() {
        200 => resp.json().await,
        code => {
            let msg = resp.text().await.unwrap_or_default();
            Err(worker::Error::RustError(format!(
                "do merge-receive failed ({code}): {msg}"
            )))
        }
    }
}
