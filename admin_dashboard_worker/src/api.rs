//! JSON wire DTOs for `/admin/api/*` (Policy v3 + Two-Phase Activation + Catalog Validation).
//!
//! Secret values are write-only on `ProviderUpdateItem` (never included in any
//! `GET` response struct or redacted `Debug` output).

use std::{collections::HashMap, fmt};

use serde::{Deserialize, Serialize};
use site_access::{
    AgeGateTrigger, AgeVerificationPolicy, AuthProviderId, AuthProviderPublicConfig, ContentPolicy,
    GeoPolicy, LegalDocConfig, PolicyRef, SimilarityDefaults, UnclassifiedMode,
};

use crate::settings::AccessPolicy;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldValidationError {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    pub field: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_errors: Vec<FieldValidationError>,
}

/// D1 `site_settings.activation_status` two-phase publication state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationStatus {
    #[default]
    Active,
    PendingDoAck,
    Failed,
}

impl ActivationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::PendingDoAck => "pending_do_ack",
            Self::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "pending_do_ack" => Self::PendingDoAck,
            "failed" => Self::Failed,
            _ => Self::Active,
        }
    }

    pub const fn is_pending(self) -> bool {
        !matches!(self, Self::Active)
    }
}

/// Returned when D1 saved the revision as `pending_do_ack` but `SitePolicyDO`
/// failed to acknowledge exact `(revision, policy_digest)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingActivationResp {
    pub ok: bool,
    pub pending_activation: bool,
    pub activation_status: String,
    pub revision: u64,
    pub min_enforce_rev: u64,
    pub policy_digest: String,
    pub error: String,
}

/// Returned by idempotent `POST /admin/api/policy/retry-activation` on ACK success.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryActivationResp {
    pub ok: bool,
    pub pending_activation: bool,
    pub activation_status: String,
    pub revision: u64,
    pub min_enforce_rev: u64,
    pub policy_digest: String,
}

// ---------------------------------------------------------------------------
// Overview & Access Settings
// ---------------------------------------------------------------------------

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_upgrade_notice: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveAccessReq {
    pub revision: u64,
    pub access: AccessPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

// ---------------------------------------------------------------------------
// Accounts & Payments
// ---------------------------------------------------------------------------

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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoAdminInspectBalanceSplit {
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
pub struct DoAdminInspectWindow {
    pub views_per_window: Option<i64>,
    pub searches_per_window: Option<i64>,
    pub win_start: u64,
    pub win_views_used: i64,
    pub win_searches_used: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoAdminInspectDailyFreeItem {
    pub kind: String,
    pub label: String,
    pub used: i64,
    pub limit: i64,
    pub price: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoAdminInspectHoldSummary {
    pub hold_id: String,
    pub kind: String,
    pub source: String,
    pub cost: i64,
    pub path: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoAdminInspectHolds {
    pub active_count: usize,
    pub reserved_points: i64,
    pub items: Vec<DoAdminInspectHoldSummary>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoAdminInspectDedupe {
    pub today_count: usize,
    pub yesterday_count: usize,
    pub total_24h: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoAdminInspectPreviewBudget {
    pub unique_used: u32,
    pub max_unique: u32,
    pub total_hits: u32,
    pub max_total_hits: u32,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoAdminInspectEvent {
    pub id: i64,
    pub action: String,
    pub actor: String,
    pub detail_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(default)]
    pub total_sessions_count: Option<u64>,
    pub revoked_all_before: u64,
    pub sessions: Vec<DoAdminInspectSession>,
    pub safety_state: DoAdminInspectSafetyState,
    #[serde(default)]
    pub total_admin_events_count: Option<u64>,
    pub admin_events: Vec<DoAdminInspectEvent>,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LikesBreakdown {
    pub post: i64,
    pub image: i64,
    pub video: i64,
    pub total: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPlanMutationReq {
    pub user_id: String,
    pub plan: String,
    #[serde(default)]
    pub days: Option<u32>,
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPlanMutationResp {
    pub user_id: String,
    pub plan: Option<String>,
    pub period_end: u64,
    pub status: DoStatusResp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCreditMutationReq {
    pub user_id: String,
    pub points: i64,
    #[serde(default)]
    pub credit_type: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCreditMutationResp {
    pub user_id: String,
    pub balance: i64,
    pub applied: bool,
    #[serde(default)]
    pub credit_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminBanMutationReq {
    pub user_id: String,
    pub banned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminBanMutationResp {
    pub user_id: String,
    pub banned: bool,
    pub sessions_revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSessionRevokeReq {
    pub user_id: String,
    /// When `Some`, revokes only that single session ID (blank strings are rejected with 400).
    /// When `None`, `revoke_all` MUST be explicitly `true` to revoke all active sessions + legacy cookies.
    #[serde(default)]
    pub sid: Option<String>,
    #[serde(default)]
    pub revoke_all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSessionRevokeResp {
    pub user_id: String,
    pub sid: Option<String>,
    pub revoked: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminBillingPrefsReq {
    pub user_id: String,
    pub allow_paid_media: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminBillingPrefsResp {
    pub user_id: String,
    pub allow_paid_media: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentsListResp {
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
    pub payments: Vec<PaymentRecordResp>,
}

/// Insert ASCII commas into an unsigned decimal integer string.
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

/// Human-format raw on-chain base units (wei, lamports, or 6-decimal stablecoins)
/// using exact decimal string math (never loses precision via `f64`).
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

/// Build a safe external block explorer URL for validated Ethereum or Solana tx hashes.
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
            let valid_b58 = |b: u8| {
                matches!(
                    b,
                    b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
                )
            };
            if (32..=128).contains(&hash.len()) && hash.bytes().all(valid_b58) {
                Some(format!("https://solscan.io/tx/{hash}"))
            } else {
                None
            }
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Content Safety (Policy v3), Similarity, Geo, Age & Legal
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_upgrade_notice: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// Must be `true` ONLY when publishing explicitly from the Content Safety Policy v3
    /// builder; defaults to `false` so non-safety tabs (`Similarity & Geo`, `Age & Legal`)
    /// or older clients fail closed (`409 Conflict`) when D1 holds a legacy pre-v3 row.
    #[serde(default)]
    pub confirm_policy_v3_migration: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

// ---------------------------------------------------------------------------
// Auth Providers & Masked Secrets
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

/// Response returned by `POST /admin/api/providers` (identical shape to [`ProvidersResp`]).
pub type SaveProvidersResp = ProvidersResp;

/// Write-only provider update item. Custom `Debug` redacts `secret_value`.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProviderUpdateItem {
    pub id: AuthProviderId,
    pub enabled: bool,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub public_client_id: Option<String>,
    #[serde(default)]
    pub soft_birthday_check: bool,
    /// Write-only secret material (stored encrypted in `provider_secrets`, NEVER in `site_settings`).
    #[serde(default)]
    pub secret_value: Option<String>,
    /// Explicitly deletes the stored encrypted secret for this provider.
    #[serde(default)]
    pub clear_secret: bool,
}

impl fmt::Debug for ProviderUpdateItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderUpdateItem")
            .field("id", &self.id)
            .field("enabled", &self.enabled)
            .field("display_name", &self.display_name)
            .field("issuer", &self.issuer)
            .field("public_client_id", &self.public_client_id)
            .field("soft_birthday_check", &self.soft_birthday_check)
            .field(
                "secret_value",
                &self.secret_value.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clear_secret", &self.clear_secret)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveProvidersReq {
    pub revision: u64,
    pub providers: Vec<ProviderUpdateItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateSecretsResp {
    pub current_kid: String,
    pub total_rows: usize,
    pub rotated: usize,
    pub skipped_current: usize,
    pub failed: usize,
}

// ---------------------------------------------------------------------------
// Content Reports Moderation Queue
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportCounts {
    pub open: i64,
    pub reviewing: i64,
    pub resolved: i64,
    pub dismissed: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportsListResp {
    pub status: String,
    pub counts: ReportCounts,
    pub reports: Vec<ContentReportItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveReportReq {
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveReportResp {
    pub id: String,
    pub status: String,
    pub resolved_at: Option<i64>,
    pub resolved_by: Option<String>,
}
