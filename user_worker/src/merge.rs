//! Explicit dual-proof Account Linking & Account Fusion (merging 2 accounts into 1).
//!
//! Security & accounting invariants:
//! - Both accounts must prove ownership: current account via active session + recent auth
//!   (`<= 600s`) + same-origin CSRF; second account via fresh cryptographic wallet signature
//!   (purpose-scoped single-use nonce) or fresh browser-bound OAuth/OIDC callback.
//! - Payment-only wallets (`purpose = 'payment'`) NEVER confer account ownership or merge rights.
//! - Banned or suspended accounts CANNOT be merged (prevents ban evasion / credit laundering).
//! - Free signup credits on the abandoned account are forfeited; ONLY verified paid credits
//!   and the prorated paid remainder of any active subscription transfer to the preserved account.
//! - Crash-safe & idempotent via `merge_id`: abandoned DO drains & freezes atomically first,
//!   preserved DO credits idempotently (`merge_in:{merge_id}`), then D1 moves identities,
//!   favorites (per user choice), and payment history in one atomic `db.batch`, tombstoning
//!   the abandoned `users_v2` row so legacy wallet accounts can never be re-adopted.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use site_access::{AgeVerificationPolicy, AssuranceLevel, AuthProviderId, PublicSitePolicy};
use tower_cookies::Cookies;

use crate::{
    AppState, auth, challenge_do,
    do_client::{
        self, MergeCreditBreakdown, MergeDrainDoReq, MergeDrainOutcome, MergeReceiveDoReq,
        MergeReceiveDoResp,
    },
    identity::{self, ActiveSession, IdentityView, ResolvedAccount, VerifiedExternalIdentity},
    policy_do, session, siwe, solana_link,
};

const MERGE_TICKET_TTL_SECS: u64 = 600;

/// Phase-3 D1 batch statement that unions hidden items from the abandoned user into
/// the preserved user without clobbering existing rows (`INSERT OR IGNORE`).
pub(crate) const MERGE_HIDDEN_UNION_SQL: &str =
    "INSERT OR IGNORE INTO user_hidden_items (user_id, kind, target_id, reason, created_at) \
     SELECT ?1, kind, target_id, reason, created_at FROM user_hidden_items WHERE user_id = ?2";

/// Phase-3 D1 batch statement that removes the abandoned user's hidden rows after union.
pub(crate) const MERGE_HIDDEN_DELETE_ABANDONED_SQL: &str =
    "DELETE FROM user_hidden_items WHERE user_id = ?1";

const MERGE_LIKES_UNION_SQL: &str =
    "INSERT OR IGNORE INTO likes (address, kind, target_id, created_at) \
     SELECT ?1, kind, target_id, created_at FROM likes WHERE address = ?2";
const MERGE_LIKES_DELETE_SQL: &str = "DELETE FROM likes WHERE address = ?1";
const MERGE_LIKES_REASSIGN_SQL: &str = "UPDATE likes SET address = ?1 WHERE address = ?2";
const MERGE_IDENTITIES_MOVE_SQL: &str =
    "UPDATE user_identities SET user_id = ?1 WHERE user_id = ?2";
const MERGE_PAYMENTS_REASSIGN_SQL: &str =
    "UPDATE payments SET address = ?1 WHERE (address = ?2 OR address = ?3) AND status != 'pending'";
const MERGE_PRESERVED_BACKFILL_SQL: &str = "UPDATE users_v2 SET \
        display_name = COALESCE(display_name, (SELECT display_name FROM users_v2 WHERE id = ?1)), \
        email = COALESCE(email, (SELECT email FROM users_v2 WHERE id = ?1)), \
        last_login = unixepoch() WHERE id = ?2";
const MERGE_ABANDONED_CLEAR_PLAN_SQL: &str =
    "UPDATE users_v2 SET plan = NULL, plan_period_end = NULL, merged_into = ?2 WHERE id = ?1";
const MERGE_LEGACY_USERS_CLEAR_SQL: &str =
    "UPDATE users SET plan = NULL, solana_address = NULL WHERE address = ?1";

// Shared by the D1 batch and the SQLite regression tests.
fn phase3_transfers<'a>(
    mode: DbFavoritesMode,
    include_hidden: bool,
    preserved: &'a str,
    abandoned: &'a str,
    abandoned_do_key: &'a str,
) -> Vec<(&'static str, Vec<&'a str>)> {
    let mut statements = Vec::new();
    match mode {
        DbFavoritesMode::Both => {
            statements.push((MERGE_LIKES_UNION_SQL, vec![preserved, abandoned]));
            statements.push((MERGE_LIKES_DELETE_SQL, vec![abandoned]));
        }
        DbFavoritesMode::KeepPreserved => {
            statements.push((MERGE_LIKES_DELETE_SQL, vec![abandoned]));
        }
        DbFavoritesMode::KeepAbandoned => {
            statements.push((MERGE_LIKES_DELETE_SQL, vec![preserved]));
            statements.push((MERGE_LIKES_REASSIGN_SQL, vec![preserved, abandoned]));
        }
    }
    if include_hidden {
        statements.push((MERGE_HIDDEN_UNION_SQL, vec![preserved, abandoned]));
        statements.push((MERGE_HIDDEN_DELETE_ABANDONED_SQL, vec![abandoned]));
    }
    statements.push((
        "DELETE FROM merge_tickets WHERE initiator_user_id IN (?1,?2) OR other_user_id IN (?1,?2)",
        vec![preserved, abandoned],
    ));
    statements.push((MERGE_IDENTITIES_MOVE_SQL, vec![preserved, abandoned]));
    statements.push((
        MERGE_PAYMENTS_REASSIGN_SQL,
        vec![preserved, abandoned, abandoned_do_key],
    ));
    statements.push((MERGE_PRESERVED_BACKFILL_SQL, vec![abandoned, preserved]));
    statements.push((MERGE_ABANDONED_CLEAR_PLAN_SQL, vec![abandoned, preserved]));
    if session::is_valid_principal(abandoned_do_key) {
        statements.push((MERGE_LEGACY_USERS_CLEAR_SQL, vec![abandoned_do_key]));
    }
    statements
}

/// Pure reference model of the Phase-3 `user_hidden_items` merge union
/// (`INSERT OR IGNORE` into preserved + `DELETE` abandoned) for host unit tests.
#[cfg(test)]
fn union_hidden_items_for_merge(
    preserved_rows: &[crate::types::HiddenRow],
    abandoned_rows: &[crate::types::HiddenRow],
) -> Vec<crate::types::HiddenRow> {
    use std::collections::HashSet;

    let mut seen: HashSet<(String, i64)> = HashSet::new();
    let mut out = Vec::new();
    for row in preserved_rows {
        if seen.insert((row.kind.clone(), row.target_id)) {
            out.push(row.clone());
        }
    }
    for row in abandoned_rows {
        if seen.insert((row.kind.clone(), row.target_id)) {
            out.push(row.clone());
        }
    }
    out
}

/// Expected EIP-4361 statement for linking/merging an Ethereum wallet with `user_id`.
pub fn expected_siwe_merge_statement(user_id: &str) -> String {
    format!("Link or merge Ethereum wallet with account {user_id}.")
}

/// Expected Solana off-chain challenge for linking/merging a Solana wallet with `user_id`.
pub fn expected_sol_merge_challenge(user_id: &str, nonce: &str) -> String {
    format!("Link or merge Solana wallet with {user_id}\nNonce: {nonce}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PreserveTarget {
    Current,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FavoritesChoice {
    Both,
    KeepCurrent,
    KeepOther,
}

/// Canonical D1 favorites mode relative to `(preserved, abandoned)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbFavoritesMode {
    Both,
    KeepPreserved,
    KeepAbandoned,
}

impl DbFavoritesMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::KeepPreserved => "keep_preserved",
            Self::KeepAbandoned => "keep_abandoned",
        }
    }
}

/// Map UI `(preserve, favorites)` selections into canonical DB mode relative to
/// `(preserved_user_id, abandoned_user_id)`.
pub fn resolve_favorites_mode(
    preserve: PreserveTarget,
    favorites: FavoritesChoice,
) -> DbFavoritesMode {
    match (preserve, favorites) {
        (_, FavoritesChoice::Both) => DbFavoritesMode::Both,
        (PreserveTarget::Current, FavoritesChoice::KeepCurrent)
        | (PreserveTarget::Other, FavoritesChoice::KeepOther) => DbFavoritesMode::KeepPreserved,
        (PreserveTarget::Current, FavoritesChoice::KeepOther)
        | (PreserveTarget::Other, FavoritesChoice::KeepCurrent) => DbFavoritesMode::KeepAbandoned,
    }
}

fn assurance_rank(level: AssuranceLevel) -> u8 {
    match level {
        AssuranceLevel::None => 0,
        AssuranceLevel::SelfAttestation => 1,
        AssuranceLevel::ProviderSelfReportedDob => 2,
        AssuranceLevel::Verified18 => 3,
    }
}

/// Compute post-merge session `(assurance_level, strict_age_ok)` without EVER
/// promoting a caller to `Verified18` unless either their active session OR the
/// freshly verified secondary identity actually proved `Verified18 + strict_age_ok`.
pub fn resolve_merge_session_assurance(
    policy: &PublicSitePolicy,
    cur_assurance: AssuranceLevel,
    cur_strict: bool,
    other_assurance: AssuranceLevel,
    other_strict: bool,
) -> (AssuranceLevel, bool) {
    let strict_ok = (cur_strict && cur_assurance == AssuranceLevel::Verified18)
        || (other_strict && other_assurance == AssuranceLevel::Verified18);
    let mut best = if assurance_rank(other_assurance) > assurance_rank(cur_assurance) {
        other_assurance
    } else {
        cur_assurance
    };
    if best == AssuranceLevel::Verified18 && !strict_ok {
        best = AssuranceLevel::None;
    }
    if policy.age_policy == AgeVerificationPolicy::Off && best == AssuranceLevel::SelfAttestation {
        best = AssuranceLevel::None;
    }
    (best, strict_ok && best == AssuranceLevel::Verified18)
}

// ---------------------------------------------------------------------------
// API DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct StartWalletMergeReq {
    /// `"siwe"` (Ethereum) or `"siws"` (Solana)
    pub provider_id: String,
    // SIWE fields
    #[serde(default)]
    pub message: Option<String>,
    pub signature: String,
    // SIWS fields
    #[serde(default)]
    pub solana_address: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub signed_message: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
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

#[derive(Debug, Serialize, Deserialize)]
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

#[derive(Debug, Serialize)]
pub struct MergePreviewResp {
    pub merge_ticket: String,
    pub expires_at: u64,
    pub current_account: MergeAccountSummary,
    pub other_account: MergeAccountSummary,
    /// Preview if keeping `current_account` and abandoning `other_account`.
    pub keep_current: MergeTransferPreview,
    /// Preview if keeping `other_account` and abandoning `current_account`.
    pub keep_other: MergeTransferPreview,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum StartWalletMergeResp {
    Linked {
        provider_id: String,
        subject: String,
    },
    MergeRequired {
        merge_ticket: String,
        preview: Box<MergePreviewResp>,
    },
}

#[derive(Debug, Deserialize)]
pub struct PreviewMergeReq {
    pub merge_ticket: String,
}

#[derive(Debug, Deserialize)]
pub struct ConfirmMergeReq {
    pub merge_ticket: String,
    pub preserve: PreserveTarget,
    pub favorites: FavoritesChoice,
}

#[derive(Debug, Serialize, Deserialize)]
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

// ---------------------------------------------------------------------------
// Shared Lookup / Ticket / Preview Helpers
// ---------------------------------------------------------------------------

/// Look up the current owner `(user_id, purpose, binding_id)` of an exact `(provider_id, issuer, subject)`
/// in `user_identities`.
pub async fn find_identity_owner(
    st: &AppState,
    provider_id: &str,
    issuer: &str,
    subject: &str,
) -> Result<Option<(String, String, String)>, Response> {
    #[derive(Deserialize)]
    struct Row {
        user_id: String,
        purpose: String,
        binding_id: String,
    }
    let db = st
        .env
        .d1(crate::D1_BINDING)
        .map_err(|_| auth::internal_error())?;
    let row = db
        .prepare(
            "SELECT user_id, purpose, binding_id FROM user_identities \
             WHERE provider_id = ?1 AND issuer = ?2 AND subject = ?3",
        )
        .bind(&[provider_id.into(), issuer.into(), subject.into()])
        .map_err(|_| auth::internal_error())?
        .first::<Row>(None)
        .await
        .map_err(|e| {
            worker::console_error!("find_identity_owner failed: {e:?}");
            auth::internal_error()
        })?;
    Ok(row.map(|r| (r.user_id, r.purpose, r.binding_id)))
}

async fn query_account_d1_stats(
    st: &AppState,
    user_id: &str,
    do_key: &str,
) -> Result<(i64, i64, i64), Response> {
    #[derive(Deserialize)]
    struct CountRow {
        n: i64,
    }
    #[derive(Deserialize)]
    struct PayStatsRow {
        cnt: i64,
        paid_sum: i64,
    }
    let db = st
        .env
        .d1(crate::D1_BINDING)
        .map_err(|_| auth::internal_error())?;
    let fav_cnt = db
        .prepare("SELECT COUNT(*) AS n FROM likes WHERE address = ?1")
        .bind(&[user_id.into()])
        .map_err(|_| auth::internal_error())?
        .first::<CountRow>(None)
        .await
        .map_err(|e| {
            worker::console_error!("merge likes count failed: {e:?}");
            auth::internal_error()
        })?
        .map_or(0, |r| r.n.max(0));

    let pay_stats = db
        .prepare(
            "SELECT COUNT(*) AS cnt, \
             COALESCE(SUM(CASE WHEN status = 'credited' THEN points ELSE 0 END), 0) AS paid_sum \
             FROM payments WHERE address = ?1 OR address = ?2",
        )
        .bind(&[user_id.into(), do_key.into()])
        .map_err(|_| auth::internal_error())?
        .first::<PayStatsRow>(None)
        .await
        .map_err(|e| {
            worker::console_error!("merge payment stats failed: {e:?}");
            auth::internal_error()
        })?;
    let (pay_cnt, paid_sum) = pay_stats.map_or((0, 0), |r| (r.cnt.max(0), r.paid_sum.max(0)));
    Ok((fav_cnt, pay_cnt, paid_sum))
}

fn format_account_label(acct: &ResolvedAccount, identities: &[IdentityView]) -> String {
    if session::is_valid_principal(&acct.account_do_key) {
        return auth::display_address(&acct.account_do_key);
    }
    if let Some(name) = acct
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return name.to_string();
    }
    if let Some(email) = acct
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return email.to_string();
    }
    if let Some(first) = identities.first() {
        if let Some(lbl) = first
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return lbl.to_string();
        }
        return auth::display_address(&first.subject);
    }
    acct.user_id.clone()
}

fn transfer_preview(
    kept_balance: i64,
    abandoned_credits: &MergeCreditBreakdown,
) -> MergeTransferPreview {
    MergeTransferPreview {
        paid_balance_moved: abandoned_credits.paid_balance_transfer,
        airdrop_balance_moved: abandoned_credits.airdrop_balance_transfer,
        plan_refund_moved: abandoned_credits.plan_refund_paid,
        plan_refund_airdrop_moved: abandoned_credits.plan_refund_airdrop,
        total_credits_added: abandoned_credits.total_transferable,
        free_credits_forfeited: abandoned_credits.total_free_forfeited,
        resulting_balance: kept_balance.saturating_add(abandoned_credits.total_transferable),
    }
}

async fn load_account_preview(
    st: &AppState,
    user_id: &str,
) -> Result<(ResolvedAccount, MergeAccountSummary, MergeCreditBreakdown), Response> {
    let Some(acct) = identity::load_account_by_id(st, user_id).await? else {
        return Err(auth::api_error(StatusCode::NOT_FOUND, "account not found"));
    };
    if acct.banned {
        return Err(auth::api_error(
            StatusCode::FORBIDDEN,
            "banned accounts cannot be merged",
        ));
    }
    let identities = identity::list_user_identities(st, user_id).await?;
    let (favorites_count, payments_count, paid_deposits) =
        query_account_d1_stats(st, &acct.user_id, &acct.account_do_key).await?;
    let do_prev = do_client::do_merge_preview(&st.env, &acct.account_do_key, paid_deposits)
        .await
        .map_err(|e| {
            worker::console_error!("do_merge_preview failed for {}: {e:?}", acct.account_do_key);
            auth::api_error(
                StatusCode::BAD_GATEWAY,
                "account service unavailable; please retry",
            )
        })?;
    if do_prev.banned {
        return Err(auth::api_error(
            StatusCode::FORBIDDEN,
            "banned accounts cannot be merged",
        ));
    }
    if do_prev.suspended || do_prev.merged_into.is_some() {
        return Err(auth::api_error(
            StatusCode::CONFLICT,
            "one of these accounts is suspended or has already been merged",
        ));
    }
    let summary = MergeAccountSummary {
        user_id: acct.user_id.clone(),
        display_address: format_account_label(&acct, &identities),
        display_name: acct.display_name.clone(),
        email: acct.email.clone(),
        identities,
        balance: do_prev.balance,
        paid_balance: do_prev.credits.paid_balance_transfer,
        airdrop_balance: do_prev.credits.airdrop_balance_transfer,
        free_balance: do_prev.credits.free_balance_forfeited,
        plan: do_prev.plan,
        period_end: do_prev.period_end,
        plan_refund_paid: do_prev.credits.plan_refund_paid,
        plan_refund_airdrop: do_prev.credits.plan_refund_airdrop,
        favorites_count,
        payments_count,
        total_views: do_prev.total_views,
    };
    Ok((acct, summary, do_prev.credits))
}

pub async fn build_merge_preview(
    st: &AppState,
    current_user_id: &str,
    other_user_id: &str,
    merge_ticket: &str,
    expires_at: u64,
) -> Result<MergePreviewResp, Response> {
    if current_user_id == other_user_id {
        return Err(auth::api_error(
            StatusCode::CONFLICT,
            "This sign-in method is already linked to your current account.",
        ));
    }
    let (_, current_account, cur_credits) = load_account_preview(st, current_user_id).await?;
    let (_, other_account, other_credits) = load_account_preview(st, other_user_id).await?;
    let keep_current = transfer_preview(current_account.balance, &other_credits);
    let keep_other = transfer_preview(other_account.balance, &cur_credits);
    Ok(MergePreviewResp {
        merge_ticket: merge_ticket.to_string(),
        expires_at,
        current_account,
        other_account,
        keep_current,
        keep_other,
    })
}

fn generate_merge_ticket() -> Result<String, Response> {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|_| auth::internal_error())?;
    Ok(format!("mrg_{}", B64.encode(bytes)))
}

// Keep the browser secret out of the audit ledger and admin API.
fn merge_id_for_ticket(ticket: &str) -> String {
    format!("mrg_{}", hex::encode(Sha256::digest(ticket.as_bytes())))
}

#[derive(Deserialize)]
struct MergeTicket {
    other_user_id: String,
    provider_id: String,
    issuer: String,
    subject: String,
    binding_id: String,
    assurance: String,
    strict_age_ok: i64,
    expires_at: u64,
}

impl MergeTicket {
    fn verified_assurance(
        &self,
        policy: &PublicSitePolicy,
    ) -> Result<(AssuranceLevel, bool), &'static str> {
        let provider = identity::provider_from_str(&self.provider_id)
            .ok_or("Unsupported sign-in provider.")?;
        let assurance = identity::assurance_from_str(&self.assurance);
        let strict = self.strict_age_ok != 0;
        identity::check_login_provider_eligibility(policy, provider, Some(assurance))?;
        if policy.age_policy == AgeVerificationPolicy::StrictProviderVerified18 && !strict {
            return Err("Verified age assurance expired.");
        }
        Ok((assurance, strict))
    }
}

const ISSUE_TICKET_SQL: &str =
    "INSERT INTO merge_tickets(merge_id, initiator_user_id, other_user_id, provider_id, issuer,
        subject, binding_id, assurance, strict_age_ok, expires_at)
     SELECT ?1, ?2, user_id, provider_id, issuer, subject, binding_id, ?8, ?9, ?10
     FROM user_identities WHERE user_id=?3 AND provider_id=?4 AND issuer=?5 AND subject=?6
       AND binding_id=?7 AND purpose='login'
       AND NOT EXISTS (SELECT 1 FROM account_merges WHERE status='started' AND legacy_paid_deposits IS NOT NULL
                       AND (preserved_user_id IN (?2,?3) OR abandoned_user_id IN (?2,?3)))";

async fn load_ticket(
    db: &worker::D1Database,
    merge_id: &str,
    initiator: &str,
) -> Result<MergeTicket, Response> {
    db.prepare("SELECT * FROM merge_tickets WHERE merge_id=?1 AND initiator_user_id=?2 AND expires_at > unixepoch()")
        .bind(&[merge_id.into(), initiator.into()])
        .map_err(merge_db_error)?
        .first(None).await.map_err(merge_db_error)?
        .ok_or_else(|| auth::api_error(StatusCode::UNAUTHORIZED, "Merge ticket expired or sign-in method changed. Verify the other account again."))
}

fn merge_db_error(e: worker::Error) -> Response {
    worker::console_error!("merge database error: {e:?}");
    auth::api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Merge service unavailable. Please retry.",
    )
}

pub async fn issue_ticket_for_verified_identity(
    st: &AppState,
    active: &ActiveSession,
    other_user_id: &str,
    ident: &VerifiedExternalIdentity,
    binding_id: &str,
) -> Result<(String, u64), Response> {
    if other_user_id == active.user_id {
        return Err(auth::api_error(StatusCode::CONFLICT, "This sign-in method is already linked to your current account."));
    }
    load_account_preview(st, &active.user_id).await?;
    load_account_preview(st, other_user_id).await?;
    let ticket = generate_merge_ticket()?;
    let now = session::now_secs();
    let expires_at = now
        .saturating_add(MERGE_TICKET_TTL_SECS)
        .min(ident.assurance_expires_at.unwrap_or(u64::MAX));
    let db = st.env.d1(crate::D1_BINDING).map_err(merge_db_error)?;
    let issue = db
        .prepare(ISSUE_TICKET_SQL)
        .bind(&[
            merge_id_for_ticket(&ticket).into(),
            active.user_id.as_str().into(),
            other_user_id.into(),
            ident.provider_id.as_str().into(),
            ident.issuer.as_str().into(),
            ident.subject.as_str().into(),
            binding_id.into(),
            identity::assurance_to_str(ident.assurance_level).into(),
            i32::from(ident.is_strict_age_verified(now)).into(),
            (expires_at as f64).into(),
        ])
        .map_err(merge_db_error)?;
    let results = db
        .batch(vec![
            db.prepare("DELETE FROM merge_tickets WHERE expires_at <= unixepoch()"),
            issue,
        ])
        .await
        .map_err(merge_db_error)?;
    if results[1]
        .meta()
        .map_err(merge_db_error)?
        .and_then(|m| m.changes)
        != Some(1)
    {
        return Err(auth::api_error(
            StatusCode::CONFLICT,
            "Verified sign-in method changed.",
        ));
    }
    Ok((ticket, expires_at))
}

// ---------------------------------------------------------------------------
// POST /user/api/account/merge/start/wallet
// ---------------------------------------------------------------------------

#[worker::send]
pub async fn start_wallet(
    State(st): State<AppState>,
    headers: HeaderMap,
    cookies: Cookies,
    Json(req): Json<StartWalletMergeReq>,
) -> Response {
    if let Err(r) = auth::require_same_origin(&st, &headers) {
        return r;
    }
    let active = match identity::require_active_session(&st, &cookies).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(r) = identity::require_recent_auth(&st, &active).await {
        return r;
    }

    let policy = match policy_do::load_site_policy(&st.env).await {
        Ok(e) => e.policy,
        Err(_) => return auth::internal_error(),
    };
    let Some(pid) = identity::provider_from_str(req.provider_id.trim()) else {
        return auth::api_error(
            StatusCode::BAD_REQUEST,
            "provider_id must be 'siwe' or 'siws'",
        );
    };
    if !matches!(pid, AuthProviderId::Siwe | AuthProviderId::Siws) {
        return auth::api_error(
            StatusCode::BAD_REQUEST,
            "provider_id must be 'siwe' or 'siws'",
        );
    }
    if let Err(msg) = identity::check_login_provider_eligibility(&policy, pid, None) {
        return auth::api_error(StatusCode::FORBIDDEN, msg);
    }

    let (ident, display_subject) = match pid {
        AuthProviderId::Siwe => {
            let Some(raw_msg) = req.message.as_deref() else {
                return auth::api_error(StatusCode::BAD_REQUEST, "missing SIWE message");
            };
            let msg = match siwe::parse_siwe(raw_msg) {
                Ok(m) => m,
                Err(e) => return auth::api_error(StatusCode::BAD_REQUEST, e.to_string()),
            };
            if msg.domain != *st.siwe_domain || msg.version != "1" || msg.chain_id != st.chain_id {
                return auth::api_error(StatusCode::UNAUTHORIZED, "SIWE domain or chain mismatch");
            }
            let expected_stmt = expected_siwe_merge_statement(&active.user_id);
            if msg.uri.contains("/user/login/approve")
                || msg.statement.as_deref() != Some(expected_stmt.as_str())
            {
                return auth::api_error(
                    StatusCode::UNAUTHORIZED,
                    "SIWE statement must exactly match the account link/merge challenge",
                );
            }
            let now_ms = worker::Date::now().as_millis();
            if let Err(r) = auth::consume_siwe_nonce(&msg, now_ms, async |nonce| {
                challenge_do::consume_nonce(&st.env, nonce, auth::NONCE_PURPOSE_MERGE_ACCOUNT).await
            })
            .await
            {
                return r;
            }
            let addr = match siwe::recover_address(raw_msg, &req.signature) {
                Ok(a) => a,
                Err(e) => return auth::api_error(StatusCode::UNAUTHORIZED, e.to_string()),
            };
            if addr != msg.address.to_lowercase() {
                return auth::api_error(
                    StatusCode::UNAUTHORIZED,
                    "signature does not match address",
                );
            }
            let ident = VerifiedExternalIdentity {
                provider_id: AuthProviderId::Siwe,
                issuer: format!("eip155:{}", st.chain_id),
                subject: addr.clone(),
                label: Some("Ethereum wallet".into()),
                verified_email: None,
                assurance_level: AssuranceLevel::None,
                assurance_method: None,
                assurance_verified_at: None,
                assurance_expires_at: None,
            };
            (ident, siwe::to_checksum(&addr))
        }
        AuthProviderId::Siws => {
            let (Some(sol_addr), Some(nonce)) =
                (req.solana_address.as_deref(), req.nonce.as_deref())
            else {
                return auth::api_error(
                    StatusCode::BAD_REQUEST,
                    "missing solana_address or nonce",
                );
            };
            if !session::is_sol_principal(sol_addr) {
                return auth::api_error(StatusCode::BAD_REQUEST, "invalid Solana address");
            }
            match challenge_do::consume_nonce(&st.env, nonce, auth::NONCE_PURPOSE_MERGE_ACCOUNT)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    return auth::api_error(StatusCode::UNAUTHORIZED, "unknown or expired nonce");
                }
                Err(_) => return auth::internal_error(),
            }
            let expected = expected_sol_merge_challenge(&active.user_id, nonce);
            if !solana_link::verify_ed25519_challenge(
                sol_addr,
                &req.signature,
                &expected,
                req.signed_message.as_deref(),
            ) {
                return auth::api_error(
                    StatusCode::UNAUTHORIZED,
                    "signature verification failed",
                );
            }
            let ident = VerifiedExternalIdentity {
                provider_id: AuthProviderId::Siws,
                issuer: "solana:mainnet".to_string(),
                subject: sol_addr.to_string(),
                label: Some("Solana wallet".into()),
                verified_email: None,
                assurance_level: AssuranceLevel::None,
                assurance_method: None,
                assurance_verified_at: None,
                assurance_expires_at: None,
            };
            (ident, sol_addr.to_string())
        }
        _ => unreachable!(),
    };

    let owner = match find_identity_owner(
        &st,
        ident.provider_id.as_str(),
        &ident.issuer,
        &ident.subject,
    )
    .await
    {
        Ok(o) => o,
        Err(r) => return r,
    };

    match owner {
        None => {
            // Unclaimed wallet -> link directly as a `login` identity on the current account.
            let binding_id = match identity::link_identity_atomic(
                &st,
                &active.user_id,
                &ident,
                "login",
                active.sid.as_deref(),
            ).await {
                Ok(binding) => binding,
                Err(r) => return r,
            };
            if let Err(r) =
                identity::rotate_session_on_identity_link(&st, &cookies, &active, &ident, binding_id).await
            {
                return r;
            }
            (
                [(header::CACHE_CONTROL, "private, no-store")],
                Json(StartWalletMergeResp::Linked {
                    provider_id: ident.provider_id.as_str().to_string(),
                    subject: display_subject,
                }),
            )
                .into_response()
        }
        Some((owner_id, purpose, old_binding)) if owner_id == active.user_id => {
            if purpose == "payment" {
                // Upgrade own payment-only wallet to a full `login` identity!
                let db = match st.env.d1(crate::D1_BINDING) {
                    Ok(db) => db,
                    Err(_) => return auth::internal_error(),
                };
                let binding_id = uuid::Uuid::new_v4().to_string();
                let stmt = match db
                    .prepare(
                        "UPDATE user_identities SET purpose = 'login', label = ?1, binding_id = ?6 \
                         WHERE user_id = ?2 AND provider_id = ?3 AND issuer = ?4 AND subject = ?5 AND purpose = 'payment' AND binding_id = ?7 RETURNING binding_id",
                    )
                    .bind(&[
                        ident.label.as_deref().unwrap_or("Wallet").into(),
                        active.user_id.as_str().into(),
                        ident.provider_id.as_str().into(),
                        ident.issuer.as_str().into(),
                        ident.subject.as_str().into(),
                        binding_id.as_str().into(), old_binding.as_str().into(),
                    ]) {
                    Ok(s) => s,
                    Err(_) => return auth::internal_error(),
                };
                match stmt.first::<String>(Some("binding_id")).await {
                    Ok(Some(_)) => {}
                    Ok(None) => return auth::api_error(StatusCode::CONFLICT, "Wallet binding changed."),
                    Err(e) => return merge_db_error(e),
                }
                if let Err(r) =
                    identity::rotate_session_on_identity_link(&st, &cookies, &active, &ident, binding_id).await
                {
                    return r;
                }
                return (
                    [(header::CACHE_CONTROL, "private, no-store")],
                    Json(StartWalletMergeResp::Linked {
                        provider_id: ident.provider_id.as_str().to_string(),
                        subject: display_subject,
                    }),
                )
                    .into_response();
            }
            auth::api_error(
                StatusCode::CONFLICT,
                "This wallet is already linked as a sign-in method on your current account.",
            )
        }
        Some((_, purpose, _)) if purpose != "login" => auth::api_error(
            StatusCode::CONFLICT,
            "This wallet is linked as a payment-only wallet on another account. Unlink it there first.",
        ),
        Some((other_user_id, _, binding_id)) => {
            // Owned by another existing account -> issue single-use merge ticket & return preview!
            let (ticket, expires_at) =
                match issue_ticket_for_verified_identity(&st, &active, &other_user_id, &ident, &binding_id).await
                {
                    Ok(t) => t,
                    Err(r) => return r,
                };
            let preview = match build_merge_preview(
                &st,
                &active.user_id,
                &other_user_id,
                &ticket,
                expires_at,
            )
            .await
            {
                Ok(p) => p,
                Err(r) => return r,
            };
            (
                [(header::CACHE_CONTROL, "private, no-store")],
                Json(StartWalletMergeResp::MergeRequired {
                    merge_ticket: ticket,
                    preview: Box::new(preview),
                }),
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// POST /user/api/account/merge/preview
// ---------------------------------------------------------------------------

#[worker::send]
pub async fn preview(
    State(st): State<AppState>,
    headers: HeaderMap,
    cookies: Cookies,
    Json(req): Json<PreviewMergeReq>,
) -> Response {
    if let Err(r) = auth::require_same_origin(&st, &headers) {
        return r;
    }
    let active = match identity::require_active_session(&st, &cookies).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let ticket_str = req.merge_ticket.trim();
    if ticket_str.is_empty() {
        return auth::api_error(StatusCode::BAD_REQUEST, "missing merge_ticket");
    }
    let db = match st.env.d1(crate::D1_BINDING) {
        Ok(db) => db,
        Err(e) => return merge_db_error(e),
    };
    let rec = match load_ticket(&db, &merge_id_for_ticket(ticket_str), &active.user_id).await {
        Ok(ticket) => ticket,
        Err(r) => return r,
    };
    match build_merge_preview(
        &st,
        &active.user_id,
        &rec.other_user_id,
        ticket_str,
        rec.expires_at,
    )
    .await
    {
        Ok(p) => ([(header::CACHE_CONTROL, "private, no-store")], Json(p)).into_response(),
        Err(r) => r,
    }
}

// ---------------------------------------------------------------------------
// POST /user/api/account/merge/confirm
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct MergeOperation {
    merge_id: String,
    initiator_user_id: Option<String>,
    preserved_user_id: String,
    abandoned_user_id: String,
    preserved_do_key: String,
    abandoned_do_key: String,
    favorites_mode: DbFavoritesMode,
    legacy_paid_deposits: i64,
    result_json: Option<String>,
}

// This statement is the authorization commit. D1 consumes the ticket via a trigger only if the
// insert succeeds. Competing merges, unlinks, and payment reservations serialize at this point.
const START_MERGE_SQL: &str =
    "INSERT INTO account_merges(merge_id, initiator_user_id, preserved_user_id, abandoned_user_id,
        preserved_do_key, abandoned_do_key, favorites_mode, legacy_paid_deposits, status, created_at)
     SELECT t.merge_id, t.initiator_user_id, p.id, a.id, p.account_do_key, a.account_do_key, ?5,
        (SELECT COALESCE(SUM(points),0) FROM payments WHERE address IN (a.id,a.account_do_key) AND status='credited'),
        'started', unixepoch()
     FROM merge_tickets t JOIN users_v2 p ON p.id=?3 JOIN users_v2 a ON a.id=?4
     JOIN user_identities i ON i.provider_id=t.provider_id AND i.issuer=t.issuer AND i.subject=t.subject
     WHERE t.merge_id=?1 AND t.initiator_user_id=?2 AND t.expires_at>unixepoch()
       AND i.user_id=t.other_user_id AND i.purpose='login' AND i.binding_id=t.binding_id
       AND p.id != a.id AND t.initiator_user_id IN (p.id,a.id) AND t.other_user_id IN (p.id,a.id)
       AND p.merged_into IS NULL AND a.merged_into IS NULL AND p.banned=0 AND a.banned=0
       AND EXISTS (SELECT 1 FROM user_identities c WHERE c.user_id=?2 AND c.purpose='login'
           AND c.provider_id || '|' || c.issuer || '|' || c.subject = ?6 AND c.binding_id=?7)
       AND NOT EXISTS (SELECT 1 FROM account_merges WHERE status='started' AND legacy_paid_deposits IS NOT NULL AND
           (preserved_user_id IN (p.id,a.id) OR abandoned_user_id IN (p.id,a.id)))
       AND NOT EXISTS (SELECT 1 FROM payments WHERE status='pending' AND address IN (a.id,a.account_do_key))
     RETURNING *";

const COMPLETE_MERGE_SQL: &str =
    "UPDATE account_merges SET status='completed', paid_credits_moved=?2, plan_refund_moved=?3,
       free_credits_forfeited=?4, completed_at=unixepoch(),
       identities_moved=(SELECT COUNT(*) FROM user_identities WHERE user_id=abandoned_user_id)
     WHERE merge_id=?1 AND aborted_at IS NULL";

// Releases an undrained pre-drain merge lock when the source DO permanently refused the merge
// (banned, suspended/merged elsewhere, or previously tombstoned). Clearing `legacy_paid_deposits`
// releases all 0009 identity/merge locks while `aborted_at` distinguishes the aborted row from
// pre-0009 legacy rows without violating 0006's `CHECK (status IN ('started', 'completed'))`.
const ABORT_UNDRAINED_MERGE_SQL: &str =
    "UPDATE account_merges SET legacy_paid_deposits = NULL, aborted_at = unixepoch()
     WHERE merge_id = ?1 AND status = 'started' AND legacy_paid_deposits IS NOT NULL
       AND aborted_at IS NULL";

const SAVE_MERGE_RESULT_SQL: &str = "UPDATE account_merges SET result_json=json_set(?2,
       '$.favorites_count',(SELECT COUNT(*) FROM likes WHERE address=preserved_user_id),
       '$.identities_count',(SELECT COUNT(*) FROM user_identities WHERE user_id=preserved_user_id))
     WHERE merge_id=?1";

async fn load_operation(
    db: &worker::D1Database,
    id: &str,
) -> Result<Option<MergeOperation>, Response> {
    db.prepare(
        "SELECT * FROM account_merges WHERE merge_id=?1 AND legacy_paid_deposits IS NOT NULL AND aborted_at IS NULL",
    )
    .bind(&[id.into()])
    .map_err(merge_db_error)?
    .first(None)
    .await
    .map_err(merge_db_error)
}

fn decode_result(raw: &str) -> Result<ConfirmMergeResp, Response> {
    serde_json::from_str(raw).map_err(|_| auth::internal_error())
}

enum MergeTransferOutcome {
    Completed(ConfirmMergeResp),
    PermanentReject(String),
}

enum ResumeOutcome {
    Completed(ConfirmMergeResp),
    Aborted(String),
}

/// Each retry sends the original operation ID and accounting inputs to both DOs.
async fn transfer_credits(
    op: &MergeOperation,
    drain: impl AsyncFnOnce(&str, MergeDrainDoReq) -> Result<MergeDrainOutcome, Response>,
    receive: impl AsyncFnOnce(&str, MergeReceiveDoReq) -> Result<MergeReceiveDoResp, Response>,
) -> Result<MergeTransferOutcome, Response> {
    let drained = match drain(
        &op.abandoned_do_key,
        MergeDrainDoReq {
            merge_id: op.merge_id.clone(),
            preserved_do_key: op.preserved_do_key.clone(),
            legacy_paid_deposits: op.legacy_paid_deposits,
        },
    )
    .await?
    {
        MergeDrainOutcome::Drained(resp) => resp,
        MergeDrainOutcome::PermanentReject(reason) => {
            return Ok(MergeTransferOutcome::PermanentReject(reason));
        }
        MergeDrainOutcome::TransientErr(_) => {
            return Err(auth::api_error(
                StatusCode::CONFLICT,
                "Could not drain the account. Retry after active requests finish.",
            ));
        }
    };
    let credits = drained.credits;
    let received = receive(
        &op.preserved_do_key,
        MergeReceiveDoReq {
            merge_id: op.merge_id.clone(),
            paid_points: credits
                .paid_balance_transfer
                .saturating_add(credits.plan_refund_paid),
            airdrop_points: credits
                .airdrop_balance_transfer
                .saturating_add(credits.plan_refund_airdrop),
            reassigned_d1_paid_deposits: op.legacy_paid_deposits,
            total_views: drained.total_views_transferred,
        },
    )
    .await?;
    Ok(MergeTransferOutcome::Completed(ConfirmMergeResp {
        merge_id: op.merge_id.clone(),
        preserved_user_id: op.preserved_user_id.clone(),
        abandoned_user_id: op.abandoned_user_id.clone(),
        paid_balance_moved: credits.paid_balance_transfer,
        airdrop_balance_moved: credits.airdrop_balance_transfer,
        plan_refund_moved: credits.plan_refund_paid,
        plan_refund_airdrop_moved: credits.plan_refund_airdrop,
        total_credits_added: credits.total_transferable,
        free_credits_forfeited: credits.total_free_forfeited,
        new_balance: received.balance,
        favorites_count: 0,
        identities_count: 0,
    }))
}

/// Replay both DO receipts using the committed inputs. Phase 3 writes the result, tombstone,
/// and all transferred D1 data in the same batch; a duplicate completion rolls back in full.
/// If `do_merge_drain` returns a permanent pre-drain refusal (having durably recorded its DO
/// abort tombstone), releases the undrained D1 merge lock so the surviving account is never bricked.
async fn resume_merge(
    st: &AppState,
    db: &worker::D1Database,
    op: &MergeOperation,
) -> Result<ResumeOutcome, Response> {
    if let Some(raw) = &op.result_json {
        return Ok(ResumeOutcome::Completed(decode_result(raw)?));
    }
    let has_hidden_table = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='user_hidden_items'")
        .first::<String>(Some("name"))
        .await
        .map_err(merge_db_error)?
        .is_some();
    let mut stmts = Vec::new();
    for (sql, args) in phase3_transfers(
        op.favorites_mode,
        has_hidden_table,
        &op.preserved_user_id,
        &op.abandoned_user_id,
        &op.abandoned_do_key,
    ) {
        let args = args.into_iter().map(Into::into).collect::<Vec<_>>();
        stmts.push(db.prepare(sql).bind(&args).map_err(merge_db_error)?);
    }

    let result = match transfer_credits(
        op,
        async |key, req| {
            let outcome = do_client::do_merge_drain(&st.env, key, &req)
                .await
                .map_err(|e| {
                    worker::console_error!("merge drain transport error for {}: {e:?}", op.merge_id);
                    auth::api_error(
                        StatusCode::CONFLICT,
                        "Could not drain the account. Retry after active requests finish.",
                    )
                })?;
            if let MergeDrainOutcome::TransientErr(ref msg) = outcome {
                worker::console_error!("merge drain transient failure for {}: {msg}", op.merge_id);
            }
            Ok(outcome)
        },
        async |key, req| {
            do_client::do_merge_receive(&st.env, key, &req)
                .await
                .map_err(|e| {
                    worker::console_error!("merge receive failed for {}: {e:?}", op.merge_id);
                    auth::api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Merge transfer pending. Please retry.",
                    )
                })
        },
    )
    .await?
    {
        MergeTransferOutcome::Completed(resp) => resp,
        MergeTransferOutcome::PermanentReject(reason) => {
            worker::console_warn!(
                "aborting undrained merge {} after permanent DO rejection: {reason}",
                op.merge_id
            );
            db.prepare(ABORT_UNDRAINED_MERGE_SQL)
                .bind(&[op.merge_id.as_str().into()])
                .map_err(merge_db_error)?
                .run()
                .await
                .map_err(merge_db_error)?;
            return Ok(ResumeOutcome::Aborted(reason));
        }
    };

    // Mark completed first within the batch to release its identity locks and fence other
    // Phase-3 attempts (especially keep_abandoned's destructive replacement of favorites).
    stmts.insert(
        0,
        db.prepare(COMPLETE_MERGE_SQL)
            .bind(&[
                op.merge_id.as_str().into(),
                (result.paid_balance_moved as f64).into(),
                (result.plan_refund_moved as f64).into(),
                (result.free_credits_forfeited as f64).into(),
            ])
            .map_err(merge_db_error)?,
    );
    stmts.push(
        db.prepare(SAVE_MERGE_RESULT_SQL)
            .bind(&[
                op.merge_id.as_str().into(),
                serde_json::to_string(&result)
                    .map_err(|_| auth::internal_error())?
                    .into(),
            ])
            .map_err(merge_db_error)?,
    );
    let commit = db.batch(stmts).await;
    // Also resolves a duplicate completion or an ACK lost after D1 committed.
    if let Some(raw) = load_operation(db, &op.merge_id)
        .await?
        .and_then(|m| m.result_json)
    {
        return Ok(ResumeOutcome::Completed(decode_result(&raw)?));
    }
    commit.map_err(merge_db_error)?;
    Err(auth::internal_error())
}

// A legacy 'started' audit could have been written before a failed drain. Only an exact
// receipt on the frozen source authorizes recovery. Remaining source identities establish
// that the old atomic D1 transfer (including replacement of favorites) has not already run.
const RECOVER_LEGACY_MERGE_SQL: &str =
    "UPDATE account_merges AS m SET legacy_paid_deposits=(
       SELECT COALESCE(SUM(points),0) FROM payments WHERE status='credited'
         AND address IN (m.abandoned_user_id,m.abandoned_do_key))
     WHERE m.merge_id=?1 AND m.abandoned_do_key=?2 AND m.preserved_do_key=?3
       AND m.abandoned_user_id=?4 AND m.status='started' AND m.legacy_paid_deposits IS NULL
       AND m.aborted_at IS NULL
       AND EXISTS (SELECT 1 FROM users_v2 WHERE id=m.abandoned_user_id AND merged_into IS NULL)
       AND EXISTS (SELECT 1 FROM users_v2 WHERE id=m.preserved_user_id AND merged_into IS NULL AND banned=0)
       AND EXISTS (SELECT 1 FROM user_identities WHERE user_id=m.abandoned_user_id AND purpose='login')
       AND NOT EXISTS (SELECT 1 FROM payments WHERE status='pending' AND address IN (m.abandoned_user_id,m.abandoned_do_key))
       AND NOT EXISTS (SELECT 1 FROM account_merges o WHERE o.status='started' AND o.legacy_paid_deposits IS NOT NULL
           AND (o.abandoned_user_id IN (m.preserved_user_id,m.abandoned_user_id)
             OR o.preserved_user_id IN (m.preserved_user_id,m.abandoned_user_id)))";

const RESUME_LOGIN_CANDIDATE_SQL: &str =
    "SELECT merge_id,abandoned_do_key,legacy_paid_deposits FROM account_merges
     WHERE status='started' AND aborted_at IS NULL
       AND (abandoned_user_id=?1 OR (legacy_paid_deposits IS NOT NULL AND preserved_user_id=?1))
     ORDER BY legacy_paid_deposits IS NOT NULL DESC LIMIT 1";

/// A verified sign-in can finish a committed operation after the ticket or source session expires.
pub(crate) async fn resume_for_login(st: &AppState, user_id: &str) -> Result<bool, Response> {
    #[derive(Deserialize)]
    struct Candidate {
        merge_id: String,
        abandoned_do_key: String,
        legacy_paid_deposits: Option<i64>,
    }
    let db = st.env.d1(crate::D1_BINDING).map_err(merge_db_error)?;
    let candidate = db
        .prepare(RESUME_LOGIN_CANDIDATE_SQL)
        .bind(&[user_id.into()])
        .map_err(merge_db_error)?
        .first::<Candidate>(None)
        .await
        .map_err(merge_db_error)?;
    let Some(candidate) = candidate else {
        return Ok(false);
    };
    let id = if candidate.legacy_paid_deposits.is_some() {
        candidate.merge_id
    } else {
        let source = do_client::do_merge_preview(&st.env, &candidate.abandoned_do_key, 0)
            .await
            .map_err(merge_db_error)?;
        let (Some(id), Some(destination)) = (source.drained_merge_id, source.merged_into) else {
            return Ok(false);
        };
        db.prepare(RECOVER_LEGACY_MERGE_SQL)
            .bind(&[
                id.as_str().into(),
                candidate.abandoned_do_key.as_str().into(),
                destination.into(),
                user_id.into(),
            ])
            .map_err(merge_db_error)?
            .run()
            .await
            .map_err(merge_db_error)?;
        id
    };
    let op = load_operation(&db, &id).await?.ok_or_else(|| {
        auth::api_error(
            StatusCode::CONFLICT,
            "This interrupted merge needs reconciliation before sign-in.",
        )
    })?;
    match resume_merge(st, &db, &op).await? {
        ResumeOutcome::Completed(_) => Ok(op.abandoned_user_id == user_id),
        ResumeOutcome::Aborted(_) => Ok(false),
    }
}

#[worker::send]
pub async fn confirm(
    State(st): State<AppState>,
    headers: HeaderMap,
    cookies: Cookies,
    Json(req): Json<ConfirmMergeReq>,
) -> Response {
    match confirm_inner(&st, &headers, &cookies, req).await {
        Ok(result) => {
            ([(header::CACHE_CONTROL, "private, no-store")], Json(result)).into_response()
        }
        Err(r) => r,
    }
}

async fn confirm_inner(
    st: &AppState,
    headers: &HeaderMap,
    cookies: &Cookies,
    req: ConfirmMergeReq,
) -> Result<ConfirmMergeResp, Response> {
    auth::require_same_origin(st, headers)?;
    let ticket_str = req.merge_ticket.trim();
    if ticket_str.is_empty() {
        return Err(auth::api_error(StatusCode::BAD_REQUEST, "missing merge_ticket"));
    }
    let caller = session::verify_cookie_session(cookies, &st.session_v2_secret, None)
        .ok_or_else(|| auth::api_error(StatusCode::UNAUTHORIZED, "sign in to confirm the merge"))?;
    let id = merge_id_for_ticket(ticket_str);
    let fav_mode = resolve_favorites_mode(req.preserve, req.favorites);
    let db = st.env.d1(crate::D1_BINDING).map_err(merge_db_error)?;
    if let Some(op) = load_operation(&db, &id).await? {
        // A signed cookie on the now-frozen source may finish only this authorized operation.
        // This path never mints a session, even for a replay after the response was lost.
        if Some(caller.user_id()) != op.initiator_user_id.as_deref()
            && caller.user_id() != op.preserved_user_id
        {
            return Err(auth::api_error(
                StatusCode::FORBIDDEN,
                "merge belongs to another account",
            ));
        }
        if (req.preserve == PreserveTarget::Current)
            != (Some(op.preserved_user_id.as_str()) == op.initiator_user_id.as_deref())
            || fav_mode != op.favorites_mode
        {
            return Err(auth::api_error(
                StatusCode::CONFLICT,
                "Merge choices have already been confirmed.",
            ));
        }
        return match resume_merge(st, &db, &op).await? {
            ResumeOutcome::Completed(resp) => Ok(resp),
            ResumeOutcome::Aborted(reason) => Err(auth::api_error(
                StatusCode::CONFLICT,
                format!("Merge could not proceed and was aborted: {reason}"),
            )),
        };
    }

    let active = identity::require_revocable_v2_session(st, cookies).await?;
    let sid = active.sid.as_deref().ok_or_else(auth::internal_error)?;
    let cur_info = do_client::do_session_info(&st.env, &active.do_key, sid)
        .await
        .map_err(merge_db_error)?
        .filter(|s| s.active && identity::is_recent_auth(s.created_at, session::now_secs()))
        .ok_or_else(|| {
            auth::api_error(StatusCode::FORBIDDEN, "Sign in again to confirm the merge.")
        })?;
    let ticket = load_ticket(&db, &id, &active.user_id).await?;
    let (current, _, _) = load_account_preview(st, &active.user_id).await?;
    let (other, _, _) = load_account_preview(st, &ticket.other_user_id).await?;
    let (preserved, abandoned) = match req.preserve {
        PreserveTarget::Current => (current, other),
        PreserveTarget::Other => (other, current),
    };
    let policy = policy_do::load_site_policy(&st.env)
        .await
        .map_err(merge_db_error)?
        .policy;
    let (assurance, strict) = ticket
        .verified_assurance(&policy)
        .map_err(|msg| auth::api_error(StatusCode::FORBIDDEN, msg))?;

    let op = db
        .prepare(START_MERGE_SQL)
        .bind(&[
            id.as_str().into(),
            active.user_id.as_str().into(),
            preserved.user_id.as_str().into(),
            abandoned.user_id.as_str().into(),
            fav_mode.as_str().into(),
            cur_info.identity_key.as_str().into(),
            cur_info.binding_id.as_str().into(),
        ])
        .map_err(merge_db_error)?
        .first::<MergeOperation>(None)
        .await
        .map_err(merge_db_error)?
        .ok_or_else(|| {
            auth::api_error(
                StatusCode::CONFLICT,
                "Merge could not start. Settle any pending payments on the account being closed and verify both accounts are still eligible.",
            )
        })?;

    let result = match resume_merge(st, &db, &op).await? {
        ResumeOutcome::Completed(resp) => resp,
        ResumeOutcome::Aborted(reason) => {
            return Err(auth::api_error(
                StatusCode::CONFLICT,
                format!("Merge could not proceed and was aborted: {reason}"),
            ));
        }
    };
    let (final_assurance, final_strict) = resolve_merge_session_assurance(
        &policy,
        cur_info.assurance_level,
        cur_info.strict_age_ok,
        assurance,
        strict,
    );
    let keep_current = req.preserve == PreserveTarget::Current;
    let (method, identity_key, binding_id) = if keep_current {
        (
            cur_info.auth_method,
            cur_info.identity_key,
            cur_info.binding_id,
        )
    } else {
        let key = format!(
            "{}|{}|{}",
            ticket.provider_id, ticket.issuer, ticket.subject
        );
        (ticket.provider_id, key, ticket.binding_id)
    };
    identity::issue_v2_session_with_auth_time(
        st,
        cookies,
        &preserved,
        &method,
        &identity_key,
        &binding_id,
        final_assurance,
        final_strict,
        Some(cur_info.created_at),
    )
    .await?;
    if keep_current {
        do_client::do_session_revoke(&st.env, &active.do_key, sid)
            .await
            .map_err(merge_db_error)?;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn favorites_mode_maps_preserve_and_choice_accurately() {
        assert_eq!(
            resolve_favorites_mode(PreserveTarget::Current, FavoritesChoice::Both),
            DbFavoritesMode::Both
        );
        assert_eq!(
            resolve_favorites_mode(PreserveTarget::Other, FavoritesChoice::Both),
            DbFavoritesMode::Both
        );
        assert_eq!(
            resolve_favorites_mode(PreserveTarget::Current, FavoritesChoice::KeepCurrent),
            DbFavoritesMode::KeepPreserved
        );
        assert_eq!(
            resolve_favorites_mode(PreserveTarget::Current, FavoritesChoice::KeepOther),
            DbFavoritesMode::KeepAbandoned
        );
        assert_eq!(
            resolve_favorites_mode(PreserveTarget::Other, FavoritesChoice::KeepOther),
            DbFavoritesMode::KeepPreserved
        );
        assert_eq!(
            resolve_favorites_mode(PreserveTarget::Other, FavoritesChoice::KeepCurrent),
            DbFavoritesMode::KeepAbandoned
        );
    }

    #[test]
    fn merge_session_assurance_never_forges_verified_18() {
        let strict = PublicSitePolicy {
            age_policy: AgeVerificationPolicy::StrictProviderVerified18,
            ..Default::default()
        };
        // Two non-verified sessions stay non-verified.
        assert_eq!(
            resolve_merge_session_assurance(
                &strict,
                AssuranceLevel::SelfAttestation,
                false,
                AssuranceLevel::None,
                false
            ),
            (AssuranceLevel::SelfAttestation, false)
        );
        // Unverified Verified18 flag without strict_age_ok is demoted to None.
        assert_eq!(
            resolve_merge_session_assurance(
                &strict,
                AssuranceLevel::Verified18,
                false,
                AssuranceLevel::None,
                false
            ),
            (AssuranceLevel::None, false)
        );
        // Freshly verified OIDC 18+ preserves Verified18 + strict_age_ok.
        assert_eq!(
            resolve_merge_session_assurance(
                &strict,
                AssuranceLevel::None,
                false,
                AssuranceLevel::Verified18,
                true
            ),
            (AssuranceLevel::Verified18, true)
        );
    }

    #[test]
    fn merge_hidden_items_unions_without_clobbering_preserved_entries() {
        use crate::types::HiddenRow;

        assert!(MERGE_HIDDEN_UNION_SQL.contains("INSERT OR IGNORE INTO user_hidden_items"));
        assert!(MERGE_HIDDEN_UNION_SQL.contains("WHERE user_id = ?2"));
        assert_eq!(
            MERGE_HIDDEN_DELETE_ABANDONED_SQL,
            "DELETE FROM user_hidden_items WHERE user_id = ?1"
        );

        let preserved = vec![HiddenRow {
            kind: "post".into(),
            target_id: 10,
            reason: Some("kept reason".into()),
            created_at: 200,
        }];
        let abandoned = vec![
            HiddenRow {
                kind: "post".into(),
                target_id: 10,
                reason: Some("abandoned duplicate".into()),
                created_at: 100,
            },
            HiddenRow {
                kind: "image".into(),
                target_id: 55,
                reason: Some("dislike".into()),
                created_at: 150,
            },
        ];

        let merged = union_hidden_items_for_merge(&preserved, &abandoned);
        assert_eq!(merged.len(), 2);
        // Preserved entry wins on conflict (INSERT OR IGNORE semantics)
        assert_eq!(merged[0].target_id, 10);
        assert_eq!(merged[0].reason.as_deref(), Some("kept reason"));
        // Abandoned-only item is copied over so it never reappears after merge
        assert_eq!(merged[1].kind, "image");
        assert_eq!(merged[1].target_id, 55);
    }

    #[test]
    fn phase3_merge_plan_pairs_hidden_union_and_delete_and_handles_rolling_deploy() {
        // When migration 0007 is present, union MUST immediately precede delete (never delete alone).
        let with_hidden = phase3_transfers(
            DbFavoritesMode::Both,
            true,
            "p",
            "a",
            "0x0000000000000000000000000000000000000001",
        )
        .into_iter()
        .map(|(sql, _)| sql)
        .collect::<Vec<_>>();
        let union_idx = with_hidden
            .iter()
            .position(|&s| s == MERGE_HIDDEN_UNION_SQL)
            .expect("union SQL present");
        let delete_idx = with_hidden
            .iter()
            .position(|&s| s == MERGE_HIDDEN_DELETE_ABANDONED_SQL)
            .expect("delete SQL present");
        assert_eq!(delete_idx, union_idx + 1);
        assert!(with_hidden.contains(&MERGE_IDENTITIES_MOVE_SQL));
        assert!(with_hidden.contains(&MERGE_PAYMENTS_REASSIGN_SQL));
        assert!(with_hidden.contains(&MERGE_LEGACY_USERS_CLEAR_SQL));

        // When migration 0007 is absent (pre-flight check returned false), NEITHER hidden SQL runs.
        let without_hidden =
            phase3_transfers(DbFavoritesMode::KeepPreserved, false, "p", "a", "usr:a")
                .into_iter()
                .map(|(sql, _)| sql)
                .collect::<Vec<_>>();
        assert!(!without_hidden.contains(&MERGE_HIDDEN_UNION_SQL));
        assert!(!without_hidden.contains(&MERGE_HIDDEN_DELETE_ABANDONED_SQL));
        assert!(!without_hidden.contains(&MERGE_LEGACY_USERS_CLEAR_SQL));
        assert!(without_hidden.contains(&MERGE_IDENTITIES_MOVE_SQL));
        assert!(without_hidden.contains(&MERGE_PAYMENTS_REASSIGN_SQL));
    }

    #[test]
    fn merge_dtos_expose_airdrop_and_plan_refund_airdrop_with_defaults() {
        let credits = MergeCreditBreakdown {
            balance: 10_000,
            paid_balance_transfer: 2_000,
            airdrop_balance_transfer: 5_000,
            free_balance_forfeited: 3_000,
            plan_refund_total: 10_000,
            plan_refund_paid: 2_500,
            plan_refund_airdrop: 6_000,
            plan_free_forfeited: 1_500,
            total_transferable: 15_500,
            total_free_forfeited: 4_500,
        };
        let prev = transfer_preview(1_000, &credits);
        assert_eq!(prev.paid_balance_moved, 2_000);
        assert_eq!(prev.airdrop_balance_moved, 5_000);
        assert_eq!(prev.plan_refund_moved, 2_500);
        assert_eq!(prev.plan_refund_airdrop_moved, 6_000);
        assert_eq!(prev.total_credits_added, 15_500);
        assert_eq!(prev.resulting_balance, 16_500);

        // Legacy JSON missing new airdrop fields deserializes with defaults = 0.
        let legacy_prev: MergeTransferPreview = serde_json::from_str(
            r#"{"paid_balance_moved":100,"plan_refund_moved":50,"total_credits_added":150,"free_credits_forfeited":0,"resulting_balance":250}"#,
        )
        .unwrap();
        assert_eq!(legacy_prev.airdrop_balance_moved, 0);
        assert_eq!(legacy_prev.plan_refund_airdrop_moved, 0);

        let legacy_confirm: ConfirmMergeResp = serde_json::from_str(
            r#"{"merge_id":"m1","preserved_user_id":"u1","abandoned_user_id":"u2","paid_balance_moved":100,"plan_refund_moved":50,"total_credits_added":150,"free_credits_forfeited":0,"new_balance":250,"favorites_count":1,"identities_count":2}"#,
        )
        .unwrap();
        assert_eq!(legacy_confirm.airdrop_balance_moved, 0);
        assert_eq!(legacy_confirm.plan_refund_airdrop_moved, 0);
    }
}

#[cfg(test)]
mod recovery_tests;
