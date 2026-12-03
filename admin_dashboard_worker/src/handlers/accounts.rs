//! Accounts (`users_v2` + `user_identities` + live `UserAccount` DO) and payments endpoints.
//!
//! - `GET  /admin/api/accounts`
//! - `GET  /admin/api/accounts/{id}` (deep D1 + DO `/admin-inspect` with 404 fallback to `/status`)
//! - `POST /admin/api/accounts/plan`
//! - `POST /admin/api/accounts/credit` (`standard` | `airdrop`)
//! - `POST /admin/api/accounts/ban` (also revokes all active v2 sessions via `/session-revoke-all`!)
//! - `POST /admin/api/accounts/sessions/revoke` (single `sid` or all active + legacy cookies)
//! - `POST /admin/api/accounts/billing-prefs` (`allow_paid_media`)
//! - `GET  /admin/api/payments`

use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use futures::future::join_all;
use serde::Deserialize;
use site_access::AuthProviderId;
use worker::{D1Database, wasm_bindgen::JsValue};

use crate::{
    AppState, D1_BINDING,
    api::{
        AccountDetailResp, AccountEntryResp, AccountMergeRecord, AccountsListResp,
        AdminBanMutationReq, AdminBanMutationResp, AdminBillingPrefsReq, AdminBillingPrefsResp,
        AdminCreditMutationReq, AdminCreditMutationResp, AdminPlanMutationReq,
        AdminPlanMutationResp, AdminSessionRevokeReq, AdminSessionRevokeResp, ContentReportItem,
        IdentitySummary, LikesBreakdown, PaymentRecordResp, PaymentsListResp,
    },
    do_client::{self, DoAdminPlanReq, DoCallOutcome, DoCreditReq, DoInspectOutcome},
    handlers::{
        bad_request, conflict, guard_mutation, guard_read, internal_error, not_found,
        overview::load_accounts_summary, query_rows,
        reports::{ReportFilter, load_reports},
    },
    security::AdminIdentity,
    settings::{MAX_VALUE, PLAN_IDS},
};

const ACCOUNTS_PAGE_SIZE: usize = 25;
const MAX_LIVE_SORT_SCAN: usize = 250;
const LIVE_DO_BATCH_CHUNK: usize = 25;

#[derive(Debug, Default, Deserialize)]
pub struct AccountsQuery {
    pub q: Option<String>,
    pub plan: Option<String>,
    pub status: Option<String>,
    pub provider: Option<String>,
    pub sort: Option<String>,
    pub page: Option<usize>,
    pub user_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PaymentsQuery {
    pub q: Option<String>,
    pub status: Option<String>,
    pub chain: Option<String>,
    pub token: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Deserialize)]
struct UserV2Row {
    id: String,
    account_do_key: String,
    display_name: Option<String>,
    email: Option<String>,
    created_at: i64,
    last_login: i64,
    plan: Option<String>,
    banned: i64,
    #[serde(default)]
    merged_into: Option<String>,
    terms_version_accepted: Option<i64>,
    terms_accepted_at: Option<i64>,
    #[serde(default)]
    topup_count: i64,
    #[serde(default)]
    topup_points: String,
    #[serde(default)]
    like_count: i64,
}

#[derive(Deserialize)]
struct IdentityDbRow {
    user_id: String,
    provider_id: String,
    issuer: String,
    subject: String,
    purpose: String,
    label: Option<String>,
    verified_email: Option<String>,
    assurance_level: String,
    assurance_method: Option<String>,
    assurance_verified_at: Option<i64>,
    assurance_expires_at: Option<i64>,
    created_at: i64,
}

#[derive(Deserialize)]
struct UserKeyRow {
    id: String,
    account_do_key: String,
    #[serde(default)]
    merged_into: Option<String>,
}

impl UserKeyRow {
    fn is_merged(&self) -> bool {
        self.merged_into
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    }
}

/// Validated target scope for `POST /admin/api/accounts/sessions/revoke`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RevokeSessionScope {
    Single(String),
    All,
}

/// Validates `AdminSessionRevokeReq`:
/// - Blank `sid` (`Some("")` or whitespace-only) is rejected with `Err` (`400 Bad Request`).
/// - Omitted `sid` (`None`) requires explicit `revoke_all: true`.
/// - Supplying both `sid: Some(...)` and `revoke_all: true` is rejected as ambiguous.
pub(crate) fn validate_revoke_sessions_req(
    req: &AdminSessionRevokeReq,
) -> std::result::Result<RevokeSessionScope, &'static str> {
    match req.sid.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("Session ID must not be blank");
            }
            if trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
                return Err("Invalid session ID");
            }
            if req.revoke_all {
                return Err("Cannot specify both sid and revoke_all=true");
            }
            Ok(RevokeSessionScope::Single(trimmed.to_string()))
        }
        None => {
            if !req.revoke_all {
                return Err("Explicit revoke_all: true is required when sid is omitted");
            }
            Ok(RevokeSessionScope::All)
        }
    }
}

/// Validates admin credit adjustment inputs using Unicode scalar count (`<= 300 chars`)
/// matching HTML `maxlength="300"`.
pub(crate) fn validate_credit_input(
    points: i64,
    raw_reason: &str,
) -> std::result::Result<String, &'static str> {
    let reason = raw_reason.trim().to_string();
    if points == 0
        || points.unsigned_abs() > MAX_VALUE as u64
        || reason.chars().count() > 300
        || reason.chars().any(char::is_control)
    {
        return Err(
            "Points must be nonzero within bounds and reason up to 300 printable characters",
        );
    }
    Ok(reason)
}

/// Authoritative credit classification echoed from DO receipt (`"standard"` or `"airdrop"`).
pub(crate) fn confirmed_credit_type(do_receipt_type: Option<&str>) -> String {
    match do_receipt_type.map(str::trim) {
        Some(t) if t.eq_ignore_ascii_case("airdrop") => "airdrop".to_string(),
        _ => "standard".to_string(),
    }
}

/// Clamp pagination `offset` into the valid page-aligned range for `total` rows so
/// shrinking filters never return an out-of-range tail (`Showing 26–3 of 3`).
pub(crate) fn clamp_pagination_offset(offset: usize, limit: usize, total: usize) -> usize {
    if total == 0 || limit == 0 {
        return 0;
    }
    if offset >= total {
        ((total - 1) / limit) * limit
    } else {
        offset
    }
}

#[derive(Deserialize)]
struct CountRow {
    n: i64,
}

fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

async fn lookup_user_key(
    env: &worker::Env,
    user_id: &str,
) -> std::result::Result<UserKeyRow, Response> {
    let trimmed = user_id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(bad_request("Invalid user_id"));
    }
    let db = env.d1(D1_BINDING).map_err(|e| {
        worker::console_error!("d1 binding failed: {e:?}");
        internal_error()
    })?;
    let row = db
        .prepare("SELECT id, account_do_key, merged_into FROM users_v2 WHERE id = ? OR account_do_key = ? LIMIT 1")
        .bind(&[trimmed.into(), trimmed.into()])
        .map_err(|e| {
            worker::console_error!("user lookup bind failed: {e:?}");
            internal_error()
        })?
        .first::<UserKeyRow>(None)
        .await
        .map_err(|e| {
            worker::console_error!("user lookup failed: {e:?}");
            internal_error()
        })?;
    row.ok_or_else(|| not_found("Account not found"))
}

async fn load_identities_for_users(
    db: &D1Database,
    user_ids: &[String],
) -> worker::Result<HashMap<String, Vec<IdentitySummary>>> {
    let mut map: HashMap<String, Vec<IdentitySummary>> = HashMap::new();
    if user_ids.is_empty() {
        return Ok(map);
    }
    let placeholders = vec!["?"; user_ids.len()].join(",");
    let sql = format!(
        "SELECT user_id, provider_id, issuer, subject, purpose, label, verified_email, \
                assurance_level, assurance_method, assurance_verified_at, assurance_expires_at, created_at \
         FROM user_identities WHERE user_id IN ({placeholders}) ORDER BY created_at ASC"
    );
    let binds: Vec<JsValue> = user_ids.iter().map(|id| id.as_str().into()).collect();
    let rows = query_rows::<IdentityDbRow>(db, &sql, &binds).await?;
    for r in rows {
        map.entry(r.user_id).or_default().push(IdentitySummary {
            provider_id: r.provider_id,
            issuer: r.issuer,
            subject: r.subject,
            purpose: r.purpose,
            label: r.label,
            verified_email: r.verified_email,
            assurance_level: r.assurance_level,
            assurance_method: r.assurance_method,
            assurance_verified_at: r.assurance_verified_at,
            assurance_expires_at: r.assurance_expires_at,
            created_at: r.created_at,
        });
    }
    Ok(map)
}

#[worker::send]
pub async fn list_accounts(
    State(st): State<AppState>,
    Extension(admin): Extension<AdminIdentity>,
    Query(q): Query<AccountsQuery>,
) -> Response {
    if let Err(resp) = guard_read(&st, &admin) {
        return resp;
    }

    let search = q
        .q
        .as_deref()
        .unwrap_or("")
        .trim()
        .chars()
        .take(64)
        .collect::<String>();
    let plan = match q.plan.as_deref().unwrap_or("all") {
        "paid" | "pro" | "basic" | "none" => q.plan.as_deref().unwrap(),
        _ => "all",
    };
    let status = match q.status.as_deref().unwrap_or("all") {
        "active" | "banned" | "merged" => q.status.as_deref().unwrap(),
        _ => "all",
    };
    let provider = q
        .provider
        .as_deref()
        .filter(|p| AuthProviderId::ALL.iter().any(|id| id.as_str() == *p));
    let sort = match q.sort.as_deref().unwrap_or("login_desc") {
        "created_desc" | "credits_desc" | "credits_asc" | "views_desc" => {
            q.sort.as_deref().unwrap()
        }
        _ => "login_desc",
    };
    let page = q.page.unwrap_or(1).max(1);
    let needs_live_sort = matches!(sort, "credits_desc" | "credits_asc" | "views_desc");

    let summary = match load_accounts_summary(&st.env).await {
        Ok(s) => s,
        Err(e) => {
            worker::console_error!("accounts summary failed: {e:?}");
            return internal_error();
        }
    };

    let mut clauses: Vec<&'static str> = Vec::new();
    let mut binds: Vec<String> = Vec::new();
    if !search.is_empty() {
        let pat = format!("%{}%", escape_like(&search.to_lowercase()));
        clauses.push(
            "(LOWER(u.id) LIKE ? ESCAPE '\\' \
              OR LOWER(u.account_do_key) LIKE ? ESCAPE '\\' \
              OR LOWER(COALESCE(u.display_name, '')) LIKE ? ESCAPE '\\' \
              OR LOWER(COALESCE(u.email, '')) LIKE ? ESCAPE '\\' \
              OR EXISTS (SELECT 1 FROM user_identities ui WHERE ui.user_id = u.id \
                 AND (LOWER(ui.subject) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(ui.verified_email, '')) LIKE ? ESCAPE '\\')))",
        );
        for _ in 0..6 {
            binds.push(pat.clone());
        }
    }
    match plan {
        "paid" => clauses.push(
            "u.plan IS NOT NULL AND u.plan != '' AND (u.plan_period_end IS NULL OR u.plan_period_end > unixepoch())",
        ),
        "pro" => {
            clauses.push(
                "u.plan = ? AND (u.plan_period_end IS NULL OR u.plan_period_end > unixepoch())",
            );
            binds.push("pro".to_string());
        }
        "basic" => {
            clauses.push(
                "u.plan = ? AND (u.plan_period_end IS NULL OR u.plan_period_end > unixepoch())",
            );
            binds.push("basic".to_string());
        }
        "none" => clauses.push(
            "(u.plan IS NULL OR u.plan = '' OR (u.plan_period_end IS NOT NULL AND u.plan_period_end <= unixepoch()))",
        ),
        _ => {}
    }
    match status {
        "active" => clauses.push("u.banned = 0 AND (u.merged_into IS NULL OR u.merged_into = '')"),
        "banned" => clauses.push("u.banned != 0"),
        "merged" => clauses.push("(u.merged_into IS NOT NULL AND u.merged_into != '')"),
        _ => {}
    }
    if let Some(prov) = provider {
        clauses.push(
            "EXISTS (SELECT 1 FROM user_identities ui WHERE ui.user_id = u.id AND ui.provider_id = ?)",
        );
        binds.push(prov.to_string());
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let db = match st.env.d1(D1_BINDING) {
        Ok(db) => db,
        Err(e) => {
            worker::console_error!("d1 binding failed: {e:?}");
            return internal_error();
        }
    };

    let count_sql = format!("SELECT COUNT(*) AS n FROM users_v2 u {where_sql}");
    let count_binds: Vec<JsValue> = binds.iter().map(|s| s.as_str().into()).collect();
    let total = match db.prepare(&count_sql).bind(&count_binds) {
        Ok(stmt) => match stmt.first::<CountRow>(None).await {
            Ok(row) => row.map_or(0, |r| r.n.max(0) as usize),
            Err(e) => {
                worker::console_error!("accounts count query failed: {e:?}");
                return internal_error();
            }
        },
        Err(e) => {
            worker::console_error!("accounts count bind failed: {e:?}");
            return internal_error();
        }
    };

    let order_sql = match sort {
        "created_desc" => "u.created_at DESC, u.id ASC",
        _ => "u.last_login DESC, u.created_at DESC",
    };
    let live_sort_capped = needs_live_sort && total > MAX_LIVE_SORT_SCAN;
    let effective_total = if needs_live_sort {
        total.min(MAX_LIVE_SORT_SCAN)
    } else {
        total
    };
    let max_page = effective_total.div_ceil(ACCOUNTS_PAGE_SIZE).max(1);
    let page = page.clamp(1, max_page);
    let page_offset = page.saturating_sub(1).saturating_mul(ACCOUNTS_PAGE_SIZE);
    let (limit, offset) = if needs_live_sort {
        (MAX_LIVE_SORT_SCAN, 0usize)
    } else {
        (ACCOUNTS_PAGE_SIZE, page_offset)
    };

    let list_sql = format!(
        "SELECT \
           u.id, u.account_do_key, u.display_name, u.email, u.created_at, u.last_login, \
           CASE WHEN u.plan IS NOT NULL AND u.plan != '' AND (u.plan_period_end IS NULL OR u.plan_period_end > unixepoch()) THEN u.plan ELSE NULL END AS plan, \
           u.banned, u.merged_into, u.terms_version_accepted, u.terms_accepted_at, \
           COALESCE((SELECT COUNT(*) FROM payments p WHERE p.status = 'credited' AND (p.address = u.id OR p.address = u.account_do_key)), 0) AS topup_count, \
           CAST(COALESCE((SELECT SUM(p.points) FROM payments p WHERE p.status = 'credited' AND (p.address = u.id OR p.address = u.account_do_key)), 0) AS TEXT) AS topup_points, \
           COALESCE((SELECT COUNT(*) FROM likes l WHERE l.address = u.id OR l.address = u.account_do_key), 0) AS like_count \
         FROM users_v2 u \
         {where_sql} \
         ORDER BY {order_sql} \
         LIMIT ? OFFSET ?"
    );
    let mut list_binds: Vec<JsValue> = binds.iter().map(|s| s.as_str().into()).collect();
    list_binds.push((limit as f64).into());
    list_binds.push((offset as f64).into());
    let rows = match db.prepare(&list_sql).bind(&list_binds) {
        Ok(stmt) => match stmt.all().await.and_then(|r| r.results::<UserV2Row>()) {
            Ok(rows) => rows,
            Err(e) => {
                worker::console_error!("accounts list query failed: {e:?}");
                return internal_error();
            }
        },
        Err(e) => {
            worker::console_error!("accounts list bind failed: {e:?}");
            return internal_error();
        }
    };

    // Fetch live `UserAccount` DO statuses in bounded concurrent chunks so live sorting
    // (`credits_desc`, `credits_asc`, `views_desc`) covers matching candidates cleanly before
    // paginating to the requested page (F30).
    let mut statuses = Vec::with_capacity(rows.len());
    for chunk in rows.chunks(LIVE_DO_BATCH_CHUNK) {
        let status_futs = chunk.iter().map(|r| {
            let env = &st.env;
            let do_key = r.account_do_key.as_str();
            async move {
                match do_client::user_status_readonly(env, do_key).await {
                    Ok(s) => Some(s),
                    Err(e) => {
                        worker::console_error!("do status-readonly failed for account key: {e:?}");
                        None
                    }
                }
            }
        });
        statuses.extend(join_all(status_futs).await);
    }

    let mut paired: Vec<_> = rows.into_iter().zip(statuses).collect();

    match sort {
        "credits_desc" => paired.sort_by(|(ra, sa), (rb, sb)| {
            sb.as_ref()
                .map_or(i64::MIN, |s| s.balance)
                .cmp(&sa.as_ref().map_or(i64::MIN, |s| s.balance))
                .then_with(|| rb.last_login.cmp(&ra.last_login))
                .then_with(|| ra.id.cmp(&rb.id))
        }),
        "credits_asc" => paired.sort_by(|(ra, sa), (rb, sb)| {
            sa.as_ref()
                .map_or(i64::MAX, |s| s.balance)
                .cmp(&sb.as_ref().map_or(i64::MAX, |s| s.balance))
                .then_with(|| rb.last_login.cmp(&ra.last_login))
                .then_with(|| ra.id.cmp(&rb.id))
        }),
        "views_desc" => paired.sort_by(|(ra, sa), (rb, sb)| {
            sb.as_ref()
                .map_or(-1, |s| s.total_views)
                .cmp(&sa.as_ref().map_or(-1, |s| s.total_views))
                .then_with(|| rb.last_login.cmp(&ra.last_login))
                .then_with(|| ra.id.cmp(&rb.id))
        }),
        _ => {}
    }

    if needs_live_sort {
        paired = paired
            .into_iter()
            .skip(page_offset)
            .take(ACCOUNTS_PAGE_SIZE)
            .collect();
    }

    let user_ids: Vec<String> = paired.iter().map(|(r, _)| r.id.clone()).collect();
    let mut identities_map = match load_identities_for_users(&db, &user_ids).await {
        Ok(m) => m,
        Err(e) => {
            worker::console_error!("identities query failed: {e:?}");
            return internal_error();
        }
    };

    let accounts: Vec<AccountEntryResp> = paired
        .into_iter()
        .map(|(r, live_status)| {
            let identities = identities_map.remove(&r.id).unwrap_or_default();
            let live_plan = live_status
                .as_ref()
                .map_or(r.plan, |s| s.plan.clone());
            let live_banned = live_status
                .as_ref()
                .map_or(r.banned != 0, |s| s.banned);
            let merged_into = r
                .merged_into
                .filter(|s| !s.trim().is_empty())
                .or_else(|| live_status.as_ref().and_then(|s| s.merged_into.clone()));
            AccountEntryResp {
                id: r.id,
                account_do_key: r.account_do_key,
                display_name: r.display_name,
                email: r.email,
                created_at: r.created_at,
                last_login: r.last_login,
                plan: live_plan,
                banned: live_banned,
                merged_into,
                terms_version_accepted: r.terms_version_accepted,
                terms_accepted_at: r.terms_accepted_at,
                topup_count: r.topup_count,
                topup_points: if r.topup_points.is_empty() {
                    "0".to_string()
                } else {
                    r.topup_points
                },
                like_count: r.like_count,
                identities,
                live_status,
            }
        })
        .collect();

    let selected = if let Some(target_id) = q.user_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = accounts.iter().find(|a| a.id == target_id) {
            Some(found.clone())
        } else {
            match load_single_account(&st.env, target_id).await {
                Ok(account) => account,
                Err(e) => {
                    worker::console_error!("selected account query failed: {e:?}");
                    return internal_error();
                }
            }
        }
    } else {
        None
    };

    Json(AccountsListResp {
        summary,
        total,
        page,
        page_size: ACCOUNTS_PAGE_SIZE,
        live_sort_capped,
        live_sort_scan_limit: MAX_LIVE_SORT_SCAN,
        accounts,
        selected,
    })
    .into_response()
}

async fn load_single_account(
    env: &worker::Env,
    user_id: &str,
) -> worker::Result<Option<AccountEntryResp>> {
    let db = env.d1(D1_BINDING)?;
    let row = db
        .prepare(
            "SELECT \
               u.id, u.account_do_key, u.display_name, u.email, u.created_at, u.last_login, \
               CASE WHEN u.plan IS NOT NULL AND u.plan != '' AND (u.plan_period_end IS NULL OR u.plan_period_end > unixepoch()) THEN u.plan ELSE NULL END AS plan, \
               u.banned, u.merged_into, u.terms_version_accepted, u.terms_accepted_at, \
               COALESCE((SELECT COUNT(*) FROM payments p WHERE p.status = 'credited' AND (p.address = u.id OR p.address = u.account_do_key)), 0) AS topup_count, \
               CAST(COALESCE((SELECT SUM(p.points) FROM payments p WHERE p.status = 'credited' AND (p.address = u.id OR p.address = u.account_do_key)), 0) AS TEXT) AS topup_points, \
               COALESCE((SELECT COUNT(*) FROM likes l WHERE l.address = u.id OR l.address = u.account_do_key), 0) AS like_count \
             FROM users_v2 u \
             WHERE u.id = ? OR u.account_do_key = ? LIMIT 1",
        )
        .bind(&[user_id.into(), user_id.into()])?
        .first::<UserV2Row>(None)
        .await?;
    let Some(r) = row else {
        return Ok(None);
    };
    let mut id_map = load_identities_for_users(&db, std::slice::from_ref(&r.id)).await?;
    let live_status = do_client::user_status_readonly(env, &r.account_do_key).await.ok();
    let live_plan = live_status
        .as_ref()
        .map_or(r.plan, |s| s.plan.clone());
    let live_banned = live_status.as_ref().map_or(r.banned != 0, |s| s.banned);
    let merged_into = r
        .merged_into
        .filter(|s| !s.trim().is_empty())
        .or_else(|| live_status.as_ref().and_then(|s| s.merged_into.clone()));
    Ok(Some(AccountEntryResp {
        id: r.id.clone(),
        account_do_key: r.account_do_key,
        display_name: r.display_name,
        email: r.email,
        created_at: r.created_at,
        last_login: r.last_login,
        plan: live_plan,
        banned: live_banned,
        merged_into,
        terms_version_accepted: r.terms_version_accepted,
        terms_accepted_at: r.terms_accepted_at,
        topup_count: r.topup_count,
        topup_points: if r.topup_points.is_empty() {
            "0".to_string()
        } else {
            r.topup_points
        },
        like_count: r.like_count,
        identities: id_map.remove(&r.id).unwrap_or_default(),
        live_status,
    }))
}

#[derive(Deserialize)]
struct LikeKindRow {
    kind: String,
    cnt: i64,
}

#[derive(Debug)]
struct AccountHistory {
    identities: Vec<IdentitySummary>,
    likes: LikesBreakdown,
    payments: Vec<PaymentRecordResp>,
    merges: Vec<AccountMergeRecord>,
    reports: Vec<ContentReportItem>,
}

impl AccountHistory {
    fn from_reads(
        user_id: &str,
        identities: worker::Result<HashMap<String, Vec<IdentitySummary>>>,
        like_counts: worker::Result<Vec<LikeKindRow>>,
        payments: worker::Result<Vec<PaymentRecordResp>>,
        merges: worker::Result<Vec<AccountMergeRecord>>,
        reports: worker::Result<Vec<ContentReportItem>>,
    ) -> Result<Self, (&'static str, worker::Error)> {
        let mut identities = identities.map_err(|e| ("identities", e))?;
        let mut likes = LikesBreakdown::default();
        for row in like_counts.map_err(|e| ("likes", e))? {
            match row.kind.as_str() {
                "post" => likes.post = row.cnt.max(0),
                "image" => likes.image = row.cnt.max(0),
                "video" => likes.video = row.cnt.max(0),
                _ => {}
            }
        }
        likes.total = likes.post + likes.image + likes.video;
        Ok(Self {
            identities: identities.remove(user_id).unwrap_or_default(),
            likes,
            payments: payments.map_err(|e| ("payments", e))?,
            merges: merges.map_err(|e| ("merges", e))?,
            reports: reports.map_err(|e| ("reports", e))?,
        })
    }
}

#[worker::send]
pub async fn get_account_detail(
    State(st): State<AppState>,
    Extension(admin): Extension<AdminIdentity>,
    Path(raw_id): Path<String>,
) -> Response {
    if let Err(resp) = guard_read(&st, &admin) {
        return resp;
    }

    let lookup = raw_id.trim();
    if lookup.is_empty() || lookup.len() > 128 {
        return bad_request("Invalid account id");
    }

    let db = match st.env.d1(D1_BINDING) {
        Ok(db) => db,
        Err(e) => {
            worker::console_error!("d1 binding failed: {e:?}");
            return internal_error();
        }
    };

    let user_row = match db
        .prepare(
            "SELECT \
               u.id, u.account_do_key, u.display_name, u.email, u.created_at, u.last_login, \
               CASE WHEN u.plan IS NOT NULL AND u.plan != '' AND (u.plan_period_end IS NULL OR u.plan_period_end > unixepoch()) THEN u.plan ELSE NULL END AS plan, \
               u.banned, u.merged_into, u.terms_version_accepted, u.terms_accepted_at, \
               COALESCE((SELECT COUNT(*) FROM payments p WHERE p.status = 'credited' AND (p.address = u.id OR p.address = u.account_do_key)), 0) AS topup_count, \
               CAST(COALESCE((SELECT SUM(p.points) FROM payments p WHERE p.status = 'credited' AND (p.address = u.id OR p.address = u.account_do_key)), 0) AS TEXT) AS topup_points, \
               COALESCE((SELECT COUNT(*) FROM likes l WHERE l.address = u.id OR l.address = u.account_do_key), 0) AS like_count \
             FROM users_v2 u \
             WHERE u.id = ? OR u.account_do_key = ? LIMIT 1",
        )
        .bind(&[lookup.into(), lookup.into()])
    {
        Ok(stmt) => match stmt.first::<UserV2Row>(None).await {
            Ok(Some(row)) => row,
            Ok(None) => return not_found("Account not found"),
            Err(e) => {
                worker::console_error!("account detail user query failed: {e:?}");
                return internal_error();
            }
        },
        Err(e) => {
            worker::console_error!("account detail user bind failed: {e:?}");
            return internal_error();
        }
    };

    let uid = user_row.id.as_str();
    let do_key = user_row.account_do_key.as_str();
    let account_keys = [uid.into(), do_key.into()];
    let merge_keys = [uid.into(), uid.into(), do_key.into(), do_key.into()];
    let (identities, likes, payments, merges, reports, inspect_res) = futures::join!(
        load_identities_for_users(&db, std::slice::from_ref(&user_row.id)),
        query_rows(
            &db,
            "SELECT kind, COUNT(*) AS cnt FROM likes \
             WHERE address = ? OR address = ? GROUP BY kind",
            &account_keys,
        ),
        query_rows(
            &db,
            "SELECT p.tx_hash, p.address, u.id AS user_id, u.display_name, \
                    p.chain, p.token, p.amount, CAST(p.points AS TEXT) AS points, \
                    p.status, p.created_at \
             FROM payments p \
             LEFT JOIN users_v2 u ON (u.id = p.address OR u.account_do_key = p.address) \
             WHERE p.address = ? OR p.address = ? \
             ORDER BY p.created_at DESC LIMIT 50",
            &account_keys,
        ),
        query_rows(
            &db,
            "SELECT merge_id, preserved_user_id, abandoned_user_id, \
                    preserved_do_key, abandoned_do_key, favorites_mode, \
                    paid_credits_moved, plan_refund_moved, free_credits_forfeited, \
                    identities_moved, status, created_at, completed_at \
             FROM account_merges \
             WHERE preserved_user_id = ? OR abandoned_user_id = ? \
                OR preserved_do_key = ? OR abandoned_do_key = ? \
             ORDER BY created_at DESC LIMIT 25",
            &merge_keys,
        ),
        load_reports(
            &db,
            ReportFilter::Reporter { user_id: uid, do_key },
            20,
            0,
        ),
        do_client::user_admin_inspect(&st.env, do_key),
    );

    let history =
        match AccountHistory::from_reads(uid, identities, likes, payments, merges, reports) {
            Ok(history) => history,
            Err((section, e)) => {
                worker::console_error!("account detail {section} read failed: {e:?}");
                return internal_error();
            }
        };

    let (inspect, live_status, inspect_fallback) = match inspect_res {
        Ok(DoInspectOutcome::Full(ins)) => {
            let st_clone = ins.status.clone();
            (Some(*ins), Some(st_clone), false)
        }
        Ok(DoInspectOutcome::FallbackStatus(st_only)) => (None, Some(st_only), true),
        Err(e) => {
            worker::console_error!("user DO admin-inspect failed for {}: {e:?}", do_key);
            (None, None, false)
        }
    };

    let live_plan = live_status
        .as_ref()
        .map_or(user_row.plan, |s| s.plan.clone());
    let live_banned = live_status
        .as_ref()
        .map_or(user_row.banned != 0, |s| s.banned);
    let merged_into = user_row
        .merged_into
        .filter(|s| !s.trim().is_empty())
        .or_else(|| live_status.as_ref().and_then(|s| s.merged_into.clone()));

    let account = AccountEntryResp {
        id: user_row.id,
        account_do_key: user_row.account_do_key,
        display_name: user_row.display_name,
        email: user_row.email,
        created_at: user_row.created_at,
        last_login: user_row.last_login,
        plan: live_plan,
        banned: live_banned,
        merged_into,
        terms_version_accepted: user_row.terms_version_accepted,
        terms_accepted_at: user_row.terms_accepted_at,
        topup_count: user_row.topup_count,
        topup_points: if user_row.topup_points.is_empty() {
            "0".to_string()
        } else {
            user_row.topup_points
        },
        like_count: history.likes.total.max(user_row.like_count),
        identities: history.identities,
        live_status,
    };

    Json(AccountDetailResp {
        account,
        inspect,
        inspect_fallback,
        likes: history.likes,
        payments: history.payments,
        merges: history.merges,
        reports: history.reports,
    })
    .into_response()
}

#[worker::send]
pub async fn set_account_plan(
    State(st): State<AppState>,
    Extension(admin): Extension<AdminIdentity>,
    headers: HeaderMap,
    Json(req): Json<AdminPlanMutationReq>,
) -> Response {
    let actor = match guard_mutation(&st, &admin, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let user = match lookup_user_key(&st.env, &req.user_id).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if user.is_merged() {
        return conflict("Merged or suspended accounts cannot be modified");
    }

    let plan = req.plan.trim().to_ascii_lowercase();
    if plan != "none" && !PLAN_IDS.contains(&plan.as_str()) {
        return bad_request("Invalid plan (expected 'none', 'basic', or 'pro')");
    }

    let days = if plan == "none" {
        req.days.unwrap_or(1).clamp(1, 3650)
    } else {
        match req.days {
            Some(d) if (1..=3650).contains(&d) => d,
            _ => return bad_request("Plan duration days must be between 1 and 3650"),
        }
    };

    let token = match req.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => {
            if uuid::Uuid::parse_str(t).is_err() {
                return bad_request("Idempotency token must be a valid UUID");
            }
            t.to_string()
        }
        None => uuid::Uuid::new_v4().to_string(),
    };

    let do_req = DoAdminPlanReq {
        plan: plan.clone(),
        days,
        token,
        actor: Some(actor.to_string()),
    };
    let status = match do_client::user_admin_plan(&st.env, &user.account_do_key, &do_req).await {
        Ok(DoCallOutcome::Ok(s)) => s,
        Ok(DoCallOutcome::Conflict(msg)) => return conflict(msg),
        Err(e) => {
            worker::console_error!("DO admin-plan failed: {e:?}");
            return internal_error();
        }
    };

    let plan_val: JsValue = status
        .plan
        .clone()
        .map(Into::into)
        .unwrap_or(JsValue::NULL);
    let period_end_val: JsValue = if status.plan.is_some() && status.period_end > 0 {
        (status.period_end as f64).into()
    } else {
        JsValue::NULL
    };

    if let Ok(db) = st.env.d1(D1_BINDING) {
        let mut stmts = Vec::new();
        if let Ok(s) = db
            .prepare("UPDATE users_v2 SET plan = ?, plan_period_end = ? WHERE id = ?")
            .bind(&[plan_val.clone(), period_end_val, user.id.as_str().into()])
        {
            stmts.push(s);
        }
        if let Ok(s) = db
            .prepare("UPDATE users SET plan = ? WHERE address = ?")
            .bind(&[plan_val, user.account_do_key.as_str().into()])
        {
            stmts.push(s);
        }
        if !stmts.is_empty()
            && let Err(e) = db.batch(stmts).await
        {
            worker::console_error!("mirror plan to D1 failed: {e:?}");
            return internal_error();
        }
    }

    worker::console_log!("Admin {actor} updated plan for {} to {:?}", user.id, status.plan);
    Json(AdminPlanMutationResp {
        user_id: user.id,
        plan: status.plan.clone(),
        period_end: status.period_end,
        status,
    })
    .into_response()
}

#[worker::send]
pub async fn credit_account(
    State(st): State<AppState>,
    Extension(admin): Extension<AdminIdentity>,
    headers: HeaderMap,
    Json(req): Json<AdminCreditMutationReq>,
) -> Response {
    let actor = match guard_mutation(&st, &admin, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let user = match lookup_user_key(&st.env, &req.user_id).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if user.is_merged() {
        return conflict("Merged or suspended accounts cannot be modified");
    }

    let reason = match validate_credit_input(req.points, &req.reason) {
        Ok(r) => r,
        Err(msg) => return bad_request(msg),
    };

    let credit_type = match req.credit_type.trim().to_ascii_lowercase().as_str() {
        "" | "standard" => "standard".to_string(),
        "airdrop" => "airdrop".to_string(),
        _ => return bad_request("Invalid credit_type (expected 'standard' or 'airdrop')"),
    };

    let token = match req.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) if t.len() <= 128 && !t.chars().any(char::is_control) => t.to_string(),
        Some(_) => return bad_request("Invalid idempotency token"),
        None => uuid::Uuid::new_v4().to_string(),
    };

    let do_req = DoCreditReq {
        points: req.points,
        key: format!("admin:{token}"),
        reason: reason.clone(),
        credit_type: credit_type.clone(),
        actor: Some(actor.to_string()),
    };

    let receipt = match do_client::user_credit(&st.env, &user.account_do_key, &do_req).await {
        Ok(DoCallOutcome::Ok(r)) => r,
        Ok(DoCallOutcome::Conflict(msg)) => return conflict(msg),
        Err(e) => {
            worker::console_error!("DO credit failed: {e:?}");
            return internal_error();
        }
    };

    let actual_credit_type = confirmed_credit_type(receipt.credit_type.as_deref());
    if actual_credit_type != credit_type {
        worker::console_warn!(
            "DO credit receipt bucket mismatch for {}: requested={}, applied={}",
            user.id,
            credit_type,
            actual_credit_type
        );
    }

    if receipt.applied {
        worker::console_log!(
            "Admin {actor} adjusted {} by {} points [type={}] (reason: {:?})",
            user.id,
            req.points,
            actual_credit_type,
            reason
        );
    }

    Json(AdminCreditMutationResp {
        user_id: user.id,
        balance: receipt.balance,
        applied: receipt.applied,
        credit_type: actual_credit_type,
    })
    .into_response()
}

#[worker::send]
pub async fn ban_account(
    State(st): State<AppState>,
    Extension(admin): Extension<AdminIdentity>,
    headers: HeaderMap,
    Json(req): Json<AdminBanMutationReq>,
) -> Response {
    let actor = match guard_mutation(&st, &admin, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let user = match lookup_user_key(&st.env, &req.user_id).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if user.is_merged() {
        return conflict("Merged or suspended accounts cannot be modified");
    }

    // 1. Update authoritative ban state in UserAccount DO. When `req.banned == true`,
    //    `UserAccount::ban` atomically revokes ALL active v2 sessions + legacy cookies
    //    (advancing `revoked_all_before`) and logs the `ban` audit event in one RPC.
    match do_client::user_ban(&st.env, &user.account_do_key, req.banned, Some(actor)).await {
        Ok(DoCallOutcome::Ok(())) => {}
        Ok(DoCallOutcome::Conflict(msg)) => return conflict(msg),
        Err(e) => {
            worker::console_error!("DO ban failed: {e:?}");
            return internal_error();
        }
    }
    let sessions_revoked = req.banned;

    // 2. Mirror ban flag into D1 (`users_v2` + legacy `users` if present).
    let banned_num = f64::from(i32::from(req.banned));
    if let Ok(db) = st.env.d1(D1_BINDING) {
        let mut stmts = Vec::new();
        if let Ok(s) = db
            .prepare("UPDATE users_v2 SET banned = ? WHERE id = ?")
            .bind(&[banned_num.into(), user.id.as_str().into()])
        {
            stmts.push(s);
        }
        if let Ok(s) = db
            .prepare("UPDATE users SET banned = ? WHERE address = ?")
            .bind(&[banned_num.into(), user.account_do_key.as_str().into()])
        {
            stmts.push(s);
        }
        if !stmts.is_empty()
            && let Err(e) = db.batch(stmts).await
        {
            worker::console_error!("mirror ban to D1 failed: {e:?}");
            return internal_error();
        }
    }

    worker::console_log!(
        "Admin {actor} set banned={} for {} (sessions_revoked={})",
        req.banned,
        user.id,
        sessions_revoked
    );

    Json(AdminBanMutationResp {
        user_id: user.id,
        banned: req.banned,
        sessions_revoked,
    })
    .into_response()
}

#[worker::send]
pub async fn revoke_account_sessions(
    State(st): State<AppState>,
    Extension(admin): Extension<AdminIdentity>,
    headers: HeaderMap,
    Json(req): Json<AdminSessionRevokeReq>,
) -> Response {
    let actor = match guard_mutation(&st, &admin, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let scope = match validate_revoke_sessions_req(&req) {
        Ok(s) => s,
        Err(msg) => return bad_request(msg),
    };

    let user = match lookup_user_key(&st.env, &req.user_id).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    match scope {
        RevokeSessionScope::Single(sid) => {
            let revoked = match do_client::user_revoke_session(
                &st.env,
                &user.account_do_key,
                &sid,
                Some(actor),
            )
            .await
            {
                Ok(n) => n,
                Err(e) => {
                    worker::console_error!("DO session-revoke failed: {e:?}");
                    return internal_error();
                }
            };
            worker::console_log!(
                "Admin {actor} revoked session {sid} for {} (affected={revoked})",
                user.id
            );
            Json(AdminSessionRevokeResp {
                user_id: user.id,
                sid: Some(sid),
                revoked,
            })
            .into_response()
        }
        RevokeSessionScope::All => {
            let revoked = match do_client::user_revoke_all_sessions(
                &st.env,
                &user.account_do_key,
                Some(actor),
            )
            .await
            {
                Ok(n) => n,
                Err(e) => {
                    worker::console_error!("DO session-revoke-all failed: {e:?}");
                    return internal_error();
                }
            };

            worker::console_log!(
                "Admin {actor} revoked all sessions (count={revoked}) + legacy cookies for {}",
                user.id
            );

            Json(AdminSessionRevokeResp {
                user_id: user.id,
                sid: None,
                revoked,
            })
            .into_response()
        }
    }
}

#[worker::send]
pub async fn set_account_billing_prefs(
    State(st): State<AppState>,
    Extension(admin): Extension<AdminIdentity>,
    headers: HeaderMap,
    Json(req): Json<AdminBillingPrefsReq>,
) -> Response {
    let actor = match guard_mutation(&st, &admin, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let user = match lookup_user_key(&st.env, &req.user_id).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if user.is_merged() {
        return conflict("Merged or suspended accounts cannot be modified");
    }

    let resp = match do_client::user_billing_prefs(
        &st.env,
        &user.account_do_key,
        req.allow_paid_media,
        Some(actor),
    )
    .await
    {
        Ok(DoCallOutcome::Ok(r)) => r,
        Ok(DoCallOutcome::Conflict(msg)) => return conflict(msg),
        Err(e) => {
            worker::console_error!("DO billing-prefs failed: {e:?}");
            return internal_error();
        }
    };

    worker::console_log!(
        "Admin {actor} updated allow_paid_media={} for {}",
        resp.allow_paid_media,
        user.id
    );

    Json(AdminBillingPrefsResp {
        user_id: user.id,
        allow_paid_media: resp.allow_paid_media,
    })
    .into_response()
}

#[worker::send]
pub async fn list_payments(
    State(st): State<AppState>,
    Extension(admin): Extension<AdminIdentity>,
    Query(q): Query<PaymentsQuery>,
) -> Response {
    if let Err(resp) = guard_read(&st, &admin) {
        return resp;
    }

    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0);
    let status_filter = match q.status.as_deref().unwrap_or("all") {
        "pending" | "credited" | "rejected" => q.status.as_deref(),
        _ => None,
    };
    let chain_filter = match q
        .chain
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("ethereum") => Some("ethereum"),
        Some("solana") => Some("solana"),
        _ => None,
    };
    let token_filter = match q
        .token
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("eth") => Some("eth"),
        Some("sol") => Some("sol"),
        Some("usdt") => Some("usdt"),
        Some("usdc") => Some("usdc"),
        _ => None,
    };
    let search = q
        .q
        .as_deref()
        .unwrap_or("")
        .trim()
        .chars()
        .take(128)
        .collect::<String>();

    let mut clauses: Vec<&'static str> = Vec::new();
    let mut binds: Vec<String> = Vec::new();
    if let Some(st_val) = status_filter {
        clauses.push("p.status = ?");
        binds.push(st_val.to_string());
    }
    if let Some(ch_val) = chain_filter {
        clauses.push("LOWER(p.chain) = ?");
        binds.push(ch_val.to_string());
    }
    if let Some(tk_val) = token_filter {
        clauses.push("LOWER(p.token) = ?");
        binds.push(tk_val.to_string());
    }
    if !search.is_empty() {
        let pat = format!("%{}%", escape_like(&search.to_lowercase()));
        clauses.push(
            "(LOWER(p.tx_hash) LIKE ? ESCAPE '\\' \
              OR LOWER(p.address) LIKE ? ESCAPE '\\' \
              OR LOWER(COALESCE(u.id, '')) LIKE ? ESCAPE '\\' \
              OR LOWER(COALESCE(u.display_name, '')) LIKE ? ESCAPE '\\')",
        );
        for _ in 0..4 {
            binds.push(pat.clone());
        }
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let db = match st.env.d1(D1_BINDING) {
        Ok(db) => db,
        Err(e) => {
            worker::console_error!("d1 binding failed: {e:?}");
            return internal_error();
        }
    };

    let join_sql =
        "FROM payments p LEFT JOIN users_v2 u ON (u.id = p.address OR u.account_do_key = p.address)";
    let count_sql = format!("SELECT COUNT(*) AS n {join_sql} {where_sql}");
    let count_binds: Vec<JsValue> = binds.iter().map(|s| s.as_str().into()).collect();
    let total = match db.prepare(&count_sql).bind(&count_binds) {
        Ok(stmt) => match stmt.first::<CountRow>(None).await {
            Ok(row) => row.map_or(0, |r| r.n.max(0) as usize),
            Err(e) => {
                worker::console_error!("payments count failed: {e:?}");
                return internal_error();
            }
        },
        Err(e) => {
            worker::console_error!("payments count bind failed: {e:?}");
            return internal_error();
        }
    };

    let offset = clamp_pagination_offset(offset, limit, total);

    let list_sql = format!(
        "SELECT p.tx_hash, p.address, u.id AS user_id, u.display_name, \
                p.chain, p.token, p.amount, CAST(p.points AS TEXT) AS points, \
                p.status, p.created_at \
         {join_sql} {where_sql} ORDER BY p.created_at DESC LIMIT ? OFFSET ?"
    );
    let mut list_binds: Vec<JsValue> = binds.iter().map(|s| s.as_str().into()).collect();
    list_binds.push((limit as f64).into());
    list_binds.push((offset as f64).into());

    let payments = match db.prepare(&list_sql).bind(&list_binds) {
        Ok(stmt) => match stmt.all().await.and_then(|r| r.results::<PaymentRecordResp>()) {
            Ok(rows) => rows,
            Err(e) => {
                worker::console_error!("payments query failed: {e:?}");
                return internal_error();
            }
        },
        Err(e) => {
            worker::console_error!("payments bind failed: {e:?}");
            return internal_error();
        }
    };

    Json(PaymentsListResp {
        total,
        limit,
        offset,
        payments,
    })
    .into_response()
}

#[cfg(test)]
mod history_tests {
    use super::*;

    #[test]
    fn a_failed_read_in_any_section_rejects_account_history() {
        fn read<T: Default>(section: &str, failed: &str) -> worker::Result<T> {
            if section == failed {
                Err(worker::Error::RustError("D1 read failed".into()))
            } else {
                Ok(T::default())
            }
        }

        for failed in ["identities", "likes", "payments", "merges", "reports"] {
            let (section, error) = AccountHistory::from_reads(
                "u1",
                read("identities", failed),
                read("likes", failed),
                read("payments", failed),
                read("merges", failed),
                read("reports", failed),
            )
            .unwrap_err();
            assert_eq!(section, failed);
            assert_eq!(error.to_string(), "D1 read failed");
        }
    }

    #[test]
    fn successful_reads_can_return_empty_history() {
        let history = AccountHistory::from_reads(
            "u1",
            Ok(HashMap::new()),
            Ok(vec![]),
            Ok(vec![]),
            Ok(vec![]),
            Ok(vec![]),
        )
        .unwrap();
        assert!(history.identities.is_empty());
        assert_eq!(history.likes.total, 0);
        assert!(history.payments.is_empty());
        assert!(history.merges.is_empty());
        assert!(history.reports.is_empty());
    }
}
