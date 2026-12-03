//! Unified identity layer (`users_v2` + `user_identities`) & revocable `v2` sessions
//! (fixes H7, H8, H9, H10).
//!
//! Security invariants:
//! - Legacy DO key preservation: ALWAYS address `UserAccount` DO via `users_v2.account_do_key`
//!   (`legacy_address` for migrated wallet users; `"usr:<uuid>"` for new accounts).
//! - ZERO email auto-linking: verified email is contact metadata only!
//! - Explicit linking requires an active recently-authenticated session (`auth_time <= 600s`),
//!   CSRF same-origin check, and atomic `INSERT` (conflict -> 409, never stealing ownership!).
//! - Payment-only wallets (`purpose = 'payment'`) NEVER confer login or age privilege!
//! - Unlinking a verified identity immediately revokes strict 18+ sessions and rotates session!

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use site_access::{
    AgeVerificationPolicy, AssuranceLevel, AuthProviderId, PolicyRef, PublicSitePolicy,
    SESSION_V2_VERSION, SessionContext, SessionV2Claims, sign_session_v2,
};
use tower_cookies::Cookies;
use wasm_bindgen::JsValue;

use crate::{
    AppState, config,
    do_client::{self, SessionIssueReq, SessionRevokeAllReq, TermsAcceptReq},
    session,
    types::ApiError,
};

/// Maximum session age allowed for sensitive identity linking mutations (10 minutes).
pub const REAUTH_MAX_AGE_SECS: u64 = 600;

fn api_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ApiError { error: msg.into() })).into_response()
}

fn internal_err() -> Response {
    api_err(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

// ---------------------------------------------------------------------------
// Data Models
// ---------------------------------------------------------------------------

pub(crate) const FIRST_LOGIN_INSERT_USER_SQL: &str =
    "INSERT INTO users_v2 \
     (id, account_do_key, display_name, email, created_at, last_login, content_prefs_json, plan, banned) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, '{}', ?7, ?8)";

pub(crate) const FIRST_LOGIN_INSERT_IDENTITY_SQL: &str =
    "INSERT INTO user_identities \
     (provider_id, issuer, subject, user_id, purpose, label, verified_email, \
      assurance_level, assurance_method, assurance_verified_at, assurance_expires_at, created_at, binding_id) \
     VALUES (?1, ?2, ?3, ?4, 'login', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";

/// Verified active caller session backed by live `UserAccount` DO state.
#[derive(Debug, Clone)]
pub struct ActiveSession {
    pub user_id: String,
    pub do_key: String,
    pub sid: Option<String>,
    pub ctx: SessionContext,
}

#[derive(Debug, Clone)]
pub struct VerifiedExternalIdentity {
    pub provider_id: AuthProviderId,
    pub issuer: String,
    pub subject: String,
    pub label: Option<String>,
    pub verified_email: Option<String>,
    pub assurance_level: AssuranceLevel,
    pub assurance_method: Option<String>,
    pub assurance_verified_at: Option<u64>,
    pub assurance_expires_at: Option<u64>,
}

impl VerifiedExternalIdentity {
    pub fn identity_key(&self) -> String {
        format!(
            "{}|{}|{}",
            self.provider_id.as_str(),
            self.issuer,
            self.subject
        )
    }

    pub fn is_strict_age_verified(&self, now: u64) -> bool {
        self.provider_id.supports_strict_age_verification()
            && self.assurance_level == AssuranceLevel::Verified18
            && self.assurance_expires_at.is_none_or(|exp| exp > now)
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedAccount {
    pub user_id: String,
    pub account_do_key: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub terms_version_accepted: Option<u32>,
    pub terms_digest_accepted: Option<String>,
    pub terms_accepted_at: Option<u64>,
    pub content_prefs_json: String,
    pub pref_version: u64,
    pub plan: Option<String>,
    pub banned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityView {
    #[serde(skip)]
    pub binding_id: String,
    pub provider_id: String,
    pub issuer: String,
    pub subject: String,
    pub purpose: String,
    pub label: Option<String>,
    pub verified_email: Option<String>,
    pub assurance_level: AssuranceLevel,
    pub assurance_method: Option<String>,
    pub assurance_verified_at: Option<u64>,
    pub assurance_expires_at: Option<u64>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredContentPrefs {
    pub enabled_switchers: Vec<PolicyRef>,
}

pub fn assurance_to_str(level: AssuranceLevel) -> &'static str {
    match level {
        AssuranceLevel::None => "none",
        AssuranceLevel::SelfAttestation => "self_attestation",
        AssuranceLevel::ProviderSelfReportedDob => "provider_self_reported_dob",
        AssuranceLevel::Verified18 => "verified_18",
    }
}

pub fn assurance_from_str(raw: &str) -> AssuranceLevel {
    match raw.trim() {
        "self_attestation" => AssuranceLevel::SelfAttestation,
        "provider_self_reported_dob" => AssuranceLevel::ProviderSelfReportedDob,
        "verified_18" => AssuranceLevel::Verified18,
        _ => AssuranceLevel::None,
    }
}

pub fn provider_from_str(raw: &str) -> Option<AuthProviderId> {
    match raw.trim() {
        "oidc_age_assurance" => Some(AuthProviderId::OidcAgeAssurance),
        "google" => Some(AuthProviderId::Google),
        "github" => Some(AuthProviderId::GitHub),
        "x" => Some(AuthProviderId::X),
        "discord" => Some(AuthProviderId::Discord),
        "email_otp" => Some(AuthProviderId::EmailOtp),
        "telegram" => Some(AuthProviderId::Telegram),
        "siwe" => Some(AuthProviderId::Siwe),
        "siws" => Some(AuthProviderId::Siws),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Pure Policy / Gating / Account Resolution Decisions (host-testable)
// ---------------------------------------------------------------------------

/// Checks whether a provider is currently enabled in `policy`.
/// On fresh zero-config deployments (`enabled_providers` empty and
/// `age_policy != StrictProviderVerified18`), SIWE and SIWS remain enabled
/// by default under both `Off` and `SelfAttestation`.
pub fn is_provider_enabled_in_policy(policy: &PublicSitePolicy, provider: AuthProviderId) -> bool {
    if policy.enabled_providers.is_empty() {
        return policy.age_policy != AgeVerificationPolicy::StrictProviderVerified18
            && matches!(provider, AuthProviderId::Siwe | AuthProviderId::Siws);
    }
    policy
        .enabled_providers
        .iter()
        .any(|p| p.id == provider && p.enabled)
}

/// Uniform login/unlock eligibility enforcement across ALL auth paths
/// (OAuth/OIDC, Email, Telegram, SIWE, SIWS, QR handoff, transfer claim).
pub fn check_login_provider_eligibility(
    policy: &PublicSitePolicy,
    provider: AuthProviderId,
    assurance_after_verify: Option<AssuranceLevel>,
) -> Result<(), &'static str> {
    if !provider.is_allowed_under(policy.age_policy) {
        return Err(
            "This sign-in provider is disabled under Strict Provider-Verified 18+ mode. \
             Use a configured Age-Assurance OIDC provider instead.",
        );
    }
    if !is_provider_enabled_in_policy(policy, provider) {
        return Err("This sign-in provider is not enabled by the site administrator.");
    }
    if policy.age_policy == AgeVerificationPolicy::StrictProviderVerified18
        && let Some(level) = assurance_after_verify
        && level != AssuranceLevel::Verified18
    {
        return Err(
            "Provider did not supply verified 18+ age assurance required by site policy.",
        );
    }
    Ok(())
}

/// Pure decision verifying whether an existing identity row may be used for login.
/// Enforces:
/// 1. Payment-only wallets (`purpose = 'payment'`) NEVER confer login or age privilege.
/// 2. Zero email auto-linking: matching only occurs on exact `(provider_id, issuer, subject)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginResolutionAction {
    UseExistingAccount(String),
    CreateNewAccount,
    RejectPaymentOnlyWallet,
}

pub fn decide_login_identity_resolution(
    exact_identity_match: Option<(&str, &str)>, // (user_id, purpose)
    _other_account_with_same_email: Option<&str>,
) -> LoginResolutionAction {
    // Intentionally ignore `_other_account_with_same_email`: ZERO email auto-linking!
    match exact_identity_match {
        Some((_, "payment")) => LoginResolutionAction::RejectPaymentOnlyWallet,
        Some((user_id, "login")) => LoginResolutionAction::UseExistingAccount(user_id.to_string()),
        Some(_) => LoginResolutionAction::RejectPaymentOnlyWallet,
        None => LoginResolutionAction::CreateNewAccount,
    }
}

/// Pure check for whether a session is fresh enough for sensitive identity linking.
pub fn is_recent_auth(session_created_at: u64, now: u64) -> bool {
    now.saturating_sub(session_created_at) <= REAUTH_MAX_AGE_SECS
}

/// Pure check for whether unlinking an identity requires revoking strict 18+ sessions.
pub fn unlink_requires_strict_revocation(
    unlinked_assurance: AssuranceLevel,
    unlinked_identity_key: &str,
    current_session_identity_key: Option<&str>,
) -> bool {
    unlinked_assurance == AssuranceLevel::Verified18
        || current_session_identity_key.is_some_and(|k| k == unlinked_identity_key)
}

// ---------------------------------------------------------------------------
// Live Session Enforcement & Issuance
// ---------------------------------------------------------------------------

/// Verify `ue_session` cookie AND check live `UserAccount` DO `/session-context`.
/// Clears cookie on revoked/invalid `sid` (`401`); returns `403` on banned account.
pub async fn require_active_session(
    st: &AppState,
    cookies: &Cookies,
) -> Result<ActiveSession, Response> {
    let Some(verified) = session::verify_cookie_session(
        cookies,
        &st.session_v2_secret,
        st.legacy_jwt_secret.as_deref().map(Vec::as_slice),
    ) else {
        return Err(api_err(StatusCode::UNAUTHORIZED, "not signed in"));
    };

    let ctx = match do_client::do_session_context(&st.env, verified.do_key(), verified.sid()).await
    {
        Ok(c) => c,
        Err(e) => {
            worker::console_error!("session-context DO failed: {e:?}");
            return Err(api_err(
                StatusCode::BAD_GATEWAY,
                "account service unavailable",
            ));
        }
    };

    if !ctx.active || ctx.banned || ctx.suspended {
        return Err(api_err(StatusCode::FORBIDDEN, "account banned or suspended"));
    }
    if !ctx.sid_valid {
        cookies.add(session::clear_session_cookie());
        return Err(api_err(StatusCode::UNAUTHORIZED, "session revoked or expired"));
    }

    Ok(ActiveSession {
        user_id: verified.user_id().to_string(),
        do_key: verified.do_key().to_string(),
        sid: verified.sid().map(str::to_string),
        ctx,
    })
}

/// Pure guard ensuring an authenticated session is a revocable `v2` session (`sid.is_some()`),
/// rejecting legacy unrevocable JWT cookies (`sid == None`).
pub(crate) fn ensure_revocable_v2_session(
    active: ActiveSession,
) -> Result<ActiveSession, &'static str> {
    if active
        .sid
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        Ok(active)
    } else {
        Err("revocable session required; please sign in again")
    }
}

/// Verify `ue_session` cookie AND require a live revocable `v2` session (`sid.is_some()`).
/// Rejects legacy unrevocable JWT cookies fail-closed with `401 Unauthorized`.
pub async fn require_revocable_v2_session(
    st: &AppState,
    cookies: &Cookies,
) -> Result<ActiveSession, Response> {
    // Pass `legacy_secret = None` so legacy unrevocable JWT cookies are rejected immediately.
    let Some(verified) = session::verify_cookie_session(cookies, &st.session_v2_secret, None) else {
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "not signed in or session requires re-authentication",
        ));
    };
    let Some(sid) = verified
        .sid()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "revocable session required; please sign in again",
        ));
    };

    let ctx = match do_client::do_session_context(&st.env, verified.do_key(), Some(sid)).await {
        Ok(c) => c,
        Err(e) => {
            worker::console_error!("session-context DO failed: {e:?}");
            return Err(api_err(
                StatusCode::BAD_GATEWAY,
                "account service unavailable",
            ));
        }
    };

    if !ctx.active || ctx.banned || ctx.suspended {
        return Err(api_err(StatusCode::FORBIDDEN, "account banned or suspended"));
    }
    if !ctx.sid_valid {
        cookies.add(session::clear_session_cookie());
        return Err(api_err(StatusCode::UNAUTHORIZED, "session revoked or expired"));
    }

    ensure_revocable_v2_session(ActiveSession {
        user_id: verified.user_id().to_string(),
        do_key: verified.do_key().to_string(),
        sid: Some(sid.to_string()),
        ctx,
    })
    .map_err(|msg| api_err(StatusCode::UNAUTHORIZED, msg))
}

/// Optional live session lookup (returns `None` when unauthenticated or revoked).
pub async fn optional_active_session(st: &AppState, cookies: &Cookies) -> Option<ActiveSession> {
    require_active_session(st, cookies).await.ok()
}

/// Generate a high-entropy random session ID.
pub fn generate_sid() -> Result<String, Response> {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|e| {
        worker::console_error!("getrandom sid failed: {e:?}");
        internal_err()
    })?;
    Ok(format!("sid_{}", B64.encode(bytes)))
}

/// Issue a revocable `v2.` session in `UserAccount` DO (addressed by `account.account_do_key`)
/// and attach the signed `ue_session` cookie.
pub async fn issue_v2_session(
    st: &AppState,
    cookies: &Cookies,
    account: &ResolvedAccount,
    auth_method: &str,
    identity_key: &str,
    binding_id: &str,
    assurance_level: AssuranceLevel,
    strict_age_ok: bool,
) -> Result<String, Response> {
    issue_v2_session_with_auth_time(
        st,
        cookies,
        account,
        auth_method,
        identity_key,
        binding_id,
        assurance_level,
        strict_age_ok,
        None,
    )
    .await
}

/// Same as [`issue_v2_session`], optionally preserving an earlier authentication timestamp
/// `auth_time` (used by device transfers so claiming a transfer never bypasses recent-auth checks, F8).
#[allow(clippy::too_many_arguments)]
pub async fn issue_v2_session_with_auth_time(
    st: &AppState,
    cookies: &Cookies,
    account: &ResolvedAccount,
    auth_method: &str,
    identity_key: &str,
    binding_id: &str,
    assurance_level: AssuranceLevel,
    strict_age_ok: bool,
    auth_time: Option<u64>,
) -> Result<String, Response> {
    if account.banned {
        return Err(api_err(StatusCode::FORBIDDEN, "account banned"));
    }
    let now = session::now_secs();
    let expires_at = now + config::SESSION_TTL_SECS;
    let sid = generate_sid()?;

    // Ensure DO exists & has signup grant applied (keyed strictly by account_do_key!).
    if let Err(e) = do_client::do_init(&st.env, &account.account_do_key).await {
        worker::console_error!("do_init failed for {}: {e:?}", account.account_do_key);
        return Err(internal_err());
    }

    let strict_flag = strict_age_ok && assurance_level == AssuranceLevel::Verified18;
    let issue_req = SessionIssueReq {
        sid: sid.clone(),
        auth_method: auth_method.to_string(),
        identity_key: identity_key.to_string(),
        binding_id: binding_id.to_string(),
        assurance_level,
        strict_age_ok: strict_flag,
        expires_at,
        auth_time,
    };
    if let Err(e) = do_client::do_session_issue(&st.env, &account.account_do_key, &issue_req).await
    {
        worker::console_error!("do_session_issue failed: {e:?}");
        return Err(api_err(StatusCode::FORBIDDEN, "Sign-in method changed or account unavailable. Please sign in again."));
    }

    // Seed accepted terms from D1 using the original acceptance time, if known.
    if let (Some(ver), Some(digest)) = (
        account.terms_version_accepted,
        account.terms_digest_accepted.as_ref(),
    ) {
        let _ = do_client::do_terms_accept(
            &st.env,
            &account.account_do_key,
            &TermsAcceptReq {
                terms_version: ver,
                terms_digest: digest.clone(),
                accepted_at: account.terms_accepted_at,
                self_attestation: None,
                sid: Some(sid.clone()),
            },
        )
        .await;
    }

    let claims = SessionV2Claims {
        v: SESSION_V2_VERSION,
        sub: account.user_id.clone(),
        do_key: account.account_do_key.clone(),
        sid: sid.clone(),
        iat: now,
        exp: expires_at,
    };
    let token = sign_session_v2(&claims, &st.session_v2_secret).map_err(|e| {
        worker::console_error!("sign_session_v2 failed: {e:?}");
        internal_err()
    })?;
    cookies.add(session::make_session_cookie(
        token,
        config::SESSION_TTL_SECS as i64,
    ));
    Ok(sid)
}

// ---------------------------------------------------------------------------
// D1 Account & Identity Operations (`users_v2` + `user_identities`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct UserV2Row {
    id: String,
    account_do_key: String,
    display_name: Option<String>,
    email: Option<String>,
    terms_version_accepted: Option<i64>,
    terms_digest_accepted: Option<String>,
    terms_accepted_at: Option<i64>,
    content_prefs_json: String,
    #[serde(default = "default_pref_version_i64")]
    pref_version: i64,
    plan: Option<String>,
    banned: i64,
}

fn default_pref_version_i64() -> i64 {
    1
}

impl From<UserV2Row> for ResolvedAccount {
    fn from(r: UserV2Row) -> Self {
        Self {
            user_id: r.id,
            account_do_key: r.account_do_key,
            display_name: r.display_name,
            email: r.email,
            terms_version_accepted: r
                .terms_version_accepted
                .and_then(|v| u32::try_from(v).ok()),
            terms_digest_accepted: r.terms_digest_accepted,
            terms_accepted_at: r.terms_accepted_at.and_then(|v| u64::try_from(v).ok()),
            content_prefs_json: r.content_prefs_json,
            pref_version: r.pref_version.max(1) as u64,
            plan: r.plan,
            banned: r.banned != 0,
        }
    }
}

pub async fn load_account_by_id(
    st: &AppState,
    user_id: &str,
) -> Result<Option<ResolvedAccount>, Response> {
    let db = st.env.d1(crate::D1_BINDING).map_err(|e| {
        worker::console_error!("d1 binding failed: {e:?}");
        internal_err()
    })?;
    let row = db
        .prepare(
            "SELECT id, account_do_key, display_name, email, terms_version_accepted, \
             terms_digest_accepted, terms_accepted_at, content_prefs_json, pref_version, plan, banned \
             FROM users_v2 WHERE id = ?1",
        )
        .bind(&[user_id.into()])
        .map_err(|e| {
            worker::console_error!("load_account bind failed: {e:?}");
            internal_err()
        })?
        .first::<UserV2Row>(None)
        .await
        .map_err(|e| {
            worker::console_error!("load_account query failed: {e:?}");
            internal_err()
        })?;
    Ok(row.map(ResolvedAccount::from))
}

pub(crate) const LOGIN_BINDING_SQL: &str =
    "SELECT 1 AS bound FROM user_identities i JOIN users_v2 u ON u.id=i.user_id
     WHERE u.account_do_key=?1 AND u.merged_into IS NULL AND i.purpose='login'
       AND i.provider_id || '|' || i.issuer || '|' || i.subject = ?2 AND i.binding_id=?3";

/// Resolve or create a `users_v2` account for a verified external login identity.
///
/// - Enforces `AgeVerificationPolicy` & provider enablement.
/// - Preserves legacy `account_do_key` for migrated wallet users.
/// - Refuses payment-only wallets (`purpose = 'payment'`) as login identities.
/// - NEVER auto-links accounts by email!
pub async fn resolve_or_create_login_account(
    st: &AppState,
    policy: &PublicSitePolicy,
    ident: &VerifiedExternalIdentity,
) -> Result<(ResolvedAccount, String), Response> {
    if let Err(msg) = check_login_provider_eligibility(
        policy,
        ident.provider_id,
        Some(ident.assurance_level),
    ) {
        return Err(api_err(StatusCode::FORBIDDEN, msg));
    }

    let db = st.env.d1(crate::D1_BINDING).map_err(|e| {
        worker::console_error!("d1 binding failed: {e:?}");
        internal_err()
    })?;
    let now = session::now_secs();

    #[derive(Deserialize)]
    struct IdentMatchRow {
        user_id: String,
        purpose: String,
        binding_id: String,
    }
    let existing = db
        .prepare(
            "SELECT user_id, purpose, binding_id FROM user_identities \
             WHERE provider_id = ?1 AND issuer = ?2 AND subject = ?3",
        )
        .bind(&[
            ident.provider_id.as_str().into(),
            ident.issuer.as_str().into(),
            ident.subject.as_str().into(),
        ])
        .map_err(|_| internal_err())?
        .first::<IdentMatchRow>(None)
        .await
        .map_err(|e| {
            worker::console_error!("identity lookup failed: {e:?}");
            internal_err()
        })?;

    match decide_login_identity_resolution(
        existing
            .as_ref()
            .map(|r| (r.user_id.as_str(), r.purpose.as_str())),
        None,
    ) {
        LoginResolutionAction::RejectPaymentOnlyWallet => {
            return Err(api_err(
                StatusCode::CONFLICT,
                "this wallet is linked as a payment wallet on another account — unlink it there first",
            ));
        }
        LoginResolutionAction::UseExistingAccount(user_id) => {
            let binding_id = existing.ok_or_else(internal_err)?.binding_id;
            if crate::merge::resume_for_login(st, &user_id).await? {
                // A fresh login resolves the identity at its post-merge owner and binding.
                return Err(api_err(StatusCode::CONFLICT, "Account merge completed. Please sign in again."));
            }
            let Some(account) = load_account_by_id(st, &user_id).await? else {
                return Err(internal_err());
            };
            if account.banned {
                return Err(api_err(StatusCode::FORBIDDEN, "account banned"));
            }
            // Refresh last_login and identity provenance/assurance columns.
            let _ = db
                .prepare("UPDATE users_v2 SET last_login = ?1 WHERE id = ?2")
                .bind(&[(now as f64).into(), user_id.as_str().into()])
                .map_err(|_| internal_err())?
                .run()
                .await;
            let _ = db
                .prepare(
                    "UPDATE user_identities SET \
                        label = COALESCE(?1, label), \
                        verified_email = COALESCE(?2, verified_email), \
                        assurance_level = ?3, \
                        assurance_method = COALESCE(?4, assurance_method), \
                        assurance_verified_at = COALESCE(?5, assurance_verified_at), \
                        assurance_expires_at = ?6 \
                     WHERE provider_id = ?7 AND issuer = ?8 AND subject = ?9 \
                       AND user_id = ?10 AND binding_id = ?11 AND purpose = 'login'",
                )
                .bind(&[
                    opt_str_js(ident.label.as_deref()),
                    opt_str_js(ident.verified_email.as_deref()),
                    assurance_to_str(ident.assurance_level).into(),
                    opt_str_js(ident.assurance_method.as_deref()),
                    opt_u64_js(ident.assurance_verified_at),
                    opt_u64_js(ident.assurance_expires_at),
                    ident.provider_id.as_str().into(),
                    ident.issuer.as_str().into(),
                    ident.subject.as_str().into(),
                    user_id.as_str().into(),
                    binding_id.as_str().into(),
                ])
                .map_err(|_| internal_err())?
                .run()
                .await;
            if session::is_valid_principal(&account.account_do_key)
                && let Ok(stmt) = db
                    .prepare("UPDATE users SET last_login = ?1 WHERE address = ?2")
                    .bind(&[(now as f64).into(), account.account_do_key.as_str().into()])
            {
                let _ = stmt.run().await;
            }
            return Ok((account, binding_id));
        }
        LoginResolutionAction::CreateNewAccount => {}
    }

    // Legacy coexistence check for Solana wallets still linked in legacy `users.solana_address`.
    if ident.provider_id == AuthProviderId::Siws {
        #[derive(Deserialize)]
        struct LegacyLinkRow {
            #[allow(dead_code)]
            address: String,
        }
        if let Ok(Some(_)) = db
            .prepare("SELECT address FROM users WHERE solana_address = ?1")
            .bind(&[ident.subject.as_str().into()])
            .map_err(|_| internal_err())?
            .first::<LegacyLinkRow>(None)
            .await
        {
            return Err(api_err(
                StatusCode::CONFLICT,
                "this wallet is linked as a payment wallet on another account — unlink it there first",
            ));
        }
    }

    // Check if a legacy `users` row exists for this wallet (not yet backfilled into `users_v2`)
    // so we NEVER split a legacy wallet from its existing `UserAccount` DO!
    let (user_id, account_do_key, plan, banned, created_at) = if matches!(
        ident.provider_id,
        AuthProviderId::Siwe | AuthProviderId::Siws
    ) {
        #[derive(Deserialize)]
        struct LegacyUser {
            address: String,
            created_at: i64,
            plan: Option<String>,
            banned: i64,
        }
        // Adopt a legacy `users` row ONLY if it has NEVER been migrated into `users_v2`!
        // Once migrated (`users_v2.id = address` or `account_do_key = address`), intentionally
        // unlinking that wallet removes its `user_identities` row and MUST NOT allow re-adoption (F2).
        let legacy = db
            .prepare(
                "SELECT u.address, u.created_at, u.plan, u.banned \
                 FROM users u \
                 WHERE u.address = ?1 \
                   AND NOT EXISTS ( \
                     SELECT 1 FROM users_v2 v \
                     WHERE v.id = u.address OR v.account_do_key = u.address \
                   )",
            )
            .bind(&[ident.subject.as_str().into()])
            .map_err(|_| internal_err())?
            .first::<LegacyUser>(None)
            .await
            .map_err(|_| internal_err())?;
        if let Some(lu) = legacy {
            if lu.banned != 0 {
                return Err(api_err(StatusCode::FORBIDDEN, "account banned"));
            }
            (
                lu.address.clone(),
                lu.address,
                lu.plan,
                false,
                lu.created_at.max(0) as u64,
            )
        } else {
            let new_id = uuid::Uuid::new_v4().to_string();
            let do_key = format!("usr:{new_id}");
            (new_id, do_key, None, false, now)
        }
    } else {
        // Brand-new non-wallet account: disjoint `usr:<uuid>` DO key, ZERO email auto-linking!
        let new_id = uuid::Uuid::new_v4().to_string();
        let do_key = format!("usr:{new_id}");
        (new_id, do_key, None, false, now)
    };

    // Atomically insert `users_v2` + `user_identities` inside a single D1 batch
    // transaction so a concurrent first-login UNIQUE conflict rolls back the
    // losing candidate `users_v2` row instead of leaving an orphan account.
    let binding_id = uuid::Uuid::new_v4().to_string();
    let insert_user_stmt = db
        .prepare(FIRST_LOGIN_INSERT_USER_SQL)
        .bind(&[
            user_id.as_str().into(),
            account_do_key.as_str().into(),
            opt_str_js(ident.label.as_deref()),
            opt_str_js(ident.verified_email.as_deref()),
            (created_at as f64).into(),
            (now as f64).into(),
            opt_str_js(plan.as_deref()),
            if banned { 1.0 } else { 0.0 }.into(),
        ])
        .map_err(|_| internal_err())?;

    let insert_ident_stmt = db
        .prepare(FIRST_LOGIN_INSERT_IDENTITY_SQL)
        .bind(&[
            ident.provider_id.as_str().into(),
            ident.issuer.as_str().into(),
            ident.subject.as_str().into(),
            user_id.as_str().into(),
            opt_str_js(ident.label.as_deref()),
            opt_str_js(ident.verified_email.as_deref()),
            assurance_to_str(ident.assurance_level).into(),
            opt_str_js(ident.assurance_method.as_deref()),
            opt_u64_js(ident.assurance_verified_at),
            opt_u64_js(ident.assurance_expires_at),
            (now as f64).into(),
            binding_id.as_str().into(),
        ])
        .map_err(|_| internal_err())?;

    let batch_err: Option<String> = match db.batch(vec![insert_user_stmt, insert_ident_stmt]).await
    {
        Ok(results) => results
            .into_iter()
            .find(|r| !r.success())
            .map(|r| r.error().unwrap_or_else(|| "batch statement failed".into())),
        Err(e) => Some(format!("{e:?}")),
    };

    if let Some(err_detail) = batch_err {
        // Concurrent first-time login race: the batch transaction rolled back the
        // losing candidate `users_v2` row; re-fetch the winning owner cleanly.
        let msg = err_detail.to_lowercase();
        if msg.contains("constraint") || msg.contains("unique") {
            let row = db
                .prepare(
                    "SELECT user_id, purpose, binding_id FROM user_identities \
                     WHERE provider_id = ?1 AND issuer = ?2 AND subject = ?3",
                )
                .bind(&[
                    ident.provider_id.as_str().into(),
                    ident.issuer.as_str().into(),
                    ident.subject.as_str().into(),
                ])
                .map_err(|_| internal_err())?
                .first::<IdentMatchRow>(None)
                .await
                .map_err(|_| internal_err())?;
            if let Some(r) = row {
                if r.purpose != "login" {
                    return Err(api_err(
                        StatusCode::CONFLICT,
                        "identity is linked as a payment wallet",
                    ));
                }
                if let Some(acct) = load_account_by_id(st, &r.user_id).await? {
                    if acct.banned {
                        return Err(api_err(StatusCode::FORBIDDEN, "account banned"));
                    }
                    return Ok((acct, r.binding_id));
                }
            }
        }
        worker::console_error!("atomic first-login insert failed: {err_detail}");
        return Err(internal_err());
    }

    Ok((ResolvedAccount {
        user_id,
        account_do_key,
        display_name: ident.label.clone(),
        email: ident.verified_email.clone(),
        terms_version_accepted: None,
        terms_digest_accepted: None,
        terms_accepted_at: None,
        content_prefs_json: "{}".to_string(),
        pref_version: 1,
        plan,
        banned,
    }, binding_id))
}

/// Verify caller has recently authenticated (`auth_time <= 600s`) before linking identities.
pub async fn require_recent_auth(
    st: &AppState,
    active: &ActiveSession,
) -> Result<(), Response> {
    let Some(sid) = active.sid.as_deref() else {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Please sign in again with a fresh session before linking a new identity.",
        ));
    };
    let info = do_client::do_session_info(&st.env, &active.do_key, sid)
        .await
        .map_err(|e| {
            worker::console_error!("session-info lookup failed: {e:?}");
            internal_err()
        })?;
    let Some(info) = info else {
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "session expired; sign in again",
        ));
    };
    if !info.active || !is_recent_auth(info.created_at, session::now_secs()) {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Recent authentication (within 10 minutes) is required to link a new identity. Sign in again and retry.",
        ));
    }
    Ok(())
}

/// Complete and acknowledge any pending unlink revocation in `pending_unlink_revocations`
/// before accepting a relink of `(user_id, provider_id, issuer, subject)`, and ALWAYS
/// re-verify the caller's live session context (`v2` sid OR legacy cookie) in `UserAccount` DO
/// BEFORE allowing the relink commit (preventing committing a relink under a session revoked
/// either by this replay or by a concurrent request that already completed the outbox row).
pub(crate) async fn complete_pending_unlink_revocation_for_identity(
    st: &AppState,
    db: &worker::D1Database,
    user_id: &str,
    do_key: &str,
    provider_id: &str,
    issuer: &str,
    subject: &str,
    caller_sid: Option<&str>,
) -> Result<(), Response> {
    if let Some(pending) =
        load_pending_unlink_revocation(db, user_id, provider_id, issuer, subject).await?
        && pending.is_pending()
    {
        let pending_op_id = pending.op_id.clone();
        let pending_req = pending.into_revoke_req();
        do_client::do_session_revoke_all(&st.env, do_key, &pending_req)
            .await
            .map_err(|e| {
                worker::console_error!("relink pending DO session revoke failed: {e:?}");
                api_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "completing prior session revocation before relinking failed; please retry",
                )
            })?;
        mark_pending_unlink_revocation_completed(
            db,
            user_id,
            provider_id,
            issuer,
            subject,
            &pending_op_id,
        )
        .await;
    }

    // Unconditionally re-verify live caller session context (covers BOTH revocable v2 `sid`
    // and legacy payment-wallet cookies whose invalidation cutoff was updated by an unlink).
    let ctx = do_client::do_session_context(&st.env, do_key, caller_sid)
        .await
        .map_err(|e| {
            worker::console_error!("relink live session-context check failed: {e:?}");
            api_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "account service unavailable; please retry",
            )
        })?;
    if !ctx.active || ctx.banned || ctx.suspended {
        return Err(api_err(StatusCode::FORBIDDEN, "account banned or suspended"));
    }
    if !ctx.sid_valid {
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "session revoked or expired; please sign in again",
        ));
    }
    Ok(())
}

/// Atomically link an additional identity (`purpose = 'login'` or `'payment'`) to `user_id`.
/// NEVER steals ownership from another account (UNIQUE PK conflict -> `409 Conflict`) and
/// refuses to commit while a pending unlink revocation exists for the same identity tuple.
pub async fn link_identity_atomic(
    st: &AppState,
    user_id: &str,
    ident: &VerifiedExternalIdentity,
    purpose: &str,
    caller_sid: Option<&str>,
) -> Result<String, Response> {
    if !matches!(purpose, "login" | "payment") {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid identity purpose"));
    }
    if purpose == "payment" && !ident.provider_id.is_payment_wallet() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "only Ethereum or Solana wallets may be linked as payment wallets",
        ));
    }

    let db = st.env.d1(crate::D1_BINDING).map_err(|_| internal_err())?;
    let now = session::now_secs();

    // If a prior unlink of this exact identity still has an unacknowledged DO session
    // revocation in `pending_unlink_revocations`, complete and acknowledge it in DO and
    // verify the caller's session is still active BEFORE inserting into `user_identities`.
    let account = load_account_by_id(st, user_id)
        .await?
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "account not found"))?;
    complete_pending_unlink_revocation_for_identity(
        st,
        &db,
        user_id,
        &account.account_do_key,
        ident.provider_id.as_str(),
        &ident.issuer,
        &ident.subject,
        caller_sid,
    )
    .await?;

    // Payment wallets NEVER store age assurance claims.
    let (assurance_str, assurance_method, verified_at, expires_at) = if purpose == "payment" {
        ("none", None, None, None)
    } else {
        (
            assurance_to_str(ident.assurance_level),
            ident.assurance_method.as_deref(),
            ident.assurance_verified_at,
            ident.assurance_expires_at,
        )
    };

    // Guard the INSERT atomically against a concurrent unlink creating a pending outbox row
    // between the pre-check above and this commit.
    let binding_id = uuid::Uuid::new_v4().to_string();
    let guarded_res = db
        .prepare(
            "INSERT INTO user_identities \
             (provider_id, issuer, subject, user_id, purpose, label, verified_email, \
              assurance_level, assurance_method, assurance_verified_at, assurance_expires_at, created_at, binding_id) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13 \
             WHERE NOT EXISTS ( \
               SELECT 1 FROM pending_unlink_revocations \
               WHERE user_id = ?4 AND provider_id = ?1 AND issuer = ?2 AND subject = ?3 \
                 AND completed_at IS NULL \
             )",
        )
        .bind(&[
            ident.provider_id.as_str().into(),
            ident.issuer.as_str().into(),
            ident.subject.as_str().into(),
            user_id.into(),
            purpose.into(),
            opt_str_js(ident.label.as_deref()),
            opt_str_js(ident.verified_email.as_deref()),
            assurance_str.into(),
            opt_str_js(assurance_method),
            opt_u64_js(verified_at),
            opt_u64_js(expires_at),
            (now as f64).into(),
            binding_id.as_str().into(),
        ])
        .map_err(|_| internal_err())?
        .run()
        .await;

    let res = match guarded_res {
        Ok(r) => {
            let inserted = r.meta().ok().flatten().and_then(|m| m.changes).unwrap_or(0);
            if inserted == 0 {
                return Err(api_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "a concurrent unlink revocation is pending for this identity; please retry",
                ));
            }
            Ok(r)
        }
        Err(e) if is_missing_pending_unlink_table_err(&format!("{e:?}")) => {
            // Rolling deploy pre-0008 fallback (no outbox table exists yet).
            db.prepare(
                "INSERT INTO user_identities \
                 (provider_id, issuer, subject, user_id, purpose, label, verified_email, \
                  assurance_level, assurance_method, assurance_verified_at, assurance_expires_at, created_at, binding_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )
            .bind(&[
                ident.provider_id.as_str().into(),
                ident.issuer.as_str().into(),
                ident.subject.as_str().into(),
                user_id.into(),
                purpose.into(),
                opt_str_js(ident.label.as_deref()),
                opt_str_js(ident.verified_email.as_deref()),
                assurance_str.into(),
                opt_str_js(assurance_method),
                opt_u64_js(verified_at),
                opt_u64_js(expires_at),
                (now as f64).into(),
                binding_id.as_str().into(),
            ])
            .map_err(|_| internal_err())?
            .run()
            .await
        }
        Err(e) => Err(e),
    };

    if let Err(e) = res {
        let msg = format!("{e:?}").to_lowercase();
        if msg.contains("constraint") || msg.contains("unique") {
            return Err(api_err(
                StatusCode::CONFLICT,
                "This wallet or identity is already registered to another account. Use \"Link or Merge Sign-in Method\" below to fuse both accounts into one.",
            ));
        }
        worker::console_error!("link_identity_atomic failed: {e:?}");
        return Err(internal_err());
    }
    Ok(binding_id)
}

/// List all identities linked to `user_id`.
pub async fn list_user_identities(
    st: &AppState,
    user_id: &str,
) -> Result<Vec<IdentityView>, Response> {
    #[derive(Deserialize)]
    struct Row {
        binding_id: String,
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
    let db = st.env.d1(crate::D1_BINDING).map_err(|_| internal_err())?;
    let rows = db
        .prepare(
            "SELECT binding_id, provider_id, issuer, subject, purpose, label, verified_email, \
             assurance_level, assurance_method, assurance_verified_at, assurance_expires_at, created_at \
             FROM user_identities WHERE user_id = ?1 ORDER BY created_at ASC",
        )
        .bind(&[user_id.into()])
        .map_err(|_| internal_err())?
        .all()
        .await
        .map_err(|e| {
            worker::console_error!("list_user_identities failed: {e:?}");
            internal_err()
        })?
        .results::<Row>()
        .map_err(|_| internal_err())?;

    Ok(rows
        .into_iter()
        .map(|r| IdentityView {
            binding_id: r.binding_id,
            provider_id: r.provider_id,
            issuer: r.issuer,
            subject: r.subject,
            purpose: r.purpose,
            label: r.label,
            verified_email: r.verified_email,
            assurance_level: assurance_from_str(&r.assurance_level),
            assurance_method: r.assurance_method,
            assurance_verified_at: r.assurance_verified_at.and_then(|v| u64::try_from(v).ok()),
            assurance_expires_at: r.assurance_expires_at.and_then(|v| u64::try_from(v).ok()),
            created_at: r.created_at.max(0) as u64,
        })
        .collect())
}

/// Select a remaining `purpose == "login"` identity eligible under the live `SitePolicy`
/// for session rotation after unlinking an identity (fixes H7/H8, F6).
///
/// Security invariant (F6): rotation NEVER promotes session assurance above the caller's
/// prior active session `(prev_assurance, prev_strict_age_ok)`. A caller who signed in
/// with a wallet (`None`, `false`) MUST re-authenticate with their OIDC identity rather
/// than receiving a promoted `Verified18` session by unlinking their wallet.
pub fn select_rotation_fallback<'a>(
    policy: &PublicSitePolicy,
    remaining_login: &'a [&IdentityView],
    now: u64,
    prev_assurance: AssuranceLevel,
    prev_strict_age_ok: bool,
) -> Option<(&'a IdentityView, AssuranceLevel, bool)> {
    let mut candidate: Option<(&'a IdentityView, AssuranceLevel, bool)> = None;
    for ident in remaining_login {
        let Some(pid) = provider_from_str(&ident.provider_id) else {
            continue;
        };
        let ident_strict_ok = pid.supports_strict_age_verification()
            && ident.assurance_level == AssuranceLevel::Verified18
            && ident.assurance_expires_at.is_none_or(|e| e > now);
        let ident_assurance = if ident_strict_ok {
            AssuranceLevel::Verified18
        } else if ident.assurance_level == AssuranceLevel::Verified18 {
            AssuranceLevel::None
        } else {
            ident.assurance_level
        };

        // Cap strictly at caller's previous active session's assurance & strictness (F6).
        let capped_strict = ident_strict_ok && prev_strict_age_ok;
        let mut capped_assurance =
            if assurance_rank(ident_assurance) > assurance_rank(prev_assurance) {
                prev_assurance
            } else {
                ident_assurance
            };
        if capped_assurance == AssuranceLevel::Verified18 && !capped_strict {
            capped_assurance = AssuranceLevel::None;
        }

        if check_login_provider_eligibility(policy, pid, Some(capped_assurance)).is_ok() {
            if capped_strict {
                return Some((ident, capped_assurance, true));
            }
            if candidate.is_none() {
                candidate = Some((ident, capped_assurance, false));
            }
        }
    }
    candidate
}

fn assurance_rank(level: AssuranceLevel) -> u8 {
    match level {
        AssuranceLevel::None => 0,
        AssuranceLevel::SelfAttestation => 1,
        AssuranceLevel::ProviderSelfReportedDob => 2,
        AssuranceLevel::Verified18 => 3,
    }
}

/// Rotate the caller's session after linking a `purpose == "login"` identity (fixes H8 / Cycle 2 B-5):
/// verifies live `session-info`, requires acknowledged DO revocation of the old `active.sid` (503 on
/// failure), issues a fresh `v2.` session preserving `auth_time` unless freshly verified 18+, and
/// never misbinds `Verified18`/`strict_age_ok` to a non-OIDC identity on transient DO errors.
pub async fn rotate_session_on_identity_link(
    st: &AppState,
    cookies: &Cookies,
    active: &ActiveSession,
    linked_ident: &VerifiedExternalIdentity,
    linked_binding: String,
) -> Result<(), Response> {
    let cur_info = if let Some(sid) = active.sid.as_deref() {
        let info = do_client::do_session_info(&st.env, &active.do_key, sid)
            .await
            .map_err(|e| {
                worker::console_error!("link session-info failed: {e:?}");
                api_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "account service unavailable; please retry",
                )
            })?;
        match info {
            Some(ci) if ci.active => Some(ci),
            _ => {
                cookies.add(session::clear_session_cookie());
                return Err(api_err(StatusCode::UNAUTHORIZED, "session revoked or expired"));
            }
        }
    } else {
        None
    };

    let Some(account) = load_account_by_id(st, &active.user_id).await? else {
        cookies.add(session::clear_session_cookie());
        return Err(api_err(StatusCode::UNAUTHORIZED, "account not found"));
    };

    if let Some(sid) = active.sid.as_deref() {
        do_client::do_session_revoke(&st.env, &active.do_key, sid)
            .await
            .map_err(|e| {
                worker::console_error!("link session-revoke failed: {e:?}");
                api_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "could not rotate session cleanly; please retry",
                )
            })?;
    }

    let now = session::now_secs();
    let linked_strict = linked_ident.is_strict_age_verified(now);
    let linked_key = linked_ident.identity_key();
    let (auth_method, identity_key, binding_id, assurance_level, strict_age_ok, preserved_auth_time) =
        if linked_strict {
            (
                linked_ident.provider_id.as_str().to_string(),
                linked_key,
                linked_binding,
                AssuranceLevel::Verified18,
                true,
                None,
            )
        } else if let Some(ci) = cur_info {
            let best_assurance = if assurance_rank(linked_ident.assurance_level)
                > assurance_rank(ci.assurance_level)
            {
                linked_ident.assurance_level
            } else {
                ci.assurance_level
            };
            (
                ci.auth_method,
                ci.identity_key,
                ci.binding_id,
                best_assurance,
                ci.strict_age_ok && best_assurance == AssuranceLevel::Verified18,
                Some(ci.created_at),
            )
        } else {
            // Legacy cutover cookie (`sid: None`) has no `strict_age_ok` OIDC provenance.
            (
                linked_ident.provider_id.as_str().to_string(),
                linked_key,
                linked_binding,
                linked_ident.assurance_level,
                false,
                None,
            )
        };

    issue_v2_session_with_auth_time(
        st,
        cookies,
        &account,
        &auth_method,
        &identity_key,
        &binding_id,
        assurance_level,
        strict_age_ok,
        preserved_auth_time,
    )
    .await?;
    Ok(())
}

/// Unlink an identity from `user_id`, atomically refusing to remove the last remaining
/// login identity (F14). Records a durable D1 `pending_unlink_revocations` outbox row
/// atomically with the `DELETE FROM user_identities` so retries remain exact even across
/// lost DO acknowledgements or nonzero `revoked_all_before` cutoffs (F10), and rotates the
/// caller's session ONLY onto a remaining login identity without ever promoting assurance (F6).
pub async fn unlink_identity(
    st: &AppState,
    cookies: &Cookies,
    active: &ActiveSession,
    provider_id: &str,
    issuer: &str,
    subject: &str,
) -> Result<bool, Response> {
    let identities = list_user_identities(st, &active.user_id).await?;
    let unlinked_key = format!("{provider_id}|{issuer}|{subject}");
    let db = st.env.d1(crate::D1_BINDING).map_err(|_| internal_err())?;

    let Some(target) = identities.iter().find(|i| {
        i.provider_id == provider_id && i.issuer == issuer && i.subject == subject
    }) else {
        // Retryable revocation path (F10):
        // 1) First check `pending_unlink_revocations` (written atomically with the D1 delete).
        //    - If pending (`completed_at IS NULL`): replay the EXACT stored DO revocation
        //      request via `op_id`, verify caller session liveness (propagating DO errors as
        //      `503` without clearing the cookie or acknowledging), and ONLY THEN mark the
        //      outbox row completed by exact `op_id`.
        //    - If already completed (`completed_at IS NOT NULL`): a prior unlink (or concurrent
        //      relink) already acknowledged DO revocation via `op_id`. NEVER fall through to
        //      the un-idempotent `op_id: None` pre-0008 fallback (which could revoke newly
        //      issued sessions after a relink!). Only clear the cookie if caller's own session
        //      was revoked by that completed unlink; otherwise return `404 Not Found`.
        if let Some(pending) =
            load_pending_unlink_revocation(&db, &active.user_id, provider_id, issuer, subject)
                .await?
        {
            if pending.is_pending() {
                let pending_op_id = pending.op_id.clone();
                let pending_req = pending.into_revoke_req();
                do_client::do_session_revoke_all(&st.env, &active.do_key, &pending_req)
                    .await
                    .map_err(|e| {
                        worker::console_error!(
                            "unlink pending-outbox DO session revoke failed: {e:?}"
                        );
                        api_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "could not revoke sessions for unlinked identity; please retry",
                        )
                    })?;
                let cleared = finalize_unlink_retry_caller_session(st, cookies, active).await?;
                mark_pending_unlink_revocation_completed(
                    &db,
                    &active.user_id,
                    provider_id,
                    issuer,
                    subject,
                    &pending_op_id,
                )
                .await;
                return Ok(cleared);
            }
            let cleared = finalize_unlink_retry_caller_session(st, cookies, active).await?;
            if cleared {
                return Ok(true);
            }
            return Err(api_err(StatusCode::NOT_FOUND, "linked identity not found"));
        }

        // 2) Historical pre-0008 fallback retry path when no outbox row exists:
        //    - Never invalidate legacy cookies if `active.do_key` is still linked or if
        //      `(provider_id, issuer)` does not match the configured or historical legacy
        //      wallet format.
        //    - Never revoke `strict_only` / caller's `active.sid` for an unknown unrecorded OIDC
        //      subject; only revoke active v2 sessions actually bound to `unlinked_key`.
        let fallback_invalidate_legacy = can_fallback_invalidate_legacy(
            provider_id,
            issuer,
            subject,
            &active.do_key,
            st.chain_id,
            &identities,
        );
        let rev = do_client::do_session_revoke_all(
            &st.env,
            &active.do_key,
            &SessionRevokeAllReq {
                identity_key: Some(unlinked_key.clone()),
                strict_only: false,
                revoke_sid: None,
                invalidate_legacy: fallback_invalidate_legacy,
                actor: None,
                op_id: None,
            },
        )
        .await
        .map_err(|e| {
            worker::console_error!("unlink retry DO session revoke failed: {e:?}");
            api_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not revoke sessions for unlinked identity; please retry",
            )
        })?;
        if unlink_retry_had_effect(
            false,
            rev.revoked,
            fallback_invalidate_legacy && rev.legacy_invalidated,
        ) {
            return finalize_unlink_retry_caller_session(st, cookies, active).await;
        }
        return Err(api_err(StatusCode::NOT_FOUND, "linked identity not found"));
    };

    if target.purpose == "login" {
        let login_count = identities.iter().filter(|i| i.purpose == "login").count();
        if login_count <= 1 {
            return Err(api_err(
                StatusCode::CONFLICT,
                "cannot unlink your only sign-in method",
            ));
        }
    }

    // Fetch current session metadata BEFORE deleting/revoking so we know whether caller's
    // own session is affected and its exact pre-rotation assurance cap (F6).
    let cur_info = if let Some(sid) = active.sid.as_deref() {
        do_client::do_session_info(&st.env, &active.do_key, sid)
            .await
            .map_err(|e| {
                worker::console_error!("unlink session-info failed: {e:?}");
                api_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "account service unavailable; please retry",
                )
            })?
    } else {
        None
    };

    let needs_rotation = unlink_requires_strict_revocation(
        target.assurance_level,
        &unlinked_key,
        cur_info.as_ref().map(|i| i.identity_key.as_str()),
    );
    let revoke_identity_key = (target.purpose == "login").then(|| unlinked_key.clone());
    let revoke_strict = needs_rotation && target.assurance_level == AssuranceLevel::Verified18;
    let revoke_caller_sid = if needs_rotation {
        active.sid.clone()
    } else {
        None
    };
    let invalidate_legacy = target.purpose == "login" && subject == active.do_key;
    let needs_do_revoke = revoke_identity_key.is_some()
        || revoke_strict
        || revoke_caller_sid.is_some()
        || invalidate_legacy;

    // Atomic guarded DELETE (F14) + durable outbox record (F10): concurrent unlinks can NEVER
    // delete the final login identity, and `pending_unlink_revocations` is inserted IF AND ONLY
    // IF the guarded row exists and passes the >1-login check in the same SQLite transaction.
    // If `0008_pending_unlink_revocations.sql` is not yet applied, fail closed with `503` BEFORE
    // deleting a known identity so partial unrecorded revocations can never occur.
    let now_ts = session::now_secs() as i64;
    let revoke_op_id = needs_do_revoke.then(|| uuid::Uuid::new_v4().to_string());
    let deleted_rows = if let Some(op_id) = revoke_op_id.as_deref() {
        let stmt_pending = db
            .prepare(
                "INSERT OR REPLACE INTO pending_unlink_revocations \
                 (user_id, provider_id, issuer, subject, op_id, identity_key, strict_only, revoke_sid, invalidate_legacy, created_at, completed_at) \
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL \
                 FROM user_identities \
                 WHERE user_id = ?1 AND provider_id = ?2 AND issuer = ?3 AND subject = ?4 \
                   AND ( \
                     purpose != 'login' \
                     OR (SELECT COUNT(*) FROM user_identities WHERE user_id = ?1 AND purpose = 'login') > 1 \
                   )",
            )
            .bind(&[
                active.user_id.as_str().into(),
                provider_id.into(),
                issuer.into(),
                subject.into(),
                op_id.into(),
                opt_str_js(revoke_identity_key.as_deref()),
                (if revoke_strict { 1.0 } else { 0.0 }).into(),
                opt_str_js(revoke_caller_sid.as_deref()),
                (if invalidate_legacy { 1.0 } else { 0.0 }).into(),
                (now_ts as f64).into(),
            ])
            .map_err(|_| internal_err())?;
        let stmt_delete = db
            .prepare(
                "DELETE FROM user_identities \
                 WHERE user_id = ?1 AND provider_id = ?2 AND issuer = ?3 AND subject = ?4 \
                   AND ( \
                     purpose != 'login' \
                     OR (SELECT COUNT(*) FROM user_identities WHERE user_id = ?1 AND purpose = 'login') > 1 \
                   )",
            )
            .bind(&[
                active.user_id.as_str().into(),
                provider_id.into(),
                issuer.into(),
                subject.into(),
            ])
            .map_err(|_| internal_err())?;
        match db.batch(vec![stmt_pending, stmt_delete]).await {
            Ok(results) => results
                .get(1)
                .and_then(|r| r.meta().ok().flatten())
                .and_then(|m| m.changes)
                .unwrap_or(0),
            Err(e) if is_missing_pending_unlink_table_err(&format!("{e:?}")) => {
                worker::console_error!(
                    "unlink_identity blocked: migration 0008 (pending_unlink_revocations) not applied"
                );
                return Err(api_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "identity unlinking is temporarily unavailable pending database migration; please retry shortly",
                ));
            }
            Err(e) => {
                worker::console_error!("unlink_identity batch delete failed: {e:?}");
                return Err(internal_err());
            }
        }
    } else {
        // Payment-only delete path: MUST assert `purpose = 'payment'` atomically so a
        // concurrent wallet promotion (`payment` -> `login`) can NEVER delete a login
        // identity without recording its durable revocation outbox row.
        let del_res = db
            .prepare(
                "DELETE FROM user_identities \
                 WHERE user_id = ?1 AND provider_id = ?2 AND issuer = ?3 AND subject = ?4 \
                   AND purpose = 'payment'",
            )
            .bind(&[
                active.user_id.as_str().into(),
                provider_id.into(),
                issuer.into(),
                subject.into(),
            ])
            .map_err(|_| internal_err())?
            .run()
            .await
            .map_err(|e| {
                worker::console_error!("unlink_identity delete failed: {e:?}");
                internal_err()
            })?;
        del_res
            .meta()
            .ok()
            .flatten()
            .and_then(|m| m.changes)
            .unwrap_or(0)
    };
    if deleted_rows == 0 {
        if target.purpose == "login" {
            return Err(api_err(
                StatusCode::CONFLICT,
                "cannot unlink your only sign-in method",
            ));
        }
        return Err(api_err(StatusCode::NOT_FOUND, "linked identity not found"));
    }

    // Keep legacy `users.solana_address` column clean if unlinking a payment Solana wallet.
    if provider_id == "siws"
        && target.purpose == "payment"
        && let Ok(stmt) = db
            .prepare(
                "UPDATE users SET solana_address = NULL WHERE address = ?1 AND solana_address = ?2",
            )
            .bind(&[active.user_id.as_str().into(), subject.into()])
    {
        let _ = stmt.run().await;
    }

    // Perform ALL required DO session revocations (bound identity, strict 18+, caller's
    // active sid on rotation, and legacy cutover cookies when unlinking the legacy wallet)
    // in ONE atomic, idempotent (`op_id`-receipted) DO RPC (Cycle 2 B-2 / F10).
    if let Some(op_id) = revoke_op_id {
        do_client::do_session_revoke_all(
            &st.env,
            &active.do_key,
            &SessionRevokeAllReq {
                identity_key: revoke_identity_key,
                strict_only: revoke_strict,
                revoke_sid: revoke_caller_sid,
                invalidate_legacy,
                actor: None,
                op_id: Some(op_id.clone()),
            },
        )
        .await
        .map_err(|e| {
            worker::console_error!("unlink DO atomic revoke failed: {e:?}");
            api_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "identity removed, but session revocation failed; retry the unlink to complete revocation",
            )
        })?;
        mark_pending_unlink_revocation_completed(
            &db,
            &active.user_id,
            provider_id,
            issuer,
            subject,
            &op_id,
        )
        .await;
    }

    if needs_rotation {
        // Rotate the caller's session ONLY onto a remaining login identity permitted by live
        // SitePolicyDO, strictly capped at caller's previous session assurance (F6), and
        // preserving original `auth_time` so unlinking never refreshes recent-auth (Cycle 2 B-2)!
        let now = session::now_secs();
        let remaining_login: Vec<&IdentityView> = identities
            .iter()
            .filter(|i| {
                i.purpose == "login"
                    && !(i.provider_id == provider_id
                        && i.issuer == issuer
                        && i.subject == subject)
            })
            .collect();

        let (prev_assurance, prev_strict) = match cur_info.as_ref() {
            Some(ci) => (ci.assurance_level, ci.strict_age_ok),
            None => (active.ctx.assurance_level, active.ctx.strict_age_ok),
        };
        let preserved_auth_time = cur_info.as_ref().map(|ci| ci.created_at);

        let live_policy = crate::policy_do::load_site_policy(&st.env)
            .await
            .ok()
            .map(|e| e.policy);

        if let Some(policy) = live_policy.as_ref()
            && let Some(account) = load_account_by_id(st, &active.user_id).await?
            && let Some((fallback, eff_assurance, fallback_strict)) = select_rotation_fallback(
                policy,
                &remaining_login,
                now,
                prev_assurance,
                prev_strict,
            )
        {
            let fallback_key = format!(
                "{}|{}|{}",
                fallback.provider_id, fallback.issuer, fallback.subject
            );
            if issue_v2_session_with_auth_time(
                st,
                cookies,
                &account,
                &fallback.provider_id,
                &fallback_key,
                &fallback.binding_id,
                eff_assurance,
                fallback_strict,
                preserved_auth_time,
            )
            .await
            .is_err()
            {
                cookies.add(session::clear_session_cookie());
            }
        } else {
            cookies.add(session::clear_session_cookie());
        }
        return Ok(true);
    }

    Ok(false)
}

/// Find the user's linked Ethereum wallet address (login OR payment purpose) for ETH/ERC-20 top-ups.
/// For migrated `users_v2` accounts, `user_identities` is authoritative so unlinked legacy wallets
/// can NEVER steal another user's deposits (Cycle 2 B-1).
pub async fn linked_eth_wallet(st: &AppState, user_id: &str) -> worker::Result<Option<String>> {
    #[derive(Deserialize)]
    struct Row {
        subject: String,
    }
    #[derive(Deserialize)]
    struct ExistsRow {
        #[allow(dead_code)]
        found: i64,
    }
    let db = st.env.d1(crate::D1_BINDING)?;
    let row = db
        .prepare(
            "SELECT subject FROM user_identities \
             WHERE user_id = ?1 AND provider_id = 'siwe' \
             ORDER BY CASE WHEN purpose = 'payment' THEN 0 ELSE 1 END, created_at DESC LIMIT 1",
        )
        .bind(&[user_id.into()])?
        .first::<Row>(None)
        .await?;
    if let Some(r) = row {
        return Ok(Some(r.subject));
    }
    // Migrated `users_v2` accounts must have an active `user_identities` row.
    let in_v2 = db
        .prepare("SELECT 1 AS found FROM users_v2 WHERE id = ?1 LIMIT 1")
        .bind(&[user_id.into()])?
        .first::<ExistsRow>(None)
        .await?
        .is_some();
    if in_v2 {
        return Ok(None);
    }
    if session::is_eth_address(user_id) {
        let claimed = db
            .prepare("SELECT 1 AS found FROM user_identities WHERE provider_id = 'siwe' AND subject = ?1 LIMIT 1")
            .bind(&[user_id.into()])?
            .first::<ExistsRow>(None)
            .await?
            .is_some();
        if !claimed {
            return Ok(Some(user_id.to_string()));
        }
    }
    Ok(None)
}

/// Find the user's linked Solana wallet address (login OR payment purpose) for SOL/SPL top-ups.
/// For migrated `users_v2` accounts, `user_identities` is authoritative so unlinked legacy wallets
/// can NEVER steal another user's deposits (Cycle 2 B-1).
pub async fn linked_solana_wallet(st: &AppState, user_id: &str) -> worker::Result<Option<String>> {
    #[derive(Deserialize)]
    struct Row {
        subject: String,
    }
    #[derive(Deserialize)]
    struct ExistsRow {
        #[allow(dead_code)]
        found: i64,
    }
    let db = st.env.d1(crate::D1_BINDING)?;
    let row = db
        .prepare(
            "SELECT subject FROM user_identities \
             WHERE user_id = ?1 AND provider_id = 'siws' \
             ORDER BY CASE WHEN purpose = 'payment' THEN 0 ELSE 1 END, created_at DESC LIMIT 1",
        )
        .bind(&[user_id.into()])?
        .first::<Row>(None)
        .await?;
    if let Some(r) = row {
        return Ok(Some(r.subject));
    }
    // Migrated `users_v2` accounts must have an active `user_identities` row.
    let in_v2 = db
        .prepare("SELECT 1 AS found FROM users_v2 WHERE id = ?1 LIMIT 1")
        .bind(&[user_id.into()])?
        .first::<ExistsRow>(None)
        .await?
        .is_some();
    if in_v2 {
        return Ok(None);
    }
    let legacy_candidate = if session::is_sol_principal(user_id) {
        Some(user_id.to_string())
    } else {
        crate::solana_link::linked_address(&st.env, user_id).await?
    };
    if let Some(addr) = legacy_candidate {
        let claimed = db
            .prepare("SELECT 1 AS found FROM user_identities WHERE provider_id = 'siws' AND subject = ?1 LIMIT 1")
            .bind(&[addr.as_str().into()])?
            .first::<ExistsRow>(None)
            .await?
            .is_some();
        if !claimed {
            return Ok(Some(addr));
        }
    }
    Ok(None)
}

fn opt_str_js(v: Option<&str>) -> JsValue {
    match v {
        Some(s) => s.into(),
        None => JsValue::NULL,
    }
}

fn opt_u64_js(v: Option<u64>) -> JsValue {
    match v {
        Some(n) => (n as f64).into(),
        None => JsValue::NULL,
    }
}

#[derive(Debug, Clone, Deserialize)]
struct PendingUnlinkRevocationRow {
    op_id: String,
    identity_key: Option<String>,
    strict_only: i64,
    revoke_sid: Option<String>,
    invalidate_legacy: i64,
    #[serde(default)]
    completed_at: Option<i64>,
}

impl PendingUnlinkRevocationRow {
    fn is_pending(&self) -> bool {
        self.completed_at.is_none()
    }

    fn into_revoke_req(self) -> SessionRevokeAllReq {
        SessionRevokeAllReq {
            identity_key: self.identity_key,
            strict_only: self.strict_only != 0,
            revoke_sid: self.revoke_sid,
            invalidate_legacy: self.invalidate_legacy != 0,
            actor: None,
            op_id: Some(self.op_id),
        }
    }
}

fn is_missing_pending_unlink_table_err(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("no such table") && lower.contains("pending_unlink_revocations")
}

async fn load_pending_unlink_revocation(
    db: &worker::D1Database,
    user_id: &str,
    provider_id: &str,
    issuer: &str,
    subject: &str,
) -> Result<Option<PendingUnlinkRevocationRow>, Response> {
    let res = db
        .prepare(
            "SELECT op_id, identity_key, strict_only, revoke_sid, invalidate_legacy, completed_at \
             FROM pending_unlink_revocations \
             WHERE user_id = ?1 AND provider_id = ?2 AND issuer = ?3 AND subject = ?4 \
             LIMIT 1",
        )
        .bind(&[
            user_id.into(),
            provider_id.into(),
            issuer.into(),
            subject.into(),
        ])
        .map_err(|_| internal_err())?
        .first::<PendingUnlinkRevocationRow>(None)
        .await;
    match res {
        Ok(row) => Ok(row),
        Err(e) if is_missing_pending_unlink_table_err(&format!("{e:?}")) => Ok(None),
        Err(e) => {
            worker::console_error!("load_pending_unlink_revocation failed: {e:?}");
            Err(internal_err())
        }
    }
}

async fn mark_pending_unlink_revocation_completed(
    db: &worker::D1Database,
    user_id: &str,
    provider_id: &str,
    issuer: &str,
    subject: &str,
    op_id: &str,
) {
    let now = session::now_secs() as f64;
    if let Ok(stmt) = db
        .prepare(
            "UPDATE pending_unlink_revocations \
             SET completed_at = ?6 \
             WHERE user_id = ?1 AND provider_id = ?2 AND issuer = ?3 AND subject = ?4 \
               AND op_id = ?5 AND completed_at IS NULL",
        )
        .bind(&[
            user_id.into(),
            provider_id.into(),
            issuer.into(),
            subject.into(),
            op_id.into(),
            now.into(),
        ])
        && let Err(e) = stmt.run().await
    {
        let msg = format!("{e:?}");
        if !is_missing_pending_unlink_table_err(&msg) {
            worker::console_warn!("mark_pending_unlink_revocation_completed failed: {msg}");
        }
    }
}

async fn finalize_unlink_retry_caller_session(
    st: &AppState,
    cookies: &Cookies,
    active: &ActiveSession,
) -> Result<bool, Response> {
    // Note: `identity_unlink` enforces `require_recent_auth` before calling `unlink_identity`,
    // which rejects `sid == None` with `403`, so callers here always have a revocable v2 `sid`.
    // Propagate transient DO errors as `503` instead of clearing an unaffected caller's cookie.
    if let Some(sid) = active.sid.as_deref() {
        let info = do_client::do_session_info(&st.env, &active.do_key, sid)
            .await
            .map_err(|e| {
                worker::console_error!("unlink retry caller session-info failed: {e:?}");
                api_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "could not verify caller session status after unlink; please retry",
                )
            })?;
        if info.is_none_or(|info| !info.active) {
            cookies.add(session::clear_session_cookie());
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `(provider_id, issuer)` matches the canonical legacy wallet provider for `do_key`.
/// Legacy wallet accounts have `do_key` equal to their EVM (`0x...`) or Solana base58 address
/// (never `usr:...`). EVM wallets accept both the historical backfill issuer (`eip155:1`) and
/// the deployment's configured `eip155:{chain_id}` issuer.
fn is_legacy_wallet_provider_for_do_key(
    provider_id: &str,
    issuer: &str,
    do_key: &str,
    chain_id: u64,
) -> bool {
    if do_key.is_empty() || do_key.starts_with("usr:") {
        return false;
    }
    if do_key.starts_with("0x") {
        provider_id == "siwe"
            && (issuer == "eip155:1" || issuer == format!("eip155:{chain_id}"))
    } else {
        provider_id == "siws" && issuer == "solana:mainnet"
    }
}

/// Pre-0008 fallback guard: only allow `invalidate_legacy = true` on a retry without a pending
/// outbox row when `subject == do_key`, `(provider_id, issuer)` matches the configured or
/// historical legacy wallet provider, AND no row with `subject == do_key` remains linked.
fn can_fallback_invalidate_legacy(
    provider_id: &str,
    issuer: &str,
    subject: &str,
    do_key: &str,
    chain_id: u64,
    identities: &[IdentityView],
) -> bool {
    subject == do_key
        && is_legacy_wallet_provider_for_do_key(provider_id, issuer, do_key, chain_id)
        && !identities.iter().any(|i| i.subject == do_key)
}

/// Retryable unlink revocation succeeds if a durable pending outbox row existed (covering lost
/// DO acks, nonzero `revoked_all_before`, and older DO responses), OR (in the pre-0008 fallback)
/// at least one active v2 session was revoked or legacy cutover cookies were newly invalidated.
fn unlink_retry_had_effect(
    had_pending_outbox: bool,
    revoked: u64,
    legacy_invalidated: bool,
) -> bool {
    had_pending_outbox || revoked > 0 || legacy_invalidated
}

#[cfg(test)]
mod tests {
    use super::*;
    use site_access::AuthProviderPublicConfig;

    fn policy_with_all_enabled(age_policy: AgeVerificationPolicy) -> PublicSitePolicy {
        PublicSitePolicy {
            age_policy,
            enabled_providers: AuthProviderId::ALL
                .into_iter()
                .map(|id| AuthProviderPublicConfig {
                    id,
                    enabled: true,
                    display_name: None,
                    issuer: Some("https://id.example.com".into()),
                    public_client_id: Some("cid".into()),
                    soft_birthday_check: false,
                })
                .collect(),
            ..PublicSitePolicy::default()
        }
    }

    #[test]
    fn strict_18_rejects_google_github_x_discord_email_telegram_siwe_siws() {
        let policy = policy_with_all_enabled(AgeVerificationPolicy::StrictProviderVerified18);

        for provider in AuthProviderId::ALL {
            if provider == AuthProviderId::OidcAgeAssurance {
                // OidcAgeAssurance allowed only when verified 18+
                assert!(
                    check_login_provider_eligibility(
                        &policy,
                        provider,
                        Some(AssuranceLevel::Verified18)
                    )
                    .is_ok()
                );
                // OidcAgeAssurance without Verified18 claim MUST be rejected
                assert!(
                    check_login_provider_eligibility(&policy, provider, Some(AssuranceLevel::None))
                        .is_err()
                );
                assert!(
                    check_login_provider_eligibility(
                        &policy,
                        provider,
                        Some(AssuranceLevel::SelfAttestation)
                    )
                    .is_err()
                );
            } else {
                // Google (even with DOB), GitHub, X, Discord, Email, Telegram, SIWE, SIWS MUST fail!
                assert!(
                    check_login_provider_eligibility(&policy, provider, None).is_err(),
                    "{provider:?} must be rejected under StrictProviderVerified18"
                );
                assert!(
                    check_login_provider_eligibility(
                        &policy,
                        provider,
                        Some(AssuranceLevel::ProviderSelfReportedDob)
                    )
                    .is_err(),
                    "{provider:?} with ProviderSelfReportedDob must be rejected under StrictProviderVerified18"
                );
            }
        }
    }

    #[test]
    fn zero_email_auto_linking_and_payment_wallet_rejection() {
        // Even when another account owns the exact same verified email, a new provider
        // identity MUST create a distinct new account (NEVER auto-link!).
        assert_eq!(
            decide_login_identity_resolution(None, Some("existing-user-with-same-email")),
            LoginResolutionAction::CreateNewAccount
        );

        // Payment-only wallet (`purpose = 'payment'`) MUST NEVER confer login privilege!
        assert_eq!(
            decide_login_identity_resolution(Some(("user-1", "payment")), None),
            LoginResolutionAction::RejectPaymentOnlyWallet
        );

        // Exact `(provider_id, issuer, subject)` with `purpose = 'login'` logs into that user.
        assert_eq!(
            decide_login_identity_resolution(Some(("user-1", "login")), None),
            LoginResolutionAction::UseExistingAccount("user-1".to_string())
        );
    }

    #[test]
    fn unlink_verified_identity_triggers_strict_revocation() {
        assert!(unlink_requires_strict_revocation(
            AssuranceLevel::Verified18,
            "oidc_age_assurance|https://id.example.com|sub1",
            Some("google|https://accounts.google.com|g1")
        ));
        assert!(unlink_requires_strict_revocation(
            AssuranceLevel::None,
            "github|https://github.com|42",
            Some("github|https://github.com|42")
        ));
        assert!(!unlink_requires_strict_revocation(
            AssuranceLevel::None,
            "siws|solana:mainnet|7Np...",
            Some("google|https://accounts.google.com|g1")
        ));
    }

    #[test]
    fn reauth_window_enforces_600s_limit() {
        assert!(is_recent_auth(1000, 1000));
        assert!(is_recent_auth(1000, 1600));
        assert!(!is_recent_auth(1000, 1601));
    }

    #[test]
    fn unlink_rotation_enforces_live_policy_and_strict_18() {
        let github = IdentityView {
                binding_id: String::new(),
            provider_id: "github".into(),
            issuer: "https://github.com".into(),
            subject: "gh-1".into(),
            purpose: "login".into(),
            label: None,
            verified_email: None,
            assurance_level: AssuranceLevel::None,
            assurance_method: None,
            assurance_verified_at: None,
            assurance_expires_at: None,
            created_at: 100,
        };
        let oidc_valid = IdentityView {
                binding_id: String::new(),
            provider_id: "oidc_age_assurance".into(),
            issuer: "https://age.example.com".into(),
            subject: "age-2".into(),
            purpose: "login".into(),
            label: None,
            verified_email: None,
            assurance_level: AssuranceLevel::Verified18,
            assurance_method: Some("age_over_18".into()),
            assurance_verified_at: Some(900),
            assurance_expires_at: Some(2000),
            created_at: 200,
        };
        let oidc_expired = IdentityView {
                binding_id: String::new(),
            assurance_expires_at: Some(999),
            ..oidc_valid.clone()
        };

        let strict_policy = PublicSitePolicy {
            age_policy: AgeVerificationPolicy::StrictProviderVerified18,
            enabled_providers: vec![
                AuthProviderPublicConfig {
                    id: AuthProviderId::GitHub,
                    enabled: true,
                    display_name: None,
                    issuer: None,
                    public_client_id: Some("gh".into()),
                    soft_birthday_check: false,
                },
                AuthProviderPublicConfig {
                    id: AuthProviderId::OidcAgeAssurance,
                    enabled: true,
                    display_name: None,
                    issuer: Some("https://age.example.com".into()),
                    public_client_id: Some("oidc".into()),
                    soft_birthday_check: false,
                },
            ],
            ..Default::default()
        };

        // Under Strict 18+, GitHub-only remaining identity MUST NOT receive a rotated session.
        assert!(
            select_rotation_fallback(
                &strict_policy,
                &[&github],
                1000,
                AssuranceLevel::Verified18,
                true
            )
            .is_none()
        );
        // Expired Verified18 OIDC MUST also be rejected under Strict 18+.
        assert!(
            select_rotation_fallback(
                &strict_policy,
                &[&oidc_expired],
                1000,
                AssuranceLevel::Verified18,
                true
            )
            .is_none()
        );
        // Already-verified session with another unexpired Verified18 OIDC keeps Verified18.
        let both = [&github, &oidc_valid];
        let picked = select_rotation_fallback(
            &strict_policy,
            &both,
            1000,
            AssuranceLevel::Verified18,
            true,
        );
        assert!(matches!(picked, Some((_, AssuranceLevel::Verified18, true))));

        // F6: Unlinking a wallet/unverified session (`None, false`) MUST NEVER promote to
        // Verified18 even when a verified OIDC identity is linked! Under Strict 18+, returns None
        // (clearing session cookie to force fresh OIDC login); under SelfAttestation, caps at None/false!
        assert!(
            select_rotation_fallback(&strict_policy, &both, 1000, AssuranceLevel::None, false)
                .is_none(),
            "wallet session must NOT be promoted to Verified18 under Strict 18+"
        );
        let mut self_attest_policy = strict_policy.clone();
        self_attest_policy.age_policy = AgeVerificationPolicy::SelfAttestation;
        let oidc_only = [&oidc_valid];
        let capped = select_rotation_fallback(
            &self_attest_policy,
            &oidc_only,
            1000,
            AssuranceLevel::None,
            false,
        );
        assert!(
            matches!(capped, Some((_, AssuranceLevel::None, false))),
            "unverified session rotated onto OIDC must be capped at (None, false), got {capped:?}"
        );

        // Under Off mode, a disabled provider MUST NOT be rotated onto.
        let disabled_policy = PublicSitePolicy {
            age_policy: AgeVerificationPolicy::Off,
            enabled_providers: vec![],
            ..Default::default()
        };
        assert!(
            select_rotation_fallback(
                &disabled_policy,
                &[&github],
                1000,
                AssuranceLevel::None,
                false
            )
            .is_none()
        );
    }

    #[test]
    fn revocable_v2_session_guard_rejects_legacy_jwt_and_accepts_v2() {
        let v2_secret = b"v2-session-secret-test-key";
        let legacy_secret = b"legacy-jwt-secret-test-key";
        let now = 1_750_000_000u64;

        let legacy_tok = session::sign_legacy_session(
            &session::LegacySessionClaims {
                sub: "0x1111111111111111111111111111111111111111".into(),
                iat: now,
                exp: now + 3600,
            },
            legacy_secret,
        )
        .expect("sign legacy");
        // Accepting legacy (`Some(legacy_secret)`) verifies the legacy cookie with `sid == None`,
        // whereas v2-only verification (`None`) MUST reject it fail-closed.
        let as_any =
            session::verify_session_any(&legacy_tok, v2_secret, Some(legacy_secret), now)
                .expect("legacy accepted when allowed");
        assert!(as_any.sid().is_none());
        assert!(session::verify_session_any(&legacy_tok, v2_secret, None, now).is_err());

        // `ensure_revocable_v2_session` rejects missing or blank `sid` and accepts valid v2 `sid`.
        let legacy_active = ActiveSession {
            user_id: "u1".into(),
            do_key: "0x1111111111111111111111111111111111111111".into(),
            sid: None,
            ctx: site_access::SessionContext::default(),
        };
        assert!(ensure_revocable_v2_session(legacy_active).is_err());

        let blank_sid_active = ActiveSession {
            user_id: "u1".into(),
            do_key: "usr:u1".into(),
            sid: Some("   ".into()),
            ctx: site_access::SessionContext::default(),
        };
        assert!(ensure_revocable_v2_session(blank_sid_active).is_err());

        let v2_tok = session::sign_session_v2(
            &session::SessionV2Claims {
                v: session::SESSION_V2_VERSION,
                sub: "u1".into(),
                do_key: "usr:550e8400-e29b-41d4-a716-446655440000".into(),
                sid: "sid_revocable_1".into(),
                iat: now,
                exp: now + 3600,
            },
            v2_secret,
        )
        .expect("sign v2");
        let verified_v2 =
            session::verify_session_any(&v2_tok, v2_secret, None, now).expect("v2 accepted");
        assert_eq!(verified_v2.sid(), Some("sid_revocable_1"));
        let v2_active = ActiveSession {
            user_id: verified_v2.user_id().to_string(),
            do_key: verified_v2.do_key().to_string(),
            sid: verified_v2.sid().map(str::to_string),
            ctx: site_access::SessionContext::default(),
        };
        assert!(ensure_revocable_v2_session(v2_active).is_ok());
    }

    #[test]
    fn unlink_retry_outbox_and_fallback_prevent_false_success_and_false_404() {
        let legacy_evm = "0x1111111111111111111111111111111111111111";
        let legacy_sol = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T";
        let still_linked_identities = vec![
            IdentityView {
                binding_id: String::new(),
                provider_id: "siwe".into(),
                issuer: "eip155:1".into(),
                subject: legacy_evm.into(),
                purpose: "login".into(),
                label: Some("Ethereum wallet".into()),
                verified_email: None,
                assurance_level: AssuranceLevel::None,
                assurance_method: None,
                assurance_verified_at: None,
                assurance_expires_at: None,
                created_at: 1_700_000_000,
            },
            IdentityView {
                binding_id: String::new(),
                provider_id: "google".into(),
                issuer: "https://accounts.google.com".into(),
                subject: "sub-123".into(),
                purpose: "login".into(),
                label: Some("Google".into()),
                verified_email: Some("a@example.com".into()),
                assurance_level: AssuranceLevel::None,
                assurance_method: None,
                assurance_verified_at: None,
                assurance_expires_at: None,
                created_at: 1_700_000_100,
            },
        ];

        // 1. Bogus provider/issuer with `subject == active.do_key` while wallet is STILL linked
        //    MUST NOT trigger `invalidate_legacy` (prevents false 200 `unlinked: true`).
        assert!(!can_fallback_invalidate_legacy(
            "bogus",
            "bogus",
            legacy_evm,
            legacy_evm,
            8453,
            &still_linked_identities
        ));
        assert!(!can_fallback_invalidate_legacy(
            "siwe",
            "wrong-issuer",
            legacy_evm,
            legacy_evm,
            8453,
            &still_linked_identities
        ));
        assert!(!can_fallback_invalidate_legacy(
            "siwe",
            "eip155:1",
            legacy_evm,
            legacy_evm,
            8453,
            &still_linked_identities
        ));

        // 2. Once the legacy wallet row IS removed from `user_identities`, BOTH historical
        //    `eip155:1` and configured `eip155:{chain_id}` (e.g. Base `8453`) pass fallback
        //    guard, while unconfigured chains, wrong issuers, or `usr:` DO keys stay rejected.
        let after_delete = vec![still_linked_identities[1].clone()];
        assert!(can_fallback_invalidate_legacy(
            "siwe",
            "eip155:1",
            legacy_evm,
            legacy_evm,
            8453,
            &after_delete
        ));
        assert!(can_fallback_invalidate_legacy(
            "siwe",
            "eip155:8453",
            legacy_evm,
            legacy_evm,
            8453,
            &after_delete
        ));
        assert!(!can_fallback_invalidate_legacy(
            "siwe",
            "eip155:137",
            legacy_evm,
            legacy_evm,
            8453,
            &after_delete
        ));
        assert!(!can_fallback_invalidate_legacy(
            "siwe",
            "wrong-issuer",
            legacy_evm,
            legacy_evm,
            8453,
            &after_delete
        ));
        assert!(can_fallback_invalidate_legacy(
            "siws",
            "solana:mainnet",
            legacy_sol,
            legacy_sol,
            8453,
            &after_delete
        ));
        assert!(!can_fallback_invalidate_legacy(
            "siws",
            "solana:mainnet",
            "usr:550e8400-e29b-41d4-a716-446655440000",
            "usr:550e8400-e29b-41d4-a716-446655440000",
            8453,
            &after_delete
        ));

        // 3. With a durable `pending_unlink_revocations` row (v2 caller on Google retrying unlink
        //    of removed legacy wallet with 0 bound v2 sessions), retry carries the exact `op_id`
        //    for DO receipt idempotency and succeeds even if `revoked == 0` AND
        //    `legacy_invalidated == false`.
        let pending = PendingUnlinkRevocationRow {
            op_id: "op-unlink-1".into(),
            identity_key: Some(format!("siwe|eip155:1|{legacy_evm}")),
            strict_only: 0,
            revoke_sid: None,
            invalidate_legacy: 1,
            completed_at: None,
        };
        assert!(pending.is_pending());
        let completed = PendingUnlinkRevocationRow {
            completed_at: Some(1_750_000_000),
            ..pending.clone()
        };
        assert!(!completed.is_pending());
        let req = pending.into_revoke_req();
        assert_eq!(req.op_id.as_deref(), Some("op-unlink-1"));
        assert_eq!(
            req.identity_key.as_deref(),
            Some("siwe|eip155:1|0x1111111111111111111111111111111111111111")
        );
        assert!(!req.strict_only);
        assert!(req.revoke_sid.is_none());
        assert!(req.invalidate_legacy);
        assert!(unlink_retry_had_effect(true, 0, false));

        // 4. Without a pending row (e.g. after pending row is deleted on ack, or nonexistent target):
        //    succeeds only when v2 sessions were revoked or guarded fallback newly invalidated legacy.
        assert!(unlink_retry_had_effect(false, 1, false));
        assert!(unlink_retry_had_effect(false, 0, true));
        assert!(!unlink_retry_had_effect(false, 0, false));

        // 5. Rolling-deploy missing-table detector matches only `pending_unlink_revocations`.
        assert!(is_missing_pending_unlink_table_err(
            "D1_ERROR: no such table: pending_unlink_revocations"
        ));
        assert!(!is_missing_pending_unlink_table_err(
            "D1_ERROR: no such table: user_identities"
        ));
    }

    #[tokio::test]
    async fn atomic_first_login_batch_rolls_back_candidate_user_on_unique_conflict() {
        use sqlx::{Connection as _, Row as _};

        let mut db = crate::test_db::migrated_d1().await;

        async fn run_first_login_batch(
            db: &mut sqlx::SqliteConnection,
            user_id: &str,
            do_key: &str,
            binding_id: &str,
        ) -> Result<(), sqlx::Error> {
            let mut tx = db.begin().await?;
            sqlx::query(FIRST_LOGIN_INSERT_USER_SQL)
                .bind(user_id)
                .bind(do_key)
                .bind(Some("Alice"))
                .bind(Some("alice@example.com"))
                .bind(1_700_000_000_i64)
                .bind(1_700_000_000_i64)
                .bind(Option::<&str>::None)
                .bind(0_i64)
                .execute(&mut *tx)
                .await?;
            sqlx::query(FIRST_LOGIN_INSERT_IDENTITY_SQL)
                .bind("google")
                .bind("https://accounts.google.com")
                .bind("sub-concurrent-1")
                .bind(user_id)
                .bind(Some("Alice"))
                .bind(Some("alice@example.com"))
                .bind("none")
                .bind(Option::<&str>::None)
                .bind(Option::<i64>::None)
                .bind(Option::<i64>::None)
                .bind(1_700_000_000_i64)
                .bind(binding_id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await
        }

        // Winning concurrent first login commits both users_v2 + user_identities.
        run_first_login_batch(&mut db, "u-winner", "usr:u-winner", "bind-1")
            .await
            .expect("winning first login succeeds");

        // Losing concurrent first login with a different candidate UUID hits the
        // user_identities UNIQUE/PK constraint and rolls back its users_v2 row.
        let err = run_first_login_batch(&mut db, "u-loser", "usr:u-loser", "bind-2")
            .await
            .expect_err("losing concurrent first login must fail on identity conflict");
        let msg = err.to_string().to_lowercase();
        assert!(msg.contains("unique") || msg.contains("constraint"));

        // Verify zero orphan users_v2 row remains!
        let rows = sqlx::query("SELECT id FROM users_v2 ORDER BY id")
            .fetch_all(&mut db)
            .await
            .unwrap();
        let ids: Vec<String> = rows.into_iter().map(|r| r.get("id")).collect();
        assert_eq!(ids, vec!["u-winner".to_string()]);
    }
}
