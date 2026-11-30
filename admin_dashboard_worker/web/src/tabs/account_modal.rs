//! Accessible 4-tab `AccountManageModal` replacing the inline account inspector card.
//!
//! Tabs:
//! 1. **Overview & Quotas** *(default)* — metric tiles, 3-way balance split, 5h plan window &
//!    5 UTC daily free quota progress bars, runtime diagnostics (holds, preview budget, dedupe,
//!    timestamps & Terms freshness).
//! 2. **Identities & Security** — linked identities with assurance expiry warnings, Policy v3
//!    `enabled_switchers` mapped to human-readable names, active/recent sessions with single &
//!    revoke-all controls, and clickable account merge lineage links.
//! 3. **Billing & Activity** — per-account payments ledger with formatted token amounts &
//!    explorer links, likes breakdown, content reports filed, and per-user DO `admin_events` log.
//! 4. **Actions** — merged/suspended guard banner, credit/airdrop balance adjustment with quick
//!    presets & live preview, auto-synced plan management with duration presets & prorated refund
//!    warning, `allow_paid_media` billing toggle, and danger zone with two-step ban confirmation.

use leptos::{ev, html, prelude::*};
use lets_embed_ui::{
    ToggleSwitch,
    browser::{
        is_top_modal, lock_body_scroll, push_modal_layer, trap_dialog_tab, use_window_keydown,
    },
    use_toast_store,
};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;

use crate::api::{
    AccountDetailResp, AccountEntryResp, AdminBanMutationReq, AdminBanMutationResp,
    AdminBillingPrefsReq, AdminBillingPrefsResp, AdminCreditMutationReq, AdminCreditMutationResp,
    AdminPlanMutationReq, AdminPlanMutationResp, AdminSessionRevokeReq, AdminSessionRevokeResp,
    DoAdminInspectDailyFreeItem, DoAdminInspectEvent, DoStatusResp, IdentitySummary, OverviewResp,
    SafetyConfigResp, copy_text_to_clipboard, format_countdown, format_duration_secs,
    format_number, format_points_str, format_token_amount, format_ts_utc, format_usd_from_points,
    format_usd_from_points_str, generate_uuid_v4, get_json, now_epoch_secs, post_json,
    truncate_middle, tx_explorer_url, url_encode_component,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModalTab {
    Overview,
    Security,
    Billing,
    Actions,
}

impl ModalTab {
    const ALL: [Self; 4] = [Self::Overview, Self::Security, Self::Billing, Self::Actions];

    const fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Security => 1,
            Self::Billing => 2,
            Self::Actions => 3,
        }
    }

    const fn tab_id(self) -> &'static str {
        match self {
            Self::Overview => "adm-acct-tab-overview",
            Self::Security => "adm-acct-tab-security",
            Self::Billing => "adm-acct-tab-billing",
            Self::Actions => "adm-acct-tab-actions",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview & Quotas",
            Self::Security => "Identities & Security",
            Self::Billing => "Billing & Activity",
            Self::Actions => "Actions",
        }
    }
}

struct RestoreFocusOnDrop(Option<web_sys::HtmlElement>);

impl Drop for RestoreFocusOnDrop {
    fn drop(&mut self) {
        if let Some(el) = self.0.take()
            && el.is_connected()
        {
            let _ = el.focus();
        }
    }
}

fn parse_credit_points(raw: &str) -> Option<i64> {
    let v = raw.trim().parse::<i64>().ok()?;
    if v == 0 { None } else { Some(v) }
}

fn parse_plan_days(raw: &str) -> Option<u32> {
    let v = raw.trim().parse::<u32>().ok()?;
    if (1..=3650).contains(&v) { Some(v) } else { None }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CreditIntentKey {
    user_id: String,
    credit_type: String,
    points: i64,
    reason_trimmed: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PlanIntentKey {
    user_id: String,
    plan: String,
    days: Option<u32>,
}

/// Resolve the client-side UUID idempotency token for a parsed admin mutation payload:
/// reuses the cached UUID whenever the parsed payload matches the last unacknowledged
/// attempt (even after formatting-only edits like `"5000"` -> `"05000"` or clicking presets),
/// and generates a fresh UUID whenever the semantic payload changes.
fn resolve_intent_token<K: PartialEq + Clone>(
    cached: Option<(K, String)>,
    key: K,
    gen_uuid: impl FnOnce() -> String,
) -> (String, (K, String)) {
    if let Some((prev_key, tok)) = cached
        && prev_key == key
    {
        return (tok.clone(), (prev_key, tok));
    }
    let fresh = gen_uuid();
    (fresh.clone(), (key, fresh))
}

fn identity_assurance_expired(id: &IdentitySummary, now: i64) -> bool {
    // Treat `Some(0)` (epoch 0 / unset) and any timestamp `<= now` as expired.
    id.assurance_expires_at.is_some_and(|exp| exp <= now)
}

fn switcher_security_badge(
    sw_id: &str,
    sw_gen: u64,
    policy_info: Option<(&str, u64, bool, bool)>,
) -> (&'static str, String) {
    match policy_info {
        Some((name, policy_gen, enabled, include_switcher)) => {
            let base = format!("{name} ({sw_id}@{sw_gen})");
            if policy_gen != sw_gen {
                ("adm-badge adm-badge--warn", format!("{base} · stale gen"))
            } else if !enabled {
                ("adm-badge adm-badge--warn", format!("{base} · disabled"))
            } else if !include_switcher {
                (
                    "adm-badge adm-badge--warn",
                    format!("{base} · switcher disabled"),
                )
            } else {
                ("adm-badge adm-badge--ok", base)
            }
        }
        None => (
            "adm-badge adm-badge--err",
            format!("{sw_id}@{sw_gen} · removed/unknown"),
        ),
    }
}

pub(crate) fn assurance_badge_cls(level: &str) -> &'static str {
    match level {
        "verified_18" => "adm-badge adm-badge--ok",
        "provider_self_reported_dob" | "self_attestation" => "adm-badge adm-badge--warn",
        _ => "adm-badge",
    }
}

pub(crate) fn payment_status_badge_cls(status: &str) -> &'static str {
    match status {
        "credited" => "adm-badge adm-badge--ok",
        "pending" => "adm-badge adm-badge--warn",
        "rejected" => "adm-badge adm-badge--err",
        _ => "adm-badge",
    }
}

fn report_status_badge_cls(status: &str) -> &'static str {
    match status {
        "open" => "adm-badge adm-badge--err",
        "reviewing" => "adm-badge adm-badge--warn",
        "resolved" => "adm-badge adm-badge--ok",
        _ => "adm-badge",
    }
}

pub(crate) fn account_age_badge(
    identities: &[IdentitySummary],
    live_status: Option<&DoStatusResp>,
    now: i64,
) -> (&'static str, &'static str) {
    let has_active_verified = identities.iter().any(|id| {
        id.purpose == "login"
            && id.assurance_level == "verified_18"
            && !identity_assurance_expired(id, now)
    });
    if has_active_verified {
        return ("Verified 18+", "adm-badge adm-badge--ok");
    }
    let has_active_dob = identities.iter().any(|id| {
        id.purpose == "login"
            && id.assurance_level == "provider_self_reported_dob"
            && !identity_assurance_expired(id, now)
    });
    if has_active_dob {
        return ("DOB 18+", "adm-badge adm-badge--warn");
    }
    let has_expired_assurance = identities.iter().any(|id| {
        id.purpose == "login"
            && matches!(
                id.assurance_level.as_str(),
                "verified_18" | "provider_self_reported_dob"
            )
            && identity_assurance_expired(id, now)
    });
    let self_attested = live_status.is_some_and(|s| s.self_attested_18);
    if has_expired_assurance {
        if self_attested {
            ("18+ Expired (self-attested)", "adm-badge adm-badge--warn")
        } else {
            ("18+ Expired", "adm-badge adm-badge--err")
        }
    } else if self_attested {
        ("Self-attested 18+", "adm-badge adm-badge--ok")
    } else {
        ("Unconfirmed", "adm-badge")
    }
}

pub(crate) fn account_plan_label(plan: Option<&str>, live_status: Option<&DoStatusResp>) -> String {
    match plan
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && !s.eq_ignore_ascii_case("none")
                && !s.eq_ignore_ascii_case("payg")
        }) {
        Some(p) => {
            let mut chars = p.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => "Free".to_string(),
            }
        }
        None if live_status.is_some_and(|s| s.allow_paid_media) => "PAYG".to_string(),
        None => "Free".to_string(),
    }
}

pub(crate) fn account_status_badge(
    banned: bool,
    merged_into: Option<&str>,
    live_status: Option<&DoStatusResp>,
) -> (&'static str, &'static str) {
    if banned {
        ("Banned", "adm-badge adm-badge--err")
    } else if merged_into.is_some() || live_status.is_some_and(|s| s.merged_into.is_some()) {
        ("Merged", "adm-badge adm-badge--warn")
    } else if live_status.is_some_and(|s| s.suspended) {
        ("Suspended", "adm-badge adm-badge--warn")
    } else {
        ("Active", "adm-badge adm-badge--ok")
    }
}

#[derive(Clone, Copy)]
enum QuotaTone {
    Ok,
    Warn,
    Danger,
    Unlimited,
    Disabled,
}

impl QuotaTone {
    fn pill_cls(self) -> &'static str {
        match self {
            Self::Ok => "adm-q-pill adm-q-pill--ok",
            Self::Warn => "adm-q-pill adm-q-pill--warn",
            Self::Danger => "adm-q-pill adm-q-pill--danger",
            Self::Unlimited => "adm-q-pill adm-q-pill--unlimited",
            Self::Disabled => "adm-q-pill adm-q-pill--disabled",
        }
    }

    fn fill_cls(self) -> &'static str {
        match self {
            Self::Ok => "adm-q-fill adm-q-fill--ok",
            Self::Warn => "adm-q-fill adm-q-fill--warn",
            Self::Danger => "adm-q-fill adm-q-fill--danger",
            Self::Unlimited => "adm-q-fill adm-q-fill--unlimited",
            Self::Disabled => "adm-q-fill adm-q-fill--disabled",
        }
    }
}

struct QuotaMeter {
    label: String,
    status: String,
    detail: String,
    right_meta: Option<String>,
    fill_pct: f64,
    aria_now: Option<i64>,
    aria_max: Option<i64>,
    tone: QuotaTone,
}

impl QuotaMeter {
    fn finite(
        label: impl Into<String>,
        used_raw: i64,
        limit: i64,
        unit_suffix: &str,
        extra_meta: Option<String>,
    ) -> Self {
        let limit = limit.max(1);
        let used = used_raw.clamp(0, limit);
        let remaining = (limit - used).max(0);
        let ratio = (used as f64) / (limit as f64);
        let rounded_pct = (ratio * 100.0).round().clamp(0.0, 100.0) as u32;
        let fill_pct = if used == 0 {
            0.0
        } else {
            (ratio * 100.0).clamp(2.5, 100.0)
        };
        let pct_str = if used > 0 && rounded_pct == 0 {
            "<1%".to_string()
        } else {
            format!("{rounded_pct}%")
        };
        let tone = if remaining == 0 {
            QuotaTone::Danger
        } else if rounded_pct >= 75 {
            QuotaTone::Warn
        } else {
            QuotaTone::Ok
        };
        let status = if remaining == 0 {
            "Limit reached".to_string()
        } else {
            format!("{} left", format_number(remaining))
        };
        let detail = if unit_suffix.is_empty() {
            format!("{} / {} used", format_number(used), format_number(limit))
        } else {
            format!(
                "{} / {} {unit_suffix} used",
                format_number(used),
                format_number(limit)
            )
        };
        let right_meta = Some(match extra_meta {
            Some(m) => format!("{pct_str} · {m}"),
            None => pct_str,
        });
        Self {
            label: label.into(),
            status,
            detail,
            right_meta,
            fill_pct,
            aria_now: Some(used),
            aria_max: Some(limit),
            tone,
        }
    }

    fn unlimited(label: impl Into<String>, detail: impl Into<String>, right_meta: Option<String>) -> Self {
        Self {
            label: label.into(),
            status: "Unlimited".to_string(),
            detail: detail.into(),
            right_meta,
            fill_pct: 100.0,
            aria_now: None,
            aria_max: None,
            tone: QuotaTone::Unlimited,
        }
    }

    fn disabled(label: impl Into<String>, right_meta: Option<String>) -> Self {
        Self {
            label: label.into(),
            status: "Disabled".to_string(),
            detail: "0 / day free allowance".to_string(),
            right_meta,
            fill_pct: 0.0,
            aria_now: Some(0),
            aria_max: Some(0),
            tone: QuotaTone::Disabled,
        }
    }
}

fn render_quota_meter(m: QuotaMeter) -> impl IntoView {
    let aria_label = format!("{}: {}, {}", m.label, m.detail, m.status);
    let fill_style = format!("width: {:.1}%", m.fill_pct);
    let pill_cls = m.tone.pill_cls();
    let fill_cls = m.tone.fill_cls();
    view! {
        <div class="adm-q-item">
            <div class="adm-q-row">
                <span class="adm-q-label">{m.label}</span>
                <span class=pill_cls>{m.status}</span>
            </div>
            <div
                class="adm-q-track"
                role="progressbar"
                aria-label=aria_label
                aria-valuemin="0"
                aria-valuemax=m.aria_max.map(|v| v.to_string())
                aria-valuenow=m.aria_now.map(|v| v.to_string())
            >
                <div class=fill_cls style=fill_style />
            </div>
            <div class="adm-q-meta">
                <span>{m.detail}</span>
                {m.right_meta.map(|r| view! { <span class="adm-q-pct">{r}</span> })}
            </div>
        </div>
    }
}

fn daily_free_display_name(kind: &str) -> &'static str {
    match kind {
        "image" => "Image",
        "video" => "Video",
        "upload" => "Upload Search",
        "similar" => "Similar Search",
        "description" => "Description Search",
        _ => "Item",
    }
}

fn build_daily_free_items(
    detail: Option<&AccountDetailResp>,
    live_status: Option<&DoStatusResp>,
    overview: Option<&OverviewResp>,
) -> Vec<DoAdminInspectDailyFreeItem> {
    if let Some(ins) = detail.and_then(|d| d.inspect.as_ref())
        && !ins.daily_free.is_empty()
    {
        return ins.daily_free.clone();
    }
    let used_map = live_status.map(|s| &s.daily_free_used);
    // Order matches `ChargeKind::ALL` indices in `AccessPolicy.items`:
    // Image=0, Video=1, Search("upload")=2, EmbedSearch("similar")=3, Description=4
    let specs = [
        ("image", "Image", 0usize),
        ("video", "Video", 1usize),
        ("upload", "Upload Search", 2usize),
        ("similar", "Similar Search", 3usize),
        ("description", "Description Search", 4usize),
    ];
    specs
        .into_iter()
        .map(|(kind, label, idx)| {
            let used = used_map
                .and_then(|m| m.get(kind))
                .copied()
                .unwrap_or(0)
                .max(0);
            let (limit, price) = overview
                .map(|ov| {
                    let it = ov.access.items[idx];
                    (it.daily_free, it.price)
                })
                .unwrap_or((0, 0));
            DoAdminInspectDailyFreeItem {
                kind: kind.to_string(),
                label: label.to_string(),
                used,
                limit,
                price,
            }
        })
        .collect()
}

fn format_admin_event_summary(ev: &DoAdminInspectEvent) -> (Option<(&'static str, &'static str)>, String) {
    let parsed: serde_json::Value =
        serde_json::from_str(&ev.detail_json).unwrap_or(serde_json::Value::Null);
    match ev.action.as_str() {
        "credit" => {
            let pts = parsed.get("points").and_then(|v| v.as_i64()).unwrap_or(0);
            let new_bal = parsed.get("new_balance").and_then(|v| v.as_i64());
            let ctype = parsed
                .get("credit_type")
                .and_then(|v| v.as_str())
                .unwrap_or("standard");
            let reason = parsed
                .get("reason")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let badge = if ctype == "airdrop" {
                Some(("Airdrop", "adm-badge adm-badge--airdrop"))
            } else {
                Some(("Standard", "adm-badge adm-badge--info"))
            };
            let sign = if pts >= 0 { "+" } else { "" };
            let mut text = format!("{sign}{} pts", format_number(pts));
            if let Some(nb) = new_bal {
                text.push_str(&format!(" → {} pts", format_number(nb)));
            }
            if let Some(r) = reason {
                text.push_str(&format!(" · \"{r}\""));
            }
            (badge, text)
        }
        "admin_plan" => {
            let plan = parsed
                .get("plan")
                .and_then(|v| v.as_str())
                .unwrap_or("none");
            let days = parsed.get("days").and_then(|v| v.as_u64()).unwrap_or(0);
            let refund = parsed.get("refund").and_then(|v| v.as_i64()).unwrap_or(0);
            let mut text = if plan == "none" {
                "Revoked plan".to_string()
            } else {
                format!("Set plan to {plan} ({days}d)")
            };
            if refund > 0 {
                text.push_str(&format!(" · refunded {} pts", format_number(refund)));
            }
            (None, text)
        }
        "ban" => {
            let banned = parsed
                .get("banned")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (
                None,
                if banned {
                    "Banned account & revoked all sessions".to_string()
                } else {
                    "Unbanned account".to_string()
                },
            )
        }
        "session_revoke" => {
            let sid = parsed.get("sid").and_then(|v| v.as_str()).unwrap_or("—");
            (None, format!("Revoked session {}", truncate_middle(sid, 8, 6)))
        }
        "session_revoke_all" => {
            let count = parsed.get("revoked").and_then(|v| v.as_u64()).unwrap_or(0);
            let legacy = parsed
                .get("invalidate_legacy")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut text = format!("Revoked {count} active session(s)");
            if legacy {
                text.push_str(" + legacy cookies");
            }
            (None, text)
        }
        "billing_prefs" => {
            let allow = parsed
                .get("allow_paid_media")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (
                None,
                format!("Paid media loading: {}", if allow { "On" } else { "Off" }),
            )
        }
        _ => (None, ev.detail_json.clone()),
    }
}

/// Outer host that mounts the accessible modal dialog only while an account ID is selected.
#[component]
pub fn AccountManageModal(
    selected_id: RwSignal<Option<String>>,
    cached_account: Signal<Option<AccountEntryResp>>,
    overview: RwSignal<Option<OverviewResp>>,
    safety: RwSignal<Option<SafetyConfigResp>>,
    on_close: Callback<()>,
    on_select_account: Callback<String>,
    on_mutated: Callback<()>,
) -> impl IntoView {
    view! {
        {move || {
            selected_id.get().is_some().then(|| view! {
                <AccountManageDialog
                    selected_id=selected_id
                    cached_account=cached_account
                    overview=overview
                    safety=safety
                    on_close=on_close
                    on_select_account=on_select_account
                    on_mutated=on_mutated
                />
            })
        }}
    }
}

#[component]
fn AccountManageDialog(
    selected_id: RwSignal<Option<String>>,
    cached_account: Signal<Option<AccountEntryResp>>,
    overview: RwSignal<Option<OverviewResp>>,
    safety: RwSignal<Option<SafetyConfigResp>>,
    on_close: Callback<()>,
    on_select_account: Callback<String>,
    on_mutated: Callback<()>,
) -> impl IntoView {
    let toasts = use_toast_store();

    // Accessible modal lifecycle: save & restore trigger focus, body scroll lock,
    // top-layer stacking, Escape & Tab focus trap.
    let prev_focus = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.active_element())
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok());
    let _restore_focus = StoredValue::new_local(RestoreFocusOnDrop(prev_focus));

    lock_body_scroll();
    let modal_layer = push_modal_layer();
    let dialog_ref = NodeRef::<html::Div>::new();
    let tab_refs = [
        NodeRef::<html::Button>::new(),
        NodeRef::<html::Button>::new(),
        NodeRef::<html::Button>::new(),
        NodeRef::<html::Button>::new(),
    ];

    Effect::new(move |_| {
        if let Some(el) = dialog_ref.get() {
            let _ = el.focus();
        }
    });

    use_window_keydown(false, move |e: ev::KeyboardEvent| {
        if !is_top_modal(modal_layer) {
            return;
        }
        if e.key() == "Tab" {
            trap_dialog_tab(&e, dialog_ref.try_get_untracked().flatten());
            return;
        }
        if e.key() == "Escape"
            && !e.default_prevented()
            && !e.alt_key()
            && !e.ctrl_key()
            && !e.meta_key()
        {
            e.prevent_default();
            let _ = on_close.try_run(());
        }
    });

    let active_tab = RwSignal::new(ModalTab::Overview);
    let detail = RwSignal::new(Option::<AccountDetailResp>::None);
    let loading = RwSignal::new(false);
    let load_err = RwSignal::new(Option::<String>::None);
    let fetch_seq = RwSignal::new(0u64);
    let account_gen = RwSignal::new(0u64);
    let busy = RwSignal::new(false);

    // Actions form state (raw strings + parsed-payload-keyed UUID idempotency tokens)
    let credit_type = RwSignal::new("standard".to_string());
    let credit_points_raw = RwSignal::new("1000".to_string());
    let credit_reason = RwSignal::new(String::new());
    let credit_intent_token = RwSignal::new(Option::<(CreditIntentKey, String)>::None);
    let plan_choice = RwSignal::new("none".to_string());
    let plan_days_raw = RwSignal::new("30".to_string());
    let plan_intent_token = RwSignal::new(Option::<(PlanIntentKey, String)>::None);
    let confirm_ban_step = RwSignal::new(false);
    let synced_plan_for_id = RwSignal::new(Option::<String>::None);

    let fetch_detail = move |uid: String| {
        let Some(prev_seq) = fetch_seq.try_get_untracked() else {
            return;
        };
        let Some(req_gen) = account_gen.try_get_untracked() else {
            return;
        };
        let seq = prev_seq.wrapping_add(1);
        let _ = fetch_seq.try_set(seq);
        let _ = loading.try_set(true);
        let _ = load_err.try_set(None);
        let req_uid = uid.clone();
        let url = format!("/admin/api/accounts/{}", url_encode_component(&uid));
        spawn_local(async move {
            match get_json::<AccountDetailResp>(&url).await {
                Ok(resp) => {
                    if fetch_seq.try_get_untracked() == Some(seq)
                        && account_gen.try_get_untracked() == Some(req_gen)
                        && selected_id.try_get_untracked().flatten().as_deref()
                            == Some(req_uid.as_str())
                    {
                        let current_plan = resp
                            .account
                            .plan
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("none")
                            .to_string();
                        if synced_plan_for_id.try_get_untracked().flatten().as_deref()
                            != Some(resp.account.id.as_str())
                        {
                            // Preserve any unacknowledged `plan_intent_token` and operator's
                            // pending `plan_choice` if they submitted from the cached row while
                            // initial account details were still loading.
                            if plan_intent_token.try_get_untracked().flatten().is_none() {
                                let _ = plan_choice.try_set(current_plan);
                            }
                            let _ = synced_plan_for_id.try_set(Some(resp.account.id.clone()));
                        }
                        let _ = detail.try_set(Some(resp));
                        let _ = loading.try_set(false);
                    }
                }
                Err(err) => {
                    if fetch_seq.try_get_untracked() == Some(seq)
                        && account_gen.try_get_untracked() == Some(req_gen)
                        && selected_id.try_get_untracked().flatten().as_deref()
                            == Some(req_uid.as_str())
                    {
                        let _ = load_err.try_set(Some(err.clone()));
                        let _ = loading.try_set(false);
                        toasts.error("Failed to load account details", Some(err));
                    }
                }
            }
        });
    };

    // React whenever `selected_id` changes (initial open OR clicking a merge-lineage partner).
    Effect::new(move |_| {
        let Some(uid) = selected_id.get() else {
            return;
        };
        let next_gen = account_gen
            .try_get_untracked()
            .unwrap_or(0)
            .wrapping_add(1);
        let _ = account_gen.try_set(next_gen);
        let _ = busy.try_set(false);
        let _ = detail.try_set(None);
        let _ = confirm_ban_step.try_set(false);
        let _ = credit_reason.try_set(String::new());
        let _ = credit_points_raw.try_set("1000".to_string());
        let _ = credit_type.try_set("standard".to_string());
        let _ = credit_intent_token.try_set(None);
        let _ = plan_days_raw.try_set("30".to_string());
        let _ = plan_intent_token.try_set(None);
        let _ = synced_plan_for_id.try_set(None);
        if let Some(cached) = cached_account.try_get_untracked().flatten()
            && (cached.id == uid || cached.account_do_key == uid)
        {
            let cur_plan = cached
                .plan
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("none")
                .to_string();
            let _ = plan_choice.try_set(cur_plan);
        }
        fetch_detail(uid);
    });

    // Resolved account view: fresh detail when loaded, else instant cached row summary.
    let current_account = Signal::derive(move || {
        if let Some(d) = detail.get() {
            return Some(d.account);
        }
        let target = selected_id.get()?;
        cached_account
            .get()
            .filter(|c| c.id == target || c.account_do_key == target)
    });

    let trigger_refresh = move || {
        if let Some(uid) = selected_id.try_get_untracked().flatten() {
            fetch_detail(uid);
        }
    };

    let copy_chip = move |label: &'static str, value: String| {
        spawn_local(async move {
            match copy_text_to_clipboard(&value).await {
                Ok(()) => {
                    toasts.success(format!("Copied {label}"), Some(truncate_middle(&value, 16, 8)));
                }
                Err(err) => {
                    toasts.error(format!("Failed to copy {label}"), Some(err));
                }
            }
        });
    };

    // Mutation handlers
    let on_apply_credit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let Some(acc) = current_account.try_get_untracked().flatten() else {
            return;
        };
        if busy.try_get_untracked().unwrap_or(true) {
            return;
        }
        let raw_pts = credit_points_raw.try_get_untracked().unwrap_or_default();
        let Some(pts) = parse_credit_points(&raw_pts) else {
            toasts.warning("Enter a valid non-zero integer points delta", None);
            return;
        };
        let reason = credit_reason.try_get_untracked().unwrap_or_default();
        let reason_chars = reason.trim().chars().count();
        if reason_chars > 300 {
            toasts.warning(
                "Reason exceeds 300 characters",
                Some(format!("Currently {reason_chars} characters (max 300).")),
            );
            return;
        }
        let Some(req_gen) = account_gen.try_get_untracked() else {
            return;
        };
        let req_uid = acc.id.clone();
        let req_sel = selected_id.try_get_untracked().flatten();
        let ctype = credit_type
            .try_get_untracked()
            .unwrap_or_else(|| "standard".to_string());
        let intent_key = CreditIntentKey {
            user_id: req_uid.clone(),
            credit_type: ctype.clone(),
            points: pts,
            reason_trimmed: reason.trim().to_string(),
        };
        let (tok, next_cached) = resolve_intent_token(
            credit_intent_token.try_get_untracked().flatten(),
            intent_key,
            generate_uuid_v4,
        );
        let _ = credit_intent_token.try_set(Some(next_cached));
        let _ = busy.try_set(true);
        let req = AdminCreditMutationReq {
            user_id: req_uid,
            points: pts,
            credit_type: ctype,
            reason,
            token: Some(tok),
        };
        spawn_local(async move {
            let res =
                post_json::<_, AdminCreditMutationResp>("/admin/api/accounts/credit", &req).await;
            let same_ctx = account_gen.try_get_untracked() == Some(req_gen)
                && selected_id.try_get_untracked().flatten() == req_sel;
            match res {
                Ok(resp) => {
                    let kind_label = if resp.credit_type == "airdrop" {
                        "Airdrop"
                    } else {
                        "Standard"
                    };
                    toasts.success(
                        format!("{kind_label} credit applied to {}", resp.user_id),
                        Some(format!(
                            "New balance: {} pts (applied={})",
                            format_number(resp.balance),
                            resp.applied
                        )),
                    );
                    if same_ctx {
                        let _ = credit_intent_token.try_set(None);
                        let _ = credit_reason.try_set(String::new());
                        trigger_refresh();
                    }
                    let _ = on_mutated.try_run(());
                }
                Err(err) => {
                    // Retain `credit_intent_token` so operator retry reuses the same UUID.
                    toasts.error("Credit adjustment failed", Some(err));
                }
            }
            if same_ctx {
                let _ = busy.try_set(false);
            }
        });
    };

    let on_apply_plan = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let Some(acc) = current_account.try_get_untracked().flatten() else {
            return;
        };
        if busy.try_get_untracked().unwrap_or(true) {
            return;
        }
        let pl = plan_choice
            .try_get_untracked()
            .unwrap_or_else(|| "none".to_string());
        let days = if pl == "none" {
            None
        } else {
            let raw_days = plan_days_raw.try_get_untracked().unwrap_or_default();
            let Some(parsed) = parse_plan_days(&raw_days) else {
                toasts.warning("Enter a valid duration between 1 and 3,650 days", None);
                return;
            };
            Some(parsed)
        };
        let Some(req_gen) = account_gen.try_get_untracked() else {
            return;
        };
        let req_uid = acc.id.clone();
        let req_sel = selected_id.try_get_untracked().flatten();
        let intent_key = PlanIntentKey {
            user_id: req_uid.clone(),
            plan: pl.clone(),
            days,
        };
        let (tok, next_cached) = resolve_intent_token(
            plan_intent_token.try_get_untracked().flatten(),
            intent_key,
            generate_uuid_v4,
        );
        let _ = plan_intent_token.try_set(Some(next_cached));
        let _ = busy.try_set(true);
        let req = AdminPlanMutationReq {
            user_id: req_uid,
            days,
            plan: pl,
            token: Some(tok),
        };
        spawn_local(async move {
            let res = post_json::<_, AdminPlanMutationResp>("/admin/api/accounts/plan", &req).await;
            let same_ctx = account_gen.try_get_untracked() == Some(req_gen)
                && selected_id.try_get_untracked().flatten() == req_sel;
            match res {
                Ok(resp) => {
                    toasts.success(
                        format!("Updated plan for {}", resp.user_id),
                        Some(format!(
                            "Plan: {} · expires: {}",
                            resp.plan.as_deref().unwrap_or("none"),
                            format_ts_utc(resp.period_end as i64)
                        )),
                    );
                    if same_ctx {
                        let _ = plan_intent_token.try_set(None);
                        let _ = synced_plan_for_id.try_set(None);
                        trigger_refresh();
                    }
                    let _ = on_mutated.try_run(());
                }
                Err(err) => {
                    // Retain `plan_intent_token` so operator retry reuses the same UUID.
                    toasts.error("Plan update failed", Some(err));
                }
            }
            if same_ctx {
                let _ = busy.try_set(false);
            }
        });
    };

    let on_toggle_paid_media = move |next_val: bool| {
        let Some(acc) = current_account.try_get_untracked().flatten() else {
            return;
        };
        if busy.try_get_untracked().unwrap_or(true) {
            return;
        }
        let Some(req_gen) = account_gen.try_get_untracked() else {
            return;
        };
        let req_sel = selected_id.try_get_untracked().flatten();
        let _ = busy.try_set(true);
        let req = AdminBillingPrefsReq {
            user_id: acc.id.clone(),
            allow_paid_media: next_val,
        };
        spawn_local(async move {
            let res = post_json::<_, AdminBillingPrefsResp>(
                "/admin/api/accounts/billing-prefs",
                &req,
            )
            .await;
            let same_ctx = account_gen.try_get_untracked() == Some(req_gen)
                && selected_id.try_get_untracked().flatten() == req_sel;
            match res {
                Ok(resp) => {
                    toasts.success(
                        format!("Updated billing preference for {}", resp.user_id),
                        Some(format!(
                            "Paid media loading: {}",
                            if resp.allow_paid_media { "On" } else { "Off" }
                        )),
                    );
                    if same_ctx {
                        trigger_refresh();
                    }
                    let _ = on_mutated.try_run(());
                }
                Err(err) => {
                    toasts.error("Billing preference update failed", Some(err));
                }
            }
            if same_ctx {
                let _ = busy.try_set(false);
            }
        });
    };

    let on_revoke_session = move |sid: Option<String>| {
        let Some(acc) = current_account.try_get_untracked().flatten() else {
            return;
        };
        if busy.try_get_untracked().unwrap_or(true) {
            return;
        }
        let (revoke_all, normalized_sid) = match sid {
            None => (true, None),
            Some(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() {
                    toasts.warning("Invalid session ID", None);
                    return;
                }
                (false, Some(trimmed))
            }
        };
        let Some(req_gen) = account_gen.try_get_untracked() else {
            return;
        };
        let req_sel = selected_id.try_get_untracked().flatten();
        let _ = busy.try_set(true);
        let req = AdminSessionRevokeReq {
            user_id: acc.id.clone(),
            sid: normalized_sid,
            revoke_all,
        };
        spawn_local(async move {
            let res = post_json::<_, AdminSessionRevokeResp>(
                "/admin/api/accounts/sessions/revoke",
                &req,
            )
            .await;
            let same_ctx = account_gen.try_get_untracked() == Some(req_gen)
                && selected_id.try_get_untracked().flatten() == req_sel;
            match res {
                Ok(resp) => {
                    if let Some(s) = resp.sid {
                        toasts.success(
                            format!("Revoked session for {}", resp.user_id),
                            Some(format!("SID {}", truncate_middle(&s, 10, 6))),
                        );
                    } else {
                        toasts.success(
                            format!("Revoked all sessions for {}", resp.user_id),
                            Some(format!(
                                "{} active session(s) + legacy cookies invalidated",
                                resp.revoked
                            )),
                        );
                    }
                    if same_ctx {
                        trigger_refresh();
                    }
                }
                Err(err) => {
                    toasts.error("Session revocation failed", Some(err));
                }
            }
            if same_ctx {
                let _ = busy.try_set(false);
            }
        });
    };

    let on_confirm_ban_toggle = move |next_banned: bool| {
        let Some(acc) = current_account.try_get_untracked().flatten() else {
            return;
        };
        if busy.try_get_untracked().unwrap_or(true) {
            return;
        }
        let Some(req_gen) = account_gen.try_get_untracked() else {
            return;
        };
        let req_sel = selected_id.try_get_untracked().flatten();
        let _ = busy.try_set(true);
        let req = AdminBanMutationReq {
            user_id: acc.id.clone(),
            banned: next_banned,
        };
        spawn_local(async move {
            let res = post_json::<_, AdminBanMutationResp>("/admin/api/accounts/ban", &req).await;
            let same_ctx = account_gen.try_get_untracked() == Some(req_gen)
                && selected_id.try_get_untracked().flatten() == req_sel;
            match res {
                Ok(resp) => {
                    let title = if resp.banned {
                        format!("Banned {}", resp.user_id)
                    } else {
                        format!("Unbanned {}", resp.user_id)
                    };
                    let desc = if resp.sessions_revoked {
                        "All active v2 sessions & legacy cookies were immediately revoked."
                    } else {
                        "Account access restored."
                    };
                    toasts.success(title, Some(desc.to_string()));
                    if same_ctx {
                        let _ = confirm_ban_step.try_set(false);
                        trigger_refresh();
                    }
                    let _ = on_mutated.try_run(());
                }
                Err(err) => {
                    toasts.error("Ban update failed", Some(err));
                }
            }
            if same_ctx {
                let _ = busy.try_set(false);
            }
        });
    };

    view! {
        <div
            class="adm-modal-backdrop"
            on:click=move |_| on_close.run(())
        >
            <div
                node_ref=dialog_ref
                role="dialog"
                aria-modal="true"
                aria-labelledby="adm-acct-modal-title"
                tabindex="-1"
                class="adm-modal-shell"
                on:click=|ev: ev::MouseEvent| ev.stop_propagation()
            >
                // Sticky Header + Copy Chips + 4-Tab Bar
                <header class="adm-modal-header">
                    <div class="adm-modal-head-top">
                        <div class="adm-modal-title-wrap">
                            {move || {
                                if let Some(acc) = current_account.get() {
                                    let title = acc
                                        .display_name
                                        .as_deref()
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_string)
                                        .or_else(|| acc.email.clone())
                                        .unwrap_or_else(|| truncate_middle(&acc.id, 14, 8));
                                    let (status_lbl, status_cls) = account_status_badge(
                                        acc.banned,
                                        acc.merged_into.as_deref(),
                                        acc.live_status.as_ref(),
                                    );
                                    let plan_lbl = account_plan_label(
                                        acc.plan.as_deref(),
                                        acc.live_status.as_ref(),
                                    );
                                    let (age_lbl, age_cls) = account_age_badge(
                                        &acc.identities,
                                        acc.live_status.as_ref(),
                                        now_epoch_secs() as i64,
                                    );
                                    let uid_copy = acc.id.clone();
                                    let do_copy = acc.account_do_key.clone();
                                    view! {
                                        <div class="adm-modal-title-row">
                                            <h2 id="adm-acct-modal-title" class="adm-modal-title">{title}</h2>
                                            <span class=status_cls>{status_lbl}</span>
                                            <span class="adm-badge adm-badge--info">{plan_lbl}</span>
                                            <span class=age_cls>{age_lbl}</span>
                                        </div>
                                        {acc.email.clone().map(|em| view! {
                                            <div class="adm-modal-subtitle">{em}</div>
                                        })}
                                        <div class="adm-copy-chips">
                                            <button
                                                type="button"
                                                class="adm-copy-chip"
                                                title="Click to copy User ID"
                                                data-user-id=acc.id.clone()
                                                on:click=move |_| copy_chip("User ID", uid_copy.clone())
                                            >
                                                <span class="adm-copy-chip-k">"ID"</span>
                                                <span class="adm-mono">{truncate_middle(&acc.id, 16, 8)}</span>
                                                <span class="adm-copy-chip-act">"Copy"</span>
                                            </button>
                                            <button
                                                type="button"
                                                class="adm-copy-chip"
                                                title="Click to copy DO Key"
                                                on:click=move |_| copy_chip("DO Key", do_copy.clone())
                                            >
                                                <span class="adm-copy-chip-k">"DO"</span>
                                                <span class="adm-mono">{truncate_middle(&acc.account_do_key, 16, 8)}</span>
                                                <span class="adm-copy-chip-act">"Copy"</span>
                                            </button>
                                        </div>
                                    }.into_any()
                                } else {
                                    let fallback_id = selected_id.get().unwrap_or_default();
                                    view! {
                                        <div class="adm-modal-title-row">
                                            <h2 id="adm-acct-modal-title" class="adm-modal-title">
                                                {format!("Loading {}", truncate_middle(&fallback_id, 14, 8))}
                                            </h2>
                                        </div>
                                    }.into_any()
                                }
                            }}
                        </div>
                        <div class="adm-modal-head-btns">
                            <button
                                type="button"
                                class="adm-btn adm-btn--sm"
                                disabled=move || loading.get()
                                on:click=move |_| trigger_refresh()
                            >
                                {move || if loading.get() { "Refreshing…" } else { "Refresh" }}
                            </button>
                            <button
                                type="button"
                                class="adm-modal-close"
                                aria-label="Close account modal"
                                on:click=move |_| on_close.run(())
                            >
                                "\u{00D7}"
                            </button>
                        </div>
                    </div>

                    <nav class="adm-modal-tabs" role="tablist" aria-label="Account sections">
                        {ModalTab::ALL.into_iter().map(|tab| {
                            let idx = tab.index();
                            let tab_ref = tab_refs[idx];
                            view! {
                                <button
                                    node_ref=tab_ref
                                    id=tab.tab_id()
                                    type="button"
                                    role="tab"
                                    aria-controls="adm-acct-modal-panel"
                                    tabindex=move || if active_tab.get() == tab { "0" } else { "-1" }
                                    class=move || if active_tab.get() == tab {
                                        "adm-modal-tab is-active"
                                    } else {
                                        "adm-modal-tab"
                                    }
                                    aria-selected=move || (active_tab.get() == tab).to_string()
                                    on:click=move |_| active_tab.set(tab)
                                    on:keydown=move |ev: ev::KeyboardEvent| {
                                        let next_idx = match ev.key().as_str() {
                                            "ArrowRight" => Some((idx + 1) % ModalTab::ALL.len()),
                                            "ArrowLeft" => Some((idx + ModalTab::ALL.len() - 1) % ModalTab::ALL.len()),
                                            "Home" => Some(0),
                                            "End" => Some(ModalTab::ALL.len() - 1),
                                            _ => None,
                                        };
                                        if let Some(target_idx) = next_idx {
                                            ev.prevent_default();
                                            let next_tab = ModalTab::ALL[target_idx];
                                            active_tab.set(next_tab);
                                            if let Some(btn) = tab_refs[target_idx].try_get_untracked().flatten() {
                                                let _ = btn.focus();
                                            }
                                        }
                                    }
                                >
                                    {tab.label()}
                                </button>
                            }
                        }).collect_view()}
                    </nav>
                </header>

                // Scrollable Body
                <div
                    id="adm-acct-modal-panel"
                    class="adm-modal-body"
                    role="tabpanel"
                    aria-labelledby=move || active_tab.get().tab_id()
                >
                    {move || load_err.get().map(|err| view! {
                        <div class="adm-alert adm-alert--err" role="alert">
                            <strong>"Detail fetch error: "</strong>
                            <span>{err}</span>
                        </div>
                    })}

                    {move || detail.get().filter(|d| d.inspect_fallback).map(|_| view! {
                        <div class="adm-inline-info" role="status">
                            "Connected to an older UserAccount DO without /admin-inspect — showing live /status fallback until user_worker is updated."
                        </div>
                    })}

                    {move || match active_tab.get() {
                        // ===============================================================
                        // TAB 1: OVERVIEW & QUOTAS
                        // ===============================================================
                        ModalTab::Overview => {
                            let acc = current_account.get();
                            let det = detail.get();
                            let ov = overview.get();
                            let saf = safety.get();
                            let now = now_epoch_secs();
                            let ppu = ov.as_ref().map(|o| o.access.points_per_usd).unwrap_or(10_000);

                            let Some(acc) = acc else {
                                return view! {
                                    <div class="adm-empty-card">"Loading account state…"</div>
                                }.into_any();
                            };

                            let live = acc.live_status.as_ref();
                            let inspect = det.as_ref().and_then(|d| d.inspect.as_ref());
                            let balance = live.map(|s| s.balance).unwrap_or(0);
                            let balance_usd = format_usd_from_points(balance, ppu);
                            let plan_lbl = account_plan_label(acc.plan.as_deref(), live);
                            let period_end = live.map(|s| s.period_end).unwrap_or(0);
                            let plan_countdown = format_countdown(period_end, now);
                            let paid_media_on = live.is_some_and(|s| s.allow_paid_media);
                            let total_views = live.map(|s| s.total_views).unwrap_or(0);
                            let topup_usd = format_usd_from_points_str(&acc.topup_points, ppu);

                            // 5-hour subscription window quota meters
                            let active_plan_id = acc
                                .plan
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
                            let window_reset_ts = live.map(|s| s.window_reset).unwrap_or(0);
                            let window_reset_label = format_countdown(window_reset_ts, now)
                                .map(|c| format!("Resets in {c}"))
                                .unwrap_or_else(|| "Fresh window".to_string());

                            let plan_meters: Option<(QuotaMeter, QuotaMeter)> = active_plan_id.map(|pid| {
                                let (views_limit, searches_limit) = if let Some(ins) = inspect {
                                    (ins.window.views_per_window, ins.window.searches_per_window)
                                } else if let Some(o) = ov.as_ref() {
                                    let idx = if pid.eq_ignore_ascii_case("pro") { 1 } else { 0 };
                                    let pt = o.access.plans[idx];
                                    (pt.views, Some(pt.searches))
                                } else {
                                    (None, None)
                                };

                                let views_meter = match views_limit {
                                    None => QuotaMeter::unlimited(
                                        "Media Views (5h window)",
                                        "Unlimited media & embed views on Pro plan",
                                        None,
                                    ),
                                    Some(lim) => {
                                        let used = if let Some(ins) = inspect {
                                            ins.window.win_views_used
                                        } else {
                                            live.and_then(|s| s.views_remaining)
                                                .map(|rem| (lim - rem).max(0))
                                                .unwrap_or(0)
                                        };
                                        QuotaMeter::finite("Media Views (5h window)", used, lim, "view-pts", None)
                                    }
                                };

                                let searches_lim = searches_limit.unwrap_or(10).max(1);
                                let searches_used = if let Some(ins) = inspect {
                                    ins.window.win_searches_used
                                } else {
                                    live.and_then(|s| s.searches_remaining)
                                        .map(|rem| (searches_lim - rem).max(0))
                                        .unwrap_or(0)
                                };
                                let searches_meter = QuotaMeter::finite(
                                    "AI Searches (5h window)",
                                    searches_used,
                                    searches_lim,
                                    "searches",
                                    None,
                                );
                                (views_meter, searches_meter)
                            });

                            // Daily free quota (UTC) for all 5 ChargeKinds
                            let daily_items = build_daily_free_items(det.as_ref(), live, ov.as_ref());
                            let daily_reset_ts = inspect
                                .map(|i| i.daily_free_reset)
                                .or_else(|| live.map(|s| s.daily_free_reset))
                                .unwrap_or(0);
                            let daily_reset_label = format_countdown(daily_reset_ts, now)
                                .map(|c| format!("Resets in {c} (00:00 UTC)"))
                                .unwrap_or_else(|| "00:00 UTC".to_string());

                            // Terms freshness (requires exact version AND digest match)
                            let current_terms_ver = saf.as_ref().map(|s| s.legal.terms_version);
                            let current_terms_digest = saf
                                .as_ref()
                                .map(|s| s.legal.terms_digest.trim())
                                .filter(|s| !s.is_empty());
                            let accepted_terms_ver = inspect
                                .and_then(|i| i.safety_state.terms_version)
                                .or_else(|| acc.terms_version_accepted.and_then(|v| u32::try_from(v).ok()));
                            let accepted_terms_digest = inspect
                                .and_then(|i| i.safety_state.terms_digest.as_deref())
                                .map(str::trim)
                                .filter(|s| !s.is_empty());
                            let accepted_terms_at = inspect
                                .and_then(|i| i.safety_state.terms_accepted_at.map(|v| v as i64))
                                .or(acc.terms_accepted_at);
                            let (terms_badge, terms_cls) = match (accepted_terms_ver, current_terms_ver) {
                                (None, _) => ("Not accepted", "adm-badge"),
                                (Some(a), Some(cur)) if a != cur => ("Outdated", "adm-badge adm-badge--warn"),
                                (Some(_), Some(_)) => match current_terms_digest {
                                    Some(cur_dig) => match accepted_terms_digest {
                                        Some(acc_dig) if acc_dig.eq_ignore_ascii_case(cur_dig) => {
                                            ("Current", "adm-badge adm-badge--ok")
                                        }
                                        Some(_) => ("Digest mismatch", "adm-badge adm-badge--warn"),
                                        None if inspect.is_some() => {
                                            ("Digest missing", "adm-badge adm-badge--warn")
                                        }
                                        None => ("Version matched", "adm-badge adm-badge--warn"),
                                    },
                                    None => ("Current", "adm-badge adm-badge--ok"),
                                },
                                (Some(_), None) => ("Accepted", "adm-badge adm-badge--ok"),
                            };
                            let terms_digest_note = accepted_terms_digest.map(|d| {
                                format!("Digest {}", truncate_middle(d, 8, 6))
                            });

                            view! {
                                <div class="adm-stack">
                                    // 4 Metric Tiles
                                    <div class="adm-metric-grid">
                                        <div class="adm-metric-tile">
                                            <span class="adm-metric-label">"Points Balance"</span>
                                            <strong class="adm-metric-value">
                                                {format!("{} pts", format_number(balance))}
                                            </strong>
                                            <div class="adm-metric-sub">
                                                {balance_usd.map(|u| view! { <span>{format!("≈ {u} USD")}</span> })}
                                                {inspect.map(|ins| view! {
                                                    <div class="adm-split-pills">
                                                        <span class="adm-badge adm-badge--info">
                                                            {format!("Paid {}", format_number(ins.credits.paid_balance))}
                                                        </span>
                                                        <span class="adm-badge adm-badge--airdrop">
                                                            {format!("Airdrop {}", format_number(ins.credits.airdrop_balance))}
                                                        </span>
                                                        <span class="adm-badge">
                                                            {format!("Free {}", format_number(ins.credits.free_balance))}
                                                        </span>
                                                        {(!ins.credits.initialized).then(|| view! {
                                                            <span class="adm-badge adm-badge--warn">"Cold DO"</span>
                                                        })}
                                                    </div>
                                                })}
                                            </div>
                                        </div>

                                        <div class="adm-metric-tile">
                                            <span class="adm-metric-label">"Subscription Plan"</span>
                                            <strong class="adm-metric-value">{plan_lbl}</strong>
                                            <div class="adm-metric-sub">
                                                {if let Some(cd) = plan_countdown {
                                                    view! { <span>{format!("Expires in {cd} ({})", format_ts_utc(period_end as i64))}</span> }.into_any()
                                                } else {
                                                    view! { <span>"No active subscription"</span> }.into_any()
                                                }}
                                                <div class="adm-split-pills">
                                                    <span class=if paid_media_on { "adm-badge adm-badge--ok" } else { "adm-badge" }>
                                                        {if paid_media_on { "Paid media: On" } else { "Paid media: Off" }}
                                                    </span>
                                                    {inspect.filter(|i| i.credits.prorated_refund_total > 0).map(|i| view! {
                                                        <span class="adm-badge adm-badge--info">
                                                            {format!("Refund value: {} pts", format_number(i.credits.prorated_refund_total))}
                                                        </span>
                                                    })}
                                                </div>
                                            </div>
                                        </div>

                                        <div class="adm-metric-tile">
                                            <span class="adm-metric-label">"Lifetime Views"</span>
                                            <strong class="adm-metric-value">{format_number(total_views)}</strong>
                                            <div class="adm-metric-sub">
                                                {if let Some(ins) = inspect {
                                                    format!(
                                                        "24h dedupe: {} ({} today · {} yest UTC)",
                                                        format_number(ins.dedupe.total_24h as i64),
                                                        format_number(ins.dedupe.today_count as i64),
                                                        format_number(ins.dedupe.yesterday_count as i64)
                                                    )
                                                } else {
                                                    "Loading 24h dedupe stats…".to_string()
                                                }}
                                            </div>
                                        </div>

                                        <div class="adm-metric-tile">
                                            <span class="adm-metric-label">"Top-ups & Likes"</span>
                                            <strong class="adm-metric-value">
                                                {format!("{} top-ups · {} likes", format_number(acc.topup_count), format_number(acc.like_count))}
                                            </strong>
                                            <div class="adm-metric-sub">
                                                {format!(
                                                    "{} pts credited{}",
                                                    format_points_str(&acc.topup_points),
                                                    topup_usd.map(|u| format!(" ({u})")).unwrap_or_default()
                                                )}
                                                {det.as_ref().map(|d| view! {
                                                    <div>{format!("Posts {} · Images {} · Videos {}", d.likes.post, d.likes.image, d.likes.video)}</div>
                                                })}
                                            </div>
                                        </div>
                                    </div>

                                    // 5-Hour Subscription Window Quota
                                    <section class="adm-subcard">
                                        <div class="adm-q-head">
                                            <h3>"5-Hour Subscription Window Quota"</h3>
                                            <span class="adm-q-reset">{window_reset_label}</span>
                                        </div>
                                        {if let Some((vm, sm)) = plan_meters {
                                            view! {
                                                <div class="adm-q-grid">
                                                    {render_quota_meter(vm)}
                                                    {render_quota_meter(sm)}
                                                </div>
                                            }.into_any()
                                        } else {
                                            view! {
                                                <p class="adm-sub">
                                                    "No active subscription window. Account draws from daily free allowances (UTC) and PAYG points balance."
                                                </p>
                                            }.into_any()
                                        }}
                                    </section>

                                    // Daily Free Quota (UTC) — all 5 ChargeKinds
                                    <section class="adm-subcard">
                                        <div class="adm-q-head">
                                            <h3>"Daily Free Quota (UTC)"</h3>
                                            <span class="adm-q-reset">{daily_reset_label}</span>
                                        </div>
                                        <div class="adm-q-grid adm-q-grid--5">
                                            {daily_items.into_iter().map(|it| {
                                                let title = daily_free_display_name(&it.kind);
                                                let price_tag = Some(format!("{} pts PAYG", format_number(it.price)));
                                                let meter = if it.limit < 0 {
                                                    QuotaMeter::unlimited(
                                                        title,
                                                        format!("{} used today · unlimited free", format_number(it.used)),
                                                        price_tag,
                                                    )
                                                } else if it.limit == 0 {
                                                    QuotaMeter::disabled(title, price_tag)
                                                } else {
                                                    QuotaMeter::finite(title, it.used, it.limit, "today", price_tag)
                                                };
                                                render_quota_meter(meter)
                                            }).collect_view()}
                                        </div>
                                    </section>

                                    // Runtime Diagnostics
                                    <section class="adm-subcard">
                                        <h3>"Runtime Diagnostics & Timestamps"</h3>
                                        <div class="adm-diag-grid">
                                            <div class="adm-diag-box">
                                                <span class="adm-diag-k">"Active Charge Holds"</span>
                                                {if let Some(ins) = inspect {
                                                    view! {
                                                        <strong>
                                                            {format!("{} active · {} pts reserved", ins.holds.active_count, format_number(ins.holds.reserved_points))}
                                                        </strong>
                                                        <span class="adm-sub">"Uncommitted gateway charge leases (live TTL)"</span>
                                                    }.into_any()
                                                } else {
                                                    view! { <strong class="adm-sub">"—"</strong> }.into_any()
                                                }}
                                            </div>

                                            <div class="adm-diag-box">
                                                <span class="adm-diag-k">"5-Min Preview Budget"</span>
                                                {if let Some(ins) = inspect {
                                                    view! {
                                                        <strong>
                                                            {format!(
                                                                "{} / {} unique · {} / {} hits",
                                                                ins.preview_budget.unique_used,
                                                                ins.preview_budget.max_unique,
                                                                ins.preview_budget.total_hits,
                                                                ins.preview_budget.max_total_hits
                                                            )}
                                                        </strong>
                                                        <span class="adm-sub">
                                                            {format!("Window resets in {}", format_duration_secs(ins.preview_budget.retry_after_secs))}
                                                        </span>
                                                    }.into_any()
                                                } else {
                                                    view! { <strong class="adm-sub">"—"</strong> }.into_any()
                                                }}
                                            </div>

                                            <div class="adm-diag-box">
                                                <span class="adm-diag-k">"Account Timestamps"</span>
                                                <div class="adm-diag-lines">
                                                    <span>{format!("Created: {}", format_ts_utc(acc.created_at))}</span>
                                                    <span>{format!("Last login: {}", format_ts_utc(acc.last_login))}</span>
                                                </div>
                                            </div>

                                            <div class="adm-diag-box">
                                                <span class="adm-diag-k">"Terms Acceptance"</span>
                                                <div class="adm-chips">
                                                    <span class=terms_cls>{terms_badge}</span>
                                                    <span class="adm-badge">
                                                        {accepted_terms_ver
                                                            .map(|v| format!("Accepted v{v}"))
                                                            .unwrap_or_else(|| "Never".to_string())}
                                                    </span>
                                                    {current_terms_ver.map(|cur| view! {
                                                        <span class="adm-sub">{format!("(site v{cur})")}</span>
                                                    })}
                                                </div>
                                                {accepted_terms_at.map(|ts| view! {
                                                    <span class="adm-sub">{format_ts_utc(ts)}</span>
                                                })}
                                                {terms_digest_note.map(|dig| view! {
                                                    <span class="adm-mono adm-sub">{dig}</span>
                                                })}
                                            </div>
                                        </div>

                                        {inspect.filter(|i| !i.holds.items.is_empty()).map(|ins| view! {
                                            <div class="adm-table-wrap">
                                                <table class="adm-table adm-table--compact">
                                                    <thead>
                                                        <tr>
                                                            <th>"Hold ID"</th>
                                                            <th>"Kind"</th>
                                                            <th>"Source"</th>
                                                            <th>"Cost"</th>
                                                            <th>"Path"</th>
                                                            <th>"Created"</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        {ins.holds.items.iter().map(|h| view! {
                                                            <tr>
                                                                <td class="adm-mono">{truncate_middle(&h.hold_id, 8, 6)}</td>
                                                                <td><span class="adm-badge">{h.kind.clone()}</span></td>
                                                                <td>{h.source.clone()}</td>
                                                                <td class="adm-mono adm-num">{format_number(h.cost)}</td>
                                                                <td class="adm-mono">{truncate_middle(&h.path, 22, 12)}</td>
                                                                <td>{format_ts_utc(h.created_at)}</td>
                                                            </tr>
                                                        }).collect_view()}
                                                    </tbody>
                                                </table>
                                            </div>
                                        })}
                                    </section>
                                </div>
                            }.into_any()
                        }

                        // ===============================================================
                        // TAB 2: IDENTITIES & SECURITY
                        // ===============================================================
                        ModalTab::Security => {
                            let Some(acc) = current_account.get() else {
                                return view! { <div class="adm-empty-card">"Loading…"</div> }.into_any();
                            };
                            let det = detail.get();
                            let inspect = det.as_ref().and_then(|d| d.inspect.as_ref());
                            let saf = safety.get();
                            let now = now_epoch_secs() as i64;
                            let (age_lbl, age_cls) =
                                account_age_badge(&acc.identities, acc.live_status.as_ref(), now);

                            view! {
                                <div class="adm-stack">
                                    // Merged target banner
                                    {acc.merged_into.clone().map(|target| {
                                        let jump_target = target.clone();
                                        view! {
                                            <div class="adm-inline-warn adm-inline-warn--action">
                                                <span>{format!("This account was merged into {target}.")}</span>
                                                <button
                                                    type="button"
                                                    class="adm-btn adm-btn--sm"
                                                    on:click=move |_| on_select_account.run(jump_target.clone())
                                                >
                                                    "Open Preserved Account →"
                                                </button>
                                            </div>
                                        }
                                    })}

                                    // Linked Identities
                                    <section class="adm-subcard">
                                        <div class="adm-card-head">
                                            <h3>{format!("Linked Identities ({})", acc.identities.len())}</h3>
                                        </div>
                                        {if acc.identities.is_empty() {
                                            view! { <p class="adm-sub">"No linked identities recorded in user_identities."</p> }.into_any()
                                        } else {
                                            view! {
                                                <div class="adm-identity-grid">
                                                    {acc.identities.iter().map(|id| {
                                                        let iss_sub = format!("{} / {}", id.issuer, id.subject);
                                                        let iss_sub_copy = iss_sub.clone();
                                                        let is_expired = identity_assurance_expired(id, now);
                                                        let assurance_cls = if is_expired {
                                                            "adm-badge adm-badge--err"
                                                        } else {
                                                            assurance_badge_cls(&id.assurance_level)
                                                        };
                                                        view! {
                                                            <div class="adm-identity-card">
                                                                <div class="adm-identity-top">
                                                                    <div class="adm-chips">
                                                                        <strong>{id.provider_id.clone()}</strong>
                                                                        <span class=if id.purpose == "login" { "adm-badge adm-badge--info" } else { "adm-badge" }>
                                                                            {id.purpose.clone()}
                                                                        </span>
                                                                        <span class=assurance_cls>
                                                                            {id.assurance_level.clone()}
                                                                        </span>
                                                                        {is_expired.then(|| view! {
                                                                            <span class="adm-badge adm-badge--err">"Assurance Expired"</span>
                                                                        })}
                                                                    </div>
                                                                    <button
                                                                        type="button"
                                                                        class="adm-btn adm-btn--sm"
                                                                        on:click=move |_| copy_chip("issuer / subject", iss_sub_copy.clone())
                                                                    >
                                                                        "Copy"
                                                                    </button>
                                                                </div>
                                                                {id.label.clone().map(|lbl| view! {
                                                                    <div class="adm-sub">{format!("Label: {lbl}")}</div>
                                                                })}
                                                                {id.verified_email.clone().map(|em| view! {
                                                                    <div class="adm-sub">{format!("Verified email: {em}")}</div>
                                                                })}
                                                                <div class="adm-mono adm-identity-sub">{iss_sub}</div>
                                                                <div class="adm-identity-meta">
                                                                    <span>{format!("Linked: {}", format_ts_utc(id.created_at))}</span>
                                                                    {id.assurance_method.clone().map(|m| view! {
                                                                        <span>{format!("Method: {m}")}</span>
                                                                    })}
                                                                    {id.assurance_verified_at.map(|ts| view! {
                                                                        <span>{format!("Verified: {}", format_ts_utc(ts))}</span>
                                                                    })}
                                                                    {id.assurance_expires_at.map(|ts| view! {
                                                                        <span>{if ts <= 0 {
                                                                            "Expires: unset / expired".to_string()
                                                                        } else {
                                                                            format!("Expires: {}", format_ts_utc(ts))
                                                                        }}</span>
                                                                    })}
                                                                </div>
                                                            </div>
                                                        }
                                                    }).collect_view()}
                                                </div>
                                            }.into_any()
                                        }}
                                    </section>

                                    // Safety & Age State
                                    <section class="adm-subcard">
                                        <h3>"Safety & Age State (Policy v3)"</h3>
                                        <div class="adm-chips">
                                            <span class=age_cls>{format!("Age: {age_lbl}")}</span>
                                            {inspect.map(|ins| view! {
                                                <span class="adm-badge">{format!("pref_version: {}", ins.safety_state.pref_version)}</span>
                                                <span class=if ins.safety_state.self_attested_18 { "adm-badge adm-badge--ok" } else { "adm-badge" }>
                                                    {if ins.safety_state.self_attested_18 { "Self-attested 18+: Yes" } else { "Self-attested 18+: No" }}
                                                </span>
                                            })}
                                        </div>
                                        {if let Some(ins) = inspect {
                                            if ins.safety_state.enabled_switchers.is_empty() {
                                                view! { <p class="adm-sub">"No optional Policy v3 switchers enabled for this account."</p> }.into_any()
                                            } else {
                                                view! {
                                                    <div class="adm-chips">
                                                        {ins.safety_state.enabled_switchers.iter().map(|sw| {
                                                            let (cls, text) = match saf.as_ref() {
                                                                Some(s) => {
                                                                    let p_info = s
                                                                        .policies
                                                                        .iter()
                                                                        .find(|p| p.id == sw.id)
                                                                        .map(|p| {
                                                                            (
                                                                                p.name.as_str(),
                                                                                p.grant_generation,
                                                                                p.enabled,
                                                                                p.bypass.include_switcher,
                                                                            )
                                                                        });
                                                                    switcher_security_badge(
                                                                        &sw.id,
                                                                        sw.grant_generation,
                                                                        p_info,
                                                                    )
                                                                }
                                                                None => (
                                                                    "adm-badge",
                                                                    format!("{}@{}", sw.id, sw.grant_generation),
                                                                ),
                                                            };
                                                            view! {
                                                                <span class=cls>{text}</span>
                                                            }
                                                        }).collect_view()}
                                                    </div>
                                                }.into_any()
                                            }
                                        } else {
                                            view! { <p class="adm-sub">"Switchers available when DO /admin-inspect responds."</p> }.into_any()
                                        }}
                                    </section>

                                    // Active & Recent Sessions
                                    <section class="adm-subcard">
                                        <div class="adm-card-head">
                                            <div>
                                                <h3>
                                                    {match inspect {
                                                        Some(ins) => {
                                                            let shown = ins.sessions.len();
                                                            match ins.total_sessions_count {
                                                                Some(total) if total > shown as u64 => format!(
                                                                    "Active & Recent Sessions ({} active · showing latest {shown} of {total})",
                                                                    ins.active_session_count
                                                                ),
                                                                Some(total) => format!(
                                                                    "Active & Recent Sessions ({} active · {total} recorded)",
                                                                    ins.active_session_count
                                                                ),
                                                                None if shown >= 25 => format!(
                                                                    "Active & Recent Sessions ({} active · showing latest {shown})",
                                                                    ins.active_session_count
                                                                ),
                                                                None => format!(
                                                                    "Active & Recent Sessions ({} active)",
                                                                    ins.active_session_count
                                                                ),
                                                            }
                                                        }
                                                        None => "Active & Recent Sessions".to_string(),
                                                    }}
                                                </h3>
                                                {inspect.map(|ins| view! {
                                                    <p class="adm-sub">
                                                        {if ins.revoked_all_before > 0 {
                                                            format!("Legacy cutover cookies invalidated at {}", format_ts_utc(ins.revoked_all_before as i64))
                                                        } else {
                                                            "Legacy cutover cookies: not invalidated (revoked_all_before = 0)".to_string()
                                                        }}
                                                    </p>
                                                })}
                                            </div>
                                            <button
                                                type="button"
                                                class="adm-btn adm-btn--sm adm-btn--warn-outline"
                                                disabled=move || busy.get()
                                                on:click=move |_| on_revoke_session(None)
                                            >
                                                "Revoke All Sessions"
                                            </button>
                                        </div>

                                        {if let Some(ins) = inspect {
                                            if ins.sessions.is_empty() {
                                                view! { <p class="adm-sub">"No v2 sessions recorded in this Durable Object."</p> }.into_any()
                                            } else {
                                                view! {
                                                    <div class="adm-table-wrap">
                                                        <table class="adm-table adm-table--compact">
                                                            <thead>
                                                                <tr>
                                                                    <th>"SID"</th>
                                                                    <th>"Method"</th>
                                                                    <th>"Assurance"</th>
                                                                    <th>"Created"</th>
                                                                    <th>"Expires"</th>
                                                                    <th>"Status"</th>
                                                                    <th>"Action"</th>
                                                                </tr>
                                                            </thead>
                                                            <tbody>
                                                                {ins.sessions.iter().map(|s| {
                                                                    let sid_val = s.sid.clone();
                                                                    let (st_lbl, st_cls) = if s.active {
                                                                        ("Active", "adm-badge adm-badge--ok")
                                                                    } else if s.revoked_at.is_some() {
                                                                        ("Revoked", "adm-badge adm-badge--err")
                                                                    } else {
                                                                        ("Expired", "adm-badge")
                                                                    };
                                                                    view! {
                                                                        <tr>
                                                                            <td class="adm-mono" title=s.sid.clone()>{truncate_middle(&s.sid, 8, 6)}</td>
                                                                            <td>
                                                                                <div>{s.auth_method.clone()}</div>
                                                                                <div class="adm-mono adm-sub">{truncate_middle(&s.identity_key, 12, 8)}</div>
                                                                            </td>
                                                                            <td>
                                                                                <span class=assurance_badge_cls(&s.assurance_level)>{s.assurance_level.clone()}</span>
                                                                                {s.strict_age_ok.then(|| view! {
                                                                                    <span class="adm-badge adm-badge--ok" style="margin-left: 4px;">"strict"</span>
                                                                                })}
                                                                            </td>
                                                                            <td>{format_ts_utc(s.created_at as i64)}</td>
                                                                            <td>{format_ts_utc(s.expires_at as i64)}</td>
                                                                            <td><span class=st_cls>{st_lbl}</span></td>
                                                                            <td>
                                                                                {s.active.then(|| view! {
                                                                                    <button
                                                                                        type="button"
                                                                                        class="adm-btn adm-btn--sm adm-btn--danger"
                                                                                        disabled=move || busy.get()
                                                                                        on:click=move |_| on_revoke_session(Some(sid_val.clone()))
                                                                                    >
                                                                                        "Revoke"
                                                                                    </button>
                                                                                })}
                                                                            </td>
                                                                        </tr>
                                                                    }
                                                                }).collect_view()}
                                                            </tbody>
                                                        </table>
                                                    </div>
                                                }.into_any()
                                            }
                                        } else {
                                            view! { <p class="adm-sub">"Loading sessions…"</p> }.into_any()
                                        }}
                                    </section>

                                    // Account Merge Lineage
                                    <section class="adm-subcard">
                                        <h3>
                                            {match det.as_ref().map(|d| d.merges.len()) {
                                                Some(n) if n >= 25 => format!("Account Merge Lineage (showing latest {n})"),
                                                Some(n) if n > 0 => format!("Account Merge Lineage ({n})"),
                                                _ => "Account Merge Lineage".to_string(),
                                            }}
                                        </h3>
                                        {if let Some(d) = det.as_ref() {
                                            if d.merges.is_empty() {
                                                view! { <p class="adm-sub">"No account merges recorded for this user."</p> }.into_any()
                                            } else {
                                                let cur_id = acc.id.clone();
                                                view! {
                                                    <div class="adm-stack" style="gap: 8px;">
                                                        {d.merges.iter().map(|m| {
                                                            let is_preserved = m.preserved_user_id == cur_id;
                                                            let partner_id = if is_preserved {
                                                                m.abandoned_user_id.clone()
                                                            } else {
                                                                m.preserved_user_id.clone()
                                                            };
                                                            let partner_role = if is_preserved { "Abandoned" } else { "Preserved" };
                                                            let jump_id = partner_id.clone();
                                                            view! {
                                                                <div class="adm-merge-row">
                                                                    <div class="adm-chips">
                                                                        <span class=if is_preserved { "adm-badge adm-badge--ok" } else { "adm-badge adm-badge--warn" }>
                                                                            {if is_preserved { "Preserved Account" } else { "Abandoned Account" }}
                                                                        </span>
                                                                        <span class="adm-badge">{m.status.clone()}</span>
                                                                        <span class="adm-mono adm-sub">{m.merge_id.clone()}</span>
                                                                    </div>
                                                                    <div class="adm-merge-details">
                                                                        <span>{format!("Credits moved: {} pts (+ {} refund) · Forfeited: {} free · {} identities · Favorites: {}",
                                                                            format_number(m.paid_credits_moved),
                                                                            format_number(m.plan_refund_moved),
                                                                            format_number(m.free_credits_forfeited),
                                                                            m.identities_moved,
                                                                            m.favorites_mode
                                                                        )}</span>
                                                                        <span class="adm-sub">{format_ts_utc(m.completed_at.unwrap_or(m.created_at))}</span>
                                                                    </div>
                                                                    <div>
                                                                        <button
                                                                            type="button"
                                                                            class="adm-link-btn"
                                                                            on:click=move |_| on_select_account.run(jump_id.clone())
                                                                        >
                                                                            {format!("Open {partner_role}: {} →", truncate_middle(&partner_id, 14, 8))}
                                                                        </button>
                                                                    </div>
                                                                </div>
                                                            }
                                                        }).collect_view()}
                                                    </div>
                                                }.into_any()
                                            }
                                        } else {
                                            view! { <p class="adm-sub">"Loading merge history…"</p> }.into_any()
                                        }}
                                    </section>
                                </div>
                            }.into_any()
                        }

                        // ===============================================================
                        // TAB 3: BILLING & ACTIVITY
                        // ===============================================================
                        ModalTab::Billing => {
                            let det = detail.get();
                            let inspect = det.as_ref().and_then(|d| d.inspect.as_ref());

                            view! {
                                <div class="adm-stack">
                                    // Per-Account Payments
                                    <section class="adm-subcard">
                                        <h3>
                                            {match det.as_ref().map(|d| d.payments.len()) {
                                                Some(n) if n >= 50 => format!("Account Payments (showing latest {n})"),
                                                Some(n) => format!("Account Payments ({n})"),
                                                None => "Account Payments".to_string(),
                                            }}
                                        </h3>
                                        {if let Some(d) = det.as_ref() {
                                            if d.payments.is_empty() {
                                                view! { <p class="adm-sub">"No on-chain top-up payments recorded for this account."</p> }.into_any()
                                            } else {
                                                view! {
                                                    <div class="adm-table-wrap">
                                                        <table class="adm-table adm-table--compact">
                                                            <thead>
                                                                <tr>
                                                                    <th>"Tx Hash"</th>
                                                                    <th>"Asset"</th>
                                                                    <th>"Amount"</th>
                                                                    <th>"Points"</th>
                                                                    <th>"Status"</th>
                                                                    <th>"Time"</th>
                                                                </tr>
                                                            </thead>
                                                            <tbody>
                                                                {d.payments.iter().map(|p| {
                                                                    let hash_copy = p.tx_hash.clone();
                                                                    let explorer = tx_explorer_url(&p.chain, &p.tx_hash);
                                                                    let formatted_amt = format_token_amount(&p.chain, &p.token, &p.amount);
                                                                    view! {
                                                                        <tr>
                                                                            <td>
                                                                                <div class="adm-tx-cell">
                                                                                    <span class="adm-mono" title=p.tx_hash.clone()>
                                                                                        {truncate_middle(&p.tx_hash, 10, 8)}
                                                                                    </span>
                                                                                    <button
                                                                                        type="button"
                                                                                        class="adm-mini-btn"
                                                                                        on:click=move |_| copy_chip("Tx hash", hash_copy.clone())
                                                                                    >
                                                                                        "Copy"
                                                                                    </button>
                                                                                    {explorer.map(|url| view! {
                                                                                        <a
                                                                                            class="adm-link"
                                                                                            href=url
                                                                                            target="_blank"
                                                                                            rel="noopener noreferrer"
                                                                                        >
                                                                                            "Explorer ↗"
                                                                                        </a>
                                                                                    })}
                                                                                </div>
                                                                            </td>
                                                                            <td>{format!("{} / {}", p.chain, p.token.to_uppercase())}</td>
                                                                            <td class="adm-mono adm-num">{formatted_amt}</td>
                                                                            <td class="adm-mono adm-num">{format!("{} pts", format_points_str(&p.points))}</td>
                                                                            <td><span class=payment_status_badge_cls(&p.status)>{p.status.clone()}</span></td>
                                                                            <td>{format_ts_utc(p.created_at)}</td>
                                                                        </tr>
                                                                    }
                                                                }).collect_view()}
                                                            </tbody>
                                                        </table>
                                                    </div>
                                                }.into_any()
                                            }
                                        } else {
                                            view! { <p class="adm-sub">"Loading payment history…"</p> }.into_any()
                                        }}
                                    </section>

                                    // Likes Breakdown + Content Reports
                                    <div class="adm-grid-2">
                                        <section class="adm-subcard">
                                            <h3>"Likes Breakdown"</h3>
                                            {if let Some(d) = det.as_ref() {
                                                view! {
                                                    <div class="adm-chips">
                                                        <span class="adm-badge adm-badge--info">{format!("Posts: {}", format_number(d.likes.post))}</span>
                                                        <span class="adm-badge adm-badge--info">{format!("Images: {}", format_number(d.likes.image))}</span>
                                                        <span class="adm-badge adm-badge--info">{format!("Videos: {}", format_number(d.likes.video))}</span>
                                                        <span class="adm-badge adm-badge--ok">{format!("Total: {}", format_number(d.likes.total))}</span>
                                                    </div>
                                                }.into_any()
                                            } else {
                                                view! { <p class="adm-sub">"Loading…"</p> }.into_any()
                                            }}
                                        </section>

                                        <section class="adm-subcard">
                                            <h3>
                                                {match det.as_ref().map(|d| d.reports.len()) {
                                                    Some(n) if n >= 20 => format!("Content Reports Filed (showing latest {n})"),
                                                    Some(n) => format!("Content Reports Filed ({n})"),
                                                    None => "Content Reports Filed".to_string(),
                                                }}
                                            </h3>
                                            {if let Some(d) = det.as_ref() {
                                                if d.reports.is_empty() {
                                                    view! { <p class="adm-sub">"No content reports filed by this account."</p> }.into_any()
                                                } else {
                                                    view! {
                                                        <div class="adm-stack" style="gap: 6px;">
                                                            {d.reports.iter().map(|r| view! {
                                                                <div class="adm-mini-report">
                                                                    <div class="adm-chips">
                                                                        <span class=report_status_badge_cls(&r.status)>{r.status.clone()}</span>
                                                                        <strong>{format!("{} #{}", r.target_kind, r.target_id)}</strong>
                                                                        <span class="adm-badge">{r.reason.clone()}</span>
                                                                    </div>
                                                                    {r.note.clone().filter(|n| !n.trim().is_empty()).map(|n| view! {
                                                                        <div class="adm-sub">{n}</div>
                                                                    })}
                                                                    <div class="adm-sub">
                                                                        {format!(
                                                                            "Filed {}{}",
                                                                            format_ts_utc(r.created_at),
                                                                            r.resolved_by.as_deref().map(|by| format!(" · resolved by {by}")).unwrap_or_default()
                                                                        )}
                                                                    </div>
                                                                </div>
                                                            }).collect_view()}
                                                        </div>
                                                    }.into_any()
                                                }
                                            } else {
                                                view! { <p class="adm-sub">"Loading…"</p> }.into_any()
                                            }}
                                        </section>
                                    </div>

                                    // Per-User Admin Audit Log
                                    <section class="adm-subcard">
                                        <h3>
                                            {match inspect {
                                                Some(ins) => {
                                                    let shown = ins.admin_events.len();
                                                    match ins.total_admin_events_count {
                                                        Some(total) if total > shown as u64 => format!(
                                                            "Per-User Admin Audit Log (showing latest {shown} of {total})"
                                                        ),
                                                        Some(total) => format!("Per-User Admin Audit Log ({total})"),
                                                        None if shown >= 50 => format!(
                                                            "Per-User Admin Audit Log (showing latest {shown})"
                                                        ),
                                                        None => format!("Per-User Admin Audit Log ({shown})"),
                                                    }
                                                }
                                                None => "Per-User Admin Audit Log".to_string(),
                                            }}
                                        </h3>
                                        {if let Some(ins) = inspect {
                                            if ins.admin_events.is_empty() {
                                                view! { <p class="adm-sub">"No admin actions logged in this account's Durable Object yet."</p> }.into_any()
                                            } else {
                                                view! {
                                                    <div class="adm-table-wrap">
                                                        <table class="adm-table adm-table--compact">
                                                            <thead>
                                                                <tr>
                                                                    <th>"Action"</th>
                                                                    <th>"Actor"</th>
                                                                    <th>"Details"</th>
                                                                    <th>"Time"</th>
                                                                </tr>
                                                            </thead>
                                                            <tbody>
                                                                {ins.admin_events.iter().map(|ev| {
                                                                    let (sub_badge, summary) = format_admin_event_summary(ev);
                                                                    view! {
                                                                        <tr>
                                                                            <td>
                                                                                <div class="adm-chips">
                                                                                    <span class="adm-badge">{ev.action.clone()}</span>
                                                                                    {sub_badge.map(|(lbl, cls)| view! {
                                                                                        <span class=cls>{lbl}</span>
                                                                                    })}
                                                                                </div>
                                                                            </td>
                                                                            <td class="adm-mono">{ev.actor.clone()}</td>
                                                                            <td>{summary}</td>
                                                                            <td>{format_ts_utc(ev.created_at)}</td>
                                                                        </tr>
                                                                    }
                                                                }).collect_view()}
                                                            </tbody>
                                                        </table>
                                                    </div>
                                                }.into_any()
                                            }
                                        } else {
                                            view! { <p class="adm-sub">"Admin audit log requires DO /admin-inspect."</p> }.into_any()
                                        }}
                                    </section>
                                </div>
                            }.into_any()
                        }

                        // ===============================================================
                        // TAB 4: ACTIONS
                        // ===============================================================
                        ModalTab::Actions => {
                            let Some(acc) = current_account.get() else {
                                return view! { <div class="adm-empty-card">"Loading…"</div> }.into_any();
                            };
                            let det = detail.get();
                            let inspect = det.as_ref().and_then(|d| d.inspect.as_ref());
                            let ov = overview.get();
                            let ppu = ov.as_ref().map(|o| o.access.points_per_usd).unwrap_or(10_000);
                            let live = acc.live_status.as_ref();

                            let is_merged = acc.merged_into.is_some()
                                || live.is_some_and(|s| s.merged_into.is_some());
                            let is_suspended = live.is_some_and(|s| s.suspended);
                            let locked = is_merged || is_suspended;

                            let cur_balance = live.map(|s| s.balance).unwrap_or(0);
                            let cur_paid_media = live.is_some_and(|s| s.allow_paid_media);
                            let active_refund_total = inspect
                                .map(|i| i.credits.prorated_refund_total)
                                .unwrap_or(0);
                            let active_plan_paid = inspect
                                .map(|i| i.credits.plan_paid)
                                .unwrap_or(0);
                            let has_active_paid_plan =
                                acc.plan.is_some() && (active_refund_total > 0 || active_plan_paid > 0);
                            let is_banned = acc.banned;
                            let merged_target = acc
                                .merged_into
                                .clone()
                                .or_else(|| live.and_then(|s| s.merged_into.clone()));

                            view! {
                                <div class="adm-stack">
                                    // Merged / Suspended Guard Banner
                                    {locked.then(|| {
                                        let jump = merged_target.clone();
                                        view! {
                                            <div class="adm-alert adm-alert--warn" role="alert">
                                                <div class="adm-inline-warn--action">
                                                    <span>
                                                        {if let Some(ref target) = merged_target {
                                                            format!("This account is closed & merged into {target}. Balance, plan, billing, and ban mutations are disabled.")
                                                        } else {
                                                            "This account is suspended. Balance, plan, billing, and ban mutations are disabled.".to_string()
                                                        }}
                                                    </span>
                                                    {jump.map(|t| view! {
                                                        <button
                                                            type="button"
                                                            class="adm-btn adm-btn--sm"
                                                            on:click=move |_| on_select_account.run(t.clone())
                                                        >
                                                            "Jump to Preserved Account →"
                                                        </button>
                                                    })}
                                                </div>
                                            </div>
                                        }
                                    })}

                                    // 1. Adjust Points Balance (Standard vs Airdrop)
                                    <section class="adm-subcard">
                                        <h3>"Adjust Points Balance"</h3>
                                        <form class="adm-stack" style="gap: 12px;" on:submit=on_apply_credit>
                                            <div class="adm-grid-2">
                                                <label class="adm-radio-card">
                                                    <input
                                                        type="radio"
                                                        name="adm-credit-type"
                                                        value="standard"
                                                        disabled=locked
                                                        prop:checked=move || credit_type.get() == "standard"
                                                        on:change=move |_| {
                                                            credit_type.set("standard".to_string());
                                                        }
                                                    />
                                                    <div class="adm-radio-copy">
                                                        <strong>"Standard / Paid"</strong>
                                                        <small>"Counted toward paid balance; transferable on account merge."</small>
                                                    </div>
                                                </label>
                                                <label class="adm-radio-card">
                                                    <input
                                                        type="radio"
                                                        name="adm-credit-type"
                                                        value="airdrop"
                                                        disabled=locked
                                                        prop:checked=move || credit_type.get() == "airdrop"
                                                        on:change=move |_| {
                                                            credit_type.set("airdrop".to_string());
                                                        }
                                                    />
                                                    <div class="adm-radio-copy">
                                                        <strong>"Airdrop — Promotional, Free & Transferable"</strong>
                                                        <small>"Tracked separately from paid revenue (airdrop_balance), yet preserved on account merge."</small>
                                                    </div>
                                                </label>
                                            </div>

                                            <div class="adm-preset-row">
                                                <span class="adm-field-hint">"Quick presets:"</span>
                                                {[1_000i64, 5_000, 10_000, -1_000].into_iter().map(|val| {
                                                    let label = if val > 0 {
                                                        format!("+{}", format_number(val))
                                                    } else {
                                                        format_number(val)
                                                    };
                                                    view! {
                                                        <button
                                                            type="button"
                                                            class="adm-btn adm-btn--sm"
                                                            disabled=move || locked || busy.get()
                                                            on:click=move |_| {
                                                                credit_points_raw.set(val.to_string());
                                                            }
                                                        >
                                                            {label}
                                                        </button>
                                                    }
                                                }).collect_view()}
                                            </div>

                                            <div class="adm-inline-form">
                                                <label class="adm-field">
                                                    <span>"Points delta (negative deducts)"</span>
                                                    <input
                                                        type="number"
                                                        disabled=locked
                                                        prop:value=move || credit_points_raw.get()
                                                        on:input=move |ev| {
                                                            credit_points_raw.set(event_target_value(&ev));
                                                        }
                                                    />
                                                </label>
                                                <label class="adm-field" style="flex: 2 1 220px;">
                                                    <span>"Reason (recorded in DO admin_events, max 300 chars)"</span>
                                                    <input
                                                        type="text"
                                                        maxlength="300"
                                                        disabled=locked
                                                        placeholder="Support adjustment or promo airdrop…"
                                                        prop:value=move || credit_reason.get()
                                                        on:input=move |ev| {
                                                            credit_reason.set(event_target_value(&ev));
                                                        }
                                                    />
                                                    {move || {
                                                        let char_len = credit_reason.get().trim().chars().count();
                                                        let cls = if char_len > 300 {
                                                            "adm-sub adm-badge--err"
                                                        } else {
                                                            "adm-field-hint"
                                                        };
                                                        (char_len > 240).then(|| view! {
                                                            <span class=cls>
                                                                {format!("{char_len} / 300 chars")}
                                                            </span>
                                                        })
                                                    }}
                                                </label>
                                                <button
                                                    type="submit"
                                                    class="adm-btn adm-btn--primary"
                                                    disabled=move || {
                                                        locked
                                                            || busy.get()
                                                            || parse_credit_points(&credit_points_raw.get()).is_none()
                                                            || credit_reason.get().trim().chars().count() > 300
                                                    }
                                                >
                                                    {move || if credit_type.get() == "airdrop" {
                                                        "Apply Airdrop"
                                                    } else {
                                                        "Apply Credit"
                                                    }}
                                                </button>
                                            </div>

                                            // Live Resulting-Balance Preview
                                            {move || {
                                                if let Some(delta) = parse_credit_points(&credit_points_raw.get()) {
                                                    let next_bal = cur_balance.saturating_add(delta).max(0);
                                                    let delta_usd = format_usd_from_points(delta, ppu)
                                                        .map(|u| format!(" ({u})"))
                                                        .unwrap_or_default();
                                                    let next_usd = format_usd_from_points(next_bal, ppu)
                                                        .map(|u| format!(" ≈ {u}"))
                                                        .unwrap_or_default();
                                                    let sign = if delta >= 0 { "+" } else { "" };
                                                    let bucket_note = if credit_type.get() == "airdrop" {
                                                        "Airdrop bucket (free & transferable)"
                                                    } else {
                                                        "Standard / paid bucket"
                                                    };
                                                    view! {
                                                        <div class="adm-preview-bar">
                                                            <span>
                                                                <strong>"Preview: "</strong>
                                                                {format!(
                                                                    "{} pts → {} pts ({sign}{} pts{delta_usd}{next_usd}) · {bucket_note}",
                                                                    format_number(cur_balance),
                                                                    format_number(next_bal),
                                                                    format_number(delta)
                                                                )}
                                                            </span>
                                                        </div>
                                                    }.into_any()
                                                } else {
                                                    view! {
                                                        <div class="adm-preview-bar">
                                                            <span class="adm-sub">
                                                                "Enter a non-zero integer points delta to preview the balance change."
                                                            </span>
                                                        </div>
                                                    }.into_any()
                                                }
                                            }}
                                        </form>
                                    </section>

                                    // 2. Update Subscription Plan
                                    <section class="adm-subcard">
                                        <h3>"Update Subscription Plan"</h3>
                                        {has_active_paid_plan.then(|| view! {
                                            <div class="adm-inline-warn">
                                                {format!(
                                                    "Prorated refund notice: this account has an active paid plan (remaining value ≈ {} pts). Changing or revoking it will refund that prorated balance to the user.",
                                                    format_number(active_refund_total)
                                                )}
                                            </div>
                                        })}
                                        <form class="adm-stack" style="gap: 10px;" on:submit=on_apply_plan>
                                            <div class="adm-inline-form">
                                                <label class="adm-field">
                                                    <span>"Plan"</span>
                                                    <select
                                                        disabled=locked
                                                        prop:value=move || plan_choice.get()
                                                        on:change=move |ev| {
                                                            plan_choice.set(event_target_value(&ev));
                                                        }
                                                    >
                                                        <option value="none">"None (Free / PAYG)"</option>
                                                        <option value="basic">"Basic"</option>
                                                        <option value="pro">"Pro"</option>
                                                    </select>
                                                </label>
                                                <label class="adm-field">
                                                    <span>"Duration (days)"</span>
                                                    <input
                                                        type="number"
                                                        min="1"
                                                        max="3650"
                                                        disabled=move || locked || plan_choice.get() == "none"
                                                        prop:value=move || plan_days_raw.get()
                                                        on:input=move |ev| {
                                                            plan_days_raw.set(event_target_value(&ev));
                                                        }
                                                    />
                                                </label>
                                                <button
                                                    type="submit"
                                                    class="adm-btn"
                                                    disabled=move || {
                                                        locked
                                                            || busy.get()
                                                            || (plan_choice.get() != "none"
                                                                && parse_plan_days(&plan_days_raw.get()).is_none())
                                                    }
                                                >
                                                    "Update Plan"
                                                </button>
                                            </div>

                                            {move || (plan_choice.get() != "none").then(|| view! {
                                                <div class="adm-preset-row">
                                                    <span class="adm-field-hint">"Duration presets:"</span>
                                                    {[7u32, 30, 90, 365].into_iter().map(|d| view! {
                                                        <button
                                                            type="button"
                                                            class="adm-btn adm-btn--sm"
                                                            disabled=move || locked || busy.get()
                                                            on:click=move |_| {
                                                                plan_days_raw.set(d.to_string());
                                                            }
                                                        >
                                                            {format!("{d}d")}
                                                        </button>
                                                    }).collect_view()}
                                                </div>
                                            })}

                                            <div class="adm-preview-bar">
                                                {move || {
                                                    let pl = plan_choice.get();
                                                    if pl == "none" {
                                                        "Preview: Immediately clears subscription plan and reverts to Free / PAYG.".to_string()
                                                    } else if let Some(days) = parse_plan_days(&plan_days_raw.get()) {
                                                        let exp = now_epoch_secs().saturating_add(u64::from(days) * 86_400);
                                                        format!(
                                                            "Preview: Grants {} for {days} day(s) — expires {}",
                                                            pl.to_uppercase(),
                                                            format_ts_utc(exp as i64)
                                                        )
                                                    } else {
                                                        "Enter a valid duration between 1 and 3,650 days.".to_string()
                                                    }
                                                }}
                                            </div>
                                        </form>
                                    </section>

                                    // 3. Billing Preferences
                                    <section class="adm-subcard">
                                        <h3>"Billing Preferences"</h3>
                                        <ToggleSwitch
                                            checked=Signal::derive(move || cur_paid_media)
                                            disabled=Signal::derive(move || locked || busy.get())
                                            on_change=Callback::new(on_toggle_paid_media)
                                            label="Allow spending PAYG points on images & videos"
                                            description="When enabled, media views draw from the account's points balance after daily free allowances and any active subscription window run out."
                                        />
                                    </section>

                                    // 4. Danger Zone (Revoke All Sessions + Two-Step Ban Confirmation)
                                    <section class="adm-subcard adm-subcard--danger">
                                        <h3>"Danger Zone"</h3>
                                        <div class="adm-danger-row" style="margin-top: 0; padding-top: 0; border-top: 0;">
                                            <div style="flex: 1 1 260px;">
                                                <strong>"Revoke All Sessions"</strong>
                                                <p class="adm-sub">
                                                    "Signs out all active v2 sessions and invalidates legacy cookies without banning the account."
                                                </p>
                                            </div>
                                            <button
                                                type="button"
                                                class="adm-btn adm-btn--warn-outline"
                                                disabled=move || busy.get()
                                                on:click=move |_| on_revoke_session(None)
                                            >
                                                "Revoke All Sessions"
                                            </button>
                                        </div>

                                        <div class="adm-danger-row">
                                            <div style="flex: 1 1 260px;">
                                                <strong>{if is_banned { "Unban Account" } else { "Ban & Revoke Sessions" }}</strong>
                                                <p class="adm-sub">
                                                    {if is_banned {
                                                        "Restores account access in UserAccount DO and D1."
                                                    } else {
                                                        "Sets banned=true in UserAccount DO, mirrors to D1, and revokes every active session."
                                                    }}
                                                </p>
                                            </div>
                                            {move || {
                                                if !confirm_ban_step.get() {
                                                    view! {
                                                        <button
                                                            type="button"
                                                            class=if is_banned { "adm-btn" } else { "adm-btn adm-btn--danger" }
                                                            disabled=move || locked || busy.get()
                                                            on:click=move |_| confirm_ban_step.set(true)
                                                        >
                                                            {if is_banned { "Unban Account…" } else { "Ban & Revoke Sessions…" }}
                                                        </button>
                                                    }.into_any()
                                                } else {
                                                    view! {
                                                        <div class="adm-confirm-inline">
                                                            <span class="adm-confirm-prompt">
                                                                {if is_banned { "Confirm unban?" } else { "Confirm ban & session wipe?" }}
                                                            </span>
                                                            <button
                                                                type="button"
                                                                class="adm-btn adm-btn--sm"
                                                                disabled=move || busy.get()
                                                                on:click=move |_| confirm_ban_step.set(false)
                                                            >
                                                                "Cancel"
                                                            </button>
                                                            <button
                                                                type="button"
                                                                class=if is_banned { "adm-btn adm-btn--sm adm-btn--primary" } else { "adm-btn adm-btn--sm adm-btn--danger" }
                                                                disabled=move || locked || busy.get()
                                                                on:click=move |_| on_confirm_ban_toggle(!is_banned)
                                                            >
                                                                {if is_banned { "Confirm Unban" } else { "Confirm Ban" }}
                                                            </button>
                                                        </div>
                                                    }.into_any()
                                                }
                                            }}
                                        </div>
                                    </section>
                                </div>
                            }.into_any()
                        }
                    }}
                </div>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_identity(level: &str, expires_at: Option<i64>) -> IdentitySummary {
        IdentitySummary {
            provider_id: "oidc_test".into(),
            issuer: "https://issuer.example".into(),
            subject: "sub-1".into(),
            purpose: "login".into(),
            label: None,
            verified_email: None,
            assurance_level: level.into(),
            assurance_method: Some("oidc".into()),
            assurance_verified_at: Some(1_700_000_000),
            assurance_expires_at: expires_at,
            created_at: 1_700_000_000,
        }
    }

    #[test]
    fn intent_token_reuses_uuid_across_formatting_edits_and_rotates_on_semantic_change() {
        let key1 = CreditIntentKey {
            user_id: "u1".into(),
            credit_type: "airdrop".into(),
            points: parse_credit_points("5000").unwrap(),
            reason_trimmed: "promo".into(),
        };
        let (tok1, cached1) = resolve_intent_token(None, key1, || "uuid-1".into());
        assert_eq!(tok1, "uuid-1");

        // Formatting-only edit (`"05000"` + trailing spaces in reason) parses to the identical
        // semantic `CreditIntentKey` and MUST reuse `uuid-1` so lost-response retries never duplicate.
        let key_reformatted = CreditIntentKey {
            user_id: "u1".into(),
            credit_type: "airdrop".into(),
            points: parse_credit_points(" 05000 ").unwrap(),
            reason_trimmed: "  promo  ".trim().into(),
        };
        let (tok_retry, cached2) =
            resolve_intent_token(Some(cached1), key_reformatted, || "uuid-should-not-mint".into());
        assert_eq!(tok_retry, "uuid-1");

        // Semantic change (different points or credit type) mints a fresh UUID.
        let key_changed = CreditIntentKey {
            user_id: "u1".into(),
            credit_type: "airdrop".into(),
            points: parse_credit_points("10000").unwrap(),
            reason_trimmed: "promo".into(),
        };
        let (tok2, _) = resolve_intent_token(Some(cached2), key_changed, || "uuid-2".into());
        assert_eq!(tok2, "uuid-2");

        // Same parsed-payload comparison for plan durations (`"30"` vs `"030"`).
        let pkey1 = PlanIntentKey {
            user_id: "u1".into(),
            plan: "pro".into(),
            days: parse_plan_days("30"),
        };
        let (ptok1, pcached1) = resolve_intent_token(None, pkey1, || "plan-uuid-1".into());
        assert_eq!(ptok1, "plan-uuid-1");
        let pkey_reformatted = PlanIntentKey {
            user_id: "u1".into(),
            plan: "pro".into(),
            days: parse_plan_days(" 030 "),
        };
        let (ptok_retry, pcached2) = resolve_intent_token(Some(pcached1), pkey_reformatted, || {
            "plan-uuid-should-not-mint".into()
        });
        assert_eq!(ptok_retry, "plan-uuid-1");
        let pkey_changed = PlanIntentKey {
            user_id: "u1".into(),
            plan: "basic".into(),
            days: parse_plan_days("30"),
        };
        let (ptok2, _) =
            resolve_intent_token(Some(pcached2), pkey_changed, || "plan-uuid-2".into());
        assert_eq!(ptok2, "plan-uuid-2");
    }

    #[test]
    fn assurance_expires_at_zero_is_treated_as_expired_or_unset() {
        let now = 1_750_000_000;
        let zero_exp = sample_identity("verified_18", Some(0));
        assert!(identity_assurance_expired(&zero_exp, now));
        assert_eq!(
            account_age_badge(&[zero_exp], None, now),
            ("18+ Expired", "adm-badge adm-badge--err")
        );

        let future_exp = sample_identity("verified_18", Some(now + 3600));
        assert!(!identity_assurance_expired(&future_exp, now));
        assert_eq!(
            account_age_badge(&[future_exp], None, now),
            ("Verified 18+", "adm-badge adm-badge--ok")
        );

        let no_exp = sample_identity("verified_18", None);
        assert!(!identity_assurance_expired(&no_exp, now));
    }

    #[test]
    fn switcher_security_badge_flags_disabled_include_switcher_and_stale_gen() {
        assert_eq!(
            switcher_security_badge("r18", 2, Some(("NSFW", 2, true, true))),
            ("adm-badge adm-badge--ok", "NSFW (r18@2)".into())
        );
        assert_eq!(
            switcher_security_badge("r18", 2, Some(("NSFW", 2, true, false))),
            (
                "adm-badge adm-badge--warn",
                "NSFW (r18@2) · switcher disabled".into()
            )
        );
        assert_eq!(
            switcher_security_badge("r18", 2, Some(("NSFW", 2, false, true))),
            ("adm-badge adm-badge--warn", "NSFW (r18@2) · disabled".into())
        );
        assert_eq!(
            switcher_security_badge("r18", 1, Some(("NSFW", 2, true, true))),
            ("adm-badge adm-badge--warn", "NSFW (r18@1) · stale gen".into())
        );
        assert_eq!(
            switcher_security_badge("r18", 2, None),
            ("adm-badge adm-badge--err", "r18@2 · removed/unknown".into())
        );
    }
}
