//! Accounts & Payments tab: 6-card KPI strip, filterable `users_v2` list with
//! live Quota & Usage column, accessible 4-tab `AccountManageModal`, and full-featured
//! payments ledger with search, chain/token/status filters, formatted amounts,
//! explorer links, click-through to accounts, and pagination.

use leptos::{ev, prelude::*};
use lets_embed_ui::use_toast_store;
use site_access::AuthProviderId;
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{
        AccountEntryResp, AccountsListResp, DoStatusResp, IdentitySummary, OverviewResp,
        PaymentsListResp, SafetyConfigResp, copy_text_to_clipboard, format_countdown,
        format_number, format_points_str, format_token_amount, format_ts_utc,
        format_usd_from_points, format_usd_from_points_str, get_json, now_epoch_secs,
        truncate_middle, tx_explorer_url, url_encode_component,
    },
    tabs::account_modal::{
        AccountManageModal, account_age_badge, account_plan_label, account_status_badge,
        assurance_badge_cls, payment_status_badge_cls,
    },
};

const PAYMENTS_PAGE_SIZE: usize = 25;

fn identity_is_expired(id: &IdentitySummary, now: i64) -> bool {
    id.assurance_expires_at.is_some_and(|exp| exp > 0 && exp <= now)
}

fn identity_chip_text(id: &IdentitySummary, now: i64) -> String {
    if id.purpose == "payment" {
        format!("{} (pay)", id.provider_id)
    } else {
        let expired = identity_is_expired(id, now);
        match id.assurance_level.as_str() {
            "verified_18" if expired => format!("{} (18+ expired)", id.provider_id),
            "verified_18" => format!("{} (18+)", id.provider_id),
            "provider_self_reported_dob" if expired => format!("{} (DOB expired)", id.provider_id),
            "provider_self_reported_dob" => format!("{} (DOB)", id.provider_id),
            _ => id.provider_id.clone(),
        }
    }
}

fn identity_chip_cls(id: &IdentitySummary, now: i64) -> &'static str {
    if identity_is_expired(id, now)
        && matches!(
            id.assurance_level.as_str(),
            "verified_18" | "provider_self_reported_dob"
        )
    {
        "adm-badge adm-badge--err"
    } else {
        assurance_badge_cls(&id.assurance_level)
    }
}

fn render_quota_usage_cell(plan: Option<&str>, live: Option<&DoStatusResp>) -> impl IntoView + use<> {
    let Some(st) = live else {
        return view! { <span class="adm-sub">"DO offline"</span> }.into_any();
    };
    let has_plan = plan
        .map(str::trim)
        .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
    let daily_total: i64 = st.daily_free_used.values().copied().filter(|&v| v > 0).sum();
    let views_pill = has_plan.then(|| {
        if let Some(v) = st.views_remaining {
            format!("5h views: {}", format_number(v))
        } else {
            "5h views: ∞".to_string()
        }
    });
    let searches_pill = has_plan
        .then(|| st.searches_remaining.map(|s| format!("5h search: {}", format_number(s))))
        .flatten();

    view! {
        <div class="adm-quota-cell">
            <div class="adm-chips">
                {views_pill.map(|lbl| view! {
                    <span class="adm-badge adm-badge--info">{lbl}</span>
                })}
                {searches_pill.map(|lbl| view! {
                    <span class="adm-badge adm-badge--info">{lbl}</span>
                })}
                {(daily_total > 0).then(|| view! {
                    <span class="adm-badge adm-badge--ok">
                        {format!("Free today: {}", format_number(daily_total))}
                    </span>
                })}
            </div>
            <div class="adm-sub">
                {format!("Total views: {}", format_number(st.total_views))}
            </div>
        </div>
    }
    .into_any()
}

#[component]
pub fn AccountsTab(
    overview: RwSignal<Option<OverviewResp>>,
    safety: RwSignal<Option<SafetyConfigResp>>,
    on_mutated: Callback<()>,
) -> impl IntoView {
    let toasts = use_toast_store();

    // Accounts filter state
    let search_q = RwSignal::new(String::new());
    let plan_filter = RwSignal::new("all".to_string());
    let status_filter = RwSignal::new("all".to_string());
    let provider_filter = RwSignal::new("all".to_string());
    let sort_by = RwSignal::new("login_desc".to_string());
    let page = RwSignal::new(1usize);

    let accounts_data = RwSignal::new(Option::<AccountsListResp>::None);
    let selected_account_id = RwSignal::new(Option::<String>::None);
    let loading = RwSignal::new(false);
    let accounts_req_seq = RwSignal::new(0u64);

    // Payments filter & pagination state
    let payments_data = RwSignal::new(Option::<PaymentsListResp>::None);
    let payments_loading = RwSignal::new(false);
    let payments_req_seq = RwSignal::new(0u64);
    let payments_q = RwSignal::new(String::new());
    let payments_chain = RwSignal::new("all".to_string());
    let payments_token = RwSignal::new("all".to_string());
    let payments_status = RwSignal::new("all".to_string());
    let payments_offset = RwSignal::new(0usize);

    let load_accounts = move || {
        let Some(q) = search_q.try_get_untracked() else {
            return;
        };
        let Some(pl) = plan_filter.try_get_untracked() else {
            return;
        };
        let Some(st) = status_filter.try_get_untracked() else {
            return;
        };
        let Some(pv) = provider_filter.try_get_untracked() else {
            return;
        };
        let Some(so) = sort_by.try_get_untracked() else {
            return;
        };
        let Some(pg) = page.try_get_untracked() else {
            return;
        };
        let Some(seq) = accounts_req_seq.try_get_untracked().map(|s| s.wrapping_add(1)) else {
            return;
        };
        let _ = accounts_req_seq.try_set(seq);
        let _ = loading.try_set(true);

        let mut url = format!("/admin/api/accounts?plan={pl}&status={st}&sort={so}&page={pg}");
        if !q.trim().is_empty() {
            url.push_str("&q=");
            url.push_str(&url_encode_component(q.trim()));
        }
        if pv != "all" {
            url.push_str("&provider=");
            url.push_str(&url_encode_component(&pv));
        }

        spawn_local(async move {
            let res = get_json::<AccountsListResp>(&url).await;
            if accounts_req_seq.try_get_untracked() != Some(seq) {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = page.try_set(resp.page.max(1));
                    let _ = accounts_data.try_set(Some(resp));
                }
                Err(err) => {
                    toasts.error("Failed to load accounts", Some(err));
                }
            }
            let _ = loading.try_set(false);
        });
    };

    let load_payments = move || {
        let Some(st) = payments_status.try_get_untracked() else {
            return;
        };
        let Some(ch) = payments_chain.try_get_untracked() else {
            return;
        };
        let Some(tk) = payments_token.try_get_untracked() else {
            return;
        };
        let Some(q) = payments_q.try_get_untracked() else {
            return;
        };
        let Some(off) = payments_offset.try_get_untracked() else {
            return;
        };
        let Some(seq) = payments_req_seq.try_get_untracked().map(|s| s.wrapping_add(1)) else {
            return;
        };
        let _ = payments_req_seq.try_set(seq);
        let _ = payments_loading.try_set(true);

        let mut base_url = format!(
            "/admin/api/payments?status={st}&limit={PAYMENTS_PAGE_SIZE}"
        );
        if ch != "all" {
            base_url.push_str("&chain=");
            base_url.push_str(&url_encode_component(&ch));
        }
        if tk != "all" {
            base_url.push_str("&token=");
            base_url.push_str(&url_encode_component(&tk));
        }
        if !q.trim().is_empty() {
            base_url.push_str("&q=");
            base_url.push_str(&url_encode_component(q.trim()));
        }
        let url = format!("{base_url}&offset={off}");

        spawn_local(async move {
            let res = get_json::<PaymentsListResp>(&url).await;
            if payments_req_seq.try_get_untracked() != Some(seq) {
                return;
            }
            match res {
                Ok(resp) => {
                    let limit = resp.limit.max(1);
                    if resp.total > 0 && resp.payments.is_empty() && resp.offset >= resp.total {
                        let clamped_off = ((resp.total - 1) / limit) * limit;
                        if clamped_off < resp.offset {
                            let _ = payments_offset.try_set(clamped_off);
                            let retry_url = format!("{base_url}&offset={clamped_off}");
                            let retry_res = get_json::<PaymentsListResp>(&retry_url).await;
                            if payments_req_seq.try_get_untracked() != Some(seq) {
                                return;
                            }
                            match retry_res {
                                Ok(clamped_resp) => {
                                    let _ = payments_offset.try_set(clamped_resp.offset);
                                    let _ = payments_data.try_set(Some(clamped_resp));
                                }
                                Err(err) => {
                                    toasts.error("Failed to load payments", Some(err));
                                }
                            }
                            let _ = payments_loading.try_set(false);
                            return;
                        }
                    }
                    let _ = payments_offset.try_set(resp.offset);
                    let _ = payments_data.try_set(Some(resp));
                }
                Err(err) => {
                    toasts.error("Failed to load payments", Some(err));
                }
            }
            let _ = payments_loading.try_set(false);
        });
    };

    Effect::new(move |_| {
        load_accounts();
        load_payments();
    });

    let has_active_account_filters = Memo::new(move |_| {
        !search_q.get().trim().is_empty()
            || plan_filter.get() != "all"
            || status_filter.get() != "all"
            || provider_filter.get() != "all"
            || sort_by.get() != "login_desc"
    });

    let has_active_payment_filters = Memo::new(move |_| {
        !payments_q.get().trim().is_empty()
            || payments_chain.get() != "all"
            || payments_token.get() != "all"
            || payments_status.get() != "all"
    });

    let cached_selected_account = Signal::derive(move || {
        let target = selected_account_id.get()?;
        accounts_data.get().and_then(|d| {
            d.accounts
                .into_iter()
                .find(|a| a.id == target || a.account_do_key == target)
        })
    });

    let on_modal_close = Callback::new(move |()| {
        selected_account_id.set(None);
    });

    let on_modal_select = Callback::new(move |next_id: String| {
        selected_account_id.set(Some(next_id));
    });

    let on_modal_mutated = Callback::new(move |()| {
        load_accounts();
        load_payments();
        on_mutated.run(());
    });

    let copy_tx = move |tx: String| {
        spawn_local(async move {
            match copy_text_to_clipboard(&tx).await {
                Ok(()) => {
                    toasts.success("Copied tx hash", Some(truncate_middle(&tx, 12, 8)));
                }
                Err(err) => {
                    toasts.error("Failed to copy tx hash", Some(err));
                }
            }
        });
    };

    view! {
        <div class="adm-stack">
            // 6-card KPI Strip
            {move || {
                let acc_summary = accounts_data
                    .get()
                    .map(|d| d.summary)
                    .or_else(|| overview.get().map(|o| o.accounts_summary));
                let ov = overview.get();
                acc_summary.map(|s| {
                    let ppu = ov.as_ref().map(|o| o.access.points_per_usd).unwrap_or(10_000);
                    let pay_sum = ov.as_ref().map(|o| o.payments_summary.clone());
                    let topups_val = pay_sum
                        .as_ref()
                        .map(|p| format_number(p.credited_count))
                        .unwrap_or_else(|| "—".to_string());
                    let topups_sub = pay_sum.as_ref().map(|p| {
                        let usd = format_usd_from_points_str(&p.total_points, ppu)
                            .map(|u| format!(" ({u})"))
                            .unwrap_or_default();
                        format!("{} pts{usd}", format_points_str(&p.total_points))
                    });
                    view! {
                        <div class="adm-kpi-row adm-kpi-row--6">
                            <div class="adm-kpi">
                                <span>"Total Accounts"</span>
                                <strong>{format_number(s.total)}</strong>
                            </div>
                            <div class="adm-kpi">
                                <span>"Active"</span>
                                <strong>{format_number(s.active)}</strong>
                                <small class="adm-kpi-sub">"Excludes banned & merged"</small>
                            </div>
                            <div class="adm-kpi">
                                <span>"Banned / Merged"</span>
                                <strong>{format!("{} / {}", format_number(s.banned), format_number(s.merged))}</strong>
                            </div>
                            <div class="adm-kpi">
                                <span>"Basic / Pro"</span>
                                <strong>{format!("{} / {}", format_number(s.basic), format_number(s.pro))}</strong>
                            </div>
                            <div class="adm-kpi">
                                <span>"Multi-Auth / ETH / SOL"</span>
                                <strong>
                                    {format!(
                                        "{} / {} / {}",
                                        format_number(s.multi_auth),
                                        format_number(s.eth),
                                        format_number(s.sol)
                                    )}
                                </strong>
                            </div>
                            <div class="adm-kpi">
                                <span>"Credited Top-ups"</span>
                                <strong>{topups_val}</strong>
                                {topups_sub.map(|sub| view! { <small class="adm-kpi-sub">{sub}</small> })}
                            </div>
                        </div>
                    }
                })
            }}

            // Accounts Table Card
            <section class="adm-card">
                <div class="adm-card-head">
                    <div>
                        <h2>"Accounts"</h2>
                        <p class="adm-sub">
                            "Click any account row to inspect live quotas, 3-way balance split, sessions, merge lineage, audit history, and controls."
                        </p>
                    </div>
                    <button type="button" class="adm-btn" on:click=move |_| load_accounts()>
                        {move || if loading.get() { "Loading…" } else { "Refresh" }}
                    </button>
                </div>

                <form
                    class="adm-filter-bar adm-filter-bar--accounts"
                    on:submit=move |ev: ev::SubmitEvent| {
                        ev.prevent_default();
                        page.set(1);
                        load_accounts();
                    }
                >
                    <input
                        type="search"
                        placeholder="Search user ID, DO key, name, email, identity… (Enter)"
                        prop:value=move || search_q.get()
                        on:input=move |ev| search_q.set(event_target_value(&ev))
                    />
                    <select
                        prop:value=move || plan_filter.get()
                        on:change=move |ev| {
                            plan_filter.set(event_target_value(&ev));
                            page.set(1);
                            load_accounts();
                        }
                    >
                        <option value="all">"All plans"</option>
                        <option value="paid">"Paid only"</option>
                        <option value="pro">"Pro"</option>
                        <option value="basic">"Basic"</option>
                        <option value="none">"Free / PAYG"</option>
                    </select>
                    <select
                        prop:value=move || status_filter.get()
                        on:change=move |ev| {
                            status_filter.set(event_target_value(&ev));
                            page.set(1);
                            load_accounts();
                        }
                    >
                        <option value="all">"All statuses"</option>
                        <option value="active">"Active"</option>
                        <option value="banned">"Banned"</option>
                        <option value="merged">"Merged"</option>
                    </select>
                    <select
                        prop:value=move || provider_filter.get()
                        on:change=move |ev| {
                            provider_filter.set(event_target_value(&ev));
                            page.set(1);
                            load_accounts();
                        }
                    >
                        <option value="all">"All providers"</option>
                        {AuthProviderId::ALL.into_iter().map(|id| view! {
                            <option value=id.as_str()>{id.display_name()}</option>
                        }).collect_view()}
                    </select>
                    <select
                        prop:value=move || sort_by.get()
                        on:change=move |ev| {
                            sort_by.set(event_target_value(&ev));
                            page.set(1);
                            load_accounts();
                        }
                    >
                        <option value="login_desc">"Recent login"</option>
                        <option value="created_desc">"Newest created"</option>
                        <option value="credits_desc">"Credits (high)"</option>
                        <option value="credits_asc">"Credits (low)"</option>
                        <option value="views_desc">"Total views"</option>
                    </select>
                    <div class="adm-filter-actions">
                        <button type="submit" class="adm-btn adm-btn--primary">
                            "Filter"
                        </button>
                        {move || has_active_account_filters.get().then(|| view! {
                            <button
                                type="button"
                                class="adm-btn"
                                on:click=move |_| {
                                    search_q.set(String::new());
                                    plan_filter.set("all".to_string());
                                    status_filter.set("all".to_string());
                                    provider_filter.set("all".to_string());
                                    sort_by.set("login_desc".to_string());
                                    page.set(1);
                                    load_accounts();
                                }
                            >
                                "Clear"
                            </button>
                        })}
                    </div>
                </form>

                <div class="adm-table-wrap">
                    <table class="adm-table">
                        <thead>
                            <tr>
                                <th>"Account"</th>
                                <th>"Identities & Age"</th>
                                <th>"Plan"</th>
                                <th>"Balance"</th>
                                <th>"Quota & Usage"</th>
                                <th>"Status"</th>
                                <th>"Last Login"</th>
                                <th>"Action"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {move || {
                                let ppu = overview
                                    .get()
                                    .map(|o| o.access.points_per_usd)
                                    .unwrap_or(10_000);
                                let now = now_epoch_secs();
                                accounts_data.get().map(|data| {
                                    if data.accounts.is_empty() {
                                        view! {
                                            <tr><td colspan="8" class="adm-empty">"No accounts match the current filters."</td></tr>
                                        }.into_any()
                                    } else {
                                        data.accounts.into_iter().map(|acc: AccountEntryResp| {
                                            let row_id = acc.id.clone();
                                            let btn_id = acc.id.clone();
                                            let live = acc.live_status.as_ref();
                                            let balance_str = live
                                                .map(|s| format!("{} pts", format_number(s.balance)))
                                                .unwrap_or_else(|| "—".to_string());
                                            let balance_usd = live
                                                .and_then(|s| format_usd_from_points(s.balance, ppu));
                                            let plan_str = account_plan_label(acc.plan.as_deref(), live);
                                            let plan_cd = live
                                                .and_then(|s| format_countdown(s.period_end, now));
                                            let (age_label, age_cls) =
                                                account_age_badge(&acc.identities, live, now as i64);
                                            let (status_label, status_cls) = account_status_badge(
                                                acc.banned,
                                                acc.merged_into.as_deref(),
                                                live,
                                            );
                                            let merged_note = acc
                                                .merged_into
                                                .as_deref()
                                                .map(|m| format!("→ {}", truncate_middle(m, 8, 6)));
                                            let display_name = acc
                                                .display_name
                                                .clone()
                                                .filter(|s| !s.trim().is_empty());
                                            let quota_view = render_quota_usage_cell(acc.plan.as_deref(), live);

                                            view! {
                                                <tr
                                                    class="adm-row-clickable"
                                                    on:click=move |_| selected_account_id.set(Some(row_id.clone()))
                                                >
                                                    <td>
                                                        {display_name.map(|name| view! {
                                                            <div class="adm-acct-name">{name}</div>
                                                        })}
                                                        <div class="adm-mono" title=acc.id.clone()>
                                                            {truncate_middle(&acc.id, 14, 8)}
                                                        </div>
                                                        {acc.email.clone().map(|em| view! {
                                                            <div class="adm-sub">{em}</div>
                                                        })}
                                                    </td>
                                                    <td>
                                                        <div class="adm-chips">
                                                            {acc.identities.iter().map(|id| view! {
                                                                <span class=identity_chip_cls(id, now as i64)>
                                                                    {identity_chip_text(id, now as i64)}
                                                                </span>
                                                            }).collect_view()}
                                                            <span class=age_cls>{age_label}</span>
                                                        </div>
                                                    </td>
                                                    <td>
                                                        <span class="adm-badge">{plan_str}</span>
                                                        {plan_cd.map(|cd| view! {
                                                            <div class="adm-sub">{format!("{cd} left")}</div>
                                                        })}
                                                    </td>
                                                    <td>
                                                        <div class="adm-mono adm-num">{balance_str}</div>
                                                        {balance_usd.map(|u| view! {
                                                            <div class="adm-sub adm-num">{u}</div>
                                                        })}
                                                    </td>
                                                    <td>{quota_view}</td>
                                                    <td>
                                                        <span class=status_cls>{status_label}</span>
                                                        {merged_note.map(|m| view! {
                                                            <div class="adm-mono adm-sub">{m}</div>
                                                        })}
                                                    </td>
                                                    <td>{format_ts_utc(acc.last_login)}</td>
                                                    <td>
                                                        <button
                                                            type="button"
                                                            class="adm-btn adm-btn--sm"
                                                            on:click=move |ev: ev::MouseEvent| {
                                                                ev.stop_propagation();
                                                                selected_account_id.set(Some(btn_id.clone()));
                                                            }
                                                        >
                                                            "Manage"
                                                        </button>
                                                    </td>
                                                </tr>
                                            }
                                        }).collect_view().into_any()
                                    }
                                })
                            }}
                        </tbody>
                    </table>
                </div>

                {move || accounts_data.get().map(|data| {
                    let page_size = data.page_size.max(1);
                    let effective_total = if data.live_sort_capped && data.live_sort_scan_limit > 0 {
                        data.total.min(data.live_sort_scan_limit)
                    } else {
                        data.total
                    };
                    let total_pages = effective_total.div_ceil(page_size).max(1);
                    let cur_page = data.page.clamp(1, total_pages);
                    let caption = if data.live_sort_capped {
                        format!(
                            "Page {cur_page} of {total_pages} · showing top {} most recently active of {} matching accounts (narrow filters to inspect others)",
                            effective_total, data.total
                        )
                    } else {
                        format!("Page {cur_page} of {total_pages} · {} matching accounts", data.total)
                    };
                    view! {
                        <div class="adm-pagination-bar">
                            <span class="adm-sub">{caption}</span>
                            <div class="adm-pagination-btns">
                                <button
                                    type="button"
                                    class="adm-btn adm-btn--sm"
                                    disabled={move || loading.get() || cur_page <= 1}
                                    on:click=move |_| {
                                        if cur_page > 1 {
                                            page.set(cur_page - 1);
                                            load_accounts();
                                        }
                                    }
                                >
                                    "Previous"
                                </button>
                                <button
                                    type="button"
                                    class="adm-btn adm-btn--sm"
                                    disabled={move || loading.get() || cur_page >= total_pages}
                                    on:click=move |_| {
                                        if cur_page < total_pages {
                                            page.set(cur_page + 1);
                                            load_accounts();
                                        }
                                    }
                                >
                                    "Next"
                                </button>
                            </div>
                        </div>
                    }
                })}
            </section>

            // Recent Payments Ledger
            <section class="adm-card">
                <div class="adm-card-head">
                    <div>
                        <h2>"Payments Ledger"</h2>
                        <p class="adm-sub">
                            "On-chain top-up ledger with global transaction hash replay guard. Click an account to open its management modal."
                        </p>
                    </div>
                    <button
                        type="button"
                        class="adm-btn"
                        disabled=move || payments_loading.get()
                        on:click=move |_| load_payments()
                    >
                        {move || if payments_loading.get() { "Loading…" } else { "Refresh" }}
                    </button>
                </div>

                <form
                    class="adm-filter-bar adm-filter-bar--payments"
                    on:submit=move |ev: ev::SubmitEvent| {
                        ev.prevent_default();
                        payments_offset.set(0);
                        load_payments();
                    }
                >
                    <input
                        type="search"
                        placeholder="Search tx hash, account ID, or display name… (Enter)"
                        prop:value=move || payments_q.get()
                        on:input=move |ev| payments_q.set(event_target_value(&ev))
                    />
                    <select
                        prop:value=move || payments_chain.get()
                        on:change=move |ev| {
                            payments_chain.set(event_target_value(&ev));
                            payments_offset.set(0);
                            load_payments();
                        }
                    >
                        <option value="all">"All chains"</option>
                        <option value="ethereum">"Ethereum"</option>
                        <option value="solana">"Solana"</option>
                    </select>
                    <select
                        prop:value=move || payments_token.get()
                        on:change=move |ev| {
                            payments_token.set(event_target_value(&ev));
                            payments_offset.set(0);
                            load_payments();
                        }
                    >
                        <option value="all">"All tokens"</option>
                        <option value="eth">"ETH"</option>
                        <option value="sol">"SOL"</option>
                        <option value="usdt">"USDT"</option>
                        <option value="usdc">"USDC"</option>
                    </select>
                    <select
                        prop:value=move || payments_status.get()
                        on:change=move |ev| {
                            payments_status.set(event_target_value(&ev));
                            payments_offset.set(0);
                            load_payments();
                        }
                    >
                        <option value="all">"All statuses"</option>
                        <option value="credited">"Credited"</option>
                        <option value="pending">"Pending"</option>
                        <option value="rejected">"Rejected"</option>
                    </select>
                    <div class="adm-filter-actions">
                        <button type="submit" class="adm-btn adm-btn--primary">
                            "Filter"
                        </button>
                        {move || has_active_payment_filters.get().then(|| view! {
                            <button
                                type="button"
                                class="adm-btn"
                                on:click=move |_| {
                                    payments_q.set(String::new());
                                    payments_chain.set("all".to_string());
                                    payments_token.set("all".to_string());
                                    payments_status.set("all".to_string());
                                    payments_offset.set(0);
                                    load_payments();
                                }
                            >
                                "Clear"
                            </button>
                        })}
                    </div>
                </form>

                <div class="adm-table-wrap">
                    <table class="adm-table">
                        <thead>
                            <tr>
                                <th>"Tx Hash"</th>
                                <th>"Account"</th>
                                <th>"Asset"</th>
                                <th>"Amount"</th>
                                <th>"Points"</th>
                                <th>"Status"</th>
                                <th>"Time"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {move || payments_data.get().map(|p| {
                                if p.payments.is_empty() {
                                    view! {
                                        <tr><td colspan="7" class="adm-empty">"No payments match the current filters."</td></tr>
                                    }.into_any()
                                } else {
                                    p.payments.into_iter().map(|row| {
                                        let hash_copy = row.tx_hash.clone();
                                        let explorer = tx_explorer_url(&row.chain, &row.tx_hash);
                                        let target_account_id = row
                                            .user_id
                                            .clone()
                                            .filter(|s| !s.trim().is_empty())
                                            .unwrap_or_else(|| row.address.clone());
                                        let click_acct_id = target_account_id.clone();
                                        let formatted_amt = format_token_amount(&row.chain, &row.token, &row.amount);
                                        let status_cls = payment_status_badge_cls(&row.status);
                                        view! {
                                            <tr>
                                                <td>
                                                    <div class="adm-tx-cell">
                                                        <span class="adm-mono" title=row.tx_hash.clone()>
                                                            {truncate_middle(&row.tx_hash, 10, 8)}
                                                        </span>
                                                        <button
                                                            type="button"
                                                            class="adm-mini-btn"
                                                            on:click=move |_| copy_tx(hash_copy.clone())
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
                                                <td>
                                                    <button
                                                        type="button"
                                                        class="adm-link-btn adm-mono"
                                                        title=target_account_id.clone()
                                                        on:click=move |_| selected_account_id.set(Some(click_acct_id.clone()))
                                                    >
                                                        {truncate_middle(&target_account_id, 14, 8)}
                                                    </button>
                                                    {row.display_name.clone().filter(|s| !s.trim().is_empty()).map(|name| view! {
                                                        <div class="adm-sub">{name}</div>
                                                    })}
                                                </td>
                                                <td>
                                                    <span class="adm-badge">
                                                        {format!("{} / {}", row.chain, row.token.to_uppercase())}
                                                    </span>
                                                </td>
                                                <td class="adm-mono adm-num">{formatted_amt}</td>
                                                <td class="adm-mono adm-num">{format!("{} pts", format_points_str(&row.points))}</td>
                                                <td><span class=status_cls>{row.status}</span></td>
                                                <td>{format_ts_utc(row.created_at)}</td>
                                            </tr>
                                        }
                                    }).collect_view().into_any()
                                }
                            })}
                        </tbody>
                    </table>
                </div>

                {move || payments_data.get().map(|p| {
                    let limit = p.limit.max(1);
                    let count = p.payments.len();
                    let (start, end) = if p.total == 0 || count == 0 {
                        (0usize, 0usize)
                    } else {
                        let s = p.offset.saturating_add(1).min(p.total);
                        let e = p.offset.saturating_add(count).min(p.total);
                        (s, e)
                    };
                    let has_prev = p.offset > 0;
                    let has_next = p.offset.saturating_add(limit) < p.total;
                    let prev_off = p.offset.saturating_sub(limit);
                    let next_off = p.offset.saturating_add(limit);
                    let caption = if start == 0 {
                        format!(
                            "Showing 0 of {} matching payments",
                            format_number(p.total as i64)
                        )
                    } else {
                        format!(
                            "Showing {start}–{end} of {} matching payments",
                            format_number(p.total as i64)
                        )
                    };
                    view! {
                        <div class="adm-pagination-bar">
                            <span class="adm-sub">{caption}</span>
                            <div class="adm-pagination-btns">
                                <button
                                    type="button"
                                    class="adm-btn adm-btn--sm"
                                    disabled=move || payments_loading.get() || !has_prev
                                    on:click=move |_| {
                                        payments_offset.set(prev_off);
                                        load_payments();
                                    }
                                >
                                    "Previous"
                                </button>
                                <button
                                    type="button"
                                    class="adm-btn adm-btn--sm"
                                    disabled=move || payments_loading.get() || !has_next
                                    on:click=move |_| {
                                        payments_offset.set(next_off);
                                        load_payments();
                                    }
                                >
                                    "Next"
                                </button>
                            </div>
                        </div>
                    }
                })}
            </section>

            // Accessible 4-tab Manage Account Modal
            <AccountManageModal
                selected_id=selected_account_id
                cached_account=cached_selected_account
                overview=overview
                safety=safety
                on_close=on_modal_close
                on_select_account=on_modal_select
                on_mutated=on_modal_mutated
            />
        </div>
    }
}
