//! Wallet and guest metering in the account Durable Object. Wallet instances own
//! balances, subscriptions and usage. Guest instances enforce the published
//! daily free allowances for a pseudonymous client IP.

use std::collections::{HashMap, HashSet};

use serde::de::DeserializeOwned;
use worker::{
    Date, DurableObject, Env, ListOptions, Method, Request, Response, Result, State, durable_object,
};

use crate::types::{
    BalanceResp, BanReq, ChargeKind, ChargeReq, ChargeResp, CreditReq, CreditType, HoldReq,
    HoldResp, InitReq, StatusResp, SubscribeReq,
};
use crate::{
    config,
    do_client::{
        AdminInspectBalanceSplit, AdminInspectDailyFreeItem, AdminInspectDedupe, AdminInspectEvent,
        AdminInspectHoldSummary, AdminInspectHolds, AdminInspectPreviewBudget, AdminInspectResp,
        AdminInspectSafetyState, AdminInspectSession, AdminInspectWindow, AgeConfirmReq,
        BillingPrefsReq, BillingPrefsResp, DoPrefsConflictResp, MergeCreditBreakdown,
        MergeDrainDoReq, MergeDrainDoResp, MergeDrainRejectResp, MergePreviewDoReq,
        MergePreviewDoResp, MergeReceiveDoReq, MergeReceiveDoResp, PrefsUpdateReq,
        PreviewBudgetReq, PreviewBudgetResp,
        SessionContextReq, SessionInfoResp, SessionIssueReq, SessionIssueResp, SessionRevokeAllReq,
        SessionRevokeAllResp, SessionRevokeReq, TermsAcceptReq,
    },
    identity::{assurance_from_str, assurance_to_str},
    settings::{self, Policy},
};
use site_access::{AssuranceLevel, GuestReq, PolicyRef, SessionContext};

// ---------------------------------------------------------------------------
// Pure decision logic (host-testable)
// ---------------------------------------------------------------------------

#[cfg(test)]
fn view_cost(kind: ChargeKind) -> i64 {
    Policy::default().item(kind).price
}

/// A repeat charge is free if the key was first seen within the dedupe window.
fn is_recent_view(path: &str, now: u64, maps: [&HashMap<String, u64>; 2]) -> bool {
    let cutoff = now.saturating_sub(config::DEDUPE_WINDOW_SECS);
    maps.iter()
        .any(|m| m.get(path).is_some_and(|&first_seen| first_seen > cutoff))
}

fn merge_abort_key(merge_id: &str) -> String {
    format!("merge_aborted:{merge_id}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MergeDrainPrecheck {
    Replay,
    PermanentReject {
        status: u16,
        message: &'static str,
        write_tombstone: bool,
    },
    Proceed,
}

fn classify_merge_drain_precheck(
    prev_merge_id: Option<&str>,
    req_merge_id: &str,
    prior_aborted: bool,
    banned: bool,
    closed_or_merged: bool,
) -> MergeDrainPrecheck {
    if let Some(prev_id) = prev_merge_id {
        if prev_id == req_merge_id {
            return MergeDrainPrecheck::Replay;
        }
        return MergeDrainPrecheck::PermanentReject {
            status: 409,
            message: "account was already merged",
            write_tombstone: true,
        };
    }
    if prior_aborted {
        return MergeDrainPrecheck::PermanentReject {
            status: 409,
            message: "merge was permanently aborted",
            write_tombstone: false,
        };
    }
    if banned {
        return MergeDrainPrecheck::PermanentReject {
            status: 403,
            message: "banned account cannot be merged",
            write_tombstone: true,
        };
    }
    if closed_or_merged {
        return MergeDrainPrecheck::PermanentReject {
            status: 409,
            message: "suspended or merged account cannot be merged",
            write_tombstone: true,
        };
    }
    MergeDrainPrecheck::Proceed
}

/// Returns every `seen:<day>` KV key strictly older than `min_keep_day`.
/// Unrelated keys and malformed `seen:*` suffixes are ignored safely.
pub(crate) fn expired_seen_keys<'a>(
    keys: impl IntoIterator<Item = &'a str>,
    min_keep_day: u64,
) -> Vec<String> {
    keys.into_iter()
        .filter_map(|k| {
            let day = k.strip_prefix("seen:")?.parse::<u64>().ok()?;
            (day < min_keep_day).then(|| k.to_string())
        })
        .collect()
}

/// Guarded D1 plan expiration mirror cleanup: clears `users_v2.plan` and
/// `plan_period_end` ONLY if `plan_period_end` is NULL (legacy row) or
/// `<= expired_end`, so a concurrent renewal with a later `plan_period_end`
/// is NEVER wiped by a delayed alarm reconciliation.
pub(crate) const RECONCILE_EXPIRED_PLAN_D1_SQL: &str =
    "UPDATE users_v2 \
        SET plan = NULL, plan_period_end = NULL \
      WHERE (account_do_key = ?1 OR id = ?1) \
        AND (plan_period_end IS NULL OR plan_period_end <= ?2)";

/// Guarded legacy `users.plan` cleanup paired with `RECONCILE_EXPIRED_PLAN_D1_SQL`.
pub(crate) const RECONCILE_EXPIRED_LEGACY_USERS_SQL: &str =
    "UPDATE users \
        SET plan = NULL \
      WHERE address = ?1 \
        AND NOT EXISTS ( \
            SELECT 1 FROM users_v2 \
             WHERE (account_do_key = ?1 OR id = ?1) \
               AND plan IS NOT NULL \
        )";

/// Whether a new usage window should be opened: none yet, or the current one has
/// elapsed (`now` reached `win_start + WINDOW_SECS`).
fn should_roll(win_start: Option<u64>, now: u64) -> bool {
    match win_start {
        None => true,
        Some(start) => now >= start + config::WINDOW_SECS,
    }
}

/// Where a (non-deduped) charge draws from once the plan + window are consulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChargeSource {
    /// Pro plan media view — unlimited; deduct nothing, just record the view.
    FreeUnlimited,
    /// Draw from the subscription window quota (no balance change).
    Window,
    /// Pay-as-you-go: deduct `cost` from the points balance.
    Balance,
    /// No quota and the balance is too low — refuse (402).
    Refuse,
}

/// Decide how one charge is satisfied given plan, window usage and balance.
/// Pure (plain values + caller-provided window counters) so it is host-testable.
/// `win_views` / `win_search` are the counters for the *current* (already rolled)
/// window.
#[allow(clippy::too_many_arguments)]
fn decide_charge(
    plan: Option<&config::Plan>,
    active: bool,
    kind: ChargeKind,
    win_views: i64,
    win_search: i64,
    balance: i64,
    cost: i64,
    allow_paid_media: bool,
) -> ChargeSource {
    if active && let Some(plan) = plan {
        match kind {
            // View-class kinds (incl. the cheap by-id embed search) draw from the
            // media view budget; pro's unlimited views cover them for free.
            ChargeKind::Image | ChargeKind::Video | ChargeKind::EmbedSearch => {
                match plan.views_per_window {
                    None => return ChargeSource::FreeUnlimited,
                    Some(limit) => {
                        if win_views + cost <= limit {
                            return ChargeSource::Window;
                        }
                    }
                }
            }
            // The expensive upload-image search draws from the scarce search quota.
            ChargeKind::Search | ChargeKind::Description => {
                if win_search < plan.searches_per_window {
                    return ChargeSource::Window;
                }
            }
        }
    }
    // No plan, or the window quota is exhausted: fall back to PAYG.
    // Loading images & videos using PAYG credits requires explicit opt-in (`allow_paid_media`).
    let paid_media_blocked =
        !allow_paid_media && matches!(kind, ChargeKind::Image | ChargeKind::Video);
    if !paid_media_blocked && balance >= cost {
        ChargeSource::Balance
    } else {
        ChargeSource::Refuse
    }
}

/// Remaining media view-units this window; `None` = no active plan or unlimited
/// (pro). `win_views` is the current window's consumed count.
fn views_remaining(plan: Option<&config::Plan>, active: bool, win_views: i64) -> Option<i64> {
    if !active {
        return None;
    }
    plan?
        .views_per_window
        .map(|limit| (limit - win_views).max(0))
}

/// Remaining searches this window; `None` = no active plan.
fn searches_remaining(plan: Option<&config::Plan>, active: bool, win_search: i64) -> Option<i64> {
    if !active {
        return None;
    }
    Some((plan?.searches_per_window - win_search).max(0))
}

/// Points refunded for the unused remainder of a subscription period. The
/// refund is the plan price prorated by the fraction of the period still
/// unspent (floored): `price * remaining / period`. `remaining_secs` is clamped
/// to the period length so it can never over-refund. Pure (host-testable).
fn prorated_refund(price_points: i64, period_secs: u64, remaining_secs: u64) -> i64 {
    if period_secs == 0 {
        return 0;
    }
    let remaining = remaining_secs.min(period_secs);
    ((price_points as i128 * remaining as i128) / period_secs as i128) as i64
}

/// Epoch secs when the current window resets; 0 = no active/open window.
fn window_reset(active: bool, win_start: Option<u64>, now: u64) -> u64 {
    match win_start {
        Some(start) if active && now < start + config::WINDOW_SECS => start + config::WINDOW_SECS,
        _ => 0,
    }
}

/// Epoch secs of the next UTC midnight when daily free counters reset.
fn next_utc_day_reset(now: u64) -> u64 {
    (now / 86_400).saturating_add(1).saturating_mul(86_400)
}

/// Enforce the 3-way balance split invariants:
/// `free_balance >= 0`, `airdrop_balance >= 0`, `free_balance + airdrop_balance <= balance`,
/// and `paid_balance + airdrop_balance + free_balance == balance`.
/// Returns `(paid_balance, airdrop_balance, free_balance)`.
fn compute_balance_split(balance: i64, free_balance: i64, airdrop_balance: i64) -> (i64, i64, i64) {
    let bal = balance.max(0);
    let free = free_balance.clamp(0, bal);
    let airdrop = airdrop_balance.clamp(0, bal.saturating_sub(free));
    let paid = bal.saturating_sub(free).saturating_sub(airdrop);
    (paid, airdrop, free)
}

/// Deduct `cost` from `balance`, consuming non-transferable `free_balance` first,
/// then promotional `airdrop_balance`, then `paid_balance`.
/// Returns `(new_balance, new_free_balance, new_airdrop_balance, free_cost, airdrop_cost)`
/// where `free_cost` and `airdrop_cost` are the exact amounts debited from those buckets.
fn spend_free_first_with_breakdown(
    balance: i64,
    free_balance: i64,
    airdrop_balance: i64,
    cost: i64,
) -> (i64, i64, i64, i64, i64) {
    let cost = cost.max(0);
    let bal = balance.max(0);
    let (_, clamped_airdrop, clamped_free) =
        compute_balance_split(bal, free_balance, airdrop_balance);

    let from_free = cost.min(clamped_free);
    let rem_after_free = cost.saturating_sub(from_free);
    let from_airdrop = rem_after_free.min(clamped_airdrop);

    let new_balance = bal.saturating_sub(cost).max(0);
    let new_free = clamped_free.saturating_sub(from_free).min(new_balance);
    let new_airdrop = clamped_airdrop
        .saturating_sub(from_airdrop)
        .min(new_balance.saturating_sub(new_free));
    (new_balance, new_free, new_airdrop, from_free, from_airdrop)
}

/// Deduct `cost` from `balance`, consuming non-transferable `free_balance` first,
/// then promotional `airdrop_balance`, then `paid_balance`.
/// Returns `(new_balance, new_free_balance, new_airdrop_balance)`.
fn spend_free_first(
    balance: i64,
    free_balance: i64,
    airdrop_balance: i64,
    cost: i64,
) -> (i64, i64, i64) {
    let (nb, nf, na, _, _) =
        spend_free_first_with_breakdown(balance, free_balance, airdrop_balance, cost);
    (nb, nf, na)
}

/// Restore exact `(cost, free_cost, airdrop_cost)` from a released or expired PAYG hold,
/// maintaining `free >= 0`, `airdrop >= 0`, and `free + airdrop <= balance` without ever
/// laundering free or airdrop points into `paid_balance`.
fn restore_hold_balance_split(
    balance: i64,
    free_balance: i64,
    airdrop_balance: i64,
    cost: i64,
    free_cost: i64,
    airdrop_cost: i64,
) -> (i64, i64, i64) {
    let cost = cost.max(0);
    let bal = balance.max(0);
    let (_, cur_airdrop, cur_free) = compute_balance_split(bal, free_balance, airdrop_balance);
    let fc = free_cost.clamp(0, cost);
    let ac = airdrop_cost.clamp(0, cost.saturating_sub(fc));
    let new_balance = bal.saturating_add(cost);
    let new_free = cur_free.saturating_add(fc).min(new_balance);
    let new_airdrop = cur_airdrop
        .saturating_add(ac)
        .min(new_balance.saturating_sub(new_free));
    (new_balance, new_free, new_airdrop)
}

/// Restore a released or expired PAYG hold, handling both tracked holds (`split_tracked == true`)
/// and pre-upgrade legacy holds (`split_tracked == false`, where `free_cost`/`airdrop_cost` were
/// not persisted at reserve time).
///
/// For legacy untracked holds (`split_tracked == false`), we first restore any unclamped
/// `free_balance` / `airdrop_balance` overflow above `balance` left intact by pre-upgrade
/// `reserve()`, and assign any remaining restored points conservatively to `free_balance` so
/// `paid_balance` is mathematically guaranteed NEVER to increase (zero laundering across the
/// deploy boundary).
fn restore_hold_balance_split_with_tracking(
    balance: i64,
    free_balance: i64,
    airdrop_balance: i64,
    cost: i64,
    free_cost: i64,
    airdrop_cost: i64,
    split_tracked: bool,
) -> (i64, i64, i64) {
    if split_tracked {
        return restore_hold_balance_split(
            balance,
            free_balance,
            airdrop_balance,
            cost,
            free_cost,
            airdrop_cost,
        );
    }
    let cost = cost.max(0);
    let bal = balance.max(0);
    let (_, cur_airdrop, cur_free) = compute_balance_split(bal, free_balance, airdrop_balance);
    let overflow_free = free_balance.max(0).saturating_sub(cur_free).min(cost);
    let overflow_airdrop = airdrop_balance
        .max(0)
        .saturating_sub(cur_airdrop)
        .min(cost.saturating_sub(overflow_free));
    let rem = cost
        .saturating_sub(overflow_free)
        .saturating_sub(overflow_airdrop);
    let fc = overflow_free.saturating_add(rem);
    let ac = overflow_airdrop;
    restore_hold_balance_split(bal, cur_free, cur_airdrop, cost, fc, ac)
}

/// Row-level backfill promoting pre-existing `charge_holds` rows whose recorded
/// `free_cost` or `airdrop_cost` is strictly positive (proving they were written by
/// split-tracking code, e.g. accounts migrated intermediate -> `01e0d3a` -> current) to
/// `split_tracked = 1`, while keeping ambiguous `(0, 0)` rows conservatively untracked
/// (`split_tracked = 0`) so pre-split holds can NEVER launder free points into paid points.
const CHARGE_HOLDS_BACKFILL_SPLIT_TRACKED_SQL: &str =
    "UPDATE charge_holds SET split_tracked = 1 \
     WHERE split_tracked = 0 AND (free_cost > 0 OR airdrop_cost > 0)";

/// Pure predicate mirroring [`CHARGE_HOLDS_BACKFILL_SPLIT_TRACKED_SQL`].
#[cfg(test)]
fn should_backfill_split_tracked(split_tracked: i64, free_cost: i64, airdrop_cost: i64) -> bool {
    split_tracked == 0 && (free_cost > 0 || airdrop_cost > 0)
}

/// Conservatively clamp KV buckets back into invariant (`free + airdrop <= balance`) when
/// committing a pre-upgrade legacy hold (`split_tracked == false`), without ever reducing
/// `min(free, balance)` or `min(airdrop, balance - free)` so `paid_balance` can never increase.
fn clamp_legacy_commit_buckets(balance: i64, free_balance: i64, airdrop_balance: i64) -> (i64, i64) {
    let (_, clamped_airdrop, clamped_free) =
        compute_balance_split(balance, free_balance, airdrop_balance);
    (clamped_free, clamped_airdrop)
}

/// Prorate an active plan's funding split across `(paid, airdrop, free)` for `remaining_secs`.
/// Returns `(refund_total, refund_paid, refund_airdrop, refund_free)` preserving
/// `refund_paid + refund_airdrop + refund_free == refund_total`.
/// Any 1-pt integer floor-division rounding residue on odd splits is assigned to `paid_real`
/// (when `plan_paid_real > 0`) or `paid_airdrop` (when `plan_paid_airdrop > 0`), capped by each
/// bucket's funded principal, rather than leaking into non-transferable free credit.
fn prorated_refund_split(
    plan_paid: i64,
    plan_paid_real: i64,
    plan_paid_airdrop: i64,
    period_secs: u64,
    remaining_secs: u64,
) -> (i64, i64, i64, i64) {
    let paid_total = plan_paid.max(0);
    let paid_real = plan_paid_real.clamp(0, paid_total);
    let paid_airdrop = plan_paid_airdrop.clamp(0, paid_total.saturating_sub(paid_real));
    let paid_free = paid_total
        .saturating_sub(paid_real)
        .saturating_sub(paid_airdrop);
    let refund_total = prorated_refund(paid_total, period_secs, remaining_secs);
    let mut refund_paid = prorated_refund(paid_real, period_secs, remaining_secs).min(refund_total);
    let mut refund_airdrop = prorated_refund(paid_airdrop, period_secs, remaining_secs)
        .min(refund_total.saturating_sub(refund_paid));
    let refund_free_exact = prorated_refund(paid_free, period_secs, remaining_secs).min(
        refund_total
            .saturating_sub(refund_paid)
            .saturating_sub(refund_airdrop),
    );
    let mut residue = refund_total
        .saturating_sub(refund_paid)
        .saturating_sub(refund_airdrop)
        .saturating_sub(refund_free_exact);
    if residue > 0 && paid_real > 0 {
        let add_paid = residue.min(paid_real.saturating_sub(refund_paid));
        refund_paid = refund_paid.saturating_add(add_paid);
        residue = residue.saturating_sub(add_paid);
    }
    if residue > 0 && paid_airdrop > 0 {
        let add_airdrop = residue.min(paid_airdrop.saturating_sub(refund_airdrop));
        refund_airdrop = refund_airdrop.saturating_add(add_airdrop);
        residue = residue.saturating_sub(add_airdrop);
    }
    let refund_free = refund_free_exact.saturating_add(residue);
    (refund_total, refund_paid, refund_airdrop, refund_free)
}

/// Credit a prorated plan refund `(refund_total, refund_paid, refund_airdrop)` back into
/// the exact originating balance buckets (`paid`, `airdrop`, `free`).
/// Returns `(new_balance, new_free_balance, new_airdrop_balance)`.
fn apply_plan_refund_to_balance(
    balance: i64,
    free_balance: i64,
    airdrop_balance: i64,
    refund_total: i64,
    refund_paid: i64,
    refund_airdrop: i64,
) -> (i64, i64, i64) {
    let total = refund_total.max(0);
    let paid = refund_paid.clamp(0, total);
    let airdrop = refund_airdrop.clamp(0, total.saturating_sub(paid));
    let free = total.saturating_sub(paid).saturating_sub(airdrop);
    let (cur_paid, cur_airdrop, cur_free) =
        compute_balance_split(balance, free_balance, airdrop_balance);
    let new_paid = cur_paid.saturating_add(paid);
    let new_airdrop = cur_airdrop.saturating_add(airdrop);
    let new_free = cur_free.saturating_add(free);
    let new_balance = new_paid
        .saturating_add(new_airdrop)
        .saturating_add(new_free);
    (new_balance, new_free, new_airdrop)
}

/// Apply a positive or negative credit adjustment (`Standard` or `Airdrop`) while
/// maintaining `free >= 0`, `airdrop >= 0`, `free + airdrop <= balance`.
/// Returns `(new_balance, new_free_balance, new_airdrop_balance)`.
fn apply_credit_adjustment(
    balance: i64,
    free_balance: i64,
    airdrop_balance: i64,
    delta: i64,
    credit_type: CreditType,
) -> (i64, i64, i64) {
    let bal = balance.max(0);
    let (paid, airdrop, free) = compute_balance_split(bal, free_balance, airdrop_balance);
    if delta >= 0 {
        let new_balance = bal.saturating_add(delta);
        let new_free = free.min(new_balance);
        let new_airdrop = match credit_type {
            CreditType::Standard => airdrop.min(new_balance.saturating_sub(new_free)),
            CreditType::Airdrop => airdrop
                .saturating_add(delta)
                .min(new_balance.saturating_sub(new_free)),
        };
        (new_balance, new_free, new_airdrop)
    } else {
        let deduct = delta.unsigned_abs().min(i64::MAX as u64) as i64;
        let new_balance = bal.saturating_sub(deduct).max(0);
        match credit_type {
            CreditType::Airdrop => {
                // Deduct from airdrop_balance first, then clamp free_balance only if needed.
                let new_airdrop = airdrop.saturating_sub(deduct).max(0).min(new_balance);
                let new_free = free.min(new_balance.saturating_sub(new_airdrop)).max(0);
                (new_balance, new_free, new_airdrop)
            }
            CreditType::Standard => {
                // Standard deduction consumes paid first, then airdrop, then free so
                // invariants hold without eroding paid or airdrop unnecessarily.
                let excess = deduct.saturating_sub(paid).max(0);
                let from_airdrop = excess.min(airdrop);
                let rem = excess.saturating_sub(from_airdrop).max(0);
                let new_airdrop = airdrop.saturating_sub(from_airdrop).max(0).min(new_balance);
                let new_free = free
                    .saturating_sub(rem)
                    .max(0)
                    .min(new_balance.saturating_sub(new_airdrop));
                (new_balance, new_free, new_airdrop)
            }
        }
    }
}

/// Split funding for a subscription purchase/switch of `target_price` given existing
/// `(balance, free_balance, airdrop_balance)` and an incoming prorated plan refund
/// `(prev_refund_total, prev_refund_paid, prev_refund_airdrop)`.
/// Draws buckets strictly in order `paid_balance -> airdrop_balance -> free_balance`,
/// keeping `plan_paid_real` and `plan_paid_airdrop` segregated so prorated refunds of
/// airdrop-funded plans ALWAYS return to `airdrop_balance` (never `paid_balance`) and
/// signup grants can never be laundered.
/// Returns `(new_balance, new_free_balance, new_airdrop_balance, new_plan_paid_real, new_plan_paid_airdrop)`.
#[allow(clippy::too_many_arguments)]
fn subscribe_split_funding(
    balance: i64,
    free_balance: i64,
    airdrop_balance: i64,
    prev_refund_total: i64,
    prev_refund_paid: i64,
    prev_refund_airdrop: i64,
    target_price: i64,
) -> (i64, i64, i64, i64, i64) {
    let target = target_price.max(0);
    let prev_total = prev_refund_total.max(0);
    let prev_paid = prev_refund_paid.clamp(0, prev_total);
    let prev_airdrop = prev_refund_airdrop.clamp(0, prev_total.saturating_sub(prev_paid));
    let prev_free = prev_total
        .saturating_sub(prev_paid)
        .saturating_sub(prev_airdrop);

    let (paid_bal, clamped_airdrop, clamped_free) =
        compute_balance_split(balance, free_balance, airdrop_balance);

    let total_paid_avail = paid_bal.saturating_add(prev_paid);
    let total_airdrop_avail = clamped_airdrop.saturating_add(prev_airdrop);
    let total_free_avail = clamped_free.saturating_add(prev_free);

    let paid_used = target.min(total_paid_avail);
    let rem1 = target.saturating_sub(paid_used);
    let airdrop_used = rem1.min(total_airdrop_avail);
    let rem2 = rem1.saturating_sub(airdrop_used);
    let free_used = rem2.min(total_free_avail);

    let new_paid_bal = total_paid_avail.saturating_sub(paid_used);
    let new_airdrop_bal = total_airdrop_avail.saturating_sub(airdrop_used);
    let new_free_bal = total_free_avail.saturating_sub(free_used);
    let new_balance = new_paid_bal
        .saturating_add(new_airdrop_bal)
        .saturating_add(new_free_bal);
    (
        new_balance,
        new_free_bal,
        new_airdrop_bal,
        paid_used,
        airdrop_used,
    )
}

/// Materialized 3-way balance and plan funding basis for a legacy DO missing `free_balance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LegacyFundingBasis {
    paid_balance: i64,
    airdrop_balance: i64,
    free_balance: i64,
    plan_paid_real: i64,
    plan_paid_airdrop: i64,
}

/// Derive a single consistent funding basis for legacy pre-upgrade accounts that do not yet
/// have an explicit `free_balance` key stored in DO KV.
/// Honors explicitly tracked `tracked_plan_paid_real` and `tracked_plan_paid_airdrop` even
/// when `legacy_paid_in == 0` so promo/airdrop-funded plans are never forfeited.
#[allow(clippy::too_many_arguments)]
fn compute_legacy_funding_basis(
    initialized: bool,
    balance: i64,
    airdrop_balance: i64,
    signup_points: i64,
    legacy_paid_in: i64,
    plan_active: bool,
    plan_paid: i64,
    tracked_plan_paid_real: Option<i64>,
    tracked_plan_paid_airdrop: Option<i64>,
) -> LegacyFundingBasis {
    let balance = balance.max(0);
    let signup_points = signup_points.max(0);
    let legacy_paid_in = legacy_paid_in.max(0);
    let airdrop_bal = airdrop_balance.clamp(0, balance);
    let non_airdrop_bal = balance.saturating_sub(airdrop_bal);
    let plan_paid = if plan_active { plan_paid.max(0) } else { 0 };

    let plan_paid_airdrop = if plan_active {
        tracked_plan_paid_airdrop.unwrap_or(0).clamp(0, plan_paid)
    } else {
        0
    };
    let explicit_plan_real = if plan_active {
        tracked_plan_paid_real.map(|v| v.clamp(0, plan_paid.saturating_sub(plan_paid_airdrop)))
    } else {
        Some(0)
    };

    let (paid_bal, plan_paid_real) = if legacy_paid_in == 0 {
        (0, explicit_plan_real.unwrap_or(0))
    } else {
        let free_grant = if initialized { signup_points } else { 0 };
        let non_airdrop_plan = plan_paid.saturating_sub(plan_paid_airdrop);
        let current_assets = non_airdrop_bal.saturating_add(non_airdrop_plan);
        let total_in = free_grant.saturating_add(legacy_paid_in);
        let spent = total_in.saturating_sub(current_assets);
        let est_free_remaining = free_grant.saturating_sub(spent).clamp(0, non_airdrop_bal);
        let paid_bal = non_airdrop_bal
            .saturating_sub(est_free_remaining)
            .min(legacy_paid_in);
        let remaining_paid_cap = legacy_paid_in.saturating_sub(paid_bal);
        let real_plan = explicit_plan_real
            .unwrap_or_else(|| non_airdrop_plan.min(remaining_paid_cap))
            .clamp(0, non_airdrop_plan);
        (paid_bal, real_plan)
    };

    let free_bal = non_airdrop_bal.saturating_sub(paid_bal);
    LegacyFundingBasis {
        paid_balance: paid_bal,
        airdrop_balance: airdrop_bal,
        free_balance: free_bal,
        plan_paid_real,
        plan_paid_airdrop,
    }
}

/// Pure, host-testable post-await decision for `ensure_legacy_balance_basis()`.
/// Evaluates the *reloaded* post-await DO state together with the external D1 deposit lookup
/// result so:
/// 1. D1 errors are propagated (`Err`) and NEVER silently coerced to `0`.
/// 2. If another concurrent turn materialized `free_balance` or closed/merged the account while
///    D1 was awaited, we skip persisting (`Ok(None)`) instead of overwriting live state.
/// 3. If the account is still untracked & open, the funding basis is derived strictly from the
///    freshly reloaded post-await balances/plan fields.
#[allow(clippy::too_many_arguments)]
fn plan_legacy_basis_persist<E>(
    d1_paid_deposits: std::result::Result<i64, E>,
    post_await_free_balance: Option<i64>,
    post_await_closed_or_merged: bool,
    post_await_initialized: bool,
    post_await_balance: i64,
    post_await_airdrop_balance: i64,
    post_await_merged_paid_in: i64,
    signup_points: i64,
    post_await_plan_active: bool,
    post_await_plan_paid: i64,
    post_await_plan_paid_real: Option<i64>,
    post_await_plan_paid_airdrop: Option<i64>,
) -> std::result::Result<Option<LegacyFundingBasis>, E> {
    let legacy_paid_deposits = d1_paid_deposits?;
    if post_await_free_balance.is_some() || post_await_closed_or_merged {
        return Ok(None);
    }
    let balance = post_await_balance.max(0);
    if !post_await_initialized && balance == 0 && !post_await_plan_active {
        return Ok(None);
    }
    let legacy_paid_in = legacy_paid_deposits
        .max(0)
        .saturating_add(post_await_merged_paid_in.max(0));
    Ok(Some(compute_legacy_funding_basis(
        post_await_initialized,
        balance,
        post_await_airdrop_balance,
        signup_points,
        legacy_paid_in,
        post_await_plan_active,
        post_await_plan_paid,
        post_await_plan_paid_real,
        post_await_plan_paid_airdrop,
    )))
}

/// Non-D1 transferable paid credit delta to record in `merged_paid_in` on the preserved DO
/// so reassigned D1 `payments` rows are never double-counted across chained merges.
/// Always clamped to `>= 0` so an abandoned account that spent part of its deposits can never
/// emit a negative delta that erodes prior `merged_paid_in`.
fn merged_paid_in_delta(paid_points: i64, reassigned_d1_paid_deposits: i64) -> i64 {
    paid_points
        .max(0)
        .saturating_sub(reassigned_d1_paid_deposits.max(0))
        .max(0)
}

/// Pure check mirroring `is_closed_or_merged()` for host-side unit tests and post-await guards.
fn is_closed_or_merged_state(suspended: bool, merged_into: Option<&str>) -> bool {
    suspended || merged_into.is_some()
}

pub(crate) const IDENTITY_REVOKE_SQL: &str =
    "INSERT INTO identity_revocations(identity_key, generation) VALUES(?1, 1)
     ON CONFLICT(identity_key) DO UPDATE SET generation = generation + 1";

pub(crate) const SESSION_ISSUE_SQL: &str =
    "INSERT INTO sessions
     (sid, auth_method, identity_key, assurance_level, strict_age_ok, created_at, expires_at, binding_id)
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8
     WHERE COALESCE((SELECT generation FROM identity_revocations WHERE identity_key=?3), 0) = ?9";

// A version identifies one digest. Login hydration carries no self-attestation
// and can only seed missing terms or advance the stored acceptance.
const TERMS_ACCEPT_SQL: &str =
    "INSERT INTO user_safety_state (id, terms_version, terms_digest, terms_accepted_at, self_attested_18)
     VALUES (1, ?1, ?2, ?3, ?4)
     ON CONFLICT(id) DO UPDATE SET
        terms_version = excluded.terms_version,
        terms_digest = excluded.terms_digest,
        terms_accepted_at = excluded.terms_accepted_at,
        self_attested_18 = MAX(self_attested_18, excluded.self_attested_18)
     WHERE (terms_version IS NULL OR excluded.terms_version >= terms_version)
       AND (terms_accepted_at IS NULL OR excluded.terms_accepted_at >= terms_accepted_at)
       AND (terms_version IS NOT excluded.terms_version OR terms_digest IS NULL OR terms_digest = excluded.terms_digest)
       AND ((terms_version, terms_digest, terms_accepted_at) IS NOT
            (excluded.terms_version, excluded.terms_digest, excluded.terms_accepted_at) OR excluded.self_attested_18 = 1)";

/// Pure gate ensuring `merge_drain` rejects (`409`) whenever live uncommitted user holds exist.
fn check_merge_drain_holds_gate(live_hold_count: usize) -> std::result::Result<(), &'static str> {
    if live_hold_count > 0 {
        Err("account has active in-flight requests; please wait a moment and retry merge")
    } else {
        Ok(())
    }
}

/// Count dedupe entries still within the active 24h dedupe window (`ts > now - DEDUPE_WINDOW_SECS`).
fn count_recent_dedupe(map: &HashMap<String, u64>, now: u64) -> usize {
    let cutoff = now.saturating_sub(config::DEDUPE_WINDOW_SECS);
    map.values().filter(|&&ts| ts > cutoff).count()
}

/// Pure, host-testable computation of paid vs. airdrop vs. free credit breakdown for
/// merging/abandoning an account. Handles BOTH tracked accounts (`tracked_free_balance: Some(...)`)
/// AND legacy pre-upgrade accounts (`tracked_free_balance: None`) capped against D1
/// `legacy_paid_deposits` plus disjoint `merged_paid_in`.
#[allow(clippy::too_many_arguments)]
fn compute_merge_credit_breakdown(
    initialized: bool,
    balance: i64,
    tracked_free_balance: Option<i64>,
    airdrop_balance: i64,
    signup_points: i64,
    legacy_paid_in: i64,
    plan_active: bool,
    plan_paid: i64,
    tracked_plan_paid_real: Option<i64>,
    tracked_plan_paid_airdrop: Option<i64>,
    plan_period_secs: u64,
    plan_remaining_secs: u64,
) -> MergeCreditBreakdown {
    let balance = balance.max(0);
    let signup_points = signup_points.max(0);
    let legacy_paid_in = legacy_paid_in.max(0);
    let plan_paid = if plan_active { plan_paid.max(0) } else { 0 };

    let (paid_balance_transfer, airdrop_balance_transfer, plan_paid_real, plan_paid_airdrop) =
        match tracked_free_balance {
            Some(fb) => {
                let (paid_bal, airdrop_bal, _clamped_free) =
                    compute_balance_split(balance, fb, airdrop_balance);
                let (real_plan, airdrop_plan) = if plan_active {
                    let ap = tracked_plan_paid_airdrop.unwrap_or(0).clamp(0, plan_paid);
                    let rp = tracked_plan_paid_real
                        .unwrap_or_else(|| plan_paid.saturating_sub(ap).min(legacy_paid_in))
                        .clamp(0, plan_paid.saturating_sub(ap));
                    (rp, ap)
                } else {
                    (0, 0)
                };
                (paid_bal, airdrop_bal, real_plan, airdrop_plan)
            }
            None => {
                let basis = compute_legacy_funding_basis(
                    initialized,
                    balance,
                    airdrop_balance,
                    signup_points,
                    legacy_paid_in,
                    plan_active,
                    plan_paid,
                    tracked_plan_paid_real,
                    tracked_plan_paid_airdrop,
                );
                (
                    basis.paid_balance,
                    basis.airdrop_balance,
                    basis.plan_paid_real,
                    basis.plan_paid_airdrop,
                )
            }
        };

    let (plan_refund_total, plan_refund_paid, plan_refund_airdrop, plan_free_forfeited) =
        if plan_active {
            prorated_refund_split(
                plan_paid,
                plan_paid_real,
                plan_paid_airdrop,
                plan_period_secs,
                plan_remaining_secs,
            )
        } else {
            (0, 0, 0, 0)
        };
    let free_balance_forfeited = balance
        .saturating_sub(paid_balance_transfer)
        .saturating_sub(airdrop_balance_transfer);
    let total_transferable = paid_balance_transfer
        .saturating_add(airdrop_balance_transfer)
        .saturating_add(plan_refund_paid)
        .saturating_add(plan_refund_airdrop);
    let total_free_forfeited = free_balance_forfeited.saturating_add(plan_free_forfeited);

    MergeCreditBreakdown {
        balance,
        paid_balance_transfer,
        airdrop_balance_transfer,
        free_balance_forfeited,
        plan_refund_total,
        plan_refund_paid,
        plan_refund_airdrop,
        plan_free_forfeited,
        total_transferable,
        total_free_forfeited,
    }
}

/// Pure helper normalizing an admin actor string for DO `admin_events` audit logs.
fn normalize_admin_actor(actor: Option<&str>) -> String {
    actor
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin")
        .chars()
        .take(128)
        .collect()
}

/// Pure helper returning `Some(actor)` only when an explicit non-empty admin actor is supplied.
fn explicit_admin_actor(actor: Option<&str>) -> Option<String> {
    actor
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(128).collect())
}

/// Pure snapshot input for assembling `AdminInspectResp` without side effects (host-testable).
#[derive(Debug, Default)]
struct AdminInspectSnapshot {
    initialized: bool,
    address: String,
    balance: i64,
    tracked_free_balance: Option<i64>,
    airdrop_balance: i64,
    merged_paid_in: i64,
    plan_id: Option<String>,
    period_end: u64,
    plan_paid: Option<i64>,
    plan_paid_real: Option<i64>,
    plan_paid_airdrop: Option<i64>,
    win_start: Option<u64>,
    win_views: i64,
    win_search: i64,
    banned: bool,
    total_views: i64,
    allow_paid_media: bool,
    suspended: bool,
    merged_into: Option<String>,
    daily_free_used: HashMap<String, i64>,
    holds: AdminInspectHolds,
    dedupe_today: usize,
    dedupe_yesterday: usize,
    preview_unique_used: u32,
    preview_total_hits: u32,
    active_session_count: usize,
    total_sessions_count: Option<u64>,
    sessions: Vec<AdminInspectSession>,
    safety_state: AdminInspectSafetyState,
    total_admin_events_count: Option<u64>,
    admin_events: Vec<AdminInspectEvent>,
}

/// Pure, non-mutating assembly of `AdminInspectResp` from a read-only storage snapshot.
fn build_admin_inspect_resp(
    snap: AdminInspectSnapshot,
    policy: &Policy,
    now: u64,
) -> AdminInspectResp {
    let active = snap.plan_id.is_some() && snap.period_end > now;
    let plan_cfg = snap.plan_id.as_deref().and_then(|id| policy.plan(id));
    let window_open = active && !should_roll(snap.win_start, now);
    let (win_views_used, win_searches_used, effective_win_start) = if window_open {
        (snap.win_views, snap.win_search, snap.win_start.unwrap_or(0))
    } else {
        (0, 0, 0)
    };
    let views_rem = views_remaining(plan_cfg.as_ref(), active, win_views_used);
    let searches_rem = searches_remaining(plan_cfg.as_ref(), active, win_searches_used);
    let win_reset = window_reset(active, snap.win_start, now);
    let daily_free_reset = next_utc_day_reset(now);

    let effective_free_input = snap.tracked_free_balance.unwrap_or_else(|| {
        if snap.initialized {
            let bal = snap.balance.max(0);
            let ad = snap.airdrop_balance.clamp(0, bal);
            policy.signup_points.max(0).min(bal.saturating_sub(ad))
        } else {
            0
        }
    });
    let (paid_balance, airdrop_balance, free_balance) = compute_balance_split(
        snap.balance,
        effective_free_input,
        snap.airdrop_balance,
    );

    let (
        plan_paid,
        plan_paid_real,
        plan_paid_airdrop,
        prorated_refund_total,
        prorated_refund_paid,
        prorated_refund_airdrop,
    ) = if active && let Some(plan_const) = snap.plan_id.as_deref().and_then(config::plan) {
        let paid = snap.plan_paid.unwrap_or(plan_const.price_points).max(0);
        let paid_airdrop = snap.plan_paid_airdrop.unwrap_or(0).clamp(0, paid);
        let paid_real = snap
            .plan_paid_real
            .unwrap_or_else(|| paid.saturating_sub(paid_airdrop))
            .clamp(0, paid.saturating_sub(paid_airdrop));
        let rem = snap.period_end.saturating_sub(now);
        let (refund_total, refund_paid, refund_airdrop, _) =
            prorated_refund_split(paid, paid_real, paid_airdrop, plan_const.period_secs, rem);
        (
            paid,
            paid_real,
            paid_airdrop,
            refund_total,
            refund_paid,
            refund_airdrop,
        )
    } else {
        (0, 0, 0, 0, 0, 0)
    };

    let daily_free = ChargeKind::ALL
        .into_iter()
        .map(|kind| {
            let item = policy.item(kind);
            let key = kind.name().to_string();
            let used = snap.daily_free_used.get(&key).copied().unwrap_or(0).max(0);
            AdminInspectDailyFreeItem {
                kind: key,
                label: kind.label().to_string(),
                used,
                limit: item.daily_free,
                price: item.price,
            }
        })
        .collect();

    let preview_window = (now as i64) / PREVIEW_BUDGET_WINDOW_SECS;
    let preview_retry =
        ((preview_window + 1) * PREVIEW_BUDGET_WINDOW_SECS - (now as i64)).max(1) as u64;

    let status = StatusResp {
        address: snap.address,
        balance: snap.balance.max(0),
        plan: snap.plan_id.filter(|_| active),
        period_end: if active { snap.period_end } else { 0 },
        views_remaining: views_rem,
        searches_remaining: searches_rem,
        window_reset: win_reset,
        banned: snap.banned,
        total_views: snap.total_views.max(0),
        allow_paid_media: snap.allow_paid_media,
        daily_free_used: snap.daily_free_used,
        daily_free_reset,
        self_attested_18: snap.safety_state.self_attested_18,
        suspended: snap.suspended,
        merged_into: snap.merged_into,
    };

    let total_sessions_count = snap
        .total_sessions_count
        .or(Some(snap.sessions.len() as u64));
    let total_admin_events_count = snap
        .total_admin_events_count
        .or(Some(snap.admin_events.len() as u64));

    AdminInspectResp {
        status,
        window: AdminInspectWindow {
            views_per_window: if active {
                plan_cfg.as_ref().and_then(|p| p.views_per_window)
            } else {
                None
            },
            searches_per_window: if active {
                plan_cfg.as_ref().map(|p| p.searches_per_window)
            } else {
                None
            },
            win_start: effective_win_start,
            win_views_used,
            win_searches_used,
        },
        credits: AdminInspectBalanceSplit {
            balance: snap.balance.max(0),
            paid_balance,
            airdrop_balance,
            free_balance,
            merged_paid_in: snap.merged_paid_in.max(0),
            plan_paid,
            plan_paid_real,
            plan_paid_airdrop,
            prorated_refund_total,
            prorated_refund_paid,
            prorated_refund_airdrop,
            initialized: snap.initialized,
        },
        daily_free,
        daily_free_reset,
        holds: snap.holds,
        dedupe: AdminInspectDedupe {
            today_count: snap.dedupe_today,
            yesterday_count: snap.dedupe_yesterday,
            total_24h: snap.dedupe_today.saturating_add(snap.dedupe_yesterday),
        },
        preview_budget: AdminInspectPreviewBudget {
            unique_used: snap.preview_unique_used,
            max_unique: PREVIEW_BUDGET_MAX_PER_WINDOW,
            total_hits: snap.preview_total_hits,
            max_total_hits: PREVIEW_BUDGET_MAX_PER_WINDOW.saturating_mul(2),
            retry_after_secs: preview_retry,
        },
        active_session_count: snap.active_session_count,
        total_sessions_count,
        revoked_all_before: snap.safety_state.revoked_all_before,
        sessions: snap.sessions,
        safety_state: snap.safety_state,
        total_admin_events_count,
        admin_events: snap.admin_events,
    }
}

/// Maximum number of per-user `admin_events` audit rows retained in DO SQLite.
const MAX_ADMIN_EVENTS: i64 = 200;

/// Build deterministic JSON detail payloads for DO `admin_events` audit entries.
fn admin_event_detail_credit(
    points: i64,
    credit_type: CreditType,
    new_balance: i64,
    new_airdrop_balance: i64,
    reason: &str,
    actor: &str,
) -> serde_json::Value {
    serde_json::json!({
        "points": points,
        "credit_type": credit_type.as_str(),
        "new_balance": new_balance,
        "new_airdrop_balance": new_airdrop_balance,
        "reason": reason,
        "actor": actor,
    })
}

fn admin_event_detail_plan(
    plan: Option<&str>,
    days: u32,
    period_end: u64,
    refund: i64,
    actor: &str,
) -> serde_json::Value {
    serde_json::json!({
        "plan": plan,
        "days": days,
        "period_end": period_end,
        "refund": refund,
        "actor": actor,
    })
}

fn admin_event_detail_ban(banned: bool, actor: &str) -> serde_json::Value {
    serde_json::json!({
        "banned": banned,
        "actor": actor,
    })
}

fn admin_event_detail_session_revoke(sid: &str, actor: &str) -> serde_json::Value {
    serde_json::json!({
        "sid": sid,
        "actor": actor,
    })
}

fn admin_event_detail_session_revoke_all(
    revoked: u64,
    invalidate_legacy: bool,
    actor: &str,
) -> serde_json::Value {
    serde_json::json!({
        "revoked": revoked,
        "invalidate_legacy": invalidate_legacy,
        "actor": actor,
    })
}

fn admin_event_detail_billing_prefs(allow_paid_media: bool, actor: &str) -> serde_json::Value {
    serde_json::json!({
        "allow_paid_media": allow_paid_media,
        "actor": actor,
    })
}

/// Pure refund math for a released `Window`-sourced hold.
/// Only adjusts counters when the window that was charged is still the active window.
fn refund_window_counters(
    kind: &str,
    cost: i64,
    current_win_start: Option<u64>,
    hold_win_start: i64,
    win_views: i64,
    win_search: i64,
) -> Option<(i64, i64)> {
    if hold_win_start < 0 || current_win_start != Some(hold_win_start as u64) {
        return None;
    }
    match kind {
        "upload" | "description" => Some((win_views, (win_search - 1).max(0))),
        "image" | "video" | "similar" => Some(((win_views - cost.max(0)).max(0), win_search)),
        _ => None,
    }
}

const HOLD_TTL_SECS: i64 = 600;

const RESOLVE_HOLD_LEASE_SQL: &str =
    "SELECT hold_id, 1 AS had_lease FROM hold_leases WHERE lease_id = ?1 AND is_guest = ?2
     UNION ALL
     SELECT h.hold_id, 0 AS had_lease FROM charge_holds h
     WHERE h.hold_id = ?1 AND h.is_guest = ?2 AND (?3 IS NULL OR h.created_at > ?3)
       AND NOT EXISTS (SELECT 1 FROM hold_leases l WHERE l.hold_id = h.hold_id)
     LIMIT 1";
const DELETE_CHARGE_HOLD_SQL: &str =
    "DELETE FROM charge_holds WHERE hold_id = ?1 AND is_guest = ?2";

const NEXT_HOLD_SWEEP_SQL: &str =
    "SELECT MIN(created_at) AS min_created FROM (
        SELECT MAX(h.created_at, COALESCE(
            (SELECT MAX(l.created_at) FROM hold_leases l WHERE l.hold_id = h.hold_id), h.created_at
        )) AS created_at FROM charge_holds h
        UNION ALL
        SELECT MIN(l.created_at) FROM hold_leases l
        WHERE NOT EXISTS (SELECT 1 FROM charge_holds h WHERE h.hold_id = l.hold_id)
     )";

const PREVIEW_BUDGET_WINDOW_SECS: i64 = 300;
const PREVIEW_BUDGET_MAX_PER_WINDOW: u32 = 240;
const PREVIEW_ITEM_MAX_HITS_PER_WINDOW: u32 = 4;
/// Bounded in-memory TTL for D1 `site_settings` reads inside `UserAccount` DO.
/// Skips redundant DO->D1 round-trips across guest/session requests while still
/// picking up admin settings updates within seconds.
const SETTINGS_CACHE_TTL_MS: u64 = 20_000;

/// Single-slot bounded in-memory TTL cache for [`Policy`] loaded from D1 `site_settings`.
struct SettingsCache {
    ttl_ms: u64,
    entry: std::cell::RefCell<Option<(u64, Policy)>>,
}

impl SettingsCache {
    fn new(ttl_ms: u64) -> Self {
        Self {
            ttl_ms,
            entry: std::cell::RefCell::new(None),
        }
    }

    fn get(&self, now_ms: u64) -> Option<Policy> {
        let guard = self.entry.borrow();
        let (fetched_at_ms, policy) = guard.as_ref()?;
        // Reject both expired entries and backward clock jumps so a skewed clock
        // can never pin stale site settings beyond `ttl_ms`.
        let age_ms = now_ms.checked_sub(*fetched_at_ms)?;
        (age_ms < self.ttl_ms).then(|| policy.clone())
    }

    fn put(&self, now_ms: u64, policy: Policy) {
        *self.entry.borrow_mut() = Some((now_ms, policy));
    }
}

/// Pure session-context evaluator (host-testable).
#[derive(Debug, Clone)]
pub(crate) struct StoredSessionSnapshot {
    pub assurance_level: AssuranceLevel,
    pub strict_age_ok: bool,
    pub expires_at: u64,
    pub revoked_at: Option<u64>,
}

/// Raw row loaded from DO SQLite `user_safety_state` BEFORE cold-load legacy Safe Mode migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawStoredSafetyRow {
    pub enabled_switchers: Vec<PolicyRef>,
    pub legacy_safe_mode: bool,
    pub pref_version: u64,
    pub terms_version: Option<u32>,
    pub terms_digest: Option<String>,
    pub self_attested_18: bool,
    pub revoked_all_before: u64,
}

/// Active Policy v3 user safety state (Safe Mode removed; monotonic `pref_version`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredSafetyState {
    pub enabled_switchers: Vec<PolicyRef>,
    pub pref_version: u64,
    pub terms_version: Option<u32>,
    pub terms_digest: Option<String>,
    pub self_attested_18: bool,
    pub revoked_all_before: u64,
}

impl Default for StoredSafetyState {
    fn default() -> Self {
        Self {
            enabled_switchers: Vec::new(),
            pref_version: 1,
            terms_version: None,
            terms_digest: None,
            self_attested_18: false,
            revoked_all_before: 0,
        }
    }
}

/// Parse persisted `enabled_switchers_json` into validated, deduplicated `Vec<PolicyRef>`.
///
/// Accepts canonical `{"id": "...", "grant_generation": N}` objects AND compact `"<id>@<gen>"`
/// strings. Legacy unversioned v2 policy IDs (without `grant_generation`) are dropped fail-closed
/// so prior v2 opt-ins never silently grant v3 bypasses.
pub(crate) fn parse_stored_policy_refs(raw_json: &str) -> Vec<PolicyRef> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw_json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let parsed = if let Some(s) = item.as_str() {
            PolicyRef::from_key(s.trim()).ok()
        } else {
            serde_json::from_value::<PolicyRef>(item)
                .ok()
                .filter(|p| p.validate().is_ok())
        };
        if let Some(pref) = parsed
            && !out.contains(&pref)
        {
            out.push(pref);
        }
    }
    out
}

/// Cold-load Safe Mode wipe migration (Codex MEDIUM #6):
///
/// If legacy `safe_mode == true`, atomically clears `enabled_switchers = []`,
/// clears legacy `safe_mode = false`, increments `pref_version`, and returns
/// `(migrated_state, needs_persist = true)` so the DO persists immediately
/// BEFORE serving any `SessionContext`!
pub(crate) fn migrate_legacy_safe_mode_on_load(
    raw: RawStoredSafetyRow,
) -> (StoredSafetyState, bool) {
    let base_ver = raw.pref_version.max(1);
    if raw.legacy_safe_mode {
        (
            StoredSafetyState {
                enabled_switchers: Vec::new(),
                pref_version: base_ver.saturating_add(1),
                terms_version: raw.terms_version,
                terms_digest: raw.terms_digest,
                self_attested_18: raw.self_attested_18,
                revoked_all_before: raw.revoked_all_before,
            },
            true,
        )
    } else {
        (
            StoredSafetyState {
                enabled_switchers: raw.enabled_switchers,
                pref_version: base_ver,
                terms_version: raw.terms_version,
                terms_digest: raw.terms_digest,
                self_attested_18: raw.self_attested_18,
                revoked_all_before: raw.revoked_all_before,
            },
            false,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PrefsUpdateOutcome {
    Updated(StoredSafetyState),
    VersionConflict { current: StoredSafetyState },
}

/// Pure optimistic-concurrency state transition for `UserAccount` DO `/prefs-update`.
///
/// When `expected_pref_version` is supplied and differs from `current.pref_version`,
/// rejects with `VersionConflict` carrying fresh state without mutating.
/// On success, atomically replaces `enabled_switchers` and increments `pref_version`.
pub(crate) fn apply_prefs_update(
    current: &StoredSafetyState,
    enabled_switchers: Vec<PolicyRef>,
    expected_pref_version: Option<u64>,
) -> PrefsUpdateOutcome {
    let cur_ver = current.pref_version.max(1);
    if let Some(expected) = expected_pref_version
        && expected != cur_ver
    {
        return PrefsUpdateOutcome::VersionConflict {
            current: StoredSafetyState {
                pref_version: cur_ver,
                ..current.clone()
            },
        };
    }
    let mut deduped = Vec::with_capacity(enabled_switchers.len());
    for pref in enabled_switchers {
        if pref.validate().is_ok() && !deduped.contains(&pref) {
            deduped.push(pref);
        }
    }
    PrefsUpdateOutcome::Updated(StoredSafetyState {
        enabled_switchers: deduped,
        pref_version: cur_ver.saturating_add(1),
        ..current.clone()
    })
}

pub(crate) fn compute_session_context(
    banned: bool,
    suspended: bool,
    requested_sid: Option<&str>,
    session_row: Option<&StoredSessionSnapshot>,
    safety: &StoredSafetyState,
    now: u64,
) -> SessionContext {
    let pref_version = safety.pref_version.max(1);
    if banned || suspended {
        return SessionContext {
            active: false,
            banned,
            suspended,
            sid_valid: false,
            assurance_level: AssuranceLevel::None,
            strict_age_ok: false,
            terms_version_accepted: safety.terms_version,
            terms_digest_accepted: safety.terms_digest.clone(),
            enabled_switchers: Vec::new(),
            pref_version,
        };
    }

    match requested_sid {
        Some(_) => {
            let Some(row) = session_row else {
                return SessionContext {
                    active: true,
                    banned: false,
                    suspended: false,
                    sid_valid: false,
                    assurance_level: AssuranceLevel::None,
                    strict_age_ok: false,
                    terms_version_accepted: safety.terms_version,
                    terms_digest_accepted: safety.terms_digest.clone(),
                    enabled_switchers: Vec::new(),
                    pref_version,
                };
            };
            let valid = row.revoked_at.is_none() && row.expires_at > now;
            if !valid {
                return SessionContext {
                    active: true,
                    banned: false,
                    suspended: false,
                    sid_valid: false,
                    assurance_level: AssuranceLevel::None,
                    strict_age_ok: false,
                    terms_version_accepted: safety.terms_version,
                    terms_digest_accepted: safety.terms_digest.clone(),
                    enabled_switchers: Vec::new(),
                    pref_version,
                };
            }
            let effective_assurance = match row.assurance_level {
                AssuranceLevel::None if safety.self_attested_18 => AssuranceLevel::SelfAttestation,
                other => other,
            };
            let strict_age_ok = row.strict_age_ok && effective_assurance == AssuranceLevel::Verified18;
            SessionContext {
                active: true,
                banned: false,
                suspended: false,
                sid_valid: true,
                assurance_level: effective_assurance,
                strict_age_ok,
                terms_version_accepted: safety.terms_version,
                terms_digest_accepted: safety.terms_digest.clone(),
                enabled_switchers: safety.enabled_switchers.clone(),
                pref_version,
            }
        }
        None => {
            // Legacy wallet cutover token (no `sid`): honored only if not banned and
            // `session-revoke-all` has not invalidated prior sessions. Never grants strict_age_ok.
            let legacy_valid = safety.revoked_all_before == 0;
            let assurance = if safety.self_attested_18 {
                AssuranceLevel::SelfAttestation
            } else {
                AssuranceLevel::None
            };
            SessionContext {
                active: true,
                banned: false,
                suspended: false,
                sid_valid: legacy_valid,
                assurance_level: assurance,
                strict_age_ok: false,
                terms_version_accepted: safety.terms_version,
                terms_digest_accepted: safety.terms_digest.clone(),
                enabled_switchers: if !legacy_valid {
                    Vec::new()
                } else {
                    safety.enabled_switchers.clone()
                },
                pref_version,
            }
        }
    }
}

/// Pure preview transform rate budget decision (separate from clear-view billing).
/// Enforces per-window unique item cap, per-item repeat hit cap, and total hits cap
/// so repeating a single preview URL can never cause unbounded origin/transform load (Cycle 3 H7).
pub(crate) fn decide_preview_budget(
    item_hits: u32,
    unique_count: u32,
    total_hits: u32,
    max_unique: u32,
    max_item_hits: u32,
) -> (bool, u32) {
    let max_total_hits = max_unique.saturating_mul(2);
    if item_hits >= max_item_hits || total_hits >= max_total_hits {
        return (false, 0);
    }
    if item_hits == 0 && unique_count >= max_unique {
        return (false, 0);
    }
    let next_unique = if item_hits == 0 {
        unique_count.saturating_add(1)
    } else {
        unique_count
    };
    let next_total = total_hits.saturating_add(1);
    let rem_unique = max_unique.saturating_sub(next_unique);
    let rem_total = max_total_hits.saturating_sub(next_total);
    (true, rem_unique.min(rem_total))
}

/// Pure helper determining whether a `SessionRevokeAllReq` targets a selective subset
/// (including legacy-only invalidation) rather than revoking every active `v2` session (Cycle 3 H3).
pub(crate) fn is_selective_revoke(req: &SessionRevokeAllReq) -> bool {
    req.identity_key.is_some()
        || req.strict_only
        || req.revoke_sid.is_some()
        || req.invalidate_legacy
}

struct RefundGuard<'a> {
    set: &'a std::cell::RefCell<HashSet<String>>,
    key: String,
}

impl Drop for RefundGuard<'_> {
    fn drop(&mut self) {
        self.set.borrow_mut().remove(&self.key);
    }
}

enum FreeOutcome {
    NotCovered,
    AlreadyCovered,
    Reserved(Vec<u8>),
}

struct ChargeHold {
    kind: String,
    source: String,
    cost: i64,
    free_cost: i64,
    airdrop_cost: i64,
    split_tracked: bool,
    day: i64,
    path: String,
    win_start: i64,
    free_hash: Vec<u8>,
}

fn now_ms() -> u64 {
    Date::now().as_millis()
}

fn now_secs() -> u64 {
    now_ms() / 1000
}

fn json<T: serde::Serialize>(v: &T, status: u16) -> Result<Response> {
    Ok(Response::from_json(v)?.with_status(status))
}

// ---------------------------------------------------------------------------
// Durable Object
// ---------------------------------------------------------------------------

#[durable_object]
pub struct UserAccount {
    state: State,
    env: Env,
    handoff_schema_ready: std::cell::Cell<bool>,
    handoff_last_purge: std::cell::Cell<i64>,
    holds_schema_ready: std::cell::Cell<bool>,
    holds_last_purge: std::cell::Cell<i64>,
    refunding_holds: std::cell::RefCell<HashSet<String>>,
    sessions_schema_ready: std::cell::Cell<bool>,
    sessions_last_purge: std::cell::Cell<i64>,
    admin_events_schema_ready: std::cell::Cell<bool>,
    settings_cache: SettingsCache,
}

impl DurableObject for UserAccount {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            handoff_schema_ready: std::cell::Cell::new(false),
            handoff_last_purge: std::cell::Cell::new(0),
            holds_schema_ready: std::cell::Cell::new(false),
            holds_last_purge: std::cell::Cell::new(0),
            refunding_holds: std::cell::RefCell::new(HashSet::new()),
            sessions_schema_ready: std::cell::Cell::new(false),
            sessions_last_purge: std::cell::Cell::new(0),
            admin_events_schema_ready: std::cell::Cell::new(false),
            settings_cache: SettingsCache::new(SETTINGS_CACHE_TTL_MS),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let path = req.path();
        // Routes that use DO SQLite/storage directly and do not need site policy loading.
        match (req.method(), path.as_str()) {
            (Method::Post, "/session-context") => {
                let text = req.text().await.unwrap_or_default();
                let body: SessionContextReq = if text.trim().is_empty() {
                    SessionContextReq { sid: None }
                } else {
                    serde_json::from_str(&text)
                        .map_err(|e| worker::Error::RustError(e.to_string()))?
                };
                return self.session_context(body).await;
            }
            (Method::Post, "/session-issue") => {
                return self.session_issue(req.json().await?).await;
            }
            (Method::Post, "/session-revoke") => {
                return self.session_revoke(req.json().await?);
            }
            (Method::Post, "/session-revoke-all") => {
                let text = req.text().await.unwrap_or_default();
                let body: SessionRevokeAllReq = if text.trim().is_empty() {
                    SessionRevokeAllReq::default()
                } else {
                    serde_json::from_str(&text)
                        .map_err(|e| worker::Error::RustError(e.to_string()))?
                };
                return self.session_revoke_all(body);
            }
            (Method::Post, "/session-info") => {
                return self.session_info(req.json().await?);
            }
            (Method::Post, "/prefs-update") => {
                return self.prefs_update(req.json().await?).await;
            }
            (Method::Post, "/billing-prefs") => {
                return self.billing_prefs(req.json().await?).await;
            }
            (Method::Post, "/terms-accept") => {
                return self.terms_accept(req.json().await?);
            }
            (Method::Post, "/age-confirm") => {
                return self.age_confirm(req.json().await?);
            }
            (Method::Post, "/handoff-start") => {
                return self.handoff_start(req.json().await?);
            }
            (Method::Post, "/handoff-info") => {
                return self.handoff_info(req.json().await?);
            }
            (Method::Post, "/handoff-approve") => {
                return self.handoff_approve(req.json().await?);
            }
            (Method::Post, "/handoff-poll") => {
                return self.handoff_poll(req.json().await?);
            }
            (Method::Post, "/handoff-consume") => {
                return self.handoff_consume(req.json().await?);
            }
            (Method::Post, "/transfer-create") => {
                return self.transfer_create(req.json().await?);
            }
            (Method::Post, "/transfer-claim") => {
                return self.transfer_claim(req.json().await?);
            }
            (Method::Post, "/transfer-revoke") => {
                return self.transfer_revoke(req.json().await?);
            }
            (Method::Post, "/commit") => {
                return self.commit(req.json().await?).await;
            }
            (Method::Post, "/release") => {
                return self.release(req.json().await?).await;
            }
            (Method::Post, "/commit-guest") => {
                return self.commit_guest(req.json().await?).await;
            }
            (Method::Post, "/release-guest") => {
                return self.release_guest(req.json().await?).await;
            }
            (Method::Post, "/payment-applied") => {
                let hash: String = req.json().await?;
                let applied = self.get_or(&format!("credit:tx:{hash}"), false).await?;
                return json(&applied, 200);
            }
            (Method::Post, "/check-active") => {
                return if self.get_or("banned", false).await?
                    || self.get_or("suspended", false).await?
                {
                    Response::error("banned or suspended", 403)
                } else {
                    Response::ok("")
                };
            }
            (Method::Post, "/preview-budget") => {
                let body: PreviewBudgetReq = req.json().await?;
                // Only guest preview requests need `policy.login_required`; authenticated
                // callers skip D1 entirely even on a cold DO.
                let login_required = if body.guest {
                    self.load_policy_cached().await?.login_required
                } else {
                    false
                };
                return self.preview_budget(body, login_required).await;
            }
            _ => {}
        }

        // Hot read/metering routes use the short-TTL in-memory cache to skip redundant
        // DO->D1 round-trips; rare billing/admin mutations always read fresh from D1 and
        // refresh the cache.
        match (req.method(), path.as_str()) {
            (Method::Post, "/guest") => {
                let body = req.json().await?;
                let policy = self.load_policy_cached().await?;
                self.guest(body, &policy).await
            }
            (Method::Post, "/reserve-guest") => {
                let body = req.json().await?;
                let policy = self.load_policy_cached().await?;
                self.reserve_guest(body, &policy).await
            }
            (Method::Post, "/charge") => {
                let body = req.json().await?;
                let policy = self.load_policy_cached().await?;
                self.charge(body, &policy, false).await
            }
            (Method::Post, "/can-charge") => {
                let body = req.json().await?;
                let policy = self.load_policy_cached().await?;
                self.charge(body, &policy, true).await
            }
            (Method::Post, "/reserve") => {
                let body = req.json().await?;
                let policy = self.load_policy_cached().await?;
                self.reserve(body, &policy).await
            }
            (Method::Get, "/status") => {
                let readonly = req
                    .url()
                    .ok()
                    .and_then(|u| {
                        u.query_pairs()
                            .find(|(k, _)| k == "readonly")
                            .map(|(_, v)| v == "1" || v.eq_ignore_ascii_case("true"))
                    })
                    .unwrap_or(false);
                let policy = self.load_policy_cached().await?;
                if readonly {
                    json(&self.status_resp_readonly(&policy).await?, 200)
                } else {
                    json(&self.status_resp(&policy).await?, 200)
                }
            }
            (Method::Get, "/status-readonly") => {
                let policy = self.load_policy_cached().await?;
                json(&self.status_resp_readonly(&policy).await?, 200)
            }
            (Method::Get, "/admin-inspect") => {
                let policy = self.load_policy_cached().await?;
                json(&self.admin_inspect(&policy).await?, 200)
            }
            (Method::Post, "/init") => {
                let body = req.json().await?;
                let policy = self.load_policy_fresh().await?;
                self.init(body, &policy).await
            }
            (Method::Post, "/credit") => {
                let body = req.json().await?;
                let policy = self.load_policy_fresh().await?;
                self.credit(body, &policy).await
            }
            (Method::Post, "/subscribe") => {
                let body = req.json().await?;
                let policy = self.load_policy_fresh().await?;
                self.subscribe(body, &policy).await
            }
            (Method::Post, "/unsubscribe") => {
                let policy = self.load_policy_fresh().await?;
                self.unsubscribe(&policy).await
            }
            (Method::Post, "/ban") => {
                let body = req.json().await?;
                let policy = self.load_policy_fresh().await?;
                self.ban(body, &policy).await
            }
            (Method::Post, "/admin-plan") => {
                let body = req.json().await?;
                let policy = self.load_policy_fresh().await?;
                self.admin_plan(body, &policy).await
            }
            (Method::Post, "/merge-preview") => {
                let body = req.json().await?;
                let policy = self.load_policy_fresh().await?;
                self.merge_preview(body, &policy).await
            }
            (Method::Post, "/merge-drain") => {
                let body = req.json().await?;
                let policy = self.load_policy_fresh().await?;
                self.merge_drain(body, &policy).await
            }
            (Method::Post, "/merge-receive") => {
                let body = req.json().await?;
                let policy = self.load_policy_fresh().await?;
                self.merge_receive(body, &policy).await
            }
            _ => Response::error("not found", 404),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        let storage = self.state.storage();
        let now = now_secs();
        let today = now / 86_400;
        // Reclaim and refund any expired uncommitted charge holds (Cycle 2 D-3 / Cycle 3 H4).
        // Propagate errors so the Workers runtime retries the alarm rather than dropping refunds.
        self.reclaim_expired_holds(now as i64, true).await?;
        let _ = self
            .prune_expired_seen_buckets(today.saturating_sub(1))
            .await;
        self.prune_expired_free_usage(today);

        if storage.get::<String>("plan").await?.is_some() {
            let period_end: u64 = self.get_or("period_end", 0).await?;
            if period_end <= now {
                // An inactive plan already hides its allowances. Keep the counters in
                // case the user subscribes again during the same five-hour window.
                storage.delete("plan").await?;
                storage.put("pending_plan_expire_end", period_end).await?;
            }
        }
        if let Some(expired_end) = storage.get::<u64>("pending_plan_expire_end").await? {
            let renewed = storage.get::<String>("plan").await?.is_some()
                && self.get_or("period_end", 0u64).await? > now;
            if renewed {
                storage.delete("pending_plan_expire_end").await?;
            } else {
                match self.reconcile_expired_plan_d1(expired_end).await {
                    Ok(()) => {
                        storage.delete("pending_plan_expire_end").await?;
                    }
                    Err(e) => {
                        worker::console_error!(
                            "reconcile_expired_plan_d1 failed (will retry on next alarm): {e:?}"
                        );
                    }
                }
            }
        }
        self.schedule_next_alarm(now).await?;
        Response::ok("")
    }
}

impl UserAccount {
    async fn do_account_key(&self) -> Result<Option<String>> {
        if let Some(name) = self
            .state
            .id()
            .name()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            return Ok(Some(name));
        }
        Ok(self
            .state
            .storage()
            .get::<String>("address")
            .await?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()))
    }

    async fn reconcile_expired_plan_d1(&self, expired_end: u64) -> Result<()> {
        let Some(do_key) = self.do_account_key().await? else {
            return Ok(());
        };
        let db = self.env.d1(crate::D1_BINDING)?;
        let mut stmts = Vec::with_capacity(2);
        stmts.push(
            db.prepare(RECONCILE_EXPIRED_PLAN_D1_SQL)
                .bind(&[do_key.as_str().into(), (expired_end as f64).into()])?,
        );
        if crate::session::is_valid_principal(&do_key) {
            stmts.push(
                db.prepare(RECONCILE_EXPIRED_LEGACY_USERS_SQL)
                    .bind(&[do_key.as_str().into()])?,
            );
        }
        let results = db.batch(stmts).await?;
        if let Some(failed) = results.into_iter().find(|r| !r.success()) {
            return Err(worker::Error::RustError(
                failed
                    .error()
                    .unwrap_or_else(|| "D1 plan expiration reconciliation failed".into()),
            ));
        }
        Ok(())
    }

    /// Sweeps and deletes all `seen:<day>` KV buckets strictly older than `min_keep_day`
    /// in bounded lexicographic pages so intermittent viewing never leaks storage.
    async fn prune_expired_seen_buckets(&self, min_keep_day: u64) -> Result<usize> {
        if min_keep_day == 0 {
            return Ok(0);
        }
        const PAGE_LIMIT: usize = 64;
        const DELETE_BATCH_MAX: usize = 128;

        let storage = self.state.storage();
        let mut start_after: Option<String> = None;
        let mut deleted_total = 0usize;

        loop {
            let mut opts = ListOptions::new().prefix("seen:").limit(PAGE_LIMIT);
            if let Some(ref start_key) = start_after {
                opts = opts.start(start_key);
            }
            let page = storage.list_with_options(opts).await?;
            let page_keys: Vec<String> = js_sys::Array::from(&page.keys())
                .iter()
                .filter_map(|v| v.as_string())
                .collect();
            let fetched = page_keys.len();
            if fetched == 0 {
                break;
            }
            let last_key = page_keys.last().cloned();
            let to_delete = expired_seen_keys(page_keys.iter().map(String::as_str), min_keep_day);
            for chunk in to_delete.chunks(DELETE_BATCH_MAX) {
                let batch: Vec<&str> = chunk.iter().map(String::as_str).collect();
                deleted_total = deleted_total.saturating_add(storage.delete_multiple(batch).await?);
            }
            if fetched < PAGE_LIMIT {
                break;
            }
            let Some(last) = last_key else {
                break;
            };
            start_after = Some(format!("{last}\0"));
        }
        Ok(deleted_total)
    }

    /// Deletes expired `free_usage` rows on DO SQLite without creating the table on cold DOs.
    fn prune_expired_free_usage(&self, current_day: u64) {
        let db = self.state.storage().sql();
        let _ = db.exec(
            "DELETE FROM free_usage WHERE day < ?1",
            vec![(current_day as i64).into()],
        );
    }
    async fn load_policy_cached(&self) -> Result<Policy> {
        let now = now_ms();
        if let Some(policy) = self.settings_cache.get(now) {
            return Ok(policy);
        }
        self.load_policy_fresh().await
    }

    async fn load_policy_fresh(&self) -> Result<Policy> {
        let policy = settings::load(&self.env).await?;
        self.settings_cache.put(now_ms(), policy.clone());
        Ok(policy)
    }

    async fn write_fields(&self, fields: serde_json::Value) -> Result<()> {
        // DO multi-put takes a plain JS object. BigInt preserves exact i64 balances.
        let serializer = serde_wasm_bindgen::Serializer::new()
            .serialize_maps_as_objects(true)
            .serialize_large_number_types_as_bigints(true);
        let object = serde::Serialize::serialize(&fields, &serializer)?;
        self.state.storage().put_multiple_raw(object.into()).await
    }

    async fn write_plan(&self, mut fields: serde_json::Value, end: u64, now: u64) -> Result<()> {
        fields["period_end"] = end.into();
        let storage = self.state.storage();
        if end > now && should_roll(storage.get("win_start").await?, now) {
            fields["win_start"] = now.into();
            fields["win_views"] = 0.into();
            fields["win_search"] = 0.into();
        }
        self.write_fields(fields).await?;
        if end <= now {
            storage.delete("plan").await?;
        } else {
            storage.delete("pending_plan_expire_end").await?;
        }
        self.schedule_next_alarm(now).await?;
        Ok(())
    }

    /// Schedules the next subscription, charge hold, commit receipt, or plan-mirror expiry.
    async fn schedule_next_alarm(&self, now: u64) -> Result<()> {
        let storage = self.state.storage();
        let mut earliest: Option<u64> = None;

        if storage.get::<String>("plan").await?.is_some() {
            let period_end: u64 = self.get_or("period_end", 0).await?;
            if period_end > now {
                earliest = Some(period_end);
            }
        }

        if storage.get::<u64>("pending_plan_expire_end").await?.is_some() {
            let retry_at = now.saturating_add(60);
            earliest = Some(match earliest {
                Some(cur) => cur.min(retry_at),
                None => retry_at,
            });
        }

        if let Ok(db) = self.ensure_holds_table() {
            #[derive(serde::Deserialize)]
            struct MinRow {
                min_created: Option<i64>,
            }
            if let Ok(rows) = db
                .exec(NEXT_HOLD_SWEEP_SQL, None)
                .and_then(|c| c.to_array::<MinRow>())
                && let Some(min_created) = rows.first().and_then(|r| r.min_created)
            {
                let hold_exp = min_created.saturating_add(HOLD_TTL_SECS).max(0) as u64;
                earliest = Some(match earliest {
                    Some(cur) => cur.min(hold_exp),
                    None => hold_exp,
                });
            }
        }

        if let Some(target) = earliest {
            let delta_secs = target.saturating_sub(now).max(1);
            storage.set_alarm((delta_secs.saturating_mul(1000)) as i64).await?;
        } else {
            storage.delete_alarm().await?;
        }
        Ok(())
    }

    // Refund the historical price actually paid, split across `(total, paid, airdrop, free)`.
    // Legacy subscriptions were sold at the compile-time price. Admin-granted periods have zero basis.
    async fn refund_split(
        &self,
        id: Option<&str>,
        end: u64,
        now: u64,
    ) -> Result<(i64, i64, i64, i64)> {
        let Some(plan) = id.and_then(config::plan).filter(|_| end > now) else {
            return Ok((0, 0, 0, 0));
        };
        let storage = self.state.storage();
        let paid = self.get_or("plan_paid", plan.price_points).await?.max(0);
        let paid_airdrop = self
            .get_or("plan_paid_airdrop", 0i64)
            .await?
            .clamp(0, paid);
        let paid_real = match storage.get::<i64>("plan_paid_real").await? {
            Some(r) => r.clamp(0, paid.saturating_sub(paid_airdrop)),
            None => paid.saturating_sub(paid_airdrop),
        };
        Ok(prorated_refund_split(
            paid,
            paid_real,
            paid_airdrop,
            plan.period_secs,
            end.saturating_sub(now),
        ))
    }

    fn ensure_holds_table(&self) -> Result<worker::SqlStorage> {
        let db = self.state.storage().sql();
        if !self.holds_schema_ready.get() {
            db.exec(
                "CREATE TABLE IF NOT EXISTS charge_holds (\
                    hold_id TEXT PRIMARY KEY,\
                    is_guest INTEGER NOT NULL,\
                    kind TEXT NOT NULL,\
                    source TEXT NOT NULL,\
                    cost INTEGER NOT NULL,\
                    free_cost INTEGER NOT NULL DEFAULT 0,\
                    airdrop_cost INTEGER NOT NULL DEFAULT 0,\
                    split_tracked INTEGER NOT NULL DEFAULT 0,\
                    day INTEGER NOT NULL,\
                    path TEXT NOT NULL,\
                    win_start INTEGER NOT NULL,\
                    free_hash BLOB NOT NULL,\
                    created_at INTEGER NOT NULL\
                )",
                None,
            )?;
            #[derive(serde::Deserialize)]
            struct ColInfo {
                name: String,
            }
            let cols: Vec<ColInfo> = db
                .exec("PRAGMA table_info(charge_holds)", None)?
                .to_array()?;
            let col_names: Vec<&str> = cols.iter().map(|c| c.name.as_str()).collect();
            if !col_names.contains(&"free_cost") {
                db.exec(
                    "ALTER TABLE charge_holds ADD COLUMN free_cost INTEGER NOT NULL DEFAULT 0",
                    None,
                )?;
            }
            if !col_names.contains(&"airdrop_cost") {
                db.exec(
                    "ALTER TABLE charge_holds ADD COLUMN airdrop_cost INTEGER NOT NULL DEFAULT 0",
                    None,
                )?;
            }
            if !col_names.contains(&"split_tracked") {
                db.exec(
                    "ALTER TABLE charge_holds ADD COLUMN split_tracked INTEGER NOT NULL DEFAULT 0",
                    None,
                )?;
            }
            // Run unconditionally even when `split_tracked` already existed so accounts
            // migrated through intermediate -> `01e0d3a` have positive-split holds repaired,
            // while ambiguous `(0, 0)` rows stay conservatively untracked (`split_tracked = 0`).
            db.exec(CHARGE_HOLDS_BACKFILL_SPLIT_TRACKED_SQL, None)?;
            db.exec(
                "CREATE TABLE IF NOT EXISTS hold_leases (\
                    lease_id TEXT PRIMARY KEY,\
                    hold_id TEXT NOT NULL,\
                    is_guest INTEGER NOT NULL,\
                    created_at INTEGER NOT NULL\
                )",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_charge_holds_created ON charge_holds(created_at)",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_charge_holds_guest_path ON charge_holds(is_guest, path)",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_hold_leases_hold ON hold_leases(hold_id)",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_hold_leases_created ON hold_leases(created_at)",
                None,
            )?;
            self.holds_schema_ready.set(true);
        }
        Ok(db)
    }

    /// Finds an active in-flight parent hold that still has at least one unexpired lease
    /// so concurrent identical requests coalesce via per-participant `hold_leases` (Cycle 3 H1 / Cycle 4 I2-I3).
    fn find_in_flight_hold(
        db: &worker::SqlStorage,
        is_guest: bool,
        kind: &str,
        path: &str,
        cutoff: i64,
    ) -> Result<Option<String>> {
        #[derive(serde::Deserialize)]
        struct HoldIdRow {
            hold_id: String,
        }
        let guest_flag: i64 = if is_guest { 1 } else { 0 };
        let rows: Vec<HoldIdRow> = db
            .exec(
                "SELECT h.hold_id FROM charge_holds h \
                 WHERE h.is_guest = ?1 AND h.kind = ?2 AND h.path = ?3 \
                   AND EXISTS (SELECT 1 FROM hold_leases l WHERE l.hold_id = h.hold_id AND l.created_at > ?4) \
                 LIMIT 1",
                vec![guest_flag.into(), kind.into(), path.into(), cutoff.into()],
            )?
            .to_array()?;
        Ok(rows.into_iter().next().map(|r| r.hold_id))
    }

    fn attach_hold_lease(
        db: &worker::SqlStorage,
        parent_hold_id: &str,
        is_guest: bool,
        now: i64,
    ) -> Result<String> {
        let lease_id = uuid::Uuid::new_v4().to_string();
        let guest_flag: i64 = if is_guest { 1 } else { 0 };
        db.exec(
            "INSERT INTO hold_leases (lease_id, hold_id, is_guest, created_at) VALUES (?1, ?2, ?3, ?4)",
            vec![
                lease_id.clone().into(),
                parent_hold_id.into(),
                guest_flag.into(),
                now.into(),
            ],
        )?;
        Ok(lease_id)
    }

    /// Resolves a caller-supplied `lease_id` (or legacy pre-deploy `hold_id` without lease rows)
    /// to `(parent_hold_id, had_lease_row)`.
    fn resolve_lease_hold_id(
        db: &worker::SqlStorage,
        lease_or_hold_id: &str,
        is_guest: bool,
        legacy_cutoff: Option<i64>,
    ) -> Result<Option<(String, bool)>> {
        #[derive(serde::Deserialize)]
        struct HoldIdRow {
            hold_id: String,
            had_lease: i64,
        }
        let rows: Vec<HoldIdRow> = db
            .exec(
                RESOLVE_HOLD_LEASE_SQL,
                vec![
                    lease_or_hold_id.into(),
                    i64::from(is_guest).into(),
                    legacy_cutoff.into(),
                ],
            )?
            .to_array()?;
        Ok(rows
            .into_iter()
            .next()
            .map(|r| (r.hold_id, r.had_lease != 0)))
    }

    /// Commit removes the refundable parent and keeps its leases as receipts until
    /// the expiry sweep. A refund removes the leases, so it cannot confirm a retry.
    fn hold_for_commit(
        &self,
        db: &worker::SqlStorage,
        lease_id: &str,
        is_guest: bool,
        now: i64,
    ) -> Result<Option<String>> {
        // An expired lease-free parent may already be partway through an alarm refund.
        let Some((parent, had_lease)) =
            Self::resolve_lease_hold_id(db, lease_id, is_guest, Some(now - HOLD_TTL_SECS))?
        else {
            return Ok(None);
        };
        if self.refunding_holds.borrow().contains(&parent) {
            return Ok(None);
        }
        if had_lease {
            db.exec(
                "UPDATE hold_leases SET created_at = ?2 WHERE hold_id = ?1
                 AND EXISTS (SELECT 1 FROM charge_holds WHERE hold_id = ?1)",
                vec![parent.as_str().into(), now.into()],
            )?;
        } else {
            db.exec(
                "INSERT INTO hold_leases (lease_id, hold_id, is_guest, created_at) VALUES (?1, ?1, ?2, ?3)",
                vec![parent.as_str().into(), i64::from(is_guest).into(), now.into()],
            )?;
        }
        Ok(Some(parent))
    }

    fn peek_charge_hold(
        db: &worker::SqlStorage,
        hold_id: &str,
        is_guest: bool,
    ) -> Result<Option<ChargeHold>> {
        #[derive(serde::Deserialize)]
        struct RawHoldRow {
            kind: String,
            source: String,
            cost: i64,
            free_cost: i64,
            airdrop_cost: i64,
            split_tracked: i64,
            day: i64,
            path: String,
            win_start: i64,
            free_hash_hex: String,
        }
        let guest_flag: i64 = if is_guest { 1 } else { 0 };
        let rows: Vec<RawHoldRow> = db
            .exec(
                "SELECT kind, source, cost, free_cost, airdrop_cost, split_tracked, day, path, win_start, hex(free_hash) AS free_hash_hex \
                 FROM charge_holds WHERE hold_id = ?1 AND is_guest = ?2",
                vec![hold_id.into(), guest_flag.into()],
            )?
            .to_array()?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let free_hash = if row.free_hash_hex.is_empty() {
            Vec::new()
        } else {
            hex::decode(&row.free_hash_hex)
                .map_err(|e| worker::Error::RustError(format!("invalid hold free_hash: {e}")))?
        };
        Ok(Some(ChargeHold {
            kind: row.kind,
            source: row.source,
            cost: row.cost,
            free_cost: row.free_cost,
            airdrop_cost: row.airdrop_cost,
            split_tracked: row.split_tracked != 0,
            day: row.day,
            path: row.path,
            win_start: row.win_start,
            free_hash,
        }))
    }

    /// Crash-safe exact-once refund & deletion of a parent `charge_holds` row (Cycle 3 H4).
    ///
    /// 1. Synchronously removes `hold_leases` for `hold_id` and records `hold_id` in
    ///    `refunding_holds` before any `.await` so no concurrent `reserve` can coalesce onto
    ///    it and no concurrent alarm/release can double-refund it.
    /// 2. Guards KV refunds (`balance`/`free_balance`/`airdrop_balance` or `win_*`) with an
    ///    atomic `"rf:{hold_id}"` marker written in the same `write_fields` call so a crash
    ///    after KV write and before SQLite delete can never double-refund on retry, while a KV
    ///    write failure leaves `charge_holds` intact for alarm retry instead of losing funds.
    /// 3. Deletes `charge_holds` in SQLite and then best-effort deletes the temporary KV marker.
    async fn refund_and_delete_hold(
        &self,
        db: &worker::SqlStorage,
        hold_id: &str,
        hold: ChargeHold,
        is_guest: bool,
    ) -> Result<()> {
        // Synchronously detach all leases before any `.await` so no concurrent `reserve`
        // can attach a new lease to this dying hold.
        db.exec(
            "DELETE FROM hold_leases WHERE hold_id = ?1",
            vec![hold_id.into()],
        )?;
        if !self.refunding_holds.borrow_mut().insert(hold_id.to_string()) {
            return Ok(());
        }
        let _guard = RefundGuard {
            set: &self.refunding_holds,
            key: hold_id.to_string(),
        };

        if !hold.free_hash.is_empty() {
            db.exec(
                "DELETE FROM free_usage WHERE day = ?1 AND kind = ?2 AND resource = ?3",
                vec![
                    hold.day.into(),
                    hold.kind.clone().into(),
                    hold.free_hash.into(),
                ],
            )?;
        }

        let mut used_kv_marker: Option<String> = None;
        if !is_guest {
            match hold.source.as_str() {
                "balance" => {
                    let marker = format!("rf:{hold_id}");
                    let storage = self.state.storage();
                    if storage.get::<bool>(&marker).await?.is_none() {
                        let balance: i64 = self.get_or("balance", 0).await?;
                        let tracked_fb: Option<i64> = storage.get("free_balance").await?;
                        let tracked_ab: Option<i64> = storage.get("airdrop_balance").await?;
                        if tracked_fb.is_none() && !hold.split_tracked {
                            // Untracked legacy DO releasing a pre-upgrade hold: restore `balance`
                            // only without fabricating a partial `free_balance` key (which would
                            // bypass `ensure_legacy_balance_basis` on the next mutation).
                            let next_bal = balance.max(0).saturating_add(hold.cost.max(0));
                            self.write_fields(serde_json::json!({
                                "balance": next_bal,
                                (marker.clone()): true,
                            }))
                            .await?;
                        } else {
                            let (next_bal, next_fb, next_ab) =
                                restore_hold_balance_split_with_tracking(
                                    balance,
                                    tracked_fb.unwrap_or(0),
                                    tracked_ab.unwrap_or(0),
                                    hold.cost,
                                    hold.free_cost,
                                    hold.airdrop_cost,
                                    hold.split_tracked,
                                );
                            let mut fields = serde_json::json!({
                                "balance": next_bal,
                                (marker.clone()): true,
                            });
                            if tracked_fb.is_some() || hold.free_cost > 0 {
                                fields["free_balance"] = next_fb.into();
                            }
                            if tracked_ab.is_some()
                                || hold.airdrop_cost > 0
                                || (!hold.split_tracked && next_ab != tracked_ab.unwrap_or(0))
                            {
                                fields["airdrop_balance"] = next_ab.into();
                            }
                            self.write_fields(fields).await?;
                        }
                    }
                    used_kv_marker = Some(marker);
                }
                "window" => {
                    let marker = format!("rf:{hold_id}");
                    if self.state.storage().get::<bool>(&marker).await?.is_none() {
                        let current_win_start: Option<u64> =
                            self.state.storage().get("win_start").await?;
                        let win_views: i64 = self.get_or("win_views", 0).await?;
                        let win_search: i64 = self.get_or("win_search", 0).await?;
                        if let Some((next_views, next_search)) = refund_window_counters(
                            &hold.kind,
                            hold.cost,
                            current_win_start,
                            hold.win_start,
                            win_views,
                            win_search,
                        ) {
                            self.write_fields(serde_json::json!({
                                "win_views": next_views,
                                "win_search": next_search,
                                (marker.clone()): true,
                            }))
                            .await?;
                            used_kv_marker = Some(marker);
                        }
                    } else {
                        used_kv_marker = Some(marker);
                    }
                }
                _ => {}
            }
        }

        db.exec(
            "DELETE FROM hold_leases WHERE hold_id = ?1",
            vec![hold_id.into()],
        )?;
        db.exec(
            "DELETE FROM charge_holds WHERE hold_id = ?1",
            vec![hold_id.into()],
        )?;
        if let Some(marker) = used_kv_marker {
            let _ = self.state.storage().delete(&marker).await;
        }
        Ok(())
    }

    /// Targeted expiry reclaim for a single `(is_guest, kind, path)` key bypassing the 30s
    /// `holds_last_purge` throttle, so `eval_free_item` can never observe a stale `free_usage`
    /// row belonging to an expired uncommitted hold ignored by `find_in_flight_hold` (Cycle 4 I3).
    async fn reclaim_expired_holds_for_item(
        &self,
        db: &worker::SqlStorage,
        is_guest: bool,
        kind: &str,
        path: &str,
        cutoff: i64,
    ) -> Result<usize> {
        let guest_flag: i64 = if is_guest { 1 } else { 0 };
        db.exec(
            "DELETE FROM hold_leases WHERE created_at <= ?1 AND hold_id IN (\
                SELECT hold_id FROM charge_holds \
                WHERE is_guest = ?2 AND kind = ?3 AND path = ?4 AND created_at <= ?1\
             )",
            vec![cutoff.into(), guest_flag.into(), kind.into(), path.into()],
        )?;
        #[derive(serde::Deserialize)]
        struct ExpiredItemHoldRow {
            hold_id: String,
            kind: String,
            source: String,
            cost: i64,
            free_cost: i64,
            airdrop_cost: i64,
            split_tracked: i64,
            day: i64,
            path: String,
            win_start: i64,
            free_hash_hex: String,
        }
        let expired: Vec<ExpiredItemHoldRow> = db
            .exec(
                "SELECT h.hold_id, h.kind, h.source, h.cost, h.free_cost, h.airdrop_cost, h.split_tracked, h.day, h.path, h.win_start, hex(h.free_hash) AS free_hash_hex \
                 FROM charge_holds h \
                 WHERE h.is_guest = ?1 AND h.kind = ?2 AND h.path = ?3 AND h.created_at <= ?4 \
                   AND NOT EXISTS (SELECT 1 FROM hold_leases l WHERE l.hold_id = h.hold_id)",
                vec![guest_flag.into(), kind.into(), path.into(), cutoff.into()],
            )?
            .to_array()?;
        let mut reclaimed = 0usize;
        for row in expired {
            let free_hash = if row.free_hash_hex.is_empty() {
                Vec::new()
            } else {
                hex::decode(&row.free_hash_hex).unwrap_or_default()
            };
            let hold = ChargeHold {
                kind: row.kind,
                source: row.source,
                cost: row.cost,
                free_cost: row.free_cost,
                airdrop_cost: row.airdrop_cost,
                split_tracked: row.split_tracked != 0,
                day: row.day,
                path: row.path,
                win_start: row.win_start,
                free_hash,
            };
            self.refund_and_delete_hold(db, &row.hold_id, hold, is_guest)
                .await?;
            reclaimed += 1;
        }
        Ok(reclaimed)
    }

    /// Reclaims and refunds all uncommitted `charge_holds` older than `HOLD_TTL_SECS` that have
    /// no remaining live `hold_leases` (Cycle 2 D-3 / Cycle 3 H4 / Cycle 4 I2).
    /// Returns the number of expired holds reclaimed. Updates `holds_last_purge` ONLY after the sweep succeeds.
    async fn reclaim_expired_holds(&self, now: i64, force: bool) -> Result<usize> {
        if !force && now.saturating_sub(self.holds_last_purge.get()) < 30 {
            return Ok(0);
        }
        let db = self.ensure_holds_table()?;
        let cutoff = now.saturating_sub(HOLD_TTL_SECS);
        // 1. Delete expired leases first so newly attached live leases protect their parent
        //    hold for their full TTL (Cycle 4 I2).
        db.exec(
            "DELETE FROM hold_leases WHERE created_at <= ?1",
            vec![cutoff.into()],
        )?;
        #[derive(serde::Deserialize)]
        struct ExpiredHoldRow {
            hold_id: String,
            is_guest: i64,
            kind: String,
            source: String,
            cost: i64,
            free_cost: i64,
            airdrop_cost: i64,
            split_tracked: i64,
            day: i64,
            path: String,
            win_start: i64,
            free_hash_hex: String,
        }
        // 2. Only reclaim expired parent holds with zero remaining live leases.
        let expired: Vec<ExpiredHoldRow> = db
            .exec(
                "SELECT h.hold_id, h.is_guest, h.kind, h.source, h.cost, h.free_cost, h.airdrop_cost, h.split_tracked, h.day, h.path, h.win_start, hex(h.free_hash) AS free_hash_hex \
                 FROM charge_holds h \
                 WHERE h.created_at <= ?1 \
                   AND NOT EXISTS (SELECT 1 FROM hold_leases l WHERE l.hold_id = h.hold_id)",
                vec![cutoff.into()],
            )?
            .to_array()?;
        let mut reclaimed = 0usize;
        for row in expired {
            let free_hash = if row.free_hash_hex.is_empty() {
                Vec::new()
            } else {
                hex::decode(&row.free_hash_hex).unwrap_or_default()
            };
            let hold = ChargeHold {
                kind: row.kind,
                source: row.source,
                cost: row.cost,
                free_cost: row.free_cost,
                airdrop_cost: row.airdrop_cost,
                split_tracked: row.split_tracked != 0,
                day: row.day,
                path: row.path,
                win_start: row.win_start,
                free_hash,
            };
            self.refund_and_delete_hold(&db, &row.hold_id, hold, row.is_guest != 0)
                .await?;
            reclaimed += 1;
        }
        self.holds_last_purge.set(now);
        Ok(reclaimed)
    }

    fn take_charge_hold(
        db: &worker::SqlStorage,
        hold_id: &str,
        is_guest: bool,
    ) -> Result<Option<ChargeHold>> {
        let Some(hold) = Self::peek_charge_hold(db, hold_id, is_guest)? else {
            return Ok(None);
        };
        let guest_flag: i64 = if is_guest { 1 } else { 0 };
        db.exec(
            DELETE_CHARGE_HOLD_SQL,
            vec![hold_id.into(), guest_flag.into()],
        )?;
        Ok(Some(hold))
    }

    fn eval_free_item(
        &self,
        req: &ChargeReq,
        limit: i64,
        day: u64,
        check_only: bool,
    ) -> Result<FreeOutcome> {
        if limit == 0 {
            return Ok(FreeOutcome::NotCovered);
        }
        if limit < 0 {
            return Ok(FreeOutcome::AlreadyCovered);
        }
        // Synchronous DO SQLite calls complete before another request can enter.
        // Store single resource hashes rather than an ever-growing KV value.
        use sha2::{Digest, Sha256};
        #[derive(serde::Deserialize)]
        struct Usage {
            seen: i64,
            used: i64,
        }
        let db = self.state.storage().sql();
        db.exec(
            "CREATE TABLE IF NOT EXISTS free_usage (day INTEGER,kind TEXT,resource BLOB, PRIMARY KEY(day,kind,resource)) WITHOUT ROWID",
            None,
        )?;
        if !check_only {
            db.exec(
                "DELETE FROM free_usage WHERE day < ?",
                vec![(day as i64).into()],
            )?;
        }
        let hash = Sha256::digest(req.path.as_bytes()).to_vec();
        let kind = req.kind.name();
        let used: Usage = db
            .exec(
                "SELECT EXISTS(SELECT 1 FROM free_usage WHERE day=?1 AND kind=?2 AND resource=?3) AS seen, COUNT(*) AS used FROM free_usage WHERE day=?1 AND kind=?2",
                vec![(day as i64).into(), kind.into(), hash.clone().into()],
            )?
            .one()?;
        if used.seen != 0 {
            return Ok(FreeOutcome::AlreadyCovered);
        }
        if used.used >= limit {
            return Ok(FreeOutcome::NotCovered);
        }
        if !check_only {
            db.exec(
                "INSERT INTO free_usage VALUES(?,?,?)",
                vec![(day as i64).into(), kind.into(), hash.clone().into()],
            )?;
            return Ok(FreeOutcome::Reserved(hash));
        }
        Ok(FreeOutcome::AlreadyCovered)
    }

    fn free_item(&self, req: &ChargeReq, limit: i64, day: u64, check_only: bool) -> Result<bool> {
        Ok(!matches!(
            self.eval_free_item(req, limit, day, check_only)?,
            FreeOutcome::NotCovered
        ))
    }

    /// Count today's (UTC) consumed daily free allowances per `ChargeKind` name.
    /// Returns an empty map if `free_usage` has not been created yet.
    fn daily_free_usage(&self, day: u64) -> HashMap<String, i64> {
        #[derive(serde::Deserialize)]
        struct KindUsage {
            kind: String,
            used: i64,
        }
        let db = self.state.storage().sql();
        let Ok(cursor) = db.exec(
            "SELECT kind, COUNT(*) AS used FROM free_usage WHERE day = ?1 GROUP BY kind",
            vec![(day as i64).into()],
        ) else {
            return HashMap::new();
        };
        let Ok(rows) = cursor.to_array::<KindUsage>() else {
            return HashMap::new();
        };
        rows.into_iter()
            .filter(|r| r.used > 0)
            .map(|r| (r.kind, r.used))
            .collect()
    }

    /// Read whether this account has recorded 18+ self-attestation in `user_safety_state`.
    /// Safely returns `false` if `user_safety_state` has not been created yet.
    fn is_self_attested_18(&self) -> bool {
        #[derive(serde::Deserialize)]
        struct Row {
            self_attested_18: i64,
        }
        let db = self.state.storage().sql();
        let Ok(cursor) = db.exec(
            "SELECT self_attested_18 FROM user_safety_state WHERE id = 1",
            None,
        ) else {
            return false;
        };
        let Ok(rows) = cursor.to_array::<Row>() else {
            return false;
        };
        rows.first().is_some_and(|r| r.self_attested_18 != 0)
    }

    async fn guest(&self, req: GuestReq, policy: &Policy) -> Result<Response> {
        if policy.login_required {
            return Response::error("Login required", 401);
        }
        let Some(item) = req.item else {
            return Response::ok("");
        };
        let now = now_secs();
        let _ = self.reclaim_expired_holds(now as i64, false).await;
        let holds_db = self.ensure_holds_table()?;
        let cutoff = (now as i64).saturating_sub(HOLD_TTL_SECS);
        self.reclaim_expired_holds_for_item(
            &holds_db,
            true,
            item.kind.name(),
            &item.path,
            cutoff,
        )
        .await?;
        let limit = policy.item(item.kind).daily_free;
        let in_scope = policy.free_media_in_scope(&item);
        let mut ok = in_scope && self.free_item(&item, limit, now / 86_400, req.head)?;
        if !ok
            && in_scope
            && self.reclaim_expired_holds(now as i64, true).await? > 0
        {
            ok = self.free_item(&item, limit, now / 86_400, req.head)?;
        }
        if !ok {
            return Response::error(
                "Sign in to access this item or continue beyond the daily free allowance",
                402,
            );
        }
        Response::ok("")
    }

    async fn reserve_guest(&self, req: GuestReq, policy: &Policy) -> Result<Response> {
        if policy.login_required {
            return Response::error("Login required", 401);
        }
        let Some(item) = req.item else {
            return json(&HoldResp { hold_id: None }, 200);
        };
        let now = now_secs();
        let _ = self.reclaim_expired_holds(now as i64, false).await;
        let day = now / 86_400;
        let limit = policy.item(item.kind).daily_free;
        if !policy.free_media_in_scope(&item) {
            return Response::error(
                "Sign in to access this item or continue beyond the daily free allowance",
                402,
            );
        }
        let holds_db = self.ensure_holds_table()?;
        let cutoff = (now as i64).saturating_sub(HOLD_TTL_SECS);
        // Reclaim any expired lease-free hold for this exact item (bypassing the 30s sweep
        // throttle) so `eval_free_item` never observes an uncommitted `free_usage` row (Cycle 4 I3).
        self.reclaim_expired_holds_for_item(
            &holds_db,
            true,
            item.kind.name(),
            &item.path,
            cutoff,
        )
        .await?;
        // Check for an active in-flight guest hold BEFORE `eval_free_item` so concurrent
        // requests for the same path attach their own lease instead of bypassing lease tracking
        // via `FreeOutcome::AlreadyCovered` (Cycle 3 H1).
        if !req.head
            && let Some(parent_hold_id) =
                Self::find_in_flight_hold(&holds_db, true, item.kind.name(), &item.path, cutoff)?
        {
            let lease_id = Self::attach_hold_lease(&holds_db, &parent_hold_id, true, now as i64)?;
            return json(
                &HoldResp {
                    hold_id: Some(lease_id),
                },
                200,
            );
        }
        let mut outcome = self.eval_free_item(&item, limit, day, req.head)?;
        if matches!(outcome, FreeOutcome::NotCovered)
            && self.reclaim_expired_holds(now as i64, true).await? > 0
        {
            outcome = self.eval_free_item(&item, limit, day, req.head)?;
        }
        match outcome {
            FreeOutcome::NotCovered => Response::error(
                "Sign in to access this item or continue beyond the daily free allowance",
                402,
            ),
            FreeOutcome::AlreadyCovered => json(&HoldResp { hold_id: None }, 200),
            FreeOutcome::Reserved(free_hash) => {
                let hold_id = uuid::Uuid::new_v4().to_string();
                holds_db.exec(
                    "INSERT INTO charge_holds \
                     (hold_id, is_guest, kind, source, cost, free_cost, airdrop_cost, split_tracked, day, path, win_start, free_hash, created_at) \
                     VALUES (?1, 1, ?2, 'free', 0, 0, 0, 1, ?3, ?4, 0, ?5, ?6)",
                    vec![
                        hold_id.clone().into(),
                        item.kind.name().into(),
                        (day as i64).into(),
                        item.path.into(),
                        free_hash.into(),
                        (now as i64).into(),
                    ],
                )?;
                holds_db.exec(
                    "INSERT INTO hold_leases (lease_id, hold_id, is_guest, created_at) \
                     VALUES (?1, ?2, 1, ?3)",
                    vec![
                        hold_id.clone().into(),
                        hold_id.clone().into(),
                        (now as i64).into(),
                    ],
                )?;
                let _ = self.schedule_next_alarm(now).await;
                json(
                    &HoldResp {
                        hold_id: Some(hold_id),
                    },
                    200,
                )
            }
        }
    }

    async fn commit_guest(&self, req: HoldReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_holds_table()?;
        // Resolve and consume `req.hold_id` BEFORE background expiry reclamation so a
        // valid commit on the TTL boundary can never self-refund the hold being committed (Cycle 4 I2).
        let Some(parent_hold_id) = self.hold_for_commit(&db, &req.hold_id, true, now)? else {
            return Response::error("hold unavailable", 409);
        };
        db.exec(
            DELETE_CHARGE_HOLD_SQL,
            vec![parent_hold_id.into(), 1.into()],
        )?;
        let _ = self.reclaim_expired_holds(now, false).await;
        Response::ok("")
    }

    async fn release_guest(&self, req: HoldReq) -> Result<Response> {
        let now = now_secs() as i64;
        let _ = self.reclaim_expired_holds(now, false).await;
        let db = self.ensure_holds_table()?;
        let Some((parent_hold_id, had_lease)) =
            Self::resolve_lease_hold_id(&db, &req.hold_id, true, None)?
        else {
            return Response::ok("");
        };
        let Some(hold) = Self::peek_charge_hold(&db, &parent_hold_id, true)? else {
            return Response::ok("");
        };
        if had_lease {
            db.exec(
                "DELETE FROM hold_leases WHERE lease_id = ?1 AND is_guest = 1",
                vec![req.hold_id.into()],
            )?;
            #[derive(serde::Deserialize)]
            struct CountRow {
                n: i64,
            }
            let remaining: Vec<CountRow> = db
                .exec(
                    "SELECT COUNT(*) AS n FROM hold_leases WHERE hold_id = ?1",
                    vec![parent_hold_id.clone().into()],
                )?
                .to_array()?;
            if remaining.first().is_some_and(|r| r.n > 0) {
                return Response::ok("");
            }
        }
        self.refund_and_delete_hold(&db, &parent_hold_id, hold, true)
            .await?;
        Response::ok("")
    }

    async fn is_closed_or_merged(&self) -> Result<bool> {
        let suspended = self.get_or("suspended", false).await?;
        let merged_into: Option<String> = self.state.storage().get("merged_into").await?;
        Ok(is_closed_or_merged_state(suspended, merged_into.as_deref()))
    }

    /// Authoritative one-time D1 lookup of historical credited `payments` for a legacy DO
    /// missing `free_balance`. Propagates storage/D1 errors instead of silently returning `0`
    /// so transient D1 outages can NEVER convert a legacy user's paid balance into free credits.
    async fn query_legacy_paid_deposits_d1(&self) -> Result<i64> {
        #[derive(serde::Deserialize)]
        struct SumRow {
            paid_sum: i64,
        }
        let Some(address) = self.state.storage().get::<String>("address").await? else {
            return Ok(0);
        };
        let addr = address.trim();
        if addr.is_empty() {
            return Ok(0);
        }
        let db = self.env.d1(crate::D1_BINDING)?;
        let stmt = db
            .prepare(
                "SELECT COALESCE(SUM(CASE WHEN status = 'credited' THEN points ELSE 0 END), 0) AS paid_sum \
                 FROM payments \
                 WHERE address = ?1 OR address IN (SELECT id FROM users_v2 WHERE account_do_key = ?1)",
            )
            .bind(&[addr.into()])?;
        let row = stmt.first::<SumRow>(None).await?;
        Ok(row.map_or(0, |r| r.paid_sum.max(0)))
    }

    /// Materialize a single explicit funding basis (`free_balance`, `airdrop_balance`, and
    /// active plan `plan_paid_real` / `plan_paid_airdrop`) ONCE for legacy pre-upgrade DOs
    /// missing the `free_balance` key before their first mutation.
    /// No-op on already-tracked accounts, closed/merged accounts, and truly cold/uninitialized accounts.
    ///
    /// Concurrency safety: external D1 I/O yields the DO input gate, so after `query_legacy_paid_deposits_d1`
    /// resolves we ALWAYS re-check `free_balance.is_none()` and `is_closed_or_merged()` and reload
    /// live `balance`/`airdrop_balance`/`merged_paid_in`/`plan_paid*` before persisting.
    async fn ensure_legacy_balance_basis(&self, policy: &Policy) -> Result<()> {
        let storage = self.state.storage();
        if storage.get::<i64>("free_balance").await?.is_some() || self.is_closed_or_merged().await? {
            return Ok(());
        }
        let initialized = storage.get::<bool>("init").await?.is_some();
        let balance: i64 = self.get_or("balance", 0).await?.max(0);
        let plan_id: Option<String> = storage.get("plan").await?;
        let now = now_secs();
        let period_end: u64 = self.get_or("period_end", 0).await?;
        let active_plan = plan_id
            .as_deref()
            .filter(|_| period_end > now)
            .and_then(config::plan);
        if !initialized && balance == 0 && active_plan.is_none() {
            return Ok(());
        }
        let legacy_paid_deposits = self.query_legacy_paid_deposits_d1().await;

        // Re-check tracking/closure and reload live DO state AFTER the external D1 await
        // so concurrent mutations or a concurrent `merge_drain` can never be overwritten.
        let post_free_balance: Option<i64> = storage.get("free_balance").await?;
        let post_closed = self.is_closed_or_merged().await?;
        let post_initialized = storage.get::<bool>("init").await?.is_some();
        let post_balance: i64 = self.get_or("balance", 0).await?.max(0);
        let post_airdrop_balance: i64 = self.get_or("airdrop_balance", 0).await?;
        let post_merged_paid_in: i64 = self.get_or("merged_paid_in", 0).await?;
        let post_plan_id: Option<String> = storage.get("plan").await?;
        let post_now = now_secs();
        let post_period_end: u64 = self.get_or("period_end", 0).await?;
        let post_active_plan = post_plan_id
            .as_deref()
            .filter(|_| post_period_end > post_now)
            .and_then(config::plan);
        let (plan_active, plan_paid, tracked_plan_paid_real, tracked_plan_paid_airdrop) =
            if let Some(plan) = post_active_plan {
                let paid: i64 = self.get_or("plan_paid", plan.price_points).await?;
                let paid_real: Option<i64> = storage.get("plan_paid_real").await?;
                let paid_airdrop: Option<i64> = storage.get("plan_paid_airdrop").await?;
                (true, paid, paid_real, paid_airdrop)
            } else {
                (false, 0, None, None)
            };
        let Some(basis) = plan_legacy_basis_persist(
            legacy_paid_deposits,
            post_free_balance,
            post_closed,
            post_initialized,
            post_balance,
            post_airdrop_balance,
            post_merged_paid_in,
            policy.signup_points,
            plan_active,
            plan_paid,
            tracked_plan_paid_real,
            tracked_plan_paid_airdrop,
        )?
        else {
            return Ok(());
        };
        let mut fields = serde_json::json!({
            "free_balance": basis.free_balance,
            "airdrop_balance": basis.airdrop_balance,
        });
        if plan_active {
            fields["plan_paid_real"] = basis.plan_paid_real.into();
            fields["plan_paid_airdrop"] = basis.plan_paid_airdrop.into();
        }
        self.write_fields(fields).await
    }

    async fn admin_plan(
        &self,
        req: crate::types::AdminPlanReq,
        policy: &Policy,
    ) -> Result<Response> {
        if self.is_closed_or_merged().await? {
            return Response::error("account is suspended or merged", 409);
        }
        let storage = self.state.storage();
        let marker = format!("admin-plan:{}", req.token);
        if storage.get::<bool>(&marker).await?.is_some() {
            return json(&self.status_resp(policy).await?, 200);
        }
        self.ensure_legacy_balance_basis(policy).await?;
        if self.is_closed_or_merged().await? {
            return Response::error("account is suspended or merged", 409);
        }
        if storage.get::<bool>(&marker).await?.is_some() {
            return json(&self.status_resp(policy).await?, 200);
        }
        let now = now_secs();
        let (id, end) = match req.plan.as_str() {
            "none" => ("", 0),
            id => match policy.plan(id) {
                Some(p) if (1..=3650).contains(&req.days) => {
                    (p.id, now + u64::from(req.days) * 86_400)
                }
                _ => return Response::error("Unknown plan", 400),
            },
        };
        let current: Option<String> = storage.get("plan").await?;
        let previous_end = self.get_or("period_end", 0).await?;
        let (refund, refund_paid, refund_airdrop, _) =
            self.refund_split(current.as_deref(), previous_end, now).await?;
        let balance: i64 = self.get_or("balance", 0).await?;
        let tracked_fb: Option<i64> = storage.get("free_balance").await?;
        let tracked_ab: Option<i64> = storage.get("airdrop_balance").await?;
        let (new_balance, next_fb, next_ab) = apply_plan_refund_to_balance(
            balance,
            tracked_fb.unwrap_or(0),
            tracked_ab.unwrap_or(0),
            refund,
            refund_paid,
            refund_airdrop,
        );
        let mut fields = serde_json::json!({
            "plan": id,
            "plan_paid": 0,
            "plan_paid_real": 0,
            "plan_paid_airdrop": 0,
            "balance": new_balance,
            (marker): true,
        });
        if tracked_fb.is_some() || refund > 0 {
            fields["free_balance"] = next_fb.into();
        }
        if tracked_ab.is_some() || refund_airdrop > 0 {
            fields["airdrop_balance"] = next_ab.into();
        }
        self.write_plan(fields, end, now).await?;
        let actor = normalize_admin_actor(req.actor.as_deref());
        let granted_days = if id.is_empty() { 0 } else { req.days };
        let detail = admin_event_detail_plan(
            (!id.is_empty()).then_some(id),
            granted_days,
            end,
            refund,
            &actor,
        );
        self.record_admin_event("admin_plan", &actor, &detail, now as i64);
        json(&self.status_resp(policy).await?, 200)
    }

    async fn get_or<T: DeserializeOwned>(&self, key: &str, default: T) -> Result<T> {
        Ok(self.state.storage().get(key).await?.unwrap_or(default))
    }

    /// First touch of a brand-new account: grant the free points.
    async fn ensure_init(&self, policy: &Policy) -> Result<()> {
        let storage = self.state.storage();
        if storage.get::<bool>("init").await?.is_none() {
            let existing: i64 = self.get_or("balance", 0).await?;
            let existing_free: i64 = self.get_or("free_balance", 0).await?;
            self.write_fields(serde_json::json!({
                "init": true,
                "balance": existing.saturating_add(policy.signup_points),
                "free_balance": existing_free.saturating_add(policy.signup_points),
            }))
            .await?;
        }
        Ok(())
    }

    /// Whether a subscription period is currently active.
    async fn plan_active(&self, now: u64) -> Result<bool> {
        let period_end: u64 = self.get_or("period_end", 0).await?;
        Ok(self.state.storage().get::<String>("plan").await?.is_some() && period_end > now)
    }

    /// Report the current window's remaining view/search quota and reset time
    /// from stored state, WITHOUT rolling/persisting. An elapsed (or never
    /// opened) window reports a fresh window: full quota, `window_reset == 0`.
    async fn window_fields(
        &self,
        active: bool,
        plan: Option<&config::Plan>,
        now: u64,
    ) -> Result<(Option<i64>, Option<i64>, u64)> {
        let win_start: Option<u64> = self.state.storage().get("win_start").await?;
        let open = active && !should_roll(win_start, now);
        let (win_views, win_search) = if open {
            (
                self.get_or("win_views", 0).await?,
                self.get_or("win_search", 0).await?,
            )
        } else {
            (0, 0)
        };
        Ok((
            views_remaining(plan, active, win_views),
            searches_remaining(plan, active, win_search),
            window_reset(active, win_start, now),
        ))
    }

    async fn billing_prefs(&self, req: BillingPrefsReq) -> Result<Response> {
        if self.is_closed_or_merged().await? {
            return Response::error("account is suspended or merged", 409);
        }
        self.state
            .storage()
            .put("allow_paid_media", req.allow_paid_media)
            .await?;
        if let Some(actor) = explicit_admin_actor(req.actor.as_deref()) {
            let detail = admin_event_detail_billing_prefs(req.allow_paid_media, &actor);
            self.record_admin_event("billing_prefs", &actor, &detail, now_secs() as i64);
        }
        json(
            &BillingPrefsResp {
                allow_paid_media: req.allow_paid_media,
            },
            200,
        )
    }

    /// Create `admin_events` table on demand during admin mutations ONLY (never on read paths).
    fn ensure_admin_events_table(&self) -> Result<worker::SqlStorage> {
        let db = self.state.storage().sql();
        if !self.admin_events_schema_ready.get() {
            db.exec(
                "CREATE TABLE IF NOT EXISTS admin_events (\
                    id INTEGER PRIMARY KEY AUTOINCREMENT,\
                    action TEXT NOT NULL,\
                    actor TEXT NOT NULL,\
                    detail_json TEXT NOT NULL,\
                    created_at INTEGER NOT NULL\
                )",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_admin_events_created ON admin_events(created_at DESC, id DESC)",
                None,
            )?;
            self.admin_events_schema_ready.set(true);
        }
        Ok(db)
    }

    /// Append a per-user admin audit row and prune retention to the latest 200 entries.
    fn record_admin_event(
        &self,
        action: &str,
        actor: &str,
        detail: &serde_json::Value,
        now: i64,
    ) {
        let Ok(db) = self.ensure_admin_events_table() else {
            worker::console_error!("admin_events table init failed for action={action}");
            return;
        };
        let detail_json = serde_json::to_string(detail).unwrap_or_else(|_| "{}".to_string());
        if let Err(e) = db.exec(
            "INSERT INTO admin_events (action, actor, detail_json, created_at) VALUES (?1, ?2, ?3, ?4)",
            vec![
                action.into(),
                actor.into(),
                detail_json.into(),
                now.into(),
            ],
        ) {
            worker::console_error!("admin_events insert failed for action={action}: {e:?}");
            return;
        }
        let _ = db.exec(
            "DELETE FROM admin_events \
             WHERE id NOT IN (SELECT id FROM admin_events ORDER BY id DESC LIMIT ?1)",
            vec![MAX_ADMIN_EVENTS.into()],
        );
    }

    /// Strictly read-only active `charge_holds` inspection (never creates tables or reclaims holds).
    /// Filters out expired holds (`created_at <= now - HOLD_TTL_SECS` without unexpired leases).
    fn read_holds_readonly(&self, now: u64) -> AdminInspectHolds {
        #[derive(serde::Deserialize)]
        struct SummaryRow {
            cnt: i64,
            reserved_points: i64,
        }
        #[derive(serde::Deserialize)]
        struct HoldRow {
            hold_id: String,
            kind: String,
            source: String,
            cost: i64,
            path: String,
            created_at: i64,
        }
        let db = self.state.storage().sql();
        let cutoff = (now as i64).saturating_sub(HOLD_TTL_SECS);
        let summary_rows = db
            .exec(
                "SELECT COUNT(*) AS cnt, \
                        COALESCE(SUM(CASE WHEN h.source = 'balance' THEN h.cost ELSE 0 END), 0) AS reserved_points \
                 FROM charge_holds h \
                 WHERE h.is_guest = 0 \
                   AND (h.created_at > ?1 \
                        OR EXISTS (SELECT 1 FROM hold_leases l WHERE l.hold_id = h.hold_id AND l.created_at > ?1))",
                vec![cutoff.into()],
            )
            .and_then(|c| c.to_array::<SummaryRow>())
            .or_else(|_| {
                db.exec(
                    "SELECT COUNT(*) AS cnt, \
                            COALESCE(SUM(CASE WHEN source = 'balance' THEN cost ELSE 0 END), 0) AS reserved_points \
                     FROM charge_holds WHERE is_guest = 0 AND created_at > ?1",
                    vec![cutoff.into()],
                )
                .and_then(|c| c.to_array::<SummaryRow>())
            });
        let Ok(summary_rows) = summary_rows else {
            return AdminInspectHolds::default();
        };
        let (active_count, reserved_points) = summary_rows
            .first()
            .map_or((0, 0), |r| (r.cnt.max(0) as usize, r.reserved_points.max(0)));
        if active_count == 0 {
            return AdminInspectHolds::default();
        }
        let items = db
            .exec(
                "SELECT h.hold_id, h.kind, h.source, h.cost, h.path, h.created_at \
                 FROM charge_holds h \
                 WHERE h.is_guest = 0 \
                   AND (h.created_at > ?1 \
                        OR EXISTS (SELECT 1 FROM hold_leases l WHERE l.hold_id = h.hold_id AND l.created_at > ?1)) \
                 ORDER BY h.created_at DESC LIMIT 10",
                vec![cutoff.into()],
            )
            .and_then(|c| c.to_array::<HoldRow>())
            .or_else(|_| {
                db.exec(
                    "SELECT hold_id, kind, source, cost, path, created_at \
                     FROM charge_holds WHERE is_guest = 0 AND created_at > ?1 \
                     ORDER BY created_at DESC LIMIT 10",
                    vec![cutoff.into()],
                )
                .and_then(|c| c.to_array::<HoldRow>())
            })
            .unwrap_or_default()
            .into_iter()
            .map(|r| AdminInspectHoldSummary {
                hold_id: r.hold_id,
                kind: r.kind,
                source: r.source,
                cost: r.cost,
                path: r.path,
                created_at: r.created_at,
            })
            .collect();
        AdminInspectHolds {
            active_count,
            reserved_points,
            items,
        }
    }

    /// Strictly read-only 5-minute `preview_budget` inspection (never creates tables).
    fn read_preview_budget_readonly(&self, now: u64) -> (u32, u32) {
        #[derive(serde::Deserialize)]
        struct Row {
            unique_used: i64,
            total_hits: i64,
        }
        let db = self.state.storage().sql();
        let window_start = (now as i64) / PREVIEW_BUDGET_WINDOW_SECS;
        let rows = db
            .exec(
                "SELECT COUNT(*) AS unique_used, COALESCE(SUM(hits), 0) AS total_hits \
                 FROM preview_budget WHERE window_start = ?1",
                vec![window_start.into()],
            )
            .and_then(|c| c.to_array::<Row>())
            .or_else(|_| {
                db.exec(
                    "SELECT COUNT(*) AS unique_used, COUNT(*) AS total_hits \
                     FROM preview_budget WHERE window_start = ?1",
                    vec![window_start.into()],
                )
                .and_then(|c| c.to_array::<Row>())
            });
        match rows {
            Ok(list) => list.first().map_or((0, 0), |r| {
                (r.unique_used.max(0) as u32, r.total_hits.max(0) as u32)
            }),
            Err(_) => (0, 0),
        }
    }

    /// Strictly read-only `sessions` inspection (up to 25 recent rows + active & total counts).
    fn read_sessions_readonly(&self, now: u64) -> (usize, u64, Vec<AdminInspectSession>) {
        #[derive(serde::Deserialize)]
        struct CountRow {
            n: i64,
        }
        #[derive(serde::Deserialize)]
        struct SRow {
            sid: String,
            auth_method: String,
            identity_key: String,
            assurance_level: String,
            strict_age_ok: i64,
            created_at: i64,
            expires_at: i64,
            revoked_at: Option<i64>,
        }
        let db = self.state.storage().sql();
        let Ok(cnt_cursor) = db.exec(
            "SELECT COUNT(*) AS n FROM sessions WHERE revoked_at IS NULL AND expires_at > ?1",
            vec![(now as i64).into()],
        ) else {
            return (0, 0, Vec::new());
        };
        let active_count = cnt_cursor
            .to_array::<CountRow>()
            .ok()
            .and_then(|rows| rows.first().map(|r| r.n.max(0) as usize))
            .unwrap_or(0);
        let total_count = db
            .exec("SELECT COUNT(*) AS n FROM sessions", None)
            .and_then(|c| c.to_array::<CountRow>())
            .ok()
            .and_then(|rows| rows.first().map(|r| r.n.max(0) as u64))
            .unwrap_or(0);
        let sessions = db
            .exec(
                "SELECT sid, auth_method, identity_key, assurance_level, strict_age_ok, \
                        created_at, expires_at, revoked_at \
                 FROM sessions ORDER BY created_at DESC LIMIT 25",
                None,
            )
            .and_then(|c| c.to_array::<SRow>())
            .unwrap_or_default()
            .into_iter()
            .map(|r| {
                let expires_at = r.expires_at.max(0) as u64;
                let revoked_at = r.revoked_at.map(|v| v.max(0) as u64);
                let active = revoked_at.is_none() && expires_at > now;
                AdminInspectSession {
                    sid: r.sid,
                    auth_method: r.auth_method,
                    identity_key: r.identity_key,
                    assurance_level: r.assurance_level,
                    strict_age_ok: r.strict_age_ok != 0,
                    created_at: r.created_at.max(0) as u64,
                    expires_at,
                    revoked_at,
                    active,
                }
            })
            .collect();
        (active_count, total_count, sessions)
    }

    /// Strictly read-only `user_safety_state` inspection (never creates tables or persists migrations).
    fn read_safety_state_readonly(&self) -> AdminInspectSafetyState {
        #[derive(serde::Deserialize)]
        struct RowV3 {
            enabled_switchers_json: String,
            safe_mode: i64,
            pref_version: i64,
            terms_version: Option<i64>,
            terms_digest: Option<String>,
            terms_accepted_at: Option<i64>,
            self_attested_18: i64,
            revoked_all_before: i64,
        }
        #[derive(serde::Deserialize)]
        struct RowLegacy {
            enabled_switchers_json: String,
            safe_mode: i64,
            terms_version: Option<i64>,
            terms_digest: Option<String>,
            terms_accepted_at: Option<i64>,
            self_attested_18: i64,
            revoked_all_before: i64,
        }
        let db = self.state.storage().sql();
        let parsed = db
            .exec(
                "SELECT enabled_switchers_json, safe_mode, pref_version, terms_version, \
                        terms_digest, terms_accepted_at, self_attested_18, revoked_all_before \
                 FROM user_safety_state WHERE id = 1",
                None,
            )
            .and_then(|c| c.to_array::<RowV3>())
            .ok()
            .and_then(|rows| rows.into_iter().next())
            .map(|r| {
                (
                    RawStoredSafetyRow {
                        enabled_switchers: parse_stored_policy_refs(&r.enabled_switchers_json),
                        legacy_safe_mode: r.safe_mode != 0,
                        pref_version: r.pref_version.max(1) as u64,
                        terms_version: r.terms_version.and_then(|v| u32::try_from(v).ok()),
                        terms_digest: r.terms_digest,
                        self_attested_18: r.self_attested_18 != 0,
                        revoked_all_before: r.revoked_all_before.max(0) as u64,
                    },
                    r.terms_accepted_at.map(|v| v.max(0) as u64),
                )
            })
            .or_else(|| {
                db.exec(
                    "SELECT enabled_switchers_json, safe_mode, terms_version, terms_digest, \
                            terms_accepted_at, self_attested_18, revoked_all_before \
                     FROM user_safety_state WHERE id = 1",
                    None,
                )
                .and_then(|c| c.to_array::<RowLegacy>())
                .ok()
                .and_then(|rows| rows.into_iter().next())
                .map(|r| {
                    (
                        RawStoredSafetyRow {
                            enabled_switchers: parse_stored_policy_refs(&r.enabled_switchers_json),
                            legacy_safe_mode: r.safe_mode != 0,
                            pref_version: 1,
                            terms_version: r.terms_version.and_then(|v| u32::try_from(v).ok()),
                            terms_digest: r.terms_digest,
                            self_attested_18: r.self_attested_18 != 0,
                            revoked_all_before: r.revoked_all_before.max(0) as u64,
                        },
                        r.terms_accepted_at.map(|v| v.max(0) as u64),
                    )
                })
            });

        let Some((raw, terms_accepted_at)) = parsed else {
            return AdminInspectSafetyState {
                pref_version: 1,
                ..AdminInspectSafetyState::default()
            };
        };
        let (effective, _) = migrate_legacy_safe_mode_on_load(raw);
        AdminInspectSafetyState {
            enabled_switchers: effective.enabled_switchers,
            pref_version: effective.pref_version,
            terms_version: effective.terms_version,
            terms_digest: effective.terms_digest,
            terms_accepted_at,
            self_attested_18: effective.self_attested_18,
            revoked_all_before: effective.revoked_all_before,
        }
    }

    /// Strictly read-only `admin_events` inspection (latest 30 rows + total count, never creates tables).
    fn read_admin_events_readonly(&self) -> (u64, Vec<AdminInspectEvent>) {
        #[derive(serde::Deserialize)]
        struct CountRow {
            n: i64,
        }
        let db = self.state.storage().sql();
        let Ok(cnt_cursor) = db.exec("SELECT COUNT(*) AS n FROM admin_events", None) else {
            return (0, Vec::new());
        };
        let total_count = cnt_cursor
            .to_array::<CountRow>()
            .ok()
            .and_then(|rows| rows.first().map(|r| r.n.max(0) as u64))
            .unwrap_or(0);
        let events = db
            .exec(
                "SELECT id, action, actor, detail_json, created_at \
                 FROM admin_events ORDER BY id DESC LIMIT 30",
                None,
            )
            .and_then(|c| c.to_array::<AdminInspectEvent>())
            .unwrap_or_default();
        (total_count, events)
    }

    /// Strictly non-mutating deep inspection route (`GET /admin-inspect`).
    /// NEVER calls `ensure_init`, NEVER reclaims holds, NEVER rolls windows, and NEVER
    /// creates or mutates any KV entry or SQLite table on cold/uninitialized accounts.
    async fn admin_inspect(&self, policy: &Policy) -> Result<AdminInspectResp> {
        let storage = self.state.storage();
        let now = now_secs();
        let day = now / 86_400;

        let initialized = storage.get::<bool>("init").await?.is_some();
        let address = self.get_or("address", String::new()).await?;
        let balance: i64 = self.get_or("balance", 0).await?;
        let tracked_free_balance: Option<i64> = storage.get("free_balance").await?;
        let airdrop_balance: i64 = self.get_or("airdrop_balance", 0).await?;
        let merged_paid_in: i64 = self.get_or("merged_paid_in", 0).await?;
        let plan_id: Option<String> = storage.get("plan").await?;
        let period_end: u64 = self.get_or("period_end", 0).await?;
        let plan_paid: Option<i64> = storage.get("plan_paid").await?;
        let plan_paid_real: Option<i64> = storage.get("plan_paid_real").await?;
        let plan_paid_airdrop: Option<i64> = storage.get("plan_paid_airdrop").await?;
        let win_start: Option<u64> = storage.get("win_start").await?;
        let win_views: i64 = self.get_or("win_views", 0).await?;
        let win_search: i64 = self.get_or("win_search", 0).await?;
        let banned: bool = self.get_or("banned", false).await?;
        let total_views: i64 = self.get_or("total_views", 0).await?;
        let allow_paid_media: bool = self.get_or("allow_paid_media", false).await?;
        let suspended: bool = self.get_or("suspended", false).await?;
        let merged_into: Option<String> = storage.get("merged_into").await?;

        let dedupe_today = storage
            .get::<HashMap<String, u64>>(&format!("seen:{day}"))
            .await?
            .map_or(0, |m| count_recent_dedupe(&m, now));
        let dedupe_yesterday = storage
            .get::<HashMap<String, u64>>(&format!("seen:{}", day.saturating_sub(1)))
            .await?
            .map_or(0, |m| count_recent_dedupe(&m, now));

        let daily_free_used = self.daily_free_usage(day);
        let holds = self.read_holds_readonly(now);
        let (preview_unique_used, preview_total_hits) = self.read_preview_budget_readonly(now);
        let (active_session_count, total_sessions_count, sessions) =
            self.read_sessions_readonly(now);
        let safety_state = self.read_safety_state_readonly();
        let (total_admin_events_count, admin_events) = self.read_admin_events_readonly();

        Ok(build_admin_inspect_resp(
            AdminInspectSnapshot {
                initialized,
                address,
                balance,
                tracked_free_balance,
                airdrop_balance,
                merged_paid_in,
                plan_id,
                period_end,
                plan_paid,
                plan_paid_real,
                plan_paid_airdrop,
                win_start,
                win_views,
                win_search,
                banned,
                total_views,
                allow_paid_media,
                suspended,
                merged_into,
                daily_free_used,
                holds,
                dedupe_today,
                dedupe_yesterday,
                preview_unique_used,
                preview_total_hits,
                active_session_count,
                total_sessions_count: Some(total_sessions_count),
                sessions,
                safety_state,
                total_admin_events_count: Some(total_admin_events_count),
                admin_events,
            },
            policy,
            now,
        ))
    }

    async fn status_resp_inner(&self, policy: &Policy, readonly: bool) -> Result<StatusResp> {
        let now = now_secs();
        if !readonly {
            let _ = self.reclaim_expired_holds(now as i64, false).await;
        }
        let period_end: u64 = self.get_or("period_end", 0).await?;
        let active = self.plan_active(now).await?;
        let plan_id: Option<String> = self.state.storage().get("plan").await?;
        let plan_cfg = plan_id.as_deref().and_then(|id| policy.plan(id));
        let (views_remaining, searches_remaining, window_reset) =
            self.window_fields(active, plan_cfg.as_ref(), now).await?;
        let day = now / 86_400;
        Ok(StatusResp {
            address: self.get_or("address", String::new()).await?,
            balance: self.get_or("balance", 0).await?,
            plan: plan_id.filter(|_| active),
            period_end: if active { period_end } else { 0 },
            views_remaining,
            searches_remaining,
            window_reset,
            banned: self.get_or("banned", false).await?,
            total_views: self.get_or("total_views", 0).await?,
            allow_paid_media: self.get_or("allow_paid_media", false).await?,
            daily_free_used: self.daily_free_usage(day),
            daily_free_reset: next_utc_day_reset(now),
            self_attested_18: self.is_self_attested_18(),
            suspended: self.get_or("suspended", false).await?,
            merged_into: self.state.storage().get("merged_into").await?,
        })
    }

    async fn status_resp(&self, policy: &Policy) -> Result<StatusResp> {
        self.status_resp_inner(policy, false).await
    }

    /// Strictly read-only status summary (`GET /status-readonly` or `GET /status?readonly=1`):
    /// never calls `reclaim_expired_holds`, never creates SQLite tables, and never mutates KV.
    async fn status_resp_readonly(&self, policy: &Policy) -> Result<StatusResp> {
        self.status_resp_inner(policy, true).await
    }

    async fn init(&self, req: InitReq, policy: &Policy) -> Result<Response> {
        self.ensure_init(policy).await?;
        self.state.storage().put("address", &req.address).await?;
        json(&self.status_resp(policy).await?, 200)
    }

    async fn charge(&self, req: ChargeReq, policy: &Policy, check_only: bool) -> Result<Response> {
        if !check_only {
            self.ensure_init(policy).await?;
            self.ensure_legacy_balance_basis(policy).await?;
        }
        if self.get_or("banned", false).await? || self.is_closed_or_merged().await? {
            return Response::error("banned or suspended", 403);
        }
        let storage = self.state.storage();
        let now = now_secs();
        let _ = self.reclaim_expired_holds(now as i64, false).await;
        let day = now / 86_400;
        let today_key = format!("seen:{day}");
        let today: Option<HashMap<String, u64>> = storage.get(&today_key).await?;
        let yesterday: HashMap<String, u64> = self
            .get_or(&format!("seen:{}", day.saturating_sub(1)), HashMap::new())
            .await?;

        let rule = policy.item(req.kind);
        let cost = rule.price;
        let active = self.plan_active(now).await?;
        let plan_cfg = if active {
            storage
                .get::<String>("plan")
                .await?
                .as_deref()
                .and_then(|id| policy.plan(id))
        } else {
            None
        };

        let new_day = today.is_none();
        let mut today_map = today.unwrap_or_default();

        // Deduped repeats within the window cost nothing and touch no state; they
        // still report the current window figures.
        if is_recent_view(&req.path, now, [&today_map, &yesterday]) {
            let mut balance: i64 = self.get_or("balance", 0).await?;
            if check_only && storage.get::<bool>("init").await?.is_none() {
                balance = balance.saturating_add(policy.signup_points);
            }
            let (views_remaining, searches_remaining, window_reset) =
                self.window_fields(active, plan_cfg.as_ref(), now).await?;
            return json(
                &ChargeResp {
                    charged: false,
                    cost,
                    balance,
                    views_remaining,
                    searches_remaining,
                    window_reset,
                },
                200,
            );
        }

        // Reclaim any expired lease-free hold for this exact item (bypassing the 30s sweep
        // throttle) so `free_item` never observes an uncommitted `free_usage` row (Cycle 4 I3).
        let holds_db = self.ensure_holds_table()?;
        self.reclaim_expired_holds_for_item(
            &holds_db,
            false,
            req.kind.name(),
            &req.path,
            (now as i64).saturating_sub(HOLD_TTL_SECS),
        )
        .await?;

        // Evaluate funding; if refused (402), force-reclaim expired holds once and retry
        // before returning 402 so stale holds never cause spurious payment errors (Cycle 3 H4).
        let mut reclaimed_once = false;
        let (mut balance, win_start, mut win_views, mut win_search, mut window_dirty, included, source) = loop {
            // A first GET receives the signup grant. A HEAD can evaluate it without creating a wallet.
            let mut balance: i64 = self.get_or("balance", 0).await?;
            if check_only && storage.get::<bool>("init").await?.is_none() {
                balance = balance.saturating_add(policy.signup_points);
            }

            // Roll the usage window if the plan is active and the current one elapsed
            // (or was never opened).
            let mut win_start: Option<u64> = storage.get("win_start").await?;
            let mut win_views: i64 = self.get_or("win_views", 0).await?;
            let mut win_search: i64 = self.get_or("win_search", 0).await?;
            let allow_paid_media: bool = self.get_or("allow_paid_media", false).await?;
            let mut window_dirty = false;
            if active && should_roll(win_start, now) {
                win_start = Some(now);
                win_views = 0;
                win_search = 0;
                window_dirty = true;
            }

            let included = cost == 0
                || (policy.free_media_in_scope(&req)
                    && self.free_item(&req, rule.daily_free, day, check_only)?);
            let source = if included {
                ChargeSource::FreeUnlimited
            } else {
                decide_charge(
                    plan_cfg.as_ref(),
                    active,
                    req.kind,
                    win_views,
                    win_search,
                    balance,
                    cost,
                    allow_paid_media,
                )
            };
            // Force-reclaim expired holds once before falling back to a costlier funding
            // tier or refusing (402), so expired holds on other items never overcharge
            // PAYG balance or subscription window quota during the 30s purge throttle (Cycle 5 J4).
            let should_reclaim = source == ChargeSource::Refuse
                || (source == ChargeSource::Balance && active && plan_cfg.is_some())
                || (!included
                    && cost > 0
                    && policy.free_media_in_scope(&req)
                    && rule.daily_free > 0);
            if !reclaimed_once
                && should_reclaim
                && self.reclaim_expired_holds(now as i64, true).await? > 0
            {
                reclaimed_once = true;
                continue;
            }
            if source == ChargeSource::Refuse {
                let views_remaining = views_remaining(plan_cfg.as_ref(), active, win_views);
                let searches_remaining = searches_remaining(plan_cfg.as_ref(), active, win_search);
                let window_reset = window_reset(active, win_start, now);
                return json(
                    &ChargeResp {
                        charged: false,
                        cost,
                        balance,
                        views_remaining,
                        searches_remaining,
                        window_reset,
                    },
                    402,
                );
            }
            break (
                balance,
                win_start,
                win_views,
                win_search,
                window_dirty,
                included,
                source,
            );
        };
        if check_only {
            return Response::ok("");
        }
        let mut next_free_balance: Option<i64> = None;
        let mut next_airdrop_balance: Option<i64> = None;
        match source {
            ChargeSource::FreeUnlimited => {} // pro media view: deduct nothing
            ChargeSource::Window => {
                match req.kind {
                    ChargeKind::Search | ChargeKind::Description => win_search += 1,
                    ChargeKind::Image | ChargeKind::Video | ChargeKind::EmbedSearch => {
                        win_views += cost
                    }
                }
                window_dirty = true;
            }
            ChargeSource::Balance => {
                let tracked_fb: i64 = self.get_or("free_balance", 0).await?;
                let tracked_ab: i64 = self.get_or("airdrop_balance", 0).await?;
                let (nb, nf, na) = spend_free_first(balance, tracked_fb, tracked_ab, cost);
                balance = nb;
                next_free_balance = Some(nf);
                next_airdrop_balance = Some(na);
            }
            ChargeSource::Refuse => unreachable!("handled above"),
        }

        if new_day {
            // Sweep every dedupe bucket older than the 2-day retention cutoff (bounded storage).
            self.prune_expired_seen_buckets(day.saturating_sub(1))
                .await?;
        }
        today_map.insert(req.path, now);
        let total_views: i64 = self.get_or("total_views", 0).await? + 1;
        let mut fields = serde_json::json!({(today_key): today_map, "balance":balance, "total_views":total_views});
        if let Some(nf) = next_free_balance {
            fields["free_balance"] = nf.into();
        }
        if let Some(na) = next_airdrop_balance {
            fields["airdrop_balance"] = na.into();
        }
        if window_dirty {
            fields["win_start"] = win_start.expect("active window has a start").into();
            fields["win_views"] = win_views.into();
            fields["win_search"] = win_search.into();
        }
        self.write_fields(fields).await?;

        let views_remaining = views_remaining(plan_cfg.as_ref(), active, win_views);
        let searches_remaining = searches_remaining(plan_cfg.as_ref(), active, win_search);
        let window_reset = window_reset(active, win_start, now);
        json(
            &ChargeResp {
                charged: !included,
                cost: if included { 0 } else { cost },
                balance,
                views_remaining,
                searches_remaining,
                window_reset,
            },
            200,
        )
    }

    async fn reserve(&self, req: ChargeReq, policy: &Policy) -> Result<Response> {
        self.ensure_init(policy).await?;
        self.ensure_legacy_balance_basis(policy).await?;
        if self.get_or("banned", false).await? || self.is_closed_or_merged().await? {
            return Response::error("banned or suspended", 403);
        }
        let storage = self.state.storage();
        let now = now_secs();
        let _ = self.reclaim_expired_holds(now as i64, false).await;
        let day = now / 86_400;
        let today: HashMap<String, u64> =
            self.get_or(&format!("seen:{day}"), HashMap::new()).await?;
        let yesterday: HashMap<String, u64> = self
            .get_or(&format!("seen:{}", day.saturating_sub(1)), HashMap::new())
            .await?;

        if is_recent_view(&req.path, now, [&today, &yesterday]) {
            return json(&HoldResp { hold_id: None }, 200);
        }

        // Coalesce concurrent identical paid requests via per-participant `hold_leases`
        // so parallel requests never double-charge AND a failing request cannot trigger
        // a refund while a sibling request is still in flight or succeeded (Cycle 3 H1).
        let holds_db = self.ensure_holds_table()?;
        let cutoff = (now as i64).saturating_sub(HOLD_TTL_SECS);
        // Reclaim any expired lease-free hold for this exact item (bypassing the 30s sweep
        // throttle) so `eval_free_item` never observes an uncommitted `free_usage` row (Cycle 4 I3).
        self.reclaim_expired_holds_for_item(
            &holds_db,
            false,
            req.kind.name(),
            &req.path,
            cutoff,
        )
        .await?;
        if let Some(parent_hold_id) =
            Self::find_in_flight_hold(&holds_db, false, req.kind.name(), &req.path, cutoff)?
        {
            let lease_id =
                Self::attach_hold_lease(&holds_db, &parent_hold_id, false, now as i64)?;
            return json(
                &HoldResp {
                    hold_id: Some(lease_id),
                },
                200,
            );
        }

        let rule = policy.item(req.kind);
        let cost = rule.price;
        let active = self.plan_active(now).await?;
        let plan_cfg = if active {
            storage
                .get::<String>("plan")
                .await?
                .as_deref()
                .and_then(|id| policy.plan(id))
        } else {
            None
        };

        let mut reclaimed_once = false;
        let (
            mut balance,
            mut free_balance,
            mut airdrop_balance,
            win_start,
            mut win_views,
            mut win_search,
            mut window_dirty,
            free_hash,
            source,
        ) = loop {
            let balance: i64 = self.get_or("balance", 0).await?;
            let free_balance: i64 = self.get_or("free_balance", 0).await?;
            let airdrop_balance: i64 = self.get_or("airdrop_balance", 0).await?;
            let mut win_start: Option<u64> = storage.get("win_start").await?;
            let mut win_views: i64 = self.get_or("win_views", 0).await?;
            let mut win_search: i64 = self.get_or("win_search", 0).await?;
            let allow_paid_media: bool = self.get_or("allow_paid_media", false).await?;
            let mut window_dirty = false;
            if active && should_roll(win_start, now) {
                win_start = Some(now);
                win_views = 0;
                win_search = 0;
                window_dirty = true;
            }

            // Re-check synchronously right before charging in case a sibling request created
            // a hold while we awaited KV reads. Everything from here through `eval_free_item`
            // and `decide_charge` MUST stay synchronous (no `.await`) to preserve hold coalescing.
            if let Some(parent_hold_id) =
                Self::find_in_flight_hold(&holds_db, false, req.kind.name(), &req.path, cutoff)?
            {
                let lease_id =
                    Self::attach_hold_lease(&holds_db, &parent_hold_id, false, now as i64)?;
                return json(
                    &HoldResp {
                        hold_id: Some(lease_id),
                    },
                    200,
                );
            }

            let (included, free_hash) = if cost == 0 {
                (true, Vec::new())
            } else if policy.free_media_in_scope(&req) {
                match self.eval_free_item(&req, rule.daily_free, day, false)? {
                    FreeOutcome::NotCovered => (false, Vec::new()),
                    FreeOutcome::AlreadyCovered => (true, Vec::new()),
                    FreeOutcome::Reserved(hash) => (true, hash),
                }
            } else {
                (false, Vec::new())
            };

            let source = if included {
                ChargeSource::FreeUnlimited
            } else {
                decide_charge(
                    plan_cfg.as_ref(),
                    active,
                    req.kind,
                    win_views,
                    win_search,
                    balance,
                    cost,
                    allow_paid_media,
                )
            };
            // Force-reclaim expired holds once before falling back to a costlier funding
            // tier or refusing (402), so expired holds on other items never overcharge
            // PAYG balance or subscription window quota during the 30s purge throttle (Cycle 5 J4).
            let should_reclaim = source == ChargeSource::Refuse
                || (source == ChargeSource::Balance && active && plan_cfg.is_some())
                || (!included
                    && cost > 0
                    && policy.free_media_in_scope(&req)
                    && rule.daily_free > 0);
            if !reclaimed_once
                && should_reclaim
                && self.reclaim_expired_holds(now as i64, true).await? > 0
            {
                reclaimed_once = true;
                continue;
            }
            if source == ChargeSource::Refuse {
                let views_remaining = views_remaining(plan_cfg.as_ref(), active, win_views);
                let searches_remaining = searches_remaining(plan_cfg.as_ref(), active, win_search);
                let window_reset = window_reset(active, win_start, now);
                return json(
                    &ChargeResp {
                        charged: false,
                        cost,
                        balance,
                        views_remaining,
                        searches_remaining,
                        window_reset,
                    },
                    402,
                );
            }
            break (
                balance,
                free_balance,
                airdrop_balance,
                win_start,
                win_views,
                win_search,
                window_dirty,
                free_hash,
                source,
            );
        };

        let mut hold_free_cost: i64 = 0;
        let mut hold_airdrop_cost: i64 = 0;
        let source_name = match source {
            ChargeSource::FreeUnlimited => "free",
            ChargeSource::Window => {
                match req.kind {
                    ChargeKind::Search | ChargeKind::Description => win_search += 1,
                    ChargeKind::Image | ChargeKind::Video | ChargeKind::EmbedSearch => {
                        win_views += cost
                    }
                }
                window_dirty = true;
                "window"
            }
            ChargeSource::Balance => {
                let (nb, nf, na, fc, ac) =
                    spend_free_first_with_breakdown(balance, free_balance, airdrop_balance, cost);
                balance = nb;
                free_balance = nf;
                airdrop_balance = na;
                hold_free_cost = fc;
                hold_airdrop_cost = ac;
                "balance"
            }
            ChargeSource::Refuse => unreachable!("handled above"),
        };

        if source == ChargeSource::Balance || window_dirty {
            let mut fields = serde_json::Map::new();
            if source == ChargeSource::Balance {
                fields.insert("balance".into(), balance.into());
                fields.insert("free_balance".into(), free_balance.into());
                fields.insert("airdrop_balance".into(), airdrop_balance.into());
            }
            if window_dirty {
                fields.insert(
                    "win_start".into(),
                    win_start.expect("active window has a start").into(),
                );
                fields.insert("win_views".into(), win_views.into());
                fields.insert("win_search".into(), win_search.into());
            }
            self.write_fields(serde_json::Value::Object(fields)).await?;
        }

        let hold_id = uuid::Uuid::new_v4().to_string();
        let hold_cost = if source == ChargeSource::FreeUnlimited {
            0
        } else {
            cost
        };
        let hold_win_start = if source == ChargeSource::Window {
            win_start.unwrap_or(0) as i64
        } else {
            0
        };
        holds_db.exec(
            "INSERT INTO charge_holds \
             (hold_id, is_guest, kind, source, cost, free_cost, airdrop_cost, split_tracked, day, path, win_start, free_hash, created_at) \
             VALUES (?1, 0, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?9, ?10, ?11)",
            vec![
                hold_id.clone().into(),
                req.kind.name().into(),
                source_name.into(),
                hold_cost.into(),
                hold_free_cost.into(),
                hold_airdrop_cost.into(),
                (day as i64).into(),
                req.path.into(),
                hold_win_start.into(),
                free_hash.into(),
                (now as i64).into(),
            ],
        )?;
        holds_db.exec(
            "INSERT INTO hold_leases (lease_id, hold_id, is_guest, created_at) \
             VALUES (?1, ?2, 0, ?3)",
            vec![
                hold_id.clone().into(),
                hold_id.clone().into(),
                (now as i64).into(),
            ],
        )?;
        let _ = self.schedule_next_alarm(now).await;

        json(
            &HoldResp {
                hold_id: Some(hold_id),
            },
            200,
        )
    }

    async fn commit(&self, req: HoldReq) -> Result<Response> {
        let now = now_secs();
        let db = self.ensure_holds_table()?;
        // Resolve and consume `req.hold_id` BEFORE background expiry reclamation so a
        // valid commit on the TTL boundary can never self-refund the hold being committed (Cycle 4 I2).
        let Some(parent_hold_id) = self.hold_for_commit(&db, &req.hold_id, false, now as i64)?
        else {
            return Response::error("hold unavailable", 409);
        };
        let Some(hold) = Self::take_charge_hold(&db, &parent_hold_id, false)? else {
            let _ = self.reclaim_expired_holds(now as i64, false).await;
            return Response::ok("");
        };

        let hold_day = hold.day.max(0) as u64;
        let day_key = format!("seen:{hold_day}");
        let storage = self.state.storage();
        let existing: Option<HashMap<String, u64>> = storage.get(&day_key).await?;
        let new_day = existing.is_none();
        let mut day_map = existing.unwrap_or_default();
        if new_day {
            let min_keep_day = (now / 86_400).saturating_sub(1).min(hold_day);
            self.prune_expired_seen_buckets(min_keep_day).await?;
        }
        day_map.insert(hold.path, now);
        let total_views: i64 = self.get_or("total_views", 0).await? + 1;
        // For tracked holds (`split_tracked == true`), bucket debits (`balance`, `free_balance`,
        // `airdrop_balance`) were already applied atomically in `reserve()`.
        // For pre-upgrade legacy holds (`split_tracked == false`), conservatively clamp KV buckets
        // to `balance` without reducing `min(free, balance)` so `paid_balance` can never increase.
        let mut fields = serde_json::json!({
            (day_key): day_map,
            "total_views": total_views,
        });
        if !hold.split_tracked && hold.source == "balance" && hold.cost > 0 {
            let tracked_fb: Option<i64> = storage.get("free_balance").await?;
            let tracked_ab: Option<i64> = storage.get("airdrop_balance").await?;
            if tracked_fb.is_some() || tracked_ab.is_some() {
                let cur_bal: i64 = self.get_or("balance", 0).await?;
                let (clamped_fb, clamped_ab) = clamp_legacy_commit_buckets(
                    cur_bal,
                    tracked_fb.unwrap_or(0),
                    tracked_ab.unwrap_or(0),
                );
                if tracked_fb.is_some() {
                    fields["free_balance"] = clamped_fb.into();
                }
                if tracked_ab.is_some() {
                    fields["airdrop_balance"] = clamped_ab.into();
                }
            }
        }
        self.write_fields(fields).await?;
        let _ = self.reclaim_expired_holds(now as i64, false).await;
        Response::ok("")
    }

    async fn release(&self, req: HoldReq) -> Result<Response> {
        let now = now_secs() as i64;
        let _ = self.reclaim_expired_holds(now, false).await;
        let db = self.ensure_holds_table()?;
        let Some((parent_hold_id, had_lease)) =
            Self::resolve_lease_hold_id(&db, &req.hold_id, false, None)?
        else {
            return Response::ok("");
        };
        let Some(hold) = Self::peek_charge_hold(&db, &parent_hold_id, false)? else {
            return Response::ok("");
        };
        if had_lease {
            db.exec(
                "DELETE FROM hold_leases WHERE lease_id = ?1 AND is_guest = 0",
                vec![req.hold_id.into()],
            )?;
            #[derive(serde::Deserialize)]
            struct CountRow {
                n: i64,
            }
            let remaining: Vec<CountRow> = db
                .exec(
                    "SELECT COUNT(*) AS n FROM hold_leases WHERE hold_id = ?1",
                    vec![parent_hold_id.clone().into()],
                )?
                .to_array()?;
            if remaining.first().is_some_and(|r| r.n > 0) {
                return Response::ok("");
            }
        }
        self.refund_and_delete_hold(&db, &parent_hold_id, hold, false)
            .await?;
        Response::ok("")
    }

    async fn credit(&self, req: CreditReq, policy: &Policy) -> Result<Response> {
        if self.is_closed_or_merged().await? {
            return Response::error("account is suspended or merged", 409);
        }
        let is_admin = req.key.starts_with("admin:");
        // Only user-initiated top-up credits trigger first-touch `ensure_init` (signup points);
        // admin credits on cold/uninitialized DOs must match the operator preview without
        // silently injecting `signup_points` before the user signs in.
        if !is_admin {
            self.ensure_init(policy).await?;
        }
        self.ensure_legacy_balance_basis(policy).await?;
        // Re-check closure AFTER the external D1 await inside `ensure_legacy_balance_basis()`
        // so an interleaved `merge_drain` can never be credited after being drained.
        if self.is_closed_or_merged().await? {
            return Response::error("account is suspended or merged", 409);
        }
        let storage = self.state.storage();
        let marker = format!("credit:{}", req.key);
        let credit_type_marker = format!("credit_type:{}", req.key);
        let balance: i64 = self.get_or("balance", 0).await?;
        if storage.get::<bool>(&marker).await?.is_some() {
            let applied_type = storage
                .get::<String>(&credit_type_marker)
                .await?
                .unwrap_or_else(|| req.credit_type.as_str().to_string());
            return json(
                &BalanceResp {
                    balance,
                    applied: false,
                    credit_type: applied_type,
                },
                200,
            );
        }
        let tracked_fb: i64 = self.get_or("free_balance", 0).await?;
        let tracked_ab: i64 = self.get_or("airdrop_balance", 0).await?;
        let (new_balance, new_free, new_airdrop) = apply_credit_adjustment(
            balance,
            tracked_fb,
            tracked_ab,
            req.points,
            req.credit_type,
        );
        let credit_type_str = req.credit_type.as_str().to_string();
        let mut fields = serde_json::json!({
            "balance": new_balance,
            "free_balance": new_free,
            "airdrop_balance": new_airdrop,
            (marker): true,
        });
        if is_admin {
            fields[credit_type_marker] = credit_type_str.clone().into();
        }
        self.write_fields(fields).await?;
        if is_admin {
            let actor = normalize_admin_actor(req.actor.as_deref());
            let detail = admin_event_detail_credit(
                req.points,
                req.credit_type,
                new_balance,
                new_airdrop,
                &req.reason,
                &actor,
            );
            self.record_admin_event("credit", &actor, &detail, now_secs() as i64);
        }
        json(
            &BalanceResp {
                balance: new_balance,
                applied: true,
                credit_type: credit_type_str,
            },
            200,
        )
    }

    /// Subscribe to / renew / switch plans. Any currently active plan is
    /// prorated: its unused remainder is refunded, and the target plan is then
    /// bought for a fresh full period. So the active period is always *at most*
    /// one plan period (30d) — clicking Subscribe repeatedly no longer stacks
    /// days — and switching (upgrade/downgrade/renew) only charges the
    /// difference net of the refund. A pure renew (same plan) costs ~0 net.
    async fn subscribe(&self, req: SubscribeReq, policy: &Policy) -> Result<Response> {
        if self.get_or("banned", false).await? || self.is_closed_or_merged().await? {
            return Response::error("account banned or suspended", 403);
        }
        let Some(target) = policy.plan(&req.plan) else {
            return Response::error("unknown plan", 400);
        };
        if req
            .expected_price
            .is_some_and(|price| price != target.price_points)
        {
            return Response::error(
                "Plan price changed. Reload your account to review the current price.",
                409,
            );
        }
        let storage = self.state.storage();
        let now = now_secs();
        // Force-reclaim any expired uncommitted holds before checking balance for a
        // subscription purchase so stale holds never cause spurious 402s (Cycle 3 H4).
        self.reclaim_expired_holds(now as i64, true).await?;
        self.ensure_legacy_balance_basis(policy).await?;
        if self.get_or("banned", false).await? || self.is_closed_or_merged().await? {
            return Response::error("account banned or suspended", 403);
        }
        let current: Option<String> = storage.get("plan").await?;
        let period_end: u64 = self.get_or("period_end", 0).await?;

        let (refund, refund_paid, refund_airdrop, _) =
            self.refund_split(current.as_deref(), period_end, now).await?;

        let balance: i64 = self.get_or("balance", 0).await?;
        // Net cost of the switch: full target price offset by the refund. May be
        // negative when downgrading (the user is credited the difference).
        let net_cost = target.price_points - refund;
        if net_cost > 0 && balance < net_cost {
            return Response::error("insufficient balance", 402);
        }
        let free_balance: i64 = self.get_or("free_balance", 0).await?;
        let airdrop_balance: i64 = self.get_or("airdrop_balance", 0).await?;
        let (new_balance, next_free, next_airdrop, new_plan_paid_real, new_plan_paid_airdrop) =
            subscribe_split_funding(
                balance,
                free_balance,
                airdrop_balance,
                refund,
                refund_paid,
                refund_airdrop,
                target.price_points,
            );
        // Always a fresh full period from now — never stacks past one period.
        let new_end = now + target.period_secs;

        let fields = serde_json::json!({
            "balance": new_balance,
            "free_balance": next_free,
            "airdrop_balance": next_airdrop,
            "plan": target.id,
            "plan_paid": target.price_points,
            "plan_paid_real": new_plan_paid_real,
            "plan_paid_airdrop": new_plan_paid_airdrop,
        });
        self.write_plan(fields, new_end, now).await?;
        json(&self.status_resp(policy).await?, 200)
    }

    /// Cancel the active plan, refunding the unused (prorated) remainder to the
    /// PAYG balance and lapsing to pay-as-you-go immediately. Idempotent: with
    /// no active plan it just clears any stale state and returns 200.
    async fn unsubscribe(&self, policy: &Policy) -> Result<Response> {
        if self.get_or("banned", false).await? || self.is_closed_or_merged().await? {
            return Response::error("account banned or suspended", 403);
        }
        let storage = self.state.storage();
        let now = now_secs();
        // Force-reclaim any expired uncommitted holds so the returned balance is up to date.
        self.reclaim_expired_holds(now as i64, true).await?;
        self.ensure_legacy_balance_basis(policy).await?;
        if self.get_or("banned", false).await? || self.is_closed_or_merged().await? {
            return Response::error("account banned or suspended", 403);
        }
        let current: Option<String> = storage.get("plan").await?;
        let period_end: u64 = self.get_or("period_end", 0).await?;

        let (refund, refund_paid, refund_airdrop, _) =
            self.refund_split(current.as_deref(), period_end, now).await?;
        let balance: i64 = self.get_or("balance", 0).await?;
        let free_balance: i64 = self.get_or("free_balance", 0).await?;
        let airdrop_balance: i64 = self.get_or("airdrop_balance", 0).await?;
        let (new_balance, next_fb, next_ab) = apply_plan_refund_to_balance(
            balance,
            free_balance,
            airdrop_balance,
            refund,
            refund_paid,
            refund_airdrop,
        );
        let fields = serde_json::json!({
            "balance": new_balance,
            "free_balance": next_fb,
            "airdrop_balance": next_ab,
            "plan_paid": 0,
            "plan_paid_real": 0,
            "plan_paid_airdrop": 0,
        });
        self.write_plan(fields, 0, now).await?;
        json(&self.status_resp(policy).await?, 200)
    }

    async fn compute_account_credit_breakdown(
        &self,
        policy: &Policy,
        legacy_paid_deposits: i64,
        now: u64,
    ) -> Result<(Option<String>, u64, MergeCreditBreakdown)> {
        let storage = self.state.storage();
        let initialized = storage.get::<bool>("init").await?.is_some();
        let balance: i64 = self.get_or("balance", 0).await?;
        let tracked_free: Option<i64> = storage.get("free_balance").await?;
        let airdrop_balance: i64 = self.get_or("airdrop_balance", 0).await?;
        let merged_paid_in: i64 = self.get_or("merged_paid_in", 0).await?;
        let plan_id: Option<String> = storage.get("plan").await?;
        let period_end: u64 = self.get_or("period_end", 0).await?;
        let active_plan = plan_id
            .as_deref()
            .filter(|_| period_end > now)
            .and_then(|id| config::plan(id));
        let (
            plan_active,
            plan_paid,
            tracked_plan_paid_real,
            tracked_plan_paid_airdrop,
            period_secs,
            remaining_secs,
        ) = if let Some(plan) = active_plan {
            let paid: i64 = self.get_or("plan_paid", plan.price_points).await?;
            let paid_real: Option<i64> = storage.get("plan_paid_real").await?;
            let paid_airdrop: Option<i64> = storage.get("plan_paid_airdrop").await?;
            (
                true,
                paid,
                paid_real,
                paid_airdrop,
                plan.period_secs,
                period_end.saturating_sub(now),
            )
        } else {
            (false, 0, None, None, 0, 0)
        };
        let legacy_paid_total = legacy_paid_deposits
            .max(0)
            .saturating_add(merged_paid_in.max(0));
        let credits = compute_merge_credit_breakdown(
            initialized,
            balance,
            tracked_free,
            airdrop_balance,
            policy.signup_points,
            legacy_paid_total,
            plan_active,
            plan_paid,
            tracked_plan_paid_real,
            tracked_plan_paid_airdrop,
            period_secs,
            remaining_secs,
        );
        Ok((
            plan_id.filter(|_| period_end > now),
            if period_end > now { period_end } else { 0 },
            credits,
        ))
    }

    async fn merge_preview(&self, req: MergePreviewDoReq, policy: &Policy) -> Result<Response> {
        let now = now_secs();
        let _ = self.reclaim_expired_holds(now as i64, false).await;
        let banned = self.get_or("banned", false).await?;
        let suspended = self.get_or("suspended", false).await?;
        let merged_into: Option<String> = self.state.storage().get("merged_into").await?;
        let drained_merge_id = if merged_into.is_some() {
            self.state
                .storage()
                .get::<MergeDrainDoResp>("merge_drain")
                .await?
                .map(|r| r.merge_id)
        } else {
            None
        };
        let total_views: i64 = self.get_or("total_views", 0).await?;
        let (plan, period_end, credits) = self
            .compute_account_credit_breakdown(policy, req.legacy_paid_deposits, now)
            .await?;
        json(
            &MergePreviewDoResp {
                balance: credits.balance,
                plan,
                period_end,
                total_views,
                banned,
                suspended,
                merged_into,
                drained_merge_id,
                credits,
            },
            200,
        )
    }

    /// Count live uncommitted user `charge_holds` (called after `reclaim_expired_holds(now, true)`).
    fn count_live_user_holds(&self, db: &worker::SqlStorage) -> Result<usize> {
        #[derive(serde::Deserialize)]
        struct CountRow {
            n: i64,
        }
        let rows: Vec<CountRow> = db
            .exec("SELECT COUNT(*) AS n FROM charge_holds WHERE is_guest = 0", None)?
            .to_array()?;
        let db_live = rows.first().map_or(0, |r| r.n.max(0) as usize);
        Ok(db_live.saturating_add(self.refunding_holds.borrow().len()))
    }

    /// Atomically freeze & drain an abandoned account during fusion.
    /// Idempotent per `merge_id` so crash/retry can safely finish crediting the preserved DO.
    /// Permanent pre-drain refusals (`banned`, `suspended`/`merged_into`, different `merge_id`,
    /// or prior abort tombstone) durably record `merge_aborted:{merge_id}` before returning
    /// `MergeDrainRejectResp { permanent: true }` so D1 can safely abort the undrained lock
    /// without a stale retry ever draining the account after a later unban.
    async fn merge_drain(&self, req: MergeDrainDoReq, policy: &Policy) -> Result<Response> {
        let storage = self.state.storage();
        let prev = storage.get::<MergeDrainDoResp>("merge_drain").await?;
        let abort_key = merge_abort_key(&req.merge_id);
        let prior_aborted = if prev.is_none() {
            storage.get::<bool>(&abort_key).await?.unwrap_or(false)
        } else {
            false
        };
        let (banned, closed_or_merged) = if prev.is_none() && !prior_aborted {
            (
                self.get_or("banned", false).await?,
                self.is_closed_or_merged().await?,
            )
        } else {
            (false, false)
        };
        match classify_merge_drain_precheck(
            prev.as_ref().map(|p| p.merge_id.as_str()),
            &req.merge_id,
            prior_aborted,
            banned,
            closed_or_merged,
        ) {
            MergeDrainPrecheck::Replay => {
                return self
                    .finish_merge_drain(prev.as_ref().expect("replay has prev receipt"))
                    .await;
            }
            MergeDrainPrecheck::PermanentReject {
                status,
                message,
                write_tombstone,
            } => {
                if write_tombstone {
                    storage.put(&abort_key, true).await?;
                }
                return json(
                    &MergeDrainRejectResp {
                        error: message.into(),
                        permanent: true,
                    },
                    status,
                );
            }
            MergeDrainPrecheck::Proceed => {}
        }

        let now = now_secs();
        self.reclaim_expired_holds(now as i64, true).await?;
        let holds_db = self.ensure_holds_table()?;
        let live_holds = self.count_live_user_holds(&holds_db)?;
        if let Err(msg) = check_merge_drain_holds_gate(live_holds) {
            return json(
                &MergeDrainRejectResp {
                    error: msg.into(),
                    permanent: false,
                },
                409,
            );
        }
        let total_views: i64 = self.get_or("total_views", 0).await?;
        let (_, _, credits) = self
            .compute_account_credit_breakdown(policy, req.legacy_paid_deposits, now)
            .await?;

        let resp = MergeDrainDoResp {
            merge_id: req.merge_id.clone(),
            credits,
            total_views_transferred: total_views.max(0),
        };
        self.write_fields(serde_json::json!({
            "balance": 0,
            "free_balance": 0,
            "airdrop_balance": 0,
            "period_end": 0,
            "plan_paid": 0,
            "plan_paid_real": 0,
            "plan_paid_airdrop": 0,
            "suspended": true,
            "merged_into": req.preserved_do_key,
            "merge_drain": resp,
        }))
        .await?;
        self.finish_merge_drain(&resp).await
    }

    async fn finish_merge_drain(&self, receipt: &MergeDrainDoResp) -> Result<Response> {
        let storage = self.state.storage();
        storage.delete("plan").await?;
        storage.delete_alarm().await?;
        self.revoke_all_sessions_internal(&SessionRevokeAllReq::default())?;
        json(receipt, 200)
    }

    /// Idempotently credit paid + airdrop points + total views from a drained account into the preserved account.
    async fn merge_receive(&self, req: MergeReceiveDoReq, policy: &Policy) -> Result<Response> {
        if self.get_or("banned", false).await? || self.is_closed_or_merged().await? {
            return Response::error("preserved account is banned or suspended", 403);
        }
        self.ensure_init(policy).await?;
        self.ensure_legacy_balance_basis(policy).await?;
        // Re-check ban/closure AFTER the external D1 await inside `ensure_legacy_balance_basis()`.
        if self.get_or("banned", false).await? || self.is_closed_or_merged().await? {
            return Response::error("preserved account is banned or suspended", 403);
        }
        let storage = self.state.storage();
        let marker = format!("merge_in:{}", req.merge_id);
        let balance: i64 = self.get_or("balance", 0).await?;
        let total_views: i64 = self.get_or("total_views", 0).await?;
        if storage.get::<bool>(&marker).await?.is_some() {
            return json(
                &MergeReceiveDoResp {
                    balance,
                    total_views,
                    applied: false,
                },
                200,
            );
        }
        let add_paid = req.paid_points.max(0);
        let add_airdrop = req.airdrop_points.max(0);
        let add_total = add_paid.saturating_add(add_airdrop);
        let add_views = req.total_views.max(0);
        let next_balance = balance.saturating_add(add_total);
        let next_views = total_views.saturating_add(add_views);
        let merged_paid_in: i64 = self.get_or("merged_paid_in", 0).await?.max(0);
        let non_d1_paid_delta = merged_paid_in_delta(add_paid, req.reassigned_d1_paid_deposits);
        let cur_free: i64 = self.get_or("free_balance", 0).await?.clamp(0, next_balance);
        let cur_airdrop: i64 = self.get_or("airdrop_balance", 0).await?.max(0);
        let next_airdrop = cur_airdrop
            .saturating_add(add_airdrop)
            .min(next_balance.saturating_sub(cur_free));
        let fields = serde_json::json!({
            "balance": next_balance,
            "free_balance": cur_free,
            "airdrop_balance": next_airdrop,
            "total_views": next_views,
            "merged_paid_in": merged_paid_in.saturating_add(non_d1_paid_delta),
            (marker): true,
        });
        self.write_fields(fields).await?;
        json(
            &MergeReceiveDoResp {
                balance: next_balance,
                total_views: next_views,
                applied: true,
            },
            200,
        )
    }

    async fn ban(&self, req: BanReq, policy: &Policy) -> Result<Response> {
        if self.is_closed_or_merged().await? {
            return Response::error("account is suspended or merged", 409);
        }
        self.state.storage().put("banned", req.banned).await?;
        if req.banned {
            // Immediately revoke ALL active revocable `v2` sessions + legacy cookies on ban (H8).
            let _ = self.revoke_all_sessions_internal(&SessionRevokeAllReq::default())?;
        }
        let actor = normalize_admin_actor(req.actor.as_deref());
        let detail = admin_event_detail_ban(req.banned, &actor);
        self.record_admin_event("ban", &actor, &detail, now_secs() as i64);
        json(&self.status_resp(policy).await?, 200)
    }

    // -----------------------------------------------------------------------
    // Revocable `v2` sessions, content safety prefs, Terms & Preview Budget
    // -----------------------------------------------------------------------

    fn ensure_session_tables(&self, now: i64) -> Result<worker::SqlStorage> {
        let db = self.state.storage().sql();
        if !self.sessions_schema_ready.get() {
            db.exec(
                "CREATE TABLE IF NOT EXISTS sessions (\
                    sid TEXT PRIMARY KEY,\
                    auth_method TEXT NOT NULL,\
                    identity_key TEXT NOT NULL,\
                    assurance_level TEXT NOT NULL,\
                    strict_age_ok INTEGER NOT NULL DEFAULT 0,\
                    created_at INTEGER NOT NULL,\
                    expires_at INTEGER NOT NULL,\
                    revoked_at INTEGER\
                )",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at)",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_sessions_ident ON sessions(identity_key)",
                None,
            )?;
            db.exec(
                "CREATE TABLE IF NOT EXISTS user_safety_state (\
                    id INTEGER PRIMARY KEY CHECK (id = 1),\
                    enabled_switchers_json TEXT NOT NULL DEFAULT '[]',\
                    safe_mode INTEGER NOT NULL DEFAULT 0,\
                    pref_version INTEGER NOT NULL DEFAULT 1,\
                    terms_version INTEGER,\
                    terms_digest TEXT,\
                    terms_accepted_at INTEGER,\
                    self_attested_18 INTEGER NOT NULL DEFAULT 0,\
                    revoked_all_before INTEGER NOT NULL DEFAULT 0\
                )",
                None,
            )?;
            // Upgrade pre-v3 DOs that created `user_safety_state` before `pref_version` existed.
            #[derive(serde::Deserialize)]
            struct ColInfo {
                name: String,
            }
            let session_cols: Vec<ColInfo> = db.exec("PRAGMA table_info(sessions)", None)?.to_array()?;
            if !session_cols.iter().any(|c| c.name == "binding_id") {
                db.exec("ALTER TABLE sessions ADD COLUMN binding_id TEXT NOT NULL DEFAULT ''", None)?;
            }
            db.exec(
                "CREATE TABLE IF NOT EXISTS identity_revocations (identity_key TEXT PRIMARY KEY, generation INTEGER NOT NULL)",
                None,
            )?;
            let cols: Vec<ColInfo> = db
                .exec("PRAGMA table_info(user_safety_state)", None)?
                .to_array()?;
            if !cols.iter().any(|c| c.name == "pref_version") {
                db.exec(
                    "ALTER TABLE user_safety_state ADD COLUMN pref_version INTEGER NOT NULL DEFAULT 1",
                    None,
                )?;
            }
            db.exec(
                "CREATE TABLE IF NOT EXISTS preview_budget (\
                    window_start INTEGER NOT NULL,\
                    item_key TEXT NOT NULL,\
                    hits INTEGER NOT NULL DEFAULT 1,\
                    PRIMARY KEY (window_start, item_key)\
                ) WITHOUT ROWID",
                None,
            )?;
            let pcols: Vec<ColInfo> = db
                .exec("PRAGMA table_info(preview_budget)", None)?
                .to_array()?;
            if !pcols.iter().any(|c| c.name == "hits") {
                db.exec(
                    "ALTER TABLE preview_budget ADD COLUMN hits INTEGER NOT NULL DEFAULT 1",
                    None,
                )?;
            }
            db.exec(
                "CREATE TABLE IF NOT EXISTS session_revoke_ops (\
                    op_id TEXT PRIMARY KEY,\
                    revoked INTEGER NOT NULL,\
                    legacy_invalidated INTEGER NOT NULL,\
                    created_at INTEGER NOT NULL\
                )",
                None,
            )?;
            self.sessions_schema_ready.set(true);
        }
        if now.saturating_sub(self.sessions_last_purge.get()) >= 300 {
            let _ = db.exec(
                "DELETE FROM sessions WHERE expires_at <= ?1",
                vec![(now.saturating_sub(3600)).into()],
            );
            let current_window = now / PREVIEW_BUDGET_WINDOW_SECS;
            let _ = db.exec(
                "DELETE FROM preview_budget WHERE window_start < ?1",
                vec![current_window.into()],
            );
            // Keep `session_revoke_ops` receipts durable (tiny ~60B rows, only written on
            // unlinks) so an unacknowledged D1 outbox row can NEVER replay `strict_only`
            // against newly issued sessions after a receipt expires.
            self.sessions_last_purge.set(now);
        }
        Ok(db)
    }

    fn read_safety_state(&self, db: &worker::SqlStorage) -> Result<StoredSafetyState> {
        #[derive(serde::Deserialize)]
        struct Row {
            enabled_switchers_json: String,
            safe_mode: i64,
            pref_version: i64,
            terms_version: Option<i64>,
            terms_digest: Option<String>,
            self_attested_18: i64,
            revoked_all_before: i64,
        }
        let rows: Vec<Row> = db
            .exec(
                "SELECT enabled_switchers_json, safe_mode, pref_version, terms_version, terms_digest, \
                 self_attested_18, revoked_all_before FROM user_safety_state WHERE id = 1",
                None,
            )?
            .to_array()?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(StoredSafetyState::default());
        };
        let raw = RawStoredSafetyRow {
            enabled_switchers: parse_stored_policy_refs(&row.enabled_switchers_json),
            legacy_safe_mode: row.safe_mode != 0,
            pref_version: row.pref_version.max(1) as u64,
            terms_version: row.terms_version.and_then(|v| u32::try_from(v).ok()),
            terms_digest: row.terms_digest,
            self_attested_18: row.self_attested_18 != 0,
            revoked_all_before: row.revoked_all_before.max(0) as u64,
        };
        let (migrated, needs_persist) = migrate_legacy_safe_mode_on_load(raw);
        if needs_persist {
            // Cold-load legacy Safe Mode wipe migration (Codex MEDIUM #6):
            // persist cleared `enabled_switchers = []`, `safe_mode = 0`, and incremented
            // `pref_version` immediately BEFORE serving any `SessionContext`!
            db.exec(
                "UPDATE user_safety_state \
                 SET enabled_switchers_json = '[]', safe_mode = 0, pref_version = ?1 \
                 WHERE id = 1",
                vec![(migrated.pref_version as i64).into()],
            )?;
        }
        Ok(migrated)
    }

    async fn session_context(&self, req: SessionContextReq) -> Result<Response> {
        let now = now_secs();
        let banned = self.get_or("banned", false).await?;
        let suspended = self.get_or("suspended", false).await?;
        let db = self.ensure_session_tables(now as i64)?;
        let safety = self.read_safety_state(&db)?;

        let session_row = if !banned && !suspended && let Some(sid) = req.sid.as_deref() {
            #[derive(serde::Deserialize)]
            struct SRow {
                assurance_level: String,
                strict_age_ok: i64,
                expires_at: i64,
                revoked_at: Option<i64>,
            }
            let rows: Vec<SRow> = db
                .exec(
                    "SELECT assurance_level, strict_age_ok, expires_at, revoked_at \
                     FROM sessions WHERE sid = ?1",
                    vec![sid.into()],
                )?
                .to_array()?;
            rows.into_iter().next().map(|r| StoredSessionSnapshot {
                assurance_level: assurance_from_str(&r.assurance_level),
                strict_age_ok: r.strict_age_ok != 0,
                expires_at: r.expires_at.max(0) as u64,
                revoked_at: r.revoked_at.map(|v| v.max(0) as u64),
            })
        } else {
            None
        };

        let ctx = compute_session_context(
            banned,
            suspended,
            req.sid.as_deref(),
            session_row.as_ref(),
            &safety,
            now,
        );
        json(&ctx, 200)
    }

    async fn session_issue(&self, req: SessionIssueReq) -> Result<Response> {
        let now = now_secs();
        let effective_created_at = req.auth_time.map_or(now, |t| t.min(now));
        let db = self.ensure_session_tables(now as i64)?;
        #[derive(serde::Deserialize)]
        struct Generation {
            generation: i64,
        }
        let generations: Vec<Generation> = db
            .exec(
                "SELECT generation FROM identity_revocations WHERE identity_key=?1",
                vec![req.identity_key.as_str().into()],
            )?
            .to_array()?;
        let generation = generations.first().map_or(0, |r| r.generation);

        // D1 may yield to an unlink on this DO. Pair the ownership check with a
        // conditional SQLite insert using the generation from before the await.
        let do_key = self.get_or("address", String::new()).await?;
        let bound = self
            .env
            .d1(crate::D1_BINDING)?
            .prepare(crate::identity::LOGIN_BINDING_SQL)
            .bind(&[
                do_key.into(),
                req.identity_key.as_str().into(),
                req.binding_id.as_str().into(),
            ])?
            .first::<i32>(Some("bound"))
            .await?;
        if bound.is_none() {
            return Response::error("sign-in identity changed", 403);
        }
        if self.get_or("banned", false).await? || self.is_closed_or_merged().await? {
            return Response::error("account banned or suspended", 403);
        }
        let strict_flag: i64 =
            if req.strict_age_ok && req.assurance_level == AssuranceLevel::Verified18 {
                1
            } else {
                0
            };
        let inserted = db.exec(
            SESSION_ISSUE_SQL,
            vec![
                req.sid.clone().into(),
                req.auth_method.into(),
                req.identity_key.into(),
                assurance_to_str(req.assurance_level).into(),
                strict_flag.into(),
                (effective_created_at as i64).into(),
                (req.expires_at as i64).into(),
                req.binding_id.into(),
                generation.into(),
            ],
        )?;
        if inserted.rows_written() == 0 {
            return Response::error("sign-in identity revoked", 403);
        }
        json(
            &SessionIssueResp {
                sid: req.sid,
                created_at: effective_created_at,
                expires_at: req.expires_at,
            },
            200,
        )
    }

    fn session_revoke(&self, req: SessionRevokeReq) -> Result<Response> {
        #[derive(serde::Deserialize)]
        struct CountRow {
            n: i64,
        }
        let now = now_secs() as i64;
        let db = self.ensure_session_tables(now)?;
        let c: Vec<CountRow> = db
            .exec(
                "SELECT COUNT(*) AS n FROM sessions WHERE sid = ?1 AND revoked_at IS NULL AND expires_at > ?2",
                vec![req.sid.clone().into(), now.into()],
            )?
            .to_array()?;
        let affected = c.first().map_or(0, |r| r.n.max(0) as u64);
        db.exec(
            "UPDATE sessions SET revoked_at = ?1 WHERE sid = ?2 AND revoked_at IS NULL",
            vec![now.into(), req.sid.clone().into()],
        )?;
        if let Some(actor) = explicit_admin_actor(req.actor.as_deref()) {
            let detail = admin_event_detail_session_revoke(&req.sid, &actor);
            self.record_admin_event("session_revoke", &actor, &detail, now);
        }
        json(
            &SessionRevokeAllResp {
                revoked: affected,
                legacy_invalidated: false,
            },
            200,
        )
    }

    fn revoke_all_sessions_internal(&self, req: &SessionRevokeAllReq) -> Result<(u64, bool)> {
        let now = now_secs() as i64;
        let legacy_cutoff = now.max(1);
        let db = self.ensure_session_tables(now)?;
        #[derive(serde::Deserialize)]
        struct CountRow {
            n: i64,
        }
        #[derive(serde::Deserialize)]
        struct LegacyRow {
            revoked_all_before: i64,
        }
        #[derive(serde::Deserialize)]
        struct OpReceiptRow {
            revoked: i64,
            legacy_invalidated: i64,
        }
        let op_id = req
            .op_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(oid) = op_id {
            let existing: Vec<OpReceiptRow> = db
                .exec(
                    "SELECT revoked, legacy_invalidated FROM session_revoke_ops WHERE op_id = ?1",
                    vec![oid.into()],
                )?
                .to_array()?;
            if let Some(receipt) = existing.first() {
                // Duplicate delivery after a lost acknowledgement: return the stored receipt
                // without re-running `UPDATE sessions` / `strict_only` against newly issued sessions.
                return Ok((receipt.revoked.max(0) as u64, receipt.legacy_invalidated != 0));
            }
        }
        let mut count: u64 = 0;
        let mut legacy_invalidated = false;
        let has_selective = is_selective_revoke(req);

        if !has_selective {
            let c: Vec<CountRow> = db
                .exec(
                    "SELECT COUNT(*) AS n FROM sessions WHERE revoked_at IS NULL AND expires_at > ?1",
                    vec![now.into()],
                )?
                .to_array()?;
            db.exec(
                "UPDATE sessions SET revoked_at = ?1 WHERE revoked_at IS NULL",
                vec![now.into()],
            )?;
            // Also invalidate any legacy cutover sessions that lack a `sid` without
            // synthesizing a fake `revoked = 1` count when zero active v2 sessions exist.
            let prior: Vec<LegacyRow> = db
                .exec(
                    "SELECT revoked_all_before FROM user_safety_state WHERE id = 1",
                    None,
                )?
                .to_array()?;
            legacy_invalidated = prior.first().is_none_or(|r| r.revoked_all_before == 0);
            db.exec(
                "INSERT INTO user_safety_state (id, revoked_all_before) VALUES (1, ?1) \
                 ON CONFLICT(id) DO UPDATE SET \
                    revoked_all_before = MAX(user_safety_state.revoked_all_before, excluded.revoked_all_before)",
                vec![legacy_cutoff.into()],
            )?;
            count = c.first().map_or(0, |r| r.n.max(0) as u64);
        } else {
            // Apply all requested selective revocations atomically in one DO turn (Cycle 2 B-2 / Cycle 3 H3).
            if let Some(ident) = req.identity_key.as_deref() {
                db.exec(IDENTITY_REVOKE_SQL, vec![ident.into()])?;
                let c: Vec<CountRow> = db
                    .exec(
                        "SELECT COUNT(*) AS n FROM sessions WHERE identity_key = ?1 AND revoked_at IS NULL AND expires_at > ?2",
                        vec![ident.into(), now.into()],
                    )?
                    .to_array()?;
                db.exec(
                    "UPDATE sessions SET revoked_at = ?1 WHERE identity_key = ?2 AND revoked_at IS NULL",
                    vec![now.into(), ident.into()],
                )?;
                count = count.saturating_add(c.first().map_or(0, |r| r.n.max(0) as u64));
            }
            if req.strict_only {
                let c: Vec<CountRow> = db
                    .exec(
                        "SELECT COUNT(*) AS n FROM sessions WHERE strict_age_ok != 0 AND revoked_at IS NULL AND expires_at > ?1",
                        vec![now.into()],
                    )?
                    .to_array()?;
                db.exec(
                    "UPDATE sessions SET revoked_at = ?1 WHERE strict_age_ok != 0 AND revoked_at IS NULL",
                    vec![now.into()],
                )?;
                count = count.saturating_add(c.first().map_or(0, |r| r.n.max(0) as u64));
            }
            if let Some(sid) = req.revoke_sid.as_deref() {
                let c: Vec<CountRow> = db
                    .exec(
                        "SELECT COUNT(*) AS n FROM sessions WHERE sid = ?1 AND revoked_at IS NULL AND expires_at > ?2",
                        vec![sid.into(), now.into()],
                    )?
                    .to_array()?;
                db.exec(
                    "UPDATE sessions SET revoked_at = ?1 WHERE sid = ?2 AND revoked_at IS NULL",
                    vec![now.into(), sid.into()],
                )?;
                count = count.saturating_add(c.first().map_or(0, |r| r.n.max(0) as u64));
            }
            if req.invalidate_legacy {
                let prior: Vec<LegacyRow> = db
                    .exec(
                        "SELECT revoked_all_before FROM user_safety_state WHERE id = 1",
                        None,
                    )?
                    .to_array()?;
                legacy_invalidated = prior.first().is_none_or(|r| r.revoked_all_before == 0);
                db.exec(
                    "INSERT INTO user_safety_state (id, revoked_all_before) VALUES (1, ?1) \
                     ON CONFLICT(id) DO UPDATE SET \
                        revoked_all_before = MAX(user_safety_state.revoked_all_before, excluded.revoked_all_before)",
                    vec![legacy_cutoff.into()],
                )?;
            }
        }
        if let Some(oid) = op_id {
            db.exec(
                "INSERT OR IGNORE INTO session_revoke_ops \
                 (op_id, revoked, legacy_invalidated, created_at) VALUES (?1, ?2, ?3, ?4)",
                vec![
                    oid.into(),
                    (count.min(i64::MAX as u64) as i64).into(),
                    (if legacy_invalidated { 1i64 } else { 0i64 }).into(),
                    now.into(),
                ],
            )?;
        }
        Ok((count, legacy_invalidated))
    }

    fn session_revoke_all(&self, req: SessionRevokeAllReq) -> Result<Response> {
        let (revoked, legacy_invalidated) = self.revoke_all_sessions_internal(&req)?;
        if let Some(actor) = explicit_admin_actor(req.actor.as_deref()) {
            let invalidated_legacy = !is_selective_revoke(&req) || req.invalidate_legacy;
            let detail =
                admin_event_detail_session_revoke_all(revoked, invalidated_legacy, &actor);
            self.record_admin_event("session_revoke_all", &actor, &detail, now_secs() as i64);
        }
        json(
            &SessionRevokeAllResp {
                revoked,
                legacy_invalidated,
            },
            200,
        )
    }

    fn session_info(&self, req: SessionRevokeReq) -> Result<Response> {
        let now = now_secs();
        let db = self.ensure_session_tables(now as i64)?;
        #[derive(serde::Deserialize)]
        struct SRow {
            sid: String,
            auth_method: String,
            identity_key: String,
            binding_id: String,
            assurance_level: String,
            strict_age_ok: i64,
            created_at: i64,
            expires_at: i64,
            revoked_at: Option<i64>,
        }
        let rows: Vec<SRow> = db
            .exec(
                "SELECT sid, auth_method, identity_key, binding_id, assurance_level, strict_age_ok, \
                 created_at, expires_at, revoked_at FROM sessions WHERE sid = ?1",
                vec![req.sid.into()],
            )?
            .to_array()?;
        let Some(row) = rows.into_iter().next() else {
            return Response::error("session not found", 404);
        };
        let active = row.revoked_at.is_none() && (row.expires_at.max(0) as u64) > now;
        json(
            &SessionInfoResp {
                sid: row.sid,
                auth_method: row.auth_method,
                identity_key: row.identity_key,
                binding_id: row.binding_id,
                assurance_level: assurance_from_str(&row.assurance_level),
                strict_age_ok: row.strict_age_ok != 0,
                created_at: row.created_at.max(0) as u64,
                expires_at: row.expires_at.max(0) as u64,
                active,
            },
            200,
        )
    }

    async fn prefs_update(&self, req: PrefsUpdateReq) -> Result<Response> {
        for pref in &req.enabled_switchers {
            if let Err(e) = pref.validate() {
                return Response::error(format!("invalid switcher ref: {e}"), 400);
            }
        }
        let now = now_secs();
        let db = self.ensure_session_tables(now as i64)?;
        let current = self.read_safety_state(&db)?;
        let next = match apply_prefs_update(
            &current,
            req.enabled_switchers,
            req.expected_pref_version,
        ) {
            PrefsUpdateOutcome::Updated(n) => n,
            PrefsUpdateOutcome::VersionConflict { current } => {
                return json(
                    &DoPrefsConflictResp {
                        error: "Preferences were updated in another tab; refreshed to latest state."
                            .to_string(),
                        pref_version: current.pref_version,
                        enabled_switchers: current.enabled_switchers,
                    },
                    409,
                );
            }
        };
        let sw_json = serde_json::to_string(&next.enabled_switchers)
            .map_err(|e| worker::Error::RustError(e.to_string()))?;
        db.exec(
            "INSERT INTO user_safety_state (id, enabled_switchers_json, safe_mode, pref_version) \
             VALUES (1, ?1, 0, ?2) \
             ON CONFLICT(id) DO UPDATE SET \
                enabled_switchers_json = excluded.enabled_switchers_json, \
                safe_mode = 0, \
                pref_version = excluded.pref_version",
            vec![sw_json.into(), (next.pref_version as i64).into()],
        )?;
        let banned = self.get_or("banned", false).await?;
        let suspended = self.get_or("suspended", false).await?;
        let safety = self.read_safety_state(&db)?;
        let ctx = compute_session_context(banned, suspended, None, None, &safety, now);
        json(&ctx, 200)
    }

    fn terms_accept(&self, req: TermsAcceptReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_session_tables(now)?;
        let Ok(accepted_at) = req.accepted_at.map(i64::try_from).transpose() else {
            return Response::error("invalid terms acceptance time", 400);
        };
        let updated = db.exec(
            TERMS_ACCEPT_SQL,
            vec![
                i64::from(req.terms_version).into(),
                req.terms_digest.into(),
                accepted_at.into(),
                i64::from(req.self_attestation == Some(true)).into(),
            ],
        )?;
        if updated.rows_written() > 0
            && req.self_attestation == Some(true)
            && let Some(sid) = req.sid.as_deref()
        {
            // Self-attestation upgrades `none` -> `self_attestation` ONLY (NEVER `verified_18`!).
            db.exec(
                "UPDATE sessions SET assurance_level = 'self_attestation' \
                 WHERE sid = ?1 AND assurance_level = 'none'",
                vec![sid.into()],
            )?;
        }
        Response::ok("")
    }

    /// Record standalone 18+ self-attestation without modifying Terms acceptance state.
    fn age_confirm(&self, req: AgeConfirmReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_session_tables(now)?;
        let _ = self.read_safety_state(&db)?;
        db.exec(
            "INSERT INTO user_safety_state (id, self_attested_18) \
             VALUES (1, 1) \
             ON CONFLICT(id) DO UPDATE SET self_attested_18 = 1",
            None,
        )?;
        if let Some(sid) = req.sid.as_deref() {
            // Self-attestation upgrades `none` -> `self_attestation` ONLY (NEVER `verified_18`!).
            db.exec(
                "UPDATE sessions SET assurance_level = 'self_attestation' \
                 WHERE sid = ?1 AND assurance_level = 'none'",
                vec![sid.into()],
            )?;
        }
        Response::ok("")
    }

    /// Separate preview transform rate budget — NEVER touches clear-view `balance`,
    /// `seen:{day}`, `free_usage`, `charge_holds`, `win_views`, or `total_views` (M1)!
    /// Enforces `policy.login_required` for guests (Cycle 2 A-3).
    async fn preview_budget(&self, req: PreviewBudgetReq, login_required: bool) -> Result<Response> {
        if req.guest && login_required {
            return Response::error("Login required", 401);
        }
        if !req.guest && self.get_or("banned", false).await? {
            return Response::error("banned", 403);
        }
        let now = now_secs() as i64;
        let db = self.ensure_session_tables(now)?;
        let window_start = now / PREVIEW_BUDGET_WINDOW_SECS;
        let retry_after = ((window_start + 1) * PREVIEW_BUDGET_WINDOW_SECS - now).max(1) as u64;
        let item_key = if req.key.trim().is_empty() {
            format!("preview:anon:{now}")
        } else {
            req.key
        };

        #[derive(serde::Deserialize)]
        struct Stats {
            item_hits: i64,
            unique_cnt: i64,
            total_hits: i64,
        }
        let stats: Stats = db
            .exec(
                "SELECT \
                    COALESCE((SELECT hits FROM preview_budget WHERE window_start = ?1 AND item_key = ?2), 0) AS item_hits, \
                    COUNT(*) AS unique_cnt, \
                    COALESCE(SUM(hits), 0) AS total_hits \
                 FROM preview_budget WHERE window_start = ?1",
                vec![window_start.into(), item_key.clone().into()],
            )?
            .one()?;

        let item_hits = stats.item_hits.max(0) as u32;
        let unique_count = stats.unique_cnt.max(0) as u32;
        let total_hits = stats.total_hits.max(0) as u32;
        let limit = if req.guest {
            PREVIEW_BUDGET_MAX_PER_WINDOW / 2
        } else {
            PREVIEW_BUDGET_MAX_PER_WINDOW
        };
        let (allowed, remaining) = decide_preview_budget(
            item_hits,
            unique_count,
            total_hits,
            limit,
            PREVIEW_ITEM_MAX_HITS_PER_WINDOW,
        );
        if !allowed {
            return json(
                &PreviewBudgetResp {
                    allowed: false,
                    remaining: 0,
                    retry_after_secs: retry_after,
                },
                429,
            );
        }
        if !req.head {
            db.exec(
                "INSERT INTO preview_budget (window_start, item_key, hits) VALUES (?1, ?2, 1) \
                 ON CONFLICT(window_start, item_key) DO UPDATE SET hits = hits + 1",
                vec![window_start.into(), item_key.into()],
            )?;
        }
        json(
            &PreviewBudgetResp {
                allowed: true,
                remaining,
                retry_after_secs: retry_after,
            },
            200,
        )
    }

    // -----------------------------------------------------------------------
    // Strongly-consistent auth handoff & cross-device transfer (DO SQLite)
    // -----------------------------------------------------------------------

    fn ensure_handoff_tables(&self, now: i64) -> Result<worker::SqlStorage> {
        let db = self.state.storage().sql();
        if !self.handoff_schema_ready.get() {
            db.exec(
                "CREATE TABLE IF NOT EXISTS handoff_sessions_v2 (\
                    session_id TEXT PRIMARY KEY,\
                    poll_secret_hash TEXT NOT NULL,\
                    verify_code TEXT NOT NULL,\
                    approve_nonce TEXT NOT NULL,\
                    status TEXT NOT NULL,\
                    principal TEXT,\
                    created_at INTEGER NOT NULL,\
                    expires_at INTEGER NOT NULL\
                )",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_handoff_exp ON handoff_sessions_v2(expires_at)",
                None,
            )?;
            db.exec(
                "CREATE TABLE IF NOT EXISTS transfer_codes (\
                    id INTEGER PRIMARY KEY AUTOINCREMENT,\
                    owner_id TEXT NOT NULL DEFAULT '',\
                    principal TEXT NOT NULL,\
                    code_hash TEXT NOT NULL UNIQUE,\
                    token_hash TEXT NOT NULL UNIQUE,\
                    expires_at INTEGER NOT NULL\
                )",
                None,
            )?;
            #[derive(serde::Deserialize)]
            struct TransferCol {
                name: String,
            }
            let tcols: Vec<TransferCol> = db
                .exec("PRAGMA table_info(transfer_codes)", None)?
                .to_array()?;
            if !tcols.iter().any(|c| c.name == "owner_id") {
                db.exec(
                    "ALTER TABLE transfer_codes ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''",
                    None,
                )?;
            }
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_transfer_exp ON transfer_codes(expires_at)",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_transfer_principal ON transfer_codes(principal)",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_transfer_owner ON transfer_codes(owner_id)",
                None,
            )?;
            db.exec(
                "CREATE TABLE IF NOT EXISTS auth_rate_limits (\
                    bucket TEXT PRIMARY KEY,\
                    count INTEGER NOT NULL,\
                    window_end INTEGER NOT NULL\
                )",
                None,
            )?;
            db.exec(
                "CREATE INDEX IF NOT EXISTS idx_rl_exp ON auth_rate_limits(window_end)",
                None,
            )?;
            self.handoff_schema_ready.set(true);
        }
        // Throttle expired-row sweeps to once per 60s so 2s polls avoid write amplification.
        if now.saturating_sub(self.handoff_last_purge.get()) >= 60 {
            db.exec(
                "DELETE FROM handoff_sessions_v2 WHERE expires_at <= ?",
                vec![now.into()],
            )?;
            db.exec(
                "DELETE FROM transfer_codes WHERE expires_at <= ?",
                vec![now.into()],
            )?;
            db.exec(
                "DELETE FROM auth_rate_limits WHERE window_end <= ?",
                vec![now.into()],
            )?;
            self.handoff_last_purge.set(now);
        }
        Ok(db)
    }

    fn rate_limit_hit(
        db: &worker::SqlStorage,
        bucket: &str,
        now: i64,
        window_secs: i64,
        max_hits: i64,
    ) -> Result<bool> {
        #[derive(serde::Deserialize)]
        struct Row {
            count: i64,
        }
        let existing: Vec<Row> = db
            .exec(
                "SELECT count FROM auth_rate_limits WHERE bucket = ?1 AND window_end > ?2",
                vec![bucket.into(), now.into()],
            )?
            .to_array()?;
        let cur = existing.first().map(|r| r.count).unwrap_or(0);
        if cur >= max_hits {
            return Ok(false);
        }
        if existing.is_empty() {
            db.exec(
                "INSERT OR REPLACE INTO auth_rate_limits (bucket, count, window_end) VALUES (?1, 1, ?2)",
                vec![bucket.into(), (now + window_secs).into()],
            )?;
        } else {
            db.exec(
                "UPDATE auth_rate_limits SET count = count + 1 WHERE bucket = ?1",
                vec![bucket.into()],
            )?;
        }
        Ok(true)
    }

    fn rate_limit_blocked(
        db: &worker::SqlStorage,
        bucket: &str,
        now: i64,
        max_hits: i64,
    ) -> Result<bool> {
        #[derive(serde::Deserialize)]
        struct Row {
            count: i64,
        }
        let existing: Vec<Row> = db
            .exec(
                "SELECT count FROM auth_rate_limits WHERE bucket = ?1 AND window_end > ?2",
                vec![bucket.into(), now.into()],
            )?
            .to_array()?;
        Ok(existing.first().is_some_and(|r| r.count >= max_hits))
    }

    fn handoff_start(&self, req: crate::handoff::DoHandoffStartReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_handoff_tables(now)?;
        let bucket = format!("hs:{}", req.ip_key);
        if !Self::rate_limit_hit(&db, &bucket, now, 600, 30)? {
            return Response::error("too many sign-in attempts — wait a few minutes", 429);
        }
        db.exec(
            "INSERT INTO handoff_sessions_v2 \
             (session_id, poll_secret_hash, verify_code, approve_nonce, status, principal, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, 'pending', NULL, ?5, ?6)",
            vec![
                req.session_id.into(),
                req.poll_secret_hash.into(),
                req.verify_code.into(),
                req.approve_nonce.into(),
                now.into(),
                (req.expires_at as i64).into(),
            ],
        )?;
        Response::ok("")
    }

    fn handoff_info(&self, req: crate::handoff::DoHandoffInfoReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_handoff_tables(now)?;
        if let Some(ip_key) = req.ip_key.as_deref() {
            let bucket = format!("hi:{ip_key}");
            if !Self::rate_limit_hit(&db, &bucket, now, 600, 120)? {
                return Response::error("too many requests — wait a few minutes", 429);
            }
        }
        #[derive(serde::Deserialize)]
        struct Row {
            status: String,
            verify_code: String,
            approve_nonce: String,
            expires_at: i64,
        }
        let rows: Vec<Row> = db
            .exec(
                "SELECT status, verify_code, approve_nonce, expires_at \
                 FROM handoff_sessions_v2 WHERE session_id = ?1 AND expires_at > ?2",
                vec![req.session_id.into(), now.into()],
            )?
            .to_array()?;
        let Some(row) = rows.into_iter().next() else {
            return Response::error("sign-in session expired or not found", 410);
        };
        json(
            &crate::handoff::DoHandoffInfoResp {
                status: row.status,
                verify_code: row.verify_code,
                approve_nonce: row.approve_nonce,
                expires_at: row.expires_at.max(0) as u64,
            },
            200,
        )
    }

    fn handoff_approve(&self, req: crate::handoff::DoHandoffApproveReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_handoff_tables(now)?;
        #[derive(serde::Deserialize)]
        struct Row {
            status: String,
            approve_nonce: String,
        }
        let rows: Vec<Row> = db
            .exec(
                "SELECT status, approve_nonce FROM handoff_sessions_v2 \
                 WHERE session_id = ?1 AND expires_at > ?2",
                vec![req.session_id.clone().into(), now.into()],
            )?
            .to_array()?;
        let Some(row) = rows.into_iter().next() else {
            return Response::error("sign-in session expired or not found", 410);
        };
        if row.status != "pending" {
            return Response::error("sign-in session already approved", 409);
        }
        if !crate::handoff::ct_eq(row.approve_nonce.as_bytes(), req.approve_nonce.as_bytes()) {
            return Response::error("nonce mismatch", 401);
        }
        db.exec(
            "UPDATE handoff_sessions_v2 SET status = 'approved', principal = ?1 \
             WHERE session_id = ?2 AND status = 'pending'",
            vec![req.principal.into(), req.session_id.into()],
        )?;
        Response::ok("")
    }

    fn handoff_poll(&self, req: crate::handoff::DoHandoffPollReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_handoff_tables(now)?;
        let bucket = format!("hp:{}", req.ip_key);
        if !Self::rate_limit_hit(&db, &bucket, now, 600, 450)? {
            return Response::error("too many poll requests", 429);
        }
        #[derive(serde::Deserialize)]
        struct Row {
            poll_secret_hash: String,
            status: String,
            principal: Option<String>,
        }
        let rows: Vec<Row> = db
            .exec(
                "SELECT poll_secret_hash, status, principal FROM handoff_sessions_v2 \
                 WHERE session_id = ?1 AND expires_at > ?2",
                vec![req.session_id.into(), now.into()],
            )?
            .to_array()?;
        let Some(row) = rows.into_iter().next() else {
            return Response::error("sign-in session expired", 410);
        };
        if !crate::handoff::ct_eq(
            row.poll_secret_hash.as_bytes(),
            req.poll_secret_hash.as_bytes(),
        ) {
            return Response::error("invalid poll secret", 401);
        }
        if row.status == "approved"
            && let Some(principal) = row.principal
        {
            return json(
                &crate::handoff::DoHandoffPollResp {
                    status: "approved".to_string(),
                    principal: Some(principal),
                },
                200,
            );
        }
        json(
            &crate::handoff::DoHandoffPollResp {
                status: "pending".to_string(),
                principal: None,
            },
            200,
        )
    }

    fn handoff_consume(&self, req: crate::handoff::DoHandoffPollReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_handoff_tables(now)?;
        #[derive(serde::Deserialize)]
        struct Row {
            poll_secret_hash: String,
            status: String,
            principal: Option<String>,
        }
        let rows: Vec<Row> = db
            .exec(
                "SELECT poll_secret_hash, status, principal FROM handoff_sessions_v2 \
                 WHERE session_id = ?1 AND expires_at > ?2",
                vec![req.session_id.clone().into(), now.into()],
            )?
            .to_array()?;
        let Some(row) = rows.into_iter().next() else {
            return Response::error("sign-in session expired", 410);
        };
        if !crate::handoff::ct_eq(
            row.poll_secret_hash.as_bytes(),
            req.poll_secret_hash.as_bytes(),
        ) {
            return Response::error("invalid poll secret", 401);
        }
        if row.status != "approved" || row.principal.is_none() {
            return Response::error("sign-in session not ready", 409);
        }
        db.exec(
            "DELETE FROM handoff_sessions_v2 WHERE session_id = ?1",
            vec![req.session_id.into()],
        )?;
        json(
            &crate::handoff::DoHandoffPollResp {
                status: "approved".to_string(),
                principal: row.principal,
            },
            200,
        )
    }

    fn transfer_create(&self, req: crate::handoff::DoTransferCreateReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_handoff_tables(now)?;
        let owner = req
            .owner_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&req.principal)
            .to_string();
        let bucket = format!("tc:{owner}");
        if !Self::rate_limit_hit(&db, &bucket, now, 600, 15)? {
            return Response::error("too many codes generated — wait a few minutes", 429);
        }
        // Keep at most one active code per user across ALL sessions so regenerating
        // from any browser immediately revokes the old one (Cycle 2 B-4).
        db.exec(
            "DELETE FROM transfer_codes WHERE owner_id = ?1 OR principal = ?2",
            vec![owner.clone().into(), req.principal.clone().into()],
        )?;
        db.exec(
            "INSERT INTO transfer_codes (owner_id, principal, code_hash, token_hash, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            vec![
                owner.into(),
                req.principal.into(),
                req.code_hash.into(),
                req.token_hash.into(),
                (req.expires_at as i64).into(),
            ],
        )?;
        Response::ok("")
    }

    fn transfer_claim(&self, req: crate::handoff::DoTransferClaimReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_handoff_tables(now)?;
        let bucket = format!("tf:{}", req.ip_key);
        if Self::rate_limit_blocked(&db, &bucket, now, 10)? {
            return Response::error("too many failed code attempts — wait 10 minutes", 429);
        }
        #[derive(serde::Deserialize)]
        struct Row {
            id: i64,
            principal: String,
        }
        let rows: Vec<Row> = if let Some(code_hash) = req.code_hash {
            db.exec(
                "SELECT id, principal FROM transfer_codes WHERE code_hash = ?1 AND expires_at > ?2",
                vec![code_hash.into(), now.into()],
            )?
            .to_array()?
        } else if let Some(token_hash) = req.token_hash {
            db.exec(
                "SELECT id, principal FROM transfer_codes WHERE token_hash = ?1 AND expires_at > ?2",
                vec![token_hash.into(), now.into()],
            )?
            .to_array()?
        } else {
            return Response::error("missing code or token", 400);
        };

        let Some(row) = rows.into_iter().next() else {
            let _ = Self::rate_limit_hit(&db, &bucket, now, 600, 100);
            return Response::error("invalid or expired code", 401);
        };
        // Atomically consume both the short code and QR token together.
        db.exec(
            "DELETE FROM transfer_codes WHERE id = ?1",
            vec![row.id.into()],
        )?;
        json(
            &crate::handoff::DoTransferClaimResp {
                principal: row.principal,
            },
            200,
        )
    }

    fn transfer_revoke(&self, req: crate::handoff::DoTransferRevokeReq) -> Result<Response> {
        let now = now_secs() as i64;
        let db = self.ensure_handoff_tables(now)?;
        let owner = req
            .owner_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&req.principal);
        db.exec(
            "DELETE FROM transfer_codes WHERE owner_id = ?1 OR principal = ?2",
            vec![owner.into(), req.principal.into()],
        )?;
        Response::ok("")
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_750_000_000;

    fn map(entries: &[(&str, u64)]) -> HashMap<String, u64> {
        entries.iter().map(|&(k, v)| (k.to_string(), v)).collect()
    }

    #[test]
    fn dedupe_hits_today_and_yesterday_within_window() {
        let today = map(&[("/images/a.webp", NOW - 10)]);
        let yesterday = map(&[("/images/b.webp", NOW - config::DEDUPE_WINDOW_SECS + 1)]);
        let empty = HashMap::new();
        assert!(is_recent_view("/images/a.webp", NOW, [&today, &empty]));
        assert!(is_recent_view("/images/b.webp", NOW, [&empty, &yesterday]));
    }

    #[test]
    fn dedupe_misses_unknown_path_and_expired_entry() {
        let yesterday = map(&[("/images/old.webp", NOW - config::DEDUPE_WINDOW_SECS)]);
        let empty = HashMap::new();
        assert!(!is_recent_view(
            "/images/new.webp",
            NOW,
            [&empty, &yesterday]
        ));
        // first_seen exactly at the cutoff is no longer free
        assert!(!is_recent_view(
            "/images/old.webp",
            NOW,
            [&empty, &yesterday]
        ));
    }

    #[test]
    fn view_costs_match_config() {
        assert_eq!(view_cost(ChargeKind::Image), config::COST_IMAGE_VIEW);
        assert_eq!(view_cost(ChargeKind::Video), config::COST_VIDEO_VIEW);
        assert_eq!(view_cost(ChargeKind::Search), config::COST_SEARCH);
        assert_eq!(
            view_cost(ChargeKind::EmbedSearch),
            config::COST_EMBED_SEARCH
        );
    }

    fn basic() -> &'static config::Plan {
        config::plan("basic").expect("basic plan")
    }
    fn pro() -> &'static config::Plan {
        config::plan("pro").expect("pro plan")
    }

    #[test]
    fn prorated_refund_matches_examples() {
        let day = 86_400u64;
        let basic_price = basic().price_points; // 20_000 over 30d
        let pro_price = pro().price_points; // 50_000 over 30d
        let period = basic().period_secs; // 30d (same for both)

        // Used 15 of 30 days of basic → 10_000 unused refund (the "off" on an upgrade).
        assert_eq!(prorated_refund(basic_price, period, 15 * day), 10_000);
        // Used 15 of 30 days of pro → 25_000 back on unsubscribe.
        assert_eq!(prorated_refund(pro_price, period, 15 * day), 25_000);
        // Boundaries: brand-new period refunds ~full; fully-spent refunds 0.
        assert_eq!(prorated_refund(pro_price, period, period), pro_price);
        assert_eq!(prorated_refund(pro_price, period, 0), 0);
        // Over-long remaining is clamped to the period (never over-refunds).
        assert_eq!(
            prorated_refund(pro_price, period, period + 999 * day),
            pro_price
        );
        // Degenerate period never divides by zero.
        assert_eq!(prorated_refund(pro_price, 0, day), 0);
    }

    #[test]
    fn should_roll_unset_or_elapsed() {
        assert!(should_roll(None, NOW));
        assert!(should_roll(Some(NOW), NOW + config::WINDOW_SECS));
        assert!(should_roll(Some(NOW), NOW + config::WINDOW_SECS + 1));
        assert!(!should_roll(Some(NOW), NOW));
        assert!(!should_roll(Some(NOW), NOW + config::WINDOW_SECS - 1));
    }

    #[test]
    fn pro_media_views_are_free_unlimited() {
        let c = view_cost(ChargeKind::Image);
        assert_eq!(
            decide_charge(Some(pro()), true, ChargeKind::Image, 0, 0, 0, c, false),
            ChargeSource::FreeUnlimited
        );
        // still free with a huge accumulated count and zero balance (even with paid media toggle OFF)
        assert_eq!(
            decide_charge(
                Some(pro()),
                true,
                ChargeKind::Video,
                1_000_000,
                0,
                0,
                c,
                false
            ),
            ChargeSource::FreeUnlimited
        );
    }

    #[test]
    fn basic_media_within_window_consumes_quota() {
        let c = view_cost(ChargeKind::Image);
        assert_eq!(
            decide_charge(Some(basic()), true, ChargeKind::Image, 0, 0, 0, c, false),
            ChargeSource::Window
        );
        // exactly at the limit boundary (limit - cost) still fits even with paid media toggle OFF
        let limit = basic().views_per_window.unwrap();
        assert_eq!(
            decide_charge(
                Some(basic()),
                true,
                ChargeKind::Image,
                limit - c,
                0,
                0,
                c,
                false
            ),
            ChargeSource::Window
        );
    }

    #[test]
    fn basic_media_exhausted_falls_back_to_balance_then_refuses() {
        let c = view_cost(ChargeKind::Video);
        let limit = basic().views_per_window.unwrap();
        // window full + paid media toggle OFF: refuse even with ample balance
        assert_eq!(
            decide_charge(
                Some(basic()),
                true,
                ChargeKind::Video,
                limit,
                0,
                100,
                c,
                false
            ),
            ChargeSource::Refuse
        );
        // window full + paid media toggle ON: fall back to PAYG when the balance covers it
        assert_eq!(
            decide_charge(
                Some(basic()),
                true,
                ChargeKind::Video,
                limit,
                0,
                100,
                c,
                true
            ),
            ChargeSource::Balance
        );
        // window full AND broke: refuse even when toggle ON
        assert_eq!(
            decide_charge(
                Some(basic()),
                true,
                ChargeKind::Video,
                limit,
                0,
                c - 1,
                c,
                true
            ),
            ChargeSource::Refuse
        );
    }

    #[test]
    fn search_uses_window_then_payg() {
        let c = view_cost(ChargeKind::Search);
        let limit = basic().searches_per_window;
        assert_eq!(
            decide_charge(Some(basic()), true, ChargeKind::Search, 0, 0, 0, c, false),
            ChargeSource::Window
        );
        assert_eq!(
            decide_charge(
                Some(basic()),
                true,
                ChargeKind::Search,
                0,
                limit - 1,
                0,
                c,
                false
            ),
            ChargeSource::Window
        );
        // window searches exhausted: PAYG if funded, else refuse
        assert_eq!(
            decide_charge(
                Some(basic()),
                true,
                ChargeKind::Search,
                0,
                limit,
                c,
                c,
                false
            ),
            ChargeSource::Balance
        );
        assert_eq!(
            decide_charge(
                Some(basic()),
                true,
                ChargeKind::Search,
                0,
                limit,
                c - 1,
                c,
                false
            ),
            ChargeSource::Refuse
        );
    }

    #[test]
    fn embed_search_is_view_class_not_search_quota() {
        let c = view_cost(ChargeKind::EmbedSearch);
        assert_eq!(c, config::COST_EMBED_SEARCH);
        // cheaper than the inference search
        assert!(c < view_cost(ChargeKind::Search));
        // pro's unlimited views cover it for free (does not touch search quota)
        assert_eq!(
            decide_charge(
                Some(pro()),
                true,
                ChargeKind::EmbedSearch,
                0,
                pro().searches_per_window,
                0,
                c,
                false
            ),
            ChargeSource::FreeUnlimited
        );
        // basic draws it from the VIEW window (win_views), regardless of search usage
        let vlimit = basic().views_per_window.unwrap();
        assert_eq!(
            decide_charge(
                Some(basic()),
                true,
                ChargeKind::EmbedSearch,
                vlimit - c,
                basic().searches_per_window,
                0,
                c,
                false
            ),
            ChargeSource::Window
        );
        // view window exhausted → PAYG, even though search slots remain
        assert_eq!(
            decide_charge(
                Some(basic()),
                true,
                ChargeKind::EmbedSearch,
                vlimit,
                0,
                c,
                c,
                false
            ),
            ChargeSource::Balance
        );
    }

    #[test]
    fn no_plan_is_payg_for_all_kinds() {
        for kind in [
            ChargeKind::Image,
            ChargeKind::Video,
            ChargeKind::Search,
            ChargeKind::EmbedSearch,
        ] {
            let c = view_cost(kind);
            assert_eq!(
                decide_charge(None, false, kind, 0, 0, c, c, true),
                ChargeSource::Balance
            );
            assert_eq!(
                decide_charge(None, false, kind, 0, 0, c - 1, c, true),
                ChargeSource::Refuse
            );
        }
        // an inactive plan behaves like no plan (when paid media opt-in is enabled)
        assert_eq!(
            decide_charge(Some(basic()), false, ChargeKind::Image, 0, 0, 1, 1, true),
            ChargeSource::Balance
        );
    }

    #[test]
    fn paid_media_toggle_gates_payg_image_and_video_loads() {
        // OFF (default): images & videos MUST NOT deduct from balance after quota runs out
        for kind in [ChargeKind::Image, ChargeKind::Video] {
            let c = view_cost(kind);
            assert_eq!(
                decide_charge(None, false, kind, 0, 0, 10_000, c, false),
                ChargeSource::Refuse
            );
            assert_eq!(
                decide_charge(Some(basic()), false, kind, 0, 0, 10_000, c, false),
                ChargeSource::Refuse
            );
            // ON: images & videos spend credits from balance when sufficient
            assert_eq!(
                decide_charge(None, false, kind, 0, 0, 10_000, c, true),
                ChargeSource::Balance
            );
        }
        // Explicit searches still draw from balance when funded regardless of media toggle
        for kind in [ChargeKind::Search, ChargeKind::Description] {
            let c = view_cost(kind);
            assert_eq!(
                decide_charge(None, false, kind, 0, 0, 10_000, c, false),
                ChargeSource::Balance
            );
        }
    }

    #[test]
    fn remaining_reflects_plan_and_usage() {
        // no active plan → None
        assert_eq!(views_remaining(None, false, 0), None);
        assert_eq!(searches_remaining(None, false, 0), None);
        // pro views unlimited → None; searches still counted
        assert_eq!(views_remaining(Some(pro()), true, 5), None);
        assert_eq!(
            searches_remaining(Some(pro()), true, 3),
            Some(pro().searches_per_window - 3)
        );
        // basic clamps at zero, never negative
        let vlimit = basic().views_per_window.unwrap();
        assert_eq!(
            views_remaining(Some(basic()), true, 100),
            Some(vlimit - 100)
        );
        assert_eq!(views_remaining(Some(basic()), true, vlimit + 50), Some(0));
        assert_eq!(
            searches_remaining(Some(basic()), true, basic().searches_per_window + 5),
            Some(0)
        );
    }

    #[test]
    fn window_reset_zero_unless_active_and_open() {
        assert_eq!(window_reset(false, Some(NOW), NOW), 0);
        assert_eq!(window_reset(true, None, NOW), 0);
        assert_eq!(
            window_reset(true, Some(NOW), NOW),
            NOW + config::WINDOW_SECS
        );
        // elapsed window is no longer open
        assert_eq!(window_reset(true, Some(NOW), NOW + config::WINDOW_SECS), 0);
    }

    #[test]
    fn refund_window_counters_restores_matching_window_and_clamps() {
        // Matching window: search-class kinds decrement win_search by 1.
        assert_eq!(
            refund_window_counters("description", 100, Some(NOW), NOW as i64, 50, 3),
            Some((50, 2))
        );
        assert_eq!(
            refund_window_counters("upload", 100, Some(NOW), NOW as i64, 50, 0),
            Some((50, 0))
        );
        // Matching window: view-class kinds decrement win_views by cost, clamped >= 0.
        assert_eq!(
            refund_window_counters("similar", 10, Some(NOW), NOW as i64, 25, 2),
            Some((15, 2))
        );
        assert_eq!(
            refund_window_counters("similar", 10, Some(NOW), NOW as i64, 5, 2),
            Some((0, 2))
        );
        // Different or missing current window: no-op.
        assert_eq!(
            refund_window_counters("description", 100, Some(NOW + 1), NOW as i64, 50, 3),
            None
        );
        assert_eq!(
            refund_window_counters("description", 100, None, NOW as i64, 50, 3),
            None
        );
    }

    #[tokio::test]
    async fn commit_retries_recognize_participant_leases_and_exclude_refunded_holds() {
        use sqlx::{Connection, SqliteConnection};
        let mut db = SqliteConnection::connect(":memory:").await.unwrap();
        sqlx::raw_sql(
            "CREATE TABLE charge_holds (hold_id TEXT PRIMARY KEY, is_guest INTEGER, created_at INTEGER);
             CREATE TABLE hold_leases (lease_id TEXT PRIMARY KEY, hold_id TEXT, is_guest INTEGER, created_at INTEGER);
             INSERT INTO charge_holds VALUES ('paid',0,950), ('guest',1,950), ('refunding',1,400), ('legacy',0,900);
             INSERT INTO hold_leases VALUES ('paid','paid',0,950), ('sibling','paid',0,960), ('guest','guest',1,950);",
        )
        .execute(&mut db)
        .await
        .unwrap();
        for (parent, guest) in [("paid", false), ("guest", true)] {
            let delete = || sqlx::query(DELETE_CHARGE_HOLD_SQL).bind(parent).bind(guest);
            assert_eq!(delete().execute(&mut db).await.unwrap().rows_affected(), 1);
            assert_eq!(delete().execute(&mut db).await.unwrap().rows_affected(), 0);
        }
        let resolve = |lease: &'static str, guest: bool| {
            sqlx::query_scalar::<_, String>(RESOLVE_HOLD_LEASE_SQL)
                .bind(lease)
                .bind(guest)
                .bind(1000 - HOLD_TTL_SECS)
        };
        for (lease, guest, expected) in [
            ("paid", false, Some("paid")),
            ("sibling", false, Some("paid")),
            ("guest", true, Some("guest")),
            ("guest", false, None),
            ("legacy", false, Some("legacy")),
            ("refunding", true, None),
            ("missing", false, None),
        ] {
            let parent = resolve(lease, guest).fetch_optional(&mut db).await.unwrap();
            assert_eq!(parent.as_deref(), expected, "{lease}");
        }
        sqlx::query("DELETE FROM charge_holds")
            .execute(&mut db)
            .await
            .unwrap();
        let oldest_receipt: Option<i64> = sqlx::query_scalar(NEXT_HOLD_SWEEP_SQL)
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_eq!(oldest_receipt, Some(950));
    }

    #[tokio::test]
    async fn stale_login_hydration_preserves_the_newer_terms_acceptance() {
        use sqlx::{Connection, SqliteConnection};
        let mut db = SqliteConnection::connect(":memory:").await.unwrap();
        sqlx::query(
            "CREATE TABLE user_safety_state (id INTEGER PRIMARY KEY, terms_version INTEGER,
             terms_digest TEXT, terms_accepted_at INTEGER, self_attested_18 INTEGER DEFAULT 0)",
        )
        .execute(&mut db)
        .await
        .unwrap();
        let accept = |version: i64, digest: &'static str, at: Option<i64>, attest: bool| {
            sqlx::query(TERMS_ACCEPT_SQL)
                .bind(version)
                .bind(digest)
                .bind(at)
                .bind(attest)
        };
        // Cold-start hydration of legacy terms, followed by explicit acceptance in another session.
        accept(1, "first", None, false)
            .execute(&mut db)
            .await
            .unwrap();
        accept(2, "current", Some(200), true)
            .execute(&mut db)
            .await
            .unwrap();
        for (version, digest, at) in [
            (1, "first", Some(300)),   // older version, later arrival
            (2, "other", Some(300)),   // conflicting digest at the same version
            (2, "current", Some(199)), // earlier acceptance of the same document
            (2, "current", Some(200)), // replay
            (3, "third", Some(199)),   // newer version with regressive time
            (3, "third", None),        // no evidence of when it was accepted
        ] {
            assert_eq!(
                accept(version, digest, at, false)
                    .execute(&mut db)
                    .await
                    .unwrap()
                    .rows_affected(),
                0
            );
        }
        let state = sqlx::query_as::<_, (i64, String, i64, bool)>(
            "SELECT terms_version, terms_digest, terms_accepted_at, self_attested_18 FROM user_safety_state",
        )
        .fetch_one(&mut db)
        .await
        .unwrap();
        assert_eq!(state, (2, "current".into(), 200, true));

        // A newer snapshot of the same document, or a new version accepted in the same second, advances.
        for (version, digest) in [(2, "current"), (3, "third")] {
            assert_eq!(
                accept(version, digest, Some(201), false)
                    .execute(&mut db)
                    .await
                    .unwrap()
                    .rows_affected(),
                1
            );
        }
    }

    #[test]
    fn session_context_enforces_revocation_ban_suspension_and_strict_age() {
        let safety = StoredSafetyState {
            enabled_switchers: vec![PolicyRef::new("r18", 2), PolicyRef::new("blood", 1)],
            pref_version: 3,
            terms_version: Some(2),
            terms_digest: Some("abcd".into()),
            self_attested_18: true,
            revoked_all_before: 0,
        };
        let active_verified = StoredSessionSnapshot {
            assurance_level: AssuranceLevel::Verified18,
            strict_age_ok: true,
            expires_at: NOW + 3600,
            revoked_at: None,
        };

        // Active verified session
        let ctx = compute_session_context(
            false,
            false,
            Some("sid1"),
            Some(&active_verified),
            &safety,
            NOW,
        );
        assert!(ctx.active && !ctx.banned && !ctx.suspended && ctx.sid_valid && ctx.strict_age_ok);
        assert_eq!(ctx.assurance_level, AssuranceLevel::Verified18);
        assert_eq!(
            ctx.enabled_switchers,
            vec![PolicyRef::new("r18", 2), PolicyRef::new("blood", 1)]
        );
        assert_eq!(ctx.pref_version, 3);

        // Revoked session immediately fails sid_valid and clears switchers
        let revoked = StoredSessionSnapshot {
            revoked_at: Some(NOW - 1),
            ..active_verified.clone()
        };
        let ctx_rev =
            compute_session_context(false, false, Some("sid1"), Some(&revoked), &safety, NOW);
        assert!(!ctx_rev.sid_valid);
        assert!(!ctx_rev.strict_age_ok);
        assert!(ctx_rev.enabled_switchers.is_empty());

        // Expired session immediately fails sid_valid
        let expired = StoredSessionSnapshot {
            expires_at: NOW,
            ..active_verified.clone()
        };
        assert!(
            !compute_session_context(false, false, Some("sid1"), Some(&expired), &safety, NOW)
                .sid_valid
        );

        // Banned account forces active=false, sid_valid=false, empty switchers
        let ctx_ban = compute_session_context(
            true,
            false,
            Some("sid1"),
            Some(&active_verified),
            &safety,
            NOW,
        );
        assert!(!ctx_ban.active && ctx_ban.banned && !ctx_ban.sid_valid);
        assert!(ctx_ban.enabled_switchers.is_empty());

        // Suspended account forces active=false, suspended=true, empty switchers
        let ctx_susp = compute_session_context(
            false,
            true,
            Some("sid1"),
            Some(&active_verified),
            &safety,
            NOW,
        );
        assert!(!ctx_susp.active && ctx_susp.suspended && !ctx_susp.sid_valid);
        assert!(ctx_susp.enabled_switchers.is_empty());

        // Self-attestation upgrades `None` -> `SelfAttestation`, NEVER `Verified18` or `strict_age_ok`
        let plain_session = StoredSessionSnapshot {
            assurance_level: AssuranceLevel::None,
            strict_age_ok: true, // even if mistakenly set, invariant enforces false!
            expires_at: NOW + 3600,
            revoked_at: None,
        };
        let ctx_self = compute_session_context(
            false,
            false,
            Some("sid2"),
            Some(&plain_session),
            &safety,
            NOW,
        );
        assert!(ctx_self.sid_valid);
        assert_eq!(ctx_self.assurance_level, AssuranceLevel::SelfAttestation);
        assert!(!ctx_self.strict_age_ok);
    }

    #[test]
    fn preview_budget_dedupes_and_caps_separately_from_clear_balance() {
        // First hit on new item consumes 1 unique slot and 1 total hit.
        assert_eq!(decide_preview_budget(0, 0, 0, 240, 4), (true, 239));
        // Repeat hits on an already-seen item are allowed up to `max_item_hits` (4), even
        // when unique slots are full, then denied on the 5th hit (Cycle 3 H7).
        assert_eq!(decide_preview_budget(1, 240, 240, 240, 4), (true, 0));
        assert_eq!(decide_preview_budget(3, 240, 242, 240, 4), (true, 0));
        assert_eq!(decide_preview_budget(4, 240, 243, 240, 4), (false, 0));
        assert_eq!(decide_preview_budget(4, 1, 4, 240, 4), (false, 0));
        // New unique item rejected once unique cap reached.
        assert_eq!(decide_preview_budget(0, 240, 240, 240, 4), (false, 0));
        // Total hits cap (`max_unique * 2 = 480`) stops repeat amplification across items.
        assert_eq!(decide_preview_budget(1, 200, 480, 240, 4), (false, 0));
    }

    #[test]
    fn selective_revoke_recognizes_legacy_invalidation_without_wiping_v2_sessions() {
        assert!(!is_selective_revoke(&SessionRevokeAllReq::default()));
        assert!(is_selective_revoke(&SessionRevokeAllReq {
            invalidate_legacy: true,
            ..SessionRevokeAllReq::default()
        }));
        assert!(is_selective_revoke(&SessionRevokeAllReq {
            revoke_sid: Some("sid-1".into()),
            ..SessionRevokeAllReq::default()
        }));
    }

    #[test]
    fn cold_load_legacy_safe_mode_wipes_switchers_and_bumps_pref_version() {
        let active_verified = StoredSessionSnapshot {
            assurance_level: AssuranceLevel::Verified18,
            strict_age_ok: true,
            expires_at: NOW + 3600,
            revoked_at: None,
        };

        // Case 1: Legacy safe_mode == true with previously saved switchers MUST wipe switchers
        // to [] AND bump pref_version AND request immediate persistence BEFORE serving SessionContext!
        let legacy_safe_on = RawStoredSafetyRow {
            enabled_switchers: vec![PolicyRef::new("r18", 1), PolicyRef::new("blood", 1)],
            legacy_safe_mode: true,
            pref_version: 4,
            terms_version: Some(1),
            terms_digest: Some("abcd".into()),
            self_attested_18: true,
            revoked_all_before: 0,
        };
        let (migrated, needs_persist) = migrate_legacy_safe_mode_on_load(legacy_safe_on);
        assert!(needs_persist);
        assert!(migrated.enabled_switchers.is_empty());
        assert_eq!(migrated.pref_version, 5);
        assert_eq!(migrated.terms_version, Some(1));

        let ctx = compute_session_context(
            false,
            false,
            Some("sid1"),
            Some(&active_verified),
            &migrated,
            NOW,
        );
        assert!(ctx.enabled_switchers.is_empty());
        assert_eq!(ctx.pref_version, 5);

        // Case 2: Legacy safe_mode == false preserves PolicyRef switchers without bumping pref_version
        let legacy_safe_off = RawStoredSafetyRow {
            enabled_switchers: vec![PolicyRef::new("r18", 2)],
            legacy_safe_mode: false,
            pref_version: 4,
            terms_version: Some(1),
            terms_digest: Some("abcd".into()),
            self_attested_18: true,
            revoked_all_before: 0,
        };
        let (kept, needs_persist2) = migrate_legacy_safe_mode_on_load(legacy_safe_off);
        assert!(!needs_persist2);
        assert_eq!(kept.enabled_switchers, vec![PolicyRef::new("r18", 2)]);
        assert_eq!(kept.pref_version, 4);
    }

    #[test]
    fn prefs_update_enforces_monotonic_pref_version_and_rejects_stale_tab_409() {
        let initial = StoredSafetyState {
            enabled_switchers: vec![PolicyRef::new("r18", 1)],
            pref_version: 3,
            terms_version: Some(1),
            terms_digest: Some("abcd".into()),
            self_attested_18: true,
            revoked_all_before: 0,
        };

        // Tab A submits matching expected_pref_version == 3 -> succeeds and bumps pref_version to 4
        let updated = match apply_prefs_update(&initial, vec![], Some(3)) {
            PrefsUpdateOutcome::Updated(s) => s,
            other => panic!("expected Updated, got {other:?}"),
        };
        assert!(updated.enabled_switchers.is_empty());
        assert_eq!(updated.pref_version, 4);

        // Stale Tab B still thinks pref_version == 3 and tries to re-enable r18 -> VersionConflict (409)!
        match apply_prefs_update(&updated, vec![PolicyRef::new("r18", 1)], Some(3)) {
            PrefsUpdateOutcome::VersionConflict { current } => {
                assert_eq!(current.pref_version, 4);
                assert!(current.enabled_switchers.is_empty());
            }
            other => panic!("expected VersionConflict, got {other:?}"),
        }

        // Future expected_pref_version (99) also rejected with VersionConflict!
        assert!(matches!(
            apply_prefs_update(&updated, vec![PolicyRef::new("r18", 1)], Some(99)),
            PrefsUpdateOutcome::VersionConflict { .. }
        ));

        // Omitting expected_pref_version succeeds and still bumps monotonically (4 -> 5)
        let bumped = match apply_prefs_update(
            &updated,
            vec![PolicyRef::new("r18", 2), PolicyRef::new("r18", 2)],
            None,
        ) {
            PrefsUpdateOutcome::Updated(s) => s,
            other => panic!("expected Updated, got {other:?}"),
        };
        assert_eq!(bumped.pref_version, 5);
        assert_eq!(bumped.enabled_switchers, vec![PolicyRef::new("r18", 2)]);
    }

    #[test]
    fn parse_stored_policy_refs_accepts_v3_and_drops_unversioned_legacy_strings() {
        let raw = r#"[{"id":"r18","grant_generation":2},"blood@1","legacy_unversioned",{"id":"bad","grant_generation":0},"r18@2"]"#;
        let parsed = parse_stored_policy_refs(raw);
        assert_eq!(
            parsed,
            vec![PolicyRef::new("r18", 2), PolicyRef::new("blood", 1)]
        );
    }

    #[test]
    fn standalone_age_confirm_sets_self_attestation_without_requiring_terms() {
        let safety = StoredSafetyState {
            enabled_switchers: Vec::new(),
            pref_version: 1,
            terms_version: None,
            terms_digest: None,
            self_attested_18: true,
            revoked_all_before: 0,
        };
        let plain_session = StoredSessionSnapshot {
            assurance_level: AssuranceLevel::None,
            strict_age_ok: false,
            expires_at: NOW + 3600,
            revoked_at: None,
        };
        let ctx = compute_session_context(
            false,
            false,
            Some("sid-age"),
            Some(&plain_session),
            &safety,
            NOW,
        );
        assert!(ctx.sid_valid);
        assert_eq!(ctx.assurance_level, AssuranceLevel::SelfAttestation);
        assert!(!ctx.strict_age_ok);
        assert_eq!(ctx.terms_version_accepted, None);
        assert_eq!(ctx.terms_digest_accepted, None);
    }

    #[test]
    fn next_utc_day_reset_rolls_at_utc_midnight() {
        assert_eq!(next_utc_day_reset(0), 86_400);
        assert_eq!(next_utc_day_reset(86_399), 86_400);
        assert_eq!(next_utc_day_reset(86_400), 172_800);
        // 2026-01-01T12:30:00Z = 1_767_270_600 -> 2026-01-02T00:00:00Z = 1_767_312_000
        assert_eq!(next_utc_day_reset(1_767_270_600), 1_767_312_000);
    }

    #[test]
    fn merge_credit_accounting_forfeits_free_credits_and_preserves_paid_and_prorated_plans() {
        const PERIOD: u64 = 30 * 86_400;
        const HALF: u64 = 15 * 86_400;

        // 1. Free-only tracked account -> 0 transferable, all 3,000 free forfeited.
        let free_only = compute_merge_credit_breakdown(
            true,
            3_000,
            Some(3_000),
            0,
            3_000,
            0,
            false,
            0,
            None,
            None,
            0,
            0,
        );
        assert_eq!(free_only.total_transferable, 0);
        assert_eq!(free_only.total_free_forfeited, 3_000);

        // 2. Paid deposit (20,000) + untouched free (3,000) -> 20,000 transferred, 3,000 forfeited.
        let paid_untouched = compute_merge_credit_breakdown(
            true,
            23_000,
            Some(3_000),
            0,
            3_000,
            20_000,
            false,
            0,
            None,
            None,
            0,
            0,
        );
        assert_eq!(paid_untouched.paid_balance_transfer, 20_000);
        assert_eq!(paid_untouched.airdrop_balance_transfer, 0);
        assert_eq!(paid_untouched.total_free_forfeited, 3_000);
        assert_eq!(paid_untouched.total_transferable, 20_000);

        // 3. PAYG spending consumes free balance first.
        let (bal_after, free_after, airdrop_after) = spend_free_first(23_000, 3_000, 0, 2_000);
        assert_eq!((bal_after, free_after, airdrop_after), (21_000, 1_000, 0));
        let after_payg = compute_merge_credit_breakdown(
            true,
            bal_after,
            Some(free_after),
            airdrop_after,
            3_000,
            20_000,
            false,
            0,
            None,
            None,
            0,
            0,
        );
        assert_eq!(after_payg.total_transferable, 20_000);
        assert_eq!(after_payg.total_free_forfeited, 1_000);

        // 4. Subscription uses paid funds first so free signup credits cannot be laundered!
        let (sub_bal, sub_free, sub_airdrop, sub_plan_real, sub_plan_airdrop) =
            subscribe_split_funding(23_000, 3_000, 0, 0, 0, 0, 20_000);
        assert_eq!(
            (sub_bal, sub_free, sub_airdrop, sub_plan_real, sub_plan_airdrop),
            (3_000, 3_000, 0, 20_000, 0)
        );
        let sub_half = compute_merge_credit_breakdown(
            true,
            sub_bal,
            Some(sub_free),
            sub_airdrop,
            3_000,
            20_000,
            true,
            20_000,
            Some(sub_plan_real),
            Some(sub_plan_airdrop),
            PERIOD,
            HALF,
        );
        assert_eq!(sub_half.paid_balance_transfer, 0);
        assert_eq!(sub_half.plan_refund_paid, 10_000);
        assert_eq!(sub_half.plan_refund_airdrop, 0);
        assert_eq!(sub_half.total_transferable, 10_000);
        assert_eq!(sub_half.total_free_forfeited, 3_000);

        // 5. Subscription funded with mix of 17,000 paid + 3,000 free -> only paid portion prorates!
        let (mix_bal, mix_free, mix_airdrop, mix_plan_real, mix_plan_airdrop) =
            subscribe_split_funding(20_000, 3_000, 0, 0, 0, 0, 20_000);
        assert_eq!(
            (mix_bal, mix_free, mix_airdrop, mix_plan_real, mix_plan_airdrop),
            (0, 0, 0, 17_000, 0)
        );
        let mix_half = compute_merge_credit_breakdown(
            true,
            mix_bal,
            Some(mix_free),
            mix_airdrop,
            3_000,
            17_000,
            true,
            20_000,
            Some(mix_plan_real),
            Some(mix_plan_airdrop),
            PERIOD,
            HALF,
        );
        assert_eq!(mix_half.plan_refund_total, 10_000);
        assert_eq!(mix_half.plan_refund_paid, 8_500);
        assert_eq!(mix_half.plan_refund_airdrop, 0);
        assert_eq!(mix_half.plan_free_forfeited, 1_500);
        assert_eq!(mix_half.total_transferable, 8_500);

        // 6. Admin-granted plan (`plan_paid = 0`) on free-only account -> 0 transferred!
        let admin_plan = compute_merge_credit_breakdown(
            true,
            3_000,
            Some(3_000),
            0,
            3_000,
            0,
            true,
            0,
            Some(0),
            Some(0),
            PERIOD,
            HALF,
        );
        assert_eq!(admin_plan.total_transferable, 0);

        // 7. Legacy untracked accounts (`tracked_free_balance: None`) with D1 deposit history.
        let legacy_free = compute_merge_credit_breakdown(
            true, 3_000, None, 0, 3_000, 0, false, 0, None, None, 0, 0,
        );
        assert_eq!(legacy_free.total_transferable, 0);
        let legacy_paid_spent = compute_merge_credit_breakdown(
            true, 18_000, None, 0, 3_000, 20_000, false, 0, None, None, 0, 0,
        );
        assert_eq!(legacy_paid_spent.total_transferable, 18_000);
        let legacy_sub = compute_merge_credit_breakdown(
            true, 3_000, None, 0, 3_000, 20_000, true, 20_000, None, None, PERIOD, HALF,
        );
        assert_eq!(legacy_sub.paid_balance_transfer, 0);
        assert_eq!(legacy_sub.plan_refund_paid, 10_000);
        assert_eq!(legacy_sub.plan_refund_airdrop, 0);
        assert_eq!(legacy_sub.total_transferable, 10_000);
        assert_eq!(legacy_sub.total_free_forfeited, 3_000);
    }

    #[test]
    fn airdrop_credit_type_spend_order_adjustments_subscription_and_merge() {
        const PERIOD: u64 = 30 * 86_400;
        const HALF: u64 = 15 * 86_400;

        // 1. 3-way split enforces invariants: free >= 0, airdrop >= 0, free + airdrop <= balance.
        assert_eq!(compute_balance_split(10_000, 3_000, 2_000), (5_000, 2_000, 3_000));
        assert_eq!(compute_balance_split(4_000, 3_000, 5_000), (0, 1_000, 3_000));
        assert_eq!(compute_balance_split(-10, -5, 500), (0, 0, 0));

        // 2. PAYG spend order: free_balance -> airdrop_balance -> paid_balance.
        // Start: paid=5_000, airdrop=2_000, free=3_000 (total=10_000).
        let (b1, f1, a1) = spend_free_first(10_000, 3_000, 2_000, 2_000);
        assert_eq!((b1, f1, a1), (8_000, 1_000, 2_000));
        assert_eq!(compute_balance_split(b1, f1, a1), (5_000, 2_000, 1_000));

        let (b2, f2, a2) = spend_free_first(b1, f1, a1, 2_500);
        assert_eq!((b2, f2, a2), (5_500, 0, 500));
        assert_eq!(compute_balance_split(b2, f2, a2), (5_000, 500, 0));

        let (b3, f3, a3) = spend_free_first(b2, f2, a2, 1_500);
        assert_eq!((b3, f3, a3), (4_000, 0, 0));
        assert_eq!(compute_balance_split(b3, f3, a3), (4_000, 0, 0));

        // 3. Admin credit/deduction adjustments preserve invariants for both Standard and Airdrop.
        // Grant +5,000 airdrop on fresh account (bal=3,000, free=3,000, airdrop=0).
        let (b, f, a) = apply_credit_adjustment(3_000, 3_000, 0, 5_000, CreditType::Airdrop);
        assert_eq!((b, f, a), (8_000, 3_000, 5_000));
        assert_eq!(compute_balance_split(b, f, a), (0, 5_000, 3_000));

        // Grant +2,000 standard paid credit.
        let (b, f, a) = apply_credit_adjustment(b, f, a, 2_000, CreditType::Standard);
        assert_eq!((b, f, a), (10_000, 3_000, 5_000));
        assert_eq!(compute_balance_split(b, f, a), (2_000, 5_000, 3_000));

        // Deduct -3,000 with CreditType::Airdrop -> deducts airdrop first (5,000 -> 2,000).
        let (b_ad, f_ad, a_ad) =
            apply_credit_adjustment(b, f, a, -3_000, CreditType::Airdrop);
        assert_eq!((b_ad, f_ad, a_ad), (7_000, 3_000, 2_000));
        assert_eq!(compute_balance_split(b_ad, f_ad, a_ad), (2_000, 2_000, 3_000));

        // Over-deduct -9,000 with CreditType::Airdrop -> clamps cleanly at >= 0, free+airdrop <= bal.
        let (b_ad2, f_ad2, a_ad2) =
            apply_credit_adjustment(b, f, a, -9_000, CreditType::Airdrop);
        assert_eq!((b_ad2, f_ad2, a_ad2), (1_000, 1_000, 0));
        assert!(f_ad2 >= 0 && a_ad2 >= 0 && f_ad2 + a_ad2 <= b_ad2);

        // Standard deduction -4,000 draws paid (2,000) then excess from airdrop (2,000).
        let (b_st, f_st, a_st) =
            apply_credit_adjustment(b, f, a, -4_000, CreditType::Standard);
        assert_eq!((b_st, f_st, a_st), (6_000, 3_000, 3_000));
        assert_eq!(compute_balance_split(b_st, f_st, a_st), (0, 3_000, 3_000));

        // Extreme negative deduction clamps cleanly to (0, 0, 0).
        assert_eq!(
            apply_credit_adjustment(b, f, a, i64::MIN, CreditType::Standard),
            (0, 0, 0)
        );

        // 4. Subscription funding draws paid -> airdrop -> free and tracks `plan_paid_airdrop`
        // SEPARATELY from `plan_paid_real` so cancelling/switching/merging NEVER converts airdrop into paid!
        // Account has paid=5_000, airdrop=15_000, free=3_000 (total=23_000), buys Basic (20_000).
        let (sb, sf, sa, sp_real, sp_airdrop) =
            subscribe_split_funding(23_000, 3_000, 15_000, 0, 0, 0, 20_000);
        assert_eq!((sb, sf, sa, sp_real, sp_airdrop), (3_000, 3_000, 0, 5_000, 15_000));
        // Halfway merge: 2,500 paid refund + 7,500 airdrop refund = 10,000 transferable; 3,000 free forfeited.
        let sub_merge = compute_merge_credit_breakdown(
            true,
            sb,
            Some(sf),
            sa,
            3_000,
            5_000,
            true,
            20_000,
            Some(sp_real),
            Some(sp_airdrop),
            PERIOD,
            HALF,
        );
        assert_eq!(sub_merge.plan_refund_paid, 2_500);
        assert_eq!(sub_merge.plan_refund_airdrop, 7_500);
        assert_eq!(sub_merge.total_transferable, 10_000);
        assert_eq!(sub_merge.total_free_forfeited, 3_000);

        // Cancelling halfway restores paid->paid (2,500) and airdrop->airdrop (7,500), NEVER paid=10,000!
        let (ref_tot, ref_paid, ref_airdrop, ref_free) =
            prorated_refund_split(20_000, sp_real, sp_airdrop, PERIOD, HALF);
        assert_eq!((ref_tot, ref_paid, ref_airdrop, ref_free), (10_000, 2_500, 7_500, 0));
        let (cb, cf, ca) =
            apply_plan_refund_to_balance(sb, sf, sa, ref_tot, ref_paid, ref_airdrop);
        assert_eq!((cb, cf, ca), (13_000, 3_000, 7_500));
        assert_eq!(compute_balance_split(cb, cf, ca), (2_500, 7_500, 3_000));

        // Account funded purely by airdrop (17_000) + signup free (3_000) buys Basic (20_000):
        // 17,000 goes strictly to `plan_paid_airdrop` (`plan_paid_real == 0`); 3,000 signup free forfeited!
        let (sb2, sf2, sa2, sp_real2, sp_airdrop2) =
            subscribe_split_funding(20_000, 3_000, 17_000, 0, 0, 0, 20_000);
        assert_eq!((sb2, sf2, sa2, sp_real2, sp_airdrop2), (0, 0, 0, 0, 17_000));
        let sub_merge2 = compute_merge_credit_breakdown(
            true,
            sb2,
            Some(sf2),
            sa2,
            3_000,
            0,
            true,
            20_000,
            Some(sp_real2),
            Some(sp_airdrop2),
            PERIOD,
            HALF,
        );
        assert_eq!(sub_merge2.plan_refund_total, 10_000);
        assert_eq!(sub_merge2.plan_refund_paid, 0);
        assert_eq!(sub_merge2.plan_refund_airdrop, 8_500);
        assert_eq!(sub_merge2.plan_free_forfeited, 1_500);
        assert_eq!(sub_merge2.total_transferable, 8_500);

        // Downgrading Pro (50,000 funded 10,000 paid + 40,000 airdrop) halfway -> Basic (20,000):
        // Prorated refund is 5,000 paid + 20,000 airdrop; new Basic takes 5,000 paid + 15,000 airdrop
        // and refunds remaining 5,000 strictly to `airdrop_balance` (ZERO paid balance minted!).
        let (d_tot, d_paid, d_airdrop, _) =
            prorated_refund_split(50_000, 10_000, 40_000, PERIOD, HALF);
        let (db, df, da, dpr, dpa) =
            subscribe_split_funding(0, 0, 0, d_tot, d_paid, d_airdrop, 20_000);
        assert_eq!((db, df, da, dpr, dpa), (5_000, 0, 5_000, 5_000, 15_000));
        assert_eq!(compute_balance_split(db, df, da), (0, 5_000, 0));

        // 5. Merge breakdown exposes paid_balance_transfer & airdrop_balance_transfer separately
        // and sums both into total_transferable while forfeiting signup free_balance.
        let merge_both = compute_merge_credit_breakdown(
            true,
            10_000,
            Some(3_000),
            5_000,
            3_000,
            2_000,
            false,
            0,
            None,
            None,
            0,
            0,
        );
        assert_eq!(merge_both.paid_balance_transfer, 2_000);
        assert_eq!(merge_both.airdrop_balance_transfer, 5_000);
        assert_eq!(merge_both.free_balance_forfeited, 3_000);
        assert_eq!(merge_both.total_transferable, 7_000);
        assert_eq!(merge_both.total_free_forfeited, 3_000);

        // 6. Legacy untracked account (`tracked_free_balance: None`) that received an airdrop.
        let legacy_airdrop = compute_merge_credit_breakdown(
            true, 5_000, None, 2_000, 3_000, 0, false, 0, None, None, 0, 0,
        );
        assert_eq!(legacy_airdrop.paid_balance_transfer, 0);
        assert_eq!(legacy_airdrop.airdrop_balance_transfer, 2_000);
        assert_eq!(legacy_airdrop.free_balance_forfeited, 3_000);
        assert_eq!(legacy_airdrop.total_transferable, 2_000);
    }

    #[test]
    fn overlapping_payg_holds_preserve_exact_bucket_split_without_laundering() {
        // CRITICAL #1 regression:
        // Start with 100 free signup points (paid=0, airdrop=0, free=100).
        // Reserve hold #1 (cost 40) & hold #2 (cost 40) concurrently, then commit #1 and release #2.
        let (bal1, free1, air1, fc1, ac1) = spend_free_first_with_breakdown(100, 100, 0, 40);
        assert_eq!((bal1, free1, air1, fc1, ac1), (60, 60, 0, 40, 0));

        let (bal2, free2, air2, fc2, ac2) = spend_free_first_with_breakdown(bal1, free1, air1, 40);
        assert_eq!((bal2, free2, air2, fc2, ac2), (20, 20, 0, 40, 0));

        // Commit hold #1 -> no bucket recomputation; state stays (20, 20, 0).
        // Release hold #2 -> restores exact (cost=40, free_cost=40, airdrop_cost=0).
        let (bal3, free3, air3) = restore_hold_balance_split(bal2, free2, air2, 40, fc2, ac2);
        assert_eq!((bal3, free3, air3), (60, 60, 0));
        assert_eq!(compute_balance_split(bal3, free3, air3), (0, 0, 60));

        // Mixed 3-way split with overlapping holds + concurrent standard credit:
        // Start: paid=20, airdrop=30, free=50 (bal=100).
        let (b1, f1, a1, fc_a, ac_a) = spend_free_first_with_breakdown(100, 50, 30, 60);
        assert_eq!((b1, f1, a1, fc_a, ac_a), (40, 0, 20, 50, 10)); // 50 free + 10 airdrop
        let (b2, f2, a2, fc_b, ac_b) = spend_free_first_with_breakdown(b1, f1, a1, 30);
        assert_eq!((b2, f2, a2, fc_b, ac_b), (10, 0, 0, 0, 20)); // 20 airdrop + 10 paid

        // Concurrent +100 Standard credit lands while holds are in flight.
        let (b3, f3, a3) = apply_credit_adjustment(b2, f2, a2, 100, CreditType::Standard);
        assert_eq!((b3, f3, a3), (110, 0, 0));
        // Hold B commits (no-op on buckets); Hold A releases -> exact 50 free + 10 airdrop restored.
        let (b4, f4, a4) = restore_hold_balance_split(b3, f3, a3, 60, fc_a, ac_a);
        assert_eq!((b4, f4, a4), (170, 50, 10));
        assert_eq!(compute_balance_split(b4, f4, a4), (110, 10, 50));
    }

    #[test]
    fn legacy_funding_basis_and_chained_merge_prevent_airdrop_burn_forfeit_and_double_count() {
        const PERIOD: u64 = 30 * 86_400;
        const HALF: u64 = 15 * 86_400;

        // 1. Legacy DO (`free_balance: None`) with 3,000 signup + 2,000 airdrop (0 deposits):
        //    materializes `free_balance = 3,000` so PAYG spends signup free BEFORE airdrop!
        let basis = compute_legacy_funding_basis(true, 5_000, 2_000, 3_000, 0, false, 0, None, None);
        assert_eq!(basis.free_balance, 3_000);
        assert_eq!(basis.airdrop_balance, 2_000);
        assert_eq!(basis.paid_balance, 0);
        let (nb, nf, na) =
            spend_free_first(5_000, basis.free_balance, basis.airdrop_balance, 1_500);
        assert_eq!((nb, nf, na), (3_500, 1_500, 2_000));

        // 2. Legacy DO (`free_balance: None`) with promo/airdrop-funded plan and 0 D1 deposits:
        //    MUST honor `tracked_plan_paid_real` and `tracked_plan_paid_airdrop` (never forfeit!).
        let promo_plan = compute_merge_credit_breakdown(
            true,
            3_000,
            None,
            0,
            3_000,
            0,
            true,
            20_000,
            Some(5_000),
            Some(15_000),
            PERIOD,
            HALF,
        );
        assert_eq!(promo_plan.paid_balance_transfer, 0);
        assert_eq!(promo_plan.plan_refund_paid, 2_500);
        assert_eq!(promo_plan.plan_refund_airdrop, 7_500);
        assert_eq!(promo_plan.total_transferable, 10_000);
        assert_eq!(promo_plan.total_free_forfeited, 3_000);

        // 3. Chained merges: A (20,000 D1 deposit) -> B (3,000 free, 0 deposits) -> C:
        //    Because Phase 3 reassigns A's 20,000 D1 payment row to B, `merged_paid_in_delta`
        //    is 0 (disjoint from reassigned D1 receipts!), so B->C never double-counts 20,000!
        assert_eq!(merged_paid_in_delta(20_000, 20_000), 0);
        assert_eq!(merged_paid_in_delta(25_000, 20_000), 5_000); // 5,000 non-D1 admin credit kept
        let b_legacy_paid_total = 20_000 + merged_paid_in_delta(20_000, 20_000);
        let chained = compute_merge_credit_breakdown(
            true,
            23_000,
            None,
            0,
            3_000,
            b_legacy_paid_total,
            false,
            0,
            None,
            None,
            0,
            0,
        );
        assert_eq!(chained.paid_balance_transfer, 20_000);
        assert_eq!(chained.free_balance_forfeited, 3_000);
        assert_eq!(chained.total_transferable, 20_000);

        // 4. HIGH #8: merge_drain rejects any live uncommitted user holds with 409.
        assert!(check_merge_drain_holds_gate(0).is_ok());
        assert!(check_merge_drain_holds_gate(1).is_err());
        assert!(check_merge_drain_holds_gate(3).is_err());
    }

    #[test]
    fn wire_dtos_are_backwards_compatible_for_airdrop_and_actor() {
        // Legacy CreditReq JSON without credit_type or actor defaults cleanly.
        let legacy_credit: CreditReq =
            serde_json::from_str(r#"{"points":1000,"key":"admin:1","reason":"gift"}"#).unwrap();
        assert_eq!(legacy_credit.credit_type, CreditType::Standard);
        assert_eq!(legacy_credit.actor, None);

        // Explicit airdrop CreditReq JSON.
        let airdrop_credit: CreditReq = serde_json::from_str(
            r#"{"points":5000,"key":"admin:2","reason":"promo","credit_type":"airdrop","actor":"ops@example.com"}"#,
        )
        .unwrap();
        assert_eq!(airdrop_credit.credit_type, CreditType::Airdrop);
        assert_eq!(airdrop_credit.actor.as_deref(), Some("ops@example.com"));

        // Legacy MergeCreditBreakdown & MergeReceiveDoReq without airdrop fields default to 0.
        let legacy_mcb: MergeCreditBreakdown = serde_json::from_str(
            r#"{"balance":1000,"paid_balance_transfer":1000,"free_balance_forfeited":0,"plan_refund_total":0,"plan_refund_paid":0,"plan_free_forfeited":0,"total_transferable":1000,"total_free_forfeited":0}"#,
        )
        .unwrap();
        assert_eq!(legacy_mcb.airdrop_balance_transfer, 0);

        let legacy_recv: MergeReceiveDoReq =
            serde_json::from_str(r#"{"merge_id":"m1","paid_points":1000,"total_views":5}"#)
                .unwrap();
        assert_eq!(legacy_recv.airdrop_points, 0);

        // Supplying `actor` on SessionRevokeAllReq MUST NOT make a full revoke look selective.
        assert!(!is_selective_revoke(&SessionRevokeAllReq {
            actor: Some("admin@example.com".into()),
            ..SessionRevokeAllReq::default()
        }));
    }

    #[test]
    fn cold_and_populated_admin_inspect_snapshots_never_mutate_and_report_full_diagnostics() {
        let mut policy = Policy::default();
        policy.items[ChargeKind::Image as usize].daily_free = 20;
        policy.items[ChargeKind::Video as usize].daily_free = -1; // unlimited
        policy.items[ChargeKind::Search as usize].daily_free = 0; // disabled

        // 1. Cold / uninitialized account: initialized == false, balance == 0 (never applies signup grant!)
        let cold = build_admin_inspect_resp(AdminInspectSnapshot::default(), &policy, NOW);
        assert!(!cold.credits.initialized);
        assert_eq!(cold.credits.balance, 0);
        assert_eq!(cold.credits.paid_balance, 0);
        assert_eq!(cold.credits.airdrop_balance, 0);
        assert_eq!(cold.credits.free_balance, 0);
        assert_eq!(cold.status.balance, 0);
        assert!(cold.status.plan.is_none());
        assert_eq!(cold.window.views_per_window, None);
        assert_eq!(cold.window.searches_per_window, None);
        assert_eq!(cold.window.win_start, 0);
        assert_eq!(cold.daily_free.len(), 5);
        assert_eq!(cold.daily_free[0].kind, "image");
        assert_eq!(cold.daily_free[0].limit, 20);
        assert_eq!(cold.daily_free[0].used, 0);
        assert_eq!(cold.daily_free[1].kind, "video");
        assert_eq!(cold.daily_free[1].limit, -1);
        assert_eq!(cold.holds.active_count, 0);
        assert_eq!(cold.dedupe.total_24h, 0);
        assert_eq!(cold.preview_budget.max_unique, 240);
        assert_eq!(cold.preview_budget.max_total_hits, 480);
        assert_eq!(cold.active_session_count, 0);
        assert!(cold.sessions.is_empty());
        assert!(cold.admin_events.is_empty());

        // 2. Populated account with active Basic plan, 3-way balance split, open window, holds, dedupe, sessions, events.
        let mut daily_used = HashMap::new();
        daily_used.insert("image".to_string(), 15);
        let snap = AdminInspectSnapshot {
            initialized: true,
            address: "usr:test-1".into(),
            balance: 15_000,
            tracked_free_balance: Some(3_000),
            airdrop_balance: 5_000,
            merged_paid_in: 2_000,
            plan_id: Some("basic".into()),
            period_end: NOW + 15 * 86_400,
            plan_paid: Some(20_000),
            plan_paid_real: Some(12_000),
            plan_paid_airdrop: Some(6_000),
            win_start: Some(NOW - 600),
            win_views: 400,
            win_search: 3,
            banned: false,
            total_views: 123,
            allow_paid_media: true,
            suspended: false,
            merged_into: None,
            daily_free_used: daily_used,
            holds: AdminInspectHolds {
                active_count: 1,
                reserved_points: 100,
                items: vec![AdminInspectHoldSummary {
                    hold_id: "h1".into(),
                    kind: "upload".into(),
                    source: "balance".into(),
                    cost: 100,
                    path: "/search".into(),
                    created_at: NOW as i64 - 5,
                }],
            },
            dedupe_today: 12,
            dedupe_yesterday: 8,
            preview_unique_used: 42,
            preview_total_hits: 77,
            active_session_count: 2,
            total_sessions_count: Some(42),
            sessions: vec![AdminInspectSession {
                sid: "s1".into(),
                auth_method: "google".into(),
                identity_key: "google:sub".into(),
                assurance_level: "self_attestation".into(),
                strict_age_ok: false,
                created_at: NOW - 100,
                expires_at: NOW + 3600,
                revoked_at: None,
                active: true,
            }],
            safety_state: AdminInspectSafetyState {
                enabled_switchers: vec![PolicyRef::new("r18", 2)],
                pref_version: 4,
                terms_version: Some(2),
                terms_digest: Some("deadbeef".into()),
                terms_accepted_at: Some(NOW - 1000),
                self_attested_18: true,
                revoked_all_before: NOW - 500,
            },
            total_admin_events_count: Some(88),
            admin_events: vec![AdminInspectEvent {
                id: 1,
                action: "credit".into(),
                actor: "ops@example.com".into(),
                detail_json: admin_event_detail_credit(
                    5_000,
                    CreditType::Airdrop,
                    15_000,
                    5_000,
                    "launch promo",
                    "ops@example.com",
                )
                .to_string(),
                created_at: NOW as i64 - 60,
            }],
        };
        let full = build_admin_inspect_resp(snap, &policy, NOW);
        assert!(full.credits.initialized);
        assert_eq!(full.credits.paid_balance, 7_000);
        assert_eq!(full.credits.airdrop_balance, 5_000);
        assert_eq!(full.credits.free_balance, 3_000);
        assert_eq!(full.credits.plan_paid_real, 12_000);
        assert_eq!(full.credits.plan_paid_airdrop, 6_000);
        assert_eq!(full.credits.prorated_refund_total, 10_000);
        assert_eq!(full.credits.prorated_refund_paid, 6_000);
        assert_eq!(full.credits.prorated_refund_airdrop, 3_000);
        assert_eq!(full.window.views_per_window, Some(2_000));
        assert_eq!(full.window.searches_per_window, Some(10));
        assert_eq!(full.window.win_views_used, 400);
        assert_eq!(full.window.win_searches_used, 3);
        assert_eq!(full.status.views_remaining, Some(1_600));
        assert_eq!(full.status.searches_remaining, Some(7));
        assert_eq!(full.daily_free[0].used, 15);
        assert_eq!(full.dedupe.total_24h, 20);
        assert_eq!(full.holds.reserved_points, 100);
        assert_eq!(full.preview_budget.unique_used, 42);
        assert_eq!(full.preview_budget.total_hits, 77);
        assert_eq!(full.revoked_all_before, NOW - 500);
        assert_eq!(full.active_session_count, 2);
        assert_eq!(full.total_sessions_count, Some(42));
        assert_eq!(full.total_admin_events_count, Some(88));
        assert_eq!(full.admin_events.len(), 1);

        // 3. 24h dedupe helper filters strictly to `ts > now - DEDUPE_WINDOW_SECS`.
        let dedupe_map = map(&[
            ("/media/image/1", NOW - 10),
            ("/media/image/2", NOW - config::DEDUPE_WINDOW_SECS + 1),
            ("/media/image/3", NOW - config::DEDUPE_WINDOW_SECS),
            ("/media/image/4", NOW - config::DEDUPE_WINDOW_SECS - 3600),
        ]);
        assert_eq!(count_recent_dedupe(&dedupe_map, NOW), 2);
    }

    #[test]
    fn admin_events_helpers_format_all_mutation_payloads_and_actors() {
        assert_eq!(normalize_admin_actor(None), "admin");
        assert_eq!(normalize_admin_actor(Some("   ")), "admin");
        assert_eq!(
            normalize_admin_actor(Some(" staff@example.com ")),
            "staff@example.com"
        );
        assert_eq!(explicit_admin_actor(None), None);
        assert_eq!(explicit_admin_actor(Some("  ")), None);
        assert_eq!(
            explicit_admin_actor(Some("ops@example.com")),
            Some("ops@example.com".to_string())
        );

        let cr = admin_event_detail_credit(
            5_000,
            CreditType::Airdrop,
            8_000,
            5_000,
            "promo",
            "ops@example.com",
        );
        assert_eq!(cr["credit_type"], "airdrop");
        assert_eq!(cr["points"], 5_000);
        assert_eq!(cr["new_balance"], 8_000);
        assert_eq!(cr["reason"], "promo");
        assert_eq!(cr["actor"], "ops@example.com");

        let pl = admin_event_detail_plan(Some("pro"), 30, NOW + 30 * 86_400, 10_000, "ops@example.com");
        assert_eq!(pl["plan"], "pro");
        assert_eq!(pl["days"], 30);
        assert_eq!(pl["refund"], 10_000);

        let bn = admin_event_detail_ban(true, "ops@example.com");
        assert_eq!(bn["banned"], true);

        let sr = admin_event_detail_session_revoke("sid-99", "ops@example.com");
        assert_eq!(sr["sid"], "sid-99");

        let sra = admin_event_detail_session_revoke_all(3, true, "ops@example.com");
        assert_eq!(sra["revoked"], 3);
        assert_eq!(sra["invalidate_legacy"], true);

        let bp = admin_event_detail_billing_prefs(true, "ops@example.com");
        assert_eq!(bp["allow_paid_media"], true);
    }

    #[test]
    fn settings_cache_enforces_ttl_expiry_overwrites_and_clock_rollback() {
        let cache = SettingsCache::new(SETTINGS_CACHE_TTL_MS);
        let t0 = 1_750_000_000_000u64;

        // Cold cache misses.
        assert!(cache.get(t0).is_none());

        let mut open_policy = Policy::default();
        open_policy.login_required = false;
        open_policy.signup_points = 1_234;
        cache.put(t0, open_policy);

        // Fresh hits up to `ttl_ms - 1`.
        let hit0 = cache.get(t0).expect("hit at t0");
        assert!(!hit0.login_required);
        assert_eq!(hit0.signup_points, 1_234);
        assert!(cache.get(t0 + SETTINGS_CACHE_TTL_MS - 1).is_some());

        // Exact TTL boundary and past TTL expire so admin updates take effect promptly.
        assert!(cache.get(t0 + SETTINGS_CACHE_TTL_MS).is_none());
        assert!(cache.get(t0 + SETTINGS_CACHE_TTL_MS + 5_000).is_none());

        // Backward clock jump MUST miss rather than pinning stale policy indefinitely.
        assert!(cache.get(t0 - 1).is_none());

        // Overwrite refreshes timestamp and returns the updated policy.
        let mut locked_policy = Policy::default();
        locked_policy.login_required = true;
        let t1 = t0 + SETTINGS_CACHE_TTL_MS + 100;
        cache.put(t1, locked_policy);
        let refreshed = cache.get(t1 + 1_000).expect("hit after refresh");
        assert!(refreshed.login_required);
        assert!(cache.get(t1 + SETTINGS_CACHE_TTL_MS).is_none());
    }

    #[test]
    fn n1_merged_paid_in_delta_never_returns_negative() {
        // When an abandoned account spent part of its D1 deposits before merging
        // (paid_points < reassigned_d1_paid_deposits), the delta MUST clamp at 0
        // instead of subtracting from prior `merged_paid_in`.
        assert_eq!(merged_paid_in_delta(30, 100), 0);
        assert_eq!(merged_paid_in_delta(0, 20_000), 0);
        assert_eq!(merged_paid_in_delta(-50, 100), 0);
        assert_eq!(merged_paid_in_delta(20_000, 20_000), 0);
        assert_eq!(merged_paid_in_delta(25_000, 20_000), 5_000);
        assert_eq!(merged_paid_in_delta(10_000, -500), 10_000);
    }

    #[test]
    fn n2_legacy_basis_propagates_d1_errors_and_rechecks_post_await_state() {
        // 1. Transient D1 error MUST propagate `Err` and never collapse paid balance into free.
        let d1_err = plan_legacy_basis_persist(
            Err("D1 transient outage"),
            None,
            false,
            true,
            23_000,
            0,
            0,
            3_000,
            false,
            0,
            None,
            None,
        );
        assert!(d1_err.is_err());

        // 2. If another concurrent turn materialized `free_balance` during the D1 await -> skip.
        let already_tracked = plan_legacy_basis_persist::<&str>(
            Ok(20_000),
            Some(3_000),
            false,
            true,
            23_000,
            0,
            0,
            3_000,
            false,
            0,
            None,
            None,
        )
        .unwrap();
        assert_eq!(already_tracked, None);

        // 3. If a concurrent `merge_drain` closed/merged the account during the D1 await -> skip.
        assert!(is_closed_or_merged_state(true, None));
        assert!(is_closed_or_merged_state(false, Some("usr:target")));
        assert!(!is_closed_or_merged_state(false, None));
        let drained = plan_legacy_basis_persist::<&str>(
            Ok(20_000),
            None,
            true,
            true,
            0,
            0,
            0,
            3_000,
            false,
            0,
            None,
            None,
        )
        .unwrap();
        assert_eq!(drained, None);

        // 4. Reloaded live post-await balance/airdrop/plan values govern the persisted basis.
        let basis = plan_legacy_basis_persist::<&str>(
            Ok(20_000),
            None,
            false,
            true,
            25_000, // e.g., +2,000 airdrop landed concurrently
            2_000,
            0,
            3_000,
            false,
            0,
            None,
            None,
        )
        .unwrap()
        .expect("basis computed");
        assert_eq!(basis.paid_balance, 20_000);
        assert_eq!(basis.airdrop_balance, 2_000);
        assert_eq!(basis.free_balance, 3_000);
    }

    #[test]
    fn r1_legacy_untracked_holds_never_launder_paid_balance_and_odd_proration_preserves_paid_buckets() {
        // 1. Pre-upgrade legacy hold (`split_tracked == false`) on 100% free user:
        //    Old `reserve(40)` set bal=60 leaving free=100 untouched. Release MUST NOT clamp
        //    free down to 60 and mint 40 paid!
        let (b, f, a) = restore_hold_balance_split_with_tracking(60, 100, 0, 40, 0, 0, false);
        assert_eq!((b, f, a), (100, 100, 0));
        assert_eq!(compute_balance_split(b, f, a), (0, 0, 100));

        // 2. Overlapping legacy (`split_tracked == false`) + new (`split_tracked == true`) holds:
        //    Start bal=100, free=100. Old reserve(40) -> bal=60, free=100.
        //    New reserve(40) -> bal=20, free=20, fc=40.
        //    Old hold releases -> conservatively restores 40 to free (bal=60, free=60, paid=0).
        let (b1, f1, a1) = restore_hold_balance_split_with_tracking(20, 20, 0, 40, 0, 0, false);
        assert_eq!((b1, f1, a1), (60, 60, 0));
        assert_eq!(compute_balance_split(b1, f1, a1), (0, 0, 60));
        //    New hold releases -> restores exact fc=40 (bal=100, free=100, paid=0).
        let (b2, f2, a2) = restore_hold_balance_split_with_tracking(b1, f1, a1, 40, 40, 0, true);
        assert_eq!((b2, f2, a2), (100, 100, 0));
        assert_eq!(compute_balance_split(b2, f2, a2), (0, 0, 100));

        // 3. Pre-upgrade hold on 100% airdrop user (`bal=60, free=0, airdrop=100, cost=40`):
        //    Restores the unclamped 40 overflow back into airdrop with zero paid minted!
        let (ba, fa, aa) = restore_hold_balance_split_with_tracking(60, 0, 100, 40, 0, 0, false);
        assert_eq!((ba, fa, aa), (100, 0, 100));
        assert_eq!(compute_balance_split(ba, fa, aa), (0, 100, 0));

        // 4. Pre-upgrade hold on 100% paid user (`bal=90, free=0, airdrop=0, cost=10`):
        //    Conservative restoration never inflates paid (`paid_after == 90 <= 90`).
        let (bp, fp, ap) = restore_hold_balance_split_with_tracking(90, 0, 0, 10, 0, 0, false);
        assert_eq!((bp, fp, ap), (100, 10, 0));
        assert_eq!(compute_balance_split(bp, fp, ap), (90, 0, 10));

        // 5. Legacy commit clamp brings `free + airdrop <= balance` back in invariant without
        //    ever increasing `paid_balance`.
        assert_eq!(clamp_legacy_commit_buckets(60, 100, 0), (60, 0));
        assert_eq!(clamp_legacy_commit_buckets(20, 20, 0), (20, 0));
        assert_eq!(clamp_legacy_commit_buckets(50, 30, 70), (30, 20));

        // 6. Odd-split `prorated_refund_split` rounding residue:
        //    50 paid + 50 airdrop (0 free), 1/3 remaining -> total=33, floors=16+16 -> +1 residue
        //    goes to `paid_real` (17, 16, 0), NEVER leaking into `refund_free`!
        assert_eq!(prorated_refund_split(100, 50, 50, 3, 1), (33, 17, 16, 0));
        //    0 paid + 50 airdrop + 50 free, 1/3 remaining -> +1 residue goes to `paid_airdrop` (0, 17, 16).
        assert_eq!(prorated_refund_split(100, 0, 50, 3, 1), (33, 0, 17, 16));
        //    0 paid + 0 airdrop + 100 free, 1/3 remaining -> all 33 free.
        assert_eq!(prorated_refund_split(100, 0, 0, 3, 1), (33, 0, 0, 33));
        //    1 paid + 0 airdrop + 99 free, 99/100 remaining -> total=99, paid floor=0, free floor=98,
        //    residue=1 capped by `paid_real=1` -> (99, 1, 0, 98).
        assert_eq!(prorated_refund_split(100, 1, 0, 100, 99), (99, 1, 0, 98));
    }

    #[test]
    fn split_tracked_backfill_repairs_positive_split_rows_without_promoting_ambiguous_zero_rows() {
        // Pre-split hold surviving an intermediate schema (`free_cost=0, airdrop_cost=0, split_tracked=0`):
        // MUST stay untracked (`false`) so release cannot launder free points into paid points.
        assert!(!should_backfill_split_tracked(0, 0, 0));
        let (b, f, a) = restore_hold_balance_split_with_tracking(60, 100, 0, 40, 0, 0, false);
        assert_eq!((b, f, a), (100, 100, 0));
        assert_eq!(compute_balance_split(b, f, a), (0, 0, 100));

        // Hold migrated intermediate -> `01e0d3a` with `airdrop_cost=40, split_tracked=0`:
        // MUST be promoted to tracked (`true`) even when `split_tracked` column already exists,
        // so release restores the exact 40 airdrop points instead of free points.
        assert!(should_backfill_split_tracked(0, 0, 40));
        let (ba, fa, aa) = restore_hold_balance_split_with_tracking(60, 0, 60, 40, 0, 40, true);
        assert_eq!((ba, fa, aa), (100, 0, 100));
        assert_eq!(compute_balance_split(ba, fa, aa), (0, 100, 0));

        // Hold with positive `free_cost`: promoted to tracked (`true`).
        assert!(should_backfill_split_tracked(0, 25, 0));
        assert!(should_backfill_split_tracked(0, 10, 30));

        // Already-tracked rows need no backfill update.
        assert!(!should_backfill_split_tracked(1, 0, 0));
        assert!(!should_backfill_split_tracked(1, 0, 40));

        // Verify the runtime SQL enforces the exact same predicate.
        assert!(CHARGE_HOLDS_BACKFILL_SPLIT_TRACKED_SQL.contains("SET split_tracked = 1"));
        assert!(
            CHARGE_HOLDS_BACKFILL_SPLIT_TRACKED_SQL
                .contains("WHERE split_tracked = 0 AND (free_cost > 0 OR airdrop_cost > 0)")
        );
    }

    #[test]
    fn expired_seen_keys_sweeps_intermittent_gaps_and_ignores_unrelated_keys() {
        let keys = [
            "balance",
            "plan",
            "seen:not-a-day",
            "seen:10",
            "seen:13",
            "seen:16",
            "seen:18",
            "seen:19",
            "seen:20",
        ];
        // Active on day 20 -> retain day 19 and 20 (`min_keep_day = 19`), delete 10, 13, 16, 18.
        let mut stale = expired_seen_keys(keys, 19);
        stale.sort();
        assert_eq!(stale, vec!["seen:10", "seen:13", "seen:16", "seen:18"]);

        // Intermittent 3-day gap: visits on day 10 -> day 13 (`min_keep_day = 12`) deletes seen:10.
        assert_eq!(expired_seen_keys(["seen:10", "seen:13"], 12), vec!["seen:10"]);

        // Boundary day 0 never deletes anything.
        assert!(expired_seen_keys(["seen:0", "seen:1"], 0).is_empty());
    }

    #[tokio::test]
    async fn plan_expiration_reconciliation_clears_expired_and_preserves_renewals() {
        use sqlx::Row as _;

        let mut db = crate::test_db::migrated_d1().await;
        let legacy_addr = "0x1111111111111111111111111111111111111111";
        let renewed_addr = "0x2222222222222222222222222222222222222222";

        // Seed legacy `users` rows alongside `users_v2` rows.
        for (addr, plan) in [(legacy_addr, "pro"), (renewed_addr, "pro")] {
            sqlx::query(
                "INSERT INTO users (address, created_at, last_login, plan, banned) VALUES (?1, 100, 100, ?2, 0)",
            )
            .bind(addr)
            .bind(plan)
            .execute(&mut db)
            .await
            .unwrap();
        }
        for (id, do_key, plan, period_end) in [
            (legacy_addr, legacy_addr, Some("pro"), Some(1_000_i64)),
            (renewed_addr, renewed_addr, Some("pro"), Some(9_999_999_999_i64)),
            ("u-legacy-null", "usr:u-legacy-null", Some("basic"), None),
            ("u-active-basic", "usr:u-active-basic", Some("basic"), Some(9_999_999_999_i64)),
        ] {
            sqlx::query(
                "INSERT INTO users_v2 (id, account_do_key, created_at, last_login, content_prefs_json, plan, plan_period_end, banned) \
                 VALUES (?1, ?2, 100, 100, '{}', ?3, ?4, 0)",
            )
            .bind(id)
            .bind(do_key)
            .bind(plan)
            .bind(period_end)
            .execute(&mut db)
            .await
            .unwrap();
        }

        // Time-aware paid counts immediately exclude expired `legacy_addr` BEFORE reconciliation.
        let row = sqlx::query(
            "SELECT \
               COALESCE(SUM(CASE WHEN plan = 'pro' AND (plan_period_end IS NULL OR plan_period_end > unixepoch()) THEN 1 ELSE 0 END), 0) AS pro, \
               COALESCE(SUM(CASE WHEN plan = 'basic' AND (plan_period_end IS NULL OR plan_period_end > unixepoch()) THEN 1 ELSE 0 END), 0) AS basic \
             FROM users_v2",
        )
        .fetch_one(&mut db)
        .await
        .unwrap();
        assert_eq!(row.get::<i64, _>("pro"), 1);
        assert_eq!(row.get::<i64, _>("basic"), 2);

        // Reconcile expiration for `expired_end = 1000` across expired, renewed, and legacy-NULL accounts.
        for key in [legacy_addr, renewed_addr, "usr:u-legacy-null"] {
            sqlx::query(RECONCILE_EXPIRED_PLAN_D1_SQL)
                .bind(key)
                .bind(1_000_i64)
                .execute(&mut db)
                .await
                .unwrap();
            sqlx::query(RECONCILE_EXPIRED_LEGACY_USERS_SQL)
                .bind(key)
                .execute(&mut db)
                .await
                .unwrap();
        }

        // Expired account cleared in BOTH users_v2 and legacy users.
        let r_exp = sqlx::query("SELECT plan, plan_period_end FROM users_v2 WHERE id = ?1")
            .bind(legacy_addr)
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_eq!(r_exp.get::<Option<String>, _>("plan"), None);
        assert_eq!(r_exp.get::<Option<i64>, _>("plan_period_end"), None);
        let r_exp_leg = sqlx::query("SELECT plan FROM users WHERE address = ?1")
            .bind(legacy_addr)
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_eq!(r_exp_leg.get::<Option<String>, _>("plan"), None);

        // Renewed account (`plan_period_end > 1000`) MUST NEVER be cleared!
        let r_ren = sqlx::query("SELECT plan, plan_period_end FROM users_v2 WHERE id = ?1")
            .bind(renewed_addr)
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_eq!(r_ren.get::<Option<String>, _>("plan").as_deref(), Some("pro"));
        assert_eq!(r_ren.get::<Option<i64>, _>("plan_period_end"), Some(9_999_999_999));
        let r_ren_leg = sqlx::query("SELECT plan FROM users WHERE address = ?1")
            .bind(renewed_addr)
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_eq!(r_ren_leg.get::<Option<String>, _>("plan").as_deref(), Some("pro"));

        // Legacy NULL-expiry account cleared cleanly on alarm expiration.
        let r_leg = sqlx::query("SELECT plan FROM users_v2 WHERE id = 'u-legacy-null'")
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_eq!(r_leg.get::<Option<String>, _>("plan"), None);
    }

    #[test]
    fn merge_drain_precheck_distinguishes_permanent_tombstones_unban_retries_and_transient_holds() {
        use crate::do_client::{MergeDrainOutcome, classify_merge_drain_http_error};

        // 1. Same merge_id replays idempotently even if already closed/banned.
        assert_eq!(
            classify_merge_drain_precheck(Some("m1"), "m1", true, true, true),
            MergeDrainPrecheck::Replay
        );

        // 2. Different merge_id -> permanent reject + writes tombstone.
        assert_eq!(
            classify_merge_drain_precheck(Some("m1"), "m2", false, false, true),
            MergeDrainPrecheck::PermanentReject {
                status: 409,
                message: "account was already merged",
                write_tombstone: true,
            }
        );

        // 3. Banned or suspended/merged -> permanent reject + writes tombstone.
        assert_eq!(
            classify_merge_drain_precheck(None, "m1", false, true, false),
            MergeDrainPrecheck::PermanentReject {
                status: 403,
                message: "banned account cannot be merged",
                write_tombstone: true,
            }
        );
        assert_eq!(
            classify_merge_drain_precheck(None, "m1", false, false, true),
            MergeDrainPrecheck::PermanentReject {
                status: 409,
                message: "suspended or merged account cannot be merged",
                write_tombstone: true,
            }
        );

        // 4. Post-abort retry AFTER admin unbans account (`banned=false`, `prior_aborted=true`):
        //    tombstone STILL permanently rejects so stale retries can never drain it!
        assert_eq!(
            classify_merge_drain_precheck(None, "m1", true, false, false),
            MergeDrainPrecheck::PermanentReject {
                status: 409,
                message: "merge was permanently aborted",
                write_tombstone: false,
            }
        );
        //    A brand-new merge_id after unban (`prior_aborted=false`) proceeds cleanly.
        assert_eq!(
            classify_merge_drain_precheck(None, "m-new", false, false, false),
            MergeDrainPrecheck::Proceed
        );
        assert_eq!(merge_abort_key("m1"), "merge_aborted:m1");

        // 5. Wire classification: permanent JSON rejects -> PermanentReject;
        //    live-hold `permanent: false`, plain text 409, or 500 -> TransientErr.
        let perm_body = serde_json::to_string(&MergeDrainRejectResp {
            error: "banned account cannot be merged".into(),
            permanent: true,
        })
        .unwrap();
        assert!(matches!(
            classify_merge_drain_http_error(403, &perm_body),
            MergeDrainOutcome::PermanentReject(msg) if msg.contains("banned")
        ));

        let hold_body = serde_json::to_string(&MergeDrainRejectResp {
            error: "Active media requests in progress".into(),
            permanent: false,
        })
        .unwrap();
        assert!(matches!(
            classify_merge_drain_http_error(409, &hold_body),
            MergeDrainOutcome::TransientErr(_)
        ));
        assert!(matches!(
            classify_merge_drain_http_error(409, "plain legacy error"),
            MergeDrainOutcome::TransientErr(_)
        ));
        assert!(matches!(
            classify_merge_drain_http_error(500, &perm_body),
            MergeDrainOutcome::TransientErr(_)
        ));
    }
}
