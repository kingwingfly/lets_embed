//! Root-level persistent draft store across all `/admin` settings tabs.
//!
//! Provided via `provide_context` in `AdminApp` so switching between tabs (for
//! example `Content Safety` -> `Age & Legal` -> `Content Safety`) NEVER wipes
//! unsaved edits or disposes nested card signals.

use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
};

use leptos::prelude::*;
use lets_embed_ui::{QueryBuilderDraft, QueryBuilderMode};
use site_access::{
    AgeGateTrigger, AgeVerificationPolicy, AuthProviderId, ContentPolicy,
    PlaceholderPreset, PolicyAction, PolicyBypass, UnclassifiedMode,
};

use crate::{
    api::{
        FieldValidationError, OverviewResp, ProviderUpdateItem, ProviderView, ProvidersResp,
        SafetyConfigResp,
    },
    tabs::AdminTab,
};

static NEXT_CARD_KEY: AtomicU64 = AtomicU64::new(1);

fn alloc_key() -> u64 {
    NEXT_CARD_KEY.fetch_add(1, Ordering::Relaxed)
}

pub fn parse_country_codes(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace() || c == ';') {
        let code = part.trim().to_ascii_uppercase();
        if !code.is_empty() && !out.contains(&code) {
            out.push(code);
        }
    }
    out
}

pub fn draft_from_expr(raw: &str) -> QueryBuilderDraft {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return QueryBuilderDraft::for_mode(QueryBuilderMode::SafetyPolicy);
    }
    QueryBuilderDraft::from_query(QueryBuilderMode::SafetyPolicy, trimmed).unwrap_or_else(|_| {
        let mut d = QueryBuilderDraft::for_mode(QueryBuilderMode::SafetyPolicy);
        d.query = trimmed.to_string();
        d
    })
}

/// Compact single-row `tag IN (...) >= 0.45` preset templates matching `site_access` & `lets-embed-ui`.
pub fn compact_safety_presets() -> Vec<ContentPolicy> {
    site_access::builtin_safety_presets()
}

/// Normalizes a server-provided preset into compact `tag IN (...) >= 0.45` form.
pub fn normalize_preset_compact(mut tpl: ContentPolicy) -> ContentPolicy {
    match tpl.preset {
        PlaceholderPreset::R18 => {
            if tpl.match_expr.trim().is_empty() || !tpl.match_expr.contains("tag IN (") {
                tpl.match_expr = search_types::PRESET_R18_QUERY.to_string();
            }
        }
        PlaceholderPreset::Sensitive => {
            if tpl.match_expr.trim().is_empty() || !tpl.match_expr.contains("tag IN (") {
                tpl.match_expr = search_types::PRESET_SENSITIVE_QUERY.to_string();
            }
        }
        PlaceholderPreset::Blood => {
            if tpl.match_expr.trim().is_empty() || !tpl.match_expr.contains("tag IN (") {
                tpl.match_expr = search_types::PRESET_EXTREME_QUERY.to_string();
            }
        }
        PlaceholderPreset::Custom => {}
    }
    tpl
}

pub const fn preset_css_slug(preset: PlaceholderPreset) -> &'static str {
    match preset {
        PlaceholderPreset::R18 => "r18",
        PlaceholderPreset::Sensitive => "sensitive",
        PlaceholderPreset::Blood => "blood",
        PlaceholderPreset::Custom => "custom",
    }
}

pub const fn preset_button_label(preset: PlaceholderPreset) -> &'static str {
    match preset {
        PlaceholderPreset::R18 => "+ NSFW / Explicit",
        PlaceholderPreset::Sensitive => "+ Sensitive / Niche",
        PlaceholderPreset::Blood => "+ Extreme / Illegal",
        PlaceholderPreset::Custom => "+ Custom Policy",
    }
}

pub const fn preset_badge_label(preset: PlaceholderPreset) -> &'static str {
    match preset {
        PlaceholderPreset::R18 => "R-18",
        PlaceholderPreset::Sensitive => "Sensitive",
        PlaceholderPreset::Blood => "Extreme",
        PlaceholderPreset::Custom => "Custom",
    }
}

// ---------------------------------------------------------------------------
// Optimistic-Concurrency Draft Revision Reconciliation (Host-Testable)
// ---------------------------------------------------------------------------

/// Reconciles a dirty tab's optimistic-concurrency `base_revision` when a fresh
/// server snapshot arrives at `server_revision`.
///
/// - If the tab's own section changed on the server (`section_changed == true`),
///   `base_revision` stays pinned so saving triggers HTTP 409 Conflict instead of
///   silently overwriting another admin's published changes; returns
///   `(base_revision, Some(server_revision))`.
/// - If the tab's own section is identical to its base snapshot (`section_changed == false`),
///   it is safe to fast-forward to `server_revision` (e.g. after saving another tab);
///   returns `(server_revision, None)`.
pub fn reconcile_dirty_revision(
    base_revision: u64,
    server_revision: u64,
    section_changed: bool,
) -> (u64, Option<u64>) {
    if server_revision == base_revision {
        (base_revision, None)
    } else if section_changed {
        (base_revision, Some(server_revision))
    } else {
        (server_revision, None)
    }
}

pub fn access_section_fingerprint(ov: &OverviewResp) -> String {
    serde_json::to_string(&ov.access).unwrap_or_default()
}

pub fn safety_section_fingerprint(cfg: &SafetyConfigResp) -> String {
    serde_json::to_string(&(
        cfg.safety_enabled,
        cfg.unclassified_mode,
        cfg.fixed_blur_enabled,
        &cfg.policies,
    ))
    .unwrap_or_default()
}

pub fn geo_section_fingerprint(cfg: &SafetyConfigResp) -> String {
    serde_json::to_string(&cfg.geo).unwrap_or_default()
}

pub fn similarity_section_fingerprint(cfg: &SafetyConfigResp) -> String {
    serde_json::to_string(&cfg.similarity).unwrap_or_default()
}

pub fn age_legal_section_fingerprint(cfg: &SafetyConfigResp) -> String {
    serde_json::to_string(&(cfg.age_policy, cfg.age_gate_trigger, &cfg.legal)).unwrap_or_default()
}

pub fn providers_section_fingerprint(resp: &ProvidersResp) -> String {
    serde_json::to_string(&(resp.age_policy, &resp.providers)).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// 1. Access & Pricing Draft
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct AccessDraft {
    pub dirty: RwSignal<bool>,
    pub revision: RwSignal<u64>,
    pub base_snapshot: RwSignal<Option<String>>,
    pub conflict_revision: RwSignal<Option<u64>>,
    pub login_required: RwSignal<bool>,
    pub free_folders_text: RwSignal<String>,
    pub items_prices: RwSignal<[i64; 5]>,
    pub items_free: RwSignal<[i64; 5]>,
    pub plan_prices: RwSignal<[i64; 2]>,
    pub plan_views: RwSignal<[i64; 2]>,
    pub plan_searches: RwSignal<[i64; 2]>,
    pub signup_points: RwSignal<i64>,
    pub points_per_usd: RwSignal<i64>,
    pub minimum_topup: RwSignal<i64>,
    pub eth_deposit: RwSignal<String>,
    pub sol_deposit: RwSignal<String>,
}

impl AccessDraft {
    fn new() -> Self {
        Self {
            dirty: RwSignal::new(false),
            revision: RwSignal::new(0u64),
            base_snapshot: RwSignal::new(None),
            conflict_revision: RwSignal::new(None),
            login_required: RwSignal::new(true),
            free_folders_text: RwSignal::new(String::new()),
            items_prices: RwSignal::new([1i64, 5, 100, 10, 100]),
            items_free: RwSignal::new([0i64; 5]),
            plan_prices: RwSignal::new([20_000i64, 50_000]),
            plan_views: RwSignal::new([2_000i64, -1]),
            plan_searches: RwSignal::new([10i64, 50]),
            signup_points: RwSignal::new(3_000i64),
            points_per_usd: RwSignal::new(10_000i64),
            minimum_topup: RwSignal::new(1_000i64),
            eth_deposit: RwSignal::new(String::new()),
            sol_deposit: RwSignal::new(String::new()),
        }
    }

    pub fn hydrate(self, ov: &OverviewResp) {
        let a = &ov.access;
        self.revision.set(ov.revision);
        self.base_snapshot
            .set(Some(access_section_fingerprint(ov)));
        self.conflict_revision.set(None);
        self.login_required.set(a.login_required);
        self.free_folders_text.set(a.free_media_folders.join("\n"));
        let mut pr = [0i64; 5];
        let mut fr = [0i64; 5];
        for i in 0..5 {
            pr[i] = a.items[i].price;
            fr[i] = a.items[i].daily_free;
        }
        self.items_prices.set(pr);
        self.items_free.set(fr);
        self.plan_prices.set([a.plans[0].price, a.plans[1].price]);
        self.plan_views.set([
            a.plans[0].views.unwrap_or(-1),
            a.plans[1].views.unwrap_or(-1),
        ]);
        self.plan_searches
            .set([a.plans[0].searches, a.plans[1].searches]);
        self.signup_points.set(a.signup_points);
        self.points_per_usd.set(a.points_per_usd);
        self.minimum_topup.set(a.minimum_topup);
        self.eth_deposit.set(a.eth_deposit.clone());
        self.sol_deposit.set(a.sol_deposit.clone());
    }

    pub fn sync_dirty_from_server(self, ov: &OverviewResp) {
        let incoming = access_section_fingerprint(ov);
        let section_changed = self
            .base_snapshot
            .with_untracked(|base| base.as_deref() != Some(incoming.as_str()));
        let (next_rev, conflict_rev) =
            reconcile_dirty_revision(self.revision.get_untracked(), ov.revision, section_changed);
        self.revision.set(next_rev);
        self.conflict_revision.set(conflict_rev);
    }
}

// ---------------------------------------------------------------------------
// 2. Content Safety Policy Draft
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct EditablePolicyCard {
    pub key: u64,
    pub persisted: bool,
    pub collapsed: RwSignal<bool>,
    pub id: RwSignal<String>,
    pub grant_generation: RwSignal<u64>,
    pub enabled: RwSignal<bool>,
    pub priority: RwSignal<u16>,
    pub name: RwSignal<String>,
    pub preset: RwSignal<PlaceholderPreset>,
    pub match_draft: RwSignal<QueryBuilderDraft>,
    pub except_open: RwSignal<bool>,
    pub except_draft: RwSignal<QueryBuilderDraft>,
    pub default_tag_min: RwSignal<f32>,
    pub action: RwSignal<PolicyAction>,
    // Bypass Include (OR)
    pub include_switcher: RwSignal<bool>,
    pub include_click: RwSignal<bool>,
    pub include_live_admin: RwSignal<bool>,
    // Bypass Require (AND)
    pub require_gallery_login: RwSignal<bool>,
    pub require_age_18: RwSignal<bool>,
    pub require_current_terms: RwSignal<bool>,
    // Bypass Exclude (NOR)
    pub exclude_anonymous: RwSignal<bool>,
    pub exclude_countries_text: RwSignal<String>,
}

impl EditablePolicyCard {
    pub fn from_policy(pol: &ContentPolicy, persisted: bool, collapsed: bool) -> Self {
        let has_except = pol
            .except_expr
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        Self {
            key: alloc_key(),
            persisted,
            collapsed: RwSignal::new(collapsed),
            id: RwSignal::new(pol.id.clone()),
            grant_generation: RwSignal::new(pol.grant_generation.max(1)),
            enabled: RwSignal::new(pol.enabled),
            priority: RwSignal::new(pol.priority),
            name: RwSignal::new(pol.name.clone()),
            preset: RwSignal::new(pol.preset),
            match_draft: RwSignal::new(draft_from_expr(&pol.match_expr)),
            except_open: RwSignal::new(has_except),
            except_draft: RwSignal::new(draft_from_expr(
                pol.except_expr.as_deref().unwrap_or(""),
            )),
            default_tag_min: RwSignal::new(pol.default_tag_min),
            action: RwSignal::new(pol.action),
            include_switcher: RwSignal::new(pol.bypass.include_switcher),
            include_click: RwSignal::new(
                pol.action == PolicyAction::Blur && pol.bypass.include_click,
            ),
            include_live_admin: RwSignal::new(pol.bypass.include_live_admin),
            require_gallery_login: RwSignal::new(pol.bypass.require_gallery_login),
            require_age_18: RwSignal::new(pol.bypass.require_age_18),
            require_current_terms: RwSignal::new(pol.bypass.require_current_terms),
            exclude_anonymous: RwSignal::new(pol.bypass.exclude_anonymous),
            exclude_countries_text: RwSignal::new(pol.bypass.exclude_countries.join(", ")),
        }
    }

    pub fn to_policy(&self) -> ContentPolicy {
        let action = self.action.get_untracked();
        let match_expr = self
            .match_draft
            .with_untracked(|d| d.query.trim().to_string());
        // `except_open` controls UI panel visibility ONLY — collapsing the subpanel
        // must NEVER silently wipe an existing `except_expr` on Publish (Cycle 2 C-4).
        let ex = self
            .except_draft
            .with_untracked(|d| d.query.trim().to_string());
        let except_expr = (!ex.is_empty()).then_some(ex);

        ContentPolicy {
            id: self.id.get_untracked().trim().to_ascii_lowercase(),
            grant_generation: self.grant_generation.get_untracked().max(1),
            enabled: self.enabled.get_untracked(),
            priority: self.priority.get_untracked(),
            name: self.name.get_untracked().trim().to_string(),
            preset: self.preset.get_untracked(),
            match_expr,
            except_expr,
            default_tag_min: self.default_tag_min.get_untracked(),
            action,
            bypass: PolicyBypass {
                include_switcher: self.include_switcher.get_untracked(),
                include_click: action == PolicyAction::Blur && self.include_click.get_untracked(),
                include_live_admin: self.include_live_admin.get_untracked(),
                require_gallery_login: self.require_gallery_login.get_untracked(),
                require_age_18: self.require_age_18.get_untracked(),
                require_current_terms: self.require_current_terms.get_untracked(),
                exclude_anonymous: self.exclude_anonymous.get_untracked(),
                exclude_countries: parse_country_codes(&self.exclude_countries_text.get_untracked()),
            },
        }
    }

    /// Compact selector string for the folded 1-line policy header.
    pub fn selector_summary(&self) -> String {
        let raw = self.match_draft.with(|d| d.query.trim().to_string());
        let base = if raw.is_empty() {
            "No selector".to_string()
        } else {
            let mut chars = raw.chars();
            let prefix: String = chars.by_ref().take(54).collect();
            if chars.next().is_some() {
                format!("{prefix}…")
            } else {
                prefix
            }
        };
        if !self
            .except_draft
            .with(|d| d.query.trim().is_empty())
        {
            format!("{base} · +except")
        } else {
            base
        }
    }

    /// Compact bypass summary for the folded 1-line policy header (e.g. `Switcher · Login · 18+`).
    pub fn bypass_summary(&self) -> String {
        let action = self.action.get();
        let mut parts: Vec<String> = Vec::new();
        if self.include_switcher.get() {
            parts.push("Switcher".to_string());
        }
        if action == PolicyAction::Blur && self.include_click.get() {
            parts.push("Click".to_string());
        }
        if self.include_live_admin.get() {
            parts.push("Admin".to_string());
        }
        if parts.is_empty() {
            return "No bypass".to_string();
        }
        if self.require_gallery_login.get() {
            parts.push("Login".to_string());
        }
        if self.require_age_18.get() {
            parts.push("18+".to_string());
        }
        if self.require_current_terms.get() {
            parts.push("Terms".to_string());
        }
        if self.exclude_anonymous.get() {
            parts.push("No-Anon".to_string());
        }
        let excluded_geo = parse_country_codes(&self.exclude_countries_text.get()).len();
        if excluded_geo > 0 {
            parts.push(format!("-Geo({excluded_geo})"));
        }
        parts.join(" · ")
    }
}

#[derive(Clone, Copy)]
pub struct SafetyDraft {
    owner: StoredValue<Owner, LocalStorage>,
    pub dirty: RwSignal<bool>,
    pub hydrated_once: RwSignal<bool>,
    pub revision: RwSignal<u64>,
    pub base_snapshot: RwSignal<Option<String>>,
    pub conflict_revision: RwSignal<Option<u64>>,
    pub min_enforce_rev: RwSignal<u64>,
    pub safety_enabled: RwSignal<bool>,
    pub unclassified_mode: RwSignal<UnclassifiedMode>,
    pub fixed_blur_enabled: RwSignal<bool>,
    pub policy_cards: RwSignal<Vec<EditablePolicyCard>>,
    pub server_field_errors: RwSignal<Vec<FieldValidationError>>,
}

impl SafetyDraft {
    fn new(owner: StoredValue<Owner, LocalStorage>) -> Self {
        Self {
            owner,
            dirty: RwSignal::new(false),
            hydrated_once: RwSignal::new(false),
            revision: RwSignal::new(0u64),
            base_snapshot: RwSignal::new(None),
            conflict_revision: RwSignal::new(None),
            min_enforce_rev: RwSignal::new(0u64),
            safety_enabled: RwSignal::new(false),
            unclassified_mode: RwSignal::new(UnclassifiedMode::Placeholder),
            fixed_blur_enabled: RwSignal::new(false),
            policy_cards: RwSignal::new(Vec::new()),
            server_field_errors: RwSignal::new(Vec::new()),
        }
    }

    pub fn hydrate(self, cfg: &SafetyConfigResp, preserve_collapse: bool) {
        let prev_collapsed: HashMap<String, bool> = if preserve_collapse
            && self.hydrated_once.get_untracked()
        {
            self.policy_cards.with_untracked(|list| {
                list.iter()
                    .map(|c| (c.id.get_untracked(), c.collapsed.get_untracked()))
                    .collect()
            })
        } else {
            HashMap::new()
        };

        self.revision.set(cfg.revision);
        self.base_snapshot
            .set(Some(safety_section_fingerprint(cfg)));
        self.conflict_revision.set(None);
        self.min_enforce_rev.set(cfg.min_enforce_rev);
        self.safety_enabled.set(cfg.safety_enabled);
        self.unclassified_mode.set(cfg.unclassified_mode);
        self.fixed_blur_enabled.set(cfg.fixed_blur_enabled);

        let cards: Vec<EditablePolicyCard> = self.owner.with_value(|root| {
            root.with(|| {
                cfg.policies
                    .iter()
                    .map(|p| {
                        // Existing loaded rules default collapsed; preserve state after save.
                        let collapsed = prev_collapsed.get(&p.id).copied().unwrap_or(true);
                        EditablePolicyCard::from_policy(p, true, collapsed)
                    })
                    .collect()
            })
        });
        self.policy_cards.set(cards);
        self.server_field_errors.set(Vec::new());
        self.hydrated_once.set(true);
    }

    pub fn sync_dirty_from_server(self, cfg: &SafetyConfigResp) {
        let incoming = safety_section_fingerprint(cfg);
        let section_changed = self
            .base_snapshot
            .with_untracked(|base| base.as_deref() != Some(incoming.as_str()));
        let (next_rev, conflict_rev) =
            reconcile_dirty_revision(self.revision.get_untracked(), cfg.revision, section_changed);
        self.revision.set(next_rev);
        self.conflict_revision.set(conflict_rev);
        if !section_changed {
            self.min_enforce_rev.set(cfg.min_enforce_rev);
        }
    }

    /// Creates a new expanded policy card owned by `AdminApp`'s root reactive owner.
    pub fn push_new_policy(self, pol: &ContentPolicy) {
        let card = self
            .owner
            .with_value(|root| root.with(|| EditablePolicyCard::from_policy(pol, false, false)));
        self.policy_cards.update(|list| list.push(card));
    }
}

// ---------------------------------------------------------------------------
// 3. Similarity Defaults Draft & Geo-Blocking Draft (Independent Tabs)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct SimilarityDraft {
    pub dirty: RwSignal<bool>,
    pub revision: RwSignal<u64>,
    pub base_snapshot: RwSignal<Option<String>>,
    pub conflict_revision: RwSignal<Option<u64>>,
    pub dinov3_min: RwSignal<f32>,
    pub siglip2_min: RwSignal<f32>,
}

impl SimilarityDraft {
    fn new() -> Self {
        Self {
            dirty: RwSignal::new(false),
            revision: RwSignal::new(0u64),
            base_snapshot: RwSignal::new(None),
            conflict_revision: RwSignal::new(None),
            dinov3_min: RwSignal::new(0.0f32),
            siglip2_min: RwSignal::new(0.0f32),
        }
    }

    pub fn hydrate(self, cfg: &SafetyConfigResp) {
        self.revision.set(cfg.revision);
        self.base_snapshot
            .set(Some(similarity_section_fingerprint(cfg)));
        self.conflict_revision.set(None);
        self.dinov3_min.set(cfg.similarity.dinov3_min);
        self.siglip2_min.set(cfg.similarity.siglip2_min);
    }

    pub fn sync_dirty_from_server(self, cfg: &SafetyConfigResp) {
        let incoming = similarity_section_fingerprint(cfg);
        let section_changed = self
            .base_snapshot
            .with_untracked(|base| base.as_deref() != Some(incoming.as_str()));
        let (next_rev, conflict_rev) =
            reconcile_dirty_revision(self.revision.get_untracked(), cfg.revision, section_changed);
        self.revision.set(next_rev);
        self.conflict_revision.set(conflict_rev);
    }
}

#[derive(Clone, Copy)]
pub struct GeoDraft {
    pub dirty: RwSignal<bool>,
    pub revision: RwSignal<u64>,
    pub base_snapshot: RwSignal<Option<String>>,
    pub conflict_revision: RwSignal<Option<u64>>,
    pub countries_text: RwSignal<String>,
    pub block_unknown: RwSignal<bool>,
    pub block_tor: RwSignal<bool>,
}

impl GeoDraft {
    fn new() -> Self {
        Self {
            dirty: RwSignal::new(false),
            revision: RwSignal::new(0u64),
            base_snapshot: RwSignal::new(None),
            conflict_revision: RwSignal::new(None),
            countries_text: RwSignal::new(String::new()),
            block_unknown: RwSignal::new(false),
            block_tor: RwSignal::new(false),
        }
    }

    pub fn hydrate(self, cfg: &SafetyConfigResp) {
        self.revision.set(cfg.revision);
        self.base_snapshot
            .set(Some(geo_section_fingerprint(cfg)));
        self.conflict_revision.set(None);
        self.countries_text.set(cfg.geo.blocked_countries.join(", "));
        self.block_unknown.set(cfg.geo.block_unknown);
        self.block_tor.set(cfg.geo.block_tor);
    }

    pub fn sync_dirty_from_server(self, cfg: &SafetyConfigResp) {
        let incoming = geo_section_fingerprint(cfg);
        let section_changed = self
            .base_snapshot
            .with_untracked(|base| base.as_deref() != Some(incoming.as_str()));
        let (next_rev, conflict_rev) =
            reconcile_dirty_revision(self.revision.get_untracked(), cfg.revision, section_changed);
        self.revision.set(next_rev);
        self.conflict_revision.set(conflict_rev);
    }
}

// ---------------------------------------------------------------------------
// 4. Age & Legal Draft
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct AgeLegalDraft {
    pub dirty: RwSignal<bool>,
    pub revision: RwSignal<u64>,
    pub base_snapshot: RwSignal<Option<String>>,
    pub conflict_revision: RwSignal<Option<u64>>,
    pub age_policy: RwSignal<AgeVerificationPolicy>,
    pub age_gate_trigger: RwSignal<AgeGateTrigger>,
    pub terms_version: RwSignal<u32>,
    pub terms_digest: RwSignal<String>,
    pub terms_md: RwSignal<String>,
    pub privacy_md: RwSignal<String>,
    pub dmca_md: RwSignal<String>,
    pub content_policy_md: RwSignal<String>,
    pub notice_banner_enabled: RwSignal<bool>,
    pub notice_banner_md: RwSignal<String>,
    pub rta_meta_enabled: RwSignal<bool>,
    pub noindex_restricted: RwSignal<bool>,
}

impl AgeLegalDraft {
    fn new() -> Self {
        Self {
            dirty: RwSignal::new(false),
            revision: RwSignal::new(0u64),
            base_snapshot: RwSignal::new(None),
            conflict_revision: RwSignal::new(None),
            age_policy: RwSignal::new(AgeVerificationPolicy::Off),
            age_gate_trigger: RwSignal::new(AgeGateTrigger::Off),
            terms_version: RwSignal::new(1u32),
            terms_digest: RwSignal::new(String::new()),
            terms_md: RwSignal::new(String::new()),
            privacy_md: RwSignal::new(String::new()),
            dmca_md: RwSignal::new(String::new()),
            content_policy_md: RwSignal::new(String::new()),
            notice_banner_enabled: RwSignal::new(false),
            notice_banner_md: RwSignal::new(String::new()),
            rta_meta_enabled: RwSignal::new(false),
            noindex_restricted: RwSignal::new(false),
        }
    }

    pub fn hydrate(self, cfg: &SafetyConfigResp) {
        self.revision.set(cfg.revision);
        self.base_snapshot
            .set(Some(age_legal_section_fingerprint(cfg)));
        self.conflict_revision.set(None);
        self.age_policy.set(cfg.age_policy);
        self.age_gate_trigger.set(cfg.age_gate_trigger);
        self.terms_version.set(cfg.legal.terms_version);
        self.terms_digest.set(cfg.legal.terms_digest.clone());
        self.terms_md.set(cfg.legal.terms_md.clone());
        self.privacy_md.set(cfg.legal.privacy_md.clone());
        self.dmca_md.set(cfg.legal.dmca_md.clone());
        self.content_policy_md
            .set(cfg.legal.content_policy_md.clone());
        self.notice_banner_enabled
            .set(cfg.legal.notice_banner_enabled);
        self.notice_banner_md
            .set(cfg.legal.notice_banner_md.clone());
        self.rta_meta_enabled.set(cfg.legal.rta_meta_enabled);
        self.noindex_restricted.set(cfg.legal.noindex_restricted);
    }

    pub fn sync_dirty_from_server(self, cfg: &SafetyConfigResp) {
        let incoming = age_legal_section_fingerprint(cfg);
        let section_changed = self
            .base_snapshot
            .with_untracked(|base| base.as_deref() != Some(incoming.as_str()));
        let (next_rev, conflict_rev) =
            reconcile_dirty_revision(self.revision.get_untracked(), cfg.revision, section_changed);
        self.revision.set(next_rev);
        self.conflict_revision.set(conflict_rev);
    }
}

// ---------------------------------------------------------------------------
// 5. Auth Providers Draft
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct EditableProvider {
    pub id: AuthProviderId,
    pub supports_strict: bool,
    pub secret_field_name: Option<String>,
    pub has_client_secret: RwSignal<bool>,
    pub kid: RwSignal<Option<String>>,
    pub updated_at: RwSignal<Option<i64>>,
    pub updated_by: RwSignal<Option<String>>,
    pub enabled: RwSignal<bool>,
    pub display_name: RwSignal<String>,
    pub issuer: RwSignal<String>,
    pub public_client_id: RwSignal<String>,
    pub soft_birthday_check: RwSignal<bool>,
    pub secret_input: RwSignal<String>,
    pub clear_secret: RwSignal<bool>,
}

impl EditableProvider {
    pub fn from_view(v: &ProviderView) -> Self {
        Self {
            id: v.config.id,
            supports_strict: v.supports_strict_age_verification,
            secret_field_name: v.secret_field_name.clone(),
            has_client_secret: RwSignal::new(v.has_client_secret),
            kid: RwSignal::new(v.kid.clone()),
            updated_at: RwSignal::new(v.updated_at),
            updated_by: RwSignal::new(v.updated_by.clone()),
            enabled: RwSignal::new(v.config.enabled),
            display_name: RwSignal::new(v.config.display_name.clone().unwrap_or_default()),
            issuer: RwSignal::new(v.config.issuer.clone().unwrap_or_default()),
            public_client_id: RwSignal::new(v.config.public_client_id.clone().unwrap_or_default()),
            soft_birthday_check: RwSignal::new(v.config.soft_birthday_check),
            secret_input: RwSignal::new(String::new()),
            clear_secret: RwSignal::new(false),
        }
    }

    /// Updates all reactive signals IN PLACE from `v` (including resetting write-only
    /// secret inputs) so `<For key=|p| p.id.as_str()>` controls never become detached
    /// from the serialized draft rows after Save or Discard (F27).
    pub fn update_from_view(&self, v: &ProviderView) {
        self.has_client_secret.set(v.has_client_secret);
        self.kid.set(v.kid.clone());
        self.updated_at.set(v.updated_at);
        self.updated_by.set(v.updated_by.clone());
        self.enabled.set(v.config.enabled);
        self.display_name
            .set(v.config.display_name.clone().unwrap_or_default());
        self.issuer.set(v.config.issuer.clone().unwrap_or_default());
        self.public_client_id
            .set(v.config.public_client_id.clone().unwrap_or_default());
        self.soft_birthday_check.set(v.config.soft_birthday_check);
        self.secret_input.set(String::new());
        self.clear_secret.set(false);
    }

    pub fn to_update(&self, age_policy: AgeVerificationPolicy) -> ProviderUpdateItem {
        let opt = |s: String| {
            let t = s.trim().to_string();
            (!t.is_empty()).then_some(t)
        };
        let display_name = if self.id == AuthProviderId::OidcAgeAssurance {
            opt(self.display_name.get_untracked())
        } else {
            None
        };
        let issuer = if matches!(
            self.id,
            AuthProviderId::OidcAgeAssurance | AuthProviderId::EmailOtp
        ) {
            opt(self.issuer.get_untracked())
        } else {
            None
        };
        let public_client_id = if matches!(self.id, AuthProviderId::Siwe | AuthProviderId::Siws) {
            None
        } else if self.id == AuthProviderId::Telegram {
            opt(self
                .public_client_id
                .get_untracked()
                .trim()
                .trim_start_matches('@')
                .to_string())
        } else {
            opt(self.public_client_id.get_untracked())
        };
        let clear_secret = self.clear_secret.get_untracked();
        ProviderUpdateItem {
            id: self.id,
            enabled: self.enabled.get_untracked() && self.id.is_allowed_under(age_policy),
            display_name,
            issuer,
            public_client_id,
            soft_birthday_check: self.soft_birthday_check.get_untracked()
                && age_policy == AgeVerificationPolicy::SelfAttestation,
            secret_value: (!clear_secret)
                .then(|| opt(self.secret_input.get_untracked()))
                .flatten(),
            clear_secret,
        }
    }
}

#[derive(Clone, Copy)]
pub struct ProvidersDraft {
    owner: StoredValue<Owner, LocalStorage>,
    pub dirty: RwSignal<bool>,
    pub loaded: RwSignal<bool>,
    pub server_snapshot: RwSignal<Option<ProvidersResp>>,
    pub revision: RwSignal<u64>,
    pub base_snapshot: RwSignal<Option<String>>,
    pub conflict_revision: RwSignal<Option<u64>>,
    pub age_policy: RwSignal<AgeVerificationPolicy>,
    pub current_kid: RwSignal<String>,
    pub has_prev_key: RwSignal<bool>,
    pub public_origin: RwSignal<String>,
    pub rows: RwSignal<Vec<EditableProvider>>,
}

impl ProvidersDraft {
    fn new(owner: StoredValue<Owner, LocalStorage>) -> Self {
        Self {
            owner,
            dirty: RwSignal::new(false),
            loaded: RwSignal::new(false),
            server_snapshot: RwSignal::new(None),
            revision: RwSignal::new(0u64),
            base_snapshot: RwSignal::new(None),
            conflict_revision: RwSignal::new(None),
            age_policy: RwSignal::new(AgeVerificationPolicy::Off),
            current_kid: RwSignal::new(String::new()),
            has_prev_key: RwSignal::new(false),
            public_origin: RwSignal::new(String::new()),
            rows: RwSignal::new(Vec::new()),
        }
    }

    pub fn hydrate(self, resp: &ProvidersResp) {
        self.server_snapshot.set(Some(resp.clone()));
        self.revision.set(resp.revision);
        self.base_snapshot
            .set(Some(providers_section_fingerprint(resp)));
        self.conflict_revision.set(None);
        self.age_policy.set(resp.age_policy);
        self.current_kid.set(resp.current_kid.clone());
        self.has_prev_key.set(resp.has_prev_key);
        self.public_origin.set(resp.public_origin.clone());
        let updated_in_place = self.rows.with_untracked(|existing| {
            if existing.len() == resp.providers.len()
                && existing
                    .iter()
                    .zip(resp.providers.iter())
                    .all(|(r, v)| r.id == v.config.id)
            {
                for (row, view) in existing.iter().zip(resp.providers.iter()) {
                    row.update_from_view(view);
                }
                true
            } else {
                false
            }
        });
        if !updated_in_place {
            let built = self.owner.with_value(|root| {
                root.with(|| {
                    resp.providers
                        .iter()
                        .map(EditableProvider::from_view)
                        .collect()
                })
            });
            self.rows.set(built);
        }
        self.loaded.set(true);
    }

    /// Syncs server-derived metadata while preserving optimistic-concurrency
    /// conflict detection: only fast-forwards `revision` when neither `age_policy`
    /// nor provider configs/secrets changed on the server; otherwise keeps
    /// `revision` pinned to the draft's base revision and sets `conflict_revision`.
    pub fn sync_server_metadata(self, resp: &ProvidersResp) {
        self.server_snapshot.set(Some(resp.clone()));
        let prev_rev = self.revision.get_untracked();
        let incoming = providers_section_fingerprint(resp);
        let section_changed = self
            .base_snapshot
            .with_untracked(|base| base.as_deref() != Some(incoming.as_str()));
        let (next_rev, conflict_rev) =
            reconcile_dirty_revision(prev_rev, resp.revision, section_changed);
        self.revision.set(next_rev);
        self.conflict_revision.set(conflict_rev);
        self.current_kid.set(resp.current_kid.clone());
        self.has_prev_key.set(resp.has_prev_key);
        self.public_origin.set(resp.public_origin.clone());
        if resp.revision == prev_rev {
            // Same settings revision (e.g. secret key rotation updated `kid`/`updated_at`
            // without publishing a new revision): refresh baseline metadata safely.
            self.base_snapshot.set(Some(incoming));
        }
        if !section_changed || resp.revision == prev_rev {
            self.age_policy.set(resp.age_policy);
            self.rows.with_untracked(|rows| {
                for row in rows {
                    if !row.id.is_allowed_under(resp.age_policy) {
                        row.enabled.set(false);
                    }
                    if resp.age_policy != AgeVerificationPolicy::SelfAttestation {
                        row.soft_birthday_check.set(false);
                    }
                    if let Some(view) = resp.providers.iter().find(|v| v.config.id == row.id) {
                        row.has_client_secret.set(view.has_client_secret);
                        row.kid.set(view.kid.clone());
                        row.updated_at.set(view.updated_at);
                        row.updated_by.set(view.updated_by.clone());
                    }
                }
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Root Context Store
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct AdminDraftStore {
    pub access: AccessDraft,
    pub safety: SafetyDraft,
    pub geo: GeoDraft,
    pub similarity: SimilarityDraft,
    pub age_legal: AgeLegalDraft,
    pub providers: ProvidersDraft,
}

impl AdminDraftStore {
    pub fn new() -> Self {
        let owner = StoredValue::new_local(
            Owner::current().expect("AdminDraftStore must be initialized inside AdminApp"),
        );
        Self {
            access: AccessDraft::new(),
            safety: SafetyDraft::new(owner),
            geo: GeoDraft::new(),
            similarity: SimilarityDraft::new(),
            age_legal: AgeLegalDraft::new(),
            providers: ProvidersDraft::new(owner),
        }
    }

    pub fn is_tab_dirty(self, tab: AdminTab) -> bool {
        match tab {
            AdminTab::Access => self.access.dirty.get(),
            AdminTab::Safety => self.safety.dirty.get(),
            AdminTab::Geo => self.geo.dirty.get(),
            AdminTab::Similarity => self.similarity.dirty.get(),
            AdminTab::AgeLegal => self.age_legal.dirty.get(),
            AdminTab::Providers => self.providers.dirty.get(),
            AdminTab::Accounts | AdminTab::Reports => false,
        }
    }
}

impl Default for AdminDraftStore {
    fn default() -> Self {
        Self::new()
    }
}

pub fn provide_admin_drafts() -> AdminDraftStore {
    let store = AdminDraftStore::new();
    provide_context(store);
    store
}

pub fn use_admin_drafts() -> AdminDraftStore {
    expect_context::<AdminDraftStore>()
}

#[cfg(test)]
mod tests {
    use site_access::{
        AuthProviderPublicConfig, GeoPolicy, LegalDocConfig, SimilarityDefaults,
    };

    use super::*;
    use crate::api::{
        AccessPolicy, AccountsSummary, ItemPricing, PaymentsSummary, PlanTerms, SafetyOverview,
    };

    fn sample_safety(rev: u64, policies: Vec<ContentPolicy>) -> SafetyConfigResp {
        SafetyConfigResp {
            schema_version: 3,
            revision: rev,
            min_enforce_rev: rev,
            policy_digest: "d".into(),
            vocab_digest: "v".into(),
            activation_status: "active".into(),
            safety_enabled: true,
            policies,
            presets: Vec::new(),
            unclassified_mode: UnclassifiedMode::Placeholder,
            fixed_blur_enabled: false,
            age_policy: AgeVerificationPolicy::Off,
            age_gate_trigger: AgeGateTrigger::Off,
            similarity: SimilarityDefaults {
                dinov3_min: 0.25,
                siglip2_min: 0.25,
            },
            geo: GeoPolicy::default(),
            legal: LegalDocConfig::default(),
            legacy_unclassified_note: String::new(),
            legacy_upgrade_notice: None,
        }
    }

    fn sample_overview(rev: u64, login_required: bool) -> OverviewResp {
        OverviewResp {
            admin_email: "admin@example.com".into(),
            schema_version: 3,
            revision: rev,
            min_enforce_rev: rev,
            policy_digest: "d".into(),
            vocab_digest: "v".into(),
            activation_status: "active".into(),
            access: AccessPolicy {
                login_required,
                free_media_folders: Vec::new(),
                items: [ItemPricing {
                    price: 1,
                    daily_free: 0,
                }; 5],
                plans: [
                    PlanTerms {
                        price: 20_000,
                        views: Some(2_000),
                        searches: 10,
                    },
                    PlanTerms {
                        price: 50_000,
                        views: None,
                        searches: 50,
                    },
                ],
                signup_points: 3_000,
                points_per_usd: 10_000,
                minimum_topup: 1_000,
                eth_deposit: String::new(),
                sol_deposit: String::new(),
            },
            safety: SafetyOverview {
                safety_enabled: true,
                policy_count: 0,
                active_switcher_count: 0,
                active_blur_count: 0,
                age_policy: AgeVerificationPolicy::Off,
                age_gate_trigger: AgeGateTrigger::Off,
                blocked_country_count: 0,
                fixed_blur_enabled: false,
            },
            accounts_summary: AccountsSummary::default(),
            payments_summary: PaymentsSummary::default(),
            open_report_count: 0,
            legacy_unclassified_note: String::new(),
            legacy_upgrade_notice: None,
        }
    }

    #[test]
    fn dirty_draft_pins_base_revision_when_same_section_changes_on_refresh() {
        let rev5 = sample_safety(5, Vec::new());
        let base_fp = safety_section_fingerprint(&rev5);

        // Another admin publishes a new safety restriction at rev 6.
        let mut pol = compact_safety_presets().into_iter().next().unwrap();
        pol.enabled = true;
        let rev6_safety_changed = sample_safety(6, vec![pol]);
        let changed = safety_section_fingerprint(&rev6_safety_changed) != base_fp;
        assert!(changed);

        // Dirty safety draft MUST stay pinned at base rev 5 and surface conflict rev 6
        // so submitting triggers server-side 409 instead of erasing rev 6's restriction.
        assert_eq!(reconcile_dirty_revision(5, 6, changed), (5, Some(6)));
        // Same-revision metadata refreshes (e.g. secret key rotation) do not create a rev conflict.
        assert_eq!(reconcile_dirty_revision(5, 5, true), (5, None));
    }

    #[test]
    fn dirty_draft_fast_forwards_when_only_unrelated_section_changed() {
        let rev5 = sample_safety(5, Vec::new());
        let base_safety_fp = safety_section_fingerprint(&rev5);
        let base_geo_fp = geo_section_fingerprint(&rev5);

        // Another tab saves Geo at rev 6 without changing Safety policies.
        let mut rev6_geo_only = sample_safety(6, Vec::new());
        rev6_geo_only.geo.blocked_countries = vec!["KP".into()];

        let safety_changed = safety_section_fingerprint(&rev6_geo_only) != base_safety_fp;
        let geo_changed = geo_section_fingerprint(&rev6_geo_only) != base_geo_fp;
        assert!(!safety_changed);
        assert!(geo_changed);

        assert_eq!(reconcile_dirty_revision(5, 6, safety_changed), (6, None));
        assert_eq!(reconcile_dirty_revision(5, 6, geo_changed), (5, Some(6)));
    }

    #[test]
    fn access_and_providers_fingerprints_detect_concurrent_edits() {
        let ov1 = sample_overview(1, true);
        let ov2_same = sample_overview(2, true);
        let ov2_diff = sample_overview(2, false);
        assert_eq!(
            access_section_fingerprint(&ov1),
            access_section_fingerprint(&ov2_same)
        );
        assert_ne!(
            access_section_fingerprint(&ov1),
            access_section_fingerprint(&ov2_diff)
        );

        let pv = ProviderView {
            config: AuthProviderPublicConfig {
                id: AuthProviderId::Siwe,
                enabled: true,
                display_name: None,
                issuer: None,
                public_client_id: None,
                soft_birthday_check: false,
            },
            supports_strict_age_verification: false,
            allowed_under_age_policy: true,
            secret_field_name: None,
            has_client_secret: false,
            kid: None,
            updated_at: None,
            updated_by: None,
        };
        let p1 = ProvidersResp {
            ok: true,
            unchanged: false,
            pending_activation: false,
            activation_status: "active".into(),
            revision: 3,
            min_enforce_rev: 3,
            policy_digest: "d".into(),
            digest: "d".into(),
            age_policy: AgeVerificationPolicy::Off,
            current_kid: "k1".into(),
            has_prev_key: false,
            public_origin: "https://example.com".into(),
            providers: vec![pv.clone()],
        };
        let mut p2 = p1.clone();
        p2.revision = 4;
        assert_eq!(
            providers_section_fingerprint(&p1),
            providers_section_fingerprint(&p2)
        );
        p2.providers[0].config.enabled = false;
        assert_ne!(
            providers_section_fingerprint(&p1),
            providers_section_fingerprint(&p2)
        );
    }
}
