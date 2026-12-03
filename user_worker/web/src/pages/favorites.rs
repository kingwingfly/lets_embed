//! `/user/favorites` — Favorites gallery reusing `lets-embed-ui` components
//! (`FloatingHeader`, `DensityPicker`, `MasonryGallery`, `Lightbox`, `Viewer`,
//! `ReportDialog`, `ToastHost`) with Policy v3 `Clear` / `Blurred` / `Placeholder`
//! mask support, object-bound click-to-reveal (`POST /api/safety/reveal`), and
//! cross-tab `BroadcastChannel` media eviction on logout/opt-out/policy changes.

use std::collections::{HashMap, HashSet};

use leptos::{prelude::*, task::spawn_local};
use lets_embed_ui::{
    AuthorChip, Density, DensityPicker, FloatingHeader, GalleryBlurMode, GalleryCard,
    GalleryCardKind, GalleryMask, GalleryMaskPreset, GalleryMedia, GalleryMediaKind, HeaderVariant,
    Lightbox, LightboxAlbum, LikeTargetKind, MasonryGallery, ReportDialog, ReportSubmission,
    ReportTargetKind, ToastStore, Viewer, ViewerItem, browser::wipe_media_elements_in,
    use_toast_store,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{
    self, HiddenStatusResp, HiddenSyncEvent, HiddenToggleResp, LikeRow, LikesResp, MeResp,
    RevealResponse,
};

const REVEAL_SENTINEL_PREFIX: &str = "__reveal__:";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FavFilter {
    All,
    Post,
    Image,
    Video,
}

impl FavFilter {
    const fn as_query(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Post => Some("post"),
            Self::Image => Some("image"),
            Self::Video => Some("video"),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Post => "Posts",
            Self::Image => "Images",
            Self::Video => "Videos",
        }
    }
}

const SKELETON_ASPECTS: [&str; 10] = [
    "aspect-ratio: 4 / 5;",
    "aspect-ratio: 1 / 1;",
    "aspect-ratio: 4 / 3;",
    "aspect-ratio: 3 / 4;",
    "aspect-ratio: 5 / 4;",
    "aspect-ratio: 3 / 4;",
    "aspect-ratio: 1 / 1;",
    "aspect-ratio: 4 / 5;",
    "aspect-ratio: 4 / 3;",
    "aspect-ratio: 5 / 6;",
];

/// Exclusive display state for the Favorites gallery region.
///
/// Guarantees that `Empty` is NEVER rendered before an initial or tab-switch
/// load has completed cleanly (both `/user/api/likes` and `/api/like_previews`)
/// with zero errors and zero remaining items.
#[derive(Clone, Debug, PartialEq, Eq)]
enum FavoritesViewState {
    Loading,
    Error(String),
    Empty,
    Ready,
}

/// Pure, atomic lifecycle state for `/user/favorites` loading, multi-step
/// preview hydration, pagination, filter tabs, and stale-response cancellation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FavoritesLoadState {
    filter: FavFilter,
    request_seq: u64,
    has_loaded: bool,
    loading: bool,
    previews_pending: bool,
    loading_more: bool,
    error: Option<String>,
}

impl FavoritesLoadState {
    /// Initial frame-0 state before `Effect` / `spawn_local` runs:
    /// `loading = true` and `has_loaded = false` so `Empty` is impossible on mount.
    fn initial() -> Self {
        Self {
            filter: FavFilter::All,
            request_seq: 0,
            has_loaded: false,
            loading: true,
            previews_pending: false,
            loading_more: false,
            error: None,
        }
    }

    fn begin_full_load(&mut self, filter: FavFilter) -> u64 {
        self.request_seq = self.request_seq.wrapping_add(1);
        self.filter = filter;
        self.has_loaded = false;
        self.loading = true;
        self.previews_pending = false;
        self.loading_more = false;
        self.error = None;
        self.request_seq
    }

    fn begin_append_load(&mut self) -> Option<u64> {
        if self.loading || self.loading_more || self.previews_pending {
            return None;
        }
        self.request_seq = self.request_seq.wrapping_add(1);
        self.loading_more = true;
        Some(self.request_seq)
    }

    fn mark_previews_pending(&mut self, seq: u64, append: bool) -> bool {
        if self.request_seq != seq {
            return false;
        }
        if !append {
            self.previews_pending = true;
        }
        true
    }

    fn finish_full_load_ok(&mut self, seq: u64) -> bool {
        if self.request_seq != seq {
            return false;
        }
        self.has_loaded = true;
        self.loading = false;
        self.previews_pending = false;
        self.loading_more = false;
        self.error = None;
        true
    }

    fn finish_append_load_ok(&mut self, seq: u64) -> bool {
        if self.request_seq != seq {
            return false;
        }
        self.loading_more = false;
        true
    }

    fn finish_load_err(&mut self, seq: u64, append: bool, message: String) -> bool {
        if self.request_seq != seq {
            return false;
        }
        if append {
            self.loading_more = false;
        } else {
            self.error = Some(message);
            self.has_loaded = false;
            self.previews_pending = false;
            self.loading = false;
            self.loading_more = false;
        }
        true
    }

    fn begin_logout_redirect(&mut self) {
        self.request_seq = self.request_seq.wrapping_add(1);
        self.has_loaded = false;
        self.loading = true;
        self.previews_pending = false;
        self.loading_more = false;
        self.error = None;
    }

    fn is_current_request(&self, seq: u64) -> bool {
        self.request_seq == seq
    }

    fn view_state(&self, card_count: usize, has_next_cursor: bool) -> FavoritesViewState {
        if self.loading || self.previews_pending {
            return FavoritesViewState::Loading;
        }
        if let Some(err) = &self.error
            && (card_count == 0 || !self.has_loaded)
        {
            return FavoritesViewState::Error(err.clone());
        }
        if !self.has_loaded {
            return FavoritesViewState::Loading;
        }
        if card_count > 0 || has_next_cursor {
            FavoritesViewState::Ready
        } else {
            FavoritesViewState::Empty
        }
    }
}

const fn loading_label(filter: FavFilter) -> &'static str {
    match filter {
        FavFilter::All => "Loading your favorites\u{2026}",
        FavFilter::Post => "Loading your favorite posts\u{2026}",
        FavFilter::Image => "Loading your favorite images\u{2026}",
        FavFilter::Video => "Loading your favorite videos\u{2026}",
    }
}

const fn empty_state_copy(filter: FavFilter) -> (&'static str, &'static str) {
    match filter {
        FavFilter::All => (
            "No favorites saved yet",
            "Click the heart on any post, image, or video in the gallery to save it here.",
        ),
        FavFilter::Post => (
            "No favorite posts yet",
            "You haven\u{2019}t saved any posts yet. Switch back to All or explore the gallery to bookmark posts.",
        ),
        FavFilter::Image => (
            "No favorite images yet",
            "You haven\u{2019}t saved any images yet. Switch back to All or explore the gallery to bookmark images.",
        ),
        FavFilter::Video => (
            "No favorite videos yet",
            "You haven\u{2019}t saved any videos yet. Switch back to All or explore the gallery to bookmark videos.",
        ),
    }
}

fn encode_reveal_rule_id(kind: GalleryMediaKind, asset_id: i64, policy_rev: u64) -> String {
    let k = match kind {
        GalleryMediaKind::Image => "image",
        GalleryMediaKind::Video => "video",
    };
    format!("{REVEAL_SENTINEL_PREFIX}{k}:{asset_id}:{policy_rev}")
}

fn parse_reveal_rule_id(rule_id: &str) -> Option<(&'static str, i64, u64)> {
    let rest = rule_id.strip_prefix(REVEAL_SENTINEL_PREFIX)?;
    let mut parts = rest.split(':');
    let kind = match parts.next()? {
        "image" => "image",
        "video" => "video",
        _ => return None,
    };
    let asset_id = parts.next()?.parse::<i64>().ok()?;
    let policy_rev = parts.next()?.parse::<u64>().ok()?;
    Some((kind, asset_id, policy_rev))
}

fn display_name_from_raw(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.rsplit_once('/') {
        Some((_, tail)) => {
            let tail = tail.trim();
            if tail.is_empty() {
                Some(trimmed)
            } else {
                Some(tail)
            }
        }
        None => Some(trimmed),
    }
}

/// Extract display title for a preview JSON item: prefer non-empty `"title"`,
/// then fall back to `"name"` (display basename after last `/` if non-empty,
/// else full trimmed name), or empty string so `MediaTile` falls back to `#{id}`.
fn extract_media_title(val: &Value) -> String {
    if let Some(title) = val
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return title.to_string();
    }
    val.get("name")
        .and_then(Value::as_str)
        .and_then(display_name_from_raw)
        .unwrap_or_default()
        .to_string()
}

/// Parse a flexible `/api/like_previews` or `/api/post_images` JSON item into
/// a `lets_embed_ui::GalleryMedia`, supporting Policy v3 (`clear` / `blurred` /
/// `placeholder`) as well as legacy (`locked` / `spoiler`) shapes.
fn parse_media_value(val: &Value, fallback_id: i64, fallback_kind: GalleryMediaKind) -> GalleryMedia {
    let id = val
        .get("id")
        .or_else(|| val.get("asset_id"))
        .and_then(Value::as_i64)
        .unwrap_or(fallback_id);
    let width = val.get("width").and_then(Value::as_i64).unwrap_or(400) as i32;
    let height = val.get("height").and_then(Value::as_i64).unwrap_or(300) as i32;
    let duration_secs = val
        .get("duration")
        .or_else(|| val.get("duration_secs"))
        .and_then(Value::as_i64)
        .map(|d| d as i32);
    let kind = match val.get("kind").and_then(Value::as_str) {
        Some("video") => GalleryMediaKind::Video,
        Some("image") => GalleryMediaKind::Image,
        _ => fallback_kind,
    };

    match val.get("state").and_then(Value::as_str) {
        Some("placeholder") | Some("locked") => {
            let mask_val = val.get("mask").unwrap_or(val);
            let rule_id = mask_val
                .get("policy_id")
                .or_else(|| mask_val.get("rule_id"))
                .and_then(Value::as_str)
                .unwrap_or("restricted")
                .to_string();
            let label = mask_val
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("Restricted Content")
                .to_string();
            let preset = mask_val
                .get("preset")
                .and_then(Value::as_str)
                .map(GalleryMaskPreset::parse)
                .unwrap_or(GalleryMaskPreset::Custom);
            GalleryMedia::Locked {
                id,
                kind,
                width,
                height,
                mask: GalleryMask {
                    rule_id,
                    label,
                    preset,
                    reason: mask_val
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    requires_login: mask_val
                        .get("requires_login")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    requires_age: mask_val
                        .get("requires_age")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    requires_terms: mask_val
                        .get("requires_terms")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    cta_label: mask_val
                        .get("cta_label")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                },
            }
        }
        Some("blurred") => {
            let label = val
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("Blurred Content")
                .to_string();
            let preset = val
                .get("preset")
                .and_then(Value::as_str)
                .map(GalleryMaskPreset::parse)
                .unwrap_or(GalleryMaskPreset::Sensitive);
            let can_click_reveal = val
                .get("can_click_reveal")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let policy_rev = val.get("policy_rev").and_then(Value::as_u64).unwrap_or(0);
            let (rule_id, reason, cta_label) = if can_click_reveal {
                (
                    encode_reveal_rule_id(kind, id, policy_rev),
                    Some("Blurred by content policy. Click below to reveal this item.".into()),
                    Some("Click to reveal".into()),
                )
            } else {
                (
                    val.get("matched_policy_ids")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                        .unwrap_or("blurred")
                        .to_string(),
                    Some("Blurred by content safety policy. Manage switchers in Account.".into()),
                    None,
                )
            };
            GalleryMedia::Locked {
                id,
                kind,
                width,
                height,
                mask: GalleryMask {
                    rule_id,
                    label,
                    preset,
                    reason,
                    requires_login: false,
                    requires_age: false,
                    requires_terms: false,
                    cta_label,
                },
            }
        }
        Some("spoiler") => {
            let preview_url = val
                .get("preview_url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let reveal_url = val
                .get("reveal_url")
                .or_else(|| val.get("url"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let blur_mode = match val.get("blur_mode").and_then(Value::as_str) {
                Some("css_courtesy") => GalleryBlurMode::CssCourtesy,
                _ => GalleryBlurMode::ServerTransform,
            };
            GalleryMedia::Spoiler {
                id,
                kind,
                width,
                height,
                preview_url,
                reveal_url,
                alt: val
                    .get("alt")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                duration_secs,
                rule_id: val
                    .get("rule_id")
                    .and_then(Value::as_str)
                    .unwrap_or("spoiler")
                    .to_string(),
                label: val
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("Spoiler")
                    .to_string(),
                preset: val
                    .get("preset")
                    .and_then(Value::as_str)
                    .map(GalleryMaskPreset::parse)
                    .unwrap_or(GalleryMaskPreset::Sensitive),
                blur_mode,
            }
        }
        Some("clear") => {
            let url = val
                .get("url")
                .or_else(|| val.get("media_url"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_default();
            GalleryMedia::Clear {
                id,
                kind,
                width,
                height,
                url,
                alt: val
                    .get("alt")
                    .or_else(|| val.get("title"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        val.get("name")
                            .and_then(Value::as_str)
                            .and_then(display_name_from_raw)
                    })
                    .unwrap_or_default()
                    .to_string(),
                duration_secs,
            }
        }
        // Fail closed on missing or unrecognized preview `state` so unknown future
        // policy variants can never silently render as `Clear`.
        _ => GalleryMedia::Locked {
            id,
            kind,
            width,
            height,
            mask: GalleryMask {
                rule_id: "restricted".to_string(),
                label: "Restricted Content".to_string(),
                preset: GalleryMaskPreset::Custom,
                reason: Some(
                    "This media is unavailable under the current safety policy.".to_string(),
                ),
                requires_login: false,
                requires_age: false,
                requires_terms: false,
                cta_label: None,
            },
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RevealedEntry {
    url: String,
    policy_rev: u64,
    expires_at: u64,
}

fn now_epoch_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0).max(0.0) as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HiddenStatusFetchResult {
    hidden: HashSet<String>,
    confirmed_keys: HashSet<String>,
    unauthorized: bool,
}

/// Merge authoritative hidden-status chunks into `existing` without ever marking
/// keys from failed chunks as unhidden.
fn merge_hidden_status_update(existing: &mut HashSet<String>, fetched: &HiddenStatusFetchResult) {
    for k in &fetched.confirmed_keys {
        if fetched.hidden.contains(k) {
            existing.insert(k.clone());
        } else {
            existing.remove(k);
        }
    }
}

async fn fetch_hidden_status(keys: &[String]) -> HiddenStatusFetchResult {
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for k in keys {
        if seen.insert(k.clone()) {
            unique.push(k.clone());
        }
    }
    let mut out = HiddenStatusFetchResult::default();
    for chunk in unique.chunks(90) {
        let joined = chunk.join(",");
        let url = format!("/user/api/hidden/status?items={joined}");
        match api::get_json::<HiddenStatusResp>(&url).await {
            Ok(resp) => {
                for k in chunk {
                    out.confirmed_keys.insert(k.clone());
                }
                for item in resp.hidden {
                    out.hidden.insert(item);
                }
            }
            Err(e) if e.status == 401 => {
                out.unauthorized = true;
                break;
            }
            Err(_) => {
                // Leave keys in this failed chunk out of `confirmed_keys` so callers
                // preserve any existing hidden state instead of treating them as unhidden.
            }
        }
    }
    out
}

/// Project an ephemeral click-to-reveal URL onto a Policy v3 `GalleryMedia::Locked`
/// asset WITHOUT mutating the underlying base projection.
///
/// Security invariants:
/// 1. If `item_or_parent_hidden` is true, the item remains `GalleryMedia::Locked`.
/// 2. The revealed entry MUST match the card's exact `policy_rev` and be unexpired
///    (`expires_at > now_secs`).
/// 3. Hiding evicts the entry so unhiding NEVER restores the revealed URL without
///    an explicit fresh click-to-reveal.
fn project_revealed_media(
    media: &GalleryMedia,
    alt_fallback: &str,
    item_or_parent_hidden: bool,
    revealed: &HashMap<(GalleryMediaKind, i64), RevealedEntry>,
    now_secs: u64,
) -> GalleryMedia {
    if !item_or_parent_hidden
        && let GalleryMedia::Locked {
            id,
            kind,
            width,
            height,
            mask,
        } = media
        && let Some((_, _, expected_policy_rev)) = parse_reveal_rule_id(&mask.rule_id)
        && let Some(entry) = revealed.get(&(*kind, *id))
        && entry.policy_rev == expected_policy_rev
        && entry.expires_at > now_secs
    {
        return GalleryMedia::Clear {
            id: *id,
            kind: *kind,
            width: *width,
            height: *height,
            url: entry.url.clone(),
            alt: alt_fallback.to_string(),
            duration_secs: None,
        };
    }
    media.clone()
}

fn media_kind_str(kind: GalleryMediaKind) -> &'static str {
    match kind {
        GalleryMediaKind::Image => "image",
        GalleryMediaKind::Video => "video",
    }
}

fn effective_viewer_post_id(viewer_open: bool, viewer_post_id: Option<i64>) -> Option<i64> {
    if viewer_open { viewer_post_id } else { None }
}

fn should_clear_hidden_keys_on_invalidation(reason: &str) -> bool {
    matches!(reason, "logout" | "account_change")
}

/// Apply cross-tab `HiddenSyncEvent::Items` deltas ONLY when BOTH the local confirmed
/// `current_user_id` and the incoming event `user_id` are present and identical.
fn should_apply_hidden_items_delta(cur_uid: Option<&str>, ev_uid: Option<&str>) -> bool {
    matches!(
        (
            cur_uid.map(str::trim).filter(|s| !s.is_empty()),
            ev_uid.map(str::trim).filter(|s| !s.is_empty()),
        ),
        (Some(cur), Some(ev)) if cur == ev
    )
}

/// Restore stashed `hidden_keys` after an `account_change` invalidation ONLY when `/me`
/// confirms the exact same authenticated `user_id` (e.g. wallet linking), discarding them
/// whenever the account switched or signed out.
fn restore_stashed_hidden_if_same_uid(
    stashed: Option<(String, HashSet<String>)>,
    confirmed_uid: Option<&str>,
) -> Option<HashSet<String>> {
    let (prev_uid, keys) = stashed?;
    let cur = confirmed_uid?.trim();
    if !cur.is_empty() && cur == prev_uid {
        Some(keys)
    } else {
        None
    }
}

/// Capture originating parent post ID(s) when dispatching a Policy v3 click-to-reveal so
/// closing the viewer/lightbox, changing filters, and hiding a parent post mid-request still
/// blocks caching the clear URL on completion. When triggered from the grid where multiple
/// posts can share the same cover asset, captures ALL matching grid post IDs fail-closed.
fn capture_reveal_origin_post_ids(
    media_kind: GalleryMediaKind,
    asset_id: i64,
    viewer_open: bool,
    viewer_post_id: Option<i64>,
    album: Option<&LightboxAlbum>,
    cards: &[GalleryCard],
) -> Vec<i64> {
    if let Some(pid) = effective_viewer_post_id(viewer_open, viewer_post_id) {
        return vec![pid];
    }
    if let Some(alb) = album {
        let in_album = match media_kind {
            GalleryMediaKind::Image => alb.images.iter().any(|im| im.id == asset_id),
            GalleryMediaKind::Video => alb.videos.iter().any(|v| v.id() == asset_id),
        };
        if in_album {
            return vec![alb.post_id];
        }
    }
    let mut ids = Vec::new();
    for c in cards {
        if c.kind == GalleryCardKind::Post
            && c.media.kind() == media_kind
            && c.media.id() == asset_id
            && !ids.contains(&c.id)
        {
            ids.push(c.id);
        }
    }
    ids
}

fn is_reveal_blocked_by_hidden(
    media_kind: GalleryMediaKind,
    asset_id: i64,
    hidden_keys: &HashSet<String>,
    cards: &[GalleryCard],
    album: Option<&LightboxAlbum>,
    viewer_post_id: Option<i64>,
    origin_post_ids: &[i64],
) -> bool {
    let item_key = format!("{}:{asset_id}", media_kind_str(media_kind));
    if hidden_keys.contains(&item_key) {
        return true;
    }
    if origin_post_ids
        .iter()
        .any(|pid| hidden_keys.contains(&format!("post:{pid}")))
    {
        return true;
    }
    if let Some(pid) = viewer_post_id
        && hidden_keys.contains(&format!("post:{pid}"))
    {
        return true;
    }
    if let Some(alb) = album {
        let alb_post_hidden = alb.hidden || hidden_keys.contains(&format!("post:{}", alb.post_id));
        if alb_post_hidden {
            let in_album = match media_kind {
                GalleryMediaKind::Image => alb.images.iter().any(|im| im.id == asset_id),
                GalleryMediaKind::Video => alb.videos.iter().any(|v| v.id() == asset_id),
            };
            if in_album {
                return true;
            }
        }
    }
    cards.iter().any(|c| {
        c.kind == GalleryCardKind::Post
            && c.media.kind() == media_kind
            && c.media.id() == asset_id
            && (c.hidden || hidden_keys.contains(&c.key))
    })
}

#[derive(Clone, Debug)]
struct PendingRevealGuard {
    item_key: String,
    parent_post_ids: Vec<i64>,
    invalidated: bool,
}

fn invalidate_pending_reveals_for_key(
    pending_reveals: &mut HashMap<u64, PendingRevealGuard>,
    kind_str: &str,
    target_id: i64,
) {
    let key = format!("{kind_str}:{target_id}");
    for guard in pending_reveals.values_mut() {
        if guard.item_key == key
            || (kind_str == "post" && guard.parent_post_ids.contains(&target_id))
        {
            guard.invalidated = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_hidden_to_signals(
    kind_str: &str,
    target_id: i64,
    is_hidden: bool,
    hidden_keys: RwSignal<HashSet<String>>,
    base_cards: RwSignal<Vec<GalleryCard>>,
    base_album: RwSignal<Option<LightboxAlbum>>,
    base_viewer_items: RwSignal<Vec<ViewerItem>>,
    revealed_urls: RwSignal<HashMap<(GalleryMediaKind, i64), RevealedEntry>>,
    pending_reveals: StoredValue<HashMap<u64, PendingRevealGuard>>,
) {
    let key = format!("{kind_str}:{target_id}");
    let _ = hidden_keys.try_update(|set| {
        if is_hidden {
            set.insert(key.clone());
        } else {
            set.remove(&key);
        }
    });

    if is_hidden {
        let _ = pending_reveals.try_update_value(|map| {
            invalidate_pending_reveals_for_key(map, kind_str, target_id);
        });
    }

    let mut evict_revealed: Vec<(GalleryMediaKind, i64)> = Vec::new();
    if is_hidden {
        match kind_str {
            "image" => evict_revealed.push((GalleryMediaKind::Image, target_id)),
            "video" => evict_revealed.push((GalleryMediaKind::Video, target_id)),
            _ => {}
        }
    }

    let _ = base_cards.try_update(|list| {
        for card in list.iter_mut() {
            if card.key == key {
                card.hidden = is_hidden;
                if is_hidden && kind_str == "post" {
                    evict_revealed.push((card.media.kind(), card.media.id()));
                }
            }
        }
    });
    let _ = base_album.try_update(|alb_opt| {
        if let Some(alb) = alb_opt {
            match kind_str {
                "post" if alb.post_id == target_id => {
                    alb.hidden = is_hidden;
                    if is_hidden {
                        for img in &alb.images {
                            evict_revealed.push((img.media.kind(), img.media.id()));
                        }
                        for vid in &alb.videos {
                            evict_revealed.push((vid.kind(), vid.id()));
                        }
                    }
                }
                "image" => {
                    for img in &mut alb.images {
                        if img.id == target_id {
                            img.hidden = is_hidden;
                        }
                    }
                }
                "video" => {
                    if is_hidden {
                        if !alb.hidden_video_ids.contains(&target_id) {
                            alb.hidden_video_ids.push(target_id);
                        }
                    } else {
                        alb.hidden_video_ids.retain(|&id| id != target_id);
                    }
                }
                _ => {}
            }
        }
    });
    let _ = base_viewer_items.try_update(|list| {
        for item in list.iter_mut() {
            let matches_kind = match kind_str {
                "video" => item.kind == GalleryMediaKind::Video,
                "image" => item.kind == GalleryMediaKind::Image,
                _ => false,
            };
            if matches_kind && item.id == target_id {
                item.hidden = is_hidden;
            }
        }
    });
    if !evict_revealed.is_empty() {
        let _ = revealed_urls.try_update(|map| {
            for k in evict_revealed {
                map.remove(&k);
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_hide_toggle(
    kind: LikeTargetKind,
    target_id: i64,
    next_hidden: bool,
    hidden_keys: RwSignal<HashSet<String>>,
    base_cards: RwSignal<Vec<GalleryCard>>,
    base_album: RwSignal<Option<LightboxAlbum>>,
    base_viewer_items: RwSignal<Vec<ViewerItem>>,
    revealed_urls: RwSignal<HashMap<(GalleryMediaKind, i64), RevealedEntry>>,
    pending_reveals: StoredValue<HashMap<u64, PendingRevealGuard>>,
    invalidation_epoch: RwSignal<u64>,
    current_user_id: RwSignal<Option<String>>,
    toasts: ToastStore,
) {
    let kind_str = kind.as_str();
    let key = format!("{kind_str}:{target_id}");
    let prev_hidden = hidden_keys
        .try_with_untracked(|s| s.contains(&key))
        .unwrap_or(false);
    let Some(req_epoch) = invalidation_epoch.try_get_untracked() else {
        return;
    };
    let req_uid = current_user_id.try_get_untracked().flatten();

    // Optimistic update (strictly orthogonal to favorites — never deletes favorite!)
    apply_hidden_to_signals(
        kind_str,
        target_id,
        next_hidden,
        hidden_keys,
        base_cards,
        base_album,
        base_viewer_items,
        revealed_urls,
        pending_reveals,
    );

    spawn_local(async move {
        let payload = json!({ "kind": kind_str, "target_id": target_id });
        let res = if next_hidden {
            api::post_json::<_, HiddenToggleResp>("/user/api/hidden", &payload).await
        } else {
            api::delete_json::<_, HiddenToggleResp>("/user/api/hidden", &payload).await
        };
        let same_ctx = invalidation_epoch.try_get_untracked() == Some(req_epoch)
            && current_user_id.try_get_untracked().flatten() == req_uid;
        if !same_ctx {
            return;
        }
        match res {
            Ok(resp) => {
                apply_hidden_to_signals(
                    kind_str,
                    target_id,
                    resp.hidden,
                    hidden_keys,
                    base_cards,
                    base_album,
                    base_viewer_items,
                    revealed_urls,
                    pending_reveals,
                );
                api::broadcast_hidden_change(
                    req_uid.as_deref(),
                    &[(kind_str, target_id, resp.hidden)],
                );
                let kind_lbl = match kind {
                    LikeTargetKind::Post => "Post",
                    LikeTargetKind::Video => "Video",
                    LikeTargetKind::Image => "Image",
                };
                if resp.hidden {
                    let undo_uid = req_uid.clone();
                    toasts.info_with_action(
                        format!("{kind_lbl} hidden"),
                        Some(
                            "Blurred across your gallery. Manage in Hidden Items."
                                .to_string(),
                        ),
                        "Undo",
                        Callback::new(move |()| {
                            if invalidation_epoch.try_get_untracked() == Some(req_epoch)
                                && current_user_id.try_get_untracked().flatten() == undo_uid
                            {
                                dispatch_hide_toggle(
                                    kind,
                                    target_id,
                                    false,
                                    hidden_keys,
                                    base_cards,
                                    base_album,
                                    base_viewer_items,
                                    revealed_urls,
                                    pending_reveals,
                                    invalidation_epoch,
                                    current_user_id,
                                    toasts,
                                );
                            }
                        }),
                    );
                } else {
                    toasts.info(
                        format!("{kind_lbl} unhidden"),
                        Some("Blur removed \u{2014} visible again.".to_string()),
                    );
                }
            }
            Err(e) => {
                // Rollback optimistic change on failure
                apply_hidden_to_signals(
                    kind_str,
                    target_id,
                    prev_hidden,
                    hidden_keys,
                    base_cards,
                    base_album,
                    base_viewer_items,
                    revealed_urls,
                    pending_reveals,
                );
                toasts.error("Could not update hidden state", Some(e.display()));
            }
        }
    });
}

fn build_cards_from_previews(
    likes: &[LikeRow],
    previews: &Value,
    hidden_set: &HashSet<String>,
) -> Vec<GalleryCard> {
    let mut post_map: HashMap<i64, Value> = HashMap::new();
    let mut image_map: HashMap<i64, Value> = HashMap::new();
    let mut video_map: HashMap<i64, Value> = HashMap::new();

    if let Some(arr) = previews.get("posts").and_then(Value::as_array) {
        for item in arr {
            if let Some(id) = item
                .get("post_id")
                .or_else(|| item.get("id"))
                .and_then(Value::as_i64)
            {
                post_map.insert(id, item.clone());
            }
        }
    }
    if let Some(arr) = previews.get("images").and_then(Value::as_array) {
        for item in arr {
            if let Some(id) = item
                .get("id")
                .or_else(|| item.get("image_id"))
                .and_then(Value::as_i64)
            {
                image_map.insert(id, item.clone());
            }
        }
    }
    if let Some(arr) = previews.get("videos").and_then(Value::as_array) {
        for item in arr {
            if let Some(id) = item
                .get("id")
                .or_else(|| item.get("video_id"))
                .and_then(Value::as_i64)
            {
                video_map.insert(id, item.clone());
            }
        }
    }

    let mut cards = Vec::with_capacity(likes.len());
    for row in likes {
        match row.kind.as_str() {
            "post" => {
                let Some(pv) = post_map.get(&row.target_id) else {
                    continue;
                };
                let cover_val = pv.get("cover").unwrap_or(pv);
                let media = parse_media_value(cover_val, row.target_id, GalleryMediaKind::Image);
                let title = pv
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let image_count = pv
                    .get("image_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let video_count = pv
                    .get("video_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let details_href = if media.is_locked() {
                    None
                } else {
                    Some(format!("/details/{}?mode=similar&q={}", media.id(), media.id()))
                };
                let key = format!("post:{}", row.target_id);
                let hidden = hidden_set.contains(&key);
                cards.push(GalleryCard {
                    key,
                    id: row.target_id,
                    kind: GalleryCardKind::Post,
                    title,
                    subtitle: None,
                    media,
                    image_count,
                    video_count,
                    details_href,
                    liked: Some(true),
                    hidden,
                });
            }
            "video" => {
                let Some(vv) = video_map.get(&row.target_id) else {
                    continue;
                };
                let media = parse_media_value(vv, row.target_id, GalleryMediaKind::Video);
                let title = extract_media_title(vv);
                let key = format!("video:{}", row.target_id);
                let hidden = hidden_set.contains(&key);
                cards.push(GalleryCard {
                    key,
                    id: row.target_id,
                    kind: GalleryCardKind::Video,
                    title,
                    subtitle: None,
                    media,
                    image_count: 0,
                    video_count: 1,
                    details_href: None,
                    liked: Some(true),
                    hidden,
                });
            }
            _ => {
                let Some(iv) = image_map.get(&row.target_id) else {
                    continue;
                };
                let media = parse_media_value(iv, row.target_id, GalleryMediaKind::Image);
                let details_href = if media.is_locked() {
                    None
                } else {
                    Some(format!("/details/{}?mode=similar&q={}", row.target_id, row.target_id))
                };
                let key = format!("image:{}", row.target_id);
                let hidden = hidden_set.contains(&key);
                cards.push(GalleryCard {
                    key,
                    id: row.target_id,
                    kind: GalleryCardKind::Image,
                    title: extract_media_title(iv),
                    subtitle: None,
                    media,
                    image_count: 0,
                    video_count: 0,
                    details_href,
                    liked: Some(true),
                    hidden,
                });
            }
        }
    }
    cards
}

#[derive(Deserialize)]
struct PostDetailResp {
    #[serde(default)]
    title: String,
    #[serde(default)]
    authors: Vec<String>,
    #[serde(default)]
    images: Vec<Value>,
    #[serde(default)]
    videos: Vec<Value>,
}

#[component]
pub fn FavoritesPage() -> impl IntoView {
    let toasts = use_toast_store();

    let load_state = RwSignal::new(FavoritesLoadState::initial());
    let active_filter = Memo::new(move |_| load_state.with(|s| s.filter));
    let density = RwSignal::new(Density::Medium);
    let invalidation_epoch = RwSignal::new(0u64);
    let current_user_id = RwSignal::new(None::<String>);
    let me_fetch_seq = StoredValue::new(0u64);
    let stashed_hidden = StoredValue::new(Option::<(String, HashSet<String>)>::None);
    let pending_reveals = StoredValue::new(HashMap::<u64, PendingRevealGuard>::new());
    let pending_reveal_seq = StoredValue::new(0u64);

    // Authoritative server-projected cards/album/viewer state (Policy v3 `Locked`
    // entries NEVER get overwritten to `Clear`) + separate ephemeral click-to-reveal map.
    let base_cards = RwSignal::new(Vec::<GalleryCard>::new());
    let hidden_keys = RwSignal::new(HashSet::<String>::new());
    let revealed_urls = RwSignal::new(HashMap::<(GalleryMediaKind, i64), RevealedEntry>::new());
    let next_cursor = RwSignal::new(None::<String>);

    let cards: Signal<Vec<GalleryCard>> = Signal::derive(move || {
        let now = now_epoch_secs();
        hidden_keys.with(|hk| {
            revealed_urls.with(|rev| {
                base_cards.with(|list| {
                    list.iter()
                        .map(|c| {
                            let mut out = c.clone();
                            let media_key =
                                format!("{}:{}", media_kind_str(c.media.kind()), c.media.id());
                            let effective_hidden =
                                c.hidden || hk.contains(&c.key) || hk.contains(&media_key);
                            out.media = project_revealed_media(
                                &c.media,
                                &c.title,
                                effective_hidden,
                                rev,
                                now,
                            );
                            out
                        })
                        .collect()
                })
            })
        })
    });

    let view_state = Memo::new(move |_| {
        let card_count = base_cards.with(Vec::len);
        let has_next_cursor = next_cursor.with(Option::is_some);
        load_state.with(|st| st.view_state(card_count, has_next_cursor))
    });

    // Undo bar after unliking an item
    let undo_item = RwSignal::new(None::<(LikeTargetKind, i64)>);

    // Lightbox & Viewer state
    let base_album = RwSignal::new(None::<LightboxAlbum>);
    let album_open_seq = RwSignal::new(0u64);
    let active_album: Signal<Option<LightboxAlbum>> = Signal::derive(move || {
        let now = now_epoch_secs();
        hidden_keys.with(|hk| {
            revealed_urls.with(|rev| {
                base_album.with(|alb_opt| {
                    alb_opt.as_ref().map(|alb| {
                        let mut out = alb.clone();
                        let post_hidden =
                            alb.hidden || hk.contains(&format!("post:{}", alb.post_id));
                        for img in &mut out.images {
                            let effective_hidden = post_hidden
                                || img.hidden
                                || hk.contains(&format!("image:{}", img.id));
                            img.media = project_revealed_media(
                                &img.media,
                                &img.title,
                                effective_hidden,
                                rev,
                                now,
                            );
                        }
                        for vid in &mut out.videos {
                            let effective_hidden = post_hidden
                                || alb.hidden_video_ids.contains(&vid.id())
                                || hk.contains(&format!("video:{}", vid.id()));
                            *vid = project_revealed_media(vid, "", effective_hidden, rev, now);
                        }
                        out
                    })
                })
            })
        })
    });
    let base_viewer_items = RwSignal::new(Vec::<ViewerItem>::new());
    let viewer_index = RwSignal::new(None::<usize>);
    let viewer_post_id = RwSignal::new(None::<i64>);
    // Clear `viewer_post_id` as soon as `<Viewer>` closes so a previously viewed hidden post
    // cannot block clicking Reveal on an unrelated card.
    Effect::new(move |_| {
        if viewer_index.get().is_none() && viewer_post_id.get_untracked().is_some() {
            viewer_post_id.set(None);
        }
    });
    let viewer_items: Signal<Vec<ViewerItem>> = Signal::derive(move || {
        let now = now_epoch_secs();
        hidden_keys.with(|hk| {
            let parent_hidden = viewer_post_id
                .get()
                .is_some_and(|pid| hk.contains(&format!("post:{pid}")));
            revealed_urls.with(|rev| {
                base_viewer_items.with(|list| {
                    list.iter()
                        .map(|it| {
                            let mut out = it.clone();
                            let item_key =
                                format!("{}:{}", media_kind_str(it.kind), it.id);
                            let effective_hidden =
                                it.hidden || parent_hidden || hk.contains(&item_key);
                            out.media = project_revealed_media(
                                &it.media,
                                &it.title,
                                effective_hidden,
                                rev,
                                now,
                            );
                            if let GalleryMedia::Clear { url, .. } = &out.media {
                                out.download_url = Some(url.clone());
                            } else {
                                out.download_url = None;
                            }
                            out
                        })
                        .collect()
                })
            })
        })
    });

    // ReportDialog state
    let report_open = RwSignal::new(false);
    let report_kind = RwSignal::new(ReportTargetKind::Image);
    let report_id = RwSignal::new(0i64);
    let report_busy = RwSignal::new(false);
    let report_err = RwSignal::new(None::<String>);
    let report_ok = RwSignal::new(None::<String>);

    let load_page = Callback::new(
        move |(next_filter, append, cursor): (Option<FavFilter>, bool, Option<String>)| {
            let mut started_seq = None;
            let mut cur_filter = FavFilter::All;

            load_state.update(|st| {
                if append {
                    if let Some(seq) = st.begin_append_load() {
                        started_seq = Some(seq);
                        cur_filter = st.filter;
                    }
                } else {
                    let target_filter = next_filter.unwrap_or(st.filter);
                    started_seq = Some(st.begin_full_load(target_filter));
                    cur_filter = target_filter;
                }
            });

            let Some(seq) = started_seq else {
                return;
            };

            if !append {
                base_cards.set(Vec::new());
                revealed_urls.update(HashMap::clear);
                next_cursor.set(None);
            }

            spawn_local(async move {
                let mut url = String::from("/user/api/likes?limit=48");
                if let Some(k) = cur_filter.as_query() {
                    url.push_str("&kind=");
                    url.push_str(k);
                }
                if let Some(c) = cursor.as_deref().filter(|s| !s.is_empty()) {
                    url.push_str("&cursor=");
                    url.push_str(&urlencoding::encode(c));
                }

                let likes_resp = match api::get_json::<LikesResp>(&url).await {
                    Ok(r) => r,
                    Err(e) if e.status == 401 => {
                        if load_state.with_untracked(|s| s.is_current_request(seq)) {
                            // Keep loading state active while navigating to login so
                            // the empty state never flashes during session redirect.
                            api::navigate_hard(
                                "/user/login?next=/user/favorites&reason=session_expired",
                            );
                        }
                        return;
                    }
                    Err(e) => {
                        if !load_state.with_untracked(|s| s.is_current_request(seq)) {
                            return;
                        }
                        let msg = e.display();
                        let mut applied = false;
                        load_state.update(|st| {
                            applied = st.finish_load_err(seq, append, msg.clone());
                        });
                        if applied {
                            toasts.error("Could not load favorites", Some(msg));
                        }
                        return;
                    }
                };

                if !load_state.with_untracked(|s| s.is_current_request(seq)) {
                    return;
                }

                if likes_resp.items.is_empty() {
                    next_cursor.set(likes_resp.next_cursor);
                    if append {
                        load_state.update(|st| {
                            st.finish_append_load_ok(seq);
                        });
                    } else {
                        base_cards.set(Vec::new());
                        load_state.update(|st| {
                            st.finish_full_load_ok(seq);
                        });
                    }
                    return;
                }

                let mut marked = false;
                load_state.update(|st| {
                    marked = st.mark_previews_pending(seq, append);
                });
                if !marked {
                    return;
                }

                let mut posts = Vec::new();
                let mut images = Vec::new();
                let mut videos = Vec::new();
                for row in &likes_resp.items {
                    match row.kind.as_str() {
                        "post" => posts.push(row.target_id),
                        "video" => videos.push(row.target_id),
                        _ => images.push(row.target_id),
                    }
                }
                match api::post_json::<_, Value>(
                    "/api/like_previews",
                    &json!({ "posts": posts, "images": images, "videos": videos }),
                )
                .await
                {
                    Ok(previews) => {
                        if !load_state.with_untracked(|s| s.is_current_request(seq)) {
                            return;
                        }
                        let status_keys: Vec<String> = likes_resp
                            .items
                            .iter()
                            .map(|row| format!("{}:{}", row.kind, row.target_id))
                            .collect();
                        let hidden_batch = fetch_hidden_status(&status_keys).await;
                        if !load_state.with_untracked(|s| s.is_current_request(seq)) {
                            return;
                        }
                        if hidden_batch.unauthorized {
                            api::navigate_hard(
                                "/user/login?next=/user/favorites&reason=session_expired",
                            );
                            return;
                        }
                        hidden_keys.update(|set| {
                            merge_hidden_status_update(set, &hidden_batch);
                        });
                        let _ = pending_reveals.try_update_value(|map| {
                            for k in &hidden_batch.hidden {
                                if let Some((kind_str, id_str)) = k.split_once(':')
                                    && let Ok(tid) = id_str.parse::<i64>()
                                {
                                    invalidate_pending_reveals_for_key(map, kind_str, tid);
                                }
                            }
                        });
                        let effective_hidden = hidden_keys.get_untracked();
                        let batch = build_cards_from_previews(
                            &likes_resp.items,
                            &previews,
                            &effective_hidden,
                        );
                        next_cursor.set(likes_resp.next_cursor);
                        if append {
                            base_cards.update(|list| list.extend(batch));
                            load_state.update(|st| {
                                st.finish_append_load_ok(seq);
                            });
                        } else {
                            base_cards.set(batch);
                            load_state.update(|st| {
                                st.finish_full_load_ok(seq);
                            });
                        }
                    }
                    Err(e) if e.status == 401 => {
                        if load_state.with_untracked(|s| s.is_current_request(seq)) {
                            api::navigate_hard(
                                "/user/login?next=/user/favorites&reason=session_expired",
                            );
                        }
                    }
                    Err(e) => {
                        if !load_state.with_untracked(|s| s.is_current_request(seq)) {
                            return;
                        }
                        let msg = e.display();
                        let mut applied = false;
                        load_state.update(|st| {
                            applied = st.finish_load_err(seq, append, msg.clone());
                        });
                        if applied {
                            toasts.error("Could not load media previews", Some(msg));
                        }
                    }
                }
            });
        },
    );

    let refresh_me_uid = Callback::new(move |()| {
        let req_seq = me_fetch_seq
            .try_update_value(|s| {
                *s = s.wrapping_add(1);
                *s
            })
            .unwrap_or(0);
        let req_epoch = invalidation_epoch.try_get_untracked().unwrap_or(0);
        spawn_local(async move {
            if let Ok(me_resp) = api::get_json::<MeResp>("/user/api/me").await {
                if me_fetch_seq.try_get_value() != Some(req_seq)
                    || invalidation_epoch.try_get_untracked() != Some(req_epoch)
                {
                    return;
                }
                let uid = (!me_resp.user_id.trim().is_empty()).then_some(me_resp.user_id);
                let _ = current_user_id.try_set(uid.clone());
                let stash = stashed_hidden.try_update_value(Option::take).flatten();
                if let Some(restored) =
                    restore_stashed_hidden_if_same_uid(stash, uid.as_deref())
                {
                    let _ = hidden_keys.try_update(|set| set.extend(restored));
                }
            }
        });
    });

    let resolve_me_and_load = Callback::new(move |next_filter: Option<FavFilter>| {
        let req_epoch = invalidation_epoch.try_get_untracked().unwrap_or(0);
        let req_seq = me_fetch_seq
            .try_update_value(|s| {
                *s = s.wrapping_add(1);
                *s
            })
            .unwrap_or(0);
        base_cards.set(Vec::new());
        base_viewer_items.set(Vec::new());
        next_cursor.set(None);
        load_state.update(|st| {
            let target = next_filter.unwrap_or(st.filter);
            let _ = st.begin_full_load(target);
        });
        spawn_local(async move {
            let me_res = api::get_json::<MeResp>("/user/api/me").await;
            if me_fetch_seq.try_get_value() != Some(req_seq)
                || invalidation_epoch.try_get_untracked() != Some(req_epoch)
            {
                return;
            }
            match me_res {
                Ok(me_resp) => {
                    let stash = stashed_hidden.try_update_value(Option::take).flatten();
                    let uid = (!me_resp.user_id.trim().is_empty()).then_some(me_resp.user_id);
                    let _ = current_user_id.try_set(uid.clone());
                    if let Some(restored) =
                        restore_stashed_hidden_if_same_uid(stash, uid.as_deref())
                    {
                        let _ = hidden_keys.try_set(restored);
                    }
                    load_page.run((next_filter, false, None));
                }
                Err(e) if e.status == 401 => {
                    let _ = stashed_hidden.try_set_value(None);
                    api::navigate_hard(
                        "/user/login?next=/user/favorites&reason=session_expired",
                    );
                }
                Err(e) => {
                    // Keep `stashed_hidden` intact across transient `/me` errors and surface
                    // the error without rendering unconfirmed cards that could lose blur.
                    let msg = e.display();
                    let _ = load_state.try_update(|st| {
                        let cur = st.request_seq;
                        let _ = st.finish_load_err(cur, false, msg.clone());
                    });
                    toasts.error("Could not refresh account state", Some(msg));
                }
            }
        });
    });

    // Cross-tab BroadcastChannel / storage invalidation on logout, opt-out, account or policy change:
    // immediately evicts DOM media sources, closes open modals/viewers, and reloads projected previews!
    api::use_safety_invalidation_listener(move |reason| {
        wipe_media_elements_in(None);
        let next_epoch = invalidation_epoch
            .try_get_untracked()
            .unwrap_or(0)
            .wrapping_add(1);
        invalidation_epoch.set(next_epoch);
        let _ = me_fetch_seq.try_update_value(|s| *s = s.wrapping_add(1));
        let _ = pending_reveals.try_update_value(HashMap::clear);
        album_open_seq.update(|s| *s = s.wrapping_add(1));
        base_album.set(None);
        revealed_urls.update(HashMap::clear);
        viewer_index.set(None);
        viewer_post_id.set(None);
        undo_item.set(None);
        if reason == "logout" {
            let _ = stashed_hidden.try_set_value(None);
            api::purge_hidden_session_caches();
            current_user_id.set(None);
            load_state.update(|st| st.begin_logout_redirect());
            base_cards.set(Vec::new());
            base_viewer_items.set(Vec::new());
            hidden_keys.update(HashSet::clear);
            next_cursor.set(None);
            api::navigate_hard("/user/login");
        } else if should_clear_hidden_keys_on_invalidation(&reason) {
            // Account change (either switching accounts OR linking a wallet on the same account):
            // stash prior confirmed hidden keys under their UID (preserving an existing stash if
            // a second `account_change` arrives while `current_user_id` is already `None`), clear
            // active state immediately, resolve `/me` first, and consume the stash ONLY on a
            // successful `/me` response (restoring for same UID, discarding on switch/sign-out).
            let prev_uid = current_user_id.try_get_untracked().flatten();
            let prev_hk = hidden_keys.try_get_untracked().unwrap_or_default();
            if let Some(uid) = prev_uid {
                if !prev_hk.is_empty() {
                    let _ = stashed_hidden.try_set_value(Some((uid, prev_hk)));
                } else {
                    let _ = stashed_hidden.try_set_value(None);
                }
            }
            current_user_id.set(None);
            hidden_keys.update(HashSet::clear);
            resolve_me_and_load.run(None);
        } else {
            // If an earlier `account_change` is still awaiting `/me` recovery (unresolved UID or
            // stashed hidden keys), keep routing through `resolve_me_and_load` so a policy/prefs
            // invalidation can never bypass recovery and render cards with unconfirmed blur state.
            let needs_me_recovery = current_user_id.try_get_untracked().flatten().is_none()
                || stashed_hidden
                    .try_with_value(Option::is_some)
                    .unwrap_or(false);
            if needs_me_recovery {
                resolve_me_and_load.run(None);
            } else {
                refresh_me_uid.run(());
                load_page.run((None, false, None));
            }
        }
    });

    let refetch_loaded_hidden = Callback::new(move |()| {
        let mut keys: Vec<String> = base_cards
            .try_with_untracked(|list| list.iter().map(|c| c.key.clone()).collect())
            .unwrap_or_default();
        if let Some(alb) = base_album.try_get_untracked().flatten() {
            keys.push(format!("post:{}", alb.post_id));
            for im in &alb.images {
                keys.push(format!("image:{}", im.id));
            }
            for vid in &alb.videos {
                keys.push(format!("video:{}", vid.id()));
            }
        }
        // Also include any in-flight reveal items and their captured parent posts (e.g. if a
        // filter change removed those parent posts from `base_cards` before a storage ping).
        let _ = pending_reveals.try_with_value(|map| {
            for guard in map.values() {
                if !keys.contains(&guard.item_key) {
                    keys.push(guard.item_key.clone());
                }
                for &pid in &guard.parent_post_ids {
                    let pk = format!("post:{pid}");
                    if !keys.contains(&pk) {
                        keys.push(pk);
                    }
                }
            }
        });
        if keys.is_empty() {
            return;
        }
        let req_epoch = invalidation_epoch.try_get_untracked().unwrap_or(0);
        spawn_local(async move {
            let latest = fetch_hidden_status(&keys).await;
            if invalidation_epoch.try_get_untracked() != Some(req_epoch) {
                return;
            }
            for k in &latest.confirmed_keys {
                if let Some((kind_str, id_str)) = k.split_once(':')
                    && let Ok(tid) = id_str.parse::<i64>()
                {
                    apply_hidden_to_signals(
                        kind_str,
                        tid,
                        latest.hidden.contains(k),
                        hidden_keys,
                        base_cards,
                        base_album,
                        base_viewer_items,
                        revealed_urls,
                        pending_reveals,
                    );
                }
            }
        });
    });

    // Cross-tab per-user hidden/blurred synchronization (`BroadcastChannel("lets_embed_safety")`
    // `type: "hidden_change"` + `localStorage` minimal sync ping).
    api::use_hidden_change_listener(move |ev| {
        let cur_uid = current_user_id.try_get_untracked().flatten();
        match ev {
            HiddenSyncEvent::Items { user_id, items } => {
                if should_apply_hidden_items_delta(cur_uid.as_deref(), user_id.as_deref()) {
                    for (kind, target_id, is_hidden) in items {
                        apply_hidden_to_signals(
                            &kind,
                            target_id,
                            is_hidden,
                            hidden_keys,
                            base_cards,
                            base_album,
                            base_viewer_items,
                            revealed_urls,
                            pending_reveals,
                        );
                    }
                } else if cur_uid.is_some()
                    && user_id
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                {
                    // Unscoped event while signed in: fetch authoritative status instead of
                    // trusting unattributed item deltas.
                    refetch_loaded_hidden.run(());
                }
            }
            HiddenSyncEvent::Ping { user_id } => {
                let Some(cur) = cur_uid.as_deref() else {
                    return;
                };
                if let Some(ev_uid) = user_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    && ev_uid != cur
                {
                    return;
                }
                // Storage fallback ping (no raw hidden IDs): re-fetch statuses for loaded keys.
                refetch_loaded_hidden.run(());
            }
        }
    });

    Effect::new(move |_| {
        if load_state.with_untracked(|s| s.request_seq == 0) {
            refresh_me_uid.run(());
            load_page.run((None, false, None));
        }
    });

    // Open card -> Post Lightbox or Image/Video Viewer
    let on_open_card = Callback::new(move |card: GalleryCard| {
        if card.media.is_locked() {
            api::navigate_hard("/user/account");
            return;
        }
        if card.kind == GalleryCardKind::Post {
            let post_id = card.id;
            let open_seq = album_open_seq
                .try_get_untracked()
                .unwrap_or(0)
                .wrapping_add(1);
            album_open_seq.set(open_seq);
            let open_inv_epoch = invalidation_epoch.get_untracked();
            base_album.set(Some(LightboxAlbum {
                post_id,
                title: card.title.clone(),
                authors: Vec::new(),
                images: Vec::new(),
                videos: Vec::new(),
                total_images: card.image_count,
                total_videos: card.video_count,
                liked: card.liked,
                hidden: card.hidden,
                hidden_video_ids: Vec::new(),
                loading: true,
                error: None,
            }));
            spawn_local(async move {
                let url = format!("/api/post_images?post_id={post_id}");
                let detail_res = api::get_json::<PostDetailResp>(&url).await;
                let still_open = || {
                    album_open_seq.try_get_untracked() == Some(open_seq)
                        && invalidation_epoch.try_get_untracked() == Some(open_inv_epoch)
                };
                if !still_open() {
                    return;
                }
                match detail_res {
                    Ok(detail) => {
                        let mut imgs: Vec<GalleryCard> = detail
                            .images
                            .iter()
                            .enumerate()
                            .map(|(idx, val)| {
                                let media =
                                    parse_media_value(val, idx as i64, GalleryMediaKind::Image);
                                let id = media.id();
                                let details_href = if media.is_locked() {
                                    None
                                } else {
                                    Some(format!("/details/{id}?mode=similar&q={id}"))
                                };
                                GalleryCard {
                                    key: format!("image:{id}"),
                                    id,
                                    kind: GalleryCardKind::Image,
                                    title: extract_media_title(val),
                                    subtitle: None,
                                    media,
                                    image_count: 0,
                                    video_count: 0,
                                    details_href,
                                    liked: None,
                                    hidden: false,
                                }
                            })
                            .collect();
                        let vids: Vec<GalleryMedia> = detail
                            .videos
                            .iter()
                            .enumerate()
                            .map(|(idx, val)| {
                                parse_media_value(val, idx as i64, GalleryMediaKind::Video)
                            })
                            .collect();

                        let mut status_keys = Vec::with_capacity(1 + imgs.len() + vids.len());
                        let post_key = format!("post:{post_id}");
                        status_keys.push(post_key.clone());
                        for im in &imgs {
                            status_keys.push(format!("image:{}", im.id));
                        }
                        for vid in &vids {
                            status_keys.push(format!("video:{}", vid.id()));
                        }
                        let hidden_album = fetch_hidden_status(&status_keys).await;
                        if !still_open() {
                            return;
                        }
                        let _ = hidden_keys.try_update(|set| {
                            merge_hidden_status_update(set, &hidden_album);
                        });
                        let merged_hidden = hidden_keys.try_get_untracked().unwrap_or_default();
                        let post_is_hidden = merged_hidden.contains(&post_key);
                        for im in &mut imgs {
                            im.hidden = merged_hidden.contains(&format!("image:{}", im.id));
                        }
                        let hidden_video_ids: Vec<i64> = vids
                            .iter()
                            .map(GalleryMedia::id)
                            .filter(|vid_id| merged_hidden.contains(&format!("video:{vid_id}")))
                            .collect();
                        let post_liked_cur = base_cards
                            .try_with_untracked(|list| {
                                list.iter()
                                    .find(|c| c.kind == GalleryCardKind::Post && c.id == post_id)
                                    .and_then(|c| c.liked)
                            })
                            .flatten()
                            .or(Some(true));

                        let _ = base_album.try_set(Some(LightboxAlbum {
                            post_id,
                            title: detail.title,
                            authors: detail
                                .authors
                                .into_iter()
                                .map(|a| AuthorChip { name: a, href: None })
                                .collect(),
                            total_images: imgs.len(),
                            total_videos: vids.len(),
                            images: imgs,
                            videos: vids,
                            liked: post_liked_cur,
                            hidden: post_is_hidden,
                            hidden_video_ids,
                            loading: false,
                            error: None,
                        }));
                    }
                    Err(e) => {
                        let msg = e.display();
                        toasts.error("Could not load post media", Some(msg.clone()));
                        let _ = base_album.try_update(|a| {
                            if let Some(alb) = a {
                                alb.loading = false;
                                alb.error = Some(msg);
                            }
                        });
                    }
                }
            });
        } else {
            // Keep underlying base cards so Policy v3 `Locked` state is never lost in Viewer;
            // match on BOTH `(kind, id)` to prevent image/video ID collisions.
            let rev = revealed_urls.get_untracked();
            let hk = hidden_keys.get_untracked();
            let now = now_epoch_secs();
            let list: Vec<ViewerItem> = base_cards
                .get_untracked()
                .iter()
                .filter(|c| {
                    let media_key =
                        format!("{}:{}", media_kind_str(c.media.kind()), c.media.id());
                    let effective_hidden =
                        c.hidden || hk.contains(&c.key) || hk.contains(&media_key);
                    c.kind != GalleryCardKind::Post
                        && (!c.media.is_locked()
                            || project_revealed_media(
                                &c.media,
                                &c.title,
                                effective_hidden,
                                &rev,
                                now,
                            )
                            .is_clear())
                })
                .map(ViewerItem::from_card)
                .collect();
            if let Some(pos) = list
                .iter()
                .position(|it| it.kind == card.media.kind() && it.id == card.media.id())
            {
                viewer_post_id.set(None);
                base_viewer_items.set(list);
                viewer_index.set(Some(pos));
            }
        }
    });

    let on_hide_toggle =
        Callback::new(move |(kind, target_id, next_hidden): (LikeTargetKind, i64, bool)| {
            dispatch_hide_toggle(
                kind,
                target_id,
                next_hidden,
                hidden_keys,
                base_cards,
                base_album,
                base_viewer_items,
                revealed_urls,
                pending_reveals,
                invalidation_epoch,
                current_user_id,
                toasts,
            );
        });

    let on_like_toggle =
        Callback::new(move |(kind, target_id, next_liked): (LikeTargetKind, i64, bool)| {
            let req_epoch = invalidation_epoch.try_get_untracked().unwrap_or(0);
            let req_uid = current_user_id.try_get_untracked().flatten();
            spawn_local(async move {
                let payload = json!({ "kind": kind.as_str(), "target_id": target_id });
                let res = if next_liked {
                    api::post_json_empty("/user/api/like", &payload).await
                } else {
                    api::delete_json_empty("/user/api/like", &payload).await
                };
                let same_ctx = invalidation_epoch.try_get_untracked() == Some(req_epoch)
                    && current_user_id.try_get_untracked().flatten() == req_uid;
                if !same_ctx {
                    return;
                }
                match res {
                    Ok(()) => {
                        if kind == LikeTargetKind::Post {
                            let _ = base_album.try_update(|alb_opt| {
                                if let Some(alb) = alb_opt
                                    && alb.post_id == target_id
                                {
                                    alb.liked = Some(next_liked);
                                }
                            });
                        }
                        if !next_liked {
                            let key = format!("{}:{target_id}", kind.as_str());
                            let _ = base_cards.try_update(|list| list.retain(|c| c.key != key));
                            let _ = undo_item.try_set(Some((kind, target_id)));
                        } else {
                            let _ = undo_item.try_set(None);
                            toasts.success("Restored to favorites", None);
                            load_page.run((None, false, None));
                        }
                    }
                    Err(e) => {
                        toasts.error("Could not update favorite", Some(e.display()));
                    }
                }
            });
        });

    // Supports both Policy v3 click-to-reveal (`POST /api/safety/reveal`) and account unlock links.
    // Ephemeral clear URLs live strictly in `revealed_urls` with `(url, policy_rev, expires_at)`
    // (never overwriting `GalleryMedia::Locked`), and async completions are guarded against
    // invalidation, expiry, `policy_rev` mismatch, item hide, parent-post hide, and hide+unhide.
    let on_unlock_click = Callback::new(move |mask: GalleryMask| {
        if let Some((kind_str, asset_id, policy_rev)) = parse_reveal_rule_id(&mask.rule_id) {
            let req_epoch = invalidation_epoch.get_untracked();
            let media_kind = if kind_str == "video" {
                GalleryMediaKind::Video
            } else {
                GalleryMediaKind::Image
            };
            let origin_post_ids = capture_reveal_origin_post_ids(
                media_kind,
                asset_id,
                viewer_index.try_get_untracked().flatten().is_some(),
                viewer_post_id.try_get_untracked().flatten(),
                base_album.try_get_untracked().flatten().as_ref(),
                &base_cards.try_get_untracked().unwrap_or_default(),
            );
            let reveal_seq = pending_reveal_seq
                .try_update_value(|s| {
                    *s = s.wrapping_add(1);
                    *s
                })
                .unwrap_or(0);
            let _ = pending_reveals.try_update_value(|map| {
                map.insert(
                    reveal_seq,
                    PendingRevealGuard {
                        item_key: format!("{kind_str}:{asset_id}"),
                        parent_post_ids: origin_post_ids.clone(),
                        invalidated: false,
                    },
                );
            });
            spawn_local(async move {
                let res = api::post_json::<_, RevealResponse>(
                    "/api/safety/reveal",
                    &json!({
                        "kind": kind_str,
                        "asset_id": asset_id,
                        "policy_rev": policy_rev,
                    }),
                )
                .await;
                let guard = pending_reveals
                    .try_update_value(|map| map.remove(&reveal_seq))
                    .flatten();
                match res {
                    Ok(resp) => {
                        if invalidation_epoch.try_get_untracked() != Some(req_epoch)
                            || guard.is_none_or(|g| g.invalidated)
                        {
                            return;
                        }
                        let effective_rev = if resp.policy_rev > 0 {
                            resp.policy_rev
                        } else {
                            policy_rev
                        };
                        let now = now_epoch_secs();
                        if effective_rev != policy_rev || resp.expires_at <= now {
                            return;
                        }
                        let hk = hidden_keys.try_get_untracked().unwrap_or_default();
                        let cards_snap = base_cards.try_get_untracked().unwrap_or_default();
                        let album_snap = base_album.try_get_untracked().flatten();
                        let v_post_id = effective_viewer_post_id(
                            viewer_index.try_get_untracked().flatten().is_some(),
                            viewer_post_id.try_get_untracked().flatten(),
                        );
                        if is_reveal_blocked_by_hidden(
                            media_kind,
                            asset_id,
                            &hk,
                            &cards_snap,
                            album_snap.as_ref(),
                            v_post_id,
                            &origin_post_ids,
                        ) {
                            return;
                        }
                        let _ = revealed_urls.try_update(|map| {
                            map.insert(
                                (media_kind, asset_id),
                                RevealedEntry {
                                    url: resp.clear_url,
                                    policy_rev: effective_rev,
                                    expires_at: resp.expires_at,
                                },
                            );
                        });
                    }
                    Err(e) => {
                        if invalidation_epoch.try_get_untracked() == Some(req_epoch) {
                            toasts.error("Could not reveal media", Some(e.display()));
                        }
                    }
                }
            });
        } else {
            api::navigate_hard("/user/account");
        }
    });

    let on_report_click = Callback::new(move |(kind, id): (ReportTargetKind, i64)| {
        report_kind.set(kind);
        report_id.set(id);
        report_err.set(None);
        report_ok.set(None);
        report_open.set(true);
    });

    let on_report_submit = Callback::new(move |sub: ReportSubmission| {
        report_busy.set(true);
        report_err.set(None);
        spawn_local(async move {
            match api::post_json_empty(
                "/user/api/reports",
                &json!({
                    "target_kind": sub.target_kind.as_str(),
                    "target_id": sub.target_id,
                    "reason": sub.reason.as_str(),
                    "note": if sub.note.is_empty() { None } else { Some(sub.note) },
                }),
            )
            .await
            {
                Ok(()) => {
                    report_ok.set(Some(
                        "Thank you — your report has been submitted for review.".into(),
                    ));
                    toasts.success("Report submitted", None);
                }
                Err(e) => {
                    let msg = e.display();
                    report_err.set(Some(msg.clone()));
                    toasts.error("Report submission failed", Some(msg));
                }
            }
            report_busy.set(false);
        });
    });

    view! {
        <div class="u-shell">
            <FloatingHeader
                variant=HeaderVariant::Nav
                left=move || view! {
                    <nav class="u-nav-links">
                        <a class="u-nav-link" href="/">"Gallery"</a>
                        <a class="u-nav-link" href="/user/account">"Account"</a>
                        <a class="u-nav-link is-active" href="/user/favorites">"Favorites"</a>
                        <a class="u-nav-link" href="/user/hidden">"Hidden"</a>
                    </nav>
                }.into_any()
                center=move || view! {
                    <div class="u-tabs" role="tablist" aria-label="Filter favorites">
                        {[FavFilter::All, FavFilter::Post, FavFilter::Image, FavFilter::Video]
                            .into_iter()
                            .map(|f| {
                                view! {
                                    <button
                                        type="button"
                                        role="tab"
                                        aria-selected=move || if active_filter.get() == f { "true" } else { "false" }
                                        class=move || if active_filter.get() == f { "u-tab is-active" } else { "u-tab" }
                                        on:click=move |_| {
                                            let needs_me_recovery = current_user_id
                                                .try_get_untracked()
                                                .flatten()
                                                .is_none()
                                                || stashed_hidden
                                                    .try_with_value(Option::is_some)
                                                    .unwrap_or(false);
                                            let skip = !needs_me_recovery
                                                && load_state
                                                    .with_untracked(|s| s.filter == f && s.error.is_none());
                                            if skip {
                                                return;
                                            }
                                            if needs_me_recovery {
                                                resolve_me_and_load.run(Some(f));
                                            } else {
                                                load_page.run((Some(f), false, None));
                                            }
                                        }
                                    >
                                        {f.label()}
                                    </button>
                                }
                            })
                            .collect_view()}
                    </div>
                }.into_any()
                right=move || view! {
                    <div class="u-row">
                        <DensityPicker density=density />
                    </div>
                }.into_any()
            />

            <div class="u-stack">
                {move || match view_state.get() {
                    FavoritesViewState::Loading => {
                        let status_text = move || loading_label(active_filter.get());
                        view! {
                            <section
                                class="u-fav-loading"
                                role="status"
                                aria-live="polite"
                                aria-busy="true"
                            >
                                <div class="u-fav-loading-banner">
                                    <span class="u-spinner" aria-hidden="true"></span>
                                    <span>{status_text}</span>
                                </div>
                                <div
                                    class="u-fav-skeleton-grid"
                                    data-density=move || density.get().as_str()
                                    aria-hidden="true"
                                >
                                    {SKELETON_ASPECTS
                                        .into_iter()
                                        .map(|style| {
                                            view! {
                                                <div class="u-fav-skeleton-card" style=style></div>
                                            }
                                        })
                                        .collect_view()}
                                </div>
                            </section>
                        }
                        .into_any()
                    }
                    FavoritesViewState::Error(err_msg) => view! {
                        <section class="u-card u-fav-state u-fav-state--error" role="alert">
                            <span class="u-fav-state-icon" aria-hidden="true">
                                <svg
                                    viewBox="0 0 24 24"
                                    width="22"
                                    height="22"
                                    fill="none"
                                    stroke="currentColor"
                                    stroke-width="2"
                                    stroke-linecap="round"
                                    stroke-linejoin="round"
                                >
                                    <circle cx="12" cy="12" r="10" />
                                    <line x1="12" y1="8" x2="12" y2="12" />
                                    <line x1="12" y1="16" x2="12.01" y2="16" />
                                </svg>
                            </span>
                            <h2 class="u-fav-state-title">"Couldn\u{2019}t load your favorites"</h2>
                            <p class="u-fav-state-body">
                                "Your saved favorites are safe \u{2014} we ran into a problem loading them right now."
                            </p>
                            {(!err_msg.is_empty()).then(|| view! {
                                <p class="u-fav-state-detail">{err_msg}</p>
                            })}
                            <div class="u-fav-state-actions">
                                <button
                                    type="button"
                                    class="u-btn"
                                    on:click=move |_| {
                                        let needs_me_recovery = current_user_id
                                            .try_get_untracked()
                                            .flatten()
                                            .is_none()
                                            || stashed_hidden
                                                .try_with_value(Option::is_some)
                                                .unwrap_or(false);
                                        if needs_me_recovery {
                                            resolve_me_and_load.run(None);
                                        } else {
                                            load_page.run((None, false, None));
                                        }
                                    }
                                >
                                    "Try again"
                                </button>
                            </div>
                        </section>
                    }
                    .into_any(),
                    FavoritesViewState::Empty => {
                        let cur_filter = active_filter.get();
                        let (title, body) = empty_state_copy(cur_filter);
                        view! {
                            <section class="u-card u-fav-state u-fav-state--empty">
                                <span class="u-fav-state-icon" aria-hidden="true">
                                    <svg
                                        viewBox="0 0 24 24"
                                        width="22"
                                        height="22"
                                        fill="none"
                                        stroke="currentColor"
                                        stroke-width="2"
                                        stroke-linecap="round"
                                        stroke-linejoin="round"
                                    >
                                        <path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z" />
                                    </svg>
                                </span>
                                <h2 class="u-fav-state-title">{title}</h2>
                                <p class="u-fav-state-body">{body}</p>
                                <div class="u-fav-state-actions">
                                    {(cur_filter != FavFilter::All).then(|| view! {
                                        <button
                                            type="button"
                                            class="u-btn"
                                            on:click=move |_| {
                                                let needs_me_recovery = current_user_id
                                                    .try_get_untracked()
                                                    .flatten()
                                                    .is_none()
                                                    || stashed_hidden
                                                        .try_with_value(Option::is_some)
                                                        .unwrap_or(false);
                                                if needs_me_recovery {
                                                    resolve_me_and_load.run(Some(FavFilter::All));
                                                } else {
                                                    load_page.run((Some(FavFilter::All), false, None));
                                                }
                                            }
                                        >
                                            "Show all favorites"
                                        </button>
                                    })}
                                    <a class="u-btn u-btn--secondary" href="/">"Browse gallery"</a>
                                </div>
                            </section>
                        }
                        .into_any()
                    }
                    FavoritesViewState::Ready => view! {
                        <>
                            {move || base_cards.with(Vec::is_empty).then(|| view! {
                                <section class="u-card u-fav-state">
                                    <p class="u-fav-state-body">
                                        "No items left on this page \u{2014} load the next page to see more favorites."
                                    </p>
                                </section>
                            })}

                            <MasonryGallery
                                cards=cards
                                density=density.into()
                                panic_epoch=invalidation_epoch.into()
                                on_open=on_open_card
                                on_unlock_click=on_unlock_click
                                on_like_toggle=on_like_toggle
                                on_hide_toggle=on_hide_toggle
                                on_report_click=on_report_click
                            />

                            {move || next_cursor.get().map(|cur| {
                                let is_loading_more = move || {
                                    load_state.with(|s| s.loading_more || s.loading)
                                };
                                view! {
                                    <div class="u-row" style="justify-content:center;">
                                        <button
                                            type="button"
                                            class="u-btn u-btn--secondary"
                                            disabled=is_loading_more
                                            on:click=move |_| load_page.run((None, true, Some(cur.clone())))
                                        >
                                            {move || if is_loading_more() {
                                                view! {
                                                    <span class="u-spinner u-spinner--sm" aria-hidden="true"></span>
                                                    <span>"Loading more\u{2026}"</span>
                                                }.into_any()
                                            } else {
                                                view! { <span>"Load more"</span> }.into_any()
                                            }}
                                        </button>
                                    </div>
                                }
                            })}
                        </>
                    }
                    .into_any(),
                }}
            </div>

            <Lightbox
                album=active_album
                density=density
                panic_epoch=invalidation_epoch.into()
                on_close=Callback::new(move |()| {
                    album_open_seq.update(|s| *s = s.wrapping_add(1));
                    base_album.set(None);
                })
                on_open_viewer=Callback::new(move |(idx, _list)| {
                    // Build ViewerItem list from authoritative base_album images so Policy v3
                    // Locked items never lose their Locked state in Viewer.
                    let (pid, base_list) = base_album.with_untracked(|a| {
                        a.as_ref()
                            .map(|alb| {
                                (
                                    Some(alb.post_id),
                                    alb.images.iter().map(ViewerItem::from_card).collect(),
                                )
                            })
                            .unwrap_or((None, Vec::new()))
                    });
                    viewer_post_id.set(pid);
                    base_viewer_items.set(base_list);
                    viewer_index.set(Some(idx));
                })
                on_like_post=Callback::new(move |(pid, next)| {
                    on_like_toggle.run((LikeTargetKind::Post, pid, next));
                })
                on_like_item=on_like_toggle
                on_hide_post=Callback::new(move |(pid, next)| {
                    on_hide_toggle.run((LikeTargetKind::Post, pid, next));
                })
                on_hide_item=on_hide_toggle
                on_report=on_report_click
                on_unlock_click=on_unlock_click
            />

            {move || {
                let pid = viewer_post_id.get();
                match pid {
                    Some(post_id) => {
                        let post_hidden = Signal::derive(move || {
                            hidden_keys.with(|s| s.contains(&format!("post:{post_id}")))
                        });
                        let post_liked = Signal::derive(move || {
                            if let Some(liked) = base_album.with(|a| {
                                a.as_ref()
                                    .filter(|alb| alb.post_id == post_id)
                                    .and_then(|alb| alb.liked)
                            }) {
                                return liked;
                            }
                            base_cards.with(|list| {
                                list.iter()
                                    .find(|c| c.kind == GalleryCardKind::Post && c.id == post_id)
                                    .and_then(|c| c.liked)
                                    .unwrap_or(false)
                            })
                        });
                        view! {
                            <Viewer
                                items=viewer_items
                                index=viewer_index
                                panic_epoch=invalidation_epoch.into()
                                post_id=post_id
                                post_liked=post_liked
                                post_hidden=post_hidden
                                on_like_toggle=on_like_toggle
                                on_hide_toggle=on_hide_toggle
                                on_report=on_report_click
                                on_unlock_click=on_unlock_click
                            />
                        }
                        .into_any()
                    }
                    None => view! {
                        <Viewer
                            items=viewer_items
                            index=viewer_index
                            panic_epoch=invalidation_epoch.into()
                            on_like_toggle=on_like_toggle
                            on_hide_toggle=on_hide_toggle
                            on_report=on_report_click
                            on_unlock_click=on_unlock_click
                        />
                    }
                    .into_any(),
                }
            }}

            <ReportDialog
                open=report_open.into()
                target_kind=report_kind.into()
                target_id=report_id.into()
                submitting=report_busy.into()
                error=report_err.into()
                success_message=report_ok.into()
                on_submit=on_report_submit
                on_close=Callback::new(move |()| report_open.set(false))
            />

            {move || undo_item.get().map(|(kind, id)| view! {
                <div class="u-toast" role="status">
                    <span>"Removed from favorites."</span>
                    <button
                        type="button"
                        class="u-btn u-btn--small"
                        on:click=move |_| on_like_toggle.run((kind, id, true))
                    >
                        "Undo"
                    </button>
                </div>
            })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_media_title_prefers_title_then_name_basename_then_empty() {
        assert_eq!(
            extract_media_title(&json!({
                "title": "Explicit Title",
                "name": "Album/photo_1"
            })),
            "Explicit Title"
        );
        assert_eq!(
            extract_media_title(&json!({
                "title": "   ",
                "name": "Title A/by Author - photo 1"
            })),
            "by Author - photo 1"
        );
        assert_eq!(
            extract_media_title(&json!({
                "state": "clear",
                "name": "simple_name"
            })),
            "simple_name"
        );
        assert_eq!(
            extract_media_title(&json!({
                "state": "clear",
                "name": "dir/"
            })),
            "dir/"
        );
        assert_eq!(
            extract_media_title(&json!({
                "state": "clear",
                "name": "   "
            })),
            ""
        );
        assert_eq!(
            extract_media_title(&json!({
                "state": "placeholder",
                "id": 42
            })),
            ""
        );
    }

    #[test]
    fn initial_mount_before_fetch_starts_is_loading_never_empty() {
        let state = FavoritesLoadState::initial();
        assert!(state.loading);
        assert!(!state.has_loaded);
        assert_eq!(state.view_state(0, false), FavoritesViewState::Loading);

        // Even if `loading` were somehow false before any clean load completes,
        // `has_loaded == false` still prevents a premature Empty state.
        let defensive = FavoritesLoadState {
            loading: false,
            ..FavoritesLoadState::initial()
        };
        assert_eq!(defensive.view_state(0, false), FavoritesViewState::Loading);
    }

    #[test]
    fn in_flight_initial_load_and_pending_previews_stay_loading() {
        let mut state = FavoritesLoadState::initial();
        let seq = state.begin_full_load(FavFilter::All);
        assert_eq!(seq, 1);
        assert_eq!(state.view_state(0, false), FavoritesViewState::Loading);

        // Step 1 (`/user/api/likes`) returned rows; Step 2 (`/api/like_previews`) is in flight.
        assert!(state.mark_previews_pending(seq, false));
        assert!(state.previews_pending);
        assert_eq!(state.view_state(0, false), FavoritesViewState::Loading);

        // Even if `loading` were cleared prematurely while `previews_pending` is true,
        // view state remains Loading.
        let mut mid = state.clone();
        mid.loading = false;
        assert_eq!(mid.view_state(0, false), FavoritesViewState::Loading);
    }

    #[test]
    fn likes_or_previews_error_renders_error_never_empty() {
        // Error on `/user/api/likes`
        let mut state = FavoritesLoadState::initial();
        let seq = state.begin_full_load(FavFilter::All);
        assert!(state.finish_load_err(seq, false, "Network error".into()));
        assert_eq!(
            state.view_state(0, false),
            FavoritesViewState::Error("Network error".into())
        );

        // Retry enters Loading cleanly and clears error
        let retry_seq = state.begin_full_load(FavFilter::All);
        assert_eq!(state.view_state(0, false), FavoritesViewState::Loading);

        // Error on `/api/like_previews` after likes succeeded
        assert!(state.mark_previews_pending(retry_seq, false));
        assert!(state.finish_load_err(retry_seq, false, "HTTP 503".into()));
        assert_eq!(
            state.view_state(0, false),
            FavoritesViewState::Error("HTTP 503".into())
        );
    }

    #[test]
    fn clean_empty_and_non_empty_loads_select_exact_states() {
        // Loaded 0 items, no cursor -> Empty
        let mut state = FavoritesLoadState::initial();
        let seq = state.begin_full_load(FavFilter::All);
        assert!(state.finish_full_load_ok(seq));
        assert_eq!(state.view_state(0, false), FavoritesViewState::Empty);

        // Loaded 0 items on current page but another page exists -> Ready (never falsely Empty)
        assert_eq!(state.view_state(0, true), FavoritesViewState::Ready);

        // Loaded N > 0 items -> Ready
        let seq2 = state.begin_full_load(FavFilter::Image);
        assert!(state.mark_previews_pending(seq2, false));
        assert!(state.finish_full_load_ok(seq2));
        assert_eq!(state.view_state(12, false), FavoritesViewState::Ready);

        // Unliking last visible item when no cursor remains -> Empty
        assert_eq!(state.view_state(0, false), FavoritesViewState::Empty);
    }

    #[test]
    fn tab_switching_resets_to_loading_and_ignores_stale_responses() {
        let mut state = FavoritesLoadState::initial();
        let seq_all = state.begin_full_load(FavFilter::All);
        assert!(state.finish_full_load_ok(seq_all));
        assert_eq!(state.view_state(8, false), FavoritesViewState::Ready);

        // Switch to Videos -> immediately Loading
        let seq_videos = state.begin_full_load(FavFilter::Video);
        assert_eq!(state.filter, FavFilter::Video);
        assert_eq!(state.view_state(0, false), FavoritesViewState::Loading);

        // Before Videos finishes, user switches to Posts
        let seq_posts = state.begin_full_load(FavFilter::Post);
        assert_eq!(state.filter, FavFilter::Post);
        assert_eq!(state.view_state(0, false), FavoritesViewState::Loading);

        // Stale Videos empty response arrives late -> MUST be ignored so Posts never flashes Empty
        assert!(!state.finish_full_load_ok(seq_videos));
        assert!(!state.mark_previews_pending(seq_videos, false));
        assert!(!state.finish_load_err(seq_videos, false, "stale".into()));
        assert_eq!(state.view_state(0, false), FavoritesViewState::Loading);

        // Posts response completes with items -> Ready
        assert!(state.mark_previews_pending(seq_posts, false));
        assert!(state.finish_full_load_ok(seq_posts));
        assert_eq!(state.view_state(3, true), FavoritesViewState::Ready);

        // Switch from an Empty tab to another tab -> immediately Loading
        let seq_empty = state.begin_full_load(FavFilter::Video);
        assert!(state.finish_full_load_ok(seq_empty));
        assert_eq!(state.view_state(0, false), FavoritesViewState::Empty);

        let _seq_back = state.begin_full_load(FavFilter::All);
        assert_eq!(state.view_state(0, false), FavoritesViewState::Loading);
    }

    #[test]
    fn pagination_append_preserves_ready_state_and_guards_errors() {
        let mut state = FavoritesLoadState::initial();
        let seq1 = state.begin_full_load(FavFilter::All);
        assert!(state.finish_full_load_ok(seq1));
        assert_eq!(state.view_state(48, true), FavoritesViewState::Ready);

        // Start "Load more": stays Ready while loading_more is true; duplicate click rejected
        let seq_more = state.begin_append_load().expect("append starts");
        assert!(state.loading_more);
        assert!(state.begin_append_load().is_none());
        assert_eq!(state.view_state(48, true), FavoritesViewState::Ready);

        // Previews pending on append does NOT replace gallery with skeleton
        assert!(state.mark_previews_pending(seq_more, true));
        assert!(!state.previews_pending);
        assert_eq!(state.view_state(48, true), FavoritesViewState::Ready);

        // Error during append keeps already-loaded items visible in Ready state
        assert!(state.finish_load_err(seq_more, true, "timeout".into()));
        assert!(!state.loading_more);
        assert_eq!(state.view_state(48, true), FavoritesViewState::Ready);

        // Retry append succeeds
        let seq_more_2 = state.begin_append_load().expect("retry append starts");
        assert!(state.finish_append_load_ok(seq_more_2));
        assert!(!state.loading_more);
        assert_eq!(state.view_state(96, false), FavoritesViewState::Ready);
    }

    #[test]
    fn logout_invalidation_stays_loading_and_cancels_inflight_requests() {
        let mut state = FavoritesLoadState::initial();
        let seq = state.begin_full_load(FavFilter::All);
        state.begin_logout_redirect();
        assert!(!state.is_current_request(seq));
        assert!(!state.finish_full_load_ok(seq));
        assert_eq!(state.view_state(0, false), FavoritesViewState::Loading);
    }

    #[test]
    fn loading_and_empty_copy_are_non_empty_for_all_filters() {
        for filter in [
            FavFilter::All,
            FavFilter::Post,
            FavFilter::Image,
            FavFilter::Video,
        ] {
            assert!(!loading_label(filter).is_empty());
            let (title, body) = empty_state_copy(filter);
            assert!(!title.is_empty());
            assert!(!body.is_empty());
        }
        assert_eq!(loading_label(FavFilter::All), "Loading your favorites\u{2026}");
    }

    #[test]
    fn policy_v3_revealed_url_stays_separate_checks_rev_expiry_parent_hide_and_fails_closed() {
        let locked_blurred = parse_media_value(
            &json!({
                "state": "blurred",
                "id": 104,
                "kind": "image",
                "width": 800,
                "height": 600,
                "can_click_reveal": true,
                "policy_rev": 3,
                "label": "Sensitive",
                "preset": "sensitive"
            }),
            104,
            GalleryMediaKind::Image,
        );
        assert!(locked_blurred.is_locked());

        // With matching policy_rev & unexpired timestamp & not hidden -> projects Clear
        let mut revealed = HashMap::new();
        revealed.insert(
            (GalleryMediaKind::Image, 104),
            RevealedEntry {
                url: "/media/image/104?cap=temp".to_string(),
                policy_rev: 3,
                expires_at: 2_000,
            },
        );
        assert!(project_revealed_media(&locked_blurred, "Test", false, &revealed, 1_500).is_clear());

        // Expired reveal entry MUST collapse back to Locked
        assert!(project_revealed_media(&locked_blurred, "Test", false, &revealed, 2_000).is_locked());
        assert!(project_revealed_media(&locked_blurred, "Test", false, &revealed, 2_500).is_locked());

        // Mismatched policy_rev MUST collapse back to Locked
        revealed.insert(
            (GalleryMediaKind::Image, 104),
            RevealedEntry {
                url: "/media/image/104?cap=old".to_string(),
                policy_rev: 2,
                expires_at: 9_999,
            },
        );
        assert!(project_revealed_media(&locked_blurred, "Test", false, &revealed, 1_500).is_locked());

        // Restore valid entry: while item or parent post is hidden -> stays Locked
        revealed.insert(
            (GalleryMediaKind::Image, 104),
            RevealedEntry {
                url: "/media/image/104?cap=temp".to_string(),
                policy_rev: 3,
                expires_at: 2_000,
            },
        );
        assert!(project_revealed_media(&locked_blurred, "Test", true, &revealed, 1_500).is_locked());

        // Parent post hide blocks reveal completion even when the child image itself is not hidden
        let mut hidden_keys = HashSet::new();
        hidden_keys.insert("post:50".to_string());
        let post_card = GalleryCard {
            key: "post:50".to_string(),
            id: 50,
            kind: GalleryCardKind::Post,
            title: "Post".to_string(),
            subtitle: None,
            media: locked_blurred.clone(),
            image_count: 1,
            video_count: 0,
            details_href: None,
            liked: Some(true),
            hidden: true,
        };
        assert!(is_reveal_blocked_by_hidden(
            GalleryMediaKind::Image,
            104,
            &hidden_keys,
            &[post_card],
            None,
            None,
            &[],
        ));
        assert!(is_reveal_blocked_by_hidden(
            GalleryMediaKind::Image,
            999,
            &hidden_keys,
            &[],
            None,
            Some(50),
            &[],
        ));
        // Closing viewer + album before reveal completes: captured `origin_post_ids` STILL
        // blocks caching the clear URL for a non-cover album image whose parent was hidden!
        let album_50 = LightboxAlbum {
            post_id: 50,
            title: "Post 50".into(),
            authors: Vec::new(),
            images: vec![GalleryCard {
                key: "image:999".into(),
                id: 999,
                kind: GalleryCardKind::Image,
                title: "Non-cover child".into(),
                subtitle: None,
                media: locked_blurred.clone(),
                image_count: 0,
                video_count: 0,
                details_href: None,
                liked: None,
                hidden: false,
            }],
            videos: Vec::new(),
            total_images: 1,
            total_videos: 0,
            liked: Some(true),
            hidden: false,
            hidden_video_ids: Vec::new(),
            loading: false,
            error: None,
        };
        let captured_from_viewer = capture_reveal_origin_post_ids(
            GalleryMediaKind::Image,
            999,
            true,
            Some(50),
            None,
            &[],
        );
        assert_eq!(captured_from_viewer, vec![50]);
        let captured_from_album = capture_reveal_origin_post_ids(
            GalleryMediaKind::Image,
            999,
            false,
            None,
            Some(&album_50),
            &[],
        );
        assert_eq!(captured_from_album, vec![50]);
        let post_grid_card_49 = GalleryCard {
            key: "post:49".into(),
            id: 49,
            kind: GalleryCardKind::Post,
            title: "Post 49 (shared cover)".into(),
            subtitle: None,
            media: locked_blurred.clone(),
            image_count: 1,
            video_count: 0,
            details_href: None,
            liked: Some(true),
            hidden: false,
        };
        let post_grid_card_50 = GalleryCard {
            key: "post:50".into(),
            id: 50,
            kind: GalleryCardKind::Post,
            title: "Post 50 (shared cover)".into(),
            subtitle: None,
            media: locked_blurred.clone(),
            image_count: 2,
            video_count: 0,
            details_href: None,
            liked: Some(true),
            hidden: false,
        };
        // Two posts sharing the same cover asset (`image:104`): MUST capture ALL matching
        // grid post IDs so hiding the second post (`post:50`) after switching filters still
        // blocks caching the clear URL fail-closed!
        let captured_from_grid = capture_reveal_origin_post_ids(
            GalleryMediaKind::Image,
            104,
            false,
            None,
            None,
            &[post_grid_card_49, post_grid_card_50],
        );
        assert_eq!(captured_from_grid, vec![49, 50]);
        assert!(is_reveal_blocked_by_hidden(
            GalleryMediaKind::Image,
            104,
            &hidden_keys,
            &[], // filter changed and removed post cards from grid!
            None,
            None,
            &captured_from_grid,
        ));
        assert!(is_reveal_blocked_by_hidden(
            GalleryMediaKind::Image,
            999,
            &hidden_keys,
            &[],
            None, // album closed
            None, // viewer closed
            &captured_from_viewer,
        ));

        // After hiding evicts entry, unhiding MUST remain Locked (never restores clear URL)
        revealed.remove(&(GalleryMediaKind::Image, 104));
        assert!(project_revealed_media(&locked_blurred, "Test", false, &revealed, 1_500).is_locked());

        // R6: Unknown or missing preview `state` MUST fail closed as Locked (never Clear)
        let unknown_state = parse_media_value(
            &json!({
                "state": "future_restricted_v4",
                "id": 200,
                "url": "/media/image/200"
            }),
            200,
            GalleryMediaKind::Image,
        );
        assert!(unknown_state.is_locked());
        let missing_state = parse_media_value(
            &json!({
                "id": 201,
                "url": "/media/image/201"
            }),
            201,
            GalleryMediaKind::Image,
        );
        assert!(missing_state.is_locked());
        let explicit_clear = parse_media_value(
            &json!({
                "state": "clear",
                "id": 202,
                "url": "/media/image/202"
            }),
            202,
            GalleryMediaKind::Image,
        );
        assert!(explicit_clear.is_clear());

        // R6: Failed `fetch_hidden_status` chunk MUST NOT clear already-hidden keys
        let mut existing_hidden: HashSet<String> = ["image:1", "image:2", "post:9"]
            .into_iter()
            .map(String::from)
            .collect();
        let partial_fetch = HiddenStatusFetchResult {
            hidden: ["image:3"].into_iter().map(String::from).collect(),
            // Chunk 1 (`image:1`, `image:3`) succeeded; Chunk 2 (`image:2`, `post:9`) failed!
            confirmed_keys: ["image:1", "image:3"].into_iter().map(String::from).collect(),
            unauthorized: false,
        };
        merge_hidden_status_update(&mut existing_hidden, &partial_fetch);
        assert!(!existing_hidden.contains("image:1")); // confirmed unhidden
        assert!(existing_hidden.contains("image:3")); // confirmed hidden
        assert!(existing_hidden.contains("image:2")); // failed chunk -> preserved!
        assert!(existing_hidden.contains("post:9")); // failed chunk -> preserved!

        // Closed viewer must never leak a stale `viewer_post_id` into reveal checks, and
        // `account_change` / `logout` invalidations must clear previous principal's `hidden_keys`.
        assert_eq!(effective_viewer_post_id(false, Some(50)), None);
        assert_eq!(effective_viewer_post_id(true, Some(50)), Some(50));
        assert!(should_clear_hidden_keys_on_invalidation("logout"));
        assert!(should_clear_hidden_keys_on_invalidation("account_change"));
        assert!(!should_clear_hidden_keys_on_invalidation("policy_change"));

        // Direct `HiddenSyncEvent::Items` deltas MUST require confirmed matching UIDs.
        assert!(!should_apply_hidden_items_delta(None, Some("user_a")));
        assert!(!should_apply_hidden_items_delta(Some("user_b"), Some("user_a")));
        assert!(!should_apply_hidden_items_delta(Some("user_b"), None));
        assert!(should_apply_hidden_items_delta(Some("user_b"), Some("user_b")));

        // Stashed hidden keys restore ONLY when `/me` confirms the exact same UID (wallet link).
        let stash_set: HashSet<String> = ["post:50"].into_iter().map(String::from).collect();
        assert_eq!(
            restore_stashed_hidden_if_same_uid(
                Some(("user_a".into(), stash_set.clone())),
                Some("user_a")
            ),
            Some(stash_set.clone())
        );
        assert_eq!(
            restore_stashed_hidden_if_same_uid(
                Some(("user_a".into(), stash_set.clone())),
                Some("user_b")
            ),
            None
        );
        assert_eq!(
            restore_stashed_hidden_if_same_uid(Some(("user_a".into(), stash_set)), None),
            None
        );

        // Hiding a captured shared-cover parent invalidates an in-flight reveal even if
        // subsequently unhidden before completion, while hiding an unrelated post does not.
        let mut pending_map: HashMap<u64, PendingRevealGuard> = HashMap::new();
        pending_map.insert(
            1,
            PendingRevealGuard {
                item_key: "image:104".into(),
                parent_post_ids: vec![49, 50],
                invalidated: false,
            },
        );
        invalidate_pending_reveals_for_key(&mut pending_map, "post", 99);
        assert!(!pending_map[&1].invalidated);
        invalidate_pending_reveals_for_key(&mut pending_map, "post", 50);
        assert!(pending_map[&1].invalidated);

        // Failed recovery (`!has_loaded`) renders Error + Retry even if stale cards remained.
        let mut failed_recovery = FavoritesLoadState::initial();
        let seq = failed_recovery.begin_full_load(FavFilter::Image);
        assert!(failed_recovery.finish_load_err(seq, false, "network down".into()));
        assert_eq!(
            failed_recovery.view_state(3, false),
            FavoritesViewState::Error("network down".into())
        );
    }
}
