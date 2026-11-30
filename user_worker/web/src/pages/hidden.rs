//! `/user/hidden` — Standalone Hidden / Blurred Items manager (parallel to `/user/favorites`).
//!
//! Displays all posts, images, and videos hidden/disliked by the signed-in user with
//! type filter tabs in the floating header, instant client-side search, newest/oldest
//! sorting, single & bulk unhide with cross-tab BroadcastChannel/storage sync, and
//! Policy v3 fail-closed preview projection (Peek is permitted strictly for Clear items).

use std::collections::{HashMap, HashSet};

use leptos::{prelude::*, task::spawn_local};
use lets_embed_ui::{FloatingHeader, HeaderVariant, use_toast_store};
use serde_json::{Value, json};

use crate::api::{self, BulkUnhideResp, HiddenListResp, HiddenRow, HiddenToggleResp, MeResp};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HiddenKindFilter {
    All,
    Post,
    Image,
    Video,
}

impl HiddenKindFilter {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HiddenSort {
    Newest,
    Oldest,
}

impl HiddenSort {
    fn from_value(v: &str) -> Self {
        match v {
            "oldest" => Self::Oldest,
            _ => Self::Newest,
        }
    }

    const fn as_value(self) -> &'static str {
        match self {
            Self::Newest => "newest",
            Self::Oldest => "oldest",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HiddenViewState {
    Loading,
    Error(String),
    Empty,
    Ready,
}

/// Pure zero-flash loading state machine for `/user/hidden`
/// (mirrors `FavoritesLoadState` so `Empty` never flashes while fetching).
#[derive(Clone, Debug, PartialEq, Eq)]
struct HiddenLoadState {
    filter: HiddenKindFilter,
    request_seq: u64,
    has_loaded: bool,
    loading: bool,
    previews_pending: bool,
    loading_more: bool,
    error: Option<String>,
}

impl HiddenLoadState {
    fn initial() -> Self {
        Self {
            filter: HiddenKindFilter::All,
            request_seq: 0,
            has_loaded: false,
            loading: true,
            previews_pending: false,
            loading_more: false,
            error: None,
        }
    }

    fn begin_full_load(&mut self, filter: HiddenKindFilter) -> u64 {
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

    fn is_current_request(&self, seq: u64) -> bool {
        self.request_seq == seq
    }

    fn view_state(&self, item_count: usize, has_next_cursor: bool) -> HiddenViewState {
        if self.loading || self.previews_pending {
            return HiddenViewState::Loading;
        }
        if let Some(err) = &self.error
            && (item_count == 0 || !self.has_loaded)
        {
            return HiddenViewState::Error(err.clone());
        }
        if !self.has_loaded {
            return HiddenViewState::Loading;
        }
        if item_count > 0 || has_next_cursor {
            HiddenViewState::Ready
        } else {
            HiddenViewState::Empty
        }
    }
}

/// Site-wide Policy v3 projection state preserved inside `/user/hidden`.
///
/// Security invariant: `"Peek"` is ONLY permitted for `Clear` entries — Policy v3
/// `Blurred` and `Placeholder` items NEVER expose clear media URLs here.
#[derive(Clone, Debug, PartialEq, Eq)]
enum HiddenPolicyState {
    Clear,
    Blurred { label: String },
    Placeholder { label: String },
}

impl HiddenPolicyState {
    fn can_peek(&self) -> bool {
        matches!(self, Self::Clear)
    }

    fn policy_badge(&self) -> Option<&str> {
        match self {
            Self::Clear => None,
            Self::Blurred { label } | Self::Placeholder { label } => Some(label.as_str()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HiddenEntry {
    key: String,
    kind: String,
    target_id: i64,
    reason: Option<String>,
    created_at: i64,
    title: String,
    authors: Vec<String>,
    filename: String,
    thumb_url: Option<String>,
    peek_video_url: Option<String>,
    policy_state: HiddenPolicyState,
    details_href: Option<String>,
    image_count: usize,
    video_count: usize,
}

fn hidden_basename(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match trimmed.rsplit_once('/') {
        Some((_, tail)) if !tail.trim().is_empty() => tail.trim().to_string(),
        _ => trimmed.to_string(),
    }
}

fn parse_hidden_media_state(val: &Value) -> (HiddenPolicyState, Option<String>) {
    match val.get("state").and_then(Value::as_str) {
        Some("clear") => {
            let url = val
                .get("url")
                .or_else(|| val.get("media_url"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            (HiddenPolicyState::Clear, url)
        }
        Some("blurred") => {
            let label = val
                .get("label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Blurred by policy")
                .to_string();
            let preview_url = val
                .get("preview_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            (HiddenPolicyState::Blurred { label }, preview_url)
        }
        Some("placeholder") | Some("locked") => {
            let label = val
                .get("mask")
                .and_then(|m| m.get("label"))
                .or_else(|| val.get("label"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Restricted Content")
                .to_string();
            (HiddenPolicyState::Placeholder { label }, None)
        }
        // Fail closed on missing or unknown preview state: never treat unknown
        // states as Clear or expose any URL.
        _ => (
            HiddenPolicyState::Placeholder {
                label: "Restricted Content".to_string(),
            },
            None,
        ),
    }
}

fn parse_hidden_entries(rows: &[HiddenRow], previews: &Value) -> Vec<HiddenEntry> {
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

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let key = format!("{}:{}", row.kind, row.target_id);
        match row.kind.as_str() {
            "post" => {
                if let Some(pv) = post_map.get(&row.target_id) {
                    let cover_val = pv.get("cover").unwrap_or(pv);
                    let (policy_state, cover_url) = parse_hidden_media_state(cover_val);
                    let title = pv
                        .get("title")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| format!("Post #{}", row.target_id));
                    let authors: Vec<String> =
                        if matches!(policy_state, HiddenPolicyState::Placeholder { .. }) {
                            Vec::new()
                        } else {
                            pv.get("authors")
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(|v| v.as_str().map(str::trim))
                                        .filter(|s| !s.is_empty())
                                        .map(ToOwned::to_owned)
                                        .collect()
                                })
                                .unwrap_or_default()
                        };
                    let image_count = pv
                        .get("image_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let video_count = pv
                        .get("video_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let cover_kind = cover_val
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("image");
                    let (thumb_url, peek_video_url) =
                        if cover_kind == "video" && policy_state.can_peek() {
                            (None, cover_url)
                        } else {
                            (cover_url, None)
                        };
                    let details_href = if policy_state.can_peek() && cover_kind != "video" {
                        cover_val
                            .get("id")
                            .and_then(Value::as_i64)
                            .map(|cid| format!("/details/{cid}"))
                    } else {
                        None
                    };
                    out.push(HiddenEntry {
                        key,
                        kind: row.kind.clone(),
                        target_id: row.target_id,
                        reason: row.reason.clone(),
                        created_at: row.created_at,
                        title,
                        authors,
                        filename: String::new(),
                        thumb_url,
                        peek_video_url,
                        policy_state,
                        details_href,
                        image_count,
                        video_count,
                    });
                } else {
                    out.push(HiddenEntry {
                        key,
                        kind: row.kind.clone(),
                        target_id: row.target_id,
                        reason: row.reason.clone(),
                        created_at: row.created_at,
                        title: format!("Post #{}", row.target_id),
                        authors: Vec::new(),
                        filename: String::new(),
                        thumb_url: None,
                        peek_video_url: None,
                        policy_state: HiddenPolicyState::Placeholder {
                            label: "Unavailable / Restricted".to_string(),
                        },
                        details_href: None,
                        image_count: 0,
                        video_count: 0,
                    });
                }
            }
            "video" => {
                if let Some(vv) = video_map.get(&row.target_id) {
                    let (policy_state, preview_or_url) = parse_hidden_media_state(vv);
                    let raw_name = vv
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let display_name = hidden_basename(&raw_name);
                    let title = if display_name.is_empty() {
                        format!("Video #{}", row.target_id)
                    } else {
                        display_name
                    };
                    // Never feed a Clear video media URL into an <img> tag; keep server-blurred
                    // image previews in `thumb_url` and preserve Clear video URLs in `peek_video_url`
                    // so clicking Peek renders `<video controls muted playsinline>`.
                    let (thumb_url, peek_video_url) =
                        if matches!(policy_state, HiddenPolicyState::Blurred { .. }) {
                            (preview_or_url, None)
                        } else if policy_state.can_peek() {
                            (None, preview_or_url)
                        } else {
                            (None, None)
                        };
                    out.push(HiddenEntry {
                        key,
                        kind: row.kind.clone(),
                        target_id: row.target_id,
                        reason: row.reason.clone(),
                        created_at: row.created_at,
                        title,
                        authors: Vec::new(),
                        filename: raw_name,
                        thumb_url,
                        peek_video_url,
                        policy_state,
                        details_href: None,
                        image_count: 0,
                        video_count: 1,
                    });
                } else {
                    out.push(HiddenEntry {
                        key,
                        kind: row.kind.clone(),
                        target_id: row.target_id,
                        reason: row.reason.clone(),
                        created_at: row.created_at,
                        title: format!("Video #{}", row.target_id),
                        authors: Vec::new(),
                        filename: String::new(),
                        thumb_url: None,
                        peek_video_url: None,
                        policy_state: HiddenPolicyState::Placeholder {
                            label: "Unavailable / Restricted".to_string(),
                        },
                        details_href: None,
                        image_count: 0,
                        video_count: 1,
                    });
                }
            }
            _ => {
                if let Some(iv) = image_map.get(&row.target_id) {
                    let (policy_state, thumb_url) = parse_hidden_media_state(iv);
                    let raw_name = iv
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let display_name = hidden_basename(&raw_name);
                    let title = if display_name.is_empty() {
                        format!("Image #{}", row.target_id)
                    } else {
                        display_name
                    };
                    let details_href = policy_state
                        .can_peek()
                        .then(|| format!("/details/{}", row.target_id));
                    out.push(HiddenEntry {
                        key,
                        kind: row.kind.clone(),
                        target_id: row.target_id,
                        reason: row.reason.clone(),
                        created_at: row.created_at,
                        title,
                        authors: Vec::new(),
                        filename: raw_name,
                        thumb_url,
                        peek_video_url: None,
                        policy_state,
                        details_href,
                        image_count: 0,
                        video_count: 0,
                    });
                } else {
                    out.push(HiddenEntry {
                        key,
                        kind: row.kind.clone(),
                        target_id: row.target_id,
                        reason: row.reason.clone(),
                        created_at: row.created_at,
                        title: format!("Image #{}", row.target_id),
                        authors: Vec::new(),
                        filename: String::new(),
                        thumb_url: None,
                        peek_video_url: None,
                        policy_state: HiddenPolicyState::Placeholder {
                            label: "Unavailable / Restricted".to_string(),
                        },
                        details_href: None,
                        image_count: 0,
                        video_count: 0,
                    });
                }
            }
        }
    }
    out
}

fn matches_hidden_search(entry: &HiddenEntry, raw_query: &str) -> bool {
    let trimmed = raw_query.trim();
    if trimmed.is_empty() {
        return true;
    }
    let id_str = entry.target_id.to_string();
    let hash_id = format!("#{id_str}");
    let title_lc = entry.title.to_ascii_lowercase();
    let file_lc = entry.filename.to_ascii_lowercase();
    let key_lc = entry.key.to_ascii_lowercase();
    let kind_lc = entry.kind.to_ascii_lowercase();
    let reason_lc = entry
        .reason
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let authors_lc: Vec<String> = entry
        .authors
        .iter()
        .map(|a| a.to_ascii_lowercase())
        .collect();

    trimmed.split_whitespace().all(|token| {
        let tok = token.to_ascii_lowercase();
        let tok_no_hash = tok.strip_prefix('#').unwrap_or(&tok);
        let tok_no_at = tok.strip_prefix('@').unwrap_or(&tok);
        title_lc.contains(&tok)
            || file_lc.contains(&tok)
            || key_lc.contains(&tok)
            || kind_lc == tok
            || id_str.contains(tok_no_hash)
            || hash_id.contains(&tok)
            || (!reason_lc.is_empty() && reason_lc.contains(&tok))
            || authors_lc
                .iter()
                .any(|a| a.contains(&tok) || a.contains(tok_no_at))
    })
}

fn sort_hidden_entries(entries: &mut [HiddenEntry], sort: HiddenSort) {
    match sort {
        HiddenSort::Newest => entries.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.target_id.cmp(&a.target_id))
        }),
        HiddenSort::Oldest => entries.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.target_id.cmp(&b.target_id))
        }),
    }
}

fn kind_badge_label(kind: &str) -> &'static str {
    match kind {
        "post" => "Post",
        "video" => "Video",
        _ => "Image",
    }
}

fn should_reload_hidden_tab(
    prev_epochs: (u64, u64),
    cur_epochs: (u64, u64),
    logging_out: bool,
) -> bool {
    cur_epochs != prev_epochs && !logging_out
}

#[component]
pub fn HiddenPage() -> impl IntoView {
    let toasts = use_toast_store();

    let current_user_id = RwSignal::new(None::<String>);
    let me_fetch_seq = StoredValue::new(0u64);
    let sync_epoch = RwSignal::new(0u64);
    let account_epoch = RwSignal::new(0u64);
    let logging_out = RwSignal::new(false);

    let load_state = RwSignal::new(HiddenLoadState::initial());
    let active_filter = Memo::new(move |_| load_state.with(|s| s.filter));
    let entries = RwSignal::new(Vec::<HiddenEntry>::new());
    let next_cursor = RwSignal::new(None::<String>);
    let filtered_total = RwSignal::new(0i64);
    let all_total = RwSignal::new(None::<i64>);

    let search_query = RwSignal::new(String::new());
    let sort_order = RwSignal::new(HiddenSort::Newest);
    let peeked_keys = RwSignal::new(HashSet::<String>::new());
    let selected_keys = RwSignal::new(HashSet::<String>::new());
    let mutating_keys = RwSignal::new(HashSet::<String>::new());
    let bulk_busy = RwSignal::new(false);

    let view_state = Memo::new(move |_| {
        let count = entries.with(Vec::len);
        let has_more = next_cursor.with(Option::is_some);
        load_state.with(|st| st.view_state(count, has_more))
    });

    let visible_entries = Memo::new(move |_| {
        let q = search_query.get();
        let sort = sort_order.get();
        let mut filtered: Vec<HiddenEntry> = entries.with(|list| {
            list.iter()
                .filter(|item| matches_hidden_search(item, &q))
                .cloned()
                .collect()
        });
        sort_hidden_entries(&mut filtered, sort);
        filtered
    });

    let selected_count = Memo::new(move |_| {
        selected_keys.with(|sel| {
            entries.with(|list| list.iter().filter(|e| sel.contains(&e.key)).count())
        })
    });

    let load_page = Callback::new(
        move |(next_filter, append, cursor): (Option<HiddenKindFilter>, bool, Option<String>)| {
            if logging_out.try_get_untracked().unwrap_or(false) {
                return;
            }
            let mut started_seq = None;
            let mut cur_filter = HiddenKindFilter::All;

            let _ = load_state.try_update(|st| {
                if append {
                    if let Some(seq) = st.begin_append_load() {
                        started_seq = Some(seq);
                        cur_filter = st.filter;
                    }
                } else {
                    let target = next_filter.unwrap_or(st.filter);
                    started_seq = Some(st.begin_full_load(target));
                    cur_filter = target;
                }
            });

            let Some(seq) = started_seq else {
                return;
            };
            let init_epoch = account_epoch.try_get_untracked();

            if !append {
                let _ = entries.try_set(Vec::new());
                let _ = next_cursor.try_set(None);
                let _ = selected_keys.try_update(HashSet::clear);
                let _ = peeked_keys.try_update(HashSet::clear);
            }

            spawn_local(async move {
                let is_still_current = || {
                    account_epoch.try_get_untracked() == init_epoch
                        && load_state
                            .try_with_untracked(|s| s.is_current_request(seq))
                            .unwrap_or(false)
                };

                let mut url = String::from("/user/api/hidden?limit=48");
                if let Some(k) = cur_filter.as_query() {
                    url.push_str("&kind=");
                    url.push_str(k);
                }
                if let Some(c) = cursor.as_deref().filter(|s| !s.is_empty()) {
                    url.push_str("&cursor=");
                    url.push_str(&urlencoding::encode(c));
                }

                let list_resp = match api::get_json::<HiddenListResp>(&url).await {
                    Ok(r) => r,
                    Err(e) if e.status == 401 => {
                        if is_still_current() {
                            api::purge_hidden_session_caches();
                            api::navigate_hard(
                                "/user/login?next=/user/hidden&reason=session_expired",
                            );
                        }
                        return;
                    }
                    Err(e) => {
                        if !is_still_current() {
                            return;
                        }
                        let msg = e.display();
                        let mut applied = false;
                        let _ = load_state.try_update(|st| {
                            applied = st.finish_load_err(seq, append, msg.clone());
                        });
                        if applied {
                            toasts.error("Could not load hidden items", Some(msg));
                        }
                        return;
                    }
                };

                if !is_still_current() {
                    return;
                }

                let _ = filtered_total.try_set(list_resp.total);
                if cur_filter == HiddenKindFilter::All {
                    let _ = all_total.try_set(Some(list_resp.total));
                }

                if list_resp.items.is_empty() {
                    let _ = next_cursor.try_set(list_resp.next_cursor);
                    if append {
                        let _ = load_state.try_update(|st| {
                            st.finish_append_load_ok(seq);
                        });
                    } else {
                        let _ = entries.try_set(Vec::new());
                        let _ = load_state.try_update(|st| {
                            st.finish_full_load_ok(seq);
                        });
                    }
                    return;
                }

                let mut marked = false;
                let _ = load_state.try_update(|st| {
                    marked = st.mark_previews_pending(seq, append);
                });
                if !marked {
                    return;
                }

                let mut posts = Vec::new();
                let mut images = Vec::new();
                let mut videos = Vec::new();
                for row in &list_resp.items {
                    match row.kind.as_str() {
                        "post" => posts.push(row.target_id),
                        "video" => videos.push(row.target_id),
                        _ => images.push(row.target_id),
                    }
                }

                let previews = match api::post_json::<_, Value>(
                    "/api/like_previews",
                    &json!({ "posts": posts, "images": images, "videos": videos }),
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) if e.status == 401 => {
                        if is_still_current() {
                            api::purge_hidden_session_caches();
                            api::navigate_hard(
                                "/user/login?next=/user/hidden&reason=session_expired",
                            );
                        }
                        return;
                    }
                    Err(e) => {
                        if !is_still_current() {
                            return;
                        }
                        let msg = e.display();
                        let mut applied = false;
                        let _ = load_state.try_update(|st| {
                            applied = st.finish_load_err(seq, append, msg.clone());
                        });
                        if applied {
                            toasts.error("Could not load item previews", Some(msg));
                        }
                        return;
                    }
                };

                if !is_still_current() {
                    return;
                }

                let batch = parse_hidden_entries(&list_resp.items, &previews);
                let _ = next_cursor.try_set(list_resp.next_cursor);
                if append {
                    let _ = entries.try_update(|list| {
                        let existing: HashSet<String> =
                            list.iter().map(|e| e.key.clone()).collect();
                        for item in batch {
                            if !existing.contains(&item.key) {
                                list.push(item);
                            }
                        }
                    });
                    let _ = load_state.try_update(|st| {
                        st.finish_append_load_ok(seq);
                    });
                } else {
                    let _ = entries.try_set(batch);
                    let _ = load_state.try_update(|st| {
                        st.finish_full_load_ok(seq);
                    });
                }
            });
        },
    );

    let resolve_me_and_load = Callback::new(move |next_filter: Option<HiddenKindFilter>| {
        if logging_out.try_get_untracked().unwrap_or(false) {
            return;
        }
        let init_epoch = account_epoch.try_get_untracked();
        let req_seq = me_fetch_seq
            .try_update_value(|s| {
                *s = s.wrapping_add(1);
                *s
            })
            .unwrap_or(0);
        let _ = entries.try_set(Vec::new());
        let _ = next_cursor.try_set(None);
        let _ = selected_keys.try_update(HashSet::clear);
        let _ = peeked_keys.try_update(HashSet::clear);
        let _ = load_state.try_update(|st| {
            let target = next_filter.unwrap_or(st.filter);
            let _ = st.begin_full_load(target);
        });
        spawn_local(async move {
            let res = api::get_json::<MeResp>("/user/api/me").await;
            if me_fetch_seq.try_get_value() != Some(req_seq)
                || account_epoch.try_get_untracked() != init_epoch
            {
                return;
            }
            match res {
                Ok(me_resp) => {
                    let uid = (!me_resp.user_id.trim().is_empty()).then_some(me_resp.user_id);
                    let _ = current_user_id.try_set(uid);
                    load_page.run((next_filter, false, None));
                }
                Err(e) if e.status == 401 => {
                    api::purge_hidden_session_caches();
                    api::navigate_hard("/user/login?next=/user/hidden&reason=session_expired");
                }
                Err(e) => {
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

    // Resolve current user ID & load initial page on mount.
    Effect::new(move |_| {
        if !logging_out.get_untracked() && load_state.with_untracked(|s| s.request_seq == 0) {
            resolve_me_and_load.run(None);
        }
    });

    // Cross-tab BroadcastChannel / storage invalidation on logout, account switch, or policy change.
    api::use_safety_invalidation_listener(move |reason| {
        let _ = peeked_keys.try_update(HashSet::clear);
        let _ = selected_keys.try_update(HashSet::clear);
        if reason == "logout" {
            let _ = logging_out.try_set(true);
            let _ = account_epoch.try_update(|e| *e = e.wrapping_add(1));
            let _ = current_user_id.try_set(None);
            let _ = entries.try_set(Vec::new());
            let _ = next_cursor.try_set(None);
            api::purge_hidden_session_caches();
            api::navigate_hard("/user/login");
        } else if reason == "account_change"
            || current_user_id.try_get_untracked().flatten().is_none()
        {
            let _ = account_epoch.try_update(|e| *e = e.wrapping_add(1));
            let _ = current_user_id.try_set(None);
            let _ = all_total.try_set(None);
            resolve_me_and_load.run(None);
        } else {
            let _ = sync_epoch.try_update(|e| *e = e.wrapping_add(1));
        }
    });

    // Cross-tab per-user hidden/blurred sync: ignore other users' events.
    api::use_hidden_change_listener(move |ev| {
        let cur_uid = current_user_id.try_get_untracked().flatten();
        if let (Some(ev_uid), Some(my_uid)) = (ev.user_id(), cur_uid.as_deref())
            && ev_uid != my_uid
        {
            return;
        }
        let _ = sync_epoch.try_update(|e| *e = e.wrapping_add(1));
    });

    // Reload cleanly (and evict any peeked thumbnails) on cross-tab hidden/policy updates.
    let last_sync = StoredValue::new((sync_epoch.get_untracked(), account_epoch.get_untracked()));
    Effect::new(move |_| {
        let cur = (sync_epoch.get(), account_epoch.get());
        let prev = last_sync.get_value();
        if cur != prev {
            last_sync.set_value(cur);
            peeked_keys.update(HashSet::clear);
            selected_keys.update(HashSet::clear);
            // `account_change` already triggers `resolve_me_and_load`; only reload here for
            // same-account `sync_epoch` updates.
            if cur.1 == prev.1 && should_reload_hidden_tab(prev, cur, logging_out.get_untracked()) {
                load_page.run((None, false, None));
            }
        }
    });

    let on_logout = move |_| {
        if logging_out.get_untracked() {
            return;
        }
        logging_out.set(true);
        spawn_local(async move {
            match api::post_empty("/user/api/logout").await {
                Ok(()) => {
                    let _ = account_epoch.try_update(|e| *e = e.wrapping_add(1));
                    api::purge_hidden_session_caches();
                    api::broadcast_safety_invalidation("logout");
                    toasts.info("Signed out", None);
                    api::navigate_hard("/user/login");
                }
                Err(e) => {
                    toasts.error("Sign out failed", Some(e.display()));
                    let _ = logging_out.try_set(false);
                }
            }
        });
    };

    let on_unhide_one = Callback::new(move |(kind, target_id): (String, i64)| {
        let key = format!("{kind}:{target_id}");
        if mutating_keys
            .try_with_untracked(|s| s.contains(&key))
            .unwrap_or(true)
            || bulk_busy.try_get_untracked().unwrap_or(true)
        {
            return;
        }
        let init_uid = current_user_id.try_get_untracked().flatten();
        let init_epoch = account_epoch.try_get_untracked();
        let _ = mutating_keys.try_update(|s| {
            s.insert(key.clone());
        });
        spawn_local(async move {
            let res = api::delete_json::<_, HiddenToggleResp>(
                "/user/api/hidden",
                &json!({ "kind": kind, "target_id": target_id }),
            )
            .await;
            let same_principal = account_epoch.try_get_untracked() == init_epoch
                && current_user_id.try_get_untracked().flatten() == init_uid;
            match res {
                Ok(_) if same_principal => {
                    let mut actually_removed = 0i64;
                    let _ = entries.try_update(|list| {
                        let before = list.len();
                        list.retain(|e| e.key != key);
                        actually_removed = before.saturating_sub(list.len()) as i64;
                    });
                    let _ = selected_keys.try_update(|s| {
                        s.remove(&key);
                    });
                    let _ = peeked_keys.try_update(|s| {
                        s.remove(&key);
                    });
                    if actually_removed > 0 {
                        let _ = filtered_total.try_update(|n| *n = (*n - actually_removed).max(0));
                        let _ = all_total.try_update(|opt| {
                            if let Some(n) = opt {
                                *n = (*n - actually_removed).max(0);
                            }
                        });
                    }
                    api::broadcast_hidden_change(
                        init_uid.as_deref(),
                        &[(kind.as_str(), target_id, false)],
                    );
                    toasts.info(
                        format!("{} unhidden", kind_badge_label(&kind)),
                        Some("Blur removed \u{2014} visible again across your gallery.".into()),
                    );
                }
                Ok(_) => {}
                Err(e) if same_principal => {
                    toasts.error("Could not unhide item", Some(e.display()));
                }
                Err(_) => {}
            }
            let _ = mutating_keys.try_update(|s| {
                s.remove(&key);
            });
        });
    });

    let on_bulk_unhide = Callback::new(move |()| {
        if bulk_busy.try_get_untracked().unwrap_or(true)
            || !mutating_keys
                .try_with_untracked(HashSet::is_empty)
                .unwrap_or(false)
        {
            return;
        }
        let targets: Vec<(String, i64, String)> = selected_keys
            .try_with_untracked(|sel| {
                entries
                    .try_with_untracked(|list| {
                        list.iter()
                            .filter(|e| sel.contains(&e.key))
                            .map(|e| (e.kind.clone(), e.target_id, e.key.clone()))
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        if targets.is_empty() {
            return;
        }
        let init_uid = current_user_id.try_get_untracked().flatten();
        let init_epoch = account_epoch.try_get_untracked();
        let _ = bulk_busy.try_set(true);
        spawn_local(async move {
            let is_same_principal = || {
                account_epoch.try_get_untracked() == init_epoch
                    && current_user_id.try_get_untracked().flatten() == init_uid
            };
            let mut removed_keys = HashSet::<String>::new();
            let mut broadcast_items: Vec<(String, i64, bool)> = Vec::new();
            let mut first_err: Option<String> = None;

            for chunk in targets.chunks(100) {
                if !is_same_principal() {
                    break;
                }
                let items_json: Vec<Value> = chunk
                    .iter()
                    .map(|(k, id, _)| json!({ "kind": k, "target_id": id }))
                    .collect();
                match api::post_json::<_, BulkUnhideResp>(
                    "/user/api/hidden/bulk-remove",
                    &json!({ "items": items_json }),
                )
                .await
                {
                    Ok(_) => {
                        if !is_same_principal() {
                            break;
                        }
                        for (k, id, key) in chunk {
                            removed_keys.insert(key.clone());
                            broadcast_items.push((k.clone(), *id, false));
                        }
                    }
                    Err(e) => {
                        if !is_same_principal() {
                            break;
                        }
                        if first_err.is_none() {
                            first_err = Some(e.display());
                        }
                    }
                }
            }

            if is_same_principal() {
                let count = removed_keys.len() as i64;
                if count > 0 {
                    let mut actually_removed = 0i64;
                    let _ = entries.try_update(|list| {
                        let before = list.len();
                        list.retain(|e| !removed_keys.contains(&e.key));
                        actually_removed = before.saturating_sub(list.len()) as i64;
                    });
                    let _ = selected_keys.try_update(|s| s.retain(|k| !removed_keys.contains(k)));
                    let _ = peeked_keys.try_update(|s| s.retain(|k| !removed_keys.contains(k)));
                    if actually_removed > 0 {
                        let _ = filtered_total.try_update(|n| *n = (*n - actually_removed).max(0));
                        let _ = all_total.try_update(|opt| {
                            if let Some(n) = opt {
                                *n = (*n - actually_removed).max(0);
                            }
                        });
                    }
                    let borrowed: Vec<(&str, i64, bool)> = broadcast_items
                        .iter()
                        .map(|(k, id, h)| (k.as_str(), *id, *h))
                        .collect();
                    api::broadcast_hidden_change(init_uid.as_deref(), &borrowed);
                    let noun = if count == 1 { "item" } else { "items" };
                    toasts.success(
                        format!("Unhid {count} {noun}"),
                        Some("Blur removed across your open tabs.".into()),
                    );
                }
                if let Some(err) = first_err {
                    toasts.error("Some items could not be unhidden", Some(err));
                }
            }
            let _ = bulk_busy.try_set(false);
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
                        <a class="u-nav-link" href="/user/favorites">"Favorites"</a>
                        <a class="u-nav-link is-active" href="/user/hidden">
                            <span>"Hidden"</span>
                            {move || all_total.get().map(|n| view! {
                                <span class="u-tab-badge">{api::format_number(n)}</span>
                            })}
                        </a>
                    </nav>
                }.into_any()
                center=move || view! {
                    <div class="u-tabs" role="tablist" aria-label="Filter hidden items">
                        {[
                            HiddenKindFilter::All,
                            HiddenKindFilter::Post,
                            HiddenKindFilter::Image,
                            HiddenKindFilter::Video,
                        ]
                        .into_iter()
                        .map(|f| {
                            view! {
                                <button
                                    type="button"
                                    role="tab"
                                    aria-selected=move || if active_filter.get() == f { "true" } else { "false" }
                                    class=move || if active_filter.get() == f { "u-tab is-active" } else { "u-tab" }
                                    on:click=move |_| {
                                        let needs_me = current_user_id.try_get_untracked().flatten().is_none();
                                        let skip = !needs_me
                                            && load_state.with_untracked(|s| s.filter == f && s.error.is_none());
                                        if skip {
                                            return;
                                        }
                                        if needs_me {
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
                        <button
                            type="button"
                            class="u-btn u-btn--secondary u-btn--small"
                            disabled=move || logging_out.get()
                            on:click=on_logout
                        >
                            "Sign out"
                        </button>
                    </div>
                }.into_any()
            />

            <div class="u-stack">
                <section class="u-card u-hidden-header-card">
                    <div class="u-between">
                        <div>
                            <h2 style="margin:0 0 4px;">"Hidden / Blurred Items"</h2>
                            <p class="u-sub" style="margin:0;">
                                "Posts, images, and videos you hide stay blurred everywhere in your gallery and favorites. Site-wide content safety rules still apply even after you cancel a personal blur."
                            </p>
                        </div>
                        <span class="u-badge">
                            {move || {
                                let n = filtered_total.get();
                                if n == 1 {
                                    "1 hidden item".to_string()
                                } else {
                                    format!("{} hidden items", api::format_number(n))
                                }
                            }}
                        </span>
                    </div>

                    <div class="u-hidden-controls">
                        <div class="u-hidden-search-wrap" style="flex:1; min-width:220px;">
                            <input
                                type="search"
                                class="u-input u-hidden-search"
                                aria-label="Search hidden items"
                                placeholder="Search title, author, filename, #ID, or note\u{2026}"
                                prop:value=move || search_query.get()
                                on:input=move |ev| search_query.set(event_target_value(&ev))
                            />
                            {move || (!search_query.with(String::is_empty)).then(|| view! {
                                <button
                                    type="button"
                                    class="u-btn u-btn--secondary u-btn--small"
                                    on:click=move |_| search_query.set(String::new())
                                >
                                    "Clear"
                                </button>
                            })}
                        </div>

                        <label class="u-hidden-sort">
                            <span class="u-hidden-sort-label">"Sort:"</span>
                            <select
                                class="u-select u-hidden-sort-select"
                                aria-label="Sort hidden items"
                                prop:value=move || sort_order.get().as_value()
                                on:change=move |ev| {
                                    sort_order.set(HiddenSort::from_value(&event_target_value(&ev)));
                                }
                            >
                                <option value="newest">"Newest hidden"</option>
                                <option value="oldest">"Oldest hidden"</option>
                            </select>
                        </label>
                    </div>
                </section>

                {move || match view_state.get() {
                    HiddenViewState::Loading => view! {
                        <section
                            class="u-card u-fav-loading"
                            role="status"
                            aria-live="polite"
                            aria-busy="true"
                        >
                            <div class="u-fav-loading-banner">
                                <span class="u-spinner" aria-hidden="true"></span>
                                <span>"Loading your hidden items\u{2026}"</span>
                            </div>
                            <div class="u-hidden-skeleton-grid" aria-hidden="true">
                                {(0..6).map(|_| view! { <div class="u-hidden-skeleton-card"></div> }).collect_view()}
                            </div>
                        </section>
                    }.into_any(),
                    HiddenViewState::Error(err_msg) => view! {
                        <section class="u-card u-fav-state u-fav-state--error" role="alert">
                            <h3 class="u-fav-state-title">"Couldn\u{2019}t load your hidden items"</h3>
                            <p class="u-fav-state-body">
                                "Your personal block list is safe \u{2014} please try again."
                            </p>
                            {(!err_msg.is_empty()).then(|| view! {
                                <p class="u-fav-state-detail">{err_msg}</p>
                            })}
                            <div class="u-fav-state-actions">
                                <button
                                    type="button"
                                    class="u-btn"
                                    on:click=move |_| {
                                        if current_user_id.try_get_untracked().flatten().is_none() {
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
                    }.into_any(),
                    HiddenViewState::Empty => {
                        let cur = active_filter.get();
                        view! {
                            <section class="u-card u-fav-state u-fav-state--empty">
                                <h3 class="u-fav-state-title">
                                    {match cur {
                                        HiddenKindFilter::All => "No hidden or blurred items",
                                        HiddenKindFilter::Post => "No hidden posts",
                                        HiddenKindFilter::Image => "No hidden images",
                                        HiddenKindFilter::Video => "No hidden videos",
                                    }}
                                </h3>
                                <p class="u-fav-state-body">
                                    "Click the Hide / Blur button on any post, image, or video in the gallery to blur it across your account."
                                </p>
                                <div class="u-fav-state-actions">
                                    {(cur != HiddenKindFilter::All).then(|| view! {
                                        <button
                                            type="button"
                                            class="u-btn"
                                            on:click=move |_| {
                                                if current_user_id.try_get_untracked().flatten().is_none() {
                                                    resolve_me_and_load.run(Some(HiddenKindFilter::All));
                                                } else {
                                                    load_page.run((Some(HiddenKindFilter::All), false, None));
                                                }
                                            }
                                        >
                                            "Show all hidden items"
                                        </button>
                                    })}
                                    <a class="u-btn u-btn--secondary" href="/">"Browse gallery"</a>
                                </div>
                            </section>
                        }.into_any()
                    }
                    HiddenViewState::Ready => view! {
                        <>
                            <div class="u-hidden-bulk-bar">
                                <div class="u-row">
                                    <button
                                        type="button"
                                        class="u-btn u-btn--secondary u-btn--small"
                                        disabled=move || visible_entries.with(Vec::is_empty) || bulk_busy.get()
                                        on:click=move |_| {
                                            let vis_keys: Vec<String> = visible_entries
                                                .with_untracked(|v| v.iter().map(|e| e.key.clone()).collect());
                                            selected_keys.update(|s| {
                                                for k in vis_keys {
                                                    s.insert(k);
                                                }
                                            });
                                        }
                                    >
                                        "Select all visible"
                                    </button>
                                    {move || (selected_count.get() > 0).then(|| view! {
                                        <button
                                            type="button"
                                            class="u-btn u-btn--secondary u-btn--small"
                                            disabled=move || bulk_busy.get()
                                            on:click=move |_| selected_keys.update(HashSet::clear)
                                        >
                                            "Clear selection"
                                        </button>
                                    })}
                                    <span class="u-hidden-count-note">
                                        {move || {
                                            let vis = visible_entries.with(Vec::len);
                                            let loaded = entries.with(Vec::len);
                                            let tot = filtered_total.get().max(loaded as i64);
                                            if vis != loaded {
                                                format!("{vis} match(es) in {loaded} loaded of {tot}")
                                            } else {
                                                format!("Showing {loaded} of {tot}")
                                            }
                                        }}
                                    </span>
                                </div>

                                {move || {
                                    let n = selected_count.get();
                                    (n > 0).then(|| view! {
                                        <button
                                            type="button"
                                            class="u-btn u-btn--small"
                                            disabled=move || {
                                                bulk_busy.get() || !mutating_keys.with(HashSet::is_empty)
                                            }
                                            on:click=move |_| on_bulk_unhide.run(())
                                        >
                                            {move || if bulk_busy.get() {
                                                "Unhiding\u{2026}".to_string()
                                            } else {
                                                format!("Unhide selected ({n})")
                                            }}
                                        </button>
                                    })
                                }}
                            </div>

                            {move || {
                                let list = visible_entries.get();
                                if list.is_empty() {
                                    let has_query = !search_query.with(String::is_empty);
                                    return view! {
                                        <section class="u-card u-fav-state">
                                            <h3 class="u-fav-state-title">
                                                {if has_query {
                                                    "No matching hidden items"
                                                } else {
                                                    "No hidden items on this page"
                                                }}
                                            </h3>
                                            <p class="u-fav-state-body">
                                                {if has_query {
                                                    "Try a different search term or load more items if you have additional pages."
                                                } else {
                                                    "Load the next page to see remaining hidden items."
                                                }}
                                            </p>
                                            {has_query.then(|| view! {
                                                <div class="u-fav-state-actions">
                                                    <button
                                                        type="button"
                                                        class="u-btn u-btn--secondary"
                                                        on:click=move |_| search_query.set(String::new())
                                                    >
                                                        "Clear search"
                                                    </button>
                                                </div>
                                            })}
                                        </section>
                                    }.into_any();
                                }

                                view! {
                                    <div class="u-hidden-grid">
                                        {list.into_iter().map(|entry| {
                                            let key = entry.key.clone();
                                            let key_sel = key.clone();
                                            let key_sel_click = key.clone();
                                            let key_peek = key.clone();
                                            let key_peek_btn = key.clone();
                                            let key_busy = key.clone();
                                            let kind_unhide = entry.kind.clone();
                                            let target_id = entry.target_id;
                                            let can_peek = entry.policy_state.can_peek()
                                                && (entry.thumb_url.is_some()
                                                    || entry.peek_video_url.is_some());
                                            let policy_badge = entry.policy_state.policy_badge().map(ToOwned::to_owned);
                                            let policy_badge_thumb = policy_badge.clone();
                                            let title_attr = entry.title.clone();
                                            let kind_lbl = kind_badge_label(&entry.kind);
                                            let date_str = if entry.created_at > 0 {
                                                api::format_epoch_date(entry.created_at as u64)
                                            } else {
                                                String::new()
                                            };
                                            let stats_str = if entry.kind == "post" && (entry.image_count > 0 || entry.video_count > 0) {
                                                match (entry.image_count, entry.video_count) {
                                                    (ic, vc) if ic > 0 && vc > 0 => Some(format!("{ic} img \u{00B7} {vc} vid")),
                                                    (ic, _) if ic > 0 => Some(format!("{ic} img")),
                                                    (_, vc) => Some(format!("{vc} vid")),
                                                }
                                            } else {
                                                None
                                            };
                                            let authors_line = (!entry.authors.is_empty()).then(|| {
                                                entry
                                                    .authors
                                                    .iter()
                                                    .map(|a| format!("@{a}"))
                                                    .collect::<Vec<_>>()
                                                    .join(", ")
                                            });
                                            let thumb_url = entry.thumb_url.clone();
                                            let peek_video_url = entry.peek_video_url.clone();
                                            let alt_text = entry.title.clone();
                                            let is_video = entry.kind == "video" || peek_video_url.is_some();

                                            view! {
                                                <article
                                                    class=move || {
                                                        if selected_keys.with(|s| s.contains(&key_sel)) {
                                                            "u-hidden-card is-selected"
                                                        } else {
                                                            "u-hidden-card"
                                                        }
                                                    }
                                                >
                                                    <div class="u-hidden-thumb">
                                                        <label class="u-hidden-check" title="Select item for bulk unhide">
                                                            <input
                                                                type="checkbox"
                                                                aria-label=format!("Select {} #{}", kind_lbl, target_id)
                                                                prop:checked=move || selected_keys.with(|s| s.contains(&key))
                                                                on:change=move |ev| {
                                                                    let checked = event_target_checked(&ev);
                                                                    let k = key_sel_click.clone();
                                                                    selected_keys.update(|s| {
                                                                        if checked {
                                                                            s.insert(k);
                                                                        } else {
                                                                            s.remove(&k);
                                                                        }
                                                                    });
                                                                }
                                                            />
                                                        </label>

                                                        {move || {
                                                            let peeking = can_peek && peeked_keys.with(|s| s.contains(&key_peek));
                                                            if peeking && let Some(vsrc) = peek_video_url.clone() {
                                                                view! {
                                                                    <video
                                                                        class="u-hidden-thumb-video"
                                                                        src=vsrc
                                                                        controls=true
                                                                        muted=true
                                                                        playsinline=true
                                                                        preload="metadata"
                                                                    />
                                                                }.into_any()
                                                            } else if let Some(src) = thumb_url.clone() {
                                                                let img_cls = if peeking {
                                                                    "u-hidden-thumb-img is-peeked"
                                                                } else {
                                                                    "u-hidden-thumb-img"
                                                                };
                                                                view! {
                                                                    <img
                                                                        loading="lazy"
                                                                        decoding="async"
                                                                        class=img_cls
                                                                        src=src
                                                                        alt=alt_text.clone()
                                                                    />
                                                                    {(!peeking).then(|| view! {
                                                                        <div class="u-hidden-thumb-scrim" aria-hidden="true">
                                                                            <span class="u-hidden-thumb-pill">
                                                                                {if policy_badge_thumb.is_some() {
                                                                                    "Policy + Hidden"
                                                                                } else {
                                                                                    "Blurred"
                                                                                }}
                                                                            </span>
                                                                        </div>
                                                                    })}
                                                                }.into_any()
                                                            } else {
                                                                view! {
                                                                    <div class="u-hidden-thumb-placeholder">
                                                                        <span class="u-hidden-thumb-pill">
                                                                            {if let Some(ref lbl) = policy_badge_thumb {
                                                                                format!("Policy: {lbl}")
                                                                            } else if is_video {
                                                                                "Blurred video".to_string()
                                                                            } else {
                                                                                "Blurred".to_string()
                                                                            }}
                                                                        </span>
                                                                    </div>
                                                                }.into_any()
                                                            }
                                                        }}

                                                        {can_peek.then(|| {
                                                            let kp_lbl = key_peek_btn.clone();
                                                            let kp_click = key_peek_btn.clone();
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    class="u-hidden-peek-btn"
                                                                    aria-pressed=move || if peeked_keys.with(|s| s.contains(&kp_lbl)) { "true" } else { "false" }
                                                                    on:click=move |_| {
                                                                        let k = kp_click.clone();
                                                                        peeked_keys.update(|s| {
                                                                            if !s.remove(&k) {
                                                                                s.insert(k);
                                                                            }
                                                                        });
                                                                    }
                                                                >
                                                                    {move || if peeked_keys.with(|s| s.contains(&key_peek_btn)) {
                                                                        "Re-blur"
                                                                    } else {
                                                                        "Peek"
                                                                    }}
                                                                </button>
                                                            }
                                                        })}
                                                    </div>

                                                    <div class="u-hidden-body">
                                                        <div class="u-hidden-meta-top">
                                                            <span class="u-badge">{kind_lbl}</span>
                                                            <span class="u-mono u-hidden-id">{format!("#{target_id}")}</span>
                                                            {(!date_str.is_empty()).then(|| view! {
                                                                <span class="u-hidden-date">{format!("Hidden {date_str}")}</span>
                                                            })}
                                                        </div>

                                                        <h3 class="u-hidden-title" title=title_attr>{entry.title}</h3>

                                                        {authors_line.map(|auth| view! {
                                                            <div class="u-hidden-authors">{auth}</div>
                                                        })}

                                                        {stats_str.map(|st| view! {
                                                            <div class="u-hidden-stats">{st}</div>
                                                        })}

                                                        {entry.reason.filter(|r| !r.trim().is_empty()).map(|note| view! {
                                                            <div class="u-hidden-reason">{format!("Note: {note}")}</div>
                                                        })}

                                                        {policy_badge.map(|lbl| view! {
                                                            <div class="u-hidden-policy-note">
                                                                {format!("Protected by site safety policy ({lbl}) \u{2014} unhiding only removes your personal blur.")}
                                                            </div>
                                                        })}

                                                        <div class="u-hidden-actions">
                                                            <button
                                                                type="button"
                                                                class="u-btn u-btn--small"
                                                                disabled=move || {
                                                                    bulk_busy.get()
                                                                        || mutating_keys.with(|s| s.contains(&key_busy))
                                                                }
                                                                on:click=move |_| {
                                                                    on_unhide_one.run((kind_unhide.clone(), target_id));
                                                                }
                                                            >
                                                                "Cancel blur / Unhide"
                                                            </button>
                                                            {entry.details_href.map(|href| view! {
                                                                <a
                                                                    class="u-btn u-btn--secondary u-btn--small"
                                                                    href=href
                                                                    rel="external"
                                                                >
                                                                    "Details \u{2197}"
                                                                </a>
                                                            })}
                                                        </div>
                                                    </div>
                                                </article>
                                            }
                                        }).collect_view()}
                                    </div>
                                }.into_any()
                            }}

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
                    }.into_any(),
                }}
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_load_state_never_flashes_empty_before_clean_load() {
        let mut st = HiddenLoadState::initial();
        assert_eq!(st.view_state(0, false), HiddenViewState::Loading);

        let seq1 = st.begin_full_load(HiddenKindFilter::Post);
        assert_eq!(st.view_state(0, false), HiddenViewState::Loading);
        assert!(st.mark_previews_pending(seq1, false));
        assert_eq!(st.view_state(0, false), HiddenViewState::Loading);

        // Stale response rejected
        let seq2 = st.begin_full_load(HiddenKindFilter::Image);
        assert!(!st.finish_full_load_ok(seq1));
        assert_eq!(st.view_state(0, false), HiddenViewState::Loading);

        // Error -> Error, never Empty (even if stale items existed)
        assert!(st.finish_load_err(seq2, false, "boom".into()));
        assert_eq!(st.view_state(0, false), HiddenViewState::Error("boom".into()));
        assert_eq!(st.view_state(2, false), HiddenViewState::Error("boom".into()));

        // Clean empty load -> Empty
        let seq3 = st.begin_full_load(HiddenKindFilter::All);
        assert!(st.finish_full_load_ok(seq3));
        assert_eq!(st.view_state(0, false), HiddenViewState::Empty);
        assert_eq!(st.view_state(2, false), HiddenViewState::Ready);
    }

    #[test]
    fn parse_hidden_entries_enforces_policy_v3_and_search_matches_title_authors_file_id_note() {
        let rows = vec![
            HiddenRow {
                kind: "post".into(),
                target_id: 101,
                reason: Some("not my style".into()),
                created_at: 1700,
            },
            HiddenRow {
                kind: "post".into(),
                target_id: 102,
                reason: None,
                created_at: 1800,
            },
            HiddenRow {
                kind: "image".into(),
                target_id: 205,
                reason: None,
                created_at: 1750,
            },
        ];
        let previews = json!({
            "posts": [
                {
                    "post_id": 101,
                    "title": "Sunset Harbour",
                    "authors": ["Alice", "Bob"],
                    "image_count": 4,
                    "video_count": 0,
                    "cover": { "state": "clear", "id": 9001, "kind": "image", "url": "/media/9001" }
                },
                {
                    "post_id": 102,
                    "title": "",
                    "authors": [],
                    "image_count": 1,
                    "video_count": 0,
                    "cover": { "state": "placeholder", "id": 9002, "mask": { "label": "R-18" } }
                }
            ],
            "images": [
                {
                    "id": 205,
                    "state": "blurred",
                    "preview_url": "/media/blur/205",
                    "label": "Sensitive",
                    "name": "folder/beach_shot.png"
                }
            ],
            "videos": []
        });

        let mut entries = parse_hidden_entries(&rows, &previews);
        assert_eq!(entries.len(), 3);

        // Post 101: Clear -> Peek allowed, authors preserved
        assert!(entries[0].policy_state.can_peek());
        assert_eq!(entries[0].authors, vec!["Alice", "Bob"]);
        assert!(matches_hidden_search(&entries[0], "harbour"));
        assert!(matches_hidden_search(&entries[0], "@alice"));
        assert!(matches_hidden_search(&entries[0], "#101"));
        assert!(matches_hidden_search(&entries[0], "style"));
        assert!(!matches_hidden_search(&entries[0], "charlie"));

        // Post 102: Policy Placeholder -> Peek FORBIDDEN, thumb_url None, details_href None
        assert!(!entries[1].policy_state.can_peek());
        assert!(entries[1].thumb_url.is_none());
        assert!(entries[1].details_href.is_none());

        // Image 205: Policy Blurred -> Peek FORBIDDEN, filename searchable
        assert!(!entries[2].policy_state.can_peek());
        assert_eq!(entries[2].thumb_url.as_deref(), Some("/media/blur/205"));
        assert!(entries[2].details_href.is_none());
        assert!(matches_hidden_search(&entries[2], "beach_shot"));

        // Sort checks
        sort_hidden_entries(&mut entries, HiddenSort::Newest);
        assert_eq!(
            entries.iter().map(|e| e.target_id).collect::<Vec<_>>(),
            vec![102, 205, 101]
        );
        sort_hidden_entries(&mut entries, HiddenSort::Oldest);
        assert_eq!(
            entries.iter().map(|e| e.target_id).collect::<Vec<_>>(),
            vec![101, 205, 102]
        );
    }

    #[test]
    fn parse_hidden_entries_fails_closed_on_unknown_or_missing_preview_and_preserves_clear_video_peek()
    {
        let rows = vec![
            HiddenRow {
                kind: "image".into(),
                target_id: 301,
                reason: None,
                created_at: 2000,
            },
            HiddenRow {
                kind: "image".into(),
                target_id: 302,
                reason: None,
                created_at: 2001,
            },
            HiddenRow {
                kind: "video".into(),
                target_id: 401,
                reason: None,
                created_at: 2002,
            },
            HiddenRow {
                kind: "post".into(),
                target_id: 501,
                reason: None,
                created_at: 2003,
            },
        ];
        let previews = json!({
            "posts": [
                {
                    "post_id": 501,
                    "title": "Clip Post",
                    "cover": { "state": "clear", "id": 88, "kind": "video", "url": "/media/clip_cover.mp4" }
                }
            ],
            "images": [
                {
                    "id": 301,
                    "state": "future_restricted_v4",
                    "url": "/media/should-not-leak.png",
                    "name": "secret.png"
                }
            ],
            "videos": [
                {
                    "id": 401,
                    "state": "clear",
                    "url": "/media/401.mp4",
                    "name": "folder/clip.mp4"
                }
            ]
        });

        let entries = parse_hidden_entries(&rows, &previews);
        assert_eq!(entries.len(), 4);

        // Unknown preview state fails closed: no peek, no thumb, no details link
        assert!(!entries[0].policy_state.can_peek());
        assert!(entries[0].thumb_url.is_none());
        assert!(entries[0].peek_video_url.is_none());
        assert!(entries[0].details_href.is_none());

        // Missing preview entry fails closed: no peek, no thumb, no details link
        assert!(!entries[1].policy_state.can_peek());
        assert!(entries[1].thumb_url.is_none());
        assert!(entries[1].peek_video_url.is_none());
        assert!(entries[1].details_href.is_none());

        // Clear video preserves peek_video_url while keeping thumb_url None (never fed to <img>)
        assert!(entries[2].policy_state.can_peek());
        assert!(entries[2].thumb_url.is_none());
        assert_eq!(entries[2].peek_video_url.as_deref(), Some("/media/401.mp4"));

        // Clear video post cover also preserves peek_video_url and keeps thumb_url None
        assert!(entries[3].policy_state.can_peek());
        assert!(entries[3].thumb_url.is_none());
        assert_eq!(
            entries[3].peek_video_url.as_deref(),
            Some("/media/clip_cover.mp4")
        );
    }

    #[test]
    fn hidden_tab_reload_gate_suppresses_requests_while_logging_out() {
        assert!(!should_reload_hidden_tab((0, 0), (0, 0), false));
        assert!(should_reload_hidden_tab((0, 0), (0, 1), false));
        assert!(should_reload_hidden_tab((0, 0), (1, 0), false));
        assert!(!should_reload_hidden_tab((0, 0), (0, 1), true));
        assert!(!should_reload_hidden_tab((0, 0), (1, 1), true));
    }
}
