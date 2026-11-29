use std::collections::{HashMap, HashSet};

use leptos::{ev, prelude::*};
#[cfg(feature = "hydrate")]
use leptos::task::spawn_local;
use lets_embed_ui::{EffectiveMediaVisibility, ToastStore, use_toast_store};
use search_types::{ProjectedImage, ProjectedVideo};

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
const HIDDEN_CACHE_PREFIX: &str = "lets-embed:hidden:v1:";
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
const HIDDEN_LAST_UID_KEY: &str = "lets-embed:hidden:last_uid";
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
pub const HIDDEN_CHANGE_STORAGE_KEY: &str = "lets-embed:hidden-change";
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
const MAX_SESSION_CACHE_ENTRIES: usize = 500;

/// Visual style of a [`HideButton`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HideVariant {
    /// Light pill button for pages like `ImageDetails`.
    #[default]
    Inline,
    /// Translucent dark pill floating over gallery/lightbox image & post cards.
    /// Always visible when hidden; revealed on hover/focus/touch otherwise.
    Card,
    /// Translucent dark pill for dark toolbars (`Lightbox` / `Viewer` headers).
    Overlay,
}

/// Pure Policy v3 precedence resolver for [`ProjectedImage`].
///
/// Site-wide Policy v3 `Placeholder` (hard block) and `Blurred` restrictions ALWAYS
/// take precedence over per-user hide/unhide state. Unhiding a user-disliked item
/// can NEVER bypass a Policy v3 safety restriction.
pub const fn resolve_projected_image_visibility(
    img: &ProjectedImage,
    user_hidden: bool,
) -> EffectiveMediaVisibility {
    match img {
        ProjectedImage::Placeholder { .. } => EffectiveMediaVisibility::PolicyLocked,
        ProjectedImage::Blurred { .. } => EffectiveMediaVisibility::PolicyBlurred,
        ProjectedImage::Clear { .. } if user_hidden => EffectiveMediaVisibility::UserHidden,
        ProjectedImage::Clear { .. } => EffectiveMediaVisibility::Clear,
    }
}

/// Pure Policy v3 precedence resolver for [`ProjectedVideo`].
pub const fn resolve_projected_video_visibility(
    vid: &ProjectedVideo,
    user_hidden: bool,
) -> EffectiveMediaVisibility {
    match vid {
        ProjectedVideo::Placeholder { .. } => EffectiveMediaVisibility::PolicyLocked,
        ProjectedVideo::Blurred { .. } => EffectiveMediaVisibility::PolicyBlurred,
        ProjectedVideo::Clear { .. } if user_hidden => EffectiveMediaVisibility::UserHidden,
        ProjectedVideo::Clear { .. } => EffectiveMediaVisibility::Clear,
    }
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
pub(crate) fn parse_kind_str(k: &str) -> Option<&'static str> {
    match k.trim() {
        "post" => Some("post"),
        "image" => Some("image"),
        "video" => Some("video"),
        _ => None,
    }
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
pub(crate) fn parse_key_pair(s: &str) -> Option<(&'static str, i64)> {
    let (k, id) = s.split_once(':')?;
    Some((parse_kind_str(k)?, id.trim().parse().ok()?))
}

fn kind_title_case(kind: &'static str) -> &'static str {
    match kind {
        "post" => "Post",
        "video" => "Video",
        _ => "Image",
    }
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
fn storage_key_for_user(uid: &str) -> String {
    format!("{HIDDEN_CACHE_PREFIX}{uid}")
}

#[cfg(feature = "hydrate")]
fn read_session_cache(uid: &str) -> HashSet<(&'static str, i64)> {
    let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) else {
        return HashSet::new();
    };
    let Some(raw) = storage.get_item(&storage_key_for_user(uid)).ok().flatten() else {
        return HashSet::new();
    };
    serde_json::from_str::<Vec<String>>(&raw)
        .ok()
        .map(|arr| {
            arr.into_iter()
                .filter_map(|s| parse_key_pair(&s))
                .take(MAX_SESSION_CACHE_ENTRIES)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(feature = "hydrate")]
fn write_session_cache(uid: &str, set: &HashSet<(&'static str, i64)>) {
    let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) else {
        return;
    };
    let list: Vec<String> = set
        .iter()
        .take(MAX_SESSION_CACHE_ENTRIES)
        .map(|(k, id)| format!("{k}:{id}"))
        .collect();
    if let Ok(json) = serde_json::to_string(&list) {
        let _ = storage.set_item(&storage_key_for_user(uid), &json);
        let _ = storage.set_item(HIDDEN_LAST_UID_KEY, uid);
    }
}

#[cfg(feature = "hydrate")]
fn clear_session_cache(prev_uid: Option<&str>) {
    let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) else {
        return;
    };
    if let Some(uid) = prev_uid {
        let _ = storage.remove_item(&storage_key_for_user(uid));
    }
    if let Some(last) = storage.get_item(HIDDEN_LAST_UID_KEY).ok().flatten() {
        let _ = storage.remove_item(&storage_key_for_user(&last));
    }
    let _ = storage.remove_item(HIDDEN_LAST_UID_KEY);
}

#[cfg(feature = "hydrate")]
pub(crate) fn broadcast_hidden_change(items: &[(&'static str, i64, bool)]) {
    use wasm_bindgen::JsValue;

    if items.is_empty() {
        return;
    }
    let ts = js_sys::Date::now();
    if let Ok(ch) = web_sys::BroadcastChannel::new(lets_embed_ui::browser::SAFETY_CHANNEL_NAME) {
        let payload = js_sys::Object::new();
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("type"),
            &JsValue::from_str("hidden_change"),
        );
        let arr = js_sys::Array::new();
        for &(kind, target_id, hidden) in items {
            let entry = js_sys::Object::new();
            let _ = js_sys::Reflect::set(
                &entry,
                &JsValue::from_str("kind"),
                &JsValue::from_str(kind),
            );
            let _ = js_sys::Reflect::set(
                &entry,
                &JsValue::from_str("target_id"),
                &JsValue::from_f64(target_id as f64),
            );
            let _ = js_sys::Reflect::set(
                &entry,
                &JsValue::from_str("hidden"),
                &JsValue::from_bool(hidden),
            );
            arr.push(&entry);
        }
        let _ = js_sys::Reflect::set(&payload, &JsValue::from_str("items"), &arr);
        if items.len() == 1 {
            let (kind, target_id, hidden) = items[0];
            let _ = js_sys::Reflect::set(
                &payload,
                &JsValue::from_str("kind"),
                &JsValue::from_str(kind),
            );
            let _ = js_sys::Reflect::set(
                &payload,
                &JsValue::from_str("target_id"),
                &JsValue::from_f64(target_id as f64),
            );
            let _ = js_sys::Reflect::set(
                &payload,
                &JsValue::from_str("hidden"),
                &JsValue::from_bool(hidden),
            );
        }
        let _ = js_sys::Reflect::set(
            &payload,
            &JsValue::from_str("ts"),
            &JsValue::from_f64(ts),
        );
        let _ = ch.post_message(&payload);
        ch.close();
    }

    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let encoded = serde_json::json!({
            "ts": ts,
            "items": items.iter().map(|&(k, id, h)| serde_json::json!({
                "kind": k,
                "target_id": id,
                "hidden": h,
            })).collect::<Vec<_>>()
        })
        .to_string();
        let _ = storage.set_item(HIDDEN_CHANGE_STORAGE_KEY, &encoded);
    }
}

/// Shared client-side per-user Hide/Blur store provided at the `<App/>` root.
///
/// Mirrors [`LikeStore`](crate::components::LikeStore):
/// - Coalesces mounted cards into 20ms debounced batched `GET /user/api/hidden/status?items=...`
///   requests (chunked `<= 80` items).
/// - Performs optimistic hide/unhide mutations with error rollback + GCP toast with Undo.
/// - Mirrors hidden keys in `user_id`-scoped `sessionStorage` for zero-flash blur on reload
///   and clears immediately on sign-out or principal change.
/// - Synchronizes `"hidden_change"` events across tabs via `BroadcastChannel("lets_embed_safety")`.
#[derive(Clone, Copy)]
pub struct HideStore {
    items: RwSignal<HashMap<(&'static str, i64), bool>>,
    cached_hidden: RwSignal<HashSet<(&'static str, i64)>>,
    pending: RwSignal<HashSet<(&'static str, i64)>>,
    failed: RwSignal<HashSet<(&'static str, i64)>>,
    signed_out: RwSignal<bool>,
    /// Reactive epoch bumped on principal switch / sign-in / sign-out so mounted
    /// effects re-fetch cleanly for the active account.
    epoch_sig: RwSignal<u64>,
    principal: StoredValue<Option<Option<String>>>,
    #[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
    queued: StoredValue<Vec<(&'static str, i64)>>,
    #[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
    in_flight: StoredValue<HashSet<(&'static str, i64)>>,
    #[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
    flush_scheduled: StoredValue<bool>,
}

impl Default for HideStore {
    fn default() -> Self {
        Self::new()
    }
}

impl HideStore {
    pub fn new() -> Self {
        Self {
            items: RwSignal::new(HashMap::new()),
            cached_hidden: RwSignal::new(HashSet::new()),
            pending: RwSignal::new(HashSet::new()),
            failed: RwSignal::new(HashSet::new()),
            signed_out: RwSignal::new(false),
            epoch_sig: RwSignal::new(0),
            principal: StoredValue::new(None),
            queued: StoredValue::new(Vec::new()),
            in_flight: StoredValue::new(HashSet::new()),
            flush_scheduled: StoredValue::new(false),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch_sig.get()
    }

    /// Install client-side `sessionStorage` cache seeding and cross-tab
    /// `BroadcastChannel("lets_embed_safety")` + `storage` listeners for `"hidden_change"`.
    /// Must be called once near `<App/>` root; no-op during SSR so hydration DOM stays identical.
    pub fn install_browser_sync(&self) {
        #[cfg(feature = "hydrate")]
        {
            use wasm_bindgen::{JsCast, JsValue, closure::Closure};

            struct LocalCleanup(Option<Box<dyn FnOnce()>>);
            impl Drop for LocalCleanup {
                fn drop(&mut self) {
                    if let Some(f) = self.0.take() {
                        f();
                    }
                }
            }

            let store = *self;
            // Seed sessionStorage mirror strictly post-hydration inside an Effect so
            // initial SSR and hydrated DOM match 100% while preventing blur flash on reload.
            Effect::new(move |_| {
                if let Some(storage) =
                    web_sys::window().and_then(|w| w.session_storage().ok().flatten())
                    && let Some(last_uid) = storage
                        .get_item(HIDDEN_LAST_UID_KEY)
                        .ok()
                        .flatten()
                        .filter(|s| !s.trim().is_empty())
                {
                    let cached = read_session_cache(&last_uid);
                    if !cached.is_empty() && !store.signed_out.get_untracked() {
                        let _ = store.cached_hidden.try_set(cached);
                    }
                }
            });

            if let Ok(ch) =
                web_sys::BroadcastChannel::new(lets_embed_ui::browser::SAFETY_CHANNEL_NAME)
            {
                let cb =
                    Closure::<dyn Fn(web_sys::MessageEvent)>::new(move |ev: web_sys::MessageEvent| {
                        let data = ev.data();
                        if !data.is_object() {
                            return;
                        }
                        let msg_type = js_sys::Reflect::get(&data, &JsValue::from_str("type"))
                            .ok()
                            .and_then(|v| v.as_string())
                            .unwrap_or_default();
                        if msg_type == "hidden_change" {
                            let mut parsed = Vec::new();
                            if let Ok(arr_val) =
                                js_sys::Reflect::get(&data, &JsValue::from_str("items"))
                                && js_sys::Array::is_array(&arr_val)
                            {
                                let arr = js_sys::Array::from(&arr_val);
                                for idx in 0..arr.length() {
                                    let entry = arr.get(idx);
                                    if let Some(k) =
                                        js_sys::Reflect::get(&entry, &JsValue::from_str("kind"))
                                            .ok()
                                            .and_then(|v| v.as_string())
                                            .and_then(|s| parse_kind_str(&s))
                                        && let Some(id) = js_sys::Reflect::get(
                                            &entry,
                                            &JsValue::from_str("target_id"),
                                        )
                                        .ok()
                                        .and_then(|v| v.as_f64())
                                        .map(|n| n as i64)
                                        && let Some(h) = js_sys::Reflect::get(
                                            &entry,
                                            &JsValue::from_str("hidden"),
                                        )
                                        .ok()
                                        .and_then(|v| v.as_bool())
                                    {
                                        parsed.push((k, id, h));
                                    }
                                }
                            } else if let Some(k) =
                                js_sys::Reflect::get(&data, &JsValue::from_str("kind"))
                                    .ok()
                                    .and_then(|v| v.as_string())
                                    .and_then(|s| parse_kind_str(&s))
                                && let Some(id) =
                                    js_sys::Reflect::get(&data, &JsValue::from_str("target_id"))
                                        .ok()
                                        .and_then(|v| v.as_f64())
                                        .map(|n| n as i64)
                                && let Some(h) =
                                    js_sys::Reflect::get(&data, &JsValue::from_str("hidden"))
                                        .ok()
                                        .and_then(|v| v.as_bool())
                            {
                                parsed.push((k, id, h));
                            }
                            if !parsed.is_empty() {
                                store.apply_remote_changes(&parsed);
                            }
                        } else if msg_type == "invalidate" {
                            let reason =
                                js_sys::Reflect::get(&data, &JsValue::from_str("reason"))
                                    .ok()
                                    .and_then(|v| v.as_string())
                                    .unwrap_or_default();
                            if matches!(reason.as_str(), "logout" | "account_change") {
                                store.sync_principal(None);
                            }
                        } else if matches!(msg_type.as_str(), "logout" | "account_change") {
                            store.sync_principal(None);
                        }
                    });
                ch.set_onmessage(Some(cb.as_ref().unchecked_ref()));
                let _ = StoredValue::new_local(LocalCleanup(Some(Box::new(move || {
                    ch.set_onmessage(None);
                    ch.close();
                    drop(cb);
                }))));
            }

            if let Some(win) = web_sys::window() {
                let cb =
                    Closure::<dyn Fn(web_sys::StorageEvent)>::new(move |ev: web_sys::StorageEvent| {
                        if ev.key().as_deref() == Some(HIDDEN_CHANGE_STORAGE_KEY)
                            && let Some(raw) = ev.new_value()
                            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                            && let Some(arr) = val.get("items").and_then(|v| v.as_array())
                        {
                            let mut parsed = Vec::new();
                            for item in arr {
                                if let Some(k) = item
                                    .get("kind")
                                    .and_then(|v| v.as_str())
                                    .and_then(parse_kind_str)
                                    && let Some(id) = item.get("target_id").and_then(|v| v.as_i64())
                                    && let Some(h) = item.get("hidden").and_then(|v| v.as_bool())
                                {
                                    parsed.push((k, id, h));
                                }
                            }
                            if !parsed.is_empty() {
                                store.apply_remote_changes(&parsed);
                            }
                        }
                    });
                let _ =
                    win.add_event_listener_with_callback("storage", cb.as_ref().unchecked_ref());
                let win_clean = win.clone();
                let _ = StoredValue::new_local(LocalCleanup(Some(Box::new(move || {
                    let _ = win_clean.remove_event_listener_with_callback(
                        "storage",
                        cb.as_ref().unchecked_ref(),
                    );
                    drop(cb);
                }))));
            }
        }
    }

    /// Synchronize the store with the current authenticated user ID (`user_id` or fallback
    /// principal from `GET /user/api/me`). Resets cached hidden state and increments `epoch_sig`
    /// whenever the account switches principals, signs in after 401, or signs out.
    pub fn sync_principal(&self, next: Option<String>) {
        let prev_opt: Option<Option<String>> = self.principal.with_value(Clone::clone);
        let prev_uid = prev_opt.as_ref().and_then(|p| p.clone());
        let changed = prev_opt.as_ref().is_some_and(|prev| prev != &next);
        let first_signed_in_after_401 =
            prev_opt.is_none() && next.is_some() && self.signed_out.get_untracked();
        self.principal.set_value(Some(next.clone()));

        if changed || first_signed_in_after_401 {
            let next_epoch = self.epoch_sig.get_untracked().wrapping_add(1);
            let _ = self.items.try_update(HashMap::clear);
            let _ = self.cached_hidden.try_update(HashSet::clear);
            let _ = self.pending.try_update(HashSet::clear);
            let _ = self.failed.try_update(HashSet::clear);
            let _ = self.queued.try_update_value(Vec::clear);
            let _ = self.in_flight.try_update_value(HashSet::clear);
            let _ = self.signed_out.try_set(next.is_none());
            #[cfg(feature = "hydrate")]
            {
                clear_session_cache(prev_uid.as_deref());
                if let Some(uid) = next.as_deref() {
                    let cached = read_session_cache(uid);
                    let _ = self.cached_hidden.try_set(cached);
                    if let Some(storage) =
                        web_sys::window().and_then(|w| w.session_storage().ok().flatten())
                    {
                        let _ = storage.set_item(HIDDEN_LAST_UID_KEY, uid);
                    }
                }
            }
            let _ = prev_uid;
            let _ = self.epoch_sig.try_set(next_epoch);
        } else if next.is_none() {
            let _ = self.signed_out.try_set(true);
            let _ = self.cached_hidden.try_update(HashSet::clear);
            #[cfg(feature = "hydrate")]
            clear_session_cache(prev_uid.as_deref());
        } else if let Some(uid) = next.as_deref() {
            #[cfg(feature = "hydrate")]
            {
                // First resolution with signed-in user: load user_id-scoped session cache
                // (or discard stale cache if `last_uid` belonged to a different user).
                let last_uid = web_sys::window()
                    .and_then(|w| w.session_storage().ok().flatten())
                    .and_then(|s| s.get_item(HIDDEN_LAST_UID_KEY).ok().flatten());
                if last_uid.as_deref() != Some(uid) {
                    clear_session_cache(last_uid.as_deref());
                }
                let cached = read_session_cache(uid);
                let _ = self.cached_hidden.try_set(cached);
                if let Some(storage) =
                    web_sys::window().and_then(|w| w.session_storage().ok().flatten())
                {
                    let _ = storage.set_item(HIDDEN_LAST_UID_KEY, uid);
                }
            }
            let _ = uid;
        }
    }

    /// Apply cross-tab `"hidden_change"` updates immediately in memory and `sessionStorage`.
    pub fn apply_remote_changes(&self, changes: &[(&'static str, i64, bool)]) {
        if self.signed_out.get_untracked() || changes.is_empty() {
            return;
        }
        let _ = self.items.try_update(|map| {
            for &(k, id, hidden) in changes {
                map.insert((k, id), hidden);
            }
        });
        let _ = self.cached_hidden.try_update(|set| {
            for &(k, id, hidden) in changes {
                if hidden {
                    set.insert((k, id));
                } else {
                    set.remove(&(k, id));
                }
            }
        });
        #[cfg(feature = "hydrate")]
        self.persist_cache_if_signed_in();
    }

    #[cfg(feature = "hydrate")]
    fn persist_cache_if_signed_in(&self) {
        let uid = self
            .principal
            .with_value(|p| p.as_ref().and_then(|inner| inner.clone()));
        if let Some(uid) = uid {
            self.cached_hidden
                .with_untracked(|set| write_session_cache(&uid, set));
        }
    }

    /// Reactive check: returns `true` when `(kind, target_id)` is currently hidden
    /// for the signed-in user (falling back to the `user_id`-scoped `sessionStorage`
    /// cache while the initial status batch is still in flight for zero-flash blur).
    pub fn is_hidden(&self, kind: &'static str, target_id: i64) -> bool {
        if self.signed_out.get() {
            return false;
        }
        let key = (kind, target_id);
        if let Some(val) = self.items.with(|m| m.get(&key).copied()) {
            return val;
        }
        self.cached_hidden.with(|s| s.contains(&key))
    }

    /// Ensure `(kind, target_id)` is queued for batched status lookup.
    pub fn ensure_loaded(&self, kind: &'static str, target_id: i64) {
        #[cfg(feature = "hydrate")]
        {
            if self.signed_out.get_untracked() {
                return;
            }
            let key = (kind, target_id);
            if self.items.with_untracked(|m| m.contains_key(&key)) {
                return;
            }
            if self.failed.with_untracked(|s| s.contains(&key)) {
                return;
            }
            if self.in_flight.with_value(|s| s.contains(&key)) {
                return;
            }
            self.enqueue(key);
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (kind, target_id);
        }
    }

    #[cfg(feature = "hydrate")]
    fn retry_key(&self, kind: &'static str, target_id: i64) {
        let key = (kind, target_id);
        let _ = self.failed.try_update(|s| {
            s.remove(&key);
        });
        if !self.in_flight.with_value(|s| s.contains(&key)) {
            self.enqueue(key);
        }
    }

    #[cfg(feature = "hydrate")]
    fn enqueue(&self, key: (&'static str, i64)) {
        self.in_flight.update_value(|s| {
            s.insert(key);
        });
        self.queued.update_value(|q| q.push(key));

        if !self.flush_scheduled.get_value() {
            self.flush_scheduled.set_value(true);
            let store = *self;
            let scheduled_epoch = store.epoch_sig.get_untracked();
            set_timeout(
                move || {
                    let _ = store.flush_scheduled.try_set_value(false);
                    if store.epoch_sig.try_get_untracked() != Some(scheduled_epoch) {
                        return;
                    }
                    let batch = store.queued.try_update_value(std::mem::take);
                    if let Some(keys) = batch
                        && !keys.is_empty()
                    {
                        store.run_batch(keys, scheduled_epoch);
                    }
                },
                std::time::Duration::from_millis(20),
            );
        }
    }

    #[cfg(feature = "hydrate")]
    fn is_current_epoch(&self, epoch: u64) -> bool {
        self.epoch_sig.try_get_untracked() == Some(epoch)
    }

    #[cfg(feature = "hydrate")]
    fn run_batch(self, keys: Vec<(&'static str, i64)>, epoch: u64) {
        if !self.is_current_epoch(epoch) || self.signed_out.get_untracked() {
            let _ = self.in_flight.try_update_value(|s| {
                for k in &keys {
                    s.remove(k);
                }
            });
            return;
        }
        for chunk in keys.chunks(80) {
            let chunk = chunk.to_vec();
            spawn_local(async move {
                let outcome = call_batch_status(&chunk).await;
                if !self.is_current_epoch(epoch) {
                    return;
                }
                match outcome {
                    Ok(BatchOutcome::Hidden(hidden_set)) => {
                        let _ = self.items.try_update(|map| {
                            for &k in &chunk {
                                map.entry(k).or_insert_with(|| hidden_set.contains(&k));
                            }
                        });
                        let _ = self.cached_hidden.try_update(|set| {
                            for &k in &chunk {
                                if hidden_set.contains(&k) {
                                    set.insert(k);
                                } else {
                                    set.remove(&k);
                                }
                            }
                        });
                        self.persist_cache_if_signed_in();
                    }
                    Ok(BatchOutcome::Unauthorized) => {
                        let _ = self.signed_out.try_set(true);
                        let _ = self.cached_hidden.try_update(HashSet::clear);
                        clear_session_cache(None);
                    }
                    Err(e) => {
                        leptos::logging::error!("batch hidden status failed: {e}");
                        let _ = self.failed.try_update(|s| {
                            for &k in &chunk {
                                s.insert(k);
                            }
                        });
                    }
                }
                let _ = self.in_flight.try_update_value(|s| {
                    for k in &chunk {
                        s.remove(k);
                    }
                });
            });
        }
    }

    /// Optimistically hide or unhide `(kind, target_id)` with error rollback,
    /// `sessionStorage` sync, cross-tab `BroadcastChannel("lets_embed_safety")`
    /// notification, and GCP toast (with quick `"Undo"` on hide).
    pub fn set_hidden(
        &self,
        kind: &'static str,
        target_id: i64,
        next_hidden: bool,
        toast: Option<ToastStore>,
    ) {
        let key = (kind, target_id);
        if self.pending.with_untracked(|s| s.contains(&key)) {
            return;
        }
        let prev_hidden = self.items.with_untracked(|m| m.get(&key).copied()).unwrap_or_else(|| {
            self.cached_hidden.with_untracked(|s| s.contains(&key))
        });
        let method = if next_hidden { "POST" } else { "DELETE" };
        let req_epoch = self.epoch_sig.get_untracked();

        let _ = self.pending.try_update(|s| {
            s.insert(key);
        });
        let _ = self.items.try_update(|m| {
            m.insert(key, next_hidden);
        });
        let _ = self.cached_hidden.try_update(|s| {
            if next_hidden {
                s.insert(key);
            } else {
                s.remove(&key);
            }
        });
        #[cfg(feature = "hydrate")]
        {
            self.persist_cache_if_signed_in();
            let store = *self;
            spawn_local(async move {
                let outcome = call_hidden_mutate(method, kind, target_id).await;
                if store.is_current_epoch(req_epoch) {
                    match outcome {
                        Ok(ApiResult::Hidden(confirmed)) => {
                            let _ = store.items.try_update(|m| {
                                m.insert(key, confirmed);
                            });
                            let _ = store.cached_hidden.try_update(|s| {
                                if confirmed {
                                    s.insert(key);
                                } else {
                                    s.remove(&key);
                                }
                            });
                            store.persist_cache_if_signed_in();
                            broadcast_hidden_change(&[(kind, target_id, confirmed)]);
                            if let Some(t) = toast {
                                let title_kind = kind_title_case(kind);
                                if confirmed {
                                    t.info_with_action(
                                        format!("{title_kind} hidden"),
                                        Some(
                                            "Blurred across your gallery. Manage in Account \u{2192} Hidden Items."
                                                .to_string(),
                                        ),
                                        "Undo",
                                        Callback::new(move |()| {
                                            store.set_hidden(kind, target_id, false, Some(t));
                                        }),
                                    );
                                } else {
                                    t.info(
                                        format!("{title_kind} unhidden"),
                                        Some("Blur removed \u{2014} visible again.".to_string()),
                                    );
                                }
                            }
                        }
                        Ok(ApiResult::Unauthorized) => {
                            let _ = store.signed_out.try_set(true);
                            let _ = store.items.try_update(|m| {
                                m.remove(&key);
                            });
                            let _ = store.cached_hidden.try_update(HashSet::clear);
                            clear_session_cache(None);
                            if let Some(t) = toast {
                                t.error(
                                    "Sign in required",
                                    Some("Please sign in to hide or unhide items.".to_string()),
                                );
                            }
                        }
                        Err(e) => {
                            leptos::logging::error!(
                                "hidden toggle ({method} {kind} {target_id}) failed: {e}"
                            );
                            let _ = store.items.try_update(|m| {
                                m.insert(key, prev_hidden);
                            });
                            let _ = store.cached_hidden.try_update(|s| {
                                if prev_hidden {
                                    s.insert(key);
                                } else {
                                    s.remove(&key);
                                }
                            });
                            store.persist_cache_if_signed_in();
                            if let Some(t) = toast {
                                t.error(
                                    "Could not update hidden state",
                                    Some(e),
                                );
                            }
                        }
                    }
                    let _ = store.pending.try_update(|s| {
                        s.remove(&key);
                    });
                }
            });
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (method, req_epoch, prev_hidden, toast);
            let _ = self.pending.try_update(|s| {
                s.remove(&key);
            });
        }
    }
}

#[cfg(feature = "hydrate")]
enum BatchOutcome {
    Hidden(HashSet<(&'static str, i64)>),
    Unauthorized,
}

#[cfg(feature = "hydrate")]
enum ApiResult {
    Hidden(bool),
    Unauthorized,
}

#[cfg(feature = "hydrate")]
async fn call_batch_status(keys: &[(&'static str, i64)]) -> Result<BatchOutcome, String> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::JsFuture;
    use web_sys::{RequestInit, Response};

    let window = web_sys::window().ok_or("no window")?;
    let opts = RequestInit::new();
    opts.set_method("GET");

    let items: String = keys
        .iter()
        .map(|(k, id)| format!("{k}:{id}"))
        .collect::<Vec<_>>()
        .join(",");
    let url = format!("/user/api/hidden/status?items={items}");
    let resp = JsFuture::from(window.fetch_with_str_and_init(&url, &opts))
        .await
        .map_err(|e| format!("{e:?}"))?;
    let resp: Response = resp
        .dyn_into()
        .map_err(|_| "fetch result is not a Response".to_string())?;

    if resp.status() == 401 {
        return Ok(BatchOutcome::Unauthorized);
    }
    if !resp.ok() {
        return Err(format!("unexpected status {}", resp.status()));
    }
    let text = JsFuture::from(resp.text().map_err(|e| format!("{e:?}"))?)
        .await
        .map_err(|e| format!("{e:?}"))?
        .as_string()
        .unwrap_or_default();
    let json: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let set = json
        .get("hidden")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().and_then(parse_key_pair))
                .collect()
        })
        .unwrap_or_default();
    Ok(BatchOutcome::Hidden(set))
}

#[cfg(feature = "hydrate")]
async fn call_hidden_mutate(
    method: &'static str,
    kind: &'static str,
    target_id: i64,
) -> Result<ApiResult, String> {
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;
    use web_sys::{Headers, RequestInit, Response};

    let window = web_sys::window().ok_or("no window")?;
    let opts = RequestInit::new();
    opts.set_method(method);

    let headers = Headers::new().map_err(|e| format!("{e:?}"))?;
    headers
        .set("Content-Type", "application/json")
        .map_err(|e| format!("{e:?}"))?;
    headers
        .set("X-Requested-With", "fetch")
        .map_err(|e| format!("{e:?}"))?;
    headers
        .set(site_access::USER_CSRF_HEADER, "1")
        .map_err(|e| format!("{e:?}"))?;
    opts.set_headers(&headers);
    let body = serde_json::json!({ "kind": kind, "target_id": target_id }).to_string();
    opts.set_body(&JsValue::from_str(&body));

    let resp = JsFuture::from(window.fetch_with_str_and_init("/user/api/hidden", &opts))
        .await
        .map_err(|e| format!("{e:?}"))?;
    let resp: Response = resp
        .dyn_into()
        .map_err(|_| "fetch result is not a Response".to_string())?;

    if resp.status() == 401 {
        return Ok(ApiResult::Unauthorized);
    }
    if !resp.ok() {
        return Err(format!("unexpected status {}", resp.status()));
    }

    let text = JsFuture::from(resp.text().map_err(|e| format!("{e:?}"))?)
        .await
        .map_err(|e| format!("{e:?}"))?
        .as_string()
        .unwrap_or_default();
    let json: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    json.get("hidden")
        .and_then(|v| v.as_bool())
        .map(ApiResult::Hidden)
        .ok_or_else(|| "malformed hidden response".to_string())
}

#[derive(Clone, Copy, PartialEq)]
enum HideUiState {
    Hidden,
    Visible,
    SignedOut,
    Failed,
}

#[component]
fn EyeOffIcon(#[prop(default = "w-4 h-4 shrink-0")] class: &'static str) -> impl IntoView {
    view! {
        <svg
            class=class
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
        >
            <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" />
            <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" />
            <path d="M14.12 14.12a3 3 0 1 1-4.24-4.24" />
            <line x1="1" y1="1" x2="23" y2="23" />
        </svg>
    }
}

/// Per-user Dislike / Hide (Blur) toggle button backed by the shared [`HideStore`].
#[component]
pub fn HideButton(
    kind: &'static str,
    target_id: i64,
    #[prop(default = HideVariant::Inline)] variant: HideVariant,
    #[prop(default = false)] show_label: bool,
    #[prop(default = false)] hide_label_mobile: bool,
) -> impl IntoView {
    let store = use_context::<HideStore>().unwrap_or_default();
    let toast = use_toast_store();
    let key = (kind, target_id);

    #[cfg(feature = "hydrate")]
    Effect::new(move |_| {
        let _ = store.epoch_sig.get();
        store.ensure_loaded(kind, target_id);
    });

    let state = Memo::new(move |_| {
        if store.signed_out.get() {
            return Some(HideUiState::SignedOut);
        }
        if let Some(hidden) = store.items.with(|m| m.get(&key).copied()) {
            return Some(if hidden {
                HideUiState::Hidden
            } else {
                HideUiState::Visible
            });
        }
        if store.cached_hidden.with(|s| s.contains(&key)) {
            return Some(HideUiState::Hidden);
        }
        if store.failed.with(|s| s.contains(&key)) {
            return Some(HideUiState::Failed);
        }
        None
    });

    let toggle = move |ev: ev::MouseEvent| {
        ev.stop_propagation();
        ev.prevent_default();
        let next_hidden = match state.get_untracked() {
            Some(HideUiState::Hidden) => false,
            Some(HideUiState::Visible) => true,
            _ => return,
        };
        store.set_hidden(kind, target_id, next_hidden, Some(toast));
    };

    let retry = move |ev: ev::MouseEvent| {
        ev.stop_propagation();
        ev.prevent_default();
        #[cfg(feature = "hydrate")]
        store.retry_key(kind, target_id);
    };

    let label_cls = if hide_label_mobile {
        "hidden sm:inline"
    } else {
        ""
    };
    let kind_lbl = kind_title_case(kind);

    let btn_class = move |s: Option<HideUiState>| match variant {
        HideVariant::Card => {
            let vis = if s == Some(HideUiState::Hidden) {
                "opacity-100"
            } else {
                "opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 touch-visible"
            };
            let color = match s {
                Some(HideUiState::Hidden) => {
                    "text-slate-950 bg-amber-400/95 hover:bg-amber-300 ring-amber-100/80"
                }
                _ => "text-white/95 hover:text-amber-200 bg-slate-900/60 hover:bg-slate-900/85 ring-white/25",
            };
            format!(
                "web-hide-btn web-hide-btn--card web-hide-btn--{kind} inline-flex items-center justify-center gap-1 h-8 min-w-8 px-2 rounded-full \
                 ring-1 backdrop-blur-xs shadow-sm text-xs font-semibold leading-none select-none \
                 cursor-pointer transition-all hover:scale-105 active:scale-95 {vis} {color}"
            )
        }
        HideVariant::Overlay => {
            let color = match s {
                Some(HideUiState::Hidden) => {
                    "text-amber-200 bg-amber-500/25 hover:bg-amber-500/35 border-amber-300/45"
                }
                _ => "text-white/95 hover:text-amber-200 bg-white/10 hover:bg-white/20 border-white/20",
            };
            format!(
                "web-hide-btn web-hide-btn--overlay web-hide-btn--{kind} inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 py-1.5 rounded-full \
                 border text-xs sm:text-sm font-semibold leading-none select-none \
                 cursor-pointer transition-colors {color}"
            )
        }
        HideVariant::Inline => {
            let color = match s {
                Some(HideUiState::Hidden) => {
                    "text-amber-700 bg-amber-50 ring-amber-300 hover:bg-amber-100"
                }
                _ => "text-slate-600 bg-slate-50/90 ring-slate-200 hover:bg-slate-100 hover:text-slate-800",
            };
            format!(
                "web-hide-btn web-hide-btn--inline web-hide-btn--{kind} inline-flex items-center justify-center gap-1.5 px-3 py-1 rounded-full \
                 ring-1 text-sm md:text-base font-medium leading-none select-none \
                 cursor-pointer transition-all hover:scale-105 active:scale-95 {color}"
            )
        }
    };

    let stop_only = |ev: ev::MouseEvent| ev.stop_propagation();

    view! {
        {move || {
            let cur = state.get();
            let cls = btn_class(cur);
            match cur {
                Some(HideUiState::Hidden) => view! {
                    <button
                        type="button"
                        class=cls
                        aria-pressed="true"
                        aria-label=format!("Cancel blur and unhide this {kind}")
                        title=format!("Cancel blur / unhide this {kind}")
                        on:click=toggle
                    >
                        <EyeOffIcon class="w-3.5 h-3.5 shrink-0" />
                        {show_label.then(|| view! { <span class=label_cls>{format!("Unhide {kind_lbl}")}</span> })}
                    </button>
                }.into_any(),
                Some(HideUiState::Visible) => view! {
                    <button
                        type="button"
                        class=cls
                        aria-pressed="false"
                        aria-label=format!("Hide / blur this {kind}")
                        title="Hide / blur this item"
                        on:click=toggle
                    >
                        <EyeOffIcon class="w-3.5 h-3.5 shrink-0" />
                        {show_label.then(|| view! { <span class=label_cls>{format!("Hide {kind_lbl}")}</span> })}
                    </button>
                }.into_any(),
                Some(HideUiState::SignedOut) => view! {
                    <a
                        href="/user/login"
                        rel="external"
                        class=cls
                        aria-label=format!("Sign in to hide this {kind}")
                        title=format!("Sign in to hide this {kind}")
                        on:click=stop_only
                    >
                        <EyeOffIcon class="w-3.5 h-3.5 shrink-0" />
                        {show_label.then(|| view! { <span class=label_cls>{format!("Hide {kind_lbl}")}</span> })}
                    </a>
                }.into_any(),
                Some(HideUiState::Failed) => view! {
                    <button
                        type="button"
                        class=cls
                        aria-label=format!("Retry loading hidden status for this {kind}")
                        title="Could not load hidden status — click to retry"
                        on:click=retry
                    >
                        <span class="text-sm leading-none opacity-75">"\u{21BB}"</span>
                        {show_label.then(|| view! { <span class=label_cls>"Retry"</span> })}
                    </button>
                }.into_any(),
                None => view! {
                    <span
                        class=cls
                        aria-hidden="true"
                        title="Loading hidden status"
                        on:click=stop_only
                    >
                        <EyeOffIcon class="w-3.5 h-3.5 shrink-0 opacity-60" />
                        {show_label.then(|| view! { <span class=format!("opacity-60 {label_cls}")>{format!("Hide {kind_lbl}")}</span> })}
                    </span>
                }.into_any(),
            }
        }}
    }
}

/// Frosted blurred cover rendered in place over a `Clear` item that the user has
/// personally hidden (or whose parent post is hidden).
///
/// Preserves the exact aspect ratio / container box for zero layout shift, blocks
/// accidental clicks through to the underlying media, and exposes a direct one-click
/// `"Unhide"` / `"Unhide post"` button right on the cover.
#[component]
pub fn UserHiddenCover(
    kind: &'static str,
    target_id: i64,
    #[prop(default = None)] unhide_kind: Option<&'static str>,
    #[prop(default = None)] unhide_id: Option<i64>,
    #[prop(optional, into)] aspect_style: String,
    #[prop(optional, into)] img_src: Option<String>,
    #[prop(optional, into)] alt: String,
    #[prop(default = false)] fill_parent: bool,
) -> impl IntoView {
    let store = use_context::<HideStore>().unwrap_or_default();
    let toast = use_toast_store();

    let effective_kind = unhide_kind.unwrap_or(kind);
    let effective_id = unhide_id.unwrap_or(target_id);
    let is_post_cover = effective_kind == "post";
    let badge_text = if is_post_cover { "Post hidden" } else { "Hidden" };
    let button_text = if is_post_cover {
        "Unhide post"
    } else {
        "Unhide"
    };

    let root_cls = if fill_parent {
        "web-hidden-cover relative w-full h-full overflow-hidden bg-slate-900 select-none"
    } else {
        "web-hidden-cover relative w-full overflow-hidden bg-slate-900 select-none"
    };

    view! {
        <div
            class=root_cls
            style=aspect_style
            data-hidden-item=format!("{effective_kind}:{effective_id}")
            on:click=|ev: ev::MouseEvent| ev.stop_propagation()
        >
            {img_src.filter(|u| !u.is_empty()).map(|src| view! {
                <img
                    loading="lazy"
                    decoding="async"
                    src=src
                    alt=alt
                    class="web-hidden-blur-img absolute inset-0 w-full h-full object-cover pointer-events-none"
                />
            })}
            <div class="web-hidden-scrim absolute inset-0 pointer-events-none" aria-hidden="true" />
            <div class="web-hidden-overlay absolute inset-0 z-10 flex flex-col items-center justify-center gap-2 px-3 py-2 text-center">
                <span class="web-hidden-badge inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wide
                             bg-white/15 text-slate-100 ring-1 ring-white/25 backdrop-blur-xs">
                    <EyeOffIcon class="w-3 h-3 shrink-0" />
                    <span>{badge_text}</span>
                </span>
                <button
                    type="button"
                    title="Cancel blur and unhide this item"
                    aria-label=format!("Cancel blur and unhide {effective_kind} #{effective_id}")
                    class="web-hidden-unhide-btn inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold
                           bg-white/95 hover:bg-white text-slate-900 shadow-md shadow-black/35
                           active:scale-95 transition-all cursor-pointer"
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        ev.prevent_default();
                        store.set_hidden(effective_kind, effective_id, false, Some(toast));
                    }
                >
                    {button_text}
                </button>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use search_types::{MaskMetadata, PlaceholderPreset};

    fn sample_mask() -> MaskMetadata {
        MaskMetadata {
            policy_id: "r18".into(),
            matched_policy_ids: vec!["r18".into()],
            label: "R-18".into(),
            preset: PlaceholderPreset::R18,
            requires_login: true,
            requires_age: true,
            requires_terms: true,
        }
    }

    #[test]
    fn policy_v3_precedence_never_bypasses_placeholder_or_blurred_on_unhide() {
        let placeholder_img = ProjectedImage::Placeholder {
            id: 1,
            policy_rev: 3,
            width: 800,
            height: 600,
            mask: sample_mask(),
        };
        let blurred_img = ProjectedImage::Blurred {
            id: 2,
            preview_url: Some("/media/preview/2".into()),
            can_click_reveal: true,
            policy_rev: 3,
            matched_policy_ids: vec!["sens".into()],
            label: "Sensitive".into(),
            preset: PlaceholderPreset::Sensitive,
            width: 800,
            height: 600,
        };
        let clear_img = ProjectedImage::Clear {
            id: 3,
            url: "/media/image/3".into(),
            name: None,
            width: 800,
            height: 600,
        };

        assert_eq!(
            resolve_projected_image_visibility(&placeholder_img, false),
            EffectiveMediaVisibility::PolicyLocked
        );
        assert_eq!(
            resolve_projected_image_visibility(&placeholder_img, true),
            EffectiveMediaVisibility::PolicyLocked
        );
        assert_eq!(
            resolve_projected_image_visibility(&blurred_img, false),
            EffectiveMediaVisibility::PolicyBlurred
        );
        assert_eq!(
            resolve_projected_image_visibility(&blurred_img, true),
            EffectiveMediaVisibility::PolicyBlurred
        );
        assert_eq!(
            resolve_projected_image_visibility(&clear_img, true),
            EffectiveMediaVisibility::UserHidden
        );
        assert_eq!(
            resolve_projected_image_visibility(&clear_img, false),
            EffectiveMediaVisibility::Clear
        );

        let placeholder_vid = ProjectedVideo::Placeholder {
            id: 10,
            policy_rev: 3,
            width: 1920,
            height: 1080,
            duration: 30,
            mask: sample_mask(),
        };
        let blurred_vid = ProjectedVideo::Blurred {
            id: 11,
            preview_url: None,
            can_click_reveal: false,
            policy_rev: 3,
            matched_policy_ids: vec!["sens".into()],
            label: "Sensitive".into(),
            preset: PlaceholderPreset::Sensitive,
            width: 1920,
            height: 1080,
            duration: 15,
        };
        let clear_vid = ProjectedVideo::Clear {
            id: 12,
            url: "/media/video/12".into(),
            name: None,
            width: 1920,
            height: 1080,
            duration: 12,
        };

        assert_eq!(
            resolve_projected_video_visibility(&placeholder_vid, false),
            EffectiveMediaVisibility::PolicyLocked
        );
        assert_eq!(
            resolve_projected_video_visibility(&blurred_vid, false),
            EffectiveMediaVisibility::PolicyBlurred
        );
        assert_eq!(
            resolve_projected_video_visibility(&clear_vid, true),
            EffectiveMediaVisibility::UserHidden
        );
        assert_eq!(
            resolve_projected_video_visibility(&clear_vid, false),
            EffectiveMediaVisibility::Clear
        );
    }

    #[test]
    fn hide_store_resets_epoch_and_cache_on_principal_switch_and_sign_out() {
        let owner = Owner::new();
        owner.with(|| {
            let store = HideStore::new();
            assert_eq!(store.epoch(), 0);

            // First sign-in as user_a
            store.sync_principal(Some("user_a".into()));
            store.apply_remote_changes(&[("post", 42, true), ("image", 99, true)]);
            assert!(store.is_hidden("post", 42));
            assert!(store.is_hidden("image", 99));

            // Switch to user_b -> epoch bumps and user_a hidden entries are wiped
            let ep_before = store.epoch();
            store.sync_principal(Some("user_b".into()));
            assert_eq!(store.epoch(), ep_before.wrapping_add(1));
            assert!(!store.is_hidden("post", 42));
            assert!(!store.is_hidden("image", 99));

            // User_b hides video:7, then signs out -> epoch bumps, signed_out=true, cache cleared
            store.apply_remote_changes(&[("video", 7, true)]);
            assert!(store.is_hidden("video", 7));
            let ep_before_logout = store.epoch();
            store.sync_principal(None);
            assert_eq!(store.epoch(), ep_before_logout.wrapping_add(1));
            assert!(!store.is_hidden("video", 7));
        });
    }
}
