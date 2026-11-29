use leptos::{ev, html, prelude::*};
use leptos_router::{NavigateOptions, hooks::use_navigate};
use leptos_use_event_listener::use_event_listener;
use lets_embed_ui::{ContentMaskCard, GalleryMask, ReportTargetKind};
use search_types::{MediaKind, ProjectedImage};
use wasm_bindgen::JsCast;
use web_sys::TouchEvent;

use crate::{
    components::{
        BlurredMediaCard, HideButton, HideStore, HideVariant, LikeButton, LikeVariant,
        UserHiddenCover,
    },
    types::{
        SafetyUiState, handle_mask_unlock, image_card_label, image_card_tooltip,
        image_display_name, mask_to_ui,
    },
    util::{lock_body_scroll, navigate_from_modal, push_modal_history, trap_dialog_tab},
};

const SWIPE_RATIO: f64 = 0.05;

fn details_href(id: i64) -> String {
    format!("/details/{id}?mode=similar&q={id}&limit=50")
}

/// True when `target` is inside an editable form field (`INPUT`/`TEXTAREA`/`SELECT`/contenteditable).
fn is_editable_target(target: Option<web_sys::EventTarget>) -> bool {
    let Some(el) = target.and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else {
        return false;
    };
    el.closest("input, textarea, select, [contenteditable='true'], [contenteditable='']")
        .ok()
        .flatten()
        .is_some()
}

/// True when `target` is (or is inside) an interactive button or link that consumes `Space`.
fn is_interactive_target(target: Option<web_sys::EventTarget>) -> bool {
    let Some(el) = target.and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else {
        return false;
    };
    el.closest("button, a, [role='button']")
        .ok()
        .flatten()
        .is_some()
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ViewerSlideKey {
    variant: u8,
    id: i64,
    policy_rev: u64,
    can_click_reveal: bool,
    detail: String,
}

fn viewer_slide_key(im: &ProjectedImage) -> ViewerSlideKey {
    match im {
        ProjectedImage::Clear { id, url, .. } => ViewerSlideKey {
            variant: 0,
            id: *id,
            policy_rev: 0,
            can_click_reveal: true,
            detail: url.clone(),
        },
        ProjectedImage::Blurred {
            id,
            policy_rev,
            can_click_reveal,
            preview_url,
            label,
            ..
        } => ViewerSlideKey {
            variant: 1,
            id: *id,
            policy_rev: *policy_rev,
            can_click_reveal: *can_click_reveal,
            detail: format!("{}|{label}", preview_url.as_deref().unwrap_or("")),
        },
        ProjectedImage::Placeholder {
            id,
            policy_rev,
            mask,
            ..
        } => ViewerSlideKey {
            variant: 2,
            id: *id,
            policy_rev: *policy_rev,
            can_click_reveal: false,
            detail: format!(
                "{}:{}:{}:{}:{}",
                mask.policy_id,
                mask.label,
                mask.requires_login,
                mask.requires_age,
                mask.requires_terms
            ),
        },
    }
}

/// Pure reconciliation helper for `<Viewer>` when the backing `Signal<Vec<ProjectedImage>>`
/// changes (e.g., full album load arrives while viewing a cover image):
/// returns `(next_index, should_wipe_media)`.
/// Closes the viewer (`None`) and wipes DOM media if the backing list empties OR if the active
/// slide transitions from `Clear` to a restricted (`Blurred`/`Placeholder`) variant or disappears.
pub(crate) fn reconcile_viewer_on_slides_update(
    prev: &[ProjectedImage],
    next: &[ProjectedImage],
    open_idx: Option<usize>,
) -> (Option<usize>, bool) {
    let Some(cur_idx) = open_idx else {
        return (None, false);
    };
    if next.is_empty() {
        return (None, true);
    }
    let Some(prev_im) = prev.get(cur_idx) else {
        return (Some(cur_idx.min(next.len() - 1)), false);
    };
    let prev_id = prev_im.id();
    let prev_was_clear = matches!(prev_im, ProjectedImage::Clear { .. });
    if let Some((new_idx, new_im)) = next.iter().enumerate().find(|(_, im)| im.id() == prev_id) {
        let downgraded = prev_was_clear && !matches!(new_im, ProjectedImage::Clear { .. });
        if downgraded {
            return (None, true);
        }
        return (Some(new_idx), false);
    }
    if prev_was_clear {
        return (None, true);
    }
    (Some(cur_idx.min(next.len() - 1)), false)
}

#[component]
pub fn Viewer(
    #[prop(into)] images: Signal<Vec<ProjectedImage>>,
    index: RwSignal<Option<usize>>,
    #[prop(optional)] post_id: Option<i64>,
    #[prop(optional)] on_navigate: Option<Callback<()>>,
) -> impl IntoView {
    let total = move || images.with(Vec::len);
    let dragging = RwSignal::new(false);
    let drag = RwSignal::new(0.0_f64);
    let navigate = use_navigate();
    let dialog_ref: NodeRef<html::Div> = NodeRef::new();
    let safety = use_context::<SafetyUiState>();
    let hide_store = use_context::<HideStore>().unwrap_or_default();

    lock_body_scroll();
    let modal_layer = lets_embed_ui::browser::push_modal_layer();
    push_modal_history(move || index.set(None));

    // Reconcile open slide reactively whenever `images` updates (e.g., full album load replaces
    // or downgrades a search cover while Viewer is already open).
    {
        let prev_slides: StoredValue<Vec<ProjectedImage>> = StoredValue::new(images.get_untracked());
        Effect::new(move |_| {
            let next_slides = images.get();
            let prev = prev_slides.get_value();
            if prev != next_slides {
                let open_idx = index.get_untracked();
                let (next_idx, wipe) =
                    reconcile_viewer_on_slides_update(&prev, &next_slides, open_idx);
                prev_slides.set_value(next_slides);
                if wipe {
                    #[cfg(feature = "hydrate")]
                    if let Some(el) = dialog_ref.get_untracked() {
                        lets_embed_ui::browser::wipe_media_elements_in(Some(el.as_ref()));
                    }
                }
                if next_idx != open_idx {
                    index.set(next_idx);
                }
            }
        });
    }

    // Immediately wipe media elements and close Viewer on cross-tab safety invalidation.
    if let Some(s) = safety {
        let last_epoch = StoredValue::new(s.invalidation_epoch.get_untracked());
        Effect::new(move |_| {
            let cur = s.invalidation_epoch.get();
            if cur != last_epoch.get_value() {
                last_epoch.set_value(cur);
                #[cfg(feature = "hydrate")]
                if let Some(el) = dialog_ref.get_untracked() {
                    lets_embed_ui::browser::wipe_media_elements_in(Some(el.as_ref()));
                }
                index.set(None);
            }
        });
    }

    // Move keyboard focus into the dialog on mount so shortcuts and Tab stay inside.
    #[cfg(feature = "hydrate")]
    Effect::new(move |_| {
        if let Some(el) = dialog_ref.get() {
            let _ = el.focus();
        }
    });

    let has_prev = move || matches!(index.get(), Some(i) if i > 0);
    let has_next = move || matches!(index.get(), Some(i) if i + 1 < total());
    let current_image = Memo::new(move |_| {
        index
            .get()
            .and_then(|i| images.with(|v| v.get(i).cloned()))
    });

    let slide = move |offset: isize| {
        let count = images.with_untracked(Vec::len);
        if let Some(next) = index
            .get_untracked()
            .and_then(|i| i.checked_add_signed(offset))
            && next < count
        {
            index.set(Some(next));
        }
    };

    let nav_key = navigate.clone();
    let _ = use_event_listener(window(), ev::keydown, move |e| {
        if !lets_embed_ui::browser::is_top_modal(modal_layer) {
            return;
        }
        if e.alt_key() || e.ctrl_key() || e.meta_key() {
            return;
        }
        let key = e.key();
        if key == "Tab" {
            trap_dialog_tab(&e, dialog_ref.get_untracked());
            return;
        }
        if key != "Escape" && is_editable_target(e.target()) {
            return;
        }
        match key.as_str() {
            "ArrowLeft" | "k" | "K" => slide(-1),
            "ArrowRight" | "j" | "J" => slide(1),
            "Escape" => index.set(None),
            " " => {
                if is_interactive_target(e.target()) {
                    return;
                }
                index.set(None);
            }
            "d" | "D" => {
                if let Some(im) = current_image.get_untracked()
                    && !im.is_placeholder()
                {
                    let href = details_href(im.id());
                    let nav = nav_key.clone();
                    navigate_from_modal(
                        href,
                        move || {
                            index.set(None);
                            if let Some(cb) = on_navigate {
                                cb.run(());
                            }
                        },
                        move |dest, replace| {
                            nav(
                                dest,
                                NavigateOptions {
                                    replace,
                                    ..Default::default()
                                },
                            );
                        },
                    );
                }
            }
            _ => return,
        }
        e.prevent_default();
        e.stop_immediate_propagation();
    });

    let start_x = StoredValue::new(0.0_f64);
    let width = StoredValue::new(1.0_f64);
    let on_touch_start = move |ev: TouchEvent| {
        if ev.touches().length() != 1 {
            dragging.set(false);
            drag.set(0.0);
            return;
        }
        if let Some(t) = ev.touches().get(0) {
            start_x.set_value(t.client_x() as f64);
            let w = window()
                .inner_width()
                .ok()
                .and_then(|v| v.as_f64())
                .unwrap_or(1.0)
                .max(1.0);
            width.set_value(w);
            dragging.set(true);
        }
    };
    let on_touch_move = move |ev: TouchEvent| {
        if !dragging.get_untracked() {
            return;
        }
        if ev.touches().length() != 1 {
            dragging.set(false);
            drag.set(0.0);
            return;
        }
        if let Some(t) = ev.changed_touches().get(0) {
            let mut dx = t.client_x() as f64 - start_x.get_value();
            if dx > 0.0 && !has_prev() {
                dx = 0.0;
            }
            if dx < 0.0 && !has_next() {
                dx = 0.0;
            }
            drag.set(dx);
        }
    };
    let on_touch_end = move |_: TouchEvent| {
        if !dragging.get_untracked() {
            return;
        }
        dragging.set(false);
        let frac = drag.get_untracked() / width.get_value();
        if frac <= -SWIPE_RATIO {
            slide(1);
        } else if frac >= SWIPE_RATIO {
            slide(-1);
        }
        drag.set(0.0);
    };

    let track_style = move || {
        let i = index.get().unwrap_or(0);
        format!(
            "transform: translateX(calc(-{i}00vw + {d}px)); transition: {t};",
            i = i,
            d = drag.get(),
            t = if dragging.get() {
                "none"
            } else {
                "transform 0.3s ease"
            },
        )
    };

    let on_unlock = Callback::new(move |mask: GalleryMask| {
        handle_mask_unlock(&mask, safety);
    });

    let nav_slide = navigate.clone();
    let slides = view! {
        <For
            each=move || images.get().into_iter().enumerate()
            key=|(slide_idx, im)| (*slide_idx, viewer_slide_key(im))
            let((slide_idx, im))
        >
            {
                let nav_slide = nav_slide.clone();
                let content = match im {
                    ProjectedImage::Clear {
                        id,
                        url,
                        width,
                        height,
                        name,
                    } => {
                        let img_id = id;
                        let href = details_href(img_id);
                        let click_href = href.clone();
                        let nav = nav_slide;
                        let src = url;
                        let alt = name
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| format!("Image #{img_id}"));
                        let (w, h) = if width > 0 && height > 0 {
                            (width, height)
                        } else {
                            (4, 3)
                        };
                        let aspect_style = format!("aspect-ratio:{w}/{h};");
                        view! {
                            {move || {
                                let p_hidden =
                                    post_id.is_some_and(|pid| hide_store.is_hidden("post", pid));
                                let i_hidden = hide_store.is_hidden("image", img_id);
                                if p_hidden || i_hidden {
                                    view! {
                                        <div
                                            class="w-full max-w-[min(92vw,760px)] max-h-[calc(100dvh-7rem)] overflow-hidden rounded-2xl ring-1 ring-white/15"
                                            on:click=|ev| ev.stop_propagation()
                                        >
                                            <UserHiddenCover
                                                kind="image"
                                                target_id=img_id
                                                unhide_kind=if p_hidden { Some("post") } else { None }
                                                unhide_id=if p_hidden { post_id } else { None }
                                                item_also_hidden=i_hidden
                                                aspect_style=aspect_style.clone()
                                                img_src=src.clone()
                                                alt=alt.clone()
                                            />
                                        </div>
                                    }
                                    .into_any()
                                } else {
                                    let click_href = click_href.clone();
                                    let nav = nav.clone();
                                    view! {
                                        <a
                                            href=href.clone()
                                            title="Open image details & similar"
                                            class="max-h-full max-w-full flex items-center justify-center"
                                            on:click=move |ev: ev::MouseEvent| {
                                                ev.stop_propagation();
                                                if !(ev.ctrl_key() || ev.meta_key() || ev.shift_key() || ev.alt_key() || ev.button() != 0) {
                                                    ev.prevent_default();
                                                    let nav = nav.clone();
                                                    navigate_from_modal(
                                                        click_href.clone(),
                                                        move || {
                                                            index.set(None);
                                                            if let Some(cb) = on_navigate {
                                                                cb.run(());
                                                            }
                                                        },
                                                        move |dest, replace| {
                                                            nav(dest, NavigateOptions { replace, ..Default::default() });
                                                        },
                                                    );
                                                }
                                            }
                                        >
                                            <img
                                                src=src.clone()
                                                alt=alt.clone()
                                                loading="lazy"
                                                class="max-h-[calc(100dvh-6.5rem)] max-w-[96vw] object-contain select-none cursor-pointer"
                                            />
                                        </a>
                                    }
                                    .into_any()
                                }
                            }}
                        }
                        .into_any()
                    }
                    ProjectedImage::Blurred {
                        id,
                        preview_url,
                        can_click_reveal,
                        policy_rev,
                        width,
                        height,
                        label,
                        preset,
                        ..
                    } => {
                        let img_id = id;
                        let p_url = preview_url.unwrap_or_default();
                        let alt = format!("Image #{img_id}");
                        view! {
                            <div
                                class="w-full max-w-[min(92vw,760px)] max-h-[calc(100dvh-7rem)] overflow-hidden rounded-2xl"
                                on:click=|ev| ev.stop_propagation()
                            >
                                <BlurredMediaCard
                                    kind=MediaKind::Image
                                    asset_id=img_id
                                    post_id=post_id
                                    width=width
                                    height=height
                                    preview_url=p_url
                                    can_click_reveal=can_click_reveal
                                    policy_rev=policy_rev
                                    label=label
                                    preset=preset
                                    alt=alt
                                />
                            </div>
                        }
                        .into_any()
                    }
                    ProjectedImage::Placeholder {
                        width,
                        height,
                        mask,
                        ..
                    } => {
                        let ui_mask = mask_to_ui(&mask);
                        let dims = (width, height);
                        view! {
                            <div
                                class="w-full max-w-md"
                                on:click=|ev| ev.stop_propagation()
                            >
                                <ContentMaskCard
                                    mask=ui_mask
                                    dimensions=dims
                                    on_unlock_click=on_unlock
                                />
                            </div>
                        }
                        .into_any()
                    }
                };
                view! {
                    <div
                        class="flex-none w-screen h-full grid place-items-center px-2 py-2"
                        inert=move || index.get() != Some(slide_idx)
                    >
                        {content}
                    </div>
                }
            }
        </For>
    };

    let nav_bar = navigate.clone();

    view! {
        <div
            node_ref=dialog_ref
            role="dialog"
            aria-modal="true"
            aria-label="Image viewer"
            tabindex="-1"
            class="web-viewer fixed inset-0 h-dvh bg-black/95 z-[60] overflow-hidden cursor-zoom-out select-none touch-none
                   flex flex-col outline-none"
            on:click=move |ev| {
                if !(ev.alt_key() || ev.ctrl_key() || ev.meta_key() || ev.shift_key()) {
                    index.set(None);
                }
            }
            on:touchstart=on_touch_start
            on:touchmove=on_touch_move
            on:touchend=on_touch_end
            on:touchcancel=move |_: TouchEvent| {
                dragging.set(false);
                drag.set(0.0);
            }
        >
            <div
                class="web-viewer-topbar shrink-0 z-20 flex items-center justify-between gap-1.5 sm:gap-2
                       px-2.5 sm:px-3 py-2 bg-black/85 border-b border-white/10 cursor-default"
                on:click=|ev| ev.stop_propagation()
                on:touchstart=|ev: TouchEvent| ev.stop_propagation()
                on:touchend=|ev: TouchEvent| ev.stop_propagation()
            >
                <div class="web-viewer-meta flex items-center gap-1.5 min-w-0">
                    <div class="web-viewer-counter text-xs sm:text-sm font-medium text-sky-100 bg-white/10 px-2.5 sm:px-3 py-1 rounded-full shrink-0 tabular-nums">
                        {move || index.get().map(|i| format!("{} / {}", i + 1, total())).unwrap_or_default()}
                    </div>
                    {move || current_image.get().and_then(|im| {
                        (!im.is_placeholder()).then(|| {
                            let label = image_card_label(&im);
                            let tip = image_card_tooltip(&im);
                            view! {
                                <span
                                    title=tip
                                    class="web-viewer-name text-xs sm:text-sm font-medium text-sky-100/90 bg-white/10 px-2.5 py-1 rounded-full truncate min-w-0 max-w-[38vw] sm:max-w-[36vw]"
                                >
                                    {label}
                                </span>
                            }
                        })
                    })}
                    {move || current_image.get().and_then(|im| {
                        let (w, h) = (im.width(), im.height());
                        (w > 0 && h > 0).then(|| view! {
                            <span class="web-viewer-dims hidden sm:inline-block shrink-0 text-xs text-sky-200/75 bg-white/5 px-2.5 py-1 rounded-full tabular-nums">
                                {format!("{w} × {h}")}
                            </span>
                        })
                    })}
                </div>

                <div class="web-viewer-actions flex items-center gap-1.5 sm:gap-2 justify-end shrink-0">
                    {post_id.map(|pid| view! {
                        <LikeButton
                            kind="post"
                            target_id=pid
                            variant=LikeVariant::Overlay
                            show_label=true
                            hide_label_mobile=true
                        />
                        <HideButton
                            kind="post"
                            target_id=pid
                            variant=HideVariant::Overlay
                            show_label=true
                            hide_label_mobile=true
                        />
                    })}
                    {move || current_image.get().map(|im| {
                        let im_id = im.id();
                        let is_placeholder = im.is_placeholder();
                        let report_label = image_display_name(&im)
                            .map(|name| format!("{name} (#{im_id})"))
                            .unwrap_or_else(|| format!("Image #{im_id}"));
                        let href = details_href(im_id);
                        let click_href = href.clone();
                        let nav = nav_bar.clone();
                        view! {
                            <LikeButton
                                kind="image"
                                target_id=im_id
                                variant=LikeVariant::Overlay
                                show_label=true
                                hide_label_mobile=true
                            />
                            <HideButton
                                kind="image"
                                target_id=im_id
                                variant=HideVariant::Overlay
                                show_label=true
                                hide_label_mobile=true
                            />
                            {safety.filter(|s| s.is_managed.get()).map(|s| {
                                let report_label = report_label.clone();
                                view! {
                                    <button
                                        type="button"
                                        title="Report image"
                                        class="web-viewer-report-btn px-2.5 py-1.5 rounded-full bg-white/10 hover:bg-rose-500/70
                                               text-sky-100 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap"
                                        on:click=move |ev: ev::MouseEvent| {
                                            ev.stop_propagation();
                                            s.open_report(
                                                ReportTargetKind::Image,
                                                im_id,
                                                report_label.clone(),
                                            );
                                        }
                                    >
                                        "Report"
                                    </button>
                                }
                            })}
                            {(!is_placeholder).then(|| view! {
                                <a
                                    href=href
                                    class="web-viewer-details-link inline-flex items-center gap-1 px-2.5 sm:px-3 py-1.5 rounded-full
                                           bg-sky-500 hover:bg-sky-400 text-white text-xs sm:text-sm
                                           font-semibold shadow-sm transition-colors whitespace-nowrap"
                                    on:click=move |ev: ev::MouseEvent| {
                                        ev.stop_propagation();
                                        if !(ev.ctrl_key() || ev.meta_key() || ev.shift_key() || ev.alt_key() || ev.button() != 0) {
                                            ev.prevent_default();
                                            let nav = nav.clone();
                                            navigate_from_modal(
                                                click_href.clone(),
                                                move || {
                                                    index.set(None);
                                                    if let Some(cb) = on_navigate {
                                                        cb.run(());
                                                    }
                                                },
                                                move |dest, replace| {
                                                    nav(dest, NavigateOptions { replace, ..Default::default() });
                                                },
                                            );
                                        }
                                    }
                                >
                                    <span class="sm:hidden">"Details \u{2197}"</span>
                                    <span class="hidden sm:inline">"Details & similar \u{2197}"</span>
                                </a>
                            })}
                        }
                    })}
                    <button
                        type="button"
                        aria-label="Close viewer"
                        title="Close (Esc)"
                        class="text-white bg-white/10 hover:bg-sky-500/70 transition-colors rounded-full w-8 h-8 sm:w-9 sm:h-9 text-xl flex items-center justify-center cursor-pointer shrink-0"
                        on:click=move |ev| { ev.stop_propagation(); index.set(None); }
                    >"×"</button>
                </div>
            </div>

            <div class="relative flex-1 min-h-0 overflow-hidden">
                <div class="flex h-full will-change-transform" style=track_style>
                    {slides}
                </div>

                <button
                    type="button"
                    aria-label="Previous image"
                    class="absolute left-2 top-1/2 -translate-y-1/2 text-white bg-black/50 hover:bg-sky-500/70 transition-colors rounded-full w-11 h-11 sm:w-12 sm:h-12 text-3xl disabled:opacity-30 disabled:cursor-default cursor-pointer"
                    prop:disabled=move || !has_prev()
                    on:touchstart=|ev: TouchEvent| ev.stop_propagation()
                    on:touchend=|ev: TouchEvent| ev.stop_propagation()
                    on:click=move |ev| { ev.stop_propagation(); slide(-1); }
                >"‹"</button>
                <button
                    type="button"
                    aria-label="Next image"
                    class="absolute right-2 top-1/2 -translate-y-1/2 text-white bg-black/50 hover:bg-sky-500/70 transition-colors rounded-full w-11 h-11 sm:w-12 sm:h-12 text-3xl disabled:opacity-30 disabled:cursor-default cursor-pointer"
                    prop:disabled=move || !has_next()
                    on:touchstart=|ev: TouchEvent| ev.stop_propagation()
                    on:touchend=|ev: TouchEvent| ev.stop_propagation()
                    on:click=move |ev| { ev.stop_propagation(); slide(1); }
                >"›"</button>
            </div>

            <div class="hidden sm:flex shrink-0 justify-center pb-2.5 pt-0.5 pointer-events-none">
                <span class="text-xs text-sky-100/75 bg-white/5 px-3 py-1 rounded-full whitespace-nowrap">
                    "Click image or press D for details & similar · ← / → browse · Esc close"
                </span>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use search_types::{MaskMetadata, PlaceholderPreset};

    fn clear(id: i64) -> ProjectedImage {
        ProjectedImage::Clear {
            id,
            url: format!("/media/image/{id}"),
            name: None,
            width: 800,
            height: 600,
        }
    }

    fn blurred(id: i64, rev: u64) -> ProjectedImage {
        ProjectedImage::Blurred {
            id,
            preview_url: Some(format!("/media/preview/{id}")),
            can_click_reveal: true,
            policy_rev: rev,
            matched_policy_ids: vec!["sens".into()],
            label: "Sensitive".into(),
            preset: PlaceholderPreset::Sensitive,
            width: 800,
            height: 600,
        }
    }

    fn locked(id: i64, rev: u64) -> ProjectedImage {
        ProjectedImage::Placeholder {
            id,
            policy_rev: rev,
            width: 800,
            height: 600,
            mask: MaskMetadata {
                policy_id: "r18".into(),
                matched_policy_ids: vec!["r18".into()],
                label: "R-18".into(),
                preset: PlaceholderPreset::R18,
                requires_login: true,
                requires_age: true,
                requires_terms: true,
            },
        }
    }

    #[test]
    fn viewer_reconciles_downgraded_and_reordered_album_slides() {
        // Slide key changes whenever Clear -> Blurred or Blurred -> Placeholder or policy_rev bumps.
        assert_ne!(viewer_slide_key(&clear(10)), viewer_slide_key(&blurred(10, 1)));
        assert_ne!(viewer_slide_key(&blurred(10, 1)), viewer_slide_key(&blurred(10, 2)));
        assert_ne!(viewer_slide_key(&blurred(10, 2)), viewer_slide_key(&locked(10, 2)));

        // Downgrading an open Clear cover closes viewer and triggers media wipe.
        assert_eq!(
            reconcile_viewer_on_slides_update(&[clear(10)], &[blurred(10, 3), clear(11)], Some(0)),
            (None, true)
        );
        assert_eq!(
            reconcile_viewer_on_slides_update(&[clear(10)], &[locked(10, 3)], Some(0)),
            (None, true)
        );

        // If Clear cover stays Clear at a new index when full album arrives, follow it smoothly.
        assert_eq!(
            reconcile_viewer_on_slides_update(&[clear(10)], &[clear(9), clear(10), clear(11)], Some(0)),
            (Some(1), false)
        );

        // Removing the open Clear cover closes viewer and wipes media.
        assert_eq!(
            reconcile_viewer_on_slides_update(&[clear(10)], &[clear(11)], Some(0)),
            (None, true)
        );

        // Emptying slides always closes and wipes.
        assert_eq!(
            reconcile_viewer_on_slides_update(&[clear(10)], &[], Some(0)),
            (None, true)
        );
    }
}
