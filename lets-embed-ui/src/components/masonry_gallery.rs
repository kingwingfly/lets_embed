use leptos::{ev, html, prelude::*};

use crate::browser::{observe_element_width, read_window_width, wipe_media_elements_in};
use crate::components::{ContentMaskCard, LikeButton, SpoilerOverlay};
use crate::layout::{column_gap_for, column_pixel_width, format_duration, layout_masonry};
use crate::models::{
    Density, EffectiveMediaVisibility, GalleryCard, GalleryCardKind, GalleryMask, GalleryMedia,
    GalleryMediaKind, LikeTargetKind, LikeVariant, ReportTargetKind, resolve_effective_visibility,
};

/// Single gallery tile supporting `Clear`, `Spoiler` (via [`SpoilerOverlay`]),
/// `Locked` (via [`ContentMaskCard`]), and per-user `Hidden` frosted blur cover
/// states while preserving exact aspect ratios (`width / height`) and post badge
/// counts (`Np Mv`) with zero layout shift.
///
/// **Policy v3 Precedence**: `Locked` and `Spoiler` states ALWAYS take precedence
/// over `card.hidden` — unhiding a user-disliked item never bypasses Policy v3.
#[component]
pub fn MediaTile(
    card: GalleryCard,
    #[prop(optional)] panic_epoch: Option<Signal<u64>>,
    #[prop(default = false)] is_selected: bool,
    #[prop(default = false)] compact: bool,
    #[prop(default = false)] parent_post_hidden: bool,
    #[prop(optional)] intrinsic_size: Option<Signal<(u32, u32)>>,
    #[prop(optional)] on_open: Option<Callback<GalleryCard>>,
    #[prop(optional)] on_unlock_click: Option<Callback<GalleryMask>>,
    #[prop(optional)] on_like_toggle: Option<Callback<(LikeTargetKind, i64, bool)>>,
    #[prop(optional)] on_hide_toggle: Option<Callback<(LikeTargetKind, i64, bool)>>,
    #[prop(optional)] on_unhide_post: Option<Callback<()>>,
    #[prop(optional)] on_details_click: Option<Callback<(GalleryCard, String)>>,
    #[prop(optional)] on_report_click: Option<Callback<(ReportTargetKind, i64)>>,
) -> impl IntoView {
    let is_post = card.kind == GalleryCardKind::Post;
    let inherited_post_hidden = parent_post_hidden && !is_post;
    let visibility = resolve_effective_visibility(&card.media, card.hidden || inherited_post_hidden);
    let is_locked = visibility == EffectiveMediaVisibility::PolicyLocked;
    let is_user_hidden = visibility == EffectiveMediaVisibility::UserHidden;
    let is_clear = card.media.is_clear();
    let frame_ref = NodeRef::<html::Div>::new();

    // Security finding L1: immediately wipe Clear <img>/<video> tiles when Safe Mode triggers,
    // without waiting for the host application's refetch to complete.
    if is_clear && let Some(epoch_sig) = panic_epoch {
        let initial_epoch = StoredValue::new(epoch_sig.get_untracked());
        Effect::new(move |_| {
            let cur = epoch_sig.get();
            if cur != initial_epoch.get_value() {
                initial_epoch.set_value(cur);
                if let Some(el) = frame_ref.get_untracked() {
                    wipe_media_elements_in(Some(el.as_ref()));
                }
            }
        });
    }
    let (w, h) = card.dimensions();
    let aspect_style = format!("aspect-ratio: {w} / {h};");
    let media_badge = card.media_badge();
    let duration_badge = card
        .media
        .duration_secs()
        .filter(|&d| d > 0)
        .map(format_duration);

    let tile_cls = {
        let mut cls = String::from("gallery-tile le-tile");
        if is_post {
            cls.push_str(" gallery-post le-tile--post");
        }
        if is_selected {
            cls.push_str(" le-tile--selected");
        }
        if is_locked {
            cls.push_str(" le-tile--locked");
        }
        if is_user_hidden {
            cls.push_str(" le-tile--hidden");
        }
        cls
    };

    let frame_style = move || {
        if let Some(sig) = intrinsic_size {
            let (rw, rh) = sig.get();
            if rw > 0 && rh > 0 {
                return format!("content-visibility:auto;contain-intrinsic-size:{rw}px {rh}px;");
            }
        }
        String::new()
    };

    let card_for_open = card.clone();
    let card_for_details = card.clone();
    let open_label = if card.title.is_empty() {
        format!("Open item #{}", card.id)
    } else {
        format!("Open {}", card.title)
    };
    let like_kind = card.kind.like_kind();
    let report_kind = card.kind.report_kind();
    let target_id = card.id;
    let show_like = card.liked.is_some() || on_like_toggle.is_some();
    let initial_liked = card.liked.unwrap_or(false);
    let liked_sig = Signal::derive(move || initial_liked);

    let overlay_meta = if !card.title.is_empty() {
        card.title.clone()
    } else if let Some(sub) = &card.subtitle {
        sub.clone()
    } else {
        format!("#{}", card.id)
    };
    let details_href = if is_locked {
        None
    } else {
        card.details_href.clone()
    };
    let show_overlay =
        !is_locked && !is_user_hidden && (!overlay_meta.is_empty() || details_href.is_some());

    let media_view = match card.media.clone() {
        GalleryMedia::Clear {
            id,
            kind,
            width,
            height,
            url,
            alt,
            ..
        } => {
            let (mw, mh) = if width > 0 && height > 0 {
                (width, height)
            } else {
                (w, h)
            };
            let alt_text = if alt.is_empty() {
                card.title.clone()
            } else {
                alt
            };
            if is_user_hidden {
                let item_unhide_label = match like_kind {
                    LikeTargetKind::Post => "Unhide post",
                    LikeTargetKind::Video => "Unhide video",
                    LikeTargetKind::Image => "Unhide image",
                };
                let hidden_badge = if is_post {
                    "Post hidden"
                } else if inherited_post_hidden && card.hidden {
                    "Post & item hidden"
                } else if inherited_post_hidden {
                    "Post hidden"
                } else {
                    "Hidden"
                };
                let show_post_unhide = inherited_post_hidden && on_unhide_post.is_some();
                let show_item_unhide = (is_post || card.hidden) && on_hide_toggle.is_some();
                view! {
                    <div
                        class="le-hidden-cover"
                        style=aspect_style.clone()
                        data-hidden-item=format!("{}:{target_id}", like_kind.as_str())
                        on:click=|ev: ev::MouseEvent| ev.stop_propagation()
                    >
                        {if kind == GalleryMediaKind::Image && !url.is_empty() {
                            view! {
                                <img
                                    loading="lazy"
                                    decoding="async"
                                    width=mw
                                    height=mh
                                    alt=alt_text
                                    class="gallery-img le-tile-img le-hidden-blur-img"
                                    src=url
                                />
                            }
                            .into_any()
                        } else {
                            view! { <div class="le-hidden-video-bg" aria-hidden="true" /> }.into_any()
                        }}
                        <div class="le-hidden-scrim" aria-hidden="true" />
                        <div class="le-hidden-overlay">
                            <span class="le-hidden-badge">{hidden_badge}</span>
                            <div class="le-hidden-actions">
                                {show_post_unhide.then(|| on_unhide_post.map(|cb| view! {
                                    <button
                                        type="button"
                                        class="le-hidden-unhide-btn"
                                        title="Unhide the parent post"
                                        aria-label="Unhide post"
                                        on:click=move |ev: ev::MouseEvent| {
                                            ev.stop_propagation();
                                            ev.prevent_default();
                                            cb.run(());
                                        }
                                    >
                                        "Unhide post"
                                    </button>
                                }))}
                                {show_item_unhide.then(|| on_hide_toggle.map(|cb| view! {
                                    <button
                                        type="button"
                                        class="le-hidden-unhide-btn"
                                        title="Cancel blur and unhide this item"
                                        aria-label=format!("Cancel blur and unhide {} #{target_id}", like_kind.as_str())
                                        on:click=move |ev: ev::MouseEvent| {
                                            ev.stop_propagation();
                                            ev.prevent_default();
                                            cb.run((like_kind, target_id, false));
                                        }
                                    >
                                        {item_unhide_label}
                                    </button>
                                }))}
                            </div>
                        </div>
                    </div>
                }
                .into_any()
            } else {
                let media_body = match kind {
                    GalleryMediaKind::Image => view! {
                        <img
                            loading="lazy"
                            decoding="async"
                            width=mw
                            height=mh
                            alt=alt_text
                            style=aspect_style.clone()
                            class="gallery-img le-tile-img"
                            src=url
                        />
                    }
                    .into_any(),
                    GalleryMediaKind::Video => view! {
                        <div class="le-tile-video-poster" style=aspect_style.clone()>
                            {(!url.is_empty()).then(|| view! {
                                <video
                                    class="le-tile-video"
                                    src=url
                                    muted
                                    playsinline
                                    preload="metadata"
                                    aria-label=alt_text
                                />
                            })}
                            <span class="le-video-play-glyph" aria-hidden="true">"\u{25B6}"</span>
                        </div>
                    }
                    .into_any(),
                };

                let open_cb = on_open;
                let open_item = card_for_open.clone();
                view! {
                    <button
                        type="button"
                        aria-label=open_label
                        class="le-media-btn"
                        data-media-id=id
                        on:click=move |_| {
                            if let Some(cb) = open_cb {
                                cb.run(open_item.clone());
                            }
                        }
                    >
                        {media_body}
                    </button>
                }
                .into_any()
            }
        }
        GalleryMedia::Spoiler {
            id,
            kind,
            width,
            height,
            preview_url,
            reveal_url,
            alt,
            label,
            preset,
            blur_mode,
            ..
        } => {
            let open_cb = on_open.map(|cb| {
                let open_item = card_for_open.clone();
                Callback::new(move |()| cb.run(open_item.clone()))
            });
            view! {
                <SpoilerOverlay
                    id=id
                    kind=kind
                    width=width
                    height=height
                    preview_url=preview_url
                    reveal_url=reveal_url
                    alt=alt
                    label=label
                    preset=preset
                    blur_mode=blur_mode
                    panic_epoch=panic_epoch.unwrap_or_else(|| Signal::derive(|| 0))
                    on_open=open_cb.unwrap_or_else(|| Callback::new(|()| {}))
                />
            }
            .into_any()
        }
        GalleryMedia::Locked {
            width,
            height,
            mask,
            ..
        } => {
            let dims = if width > 0 && height > 0 {
                (width, height)
            } else {
                (w, h)
            };
            if let Some(unlock_cb) = on_unlock_click {
                view! {
                    <ContentMaskCard
                        mask=mask
                        dimensions=dims
                        compact=compact
                        on_unlock_click=unlock_cb
                    />
                }
                .into_any()
            } else {
                view! {
                    <ContentMaskCard
                        mask=mask
                        dimensions=dims
                        compact=compact
                    />
                }
                .into_any()
            }
        }
    };

    view! {
        <article class=tile_cls data-card-id=target_id>
            <div node_ref=frame_ref class="gallery-frame le-tile-frame" style=frame_style>
                {media_view}

                {(media_badge.is_some() || duration_badge.is_some()).then(|| view! {
                    <div class="gallery-top-left">
                        {media_badge.map(|badge| view! {
                            <span class="gallery-post-pill">
                                <span class="star" aria-hidden="true">"\u{2605}"</span>
                                <span>{badge}</span>
                            </span>
                        })}
                        {duration_badge.map(|dur| view! {
                            <span class="le-duration-pill">{dur}</span>
                        })}
                    </div>
                })}

                {(show_like || on_hide_toggle.is_some() || on_report_click.is_some()).then(|| view! {
                    <div class="gallery-top-right">
                        {on_report_click.map(|cb| view! {
                            <button
                                type="button"
                                class="le-tile-action-btn"
                                title="Report content"
                                aria-label=format!("Report {} #{target_id}", report_kind.as_str())
                                on:click=move |ev: ev::MouseEvent| {
                                    ev.stop_propagation();
                                    ev.prevent_default();
                                    cb.run((report_kind, target_id));
                                }
                            >
                                "\u{2691}"
                            </button>
                        })}
                        {on_hide_toggle.map(|cb| {
                            let next_hidden = !card.hidden;
                            let btn_cls = if card.hidden {
                                "le-hide-btn le-hide-btn--card is-hidden"
                            } else {
                                "le-hide-btn le-hide-btn--card"
                            };
                            let tip = match (card.hidden, like_kind) {
                                (true, LikeTargetKind::Post) => "Unhide this post",
                                (true, LikeTargetKind::Video) => "Unhide this video",
                                (true, LikeTargetKind::Image) => "Unhide this image",
                                (false, LikeTargetKind::Post) => "Hide / blur this post",
                                (false, LikeTargetKind::Video) => "Hide / blur this video",
                                (false, LikeTargetKind::Image) => "Hide / blur this image",
                            };
                            view! {
                                <button
                                    type="button"
                                    class=btn_cls
                                    aria-pressed=card.hidden.to_string()
                                    title=tip
                                    aria-label=tip
                                    on:click=move |ev: ev::MouseEvent| {
                                        ev.stop_propagation();
                                        ev.prevent_default();
                                        cb.run((like_kind, target_id, next_hidden));
                                    }
                                >
                                    <svg
                                        class="le-hide-icon"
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
                                </button>
                            }
                        })}
                        {show_like.then(|| {
                            if let Some(cb) = on_like_toggle {
                                view! {
                                    <LikeButton
                                        kind=like_kind
                                        target_id=target_id
                                        liked=liked_sig
                                        variant=LikeVariant::Card
                                        on_toggle=Callback::new(move |next| cb.run((like_kind, target_id, next)))
                                    />
                                }
                                .into_any()
                            } else {
                                view! {
                                    <LikeButton
                                        kind=like_kind
                                        target_id=target_id
                                        liked=liked_sig
                                        variant=LikeVariant::Card
                                    />
                                }
                                .into_any()
                            }
                        })}
                    </div>
                })}

                {show_overlay.then(|| {
                    let details_card = card_for_details.clone();
                    let overlay_title = overlay_meta.clone();
                    view! {
                        <div class="gallery-overlay">
                            <span class="gallery-overlay-meta" title=overlay_title>{overlay_meta}</span>
                            {details_href.map(|href| {
                                let click_href = href.clone();
                                view! {
                                    <a
                                        href=href
                                        title="Open details"
                                        class="gallery-overlay-link"
                                        on:click=move |ev: ev::MouseEvent| {
                                            ev.stop_propagation();
                                            if let Some(cb) = on_details_click
                                                && !(ev.ctrl_key() || ev.meta_key() || ev.shift_key() || ev.alt_key() || ev.button() != 0)
                                            {
                                                ev.prevent_default();
                                                cb.run((details_card.clone(), click_href.clone()));
                                            }
                                        }
                                    >
                                        "Details \u{2197}"
                                    </a>
                                }
                            })}
                        </div>
                    }
                })}
            </div>
        </article>
    }
}

/// Responsive aspect-ratio masonry gallery supporting both post-cover albums and
/// flat image/favorite lists, with an SSR-friendly CSS multi-column fallback that
/// hydrates cleanly into JS-balanced flex columns once container width is measured.
#[component]
pub fn MasonryGallery(
    cards: Signal<Vec<GalleryCard>>,
    density: Signal<Density>,
    #[prop(optional)] panic_epoch: Option<Signal<u64>>,
    #[prop(default = false)] embedded: bool,
    #[prop(optional)] selected_id: Option<Signal<Option<i64>>>,
    #[prop(optional, into)] empty_message: Option<String>,
    #[prop(optional)] parent_post_hidden: Option<Signal<bool>>,
    #[prop(optional)] on_open: Option<Callback<GalleryCard>>,
    #[prop(optional)] on_unlock_click: Option<Callback<GalleryMask>>,
    #[prop(optional)] on_like_toggle: Option<Callback<(LikeTargetKind, i64, bool)>>,
    #[prop(optional)] on_hide_toggle: Option<Callback<(LikeTargetKind, i64, bool)>>,
    #[prop(optional)] on_unhide_post: Option<Callback<()>>,
    #[prop(optional)] on_details_click: Option<Callback<(GalleryCard, String)>>,
    #[prop(optional)] on_report_click: Option<Callback<(ReportTargetKind, i64)>>,
) -> impl IntoView {
    let container_ref = NodeRef::<html::Div>::new();
    let measured_width = RwSignal::new(0.0_f64);
    observe_element_width(container_ref, measured_width);

    let col_count = Memo::new(move |_| {
        let w = measured_width.get();
        if w <= 0.0 {
            0
        } else {
            density.get().column_count(w)
        }
    });

    let col_width = Memo::new(move |_| {
        let w = measured_width.get();
        let cols = col_count.get();
        if w <= 0.0 || cols == 0 {
            return 0;
        }
        let vp = read_window_width();
        let gap = column_gap_for(if vp > 0.0 { vp } else { w });
        column_pixel_width(w, cols, gap)
    });

    let balanced_cols = Memo::new(move |_| {
        let cols = col_count.get();
        if cols == 0 {
            return Vec::new();
        }
        cards.with(|list| layout_masonry(list, cols, GalleryCard::masonry_ratio))
    });

    let wrap_cls = if embedded {
        "gallery-wrap gallery-embedded le-gallery-wrap"
    } else {
        "gallery-wrap le-gallery-wrap"
    };

    let render_tile_with_opts = move |card: GalleryCard, is_compact: bool, ph: bool| {
        let (w, h) = card.dimensions();
        let card_id = card.id;
        let is_sel = selected_id.is_some_and(|s| s.get_untracked() == Some(card_id));
        let intrinsic = Signal::derive(move || {
            let cw = col_width.get();
            if cw > 0 {
                let rh = ((f64::from(h) / f64::from(w)) * f64::from(cw))
                    .round()
                    .max(1.0) as u32;
                (cw, rh)
            } else {
                (0, 0)
            }
        });
        MediaTile(MediaTileProps {
            card,
            panic_epoch,
            is_selected: is_sel,
            compact: is_compact,
            parent_post_hidden: ph,
            intrinsic_size: Some(intrinsic),
            on_open,
            on_unlock_click,
            on_like_toggle,
            on_hide_toggle,
            on_unhide_post,
            on_details_click,
            on_report_click,
        })
    };

    // Memoize emptiness so updating `cards` (e.g. Load more, unlike, spoiler reveal)
    // does not re-run the outer closure and tear down the entire masonry DOM (Cycle 5 J7).
    // Track `panic_epoch` only when `cards` updates so wiped tiles stay cleared while a
    // post-invalidation refetch is in flight (L1) and remount cleanly once fresh cards arrive (Cycle 6).
    let render_epoch = Memo::new(move |_| {
        cards.track();
        panic_epoch.map_or(0, |e| e.get_untracked())
    });
    let is_empty = Memo::new(move |_| cards.with(Vec::is_empty));

    view! {
        <div node_ref=container_ref class=wrap_cls>
            {move || {
                if is_empty.get() {
                    return empty_message
                        .clone()
                        .map(|msg| view! { <div class="le-gallery-empty">{msg}</div> }.into_any())
                        .unwrap_or_else(|| ().into_any());
                }

                let cols = col_count.get();
                let is_compact = density.get() == Density::Compact;
                if cols == 0 {
                    // SSR & initial hydration pass: CSS multi-column fallback grid
                    // matching density (mobile Compact=3, Medium=2, Large=1).
                    view! {
                        <div
                            class="gallery-ssr-grid le-ssr-grid"
                            data-density=move || density.get().as_str()
                        >
                            <For
                                each=move || {
                                    let ep = render_epoch.get();
                                    let ph = parent_post_hidden.is_some_and(|s| s.get());
                                    cards.get().into_iter().map(move |c| (c, ep, ph))
                                }
                                key=|(c, ep, ph)| (c.clone(), *ep, *ph)
                                let((card, _, ph))
                            >
                                {render_tile_with_opts(card, is_compact, ph)}
                            </For>
                        </div>
                    }
                    .into_any()
                } else {
                    view! {
                        <div
                            class="gallery-masonry le-masonry"
                            data-density=move || density.get().as_str()
                            data-columns=cols
                        >
                            <For
                                each=move || 0..col_count.get()
                                key=|col_idx| *col_idx
                                let(col_idx)
                            >
                                <div class="gallery-col le-masonry-col">
                                    <For
                                        each=move || {
                                            let ep = render_epoch.get();
                                            let ph = parent_post_hidden.is_some_and(|s| s.get());
                                            balanced_cols.with(|all| {
                                                all.get(col_idx)
                                                    .cloned()
                                                    .unwrap_or_default()
                                                    .into_iter()
                                                    .map(move |placed| (placed, ep, ph))
                                                    .collect::<Vec<_>>()
                                            })
                                        }
                                        key=|(placed, ep, ph)| (placed.item.clone(), *ep, *ph)
                                        let((placed, _, ph))
                                    >
                                        {render_tile_with_opts(placed.item, is_compact, ph)}
                                    </For>
                                </div>
                            </For>
                        </div>
                    }
                    .into_any()
                }
            }}
        </div>
    }
}
