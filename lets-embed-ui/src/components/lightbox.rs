use leptos::{ev, html, prelude::*};

use crate::browser::{
    is_top_modal, lock_body_scroll, push_modal_layer, trap_dialog_tab, use_window_keydown,
    wipe_media_elements_in,
};
use crate::components::{
    ContentMaskCard, DensityPicker, LikeButton, MasonryGallery, MasonryGalleryProps,
    SpoilerOverlay, Viewer, ViewerProps,
};
use crate::layout::format_duration;
use crate::models::{
    AuthorChip, Density, EffectiveMediaVisibility, GalleryCard, GalleryMask, GalleryMedia,
    LightboxAlbum, LikeTargetKind, LikeVariant, ReportTargetKind, ViewerItem,
    resolve_effective_visibility,
};

/// Post album modal preview rendering all album images inside [`MasonryGallery`]
/// paired with [`DensityPicker`], plus a responsive video rail, [`LikeButton`],
/// Hide/Unhide controls, Report trigger, nested [`Viewer`], and immediate close +
/// media wipe on `panic_epoch` change.
#[component]
pub fn Lightbox(
    album: Signal<Option<LightboxAlbum>>,
    density: RwSignal<Density>,
    on_close: Callback<()>,
    #[prop(optional)] panic_epoch: Option<Signal<u64>>,
    #[prop(optional)] on_open_viewer: Option<Callback<(usize, Vec<ViewerItem>)>>,
    #[prop(optional)] on_like_post: Option<Callback<(i64, bool)>>,
    #[prop(optional)] on_like_item: Option<Callback<(LikeTargetKind, i64, bool)>>,
    #[prop(optional)] on_hide_post: Option<Callback<(i64, bool)>>,
    #[prop(optional)] on_hide_item: Option<Callback<(LikeTargetKind, i64, bool)>>,
    #[prop(optional)] on_report: Option<Callback<(ReportTargetKind, i64)>>,
    #[prop(optional)] on_unlock_click: Option<Callback<GalleryMask>>,
    #[prop(optional)] on_author_click: Option<Callback<AuthorChip>>,
    #[prop(optional)] on_details_click: Option<Callback<(GalleryCard, String)>>,
) -> impl IntoView {
    let is_open = Memo::new(move |_| album.with(Option::is_some));

    view! {
        {move || {
            is_open.get().then(|| view! {
                <LightboxDialog
                    album=album
                    density=density
                    on_close=on_close
                    panic_epoch=panic_epoch
                    on_open_viewer=on_open_viewer
                    on_like_post=on_like_post
                    on_like_item=on_like_item
                    on_hide_post=on_hide_post
                    on_hide_item=on_hide_item
                    on_report=on_report
                    on_unlock_click=on_unlock_click
                    on_author_click=on_author_click
                    on_details_click=on_details_click
                />
            })
        }}
    }
}

#[component]
fn LightboxDialog(
    album: Signal<Option<LightboxAlbum>>,
    density: RwSignal<Density>,
    on_close: Callback<()>,
    panic_epoch: Option<Signal<u64>>,
    on_open_viewer: Option<Callback<(usize, Vec<ViewerItem>)>>,
    on_like_post: Option<Callback<(i64, bool)>>,
    on_like_item: Option<Callback<(LikeTargetKind, i64, bool)>>,
    on_hide_post: Option<Callback<(i64, bool)>>,
    on_hide_item: Option<Callback<(LikeTargetKind, i64, bool)>>,
    on_report: Option<Callback<(ReportTargetKind, i64)>>,
    on_unlock_click: Option<Callback<GalleryMask>>,
    on_author_click: Option<Callback<AuthorChip>>,
    on_details_click: Option<Callback<(GalleryCard, String)>>,
) -> impl IntoView {
    lock_body_scroll();
    let modal_layer = push_modal_layer();

    let dialog_ref = NodeRef::<html::Div>::new();
    let viewer_index: RwSignal<Option<usize>> = RwSignal::new(None);
    let viewer_open = Memo::new(move |_| viewer_index.get().is_some());

    let close_now = move || {
        if let Some(el) = dialog_ref.get_untracked() {
            wipe_media_elements_in(Some(el.as_ref()));
        }
        viewer_index.set(None);
        on_close.run(());
    };

    #[cfg(all(any(feature = "csr", feature = "hydrate"), not(feature = "ssr")))]
    Effect::new(move |_| {
        if let Some(el) = dialog_ref.get() {
            let _ = el.focus();
        }
    });

    // Safe Mode / Panic: immediately wipe media elements, close nested viewer & lightbox.
    if let Some(epoch_sig) = panic_epoch {
        let initial_epoch = StoredValue::new(epoch_sig.get_untracked());
        Effect::new(move |_| {
            let cur = epoch_sig.get();
            if cur != initial_epoch.get_value() {
                initial_epoch.set_value(cur);
                close_now();
            }
        });
    }

    use_window_keydown(false, move |e: ev::KeyboardEvent| {
        if !is_top_modal(modal_layer) || viewer_open.get_untracked() {
            return;
        }
        if e.key() == "Tab" {
            trap_dialog_tab(&e, dialog_ref.get_untracked());
            return;
        }
        if e.key() == "Escape"
            && !e.default_prevented()
            && !e.alt_key()
            && !e.ctrl_key()
            && !e.meta_key()
        {
            e.prevent_default();
            close_now();
        }
    });

    let image_cards: Signal<Vec<GalleryCard>> = Signal::derive(move || {
        album.with(|a| a.as_ref().map(|x| x.images.clone()).unwrap_or_default())
    });

    let post_hidden_sig: Signal<bool> = Signal::derive(move || {
        album.with(|a| a.as_ref().is_some_and(|x| x.hidden))
    });

    let post_liked_sig: Signal<bool> = Signal::derive(move || {
        album.with(|a| a.as_ref().and_then(|x| x.liked).unwrap_or(false))
    });

    let viewer_items: Signal<Vec<ViewerItem>> = Signal::derive(move || {
        image_cards.with(|cards| cards.iter().map(ViewerItem::from_card).collect())
    });

    let handle_open_card = Callback::new(move |card: GalleryCard| {
        let list = viewer_items.get_untracked();
        let idx = list
            .iter()
            .position(|it| it.kind == card.media.kind() && it.id == card.media.id())
            .unwrap_or(0);
        if let Some(ext) = on_open_viewer {
            ext.run((idx, list));
        } else {
            viewer_index.set(Some(idx));
        }
    });

    let unhide_post_cb = on_hide_post.map(|cb| {
        Callback::new(move |()| {
            if let Some(pid) = album.with_untracked(|a| a.as_ref().map(|x| x.post_id)) {
                cb.run((pid, false));
            }
        })
    });

    let viewer_like_cb = if on_like_item.is_some() || on_like_post.is_some() {
        Some(Callback::new(
            move |(kind, id, next_liked): (LikeTargetKind, i64, bool)| {
                if kind == LikeTargetKind::Post {
                    if let Some(cb) = on_like_post {
                        cb.run((id, next_liked));
                    }
                } else if let Some(cb) = on_like_item {
                    cb.run((kind, id, next_liked));
                }
            },
        ))
    } else {
        None
    };

    let viewer_hide_cb = if on_hide_item.is_some() || on_hide_post.is_some() {
        Some(Callback::new(
            move |(kind, id, next_hidden): (LikeTargetKind, i64, bool)| {
                if kind == LikeTargetKind::Post {
                    if let Some(cb) = on_hide_post {
                        cb.run((id, next_hidden));
                    }
                } else if let Some(cb) = on_hide_item {
                    cb.run((kind, id, next_hidden));
                }
            },
        ))
    } else {
        None
    };

    let gallery_view = move || {
        MasonryGallery(MasonryGalleryProps {
            cards: image_cards,
            density: Signal::derive(move || density.get()),
            panic_epoch,
            embedded: true,
            selected_id: None,
            empty_message: None,
            parent_post_hidden: Some(post_hidden_sig),
            on_open: Some(handle_open_card),
            on_unlock_click,
            on_like_toggle: on_like_item,
            on_hide_toggle: on_hide_item,
            on_unhide_post: unhide_post_cb,
            on_details_click,
            on_report_click: on_report,
        })
    };

    view! {
        <div
            node_ref=dialog_ref
            role="dialog"
            aria-modal="true"
            aria-label="Post album"
            tabindex="-1"
            class="le-lightbox"
            on:click=move |ev: ev::MouseEvent| {
                ev.stop_propagation();
                close_now();
            }
        >
            {move || album.get().map(|cur| {
                let post_id = cur.post_id;
                let post_hidden = cur.hidden;
                let hidden_video_ids = cur.hidden_video_ids.clone();
                let total_imgs = cur.effective_total_images();
                let loaded_imgs = cur.images.len();
                let has_videos = !cur.videos.is_empty();
                let post_liked_sig = Signal::derive(move || cur.liked.unwrap_or(false));
                let show_post_like = cur.liked.is_some() || on_like_post.is_some();

                view! {
                    <div
                        class="le-lightbox-header"
                        on:click=|ev: ev::MouseEvent| ev.stop_propagation()
                    >
                        <div class="le-lightbox-title-block">
                            <div class="le-lightbox-title">{cur.title}</div>
                            {(!cur.authors.is_empty()).then(|| view! {
                                <div class="le-lightbox-authors">
                                    {cur.authors.into_iter().map(|author| {
                                        let label = author.name.clone();
                                        let href = author.href.clone().unwrap_or_else(|| "#".to_string());
                                        let chip_clone = author.clone();
                                        view! {
                                            <a
                                                href=href
                                                class="le-author-chip"
                                                on:click=move |ev: ev::MouseEvent| {
                                                    ev.stop_propagation();
                                                    if let Some(cb) = on_author_click {
                                                        ev.prevent_default();
                                                        cb.run(chip_clone.clone());
                                                    }
                                                }
                                            >
                                                <span class="le-author-at">"@"</span>
                                                <span>{label}</span>
                                            </a>
                                        }
                                    }).collect_view()}
                                </div>
                            })}
                        </div>

                        {(total_imgs > 0).then(|| view! {
                            <div class="le-lightbox-density">
                                <DensityPicker density=density dark=true />
                            </div>
                        })}

                        <div class="le-lightbox-actions">
                            {show_post_like.then(|| {
                                if let Some(cb) = on_like_post {
                                    view! {
                                        <LikeButton
                                            kind=LikeTargetKind::Post
                                            target_id=post_id
                                            liked=post_liked_sig
                                            variant=LikeVariant::Overlay
                                            show_label=true
                                            hide_label_mobile=true
                                            on_toggle=Callback::new(move |next| cb.run((post_id, next)))
                                        />
                                    }
                                    .into_any()
                                } else {
                                    view! {
                                        <LikeButton
                                            kind=LikeTargetKind::Post
                                            target_id=post_id
                                            liked=post_liked_sig
                                            variant=LikeVariant::Overlay
                                            show_label=true
                                            hide_label_mobile=true
                                        />
                                    }
                                    .into_any()
                                }
                            })}

                            {on_hide_post.map(|cb| {
                                let next_hidden = !post_hidden;
                                let cls = if post_hidden {
                                    "le-hide-btn le-hide-btn--overlay is-hidden"
                                } else {
                                    "le-hide-btn le-hide-btn--overlay"
                                };
                                let label = if post_hidden { "Unhide post" } else { "Hide post" };
                                view! {
                                    <button
                                        type="button"
                                        class=cls
                                        aria-pressed=post_hidden.to_string()
                                        title=label
                                        aria-label=label
                                        on:click=move |_| cb.run((post_id, next_hidden))
                                    >
                                        <span>{label}</span>
                                    </button>
                                }
                            })}

                            {on_report.map(|cb| view! {
                                <button
                                    type="button"
                                    class="le-viewer-btn le-viewer-btn--danger"
                                    title="Report post"
                                    aria-label="Report post"
                                    on:click=move |_| cb.run((ReportTargetKind::Post, post_id))
                                >
                                    "\u{2691} Report"
                                </button>
                            })}

                            <span class="le-lightbox-counter">
                                {format!("{loaded_imgs} / {total_imgs}")}
                            </span>

                            <button
                                type="button"
                                class="le-lightbox-close"
                                aria-label="Close album"
                                on:click=move |_| close_now()
                            >
                                "Close"
                            </button>
                        </div>
                    </div>

                    {post_hidden.then(|| view! {
                        <div class="le-lightbox-hidden-banner" on:click=|ev: ev::MouseEvent| ev.stop_propagation()>
                            <span class="le-hidden-badge">"Post hidden"</span>
                            <span class="le-lightbox-hidden-text">"This post is blurred in your gallery."</span>
                            {on_hide_post.map(|cb| view! {
                                <button
                                    type="button"
                                    class="le-hidden-unhide-btn"
                                    on:click=move |ev: ev::MouseEvent| {
                                        ev.stop_propagation();
                                        cb.run((post_id, false));
                                    }
                                >
                                    "Unhide post"
                                </button>
                            })}
                        </div>
                    })}

                    <div
                        class="le-lightbox-body"
                        on:click=|ev: ev::MouseEvent| ev.stop_propagation()
                    >
                        <div class="le-lightbox-images">
                            {gallery_view()}

                            {cur.loading.then(|| view! {
                                <div class="le-lightbox-status">"Loading album\u{2026}"</div>
                            })}

                            {cur.error.map(|err| view! {
                                <div class="le-lightbox-error">{format!("Could not load full album: {err}")}</div>
                            })}
                        </div>

                        {has_videos.then(|| view! {
                            <div class="le-lightbox-videos">
                                {cur.videos.into_iter().map(|vid| {
                                    let vid_id = vid.id();
                                    let (vw, vh) = vid.dimensions();
                                    let aspect = format!("aspect-ratio: {vw} / {vh};");
                                    let dur = vid.duration_secs().filter(|&d| d > 0).map(format_duration);
                                    let dims = format!("{vw}\u{00D7}{vh}");
                                    let vid_user_hidden = hidden_video_ids.contains(&vid_id);
                                    let vid_effective_hidden = post_hidden || vid_user_hidden;
                                    let vid_vis = resolve_effective_visibility(&vid, vid_effective_hidden);

                                    match vid {
                                        GalleryMedia::Clear { url, .. } => {
                                            if vid_vis == EffectiveMediaVisibility::UserHidden {
                                                let badge = if post_hidden && vid_user_hidden {
                                                    "Post & video hidden"
                                                } else if post_hidden {
                                                    "Post hidden"
                                                } else {
                                                    "Hidden"
                                                };
                                                view! {
                                                    <div class="le-lightbox-video-card">
                                                        <div
                                                            class="le-hidden-cover"
                                                            style=aspect
                                                            on:click=|ev: ev::MouseEvent| ev.stop_propagation()
                                                        >
                                                            <div class="le-hidden-video-bg" aria-hidden="true" />
                                                            <div class="le-hidden-scrim" aria-hidden="true" />
                                                            <div class="le-hidden-overlay">
                                                                <span class="le-hidden-badge">{badge}</span>
                                                                <div class="le-hidden-actions">
                                                                    {post_hidden.then(|| on_hide_post.map(|cb| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="le-hidden-unhide-btn"
                                                                            on:click=move |ev: ev::MouseEvent| {
                                                                                ev.stop_propagation();
                                                                                cb.run((post_id, false));
                                                                            }
                                                                        >
                                                                            "Unhide post"
                                                                        </button>
                                                                    }))}
                                                                    {vid_user_hidden.then(|| on_hide_item.map(|cb| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="le-hidden-unhide-btn"
                                                                            on:click=move |ev: ev::MouseEvent| {
                                                                                ev.stop_propagation();
                                                                                cb.run((LikeTargetKind::Video, vid_id, false));
                                                                            }
                                                                        >
                                                                            "Unhide video"
                                                                        </button>
                                                                    }))}
                                                                </div>
                                                            </div>
                                                        </div>
                                                    </div>
                                                }
                                                .into_any()
                                            } else {
                                                view! {
                                                    <div class="le-lightbox-video-card">
                                                        <video
                                                            class="le-video-player"
                                                            style=aspect
                                                            controls
                                                            playsinline
                                                            preload="metadata"
                                                            src=url
                                                        />
                                                        <div class="le-lightbox-video-badges">
                                                            {dur.map(|d| view! { <span class="le-duration-pill">{d}</span> })}
                                                            <span class="le-dims-pill">{dims}</span>
                                                        </div>
                                                        {(on_like_item.is_some() || on_hide_item.is_some()).then(|| view! {
                                                            <div class="gallery-top-right">
                                                                {on_hide_item.map(|cb| {
                                                                    let next_hidden = !vid_user_hidden;
                                                                    let cls = if vid_user_hidden {
                                                                        "le-hide-btn le-hide-btn--card is-hidden"
                                                                    } else {
                                                                        "le-hide-btn le-hide-btn--card"
                                                                    };
                                                                    view! {
                                                                        <button
                                                                            type="button"
                                                                            class=cls
                                                                            aria-pressed=vid_user_hidden.to_string()
                                                                            title=if vid_user_hidden { "Cancel blur / unhide video" } else { "Hide / blur video" }
                                                                            on:click=move |ev: ev::MouseEvent| {
                                                                                ev.stop_propagation();
                                                                                ev.prevent_default();
                                                                                cb.run((LikeTargetKind::Video, vid_id, next_hidden));
                                                                            }
                                                                        >
                                                                            <svg class="le-hide-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                                                                <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" />
                                                                                <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" />
                                                                                <path d="M14.12 14.12a3 3 0 1 1-4.24-4.24" />
                                                                                <line x1="1" y1="1" x2="23" y2="23" />
                                                                            </svg>
                                                                        </button>
                                                                    }
                                                                })}
                                                                {on_like_item.map(|cb| view! {
                                                                    <LikeButton
                                                                        kind=LikeTargetKind::Video
                                                                        target_id=vid_id
                                                                        liked=Signal::derive(|| false)
                                                                        variant=LikeVariant::Card
                                                                        on_toggle=Callback::new(move |next| cb.run((LikeTargetKind::Video, vid_id, next)))
                                                                    />
                                                                })}
                                                            </div>
                                                        })}
                                                    </div>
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
                                        } => view! {
                                            <div class="le-lightbox-video-card">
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
                                                />
                                            </div>
                                        }
                                        .into_any(),
                                        GalleryMedia::Locked {
                                            width,
                                            height,
                                            mask,
                                            ..
                                        } => view! {
                                            <div class="le-lightbox-video-card">
                                                {if let Some(cb) = on_unlock_click {
                                                    view! {
                                                        <ContentMaskCard
                                                            mask=mask
                                                            dimensions=(width, height)
                                                            on_unlock_click=cb
                                                        />
                                                    }
                                                    .into_any()
                                                } else {
                                                    view! {
                                                        <ContentMaskCard
                                                            mask=mask
                                                            dimensions=(width, height)
                                                        />
                                                    }
                                                    .into_any()
                                                }}
                                            </div>
                                        }
                                        .into_any(),
                                    }
                                }).collect_view()}
                            </div>
                        })}
                    </div>
                }
            })}
        </div>

        {Viewer(ViewerProps {
            items: viewer_items,
            index: viewer_index,
            panic_epoch,
            post_id: album.with_untracked(|a| a.as_ref().map(|x| x.post_id)),
            post_liked: Some(post_liked_sig),
            post_hidden: Some(post_hidden_sig),
            on_close: None,
            on_like_toggle: viewer_like_cb,
            on_hide_toggle: viewer_hide_cb,
            on_report,
            on_unlock_click,
            on_details_click: None,
            on_download: None,
        })}
    }
}
