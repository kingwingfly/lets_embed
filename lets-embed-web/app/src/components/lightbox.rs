use crate::{
    components::{
        BlurredMediaCard, HideButton, HideStore, HideVariant, LikeButton, LikeVariant,
        UserHiddenCover, Viewer,
        image_details::{list_post_images, list_post_videos},
    },
    types::{GalleryDensityState, PostItem, SafetyUiState, handle_mask_unlock, mask_to_ui},
    util::{
        encode_path, format_duration, layout_image_masonry, lock_body_scroll, navigate_from_modal,
        push_modal_history, trap_dialog_tab,
    },
};
use leptos::{ev, html, prelude::*};
use leptos_router::{NavigateOptions, hooks::use_navigate};
use leptos_use_element_size::{UseElementSizeReturn, use_element_size};
use leptos_use_event_listener::use_event_listener;
use leptos_use_intersection_observer::use_intersection_observer;
use lets_embed_ui::{ContentMaskCard, DensityPicker, GalleryMask, ReportTargetKind, use_toast_store};
use search_types::{MediaKind, PostMeta, ProjectedImage, ProjectedVideo};

const PAGE: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct LightboxImageKey {
    variant: u8,
    id: i64,
    policy_rev: u64,
    can_click_reveal: bool,
    detail: String,
}

fn lightbox_image_key(im: &ProjectedImage) -> LightboxImageKey {
    match im {
        ProjectedImage::Clear { id, url, .. } => LightboxImageKey {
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
        } => LightboxImageKey {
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
        } => LightboxImageKey {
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

#[component]
pub fn Lightbox(post: PostItem, lightbox: RwSignal<Option<PostItem>>) -> impl IntoView {
    let post_id = post.id;
    let initial_img_len = post.images.len();
    let initial_vid_len = post.videos.len();
    let expected_img_count = post.image_count.max(initial_img_len);
    let expected_vid_count = post.video_count.max(initial_vid_len);
    let need_images = initial_img_len < expected_img_count;
    let need_videos = initial_vid_len < expected_vid_count;

    let images_sig: RwSignal<Vec<ProjectedImage>> = RwSignal::new(post.images.clone());
    let viewer_images: StoredValue<Vec<ProjectedImage>> = StoredValue::new(post.images);
    let videos_sig: RwSignal<Vec<ProjectedVideo>> = RwSignal::new(post.videos);
    let images_err: RwSignal<Option<String>> = RwSignal::new(None);
    let title = post.title;
    let title_for_report = title.clone();
    let navigate = use_navigate();
    let dialog_ref: NodeRef<html::Div> = NodeRef::new();
    let safety = use_context::<SafetyUiState>();
    let hide_store = use_context::<HideStore>().unwrap_or_default();
    let toast = use_toast_store();
    let post_hidden = Memo::new(move |_| hide_store.is_hidden("post", post_id));

    lock_body_scroll();
    let modal_layer = lets_embed_ui::browser::push_modal_layer();
    push_modal_history(move || lightbox.set(None));

    // Move keyboard focus into the dialog on mount.
    #[cfg(feature = "hydrate")]
    Effect::new(move |_| {
        if let Some(el) = dialog_ref.get() {
            let _ = el.focus();
        }
    });

    // Lazily load authors so users can pivot straight from a post album.
    let meta = OnceResource::new(async move { fetch_post_meta(post_id).await.ok() });

    // Lazily hydrate full album images/videos only when the PostItem only carries its cover.
    let full_images = need_images.then(|| {
        OnceResource::new(async move { list_post_images(post_id).await.map_err(|e| e.to_string()) })
    });
    let full_videos = need_videos.then(|| {
        OnceResource::new(async move { list_post_videos(post_id).await.map_err(|e| e.to_string()) })
    });

    let visible = RwSignal::new(PAGE.min(initial_img_len));
    let sentinel = NodeRef::<html::Div>::new();
    let viewer = RwSignal::new(None::<usize>);
    let viewer_open = Memo::new(move |_| viewer.get().is_some());

    // Immediately wipe DOM media elements and close Lightbox on cross-tab safety invalidation.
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
                images_sig.set(Vec::new());
                videos_sig.set(Vec::new());
                viewer_images.set_value(Vec::new());
                viewer.set(None);
                lightbox.set(None);
            }
        });
    }

    if let Some(res) = full_images {
        Effect::new(move |_| {
            if let Some(result) = res.get() {
                match result {
                    Ok(list) => {
                        let new_len = list.len();
                        viewer_images.set_value(list.clone());
                        images_sig.set(list);
                        images_err.set(None);
                        visible.update(|v| {
                            let target = PAGE.min(new_len);
                            if *v < target || *v > new_len {
                                *v = target;
                            }
                        });
                    }
                    Err(e) => {
                        images_err.set(Some(e));
                    }
                }
            }
        });
    }
    if let Some(res) = full_videos {
        Effect::new(move |_| {
            if let Some(Ok(list)) = res.get() {
                videos_sig.set(list);
            }
        });
    }

    let images_loading = move || full_images.is_some_and(|r| r.get().is_none());
    let total_images = move || {
        let loaded = images_sig.with(Vec::len);
        if images_loading() {
            expected_img_count.max(loaded)
        } else {
            loaded
        }
    };
    let has_videos = move || {
        !videos_sig.with(Vec::is_empty)
            || (full_videos.is_some_and(|r| r.get().is_none()) && expected_vid_count > 0)
    };

    // Close the lightbox on Escape and trap Tab when this modal is topmost.
    let _ = use_event_listener(window(), ev::keydown, move |e| {
        if !lets_embed_ui::browser::is_top_modal(modal_layer) || viewer_open.get_untracked() {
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
            lightbox.set(None);
        }
    });

    use_intersection_observer([sentinel], move |entries, _| {
        if !entries[0].is_intersecting() {
            return;
        }
        let cur = visible.get_untracked();
        let loaded_len = images_sig.with_untracked(Vec::len);
        if cur < loaded_len {
            visible.set((cur + PAGE).min(loaded_len));
        }
    });

    let on_unlock = Callback::new(move |mask: GalleryMask| {
        handle_mask_unlock(&mask, safety);
    });

    let render_videos = move || {
        videos_sig.with(|vids| {
            vids.iter()
                .map(|v| match v {
                    ProjectedVideo::Clear {
                        id,
                        url,
                        width,
                        height,
                        duration,
                        ..
                    } => {
                        let vid_id = *id;
                        let vid_url = url.clone();
                        let aspect = if *width > 0 && *height > 0 {
                            format!("aspect-ratio:{width}/{height};")
                        } else {
                            "aspect-ratio:16/9;".to_string()
                        };
                        let dur = (*duration > 0).then(|| format_duration(*duration));
                        let dims = (*width > 0 && *height > 0)
                            .then(|| format!("{width}×{height}"));
                        view! {
                            <div class="relative group rounded-xl overflow-hidden bg-black ring-1 ring-white/10">
                                {move || {
                                    let p_hidden = post_hidden.get();
                                    let v_hidden = hide_store.is_hidden("video", vid_id);
                                    if p_hidden || v_hidden {
                                        view! {
                                            <UserHiddenCover
                                                kind="video"
                                                target_id=vid_id
                                                unhide_kind=if p_hidden { Some("post") } else { None }
                                                unhide_id=if p_hidden { Some(post_id) } else { None }
                                                item_also_hidden=v_hidden
                                                aspect_style=aspect.clone()
                                                alt=format!("Video #{vid_id}")
                                            />
                                        }
                                        .into_any()
                                    } else {
                                        view! {
                                            <video
                                                class="w-full block bg-black object-contain select-none"
                                                style=aspect.clone()
                                                controls
                                                playsinline
                                                preload="metadata"
                                                src=vid_url.clone()
                                            />
                                        }
                                        .into_any()
                                    }
                                }}
                                <div class="absolute top-1.5 right-1.5 z-10 flex items-center gap-1">
                                    {safety.filter(|s| s.is_managed.get()).map(|s| view! {
                                        <button
                                            type="button"
                                            title="Report video"
                                            class="px-2 py-0.5 rounded-full bg-black/70 hover:bg-rose-500 text-white text-[11px] font-medium cursor-pointer"
                                            on:click=move |ev: ev::MouseEvent| {
                                                ev.stop_propagation();
                                                s.open_report(
                                                    ReportTargetKind::Video,
                                                    vid_id,
                                                    format!("Video #{vid_id}"),
                                                );
                                            }
                                        >
                                            "Report"
                                        </button>
                                    })}
                                    <HideButton
                                        kind="video"
                                        target_id=vid_id
                                        variant=HideVariant::Card
                                    />
                                    <LikeButton
                                        kind="video"
                                        target_id=vid_id
                                        variant=LikeVariant::Card
                                    />
                                </div>
                                {(dur.is_some() || dims.is_some()).then(|| view! {
                                    <div class="absolute top-1.5 left-1.5 z-10 pointer-events-none flex items-center gap-1">
                                        {dur.map(|d| view! {
                                            <span class="px-2 py-0.5 rounded-full bg-black/70 text-white text-[11px] font-medium tabular-nums">
                                                {d}
                                            </span>
                                        })}
                                        {dims.map(|dim| view! {
                                            <span class="px-2 py-0.5 rounded-full bg-black/60 text-sky-100/80 text-[11px] tabular-nums">
                                                {dim}
                                            </span>
                                        })}
                                    </div>
                                })}
                            </div>
                        }
                        .into_any()
                    }
                    ProjectedVideo::Blurred {
                        id,
                        preview_url,
                        can_click_reveal,
                        policy_rev,
                        label,
                        preset,
                        width,
                        height,
                        duration,
                        ..
                    } => {
                        let vid_id = *id;
                        let dur = (*duration > 0).then(|| format_duration(*duration));
                        view! {
                            <div class="relative group rounded-xl overflow-hidden bg-slate-900 ring-1 ring-white/10">
                                <BlurredMediaCard
                                    kind=MediaKind::Video
                                    asset_id=vid_id
                                    width=*width
                                    height=*height
                                    preview_url=preview_url.clone().unwrap_or_default()
                                    can_click_reveal=*can_click_reveal
                                    policy_rev=*policy_rev
                                    label=label.clone()
                                    preset=*preset
                                    alt=format!("Video #{vid_id}")
                                    compact=true
                                />
                                <div class="absolute top-1.5 right-1.5 z-10 flex items-center gap-1">
                                    <HideButton
                                        kind="video"
                                        target_id=vid_id
                                        variant=HideVariant::Card
                                    />
                                    <LikeButton
                                        kind="video"
                                        target_id=vid_id
                                        variant=LikeVariant::Card
                                    />
                                </div>
                                {dur.map(|d| view! {
                                    <span class="absolute top-1.5 left-1.5 z-10 pointer-events-none px-2 py-0.5 rounded-full bg-black/70 text-white text-[11px] font-medium tabular-nums">
                                        {d}
                                    </span>
                                })}
                            </div>
                        }
                        .into_any()
                    }
                    ProjectedVideo::Placeholder {
                        id,
                        width,
                        height,
                        duration,
                        mask,
                        ..
                    } => {
                        let vid_id = *id;
                        let dur = (*duration > 0).then(|| format_duration(*duration));
                        let ui_mask = mask_to_ui(mask);
                        let dims = (*width, *height);
                        view! {
                            <div class="relative group rounded-xl overflow-hidden bg-slate-900 ring-1 ring-white/10">
                                <ContentMaskCard
                                    mask=ui_mask
                                    dimensions=dims
                                    compact=true
                                    on_unlock_click=on_unlock
                                />
                                <div class="absolute top-1.5 right-1.5 z-10 flex items-center gap-1">
                                    <HideButton
                                        kind="video"
                                        target_id=vid_id
                                        variant=HideVariant::Card
                                    />
                                    <LikeButton
                                        kind="video"
                                        target_id=vid_id
                                        variant=LikeVariant::Card
                                    />
                                </div>
                                {dur.map(|d| view! {
                                    <span class="absolute top-1.5 left-1.5 z-10 pointer-events-none px-2 py-0.5 rounded-full bg-black/70 text-white text-[11px] font-medium tabular-nums">
                                        {d}
                                    </span>
                                })}
                            </div>
                        }
                        .into_any()
                    }
                })
                .collect::<Vec<_>>()
        })
    };

    let nav_meta = navigate.clone();
    let header_meta = move || {
        let nav_outer = nav_meta.clone();
        meta.get().flatten().and_then(|pm| {
            if pm.authors.is_empty() {
                return None;
            }
            Some(view! {
                <div class="flex flex-wrap items-center gap-1.5 mt-1">
                    {pm.authors.into_iter().map(|a| {
                        let href = format!("/?mode=author&q={}&limit=50", encode_path(&a.name));
                        let tip = format!("Search posts by {}", a.name);
                        let click_href = href.clone();
                        let nav = nav_outer.clone();
                        view! {
                            <a
                                href=href
                                title=tip
                                class="inline-flex items-center gap-0.5 px-2.5 py-0.5 rounded-full
                                       bg-sky-500/25 hover:bg-sky-500/50 text-sky-100 text-xs font-medium
                                       ring-1 ring-sky-400/35 transition-colors"
                                on:click=move |ev: ev::MouseEvent| {
                                    ev.stop_propagation();
                                    if !(ev.ctrl_key() || ev.meta_key() || ev.shift_key() || ev.alt_key() || ev.button() != 0) {
                                        ev.prevent_default();
                                        let nav = nav.clone();
                                        navigate_from_modal(
                                            click_href.clone(),
                                            move || lightbox.set(None),
                                            move |dest, replace| {
                                                nav(dest, NavigateOptions { replace, ..Default::default() });
                                            },
                                        );
                                    }
                                }
                            >
                                <span class="opacity-75">"@"</span>
                                <span>{a.name}</span>
                            </a>
                        }
                    }).collect_view()}
                </div>
            })
        })
    };

    let density = use_context::<GalleryDensityState>().unwrap_or_default().0;

    let album_scroll_el = NodeRef::<html::Div>::new();
    let UseElementSizeReturn {
        width: album_width, ..
    } = use_element_size(album_scroll_el);
    let col_count = Memo::new(move |_| {
        let cur_density = density.get();
        let measured = album_width.get();
        let w = if measured > 0.0 {
            measured
        } else {
            album_scroll_el
                .get_untracked()
                .map(|el| el.client_width() as f64)
                .unwrap_or(0.0)
        };
        cur_density.column_count(w)
    });
    let masonry_cols = Memo::new(move |_| {
        let v = visible.get();
        let cols = col_count.get();
        images_sig.with(|imgs| layout_image_masonry(&imgs[..v.min(imgs.len())], cols))
    });

    view! {
        <div
            node_ref=dialog_ref
            role="dialog"
            aria-modal="true"
            aria-label="Post album"
            tabindex="-1"
            class="web-lightbox fixed inset-0 h-dvh bg-black/95 z-50 overflow-hidden cursor-zoom-out flex flex-col outline-none"
            on:click=move |ev| { ev.stop_propagation(); lightbox.set(None); }
        >
            <div
                class="web-lightbox-header sticky top-0 z-10 flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-3 sm:px-4 py-2 bg-black/85 backdrop-blur text-white shrink-0 border-b border-sky-400/30 cursor-default"
                on:click=|ev| ev.stop_propagation()
            >
                <div class="web-lightbox-title-block order-1 min-w-0 flex-1">
                    <div class="web-lightbox-title font-semibold truncate text-sky-100">{title}</div>
                    {header_meta}
                </div>
                {move || (total_images() > 0).then(|| view! {
                    <div class="web-lightbox-density-slot order-3 md:order-2 w-full md:w-auto flex items-center justify-start md:justify-end">
                        <DensityPicker density=density dark=true persist=true />
                    </div>
                })}
                <div class="web-lightbox-actions order-2 md:order-3 flex items-center gap-2 sm:gap-3 shrink-0">
                    <LikeButton
                        kind="post"
                        target_id=post_id
                        variant=LikeVariant::Overlay
                        show_label=true
                        hide_label_mobile=true
                    />
                    <HideButton
                        kind="post"
                        target_id=post_id
                        variant=HideVariant::Overlay
                        show_label=true
                        hide_label_mobile=true
                    />
                    {move || safety.filter(|s| s.is_managed.get()).map(|s| {
                        let lbl = if title_for_report.is_empty() {
                            format!("Post #{post_id}")
                        } else {
                            title_for_report.clone()
                        };
                        view! {
                            <button
                                type="button"
                                title="Report post"
                                class="web-lightbox-report-btn px-2.5 py-1 rounded-full bg-white/10 hover:bg-rose-500/70 text-sky-100 text-xs font-medium transition-colors cursor-pointer"
                                on:click=move |_| {
                                    s.open_report(ReportTargetKind::Post, post_id, lbl.clone());
                                }
                            >
                                "Report"
                            </button>
                        }
                    })}
                    <div class="web-lightbox-counter text-xs sm:text-sm text-sky-200/70 tabular-nums whitespace-nowrap">
                        {move || {
                            let tot = total_images();
                            format!("{} / {}", visible.get().min(tot), tot)
                        }}
                    </div>
                    <button
                        type="button"
                        aria-label="Close post"
                        class="web-lightbox-close-btn px-3 py-1 rounded-full bg-sky-500/30 hover:bg-sky-500/60 text-sky-50 text-xs sm:text-sm font-medium transition-colors cursor-pointer"
                        on:click=move |_| lightbox.set(None)
                    >"Close"</button>
                </div>
            </div>

            {move || post_hidden.get().then(|| view! {
                <div
                    class="web-lightbox-hidden-banner shrink-0 flex flex-wrap items-center justify-between gap-2 px-3 sm:px-4 py-2 bg-amber-950/85 border-b border-amber-400/35 text-amber-100 text-xs sm:text-sm cursor-default"
                    on:click=|ev| ev.stop_propagation()
                >
                    <div class="flex items-center gap-2 min-w-0">
                        <span class="px-2 py-0.5 rounded-full bg-amber-400/20 text-amber-200 ring-1 ring-amber-300/35 text-[11px] font-bold uppercase tracking-wide shrink-0">
                            "Post hidden"
                        </span>
                        <span class="truncate text-amber-100/90">
                            "This post is blurred in your gallery and albums."
                        </span>
                    </div>
                    <button
                        type="button"
                        class="px-3 py-1 rounded-full bg-white/95 hover:bg-white text-slate-900 text-xs font-semibold shadow-sm transition-colors cursor-pointer shrink-0"
                        on:click=move |ev: ev::MouseEvent| {
                            ev.stop_propagation();
                            hide_store.set_hidden("post", post_id, false, Some(toast));
                        }
                    >
                        "Unhide post"
                    </button>
                </div>
            })}

            <div
                class="web-lightbox-body flex-1 min-h-0 flex flex-col md:flex-row gap-2 p-2 cursor-default"
                on:click=move |ev| ev.stop_propagation()
            >
                <div
                    node_ref=album_scroll_el
                    class="web-lightbox-images flex-[2] min-w-0 overflow-y-auto overscroll-contain"
                >
                    <div class="flex items-start gap-2 w-full">
                        <For
                            each=move || 0..col_count.get()
                            key=|col_idx| *col_idx
                            let(col_idx)
                        >
                            <div class="flex-1 min-w-0 flex flex-col gap-2">
                                <For
                                    each=move || {
                                        masonry_cols
                                            .with(|cols| cols.get(col_idx).cloned().unwrap_or_default())
                                    }
                                    key=|(i, im)| (*i, lightbox_image_key(im))
                                    let((i, im))
                                >
                                    {
                                        let img_id = im.id();
                                        let is_placeholder = im.is_placeholder();
                                        let href = format!("/details/{img_id}");
                                        let click_href = href.clone();
                                        let nav = use_navigate();
                                        let (raw_w, raw_h) = (im.width(), im.height());
                                        let (w, h) = if raw_w > 0 && raw_h > 0 {
                                            (raw_w, raw_h)
                                        } else {
                                            (4, 3)
                                        };
                                        let aspect_style = format!("aspect-ratio:{w}/{h};");

                                        let media_view = match im {
                                            ProjectedImage::Clear { url, name, .. } => {
                                                let alt = name
                                                    .filter(|s| !s.is_empty())
                                                    .unwrap_or_else(|| format!("Image #{img_id}"));
                                                view! {
                                                    {move || {
                                                        let p_hidden = post_hidden.get();
                                                        let i_hidden = hide_store.is_hidden("image", img_id);
                                                        if p_hidden || i_hidden {
                                                            view! {
                                                                <UserHiddenCover
                                                                    kind="image"
                                                                    target_id=img_id
                                                                    unhide_kind=if p_hidden { Some("post") } else { None }
                                                                    unhide_id=if p_hidden { Some(post_id) } else { None }
                                                                    item_also_hidden=i_hidden
                                                                    aspect_style=aspect_style.clone()
                                                                    img_src=url.clone()
                                                                    alt=alt.clone()
                                                                />
                                                            }
                                                            .into_any()
                                                        } else {
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    aria-label=move || format!("Zoom image {} of {}", i + 1, total_images())
                                                                    class="block w-full p-0 border-0 bg-transparent cursor-zoom-in focus-visible:outline-2 focus-visible:outline-sky-400"
                                                                    style=aspect_style.clone()
                                                                    on:click=move |_| {
                                                                        viewer_images.set_value(images_sig.get_untracked());
                                                                        viewer.set(Some(i));
                                                                    }
                                                                >
                                                                    <img
                                                                        loading="lazy"
                                                                        decoding="async"
                                                                        width=w
                                                                        height=h
                                                                        alt=alt.clone()
                                                                        class="block w-full h-full object-cover group-hover:scale-[1.02] transition-transform duration-300"
                                                                        src=url.clone()
                                                                    />
                                                                </button>
                                                            }
                                                            .into_any()
                                                        }
                                                    }}
                                                }
                                                .into_any()
                                            }
                                            ProjectedImage::Blurred {
                                                preview_url,
                                                can_click_reveal,
                                                policy_rev,
                                                label,
                                                preset,
                                                ..
                                            } => {
                                                let open_cb = Callback::new(move |()| {
                                                    viewer_images.set_value(images_sig.get_untracked());
                                                    viewer.set(Some(i));
                                                });
                                                let alt = format!("Image #{img_id}");
                                                view! {
                                                    <BlurredMediaCard
                                                        kind=MediaKind::Image
                                                        asset_id=img_id
                                                        width=w
                                                        height=h
                                                        preview_url=preview_url.unwrap_or_default()
                                                        can_click_reveal=can_click_reveal
                                                        policy_rev=policy_rev
                                                        label=label
                                                        preset=preset
                                                        alt=alt
                                                        compact=true
                                                        on_open=open_cb
                                                    />
                                                }
                                                .into_any()
                                            }
                                            ProjectedImage::Placeholder { mask, .. } => {
                                                let ui_mask = mask_to_ui(&mask);
                                                view! {
                                                    <ContentMaskCard
                                                        mask=ui_mask
                                                        dimensions=(w, h)
                                                        compact=true
                                                        on_unlock_click=on_unlock
                                                    />
                                                }
                                                .into_any()
                                            }
                                        };

                                        view! {
                                            <div class="relative group w-full overflow-hidden rounded-xl bg-white/10 ring-1 ring-white/10">
                                                {media_view}
                                                <div class="absolute top-1.5 right-1.5 z-10 flex items-center gap-1">
                                                    <HideButton
                                                        kind="image"
                                                        target_id=img_id
                                                        variant=HideVariant::Card
                                                    />
                                                    <LikeButton
                                                        kind="image"
                                                        target_id=img_id
                                                        variant=LikeVariant::Card
                                                    />
                                                </div>
                                                {(!is_placeholder).then(|| view! {
                                                    <a
                                                        href=href
                                                        title="Open image details & similar"
                                                        class="absolute bottom-1.5 right-1.5 z-10 px-2 py-0.5 rounded-full
                                                               text-[11px] font-semibold bg-slate-900/75 hover:bg-sky-500
                                                               text-white backdrop-blur-xs opacity-0 group-hover:opacity-100
                                                               group-focus-within:opacity-100 touch-visible transition-opacity"
                                                        on:click=move |ev: ev::MouseEvent| {
                                                            ev.stop_propagation();
                                                            if !(ev.ctrl_key() || ev.meta_key() || ev.shift_key() || ev.alt_key() || ev.button() != 0) {
                                                                ev.prevent_default();
                                                                let nav = nav.clone();
                                                                navigate_from_modal(
                                                                    click_href.clone(),
                                                                    move || lightbox.set(None),
                                                                    move |dest, replace| {
                                                                        nav(dest, NavigateOptions { replace, ..Default::default() });
                                                                    },
                                                                );
                                                            }
                                                        }
                                                    >
                                                        "Details \u{2197}"
                                                    </a>
                                                })}
                                            </div>
                                        }
                                    }
                                </For>
                            </div>
                        </For>
                    </div>

                    <div node_ref=sentinel class="h-12 w-full"></div>

                    {move || images_loading().then(|| view! {
                        <div class="text-sky-300/80 text-center text-sm pb-6 animate-pulse">
                            "Loading album\u{2026}"
                        </div>
                    })}

                    {move || images_err.get().map(|err| view! {
                        <div class="text-rose-300 text-center text-xs pb-4 px-4">
                            {format!("Could not load full album: {err}")}
                        </div>
                    })}

                    {move || (!images_loading() && visible.get() >= images_sig.with(Vec::len)).then(|| view! {
                        <div class="text-sky-300/70 text-center pb-6">"\u{2014} \u{1f33f} \u{2014}"</div>
                    })}
                </div>

                {move || has_videos().then(|| view! {
                    <div class="flex-1 min-w-0 overflow-y-auto overscroll-contain">
                        <div class="grid grid-cols-1 gap-2">
                            {render_videos}
                        </div>
                    </div>
                })}
            </div>
        </div>

        {move || viewer_open.get().then(|| view! {
            <Viewer
                images=viewer_images
                index=viewer
                post_id=post_id
                on_navigate=Callback::new(move |_| lightbox.set(None))
            />
        })}
    }
}

#[server(endpoint = "fetch_post_meta")]
async fn fetch_post_meta(post_id: i64) -> Result<PostMeta, ServerFnError> {
    use crate::state::{AppState, RequestSafetyContext};
    use std::sync::Arc;

    use axum::extract::State;
    use leptos_axum::extract_with_state;
    use search_engine::Engine;

    let state = expect_context::<AppState>();
    let ctx = RequestSafetyContext::from_leptos_context(&state)?;
    let State(engine): State<Arc<Engine>> = extract_with_state(&state).await?;

    if ctx.policy.is_enabled() {
        let has_displayable = engine
            .post_has_any_displayable_media(post_id, &ctx.policy, &ctx.caller)
            .await
            .map_err(|e| -> ServerFnError {
                tracing::error!(post_id, "fetch_post_meta safety check failed: {e}");
                ServerFnError::Response("Failed to load post metadata".to_string())
            })?;
        if !has_displayable {
            return Ok(PostMeta {
                authors: Vec::new(),
            });
        }
    }

    engine.post_meta(post_id).await.map_err(|e| {
        tracing::error!(post_id, "fetch_post_meta failed: {e}");
        ServerFnError::Response("Failed to load post metadata".to_string())
    })
}

#[cfg(feature = "ssr")]
#[test]
fn pinned_path() {
    use leptos::server_fn::ServerFn;
    assert_eq!(FetchPostMeta::PATH, "/api/fetch_post_meta");
}
