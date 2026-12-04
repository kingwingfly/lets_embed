#![feature(iterator_try_collect, portable_simd)]

mod advanced;
mod random;
pub mod safety;

pub use advanced::{AdvancedSearchRequest, AdvancedSearchResult};
pub use safety::{
    CLICK_REVEAL_MEDIA_CAP_TTL_SECS, CallerContext, CatalogValidationResult, CompiledPolicy,
    ImageFacts, ImageParentPostFacts, MASK_NO_UNLOCK_MARKER, MediaOutcome, MediaSigner,
    PUBLIC_MEDIA_CAP_TTL_SECS, ParentPostFacts, RESTRICTED_MEDIA_CAP_TTL_SECS, RevealCheckResult,
    SafetyFilter, SeedLockedError, SelectedPostCover,
};

use std::{
    borrow::Borrow,
    collections::HashMap,
    fmt::{self, Write as _},
    io::{Cursor, Read, Seek},
    path::Path,
    simd::f32x16,
    sync::{Arc, LazyLock},
    time::Duration,
};

use anyhow::{anyhow, bail, ensure};
use futures::{Stream, StreamExt as _};
use moka::future::Cache;
use ort::session::Session;
use pgvector::HalfVector;
use search_types::{
    Author, Image, ImageDetails, Post, PostMeta, ProjectedImage, ProjectedImageDetails,
    ProjectedVideo, RandomBounds, Tag, Video, VideoDetails, validate_min_similarity,
};
use site_access::PublicSitePolicy;
use sqlx::{Executor as _, PgPool, Postgres, QueryBuilder, Row as _, postgres::PgPoolOptions};
use tokenizers::{EncodeInput, Tokenizer};

/// Maximum concurrent ONNX inference tasks permitted across CLIP + DINOv3 (DoS guard M2).
pub const DEFAULT_MAX_CONCURRENT_INFERENCE: usize = 4;
/// Maximum time a request will wait to acquire an ONNX inference slot before failing fast.
pub const INFERENCE_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(15);
/// Default Postgres statement timeout for metadata queries (DoS guard M2: 5s).
pub const METADATA_STATEMENT_TIMEOUT_SQL: &str = "SET statement_timeout = '5s'";
/// Transaction-local Postgres statement timeout for multi-post gallery cover hydration (15s),
/// matching vector HNSW queries so cold-cache page reads on constrained Postgres instances
/// do not spuriously abort initial gallery loads.
pub const GALLERY_COVER_STATEMENT_TIMEOUT_SQL: &str = "SET LOCAL statement_timeout = '15s'";
/// Transaction-local Postgres statement timeout for vector HNSW queries (DoS guard M2: 15s).
pub const VECTOR_STATEMENT_TIMEOUT_SQL: &str = "SET LOCAL statement_timeout = '15s'";
/// Transaction-local Postgres statement timeout for XML sitemap queries (30s).
pub const SITEMAP_STATEMENT_TIMEOUT_SQL: &str = "SET LOCAL statement_timeout = '30s'";
/// In-process TTL for policy-digest-keyed XML sitemap query results (30 minutes).
const SITEMAP_CACHE_TTL: Duration = Duration::from_secs(1800);

/// One deterministic random browse page paired with its resolved snapshot
/// [`RandomBounds`] and exact exhaustion flag (`has_more`) derived from the
/// remaining directory cardinality rather than the fetched row count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RandomPage<T> {
    pub items: Vec<T>,
    pub bounds: Option<RandomBounds>,
    pub has_more: bool,
}

/// Compact post summary returned by batch preview lookups.
#[derive(Debug, Clone)]
pub struct PostPreview {
    pub post_id: i64,
    pub title: String,
    pub cover: Option<Image>,
    pub image_count: usize,
    pub video_count: usize,
}

/// Batch gallery cover summary returned for album cards.
#[derive(Debug, Clone)]
pub struct PostGalleryCover {
    pub post_id: i64,
    pub title: String,
    pub cover_image: Option<Image>,
    pub cover_video: Option<Video>,
    pub image_count: usize,
    pub video_count: usize,
}

/// Policy v3 projected gallery cover summary ready for `/`, search results, and favorites.
///
/// Uses image-level safe cover fallback: picks the post's first `Clear` image for the
/// caller, otherwise the first user-bypassable image, otherwise `MIN(image_id)`.
/// Author metadata is loaded in the SAME `REPEATABLE READ` snapshot and strictly gated
/// on `authors_displayable` (`Clear`-only when safety is enabled).
#[derive(Debug, Clone)]
pub struct ProjectedPostGalleryCover {
    pub post_id: i64,
    pub title: String,
    pub safe_title: String,
    pub title_displayable: bool,
    pub authors_displayable: bool,
    pub safe_authors: Vec<String>,
    pub cover_image: Option<ProjectedImage>,
    pub cover_video: Option<ProjectedVideo>,
    pub image_count: usize,
    pub video_count: usize,
}

/// Policy v3 projected album details loaded consistently inside a single `REPEATABLE READ`
/// snapshot so title, authors, images, and videos can never suffer a TOCTOU mismatch.
#[derive(Debug, Clone)]
pub struct ProjectedPostAlbum {
    pub safe_title: String,
    pub safe_authors: Vec<String>,
    pub images: Vec<ProjectedImage>,
    pub videos: Vec<ProjectedVideo>,
}

/// Canonical post entry for XML sitemap generation (one cover image URL per post).
#[derive(Debug, Clone)]
pub struct SitemapPostEntry {
    pub cover_image_id: i64,
    pub lastmod: Option<String>,
}

/// Escape `%`, `_`, and `\` so user input is treated as a literal substring in `ILIKE`.
fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Build an `ILIKE` pattern for autocomplete: uses substring `%pat%` only when
/// the query has at least 3 characters (so `pg_trgm` GIN indexes can extract
/// trigrams), and prefix-only `pat%` for shorter 1–2 char inputs.
fn autocomplete_like_pattern(raw: &str, escaped: &str) -> String {
    if raw.chars().count() >= 3 {
        format!("%{escaped}%")
    } else {
        format!("{escaped}%")
    }
}

pub use search_types;
use tokio::{sync::Mutex, time::Instant};

/// Collision-resistant SHA-256 key for an ordered batch of raw byte buffers.
/// Each item is hashed individually and combined with count + delimiters so
/// boundary shifts like `[b"ab", b"c"]` vs `[b"a", b"bc"]` never collide.
fn sha256_bytes_batch_key(items: &[Vec<u8>]) -> String {
    let mut manifest = String::with_capacity(16 + items.len() * 65);
    let _ = write!(&mut manifest, "{}:", items.len());
    for buf in items {
        manifest.push_str(&site_access::sha256_hex(buf));
        manifest.push(':');
    }
    site_access::sha256_hex(manifest.as_bytes())
}

#[derive(Debug)]
struct LazyInner<T> {
    session: Option<Arc<Mutex<T>>>,
    last_used: Instant,
}

struct ReaperGuard {
    cancel: Arc<tokio::sync::Notify>,
    handle: tokio::task::AbortHandle,
}

impl Drop for ReaperGuard {
    fn drop(&mut self) {
        self.cancel.notify_one();
        self.handle.abort();
    }
}

struct LazySlot<T> {
    name: &'static str,
    loader: Arc<dyn Fn() -> ort::Result<T> + Send + Sync>,
    inner: Arc<Mutex<LazyInner<T>>>,
    idle_timeout: Option<Duration>,
    reaper: Option<Arc<ReaperGuard>>,
}

impl<T> Clone for LazySlot<T> {
    fn clone(&self) -> Self {
        Self {
            name: self.name,
            loader: Arc::clone(&self.loader),
            inner: Arc::clone(&self.inner),
            idle_timeout: self.idle_timeout,
            reaper: self.reaper.clone(),
        }
    }
}

impl<T: Send + 'static> LazySlot<T> {
    fn new(
        name: &'static str,
        loader: impl Fn() -> ort::Result<T> + Send + Sync + 'static,
        idle_timeout: Option<Duration>,
    ) -> Self {
        let inner = Arc::new(Mutex::new(LazyInner {
            session: None,
            last_used: Instant::now(),
        }));
        let reaper = idle_timeout.map(|timeout| Self::spawn_reaper(name, &inner, timeout));
        Self {
            name,
            loader: Arc::new(loader),
            inner,
            idle_timeout,
            reaper,
        }
    }

    async fn session(&self) -> anyhow::Result<Arc<Mutex<T>>> {
        let mut guard = self.inner.lock().await;

        if guard.session.is_none() {
            let loader = Arc::clone(&self.loader);
            let session = tokio::task::spawn_blocking(move || (loader)())
                .await
                .map_err(|e| anyhow!("model loader task panicked: {e}"))??;
            tracing::info!(model = self.name, "model session ready");
            guard.session = Some(Arc::new(Mutex::new(session)));
        }

        guard.last_used = Instant::now();
        Ok(Arc::clone(
            guard.session.as_ref().expect("session initialized above"),
        ))
    }

    fn spawn_reaper(
        name: &'static str,
        inner: &Arc<Mutex<LazyInner<T>>>,
        idle_timeout: Duration,
    ) -> Arc<ReaperGuard> {
        let weak = Arc::downgrade(inner);
        let cancel = Arc::new(tokio::sync::Notify::new());
        let cancel_task = Arc::clone(&cancel);
        let min_sleep = idle_timeout
            .min(Duration::from_secs(1))
            .max(Duration::from_millis(1));

        let handle = tokio::spawn(async move {
            loop {
                let wait = {
                    let Some(inner) = weak.upgrade() else {
                        break;
                    };
                    let mut guard = inner.lock().await;
                    match &guard.session {
                        Some(sess) => {
                            if Arc::strong_count(sess) > 1 {
                                guard.last_used = Instant::now();
                                idle_timeout.max(min_sleep)
                            } else {
                                let elapsed = guard.last_used.elapsed();
                                if elapsed >= idle_timeout {
                                    guard.session = None;
                                    tracing::info!(model = name, "model session unloaded (idle)");
                                    idle_timeout.max(min_sleep)
                                } else {
                                    (idle_timeout - elapsed).max(min_sleep)
                                }
                            }
                        }
                        None => idle_timeout.max(min_sleep),
                    }
                };

                tokio::select! {
                    biased;
                    _ = cancel_task.notified() => break,
                    _ = tokio::time::sleep(wait) => {}
                }
            }
        });

        Arc::new(ReaperGuard {
            cancel,
            handle: handle.abort_handle(),
        })
    }

    #[cfg(test)]
    fn reaper_abort_handle(&self) -> Option<tokio::task::AbortHandle> {
        self.reaper.as_ref().map(|r| r.handle.clone())
    }
}

#[derive(Clone)]
pub struct LazyModel {
    slot: LazySlot<Session>,
}

impl fmt::Debug for LazyModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyModel")
            .field("name", &self.slot.name)
            .field("inner", &self.slot.inner)
            .field("idle_timeout", &self.slot.idle_timeout)
            .finish()
    }
}

impl LazyModel {
    pub fn new(
        name: &'static str,
        model: impl Fn() -> ort::Result<Session> + Send + Sync + 'static,
        idle_timeout: Option<Duration>,
    ) -> Self {
        Self {
            slot: LazySlot::new(name, model, idle_timeout),
        }
    }

    pub async fn session(&self) -> anyhow::Result<Arc<Mutex<Session>>> {
        self.slot.session().await
    }
}

fn ort_env() -> ort::Result<ort::environment::Environment> {
    static ENV: std::sync::Mutex<Option<ort::environment::Environment>> =
        std::sync::Mutex::new(None);
    let mut guard = ENV
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(env) = guard.as_ref() {
        return Ok(env.clone());
    }
    let env = ort::init().with_name("search_engine").build()?;
    *guard = Some(env.clone());
    Ok(env)
}

#[derive(Debug)]
pub struct Engine {
    pool: PgPool,
    clip_text_session: Option<LazyModel>,
    tokenizer: Option<Arc<Tokenizer>>,
    dinov3_session: Option<LazyModel>,
    inference_sem: Arc<tokio::sync::Semaphore>,
    clip_search_cache: Cache<Vec<String>, Arc<HalfVector>>,
    dinov3_search_cache: Cache<String, Arc<HalfVector>>,
    clip_text_cache: Cache<String, Arc<Vec<f32>>>,
    dinov3_upload_cache: Cache<String, Arc<Vec<f32>>>,
    sitemap_count_cache: Cache<String, i64>,
    sitemap_entries_cache: Cache<(String, i64, i64), Vec<SitemapPostEntry>>,
    sitemap_buckets_cache: Cache<i64, Vec<u32>>,
    sitemap_bucket_entries_cache: Cache<(String, u32, i64), Option<Vec<SitemapPostEntry>>>,
    posts_id_dir: random::IdDirectoryCache,
    images_id_dir: random::IdDirectoryCache,
}

fn mean_embedding<const DIM: usize>(embeddings: Vec<Vec<f32>>) -> anyhow::Result<HalfVector> {
    const { assert!(DIM.is_multiple_of(16)) };
    ensure!(!embeddings.is_empty(), "model returned no embeddings");
    let scale = f32x16::splat(1.0 / embeddings.len() as f32);
    let mut sum = [0.0; DIM];
    let (chunks, _) = sum.as_chunks_mut::<16>();
    for row in embeddings {
        ensure!(
            row.len() == DIM,
            "model returned embedding width {}, expected {DIM}",
            row.len()
        );
        for (chunk, values) in chunks.iter_mut().zip(row.as_chunks::<16>().0) {
            *chunk = (f32x16::from_array(*chunk) + f32x16::from_array(*values)).to_array();
        }
    }
    for chunk in chunks {
        *chunk = (f32x16::from_array(*chunk) * scale).to_array();
    }
    Ok(HalfVector::from_f32_slice(&sum))
}

impl Engine {
    /// Create search engine.
    /// This call will return immediately after connecting db and loading tokenizer,
    /// and load siglip2 and dinov3 in back threads lazily.
    pub async fn new(
        clip_text_model_path: Option<impl AsRef<Path>>,
        tokenizer_config_path: Option<impl AsRef<Path>>,
        dinov3_model_path: Option<impl AsRef<Path>>,
        idle_timeout: Option<Duration>,
    ) -> anyhow::Result<Self> {
        dotenvy::dotenv().ok();
        let database_url = dotenvy::var("DATABASE_URL")
            .map_err(|e| anyhow::anyhow!("DATABASE_URL environment variable must be set: {e}"))?;
        let pool = PgPoolOptions::new()
            .after_connect(|conn, _meta| {
                Box::pin(async move {
                    // Combine all session GUCs into a single Simple Query round-trip
                    // to avoid 4 sequential RTTs on cold pool connection establishment.
                    conn.execute(
                        "SET statement_timeout = '5s'; \
                         SET hnsw.ef_search = 1000; \
                         SET hnsw.iterative_scan = strict_order; \
                         SET hnsw.max_scan_tuples = 4000",
                    )
                    .await?;
                    Ok(())
                })
            })
            .connect(&database_url)
            .await?;

        if clip_text_model_path.is_some() ^ tokenizer_config_path.is_some() {
            bail!("either both clip_text and tokenizer must be provided, or neither")
        }

        let tokenizer = match tokenizer_config_path {
            Some(p) => Some(Arc::new(siglip2::tokenizer(p)?)),
            None => None,
        };

        let clip_text_session = clip_text_model_path.map(|clip_text_model_path| {
            let clip_text_model_path = clip_text_model_path.as_ref().to_owned();
            LazyModel::new(
                "clip_text",
                move || {
                    let env = ort_env()?;
                    siglip2::model_with_env(&env, &clip_text_model_path)
                },
                idle_timeout,
            )
        });
        let dinov3_session = dinov3_model_path.map(|dinov3_model_path| {
            let dinov3_model_path = dinov3_model_path.as_ref().to_owned();
            LazyModel::new(
                "dinov3",
                move || {
                    let env = ort_env()?;
                    dinov3::model_with_env(&env, &dinov3_model_path)
                },
                idle_timeout,
            )
        });

        Ok(Self {
            pool,
            clip_text_session,
            tokenizer,
            dinov3_session,
            inference_sem: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_MAX_CONCURRENT_INFERENCE,
            )),
            clip_search_cache: Cache::new(2 << 14),
            dinov3_search_cache: Cache::new(2 << 14),
            clip_text_cache: Cache::new(2 << 13),
            dinov3_upload_cache: Cache::new(2 << 12),
            sitemap_count_cache: Cache::builder()
                .max_capacity(16)
                .time_to_live(SITEMAP_CACHE_TTL)
                .build(),
            sitemap_entries_cache: Cache::builder()
                .max_capacity(64)
                .time_to_live(SITEMAP_CACHE_TTL)
                .build(),
            sitemap_buckets_cache: Cache::builder()
                .max_capacity(8)
                .time_to_live(SITEMAP_CACHE_TTL)
                .build(),
            sitemap_bucket_entries_cache: Cache::builder()
                .max_capacity(128)
                .time_to_live(SITEMAP_CACHE_TTL)
                .build(),
            posts_id_dir: random::IdDirectoryCache::new(),
            images_id_dir: random::IdDirectoryCache::new(),
        })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Construct a lightweight `Engine` backed by a lazy `PgPool` with no ONNX models.
    /// Useful for offline/HTTP router tests that do not execute database queries.
    pub fn connect_lazy_without_models(database_url: &str) -> anyhow::Result<Self> {
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(500))
            .connect_lazy(database_url)?;
        Ok(Self {
            pool,
            clip_text_session: None,
            tokenizer: None,
            dinov3_session: None,
            inference_sem: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_MAX_CONCURRENT_INFERENCE,
            )),
            clip_search_cache: Cache::new(2 << 14),
            dinov3_search_cache: Cache::new(2 << 14),
            clip_text_cache: Cache::new(2 << 13),
            dinov3_upload_cache: Cache::new(2 << 12),
            sitemap_count_cache: Cache::builder()
                .max_capacity(16)
                .time_to_live(SITEMAP_CACHE_TTL)
                .build(),
            sitemap_entries_cache: Cache::builder()
                .max_capacity(64)
                .time_to_live(SITEMAP_CACHE_TTL)
                .build(),
            sitemap_buckets_cache: Cache::builder()
                .max_capacity(8)
                .time_to_live(SITEMAP_CACHE_TTL)
                .build(),
            sitemap_bucket_entries_cache: Cache::builder()
                .max_capacity(128)
                .time_to_live(SITEMAP_CACHE_TTL)
                .build(),
            posts_id_dir: random::IdDirectoryCache::new(),
            images_id_dir: random::IdDirectoryCache::new(),
        })
    }

    /// Compile a [`PublicSitePolicy`] into a Policy v3 [`CompiledPolicy`] (pure,
    /// zero DB tag-ID lookup).
    pub fn compile_policy(&self, policy: PublicSitePolicy) -> anyhow::Result<CompiledPolicy> {
        CompiledPolicy::compile(policy)
    }

    /// Authoritative single-snapshot `facts_rev` lookup backing `GET /internal/facts-rev/{kind}/{id}`.
    pub async fn lookup_facts_rev(
        &self,
        kind: search_types::MediaKind,
        asset_id: i64,
    ) -> anyhow::Result<Option<u64>> {
        safety::lookup_facts_rev(&self.pool, kind, asset_id).await
    }

    /// Exact catalog validation backing `POST /internal/validate-safety-catalog`.
    pub async fn validate_safety_catalog(
        &self,
        post_tags: &[String],
        authors: &[String],
    ) -> anyhow::Result<CatalogValidationResult> {
        safety::validate_safety_catalog(&self.pool, post_tags, authors).await
    }

    /// Single-snapshot Policy v3 evaluation for `POST /api/safety/reveal`.
    pub async fn evaluate_single_asset_for_reveal(
        &self,
        kind: search_types::MediaKind,
        asset_id: i64,
        policy: &CompiledPolicy,
        caller: &CallerContext,
    ) -> anyhow::Result<RevealCheckResult> {
        safety::evaluate_single_asset_for_reveal(&self.pool, kind, asset_id, policy, caller).await
    }

    /// Single-snapshot Policy v3 evaluation by canonical DB filename (Standalone Media Guard).
    pub async fn evaluate_asset_by_name(
        &self,
        kind: search_types::MediaKind,
        canonical_name: &str,
        policy: &CompiledPolicy,
        caller: &CallerContext,
    ) -> anyhow::Result<Option<(i64, MediaOutcome)>> {
        safety::evaluate_asset_by_name(&self.pool, kind, canonical_name, policy, caller).await
    }

    /// Evaluate Policy v3 outcomes and authoritative `facts_rev` for a batch of image IDs
    /// in a single `REPEATABLE READ READ ONLY` transaction snapshot.
    pub async fn evaluate_images(
        &self,
        image_ids: &[i64],
        policy: &CompiledPolicy,
        caller: &CallerContext,
    ) -> anyhow::Result<HashMap<i64, MediaOutcome>> {
        let mut out = HashMap::with_capacity(image_ids.len());
        if image_ids.is_empty() {
            return Ok(out);
        }
        let facts_map = safety::load_image_facts(&self.pool, image_ids, policy).await?;
        for &id in image_ids {
            let outcome = match facts_map.get(&id) {
                Some(facts) => policy.evaluate_image(facts, caller),
                None => policy.evaluate_image(&ImageFacts::default(), caller),
            };
            out.insert(id, outcome);
        }
        Ok(out)
    }

    /// Returns `true` if `post_id` contains at least one image or video that evaluates
    /// Returns the subset of `post_ids` that have at least one image or video
    /// evaluating strictly `Clear` for `(policy, caller)`. Used to withhold post
    /// title & authors on fully restricted posts (detail pages, SEO/Open Graph,
    /// favorites previews, and album responses).
    pub async fn posts_with_any_clear_media(
        &self,
        post_ids: &[i64],
        policy: &CompiledPolicy,
        caller: &CallerContext,
    ) -> anyhow::Result<std::collections::HashSet<i64>> {
        if post_ids.is_empty() {
            return Ok(std::collections::HashSet::new());
        }
        if !policy.is_enabled() {
            return Ok(post_ids.iter().copied().collect());
        }
        let mut clear_posts: std::collections::HashSet<i64> = std::collections::HashSet::new();

        let pi_rows = sqlx::query(
            "SELECT post_id, image_id FROM post_images WHERE post_id = ANY($1::BIGINT[])",
        )
        .bind(post_ids)
        .fetch_all(&self.pool)
        .await?;
        if !pi_rows.is_empty() {
            let mut img_to_posts: std::collections::HashMap<i64, Vec<i64>> =
                std::collections::HashMap::new();
            for row in pi_rows {
                let pid: i64 = row.try_get("post_id")?;
                let iid: i64 = row.try_get("image_id")?;
                img_to_posts.entry(iid).or_default().push(pid);
            }
            let img_ids: Vec<i64> = img_to_posts.keys().copied().collect();
            let outcomes = self.evaluate_images(&img_ids, policy, caller).await?;
            for (iid, outcome) in outcomes {
                if outcome.is_clear()
                    && let Some(pids) = img_to_posts.get(&iid)
                {
                    clear_posts.extend(pids.iter().copied());
                }
            }
        }

        let remaining: Vec<i64> = post_ids
            .iter()
            .copied()
            .filter(|pid| !clear_posts.contains(pid))
            .collect();
        if !remaining.is_empty() {
            let pv_rows = sqlx::query(
                "SELECT post_id, video_id FROM post_videos WHERE post_id = ANY($1::BIGINT[])",
            )
            .bind(&remaining)
            .fetch_all(&self.pool)
            .await?;
            if !pv_rows.is_empty() {
                let mut vid_to_posts: std::collections::HashMap<i64, Vec<i64>> =
                    std::collections::HashMap::new();
                for row in pv_rows {
                    let pid: i64 = row.try_get("post_id")?;
                    let vid: i64 = row.try_get("video_id")?;
                    vid_to_posts.entry(vid).or_default().push(pid);
                }
                let vid_ids: Vec<i64> = vid_to_posts.keys().copied().collect();
                let outcomes =
                    safety::evaluate_videos_batch(&self.pool, &vid_ids, policy, caller).await?;
                for (vid, outcome) in outcomes {
                    if outcome.is_clear()
                        && let Some(pids) = vid_to_posts.get(&vid)
                    {
                        clear_posts.extend(pids.iter().copied());
                    }
                }
            }
        }

        Ok(clear_posts)
    }

    /// Returns the subset of `post_ids` that have at least one image or video
    /// evaluating to `Clear` OR restricted only by user-bypassable policies
    /// (`outcome.is_user_bypassable_or_clear()`). Used to keep post titles & authors
    /// visible/indexable on bypassable posts (e.g. NSFW / Sensitive) while withholding
    /// metadata on hard-blocked (e.g. Extreme / Gore & Illegal) and unclassified posts.
    pub async fn posts_with_any_displayable_media(
        &self,
        post_ids: &[i64],
        policy: &CompiledPolicy,
        caller: &CallerContext,
    ) -> anyhow::Result<std::collections::HashSet<i64>> {
        if post_ids.is_empty() {
            return Ok(std::collections::HashSet::new());
        }
        if !policy.is_enabled() {
            return Ok(post_ids.iter().copied().collect());
        }
        let mut displayable_posts: std::collections::HashSet<i64> =
            std::collections::HashSet::new();

        let pi_rows = sqlx::query(
            "SELECT post_id, image_id FROM post_images WHERE post_id = ANY($1::BIGINT[])",
        )
        .bind(post_ids)
        .fetch_all(&self.pool)
        .await?;
        if !pi_rows.is_empty() {
            let mut img_to_posts: std::collections::HashMap<i64, Vec<i64>> =
                std::collections::HashMap::new();
            for row in pi_rows {
                let pid: i64 = row.try_get("post_id")?;
                let iid: i64 = row.try_get("image_id")?;
                img_to_posts.entry(iid).or_default().push(pid);
            }
            let img_ids: Vec<i64> = img_to_posts.keys().copied().collect();
            let outcomes = self.evaluate_images(&img_ids, policy, caller).await?;
            for (iid, outcome) in outcomes {
                if outcome.is_user_bypassable_or_clear()
                    && let Some(pids) = img_to_posts.get(&iid)
                {
                    displayable_posts.extend(pids.iter().copied());
                }
            }
        }

        let remaining: Vec<i64> = post_ids
            .iter()
            .copied()
            .filter(|pid| !displayable_posts.contains(pid))
            .collect();
        if !remaining.is_empty() {
            let pv_rows = sqlx::query(
                "SELECT post_id, video_id FROM post_videos WHERE post_id = ANY($1::BIGINT[])",
            )
            .bind(&remaining)
            .fetch_all(&self.pool)
            .await?;
            if !pv_rows.is_empty() {
                let mut vid_to_posts: std::collections::HashMap<i64, Vec<i64>> =
                    std::collections::HashMap::new();
                for row in pv_rows {
                    let pid: i64 = row.try_get("post_id")?;
                    let vid: i64 = row.try_get("video_id")?;
                    vid_to_posts.entry(vid).or_default().push(pid);
                }
                let vid_ids: Vec<i64> = vid_to_posts.keys().copied().collect();
                let outcomes =
                    safety::evaluate_videos_batch(&self.pool, &vid_ids, policy, caller).await?;
                for (vid, outcome) in outcomes {
                    if outcome.is_user_bypassable_or_clear()
                        && let Some(pids) = vid_to_posts.get(&vid)
                    {
                        displayable_posts.extend(pids.iter().copied());
                    }
                }
            }
        }

        Ok(displayable_posts)
    }

    /// Returns `true` iff `post_id` has at least one image or video evaluating to
    /// `Clear` or a user-bypassable restriction (`outcome.is_user_bypassable_or_clear()`).
    pub async fn post_has_any_displayable_media(
        &self,
        post_id: i64,
        policy: &CompiledPolicy,
        caller: &CallerContext,
    ) -> anyhow::Result<bool> {
        let displayable = self
            .posts_with_any_displayable_media(&[post_id], policy, caller)
            .await?;
        Ok(displayable.contains(&post_id))
    }

    /// Returns `true` iff `post_id` has at least one image or video that evaluates
    /// strictly `Clear` for `(policy, caller)`. Used to withhold post title & authors
    /// on fully restricted posts (detail pages, SEO/Open Graph, album responses).
    pub async fn post_has_any_clear_media(
        &self,
        post_id: i64,
        policy: &CompiledPolicy,
        caller: &CallerContext,
    ) -> anyhow::Result<bool> {
        let clear = self
            .posts_with_any_clear_media(&[post_id], policy, caller)
            .await?;
        Ok(clear.contains(&post_id))
    }

    /// Project a slice of images into typed Policy v3 [`ProjectedImage`] values before serialization.
    pub async fn project_images(
        &self,
        images: &[Image],
        policy: &CompiledPolicy,
        caller: &CallerContext,
        signer: &MediaSigner,
    ) -> anyhow::Result<Vec<ProjectedImage>> {
        if images.is_empty() {
            return Ok(Vec::new());
        }
        // In Standalone mode with safety disabled, skip DB facts lookup completely (zero overhead!).
        if !policy.is_enabled() && matches!(signer, MediaSigner::Standalone) {
            return Ok(images
                .iter()
                .map(|img| {
                    policy.project_image(
                        img,
                        MediaOutcome::Clear {
                            matched_blocks: Vec::new(),
                            matched_blurs: Vec::new(),
                            facts_rev: 1,
                            canonical_name: None,
                        },
                        caller,
                        signer,
                    )
                })
                .collect());
        }
        let ids: Vec<i64> = images.iter().map(|i| i.id).collect();
        let outcomes = self.evaluate_images(&ids, policy, caller).await?;
        let mut out = Vec::with_capacity(images.len());
        for img in images {
            let outcome = outcomes
                .get(&img.id)
                .cloned()
                .unwrap_or_else(|| policy.evaluate_image(&ImageFacts::default(), caller));
            out.push(policy.project_image(img, outcome, caller, signer));
        }
        Ok(out)
    }

    /// Project a slice of videos into typed Policy v3 [`ProjectedVideo`] values before serialization,
    /// inheriting BOTH `Block` and `Blur` outcomes across parent post(s) and sibling images.
    pub async fn project_videos(
        &self,
        videos: &[Video],
        policy: &CompiledPolicy,
        caller: &CallerContext,
        signer: &MediaSigner,
    ) -> anyhow::Result<Vec<ProjectedVideo>> {
        if videos.is_empty() {
            return Ok(Vec::new());
        }
        if !policy.is_enabled() && matches!(signer, MediaSigner::Standalone) {
            return Ok(videos
                .iter()
                .map(|vid| {
                    policy.project_video(
                        vid,
                        MediaOutcome::Clear {
                            matched_blocks: Vec::new(),
                            matched_blurs: Vec::new(),
                            facts_rev: 1,
                            canonical_name: None,
                        },
                        caller,
                        signer,
                    )
                })
                .collect());
        }
        let ids: Vec<i64> = videos.iter().map(|v| v.id).collect();
        let outcomes = safety::evaluate_videos_batch(&self.pool, &ids, policy, caller).await?;
        let mut out = Vec::with_capacity(videos.len());
        for vid in videos {
            let outcome = outcomes
                .get(&vid.id)
                .cloned()
                .unwrap_or_else(|| policy.evaluate_video_posts(&[], 1, caller));
            out.push(policy.project_video(vid, outcome, caller, signer));
        }
        Ok(out)
    }

    pub async fn newest_posts<'a>(
        &'a self,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Post>> + Send + 'a> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }

        let res = sqlx::query_as!(
            Post,
            r#"
            SELECT id, title
            FROM posts
            ORDER BY id DESC
            LIMIT $1 OFFSET $2
            "#,
            limit,
            offset
        )
        .fetch(&self.pool)
        .map(|res| res.map_err(anyhow::Error::from));

        Ok(res)
    }

    /// Deterministic, uniformly shuffled posts for a given `seed`. Page
    /// `[offset, offset+limit)` indexes an exact bijection over all existing post IDs
    /// (zero gap bias and zero repeats across pages). For snapshot-stable URLs across
    /// DB growth, prefer [`Engine::random_posts_vec_bounded`] with pinned [`RandomBounds`].
    pub async fn random_posts<'a>(
        &'a self,
        seed: i64,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Post>> + Send + 'a> {
        let posts = self.random_posts_vec(seed, limit, offset).await?;
        Ok(futures::stream::iter(posts.into_iter().map(Ok)))
    }

    /// Deterministic random images for a given `seed`; see [`Engine::random_posts`].
    pub async fn random_images<'a>(
        &'a self,
        seed: i64,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Image>> + Send + 'a> {
        let images = self.random_images_vec(seed, limit, offset).await?;
        Ok(futures::stream::iter(images.into_iter().map(Ok)))
    }

    pub async fn search_posts_by_title<'a>(
        &'a self,
        title: impl AsRef<str>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Post>> + Send + 'a> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }

        let title = title.as_ref().to_owned();
        if title.is_empty() {
            bail!("title should not be empty")
        }

        let posts = sqlx::query_as!(
            Post,
            r#"
            SELECT p.id, p.title
            FROM posts p
            WHERE p.title ILIKE '%' || $1::TEXT || '%'
            ORDER BY p.id DESC
            LIMIT $2 OFFSET $3;
            "#,
            &title,
            limit,
            offset
        )
        .fetch(&self.pool)
        .map(|res| res.map_err(anyhow::Error::from));

        Ok(posts)
    }

    pub async fn search_posts_by_author<'a>(
        &'a self,
        author: impl AsRef<str>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Post>> + Send + 'a> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }

        let author = author.as_ref().to_owned();
        if author.is_empty() {
            bail!("author name should not be empty")
        }

        let posts = sqlx::query_as!(
            Post,
            r#"
            SELECT p.id, p.title
            FROM authors a
            JOIN author_posts ap ON ap.author_id = a.id
            JOIN posts p ON p.id = ap.post_id
            WHERE a.name ILIKE '%' || $1::TEXT || '%'
            ORDER BY p.id DESC
            LIMIT $2 OFFSET $3;
            "#,
            author,
            limit,
            offset
        )
        .fetch(&self.pool)
        .map(|res| res.map_err(anyhow::Error::from));

        Ok(posts)
    }

    pub async fn search_posts_by_tag<'a>(
        &'a self,
        tag: impl AsRef<str>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Post>> + Send + 'a> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }

        let tag = tag.as_ref().to_owned();
        if tag.is_empty() {
            bail!("tag should not be empty")
        }

        let posts = sqlx::query_as!(
            Post,
            r#"
            SELECT p.id, p.title
            FROM tags t
            JOIN tag_posts tp ON tp.tag_id = t.id
            JOIN posts p ON p.id = tp.post_id
            WHERE t.name ILIKE '%' || $1::TEXT || '%'
            ORDER BY p.id DESC
            LIMIT $2 OFFSET $3;
            "#,
            tag,
            limit,
            offset
        )
        .fetch(&self.pool)
        .map(|res| res.map_err(anyhow::Error::from));

        Ok(posts)
    }

    pub async fn search_images_by_tag<'a>(
        &'a self,
        tag: impl AsRef<str>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Image>> + Send + 'a> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }

        let raw = tag.as_ref().trim().to_owned();
        if raw.is_empty() {
            bail!("tag should not be empty")
        }
        let underscored = raw.replace(' ', "_");
        let pat_raw = format!("%{}%", escape_like(&raw));
        let pat_under = format!("%{}%", escape_like(&underscored));

        let images = sqlx::query(
            r#"
            WITH
            pos_tags AS (
                SELECT wt.id AS tag_id
                FROM wd_tags wt
                WHERE wt.name ILIKE $1 ESCAPE '\'
                   OR ($2 <> $1 AND wt.name ILIKE $2 ESCAPE '\')
                UNION
                SELECT tt.tag_id
                FROM wd_tag_translations tt
                WHERE tt.translation ILIKE $1 ESCAPE '\'
            ),
            img_match AS (
                SELECT wti.image_id, MAX(wti.score) AS max_score
                FROM wd_tag_images wti
                JOIN pos_tags pt ON pt.tag_id = wti.wd_tag_id
                GROUP BY wti.image_id
            )
            SELECT i.id, i.name::TEXT AS name, i.width, i.height
            FROM img_match im
            JOIN images i ON i.id = im.image_id
            ORDER BY im.max_score DESC, im.image_id DESC
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(pat_raw)
        .bind(pat_under)
        .bind(limit)
        .bind(offset)
        .fetch(&self.pool)
        .map(|res| {
            let r = res?;
            Ok(Image {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
                width: r.try_get("width")?,
                height: r.try_get("height")?,
            })
        });

        Ok(images)
    }

    async fn clip_embedding<'s, I>(
        &self,
        describes: impl IntoIterator<Item = I> + Send + 'static,
    ) -> anyhow::Result<HalfVector>
    where
        I: Into<EncodeInput<'s>> + Send + 's,
    {
        let Some(tokenizer) = self.tokenizer.clone() else {
            bail!("tokenizer not enabled")
        };
        let Some(clip_text_lazy) = self.clip_text_session.clone() else {
            bail!("clip_text_session not enabled")
        };
        let permit = tokio::time::timeout(
            INFERENCE_ACQUIRE_TIMEOUT,
            Arc::clone(&self.inference_sem).acquire_owned(),
        )
        .await
        .map_err(|_| anyhow!("inference queue busy; please retry"))?
        .map_err(|e| anyhow!("{e}"))?;
        let clip_text_session = clip_text_lazy.session().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut clip_text_session = clip_text_session.blocking_lock();
            let embeddings = siglip2::infer_text(&tokenizer, &mut clip_text_session, describes)?;
            mean_embedding::<{ siglip2::EMBED_DIM }>(embeddings)
        })
        .await
        .map_err(|e| anyhow!("clip inference task panicked: {e}"))?
    }

    async fn search_clip_inner<'a>(
        &'a self,
        embedding: impl Borrow<HalfVector>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Image>> + Send + 'a> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        let res = sqlx::query_as!(
            Image,
            r#"
            SELECT id, name, width, height
            FROM images i
            ORDER BY i.clip_embedding <=> $1::halfvec
            LIMIT $2 OFFSET $3
            "#,
            embedding.borrow() as _,
            limit,
            offset
        )
        .fetch(&self.pool)
        .map(|res| res.map_err(anyhow::Error::from));

        Ok(res)
    }

    pub async fn search_clip<'a, 's, I>(
        &'a self,
        describes: impl IntoIterator<Item = I> + Send + 'static,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Image>> + Send + 'a>
    where
        I: Into<EncodeInput<'s>> + Send + 's,
    {
        let embedding = self.clip_embedding(describes).await?;
        self.search_clip_inner(embedding, limit, offset).await
    }

    pub async fn search_clip_cached<'a, 's, I>(
        &'a self,
        describes: impl IntoIterator<Item = I> + Send + 'static,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Image>> + Send + 'a>
    where
        I: Into<EncodeInput<'s>> + Send + 's,
        I: AsRef<str>,
    {
        let describes = describes
            .into_iter()
            .map(|s| s.as_ref().to_owned())
            .collect::<Vec<_>>();
        let cache_key = describes.clone();
        let embedding = self
            .clip_search_cache
            .try_get_with(cache_key, async move {
                self.clip_embedding(describes).await.map(Arc::new)
            })
            .await
            .map_err(|e| anyhow!("{e}"))?;
        self.search_clip_inner(embedding, limit, offset).await
    }

    async fn dinov3_embedding<R>(
        &self,
        images: impl IntoIterator<Item = R> + Send + 'static,
    ) -> anyhow::Result<HalfVector>
    where
        R: Read + Seek,
    {
        static PREPROCESS_SEM: LazyLock<Arc<tokio::sync::Semaphore>> =
            LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(2)));
        let Some(dinov3_lazy) = self.dinov3_session.as_ref() else {
            bail!("dinov3_session not enabled")
        };
        let inf_permit = tokio::time::timeout(
            INFERENCE_ACQUIRE_TIMEOUT,
            Arc::clone(&self.inference_sem).acquire_owned(),
        )
        .await
        .map_err(|_| anyhow!("inference queue busy; please retry"))?
        .map_err(|e| anyhow!("{e}"))?;
        let dinov3_session = dinov3_lazy.session().await?;
        let permit = tokio::time::timeout(
            INFERENCE_ACQUIRE_TIMEOUT,
            Arc::clone(&PREPROCESS_SEM).acquire_owned(),
        )
        .await
        .map_err(|_| anyhow!("image preprocess queue busy; please retry"))?
        .map_err(|e| anyhow!("{e}"))?;
        tokio::task::spawn_blocking(move || {
            let _inf_permit = inf_permit;
            let _permit = permit;
            let converted = images
                .into_iter()
                .map(|i| dinov3::convert_image(i))
                .try_collect::<Vec<_>>()?;
            if converted.is_empty() {
                bail!("no images provided");
            }
            let mut dinov3_session = dinov3_session.blocking_lock();
            let embeddings = dinov3::infer_vision(&mut dinov3_session, converted)?;
            drop(dinov3_session);
            mean_embedding::<{ dinov3::EMBED_DIM }>(embeddings)
        })
        .await
        .map_err(|e| anyhow!("dinov3 task panicked: {e}"))?
    }

    async fn search_dinov3_inner<'a>(
        &'a self,
        embedding: impl Borrow<HalfVector>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Image>> + Send + 'a> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }

        let res = sqlx::query_as!(
            Image,
            r#"
            SELECT id, name, width, height
            FROM images i
            ORDER BY i.dinov3_embedding <=> $1::halfvec
            LIMIT $2 OFFSET $3
            "#,
            embedding.borrow() as _,
            limit,
            offset
        )
        .fetch(&self.pool)
        .map(|res| res.map_err(anyhow::Error::from));
        Ok(res)
    }

    pub async fn search_dinov3<'a, R>(
        &'a self,
        images: impl IntoIterator<Item = R> + Send + 'static,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Image>> + Send + 'a>
    where
        R: Read + Seek,
    {
        let embedding = self.dinov3_embedding(images).await?;
        self.search_dinov3_inner(embedding, limit, offset).await
    }

    pub async fn search_dinov3_cached<'a, R>(
        &'a self,
        images: impl IntoIterator<Item = R> + Send + 'static,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Image>> + Send + 'a>
    where
        R: Read + Seek,
    {
        let images = images
            .into_iter()
            .map(|mut i| {
                let mut buf = vec![];
                i.read_to_end(&mut buf)?;
                anyhow::Ok(buf)
            })
            .try_collect::<Vec<_>>()?;
        let cache_key = sha256_bytes_batch_key(&images);
        let embedding = self
            .dinov3_search_cache
            .try_get_with(cache_key, async move {
                self.dinov3_embedding(images.into_iter().map(Cursor::new))
                    .await
                    .map(Arc::new)
            })
            .await
            .map_err(|e| anyhow!("{e}"))?;
        self.search_dinov3_inner(embedding, limit, offset).await
    }

    pub async fn search_dinov3_by_id<'a>(
        &'a self,
        image_ids: impl IntoIterator<Item = i64> + Send + 'static,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<Image>> + Send + 'a> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }

        let image_ids = image_ids.into_iter().collect::<Vec<_>>();

        let res = sqlx::query_as!(
            Image,
            r#"
            WITH qs AS (
                SELECT avg(dinov3_embedding) AS q
                FROM images i
                WHERE i.id=ANY($1::BIGINT[])
            )
            SELECT id, name, width, height
            FROM images i
            CROSS JOIN qs
            ORDER BY i.dinov3_embedding <=> qs.q
            LIMIT $2 OFFSET $3
            "#,
            &image_ids as _,
            limit,
            offset
        )
        .fetch(&self.pool)
        .map(|res| res.map_err(anyhow::Error::from));

        Ok(res)
    }

    pub async fn list_post_images(&self, post_id: i64) -> anyhow::Result<Vec<Image>> {
        let mut images = sqlx::query_as!(
            Image,
            r#"
            SELECT id, name, width, height
            FROM images i
            JOIN post_images pi ON i.id=pi.image_id
            WHERE pi.post_id=$1
            "#,
            post_id
        )
        .fetch_all(&self.pool)
        .await?;
        images.sort_by_key(|im| im.id);
        Ok(images)
    }

    pub async fn image_details(&self, id: i64) -> anyhow::Result<ImageDetails> {
        let mut tx = safety::begin_repeatable_read_tx(&self.pool).await?;
        let details = Self::image_details_in_tx(&mut tx, id).await?;
        tx.commit().await?;
        Ok(details)
    }

    /// Load the image, its parent metadata, tags and authorizing facts in one read-only snapshot.
    pub async fn projected_image_details(
        &self,
        id: i64,
        policy: &CompiledPolicy,
        caller: &CallerContext,
        signer: &MediaSigner,
    ) -> anyhow::Result<ProjectedImageDetails> {
        let mut tx = safety::begin_repeatable_read_tx(&self.pool).await?;
        let details = Self::image_details_in_tx(&mut tx, id).await?;
        let facts = safety::load_image_facts_in_tx(&mut tx, &[id], policy).await?;
        let projected = project_image_details(details, &facts, policy, caller, signer)?;
        tx.commit().await?;
        Ok(projected)
    }

    async fn image_details_in_tx(
        tx: &mut sqlx::Transaction<'_, Postgres>,
        id: i64,
    ) -> anyhow::Result<ImageDetails> {
        let (id, name, width, height) =
            sqlx::query_as("SELECT id, name, width, height FROM images WHERE id = $1")
                .bind(id)
                .fetch_one(&mut **tx)
                .await?;
        let image = Image {
            id,
            name,
            width,
            height,
        };

        let post = sqlx::query_as(
            r#"
            SELECT p.id, p.title
            FROM posts p
            JOIN post_images pi ON p.id=pi.post_id
            WHERE pi.image_id=$1
            LIMIT 1
            "#,
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .map(|(id, title)| Post { id, title });

        let authors = match post.as_ref() {
            Some(post) => {
                sqlx::query_as(
                    r#"
                    SELECT a.id, a.name
                    FROM authors a
                    JOIN author_posts ap ON a.id=ap.author_id
                    WHERE ap.post_id=$1
                    "#,
                )
                .bind(post.id)
                .fetch_all(&mut **tx)
                .await?
                .into_iter()
                .map(|(id, name)| Author { id, name })
                .collect()
            }
            None => vec![],
        };

        let tags = sqlx::query(
            r#"
            SELECT
                wt.id,
                wt.name::TEXT AS name,
                wti.score,
                COALESCE(
                    array_agg(DISTINCT tt.translation::TEXT ORDER BY tt.translation::TEXT)
                        FILTER (WHERE tt.translation IS NOT NULL),
                    ARRAY[]::TEXT[]
                ) AS aliases
            FROM wd_tags wt
            JOIN wd_tag_images wti ON wt.id = wti.wd_tag_id
            LEFT JOIN wd_tag_translations tt ON tt.tag_id = wt.id
            WHERE wti.image_id = $1
            GROUP BY wt.id, wt.name, wti.score
            ORDER BY wti.score DESC
            "#,
        )
        .bind(id)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(|row| -> sqlx::Result<Tag> {
            Ok(Tag {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                aliases: row.try_get("aliases")?,
                score: row.try_get("score")?,
            })
        })
        .try_collect()?;

        Ok(ImageDetails {
            image,
            post,
            authors,
            tags,
        })
    }

    /// Batch-fetch image thumbnail fields for a slice of image IDs in one query.
    pub async fn images_by_ids(&self, ids: &[i64]) -> anyhow::Result<Vec<Image>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            r#"
            SELECT id, name::TEXT AS name, width, height
            FROM images
            WHERE id = ANY($1::BIGINT[])
            "#,
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| -> sqlx::Result<Image> {
                Ok(Image {
                    id: r.try_get("id")?,
                    name: r.try_get("name")?,
                    width: r.try_get("width")?,
                    height: r.try_get("height")?,
                })
            })
            .try_collect()
            .map_err(Into::into)
    }

    /// Batch-fetch video metadata fields for a slice of video IDs in one query.
    pub async fn videos_by_ids(&self, ids: &[i64]) -> anyhow::Result<Vec<Video>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            r#"
            SELECT id, name::TEXT AS name, width, height, duration
            FROM videos
            WHERE id = ANY($1::BIGINT[])
            "#,
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| -> sqlx::Result<Video> {
                Ok(Video {
                    id: r.try_get("id")?,
                    name: r.try_get("name")?,
                    width: r.try_get("width")?,
                    height: r.try_get("height")?,
                    duration: r.try_get("duration")?,
                })
            })
            .try_collect()
            .map_err(Into::into)
    }

    /// Fetch the title of a single post by ID (`None` if the post does not exist).
    pub async fn post_title_by_id(&self, post_id: i64) -> anyhow::Result<Option<String>> {
        let row = sqlx::query(
            r#"
            SELECT title::TEXT AS title
            FROM posts
            WHERE id = $1
            LIMIT 1
            "#,
        )
        .bind(post_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| r.try_get("title")).transpose().map_err(Into::into)
    }

    /// Batch-fetch post titles, deterministic cover images (`MIN(image_id)`), and
    /// media counts in a single set-based query (no N+1 album scans).
    pub async fn post_previews_by_ids(&self, ids: &[i64]) -> anyhow::Result<Vec<PostPreview>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            r#"
            WITH target_posts AS (
                SELECT p.id, p.title::TEXT AS title
                FROM posts p
                WHERE p.id = ANY($1::BIGINT[])
            ),
            img_counts AS (
                SELECT pi.post_id, COUNT(*)::BIGINT AS cnt
                FROM post_images pi
                WHERE pi.post_id = ANY($1::BIGINT[])
                GROUP BY pi.post_id
            ),
            vid_counts AS (
                SELECT pv.post_id, COUNT(*)::BIGINT AS cnt
                FROM post_videos pv
                WHERE pv.post_id = ANY($1::BIGINT[])
                GROUP BY pv.post_id
            ),
            covers AS (
                SELECT DISTINCT ON (pi.post_id)
                    pi.post_id,
                    i.id AS image_id,
                    i.name::TEXT AS name,
                    i.width,
                    i.height
                FROM post_images pi
                JOIN images i ON i.id = pi.image_id
                WHERE pi.post_id = ANY($1::BIGINT[])
                ORDER BY pi.post_id, i.id ASC
            )
            SELECT
                tp.id AS post_id,
                tp.title,
                c.image_id,
                c.name,
                c.width,
                c.height,
                COALESCE(ic.cnt, 0) AS image_count,
                COALESCE(vc.cnt, 0) AS video_count
            FROM target_posts tp
            LEFT JOIN covers c ON c.post_id = tp.id
            LEFT JOIN img_counts ic ON ic.post_id = tp.id
            LEFT JOIN vid_counts vc ON vc.post_id = tp.id
            "#,
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| -> sqlx::Result<PostPreview> {
                let image_id: Option<i64> = r.try_get("image_id")?;
                let cover = match image_id {
                    Some(id) => Some(Image {
                        id,
                        name: r.try_get("name")?,
                        width: r.try_get("width")?,
                        height: r.try_get("height")?,
                    }),
                    None => None,
                };
                let image_count: i64 = r.try_get("image_count")?;
                let video_count: i64 = r.try_get("video_count")?;
                Ok(PostPreview {
                    post_id: r.try_get("post_id")?,
                    title: r.try_get("title")?,
                    cover,
                    image_count: image_count.max(0) as usize,
                    video_count: video_count.max(0) as usize,
                })
            })
            .try_collect()
            .map_err(Into::into)
    }

    /// Batch-fetch and project gallery covers for `ids` with Policy v3 image-level safe cover fallback:
    /// - When safety is disabled: uses `MIN(image_id)` / `MIN(video_id)` directly.
    /// - When safety is enabled: evaluates images of `ids` inside a single `REPEATABLE READ`
    ///   snapshot and applies [`CompiledPolicy::select_post_cover_image`] (picking the post's
    ///   first `Clear` image, otherwise the first user-bypassable image, otherwise `MIN(image_id)`).
    pub async fn projected_post_gallery_covers(
        &self,
        ids: &[i64],
        policy: &CompiledPolicy,
        caller: &CallerContext,
        signer: &MediaSigner,
    ) -> anyhow::Result<Vec<ProjectedPostGalleryCover>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        if !policy.is_enabled() {
            let (covers, mut authors_map) = tokio::try_join!(
                self.post_gallery_covers_by_ids(ids),
                self.post_authors_by_ids(ids),
            )?;
            let cover_images: Vec<Image> = covers
                .iter()
                .filter_map(|c| c.cover_image.clone())
                .collect();
            let cover_videos: Vec<Video> = covers
                .iter()
                .filter_map(|c| c.cover_video.clone())
                .collect();
            let (proj_imgs, proj_vids) = tokio::try_join!(
                self.project_images(&cover_images, policy, caller, signer),
                self.project_videos(&cover_videos, policy, caller, signer),
            )?;
            let mut img_map: HashMap<i64, ProjectedImage> =
                proj_imgs.into_iter().map(|im| (im.id(), im)).collect();
            let mut vid_map: HashMap<i64, ProjectedVideo> =
                proj_vids.into_iter().map(|v| (v.id(), v)).collect();
            return Ok(covers
                .into_iter()
                .map(|c| {
                    let cover_image = c.cover_image.and_then(|im| img_map.remove(&im.id));
                    let cover_video = c.cover_video.and_then(|v| vid_map.remove(&v.id));
                    let safe_title = c.title.clone();
                    let safe_authors = authors_map.remove(&c.post_id).unwrap_or_default();
                    ProjectedPostGalleryCover {
                        post_id: c.post_id,
                        title: c.title,
                        safe_title,
                        title_displayable: true,
                        authors_displayable: true,
                        safe_authors,
                        cover_image,
                        cover_video,
                        image_count: c.image_count,
                        video_count: c.video_count,
                    }
                })
                .collect());
        }

        let mut tx = safety::begin_repeatable_read_tx(&self.pool).await?;
        tx.execute(GALLERY_COVER_STATEMENT_TIMEOUT_SQL).await?;

        // 1. Post titles + image counts & first cover candidate (`MIN(image_id)`) via
        //    index-only `post_images_pkey` scan + video counts + cover video ONLY for
        //    video-only posts (`image_count == 0`) so mixed albums never re-scan all
        //    images inside `evaluate_videos_in_tx`.
        let post_rows = sqlx::query(
            r#"
            WITH target_posts AS (
                SELECT p.id, p.title::TEXT AS title
                FROM posts p
                WHERE p.id = ANY($1::BIGINT[])
            ),
            img_stats AS (
                SELECT
                    pi.post_id,
                    COUNT(*)::BIGINT AS cnt,
                    MIN(pi.image_id) AS first_image_id
                FROM post_images pi
                WHERE pi.post_id = ANY($1::BIGINT[])
                GROUP BY pi.post_id
            ),
            vid_counts AS (
                SELECT pv.post_id, COUNT(*)::BIGINT AS cnt
                FROM post_videos pv
                WHERE pv.post_id = ANY($1::BIGINT[])
                GROUP BY pv.post_id
            ),
            vid_covers AS (
                SELECT DISTINCT ON (pv.post_id)
                    pv.post_id,
                    v.id AS video_id,
                    v.name::TEXT AS video_name,
                    v.width AS video_width,
                    v.height AS video_height,
                    v.duration AS video_duration
                FROM post_videos pv
                JOIN videos v ON v.id = pv.video_id
                WHERE pv.post_id = ANY($1::BIGINT[])
                  AND NOT EXISTS (SELECT 1 FROM img_stats ic WHERE ic.post_id = pv.post_id)
                ORDER BY pv.post_id, v.id ASC
            )
            SELECT
                tp.id AS post_id,
                tp.title,
                COALESCE(ic.cnt, 0) AS image_count,
                ic.first_image_id,
                vcov.video_id,
                vcov.video_name,
                vcov.video_width,
                vcov.video_height,
                vcov.video_duration,
                COALESCE(vc.cnt, 0) AS video_count
            FROM target_posts tp
            LEFT JOIN img_stats ic ON ic.post_id = tp.id
            LEFT JOIN vid_covers vcov ON vcov.post_id = tp.id
            LEFT JOIN vid_counts vc ON vc.post_id = tp.id
            "#,
        )
        .bind(ids)
        .fetch_all(&mut *tx)
        .await?;

        struct RawPostMeta {
            post_id: i64,
            title: String,
            image_count: usize,
            first_image_id: Option<i64>,
            cover_video: Option<Video>,
            video_count: usize,
        }

        let mut post_metas = Vec::with_capacity(post_rows.len());
        let mut raw_cover_videos = Vec::new();
        let mut first_image_set: std::collections::BTreeSet<i64> =
            std::collections::BTreeSet::new();
        for r in post_rows {
            let post_id: i64 = r.try_get("post_id")?;
            let title: String = r.try_get("title")?;
            let image_count = r.try_get::<i64, _>("image_count")?.max(0) as usize;
            let first_image_id: Option<i64> = r.try_get("first_image_id")?;
            if let Some(fid) = first_image_id {
                first_image_set.insert(fid);
            }
            let video_id: Option<i64> = r.try_get("video_id")?;
            let cover_video = match video_id {
                Some(vid_id) => {
                    let v = Video {
                        id: vid_id,
                        name: r.try_get("video_name")?,
                        width: r.try_get("video_width")?,
                        height: r.try_get("video_height")?,
                        duration: r.try_get("video_duration")?,
                    };
                    raw_cover_videos.push(v.clone());
                    Some(v)
                }
                None => None,
            };
            let video_count = r.try_get::<i64, _>("video_count")?.max(0) as usize;
            post_metas.push(RawPostMeta {
                post_id,
                title,
                image_count,
                first_image_id,
                cover_video,
                video_count,
            });
        }

        // 2. Wave 1: Load exact safety facts ONLY for the <= N first candidate images
        //    (`MIN(image_id)` per post) instead of eagerly hydrating every image in every
        //    multi-image album. Any post whose first image is already `Clear` (or single-image)
        //    resolves immediately without touching the rest of the album.
        let first_image_ids: Vec<i64> = first_image_set.into_iter().collect();
        let wave1_facts = if first_image_ids.is_empty() {
            HashMap::new()
        } else {
            safety::load_image_facts_in_tx(&mut tx, &first_image_ids, policy).await?
        };

        let default_missing = ImageFacts::default();
        let mut selected_by_post: HashMap<i64, SelectedPostCover> =
            HashMap::with_capacity(post_metas.len());
        let mut need_clear_posts: Vec<(i64, i64)> = Vec::new();
        let mut need_bypassable_posts: Vec<(i64, i64)> = Vec::new();

        for pm in &post_metas {
            let Some(first_id) = pm.first_image_id else {
                selected_by_post.insert(
                    pm.post_id,
                    SelectedPostCover {
                        image_id: None,
                        outcome: None,
                        title_displayable: false,
                        authors_displayable: false,
                    },
                );
                continue;
            };
            let facts = wave1_facts.get(&first_id).unwrap_or(&default_missing);
            let outcome = policy.evaluate_image(facts, caller);
            if outcome.is_clear() {
                selected_by_post.insert(
                    pm.post_id,
                    SelectedPostCover {
                        image_id: Some(first_id),
                        outcome: Some(outcome),
                        title_displayable: true,
                        authors_displayable: true,
                    },
                );
                continue;
            }
            let first_bypassable = outcome.is_user_bypassable_or_clear();
            selected_by_post.insert(
                pm.post_id,
                SelectedPostCover {
                    image_id: Some(first_id),
                    outcome: Some(outcome),
                    title_displayable: first_bypassable,
                    authors_displayable: false,
                },
            );
            if pm.image_count > 1 {
                let (post_cannot_clear, post_cannot_bypass) = facts
                    .parent_posts
                    .iter()
                    .find(|p| p.post_id == pm.post_id)
                    .map(|p| policy.post_level_only_restrictions(&p.post_tags, &p.authors, caller))
                    .unwrap_or((false, false));
                if !post_cannot_clear {
                    need_clear_posts.push((pm.post_id, first_id));
                }
                if !first_bypassable && !post_cannot_bypass {
                    need_bypassable_posts.push((pm.post_id, first_id));
                }
            }
        }

        // 3. Wave 2 (ONLY for unresolved multi-image posts whose first image wasn't `Clear`):
        //    Locate each post's earliest `Clear` (or, if first image wasn't bypassable, earliest
        //    user-bypassable) fallback `image_id` inside Postgres via `LATERAL (... LIMIT 1)`
        //    in the SAME `REPEATABLE READ` snapshot, then authoritatively evaluate ONLY those
        //    <= N winning fallback covers in Rust.
        let mut found_clear: HashMap<i64, i64> = HashMap::new();
        if !need_clear_posts.is_empty() {
            let pids: Vec<i64> = need_clear_posts.iter().map(|&(p, _)| p).collect();
            let afters: Vec<i64> = need_clear_posts.iter().map(|&(_, f)| f).collect();
            let mut qb =
                policy.build_post_first_matching_image_query(&pids, &afters, caller, true);
            let rows = qb.build().fetch_all(&mut *tx).await?;
            for r in rows {
                let pid: i64 = r.try_get("post_id")?;
                let iid: i64 = r.try_get("image_id")?;
                found_clear.insert(pid, iid);
            }
        }

        let mut found_bypassable: HashMap<i64, i64> = HashMap::new();
        let remaining_bypassable: Vec<(i64, i64)> = need_bypassable_posts
            .into_iter()
            .filter(|(pid, _)| !found_clear.contains_key(pid))
            .collect();
        if !remaining_bypassable.is_empty() {
            let pids: Vec<i64> = remaining_bypassable.iter().map(|&(p, _)| p).collect();
            let afters: Vec<i64> = remaining_bypassable.iter().map(|&(_, f)| f).collect();
            let mut qb =
                policy.build_post_first_matching_image_query(&pids, &afters, caller, false);
            let rows = qb.build().fetch_all(&mut *tx).await?;
            for r in rows {
                let pid: i64 = r.try_get("post_id")?;
                let iid: i64 = r.try_get("image_id")?;
                found_bypassable.insert(pid, iid);
            }
        }

        let fallback_ids: Vec<i64> = found_clear
            .values()
            .chain(found_bypassable.values())
            .copied()
            .collect::<std::collections::BTreeSet<i64>>()
            .into_iter()
            .collect();
        if !fallback_ids.is_empty() {
            let wave2_facts =
                safety::load_image_facts_in_tx(&mut tx, &fallback_ids, policy).await?;
            for (pid, cid) in found_clear {
                let facts = wave2_facts.get(&cid).unwrap_or(&default_missing);
                let outcome = policy.evaluate_image(facts, caller);
                if outcome.is_clear() {
                    selected_by_post.insert(
                        pid,
                        SelectedPostCover {
                            image_id: Some(cid),
                            outcome: Some(outcome),
                            title_displayable: true,
                            authors_displayable: true,
                        },
                    );
                }
            }
            for (pid, bid) in found_bypassable {
                let facts = wave2_facts.get(&bid).unwrap_or(&default_missing);
                let outcome = policy.evaluate_image(facts, caller);
                if outcome.is_clear() {
                    selected_by_post.insert(
                        pid,
                        SelectedPostCover {
                            image_id: Some(bid),
                            outcome: Some(outcome),
                            title_displayable: true,
                            authors_displayable: true,
                        },
                    );
                } else if outcome.is_user_bypassable_or_clear() {
                    selected_by_post.insert(
                        pid,
                        SelectedPostCover {
                            image_id: Some(bid),
                            outcome: Some(outcome),
                            title_displayable: true,
                            authors_displayable: false,
                        },
                    );
                }
            }
        }

        let chosen_cover_ids: std::collections::BTreeSet<i64> = selected_by_post
            .values()
            .filter_map(|sel| sel.image_id)
            .collect();

        // 4. Fetch display metadata (`name, width, height`) ONLY for the <= N selected covers.
        let chosen_vec: Vec<i64> = chosen_cover_ids.into_iter().collect();
        let mut cover_img_meta: HashMap<i64, Image> = HashMap::with_capacity(chosen_vec.len());
        if !chosen_vec.is_empty() {
            let img_rows = sqlx::query(
                r#"
                SELECT id, name::TEXT AS name, width, height
                FROM images
                WHERE id = ANY($1::BIGINT[])
                "#,
            )
            .bind(&chosen_vec)
            .fetch_all(&mut *tx)
            .await?;
            for r in img_rows {
                let id: i64 = r.try_get("id")?;
                cover_img_meta.insert(
                    id,
                    Image {
                        id,
                        name: r.try_get("name")?,
                        width: r.try_get("width")?,
                        height: r.try_get("height")?,
                    },
                );
            }
        }

        // 5. Evaluate cover videos INSIDE the same REPEATABLE READ snapshot ONLY for
        //    video-only posts (`image_count == 0`).
        let cover_video_ids: Vec<i64> = raw_cover_videos.iter().map(|v| v.id).collect();
        let video_outcomes = if cover_video_ids.is_empty() {
            HashMap::new()
        } else {
            safety::evaluate_videos_in_tx(&mut tx, &cover_video_ids, policy, caller).await?
        };
        let mut proj_vid_map: HashMap<i64, ProjectedVideo> =
            HashMap::with_capacity(raw_cover_videos.len());
        for vid in raw_cover_videos {
            let outcome = video_outcomes
                .get(&vid.id)
                .cloned()
                .unwrap_or_else(|| policy.evaluate_video_posts(&[], 1, caller));
            proj_vid_map.insert(vid.id, policy.project_video(&vid, outcome, caller, signer));
        }

        // 6. Determine projected covers & strictly Clear-only `authors_displayable` per post,
        //    then load authors INSIDE the SAME REPEATABLE READ snapshot (eliminates TOCTOU).
        struct PreparedCover {
            post_id: i64,
            title: String,
            safe_title: String,
            title_displayable: bool,
            authors_displayable: bool,
            cover_image: Option<ProjectedImage>,
            cover_video: Option<ProjectedVideo>,
            image_count: usize,
            video_count: usize,
        }

        let mut prepared = Vec::with_capacity(post_metas.len());
        let mut author_post_ids = Vec::new();
        for pm in post_metas {
            let image_count = pm.image_count;
            let sel = selected_by_post
                .remove(&pm.post_id)
                .unwrap_or(SelectedPostCover {
                    image_id: None,
                    outcome: None,
                    title_displayable: false,
                    authors_displayable: false,
                });
            let cover_image = match (sel.image_id, sel.outcome) {
                (Some(cid), Some(outcome)) => cover_img_meta
                    .get(&cid)
                    .map(|img| policy.project_image(img, outcome, caller, signer)),
                _ => None,
            };
            let cover_video = pm.cover_video.and_then(|v| proj_vid_map.remove(&v.id));

            let title_displayable = sel.title_displayable
                || cover_video
                    .as_ref()
                    .is_some_and(ProjectedVideo::is_bypassable_or_clear);
            let safe_title = if title_displayable {
                pm.title.clone()
            } else {
                format!("Restricted Post #{}", pm.post_id)
            };

            // Strictly gate authors on a Clear displayed cover (never Blurred, bypassable
            // Placeholder, hard-blocked, or pending/unclassified!).
            let authors_displayable = if let Some(ref img) = cover_image {
                sel.authors_displayable && matches!(img, ProjectedImage::Clear { .. })
            } else if let Some(ref vid) = cover_video {
                matches!(vid, ProjectedVideo::Clear { .. })
            } else {
                false
            };
            if authors_displayable {
                author_post_ids.push(pm.post_id);
            }

            prepared.push(PreparedCover {
                post_id: pm.post_id,
                title: pm.title,
                safe_title,
                title_displayable,
                authors_displayable,
                cover_image,
                cover_video,
                image_count,
                video_count: pm.video_count,
            });
        }

        let mut authors_map: HashMap<i64, Vec<String>> = HashMap::new();
        if !author_post_ids.is_empty() {
            let author_rows = sqlx::query(
                r#"
                SELECT ap.post_id, a.name::TEXT AS name
                FROM author_posts ap
                JOIN authors a ON a.id = ap.author_id
                WHERE ap.post_id = ANY($1::BIGINT[])
                ORDER BY ap.post_id ASC, a.name ASC
                "#,
            )
            .bind(&author_post_ids)
            .fetch_all(&mut *tx)
            .await?;
            for r in author_rows {
                let post_id: i64 = r.try_get("post_id")?;
                let name: String = r.try_get("name")?;
                authors_map.entry(post_id).or_default().push(name);
            }
        }

        tx.commit().await?;

        let out = prepared
            .into_iter()
            .map(|p| {
                let safe_authors = if p.authors_displayable {
                    authors_map.remove(&p.post_id).unwrap_or_default()
                } else {
                    Vec::new()
                };
                ProjectedPostGalleryCover {
                    post_id: p.post_id,
                    title: p.title,
                    safe_title: p.safe_title,
                    title_displayable: p.title_displayable,
                    authors_displayable: p.authors_displayable,
                    safe_authors,
                    cover_image: p.cover_image,
                    cover_video: p.cover_video,
                    image_count: p.image_count,
                    video_count: p.video_count,
                }
            })
            .collect();

        Ok(out)
    }

    /// Load and project a single post's title, authors, images, and videos inside ONE
    /// `REPEATABLE READ` snapshot so metadata and safety projections never diverge (TOCTOU).
    /// Authors are exposed ONLY when safety is disabled or at least one item is `Clear`.
    pub async fn projected_post_album(
        &self,
        post_id: i64,
        policy: &CompiledPolicy,
        caller: &CallerContext,
        signer: &MediaSigner,
    ) -> anyhow::Result<Option<ProjectedPostAlbum>> {
        let mut tx = safety::begin_repeatable_read_tx(&self.pool).await?;

        let title_row = sqlx::query(
            r#"
            SELECT title::TEXT AS title
            FROM posts
            WHERE id = $1
            "#,
        )
        .bind(post_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(title_row) = title_row else {
            tx.commit().await?;
            return Ok(None);
        };
        let title: String = title_row.try_get("title")?;

        let img_rows = sqlx::query(
            r#"
            SELECT i.id, i.name::TEXT AS name, i.width, i.height
            FROM post_images pi
            JOIN images i ON i.id = pi.image_id
            WHERE pi.post_id = $1
            ORDER BY i.id ASC
            "#,
        )
        .bind(post_id)
        .fetch_all(&mut *tx)
        .await?;
        let mut raw_images = Vec::with_capacity(img_rows.len());
        for r in img_rows {
            raw_images.push(Image {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
                width: r.try_get("width")?,
                height: r.try_get("height")?,
            });
        }

        let vid_rows = sqlx::query(
            r#"
            SELECT v.id, v.name::TEXT AS name, v.width, v.height, v.duration
            FROM post_videos pv
            JOIN videos v ON v.id = pv.video_id
            WHERE pv.post_id = $1
            ORDER BY v.id ASC
            "#,
        )
        .bind(post_id)
        .fetch_all(&mut *tx)
        .await?;
        let mut raw_videos = Vec::with_capacity(vid_rows.len());
        for r in vid_rows {
            raw_videos.push(Video {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
                width: r.try_get("width")?,
                height: r.try_get("height")?,
                duration: r.try_get("duration")?,
            });
        }

        let images = if raw_images.is_empty() {
            Vec::new()
        } else if !policy.is_enabled() && matches!(signer, MediaSigner::Standalone) {
            raw_images
                .iter()
                .map(|img| {
                    policy.project_image(
                        img,
                        MediaOutcome::Clear {
                            matched_blocks: Vec::new(),
                            matched_blurs: Vec::new(),
                            facts_rev: 1,
                            canonical_name: None,
                        },
                        caller,
                        signer,
                    )
                })
                .collect()
        } else {
            let img_ids: Vec<i64> = raw_images.iter().map(|i| i.id).collect();
            let facts = safety::load_image_facts_in_tx(&mut tx, &img_ids, policy).await?;
            let default_missing = ImageFacts::default();
            raw_images
                .iter()
                .map(|img| {
                    let outcome = policy
                        .evaluate_image(facts.get(&img.id).unwrap_or(&default_missing), caller);
                    policy.project_image(img, outcome, caller, signer)
                })
                .collect()
        };

        let videos = if raw_videos.is_empty() {
            Vec::new()
        } else if !policy.is_enabled() && matches!(signer, MediaSigner::Standalone) {
            raw_videos
                .iter()
                .map(|vid| {
                    policy.project_video(
                        vid,
                        MediaOutcome::Clear {
                            matched_blocks: Vec::new(),
                            matched_blurs: Vec::new(),
                            facts_rev: 1,
                            canonical_name: None,
                        },
                        caller,
                        signer,
                    )
                })
                .collect()
        } else {
            let vid_ids: Vec<i64> = raw_videos.iter().map(|v| v.id).collect();
            let outcomes = safety::evaluate_videos_in_tx(&mut tx, &vid_ids, policy, caller).await?;
            raw_videos
                .iter()
                .map(|vid| {
                    let outcome = outcomes
                        .get(&vid.id)
                        .cloned()
                        .unwrap_or_else(|| policy.evaluate_video_posts(&[], 1, caller));
                    policy.project_video(vid, outcome, caller, signer)
                })
                .collect()
        };

        let has_any_displayable = !policy.is_enabled()
            || images.iter().any(ProjectedImage::is_bypassable_or_clear)
            || videos.iter().any(ProjectedVideo::is_bypassable_or_clear);
        let has_any_clear = !policy.is_enabled()
            || images.iter().any(|i| matches!(i, ProjectedImage::Clear { .. }))
            || videos.iter().any(|v| matches!(v, ProjectedVideo::Clear { .. }));

        let safe_authors = if has_any_clear {
            let author_rows = sqlx::query(
                r#"
                SELECT a.name::TEXT AS name
                FROM author_posts ap
                JOIN authors a ON a.id = ap.author_id
                WHERE ap.post_id = $1
                ORDER BY a.name ASC
                "#,
            )
            .bind(post_id)
            .fetch_all(&mut *tx)
            .await?;
            let mut names = Vec::with_capacity(author_rows.len());
            for r in author_rows {
                names.push(r.try_get("name")?);
            }
            names
        } else {
            Vec::new()
        };

        tx.commit().await?;

        let safe_title = if has_any_displayable {
            title
        } else {
            format!("Restricted Post #{post_id}")
        };

        Ok(Some(ProjectedPostAlbum {
            safe_title,
            safe_authors,
            images,
            videos,
        }))
    }

    /// Batch-fetch post titles, deterministic cover image (`MIN(image_id)`),
    /// deterministic cover video (`MIN(video_id)`), and media counts in one query.
    pub async fn post_gallery_covers_by_ids(
        &self,
        ids: &[i64],
    ) -> anyhow::Result<Vec<PostGalleryCover>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            r#"
            WITH target_posts AS (
                SELECT p.id, p.title::TEXT AS title
                FROM posts p
                WHERE p.id = ANY($1::BIGINT[])
            ),
            img_counts AS (
                SELECT pi.post_id, COUNT(*)::BIGINT AS cnt
                FROM post_images pi
                WHERE pi.post_id = ANY($1::BIGINT[])
                GROUP BY pi.post_id
            ),
            vid_counts AS (
                SELECT pv.post_id, COUNT(*)::BIGINT AS cnt
                FROM post_videos pv
                WHERE pv.post_id = ANY($1::BIGINT[])
                GROUP BY pv.post_id
            ),
            img_covers AS (
                SELECT DISTINCT ON (pi.post_id)
                    pi.post_id,
                    i.id AS image_id,
                    i.name::TEXT AS image_name,
                    i.width AS image_width,
                    i.height AS image_height
                FROM post_images pi
                JOIN images i ON i.id = pi.image_id
                WHERE pi.post_id = ANY($1::BIGINT[])
                ORDER BY pi.post_id, i.id ASC
            ),
            vid_covers AS (
                SELECT DISTINCT ON (pv.post_id)
                    pv.post_id,
                    v.id AS video_id,
                    v.name::TEXT AS video_name,
                    v.width AS video_width,
                    v.height AS video_height,
                    v.duration AS video_duration
                FROM post_videos pv
                JOIN videos v ON v.id = pv.video_id
                WHERE pv.post_id = ANY($1::BIGINT[])
                ORDER BY pv.post_id, v.id ASC
            )
            SELECT
                tp.id AS post_id,
                tp.title,
                icov.image_id,
                icov.image_name,
                icov.image_width,
                icov.image_height,
                vcov.video_id,
                vcov.video_name,
                vcov.video_width,
                vcov.video_height,
                vcov.video_duration,
                COALESCE(ic.cnt, 0) AS image_count,
                COALESCE(vc.cnt, 0) AS video_count
            FROM target_posts tp
            LEFT JOIN img_covers icov ON icov.post_id = tp.id
            LEFT JOIN vid_covers vcov ON vcov.post_id = tp.id
            LEFT JOIN img_counts ic ON ic.post_id = tp.id
            LEFT JOIN vid_counts vc ON vc.post_id = tp.id
            "#,
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| -> sqlx::Result<PostGalleryCover> {
                let image_id: Option<i64> = r.try_get("image_id")?;
                let cover_image = match image_id {
                    Some(id) => Some(Image {
                        id,
                        name: r.try_get("image_name")?,
                        width: r.try_get("image_width")?,
                        height: r.try_get("image_height")?,
                    }),
                    None => None,
                };
                let video_id: Option<i64> = r.try_get("video_id")?;
                let cover_video = match video_id {
                    Some(id) => Some(Video {
                        id,
                        name: r.try_get("video_name")?,
                        width: r.try_get("video_width")?,
                        height: r.try_get("video_height")?,
                        duration: r.try_get("video_duration")?,
                    }),
                    None => None,
                };
                let image_count: i64 = r.try_get("image_count")?;
                let video_count: i64 = r.try_get("video_count")?;
                Ok(PostGalleryCover {
                    post_id: r.try_get("post_id")?,
                    title: r.try_get("title")?,
                    cover_image,
                    cover_video,
                    image_count: image_count.max(0) as usize,
                    video_count: video_count.max(0) as usize,
                })
            })
            .try_collect()
            .map_err(Into::into)
    }

    pub async fn newest_posts_vec(&self, limit: i64, offset: i64) -> anyhow::Result<Vec<Post>> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        let rows = sqlx::query(
            r#"
            SELECT id, title::TEXT AS title
            FROM posts
            ORDER BY id DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        advanced::map_post_rows(rows)
    }

    pub async fn random_posts_vec(
        &self,
        seed: i64,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<Post>> {
        self.random_posts_vec_bounded(seed, None, limit, offset)
            .await
            .map(|(posts, _)| posts)
    }

    /// Deterministic, uniformly shuffled posts pinned to `bounds` when provided, or
    /// snapshotted from the live `MIN(id)..=MAX(id)` range otherwise. Returns a
    /// [`RandomPage`] carrying the items, resolved [`RandomBounds`], and exact
    /// directory-backed `has_more` flag.
    ///
    /// Uses a compact chunked run-length ID directory + O(limit) cycle-walking
    /// Feistel bijection (`permute_ranks`) over existing IDs in
    /// `[bounds.min, bounds.max]`:
    /// - Zero gap bias, zero cross-page duplicates, and microsecond page seeking
    ///   even on multi-million-row catalogs.
    /// - Bit-for-bit identical pages for the same URL as new rows are appended
    ///   past `bounds.max`.
    pub async fn random_posts_page(
        &self,
        seed: i64,
        bounds: Option<RandomBounds>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<RandomPage<Post>> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        if limit == 0 {
            return Ok(RandomPage {
                items: Vec::new(),
                bounds: bounds.filter(|b| b.min <= b.max),
                has_more: false,
            });
        }
        let Some(resolved_dir) = self
            .posts_id_dir
            .resolve_and_load(&self.pool, random::RandomTable::Posts, bounds)
            .await?
        else {
            return Ok(RandomPage {
                items: Vec::new(),
                bounds: None,
                has_more: false,
            });
        };
        let resolved = resolved_dir.bounds;
        let stale_gen = resolved_dir.full_rebuild_gen;
        let mut sampled = resolved_dir.dir.sample_page(seed, resolved, limit, offset);
        if sampled.ids.is_empty() {
            return Ok(RandomPage {
                items: Vec::new(),
                bounds: Some(resolved),
                has_more: false,
            });
        }

        let mut rows = fetch_posts_by_ordered_ids(&self.pool, &sampled.ids).await?;
        if rows.len() < sampled.ids.len() {
            // A cached ID was deleted from Postgres: coalesce on a full rebuild
            // (never suppressed by incremental appends). If a reused rebuild
            // races another deletion, fall back to a dedicated REPEATABLE READ
            // rebuild+fetch transaction so the final retry is guaranteed consistent.
            match self
                .posts_id_dir
                .recover_after_miss(&self.pool, random::RandomTable::Posts, stale_gen)
                .await?
            {
                random::RebuildOutcome::Reused {
                    dir,
                    full_rebuild_gen: reused_gen,
                } => {
                    sampled = dir.sample_page(seed, resolved, limit, offset);
                    if sampled.ids.is_empty() {
                        return Ok(RandomPage {
                            items: Vec::new(),
                            bounds: Some(resolved),
                            has_more: false,
                        });
                    }
                    rows = fetch_posts_by_ordered_ids(&self.pool, &sampled.ids).await?;
                    if rows.len() < sampled.ids.len() {
                        let mut retry = self
                            .posts_id_dir
                            .open_consistent_retry_tx(
                                &self.pool,
                                random::RandomTable::Posts,
                                reused_gen,
                            )
                            .await?;
                        sampled = retry.dir.sample_page(seed, resolved, limit, offset);
                        rows = if sampled.ids.is_empty() {
                            Vec::new()
                        } else {
                            fetch_posts_by_ordered_ids(&mut *retry.tx, &sampled.ids).await?
                        };
                        let mut fallback_dir: Option<Arc<random::IdDirectory>> = None;
                        if retry.reused_dir && rows.len() < sampled.ids.len() {
                            let fresh_dir = Arc::new(
                                random::stream_all_runs_in_tx(
                                    &mut retry.tx,
                                    random::RandomTable::Posts,
                                )
                                .await?,
                            );
                            sampled = fresh_dir.sample_page(seed, resolved, limit, offset);
                            rows = if sampled.ids.is_empty() {
                                Vec::new()
                            } else {
                                fetch_posts_by_ordered_ids(&mut *retry.tx, &sampled.ids).await?
                            };
                            fallback_dir = Some(fresh_dir);
                        }
                        retry.tx.commit().await?;
                        if let Some(fresh_dir) = fallback_dir {
                            self.posts_id_dir
                                .publish_if_unchanged(fresh_dir, &retry.dir)
                                .await;
                        }
                    }
                }
                random::RebuildOutcome::FreshTx { dir, mut tx } => {
                    sampled = dir.sample_page(seed, resolved, limit, offset);
                    rows = if sampled.ids.is_empty() {
                        Vec::new()
                    } else {
                        fetch_posts_by_ordered_ids(&mut *tx, &sampled.ids).await?
                    };
                    tx.commit().await?;
                }
            }
        }

        Ok(RandomPage {
            items: advanced::map_post_rows(rows)?,
            bounds: Some(resolved),
            has_more: sampled.has_more,
        })
    }

    /// Backwards-compatible wrapper over [`Engine::random_posts_page`].
    pub async fn random_posts_vec_bounded(
        &self,
        seed: i64,
        bounds: Option<RandomBounds>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<(Vec<Post>, Option<RandomBounds>)> {
        let page = self.random_posts_page(seed, bounds, limit, offset).await?;
        Ok((page.items, page.bounds))
    }

    pub async fn random_images_vec(
        &self,
        seed: i64,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<Image>> {
        self.random_images_vec_bounded(seed, None, limit, offset)
            .await
            .map(|(images, _)| images)
    }

    /// Deterministic, uniformly shuffled images pinned to `bounds` when provided;
    /// see [`Engine::random_posts_page`].
    pub async fn random_images_page(
        &self,
        seed: i64,
        bounds: Option<RandomBounds>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<RandomPage<Image>> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        if limit == 0 {
            return Ok(RandomPage {
                items: Vec::new(),
                bounds: bounds.filter(|b| b.min <= b.max),
                has_more: false,
            });
        }
        let Some(resolved_dir) = self
            .images_id_dir
            .resolve_and_load(&self.pool, random::RandomTable::Images, bounds)
            .await?
        else {
            return Ok(RandomPage {
                items: Vec::new(),
                bounds: None,
                has_more: false,
            });
        };
        let resolved = resolved_dir.bounds;
        let stale_gen = resolved_dir.full_rebuild_gen;
        let mut sampled = resolved_dir.dir.sample_page(seed, resolved, limit, offset);
        if sampled.ids.is_empty() {
            return Ok(RandomPage {
                items: Vec::new(),
                bounds: Some(resolved),
                has_more: false,
            });
        }

        let mut rows = fetch_images_by_ordered_ids(&self.pool, &sampled.ids).await?;
        if rows.len() < sampled.ids.len() {
            match self
                .images_id_dir
                .recover_after_miss(&self.pool, random::RandomTable::Images, stale_gen)
                .await?
            {
                random::RebuildOutcome::Reused {
                    dir,
                    full_rebuild_gen: reused_gen,
                } => {
                    sampled = dir.sample_page(seed, resolved, limit, offset);
                    if sampled.ids.is_empty() {
                        return Ok(RandomPage {
                            items: Vec::new(),
                            bounds: Some(resolved),
                            has_more: false,
                        });
                    }
                    rows = fetch_images_by_ordered_ids(&self.pool, &sampled.ids).await?;
                    if rows.len() < sampled.ids.len() {
                        let mut retry = self
                            .images_id_dir
                            .open_consistent_retry_tx(
                                &self.pool,
                                random::RandomTable::Images,
                                reused_gen,
                            )
                            .await?;
                        sampled = retry.dir.sample_page(seed, resolved, limit, offset);
                        rows = if sampled.ids.is_empty() {
                            Vec::new()
                        } else {
                            fetch_images_by_ordered_ids(&mut *retry.tx, &sampled.ids).await?
                        };
                        let mut fallback_dir: Option<Arc<random::IdDirectory>> = None;
                        if retry.reused_dir && rows.len() < sampled.ids.len() {
                            let fresh_dir = Arc::new(
                                random::stream_all_runs_in_tx(
                                    &mut retry.tx,
                                    random::RandomTable::Images,
                                )
                                .await?,
                            );
                            sampled = fresh_dir.sample_page(seed, resolved, limit, offset);
                            rows = if sampled.ids.is_empty() {
                                Vec::new()
                            } else {
                                fetch_images_by_ordered_ids(&mut *retry.tx, &sampled.ids).await?
                            };
                            fallback_dir = Some(fresh_dir);
                        }
                        retry.tx.commit().await?;
                        if let Some(fresh_dir) = fallback_dir {
                            self.images_id_dir
                                .publish_if_unchanged(fresh_dir, &retry.dir)
                                .await;
                        }
                    }
                }
                random::RebuildOutcome::FreshTx { dir, mut tx } => {
                    sampled = dir.sample_page(seed, resolved, limit, offset);
                    rows = if sampled.ids.is_empty() {
                        Vec::new()
                    } else {
                        fetch_images_by_ordered_ids(&mut *tx, &sampled.ids).await?
                    };
                    tx.commit().await?;
                }
            }
        }

        Ok(RandomPage {
            items: advanced::map_image_rows(rows)?,
            bounds: Some(resolved),
            has_more: sampled.has_more,
        })
    }

    /// Backwards-compatible wrapper over [`Engine::random_images_page`].
    pub async fn random_images_vec_bounded(
        &self,
        seed: i64,
        bounds: Option<RandomBounds>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<(Vec<Image>, Option<RandomBounds>)> {
        let page = self.random_images_page(seed, bounds, limit, offset).await?;
        Ok((page.items, page.bounds))
    }

    pub async fn search_posts_by_title_vec(
        &self,
        title: impl AsRef<str>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<Post>> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        let raw = title.as_ref().trim();
        if raw.is_empty() {
            bail!("title should not be empty")
        }
        let pat = format!("%{}%", escape_like(raw));
        let rows = sqlx::query(
            r#"
            SELECT p.id, p.title::TEXT AS title
            FROM posts p
            WHERE p.title ILIKE $1 ESCAPE '\'
            ORDER BY p.id DESC
            LIMIT $2 OFFSET $3
            "#,
        )
        .bind(&pat)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        advanced::map_post_rows(rows)
    }

    pub async fn search_posts_by_author_vec(
        &self,
        author: impl AsRef<str>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<Post>> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        let raw = author.as_ref().trim();
        if raw.is_empty() {
            bail!("author name should not be empty")
        }
        let pat = format!("%{}%", escape_like(raw));
        let rows = sqlx::query(
            r#"
            SELECT p.id, p.title::TEXT AS title
            FROM posts p
            WHERE EXISTS (
                SELECT 1
                FROM author_posts ap
                JOIN authors a ON a.id = ap.author_id
                WHERE ap.post_id = p.id
                  AND a.name ILIKE $1 ESCAPE '\'
            )
            ORDER BY p.id DESC
            LIMIT $2 OFFSET $3
            "#,
        )
        .bind(&pat)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        advanced::map_post_rows(rows)
    }

    pub async fn search_images_by_tag_vec(
        &self,
        tag: impl AsRef<str>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<Image>> {
        self.search_images_by_tag_vec_with_safety(tag, limit, offset, None)
            .await
    }

    pub async fn search_images_by_tag_vec_with_safety(
        &self,
        tag: impl AsRef<str>,
        limit: i64,
        offset: i64,
        _safety: Option<&SafetyFilter<'_>>,
    ) -> anyhow::Result<Vec<Image>> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        let raw = tag.as_ref().trim();
        if raw.is_empty() {
            bail!("tag should not be empty")
        }
        let underscored = raw.replace(' ', "_");
        let pat_raw = format!("%{}%", escape_like(raw));
        let pat_under = format!("%{}%", escape_like(&underscored));

        let mut qb = QueryBuilder::<Postgres>::new(
            r#"WITH pos_tags AS (
                SELECT wt.id AS tag_id
                FROM wd_tags wt
                WHERE wt.name ILIKE "#,
        );
        qb.push_bind(pat_raw.clone());
        qb.push(r" ESCAPE '\' OR (");
        qb.push_bind(pat_under.clone());
        qb.push(" <> ");
        qb.push_bind(pat_raw.clone());
        qb.push(" AND wt.name ILIKE ");
        qb.push_bind(pat_under);
        qb.push(
            r#" ESCAPE '\')
                UNION
                SELECT tt.tag_id
                FROM wd_tag_translations tt
                WHERE tt.translation ILIKE "#,
        );
        qb.push_bind(pat_raw);
        qb.push(
            r#" ESCAPE '\'
            ),
            img_match AS (
                SELECT wti.image_id, MAX(wti.score) AS max_score
                FROM wd_tag_images wti
                JOIN pos_tags pt ON pt.tag_id = wti.wd_tag_id
                GROUP BY wti.image_id
            )
            SELECT i.id, i.name::TEXT AS name, i.width, i.height
            FROM img_match im
            JOIN images i ON i.id = im.image_id"#,
        );
        qb.push(" ORDER BY im.max_score DESC, im.image_id DESC LIMIT ");
        qb.push_bind(limit);
        qb.push(" OFFSET ");
        qb.push_bind(offset);

        let rows = qb.build().fetch_all(&self.pool).await?;
        advanced::map_image_rows(rows)
    }

    pub async fn search_clip_cached_vec(
        &self,
        describe: &str,
        limit: i64,
        offset: i64,
        min_similarity: Option<f32>,
        _safety: Option<&SafetyFilter<'_>>,
    ) -> anyhow::Result<Vec<Image>> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        let min_sim = validate_min_similarity(min_similarity).map_err(|e| anyhow!("{e}"))?;
        let raw = describe.trim();
        if raw.is_empty() {
            bail!("description should not be empty")
        }
        let vec = self.clip_text_vec_cached(raw).await?;
        let hv = advanced::unit_halfvec(&vec, siglip2::EMBED_DIM)?;
        self.query_images_single_vector(
            "clip_embedding",
            hv,
            None,
            &std::collections::HashMap::new(),
            min_sim,
            limit,
            offset,
        )
        .await
    }

    pub async fn search_dinov3_upload_vec(
        &self,
        bytes: Vec<u8>,
        limit: i64,
        offset: i64,
        min_similarity: Option<f32>,
        _safety: Option<&SafetyFilter<'_>>,
    ) -> anyhow::Result<Vec<Image>> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        let min_sim = validate_min_similarity(min_similarity).map_err(|e| anyhow!("{e}"))?;
        if bytes.is_empty() {
            bail!("uploaded image is empty")
        }
        let vec = self.dinov3_upload_vec_cached(bytes).await?;
        let hv = advanced::unit_halfvec(&vec, dinov3::EMBED_DIM)?;
        self.query_images_single_vector(
            "dinov3_embedding",
            hv,
            None,
            &std::collections::HashMap::new(),
            min_sim,
            limit,
            offset,
        )
        .await
    }

    pub async fn search_similar_images(
        &self,
        image_id: i64,
        exclude_post_id: Option<i64>,
        limit: i64,
        offset: i64,
        min_similarity: Option<f32>,
        safety: Option<&SafetyFilter<'_>>,
    ) -> anyhow::Result<Vec<Image>> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        let min_sim = validate_min_similarity(min_similarity).map_err(|e| anyhow!("{e}"))?;
        if image_id <= 0 {
            bail!("Image #{image_id} not found or has no visual embedding")
        }

        // Single REPEATABLE READ READ ONLY transaction: authorize Clear seed, read its
        // `dinov3_embedding`, AND run the similar-images query against the SAME snapshot!
        let mut tx = safety::begin_repeatable_read_tx(&self.pool).await?;
        let id_vecs =
            Self::authorize_and_fetch_dino_seeds_in_tx(&mut tx, &[image_id], safety).await?;
        let seed_vec = advanced::unit_halfvec(&id_vecs[&image_id], dinov3::EMBED_DIM)?;
        let mut qb = advanced::build_similar_images_query(
            seed_vec,
            image_id,
            exclude_post_id,
            min_sim,
            limit,
            offset,
        );
        tx.execute(VECTOR_STATEMENT_TIMEOUT_SQL).await?;
        if exclude_post_id.is_some() {
            tx.execute("SET LOCAL hnsw.max_scan_tuples = 20000").await?;
        }
        let rows = qb.build().fetch_all(&mut *tx).await?;
        tx.commit().await?;
        advanced::map_image_rows(rows)
    }

    /// Single-snapshot similarity search for a seed image ID that authorizes the seed,
    /// reads its embedding, looks up its parent post to exclude same-album duplicates,
    /// and executes the bounded HNSW query inside ONE `REPEATABLE READ READ ONLY` transaction.
    pub async fn search_similar_images_for_seed(
        &self,
        image_id: i64,
        limit: i64,
        offset: i64,
        min_similarity: Option<f32>,
        safety: Option<&SafetyFilter<'_>>,
    ) -> anyhow::Result<Vec<Image>> {
        if limit < 0 || offset < 0 {
            bail!("both limit and offset should >= 0")
        }
        let min_sim = validate_min_similarity(min_similarity).map_err(|e| anyhow!("{e}"))?;
        if image_id <= 0 {
            bail!("Image #{image_id} not found or has no visual embedding")
        }

        let mut tx = safety::begin_repeatable_read_tx(&self.pool).await?;
        let id_vecs =
            Self::authorize_and_fetch_dino_seeds_in_tx(&mut tx, &[image_id], safety).await?;
        let seed_vec = advanced::unit_halfvec(&id_vecs[&image_id], dinov3::EMBED_DIM)?;
        let exclude_post_id: Option<i64> = sqlx::query_scalar(
            "SELECT post_id FROM post_images WHERE image_id = $1 ORDER BY post_id ASC LIMIT 1",
        )
        .bind(image_id)
        .fetch_optional(&mut *tx)
        .await?;
        let mut qb = advanced::build_similar_images_query(
            seed_vec,
            image_id,
            exclude_post_id,
            min_sim,
            limit,
            offset,
        );
        tx.execute(VECTOR_STATEMENT_TIMEOUT_SQL).await?;
        if exclude_post_id.is_some() {
            tx.execute("SET LOCAL hnsw.max_scan_tuples = 20000").await?;
        }
        let rows = qb.build().fetch_all(&mut *tx).await?;
        tx.commit().await?;
        advanced::map_image_rows(rows)
    }

    /// Fetch authors attached to a post (for Lightbox headers) — unprojected internal helper.
    pub async fn post_meta(&self, post_id: i64) -> anyhow::Result<PostMeta> {
        let authors: Vec<Author> = sqlx::query(
            r#"
            SELECT a.id, a.name::TEXT AS name
            FROM authors a
            JOIN author_posts ap ON a.id = ap.author_id
            WHERE ap.post_id = $1
            ORDER BY a.name ASC
            "#,
        )
        .bind(post_id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|r| -> sqlx::Result<Author> {
            Ok(Author {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
            })
        })
        .try_collect()?;

        Ok(PostMeta { authors })
    }

    /// Fetch authors attached to a post inside ONE `REPEATABLE READ` snapshot,
    /// exposing authors strictly when safety is disabled or at least one image/video
    /// on the post evaluates to `MediaOutcome::Clear` (matching `projected_post_album`
    /// and `previews.rs` so blur-only and locked posts never leak authors).
    pub async fn projected_post_meta(
        &self,
        post_id: i64,
        policy: &CompiledPolicy,
        caller: &CallerContext,
    ) -> anyhow::Result<PostMeta> {
        let mut tx = safety::begin_repeatable_read_tx(&self.pool).await?;

        let has_any_clear = if !policy.is_enabled() {
            true
        } else {
            let img_rows = sqlx::query("SELECT image_id FROM post_images WHERE post_id = $1")
                .bind(post_id)
                .fetch_all(&mut *tx)
                .await?;
            let img_ids: Vec<i64> = img_rows
                .into_iter()
                .map(|r| r.try_get("image_id"))
                .try_collect()?;
            let image_outcomes: Vec<MediaOutcome> = if img_ids.is_empty() {
                Vec::new()
            } else {
                let facts = safety::load_image_facts_in_tx(&mut tx, &img_ids, policy).await?;
                let default_missing = ImageFacts::default();
                img_ids
                    .iter()
                    .map(|iid| {
                        policy.evaluate_image(facts.get(iid).unwrap_or(&default_missing), caller)
                    })
                    .collect()
            };

            let video_outcomes: Vec<MediaOutcome> =
                if post_meta_allows_authors(true, &image_outcomes, &[]) {
                    Vec::new()
                } else {
                    let vid_rows =
                        sqlx::query("SELECT video_id FROM post_videos WHERE post_id = $1")
                            .bind(post_id)
                            .fetch_all(&mut *tx)
                            .await?;
                    let vid_ids: Vec<i64> = vid_rows
                        .into_iter()
                        .map(|r| r.try_get("video_id"))
                        .try_collect()?;
                    if vid_ids.is_empty() {
                        Vec::new()
                    } else {
                        let outcomes =
                            safety::evaluate_videos_in_tx(&mut tx, &vid_ids, policy, caller)
                                .await?;
                        vid_ids
                            .iter()
                            .map(|vid| {
                                outcomes
                                    .get(vid)
                                    .cloned()
                                    .unwrap_or_else(|| policy.evaluate_video_posts(&[], 1, caller))
                            })
                            .collect()
                    }
                };

            post_meta_allows_authors(true, &image_outcomes, &video_outcomes)
        };

        let authors: Vec<Author> = if has_any_clear {
            sqlx::query(
                r#"
                SELECT a.id, a.name::TEXT AS name
                FROM authors a
                JOIN author_posts ap ON a.id = ap.author_id
                WHERE ap.post_id = $1
                ORDER BY a.name ASC
                "#,
            )
            .bind(post_id)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .map(|r| -> sqlx::Result<Author> {
                Ok(Author {
                    id: r.try_get("id")?,
                    name: r.try_get("name")?,
                })
            })
            .try_collect()?
        } else {
            Vec::new()
        };

        tx.commit().await?;
        Ok(PostMeta { authors })
    }

    /// Batch-fetch author names for `ids` (`post_id -> sorted author names`).
    /// Callers MUST only expose authors for posts whose Policy v3 projection
    /// permits displayable metadata (`title_displayable == true`).
    pub async fn post_authors_by_ids(
        &self,
        ids: &[i64],
    ) -> anyhow::Result<HashMap<i64, Vec<String>>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = sqlx::query(
            r#"
            SELECT ap.post_id, a.name::TEXT AS name
            FROM author_posts ap
            JOIN authors a ON a.id = ap.author_id
            WHERE ap.post_id = ANY($1::BIGINT[])
            ORDER BY ap.post_id ASC, a.name ASC
            "#,
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        let mut out: HashMap<i64, Vec<String>> = HashMap::new();
        for r in rows {
            let post_id: i64 = r.try_get("post_id")?;
            let name: String = r.try_get("name")?;
            out.entry(post_id).or_default().push(name);
        }
        Ok(out)
    }

    /// Suggest WD tags matching either their English name or any translation/alias,
    /// ranked by exact > prefix > substring match, with aliases attached.
    /// Uses prefix-only matching when `< 3` characters so `pg_trgm` GIN indexes stay active.
    pub async fn suggest_tags(&self, query: &str, limit: i64) -> anyhow::Result<Vec<Tag>> {
        self.suggest_tags_with_safety(query, limit, None).await
    }

    /// Suggest WD tags while omitting tags that appear ONLY on images locked for the caller
    /// when safety rules are active (anti-oracle defense H5).
    pub async fn suggest_tags_with_safety(
        &self,
        query: &str,
        limit: i64,
        safety: Option<&SafetyFilter<'_>>,
    ) -> anyhow::Result<Vec<Tag>> {
        let raw = query.trim();
        if raw.is_empty() {
            return Ok(vec![]);
        }
        let limit = limit.clamp(1, 20);
        let underscored = raw.replace(' ', "_");
        let esc_raw = escape_like(raw);
        let esc_under = escape_like(&underscored);
        let pat_raw = autocomplete_like_pattern(raw, &esc_raw);
        let pat_under = autocomplete_like_pattern(&underscored, &esc_under);
        let prefix_raw = format!("{esc_raw}%");
        let prefix_under = format!("{esc_under}%");

        if !safety.is_some_and(SafetyFilter::is_filtering_active) {
            let rows = sqlx::query(
                r#"
                WITH matched AS (
                    SELECT wt.id, wt.name::TEXT AS name,
                           CASE
                               WHEN lower(wt.name) = lower($1) OR lower(wt.name) = lower($2) THEN 0
                               WHEN wt.name ILIKE $5 ESCAPE '\' OR ($6 <> $5 AND wt.name ILIKE $6 ESCAPE '\') THEN 1
                               ELSE 2
                           END AS rank
                    FROM wd_tags wt
                    WHERE wt.name ILIKE $3 ESCAPE '\'
                       OR ($4 <> $3 AND wt.name ILIKE $4 ESCAPE '\')
                    UNION ALL
                    SELECT wt.id, wt.name::TEXT AS name,
                           CASE
                               WHEN lower(tt.translation) = lower($1) THEN 0
                               WHEN tt.translation ILIKE $5 ESCAPE '\' THEN 1
                               ELSE 2
                           END AS rank
                    FROM wd_tag_translations tt
                    JOIN wd_tags wt ON wt.id = tt.tag_id
                    WHERE tt.translation ILIKE $3 ESCAPE '\'
                ),
                best AS (
                    SELECT id, name, MIN(rank) AS best_rank
                    FROM matched
                    GROUP BY id, name
                    ORDER BY best_rank ASC, length(name) ASC, name ASC
                    LIMIT $7
                )
                SELECT
                    b.id,
                    b.name,
                    COALESCE(
                        array_agg(DISTINCT tt.translation::TEXT ORDER BY tt.translation::TEXT)
                            FILTER (WHERE tt.translation IS NOT NULL),
                        ARRAY[]::TEXT[]
                    ) AS aliases
                FROM best b
                LEFT JOIN wd_tag_translations tt ON tt.tag_id = b.id
                GROUP BY b.id, b.name, b.best_rank
                ORDER BY b.best_rank ASC, length(b.name) ASC, b.name ASC
                "#,
            )
            .bind(raw)
            .bind(&underscored)
            .bind(&pat_raw)
            .bind(&pat_under)
            .bind(&prefix_raw)
            .bind(&prefix_under)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;

            return rows
                .into_iter()
                .map(|r| -> sqlx::Result<Tag> {
                    Ok(Tag {
                        id: r.try_get("id")?,
                        name: r.try_get("name")?,
                        aliases: r.try_get("aliases")?,
                        score: None,
                    })
                })
                .try_collect()
                .map_err(Into::into);
        }

        let sf = safety.expect("checked active above");
        let mut qb = QueryBuilder::<Postgres>::new(
            "WITH matched AS (SELECT wt.id, wt.name::TEXT AS name, CASE WHEN lower(wt.name) = lower(",
        );
        qb.push_bind(raw.to_string());
        qb.push(") OR lower(wt.name) = lower(");
        qb.push_bind(underscored.clone());
        qb.push(") THEN 0 WHEN wt.name ILIKE ");
        qb.push_bind(prefix_raw.clone());
        qb.push(r" ESCAPE '\' OR (");
        qb.push_bind(prefix_under.clone());
        qb.push(" <> ");
        qb.push_bind(prefix_raw.clone());
        qb.push(" AND wt.name ILIKE ");
        qb.push_bind(prefix_under);
        qb.push(r" ESCAPE '\') THEN 1 ELSE 2 END AS rank FROM wd_tags wt WHERE (wt.name ILIKE ");
        qb.push_bind(pat_raw.clone());
        qb.push(r" ESCAPE '\' OR (");
        qb.push_bind(pat_under.clone());
        qb.push(" <> ");
        qb.push_bind(pat_raw.clone());
        qb.push(" AND wt.name ILIKE ");
        qb.push_bind(pat_under);
        qb.push(
            r" ESCAPE '\')) UNION ALL SELECT wt.id, wt.name::TEXT AS name, CASE WHEN lower(tt.translation) = lower(",
        );
        qb.push_bind(raw.to_string());
        qb.push(") THEN 0 WHEN tt.translation ILIKE ");
        qb.push_bind(prefix_raw);
        qb.push(
            r" ESCAPE '\' THEN 1 ELSE 2 END AS rank FROM wd_tag_translations tt JOIN wd_tags wt ON wt.id = tt.tag_id WHERE tt.translation ILIKE ",
        );
        qb.push_bind(pat_raw);
        qb.push(
            r" ESCAPE '\'), dedup AS (SELECT id, name, MIN(rank) AS best_rank FROM matched GROUP BY id, name), visible AS (SELECT d.id, d.name, d.best_rank FROM dedup d WHERE EXISTS (SELECT 1 FROM wd_tag_images wti JOIN images i ON i.id = wti.image_id WHERE wti.wd_tag_id = d.id",
        );
        sf.push_allowed_image_sql(&mut qb, "i");
        qb.push(") ORDER BY d.best_rank ASC, length(d.name) ASC, d.name ASC LIMIT ");
        qb.push_bind(limit);
        qb.push(
            ") SELECT b.id, b.name, COALESCE(array_agg(DISTINCT tt.translation::TEXT ORDER BY tt.translation::TEXT) FILTER (WHERE tt.translation IS NOT NULL), ARRAY[]::TEXT[]) AS aliases FROM visible b LEFT JOIN wd_tag_translations tt ON tt.tag_id = b.id GROUP BY b.id, b.name, b.best_rank ORDER BY b.best_rank ASC, length(b.name) ASC, b.name ASC",
        );

        let rows = qb.build().fetch_all(&self.pool).await?;
        rows.into_iter()
            .map(|r| -> sqlx::Result<Tag> {
                Ok(Tag {
                    id: r.try_get("id")?,
                    name: r.try_get("name")?,
                    aliases: r.try_get("aliases")?,
                    score: None,
                })
            })
            .try_collect()
            .map_err(Into::into)
    }

    /// Suggest authors matching `query`, ranked by exact > prefix > substring.
    /// Uses prefix-only matching when `< 3` characters so `pg_trgm` GIN indexes stay active.
    pub async fn suggest_authors(&self, query: &str, limit: i64) -> anyhow::Result<Vec<Author>> {
        self.suggest_authors_with_safety(query, limit, None).await
    }

    /// Safety-aware author autocomplete: when `safety` filtering is active, only
    /// suggests authors that have at least one caller-allowed Clear image.
    pub async fn suggest_authors_with_safety(
        &self,
        query: &str,
        limit: i64,
        safety: Option<&SafetyFilter<'_>>,
    ) -> anyhow::Result<Vec<Author>> {
        let raw = query.trim();
        if raw.is_empty() {
            return Ok(vec![]);
        }
        let limit = limit.clamp(1, 20);
        let esc = escape_like(raw);
        let pat = autocomplete_like_pattern(raw, &esc);
        let prefix = format!("{esc}%");

        let mut qb = QueryBuilder::<Postgres>::new(
            r#"SELECT a.id, a.name::TEXT AS name FROM authors a WHERE a.name ILIKE "#,
        );
        qb.push_bind(pat);
        qb.push(r#" ESCAPE '\'"#);

        if let Some(sf) = safety.filter(|s| s.is_filtering_active()) {
            qb.push(
                " AND EXISTS (SELECT 1 FROM author_posts ap \
                 JOIN post_images pi ON pi.post_id = ap.post_id \
                 JOIN images i ON i.id = pi.image_id \
                 WHERE ap.author_id = a.id",
            );
            sf.push_allowed_image_sql(&mut qb, "i");
            qb.push(")");
        }

        qb.push(" ORDER BY CASE WHEN lower(a.name) = lower(");
        qb.push_bind(raw.to_string());
        qb.push(") THEN 0 WHEN a.name ILIKE ");
        qb.push_bind(prefix);
        qb.push(r#" ESCAPE '\' THEN 1 ELSE 2 END ASC, length(a.name) ASC, a.name ASC LIMIT "#);
        qb.push_bind(limit);

        let rows = qb.build().fetch_all(&self.pool).await?;

        rows.into_iter()
            .map(|r| -> sqlx::Result<Author> {
                Ok(Author {
                    id: r.try_get("id")?,
                    name: r.try_get("name")?,
                })
            })
            .try_collect()
            .map_err(Into::into)
    }

    /// Suggest post titles matching `query`, ranked by exact > prefix > newest.
    /// Uses prefix-only matching when `< 3` characters so `pg_trgm` GIN indexes stay active.
    pub async fn suggest_titles(&self, query: &str, limit: i64) -> anyhow::Result<Vec<Post>> {
        self.suggest_titles_with_safety(query, limit, None).await
    }

    /// Safety-aware post title autocomplete: when `safety` filtering is active, only
    /// suggests posts that contain at least one caller-allowed Clear image.
    pub async fn suggest_titles_with_safety(
        &self,
        query: &str,
        limit: i64,
        safety: Option<&SafetyFilter<'_>>,
    ) -> anyhow::Result<Vec<Post>> {
        let raw = query.trim();
        if raw.is_empty() {
            return Ok(vec![]);
        }
        let limit = limit.clamp(1, 15);
        let esc = escape_like(raw);
        let pat = autocomplete_like_pattern(raw, &esc);
        let prefix = format!("{esc}%");

        let mut qb = QueryBuilder::<Postgres>::new(
            r#"SELECT p.id, p.title::TEXT AS title FROM posts p WHERE p.title ILIKE "#,
        );
        qb.push_bind(pat);
        qb.push(r#" ESCAPE '\'"#);

        if let Some(sf) = safety.filter(|s| s.is_filtering_active()) {
            qb.push(
                " AND EXISTS (SELECT 1 FROM post_images pi \
                 JOIN images i ON i.id = pi.image_id \
                 WHERE pi.post_id = p.id",
            );
            sf.push_allowed_image_sql(&mut qb, "i");
            qb.push(")");
        }

        qb.push(" ORDER BY CASE WHEN lower(p.title) = lower(");
        qb.push_bind(raw.to_string());
        qb.push(") THEN 0 WHEN p.title ILIKE ");
        qb.push_bind(prefix);
        qb.push(r#" ESCAPE '\' THEN 1 ELSE 2 END ASC, p.id DESC LIMIT "#);
        qb.push_bind(limit);

        let rows = qb.build().fetch_all(&self.pool).await?;

        rows.into_iter()
            .map(|r| -> sqlx::Result<Post> {
                Ok(Post {
                    id: r.try_get("id")?,
                    title: r.try_get("title")?,
                })
            })
            .try_collect()
            .map_err(Into::into)
    }

    pub async fn list_post_videos(&self, post_id: i64) -> anyhow::Result<Vec<Video>> {
        let mut videos = sqlx::query_as!(
            Video,
            r#"
            SELECT id, name, width, height, duration
            FROM videos v
            JOIN post_videos pv ON v.id=pv.video_id
            WHERE pv.post_id=$1
            "#,
            post_id
        )
        .fetch_all(&self.pool)
        .await?;
        videos.sort_by_key(|v| v.id);
        Ok(videos)
    }

    pub async fn video_details(&self, id: i64) -> anyhow::Result<VideoDetails> {
        let video = sqlx::query_as!(
            Video,
            r#"
            SELECT id, name, width, height, duration
            FROM videos
            WHERE id=$1
            LIMIT 1
            "#,
            id
        )
        .fetch_one(&self.pool)
        .await?;

        let post = sqlx::query_as!(
            Post,
            r#"
            SELECT p.id, p.title
            FROM posts p
            JOIN post_videos pv ON p.id=pv.post_id
            WHERE pv.video_id=$1
            LIMIT 1
            "#,
            id
        )
        .fetch_optional(&self.pool)
        .await?;

        let authors = match post.as_ref() {
            Some(post) => {
                sqlx::query_as!(
                    Author,
                    r#"
                    SELECT id, name
                    FROM authors a
                    JOIN author_posts ap ON a.id=ap.author_id
                    WHERE ap.post_id=$1
                    "#,
                    &post.id
                )
                .fetch_all(&self.pool)
                .await?
            }
            None => vec![],
        };

        Ok(VideoDetails {
            video,
            post,
            authors,
            tags: vec![], // TODO: tag video
        })
    }

    /// Count distinct posts that have at least one image (for XML sitemap sizing).
    pub async fn sitemap_post_count(&self) -> anyhow::Result<i64> {
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(DISTINCT post_id)::BIGINT FROM post_images")
                .fetch_one(&self.pool)
                .await?;
        Ok(count)
    }

    /// Count distinct posts eligible for anonymous sitemap indexing:
    /// - When safety is disabled: all posts with at least one image.
    /// - When `noindex_restricted` is ON: strictly public-safe `Clear` covers only.
    /// - When `noindex_restricted` is OFF: SFW `Clear` + bypassable restricted covers
    ///   (e.g. NSFW / Sensitive), while ALWAYS excluding non-bypassable hard-blocked
    ///   covers (e.g. Extreme / Gore & Illegal) and unclassified/pending covers.
    pub async fn sitemap_post_count_with_policy(
        &self,
        policy: &CompiledPolicy,
    ) -> anyhow::Result<i64> {
        let cache_key = if policy.is_enabled() {
            policy.digest.clone()
        } else {
            "disabled".to_string()
        };
        let pool = self.pool.clone();
        let policy = policy.clone();
        self.sitemap_count_cache
            .try_get_with(cache_key, async move {
                if !policy.is_enabled() {
                    let count: i64 = sqlx::query_scalar(
                        r#"
                        SELECT COUNT(*)::BIGINT
                        FROM posts p
                        WHERE EXISTS (SELECT 1 FROM post_images pi WHERE pi.post_id = p.id)
                        "#,
                    )
                    .fetch_one(&pool)
                    .await?;
                    return Ok::<i64, anyhow::Error>(count);
                }
                let mut tx = safety::begin_repeatable_read_tx(&pool).await?;
                tx.execute(SITEMAP_STATEMENT_TIMEOUT_SQL).await?;
                let mut qb = policy.build_sitemap_count_query();
                let row = qb.build().fetch_one(&mut *tx).await?;
                tx.commit().await?;
                let count: i64 = row.try_get(0)?;
                Ok(count)
            })
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Return a page of canonical post cover image IDs + UTC `YYYY-MM-DD` dates
    /// ordered newest-first for XML sitemap generation.
    pub async fn sitemap_post_entries(
        &self,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<SitemapPostEntry>> {
        if limit <= 0 || offset < 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            r#"
            SELECT
                (SELECT pi.image_id
                 FROM post_images pi
                 WHERE pi.post_id = p.id
                 ORDER BY pi.image_id ASC
                 LIMIT 1) AS cover_id,
                to_char(p.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS lastmod
            FROM posts p
            WHERE EXISTS (SELECT 1 FROM post_images pi WHERE pi.post_id = p.id)
            ORDER BY p.id DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(cover_image_id) = row.try_get::<Option<i64>, _>("cover_id")? {
                let lastmod: Option<String> = row.try_get("lastmod")?;
                out.push(SitemapPostEntry {
                    cover_image_id,
                    lastmod,
                });
            }
        }
        Ok(out)
    }

    /// Return a page of canonical post cover image IDs strictly under the anonymous SEO view:
    /// - Always omits non-bypassable hard-blocked covers (e.g. Extreme / Gore & Illegal)
    ///   and pending unclassified covers whenever safety is enabled.
    /// - Also omits bypassable restricted covers (e.g. NSFW / Sensitive) when
    ///   `policy.legal.noindex_restricted` is enabled.
    pub async fn sitemap_post_entries_with_policy(
        &self,
        policy: &CompiledPolicy,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<SitemapPostEntry>> {
        if limit <= 0 || offset < 0 {
            return Ok(Vec::new());
        }
        let cache_key = (
            if policy.is_enabled() {
                policy.digest.clone()
            } else {
                "disabled".to_string()
            },
            limit,
            offset,
        );
        let pool = self.pool.clone();
        let policy = policy.clone();
        self.sitemap_entries_cache
            .try_get_with(cache_key, async move {
                if !policy.is_enabled() {
                    let rows = sqlx::query(
                        r#"
                        SELECT
                            (SELECT pi.image_id
                             FROM post_images pi
                             WHERE pi.post_id = p.id
                             ORDER BY pi.image_id ASC
                             LIMIT 1) AS cover_id,
                            to_char(p.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS lastmod
                        FROM posts p
                        WHERE EXISTS (SELECT 1 FROM post_images pi WHERE pi.post_id = p.id)
                        ORDER BY p.id DESC
                        LIMIT $1 OFFSET $2
                        "#,
                    )
                    .bind(limit)
                    .bind(offset)
                    .fetch_all(&pool)
                    .await?;
                    let mut out = Vec::with_capacity(rows.len());
                    for row in rows {
                        if let Some(cover_image_id) = row.try_get::<Option<i64>, _>("cover_id")? {
                            let lastmod: Option<String> = row.try_get("lastmod")?;
                            out.push(SitemapPostEntry {
                                cover_image_id,
                                lastmod,
                            });
                        }
                    }
                    return Ok::<Vec<SitemapPostEntry>, anyhow::Error>(out);
                }

                let mut tx = safety::begin_repeatable_read_tx(&pool).await?;
                tx.execute(SITEMAP_STATEMENT_TIMEOUT_SQL).await?;
                let mut qb = policy.build_sitemap_entries_query(limit, offset);
                let rows = qb.build().fetch_all(&mut *tx).await?;
                tx.commit().await?;
                let mut out = Vec::with_capacity(rows.len());
                for row in rows {
                    let cover_image_id: i64 = row.try_get("cover_id")?;
                    let lastmod: Option<String> = row.try_get("lastmod")?;
                    out.push(SitemapPostEntry {
                        cover_image_id,
                        lastmod,
                    });
                }
                Ok(out)
            })
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Return all non-empty 1-based `posts.id` bucket numbers (size `bucket_size`) in
    /// descending order (newest posts first) using a recursive index-only jump-scan on
    /// `posts_pkey` (`O(num_buckets)` single-row seeks, zero scan of `post_images`/`images`/`wd_tag_images`).
    ///
    /// Bucket `b` covers inclusive `posts.id` range `[(b - 1) * bucket_size + 1, b * bucket_size]`,
    /// keeping historical sitemap pages (`/sitemap/1.xml .. /sitemap/{N-1}.xml`) stable as new
    /// posts are appended while eliminating full-catalog count scans on `GET /sitemap.xml`.
    pub async fn sitemap_buckets(&self, bucket_size: i64) -> anyhow::Result<Vec<u32>> {
        ensure!(bucket_size > 0, "bucket_size must be positive");
        let pool = self.pool.clone();
        self.sitemap_buckets_cache
            .try_get_with(bucket_size, async move {
                let rows = sqlx::query(
                    r#"
                    WITH RECURSIVE buckets(bucket) AS (
                        SELECT ((p.id - 1) / $1::BIGINT) + 1
                        FROM (
                            SELECT id
                            FROM posts
                            WHERE id >= 1
                            ORDER BY id ASC
                            LIMIT 1
                        ) p
                        UNION ALL
                        SELECT ((next_p.id - 1) / $1::BIGINT) + 1
                        FROM buckets b
                        CROSS JOIN LATERAL (
                            SELECT id
                            FROM posts
                            WHERE b.bucket < (9223372036854775807::BIGINT / $1::BIGINT)
                              AND id > b.bucket * $1::BIGINT
                            ORDER BY id ASC
                            LIMIT 1
                        ) next_p
                    )
                    SELECT bucket
                    FROM buckets
                    ORDER BY bucket DESC
                    "#,
                )
                .bind(bucket_size)
                .fetch_all(&pool)
                .await?;

                let mut out = Vec::with_capacity(rows.len());
                for row in rows {
                    let b: i64 = row.try_get("bucket")?;
                    if let Ok(b_u32) = u32::try_from(b)
                        && b_u32 >= 1
                    {
                        out.push(b_u32);
                    }
                }
                Ok::<Vec<u32>, anyhow::Error>(out)
            })
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Return anonymous SEO sitemap entries for 1-based `posts.id` bucket `bucket`
    /// (`[(bucket - 1) * bucket_size + 1, bucket * bucket_size]`) without `OFFSET` scans
    /// or full-catalog `wd_tag_images` materialization.
    ///
    /// Returns `Ok(None)` when `bucket > 1` contains zero posts in `posts` (so callers can
    /// return `404 Not Found` for nonexistent pages), and `Ok(Some(entries))` otherwise
    /// (including `Some(vec![])` when a real bucket has all posts filtered out by safety rules).
    pub async fn sitemap_post_entries_for_bucket_with_policy(
        &self,
        policy: &CompiledPolicy,
        bucket: u32,
        bucket_size: i64,
    ) -> anyhow::Result<Option<Vec<SitemapPostEntry>>> {
        if bucket == 0 || bucket_size <= 0 {
            return Ok(None);
        }
        let Some(min_id) = i64::from(bucket - 1)
            .checked_mul(bucket_size)
            .and_then(|v| v.checked_add(1))
        else {
            return Ok(None);
        };
        let Some(max_id) = i64::from(bucket).checked_mul(bucket_size) else {
            return Ok(None);
        };
        let cache_key = (
            if policy.is_enabled() {
                policy.digest.clone()
            } else {
                "disabled".to_string()
            },
            bucket,
            bucket_size,
        );
        let pool = self.pool.clone();
        let policy = policy.clone();
        self.sitemap_bucket_entries_cache
            .try_get_with(cache_key, async move {
                let mut tx = safety::begin_repeatable_read_tx(&pool).await?;
                tx.execute(SITEMAP_STATEMENT_TIMEOUT_SQL).await?;
                let rows = if !policy.is_enabled() {
                    sqlx::query(
                        r#"
                        SELECT
                            c.image_id AS cover_id,
                            to_char(p.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS lastmod
                        FROM posts p
                        CROSS JOIN LATERAL (
                            SELECT pi.image_id
                            FROM post_images pi
                            WHERE pi.post_id = p.id
                            ORDER BY pi.image_id ASC
                            LIMIT 1
                        ) c
                        WHERE p.id >= $1 AND p.id <= $2
                        ORDER BY p.id DESC
                        "#,
                    )
                    .bind(min_id)
                    .bind(max_id)
                    .fetch_all(&mut *tx)
                    .await?
                } else {
                    let mut qb = policy.build_sitemap_entries_in_range_query(min_id, max_id);
                    qb.build().fetch_all(&mut *tx).await?
                };

                let mut out = Vec::with_capacity(rows.len());
                for row in rows {
                    let cover_image_id: i64 = row.try_get("cover_id")?;
                    let lastmod: Option<String> = row.try_get("lastmod")?;
                    out.push(SitemapPostEntry {
                        cover_image_id,
                        lastmod,
                    });
                }

                if out.is_empty() && bucket > 1 {
                    let has_any_post: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM posts WHERE id >= $1 AND id <= $2)",
                    )
                    .bind(min_id)
                    .bind(max_id)
                    .fetch_one(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    if !has_any_post {
                        return Ok::<Option<Vec<SitemapPostEntry>>, anyhow::Error>(None);
                    }
                    return Ok(Some(out));
                }

                tx.commit().await?;
                Ok(Some(out))
            })
            .await
            .map_err(|e| anyhow!("{e}"))
    }
}

fn project_image_details(
    details: ImageDetails,
    facts: &HashMap<i64, ImageFacts>,
    policy: &CompiledPolicy,
    caller: &CallerContext,
    signer: &MediaSigner,
) -> anyhow::Result<ProjectedImageDetails> {
    let facts = facts
        .get(&details.image.id)
        .ok_or(sqlx::Error::RowNotFound)?;
    if let Some(post) = &details.post {
        ensure!(
            facts
                .parent_posts
                .iter()
                .any(|parent| parent.post_id == post.id),
            "image details parent is absent from its safety facts"
        );
    }
    let outcome = policy.evaluate_image(facts, caller);
    let show_post = outcome.is_user_bypassable_or_clear();
    let public_safe = outcome.is_public_safe_clear();
    let image = policy.project_image(&details.image, outcome, caller, signer);
    let clear = image.is_clear();
    let og_image_allowed = clear && public_safe;
    Ok(ProjectedImageDetails {
        image,
        post: if show_post { details.post } else { None },
        authors: if show_post {
            details.authors
        } else {
            Vec::new()
        },
        tags: if clear { details.tags } else { Vec::new() },
        og_image_allowed,
        noindex: !show_post || (!og_image_allowed && policy.policy.legal.noindex_restricted),
    })
}

/// Pure gate matching `projected_post_album` / `previews.rs`: post authors are exposed
/// strictly when safety is disabled or at least one image or video evaluates `MediaOutcome::Clear`
/// (blur-only, locked/placeholder, hard-blocked, and pending posts MUST return empty authors).
pub fn post_meta_allows_authors(
    policy_enabled: bool,
    image_outcomes: &[MediaOutcome],
    video_outcomes: &[MediaOutcome],
) -> bool {
    !policy_enabled
        || image_outcomes.iter().any(MediaOutcome::is_clear)
        || video_outcomes.iter().any(MediaOutcome::is_clear)
}

async fn fetch_posts_by_ordered_ids<'e, E>(
    executor: E,
    ids: &[i64],
) -> sqlx::Result<Vec<sqlx::postgres::PgRow>>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    sqlx::query(
        r#"
        SELECT p.id, p.title::TEXT AS title
        FROM UNNEST($1::BIGINT[]) WITH ORDINALITY AS c(id, ord)
        JOIN posts p ON p.id = c.id
        ORDER BY c.ord
        "#,
    )
    .bind(ids)
    .fetch_all(executor)
    .await
}

async fn fetch_images_by_ordered_ids<'e, E>(
    executor: E,
    ids: &[i64],
) -> sqlx::Result<Vec<sqlx::postgres::PgRow>>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    sqlx::query(
        r#"
        SELECT i.id, i.name::TEXT AS name, i.width, i.height
        FROM UNNEST($1::BIGINT[]) WITH ORDINALITY AS c(id, ord)
        JOIN images i ON i.id = c.id
        ORDER BY c.ord
        "#,
    )
    .bind(ids)
    .fetch_all(executor)
    .await
}

#[cfg(test)]
mod tests {
    use super::{
        CallerContext, CompiledPolicy, Engine, ImageFacts, ImageParentPostFacts, LazySlot,
        MediaSigner, autocomplete_like_pattern, escape_like, mean_embedding,
        post_meta_allows_authors, project_image_details, sha256_bytes_batch_key,
    };
    use crate::safety::MediaOutcome;
    use futures::TryStreamExt as _;
    use pgvector::HalfVector;
    use search_types::{Author, Image, ImageDetails, PlaceholderPreset, Post, ProjectedImage, Tag};
    use std::{
        collections::HashMap,
        io::Cursor,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    #[test]
    fn embedding_mean_requires_nonempty_complete_rows() {
        assert!(mean_embedding::<16>(Vec::new()).is_err());
        for width in [15, 17] {
            assert!(mean_embedding::<16>(vec![vec![1.0; 16], vec![2.0; width]]).is_err());
        }
        let mean = mean_embedding::<16>(vec![vec![1.0; 16], vec![2.0; 16]]).unwrap();
        assert_eq!(mean, pgvector::HalfVector::from_f32_slice(&[1.5; 16]));
    }

    #[test]
    fn image_details_authorize_parent_metadata_and_tags_from_the_same_snapshot() {
        use site_access::{ContentPolicy, PolicyAction, PolicyBypass, PublicSitePolicy};

        let mut config = PublicSitePolicy {
            revision: 1,
            safety_enabled: true,
            policies: vec![ContentPolicy {
                id: "private_parent".into(),
                name: "Private parent".into(),
                match_expr: "author:private_artist".into(),
                action: PolicyAction::Block,
                bypass: PolicyBypass::default(),
                enabled: true,
                priority: 1,
                grant_generation: 1,
                preset: PlaceholderPreset::Custom,
                except_expr: None,
                default_tag_min: 0.45,
            }],
            ..PublicSitePolicy::default()
        };
        config.refresh_policy_digest();
        let policy = CompiledPolicy::compile(config).unwrap();
        let details = ImageDetails {
            image: Image {
                id: 9,
                name: "photo".into(),
                ..Default::default()
            },
            post: Some(Post {
                id: 7,
                title: "Parent title".into(),
            }),
            authors: vec![Author {
                id: 3,
                name: "private_artist".into(),
            }],
            tags: vec![Tag {
                name: "old tag".into(),
                ..Default::default()
            }],
        };
        let parent = ImageParentPostFacts {
            post_id: 7,
            authors: ["private_artist".into()].into(),
            ..Default::default()
        };
        let mut facts = ImageFacts {
            image_id: 9,
            parent_posts: vec![parent],
            ..ImageFacts::completed_with_floor(Some(0.05), HashMap::new())
        };
        let project = |details, facts: &ImageFacts| {
            project_image_details(
                details,
                &HashMap::from([(facts.image_id, facts.clone())]),
                &policy,
                &CallerContext::anonymous(),
                &MediaSigner::Standalone,
            )
        };

        let blocked = project(details.clone(), &facts).unwrap();
        assert!(matches!(blocked.image, ProjectedImage::Placeholder { .. }));
        assert!(blocked.post.is_none() && blocked.authors.is_empty() && blocked.tags.is_empty());
        assert!(blocked.noindex && !blocked.og_image_allowed);

        let mut allowed_details = details.clone();
        allowed_details.authors[0].name = "public_artist".into();
        facts.parent_posts[0].authors = ["public_artist".into()].into();
        let allowed = project(allowed_details.clone(), &facts).unwrap();
        assert!(allowed.image.is_clear());
        assert_eq!(allowed.post, allowed_details.post);
        assert_eq!(allowed.authors, allowed_details.authors);
        assert_eq!(allowed.tags, allowed_details.tags);

        facts.parent_posts.clear();
        assert!(project(details.clone(), &facts).is_err());
        let new_tag = Tag {
            name: "current tag".into(),
            ..Default::default()
        };
        let detached = ImageDetails {
            image: details.image,
            tags: vec![new_tag.clone()],
            ..Default::default()
        };
        let clear = project(detached, &facts).unwrap();
        assert!(clear.image.is_clear());
        assert!(clear.post.is_none() && clear.authors.is_empty());
        assert_eq!(clear.tags, vec![new_tag]);
        assert!(!clear.noindex && clear.og_image_allowed);
    }

    #[test]
    fn escapes_like_wildcards() {
        assert_eq!(escape_like("blue_sky"), r"blue\_sky");
        assert_eq!(escape_like("100%_raw\\x"), r"100\%\_raw\\x");
        assert_eq!(escape_like("黄玫瑰"), "黄玫瑰");
    }

    #[test]
    fn autocomplete_uses_prefix_under_three_chars() {
        assert_eq!(autocomplete_like_pattern("花", "花"), "花%");
        assert_eq!(autocomplete_like_pattern("ab", "ab"), "ab%");
        assert_eq!(autocomplete_like_pattern("sky", "sky"), "%sky%");
        assert_eq!(autocomplete_like_pattern("黄玫瑰", "黄玫瑰"), "%黄玫瑰%");
    }

    #[test]
    fn post_meta_authors_require_clear_media_when_policy_enabled() {
        let clear = MediaOutcome::Clear {
            matched_blocks: Vec::new(),
            matched_blurs: Vec::new(),
            facts_rev: 1,
            canonical_name: None,
        };
        let blurred = MediaOutcome::Blurred {
            policy_id: "ecchi".into(),
            matched_policy_ids: vec!["ecchi".into()],
            label: "Sensitive".into(),
            preset: PlaceholderPreset::Sensitive,
            can_click_reveal: true,
            matched_blocks: Vec::new(),
            matched_blurs: Vec::new(),
            facts_rev: 1,
            canonical_name: None,
        };
        let placeholder = MediaOutcome::Placeholder {
            mask: search_types::MaskMetadata {
                policy_id: "r18".into(),
                matched_policy_ids: vec!["r18".into()],
                label: "R-18".into(),
                preset: PlaceholderPreset::R18,
                requires_login: true,
                requires_age: true,
                requires_terms: true,
            },
            facts_rev: 1,
        };

        // Safety disabled always allows authors.
        assert!(post_meta_allows_authors(false, &[], &[]));
        assert!(post_meta_allows_authors(false, &[blurred.clone()], &[]));

        // Blur-only, locked/placeholder, or empty posts MUST withhold authors when enabled.
        assert!(!post_meta_allows_authors(true, &[], &[]));
        assert!(!post_meta_allows_authors(true, &[blurred.clone()], &[]));
        assert!(!post_meta_allows_authors(true, &[], &[blurred.clone()]));
        assert!(!post_meta_allows_authors(true, &[placeholder], &[blurred.clone()]));

        // Any Clear image or Clear video allows authors.
        assert!(post_meta_allows_authors(true, &[blurred.clone(), clear.clone()], &[]));
        assert!(post_meta_allows_authors(true, &[blurred], &[clear]));
    }

    #[tokio::test]
    async fn streaming_methods_propagate_db_errors_instead_of_dropping_them() {
        let engine = Engine::connect_lazy_without_models("postgres://user:pass@127.0.0.1:1/db")
            .expect("create lazy engine");
        let vec = HalfVector::from_f32_slice(&[1.0, 0.0, 0.0, 0.0]);

        assert!(
            engine
                .newest_posts(10, 0)
                .await
                .expect("stream constructed")
                .try_collect::<Vec<_>>()
                .await
                .is_err(),
            "newest_posts must propagate SQL/connection errors"
        );
        assert!(
            engine
                .search_posts_by_title("sky", 10, 0)
                .await
                .expect("stream constructed")
                .try_collect::<Vec<_>>()
                .await
                .is_err(),
            "search_posts_by_title must propagate errors"
        );
        assert!(
            engine
                .search_posts_by_author("alice", 10, 0)
                .await
                .expect("stream constructed")
                .try_collect::<Vec<_>>()
                .await
                .is_err(),
            "search_posts_by_author must propagate errors"
        );
        assert!(
            engine
                .search_posts_by_tag("cat", 10, 0)
                .await
                .expect("stream constructed")
                .try_collect::<Vec<_>>()
                .await
                .is_err(),
            "search_posts_by_tag must propagate errors"
        );
        assert!(
            engine
                .search_images_by_tag("cat", 10, 0)
                .await
                .expect("stream constructed")
                .try_collect::<Vec<_>>()
                .await
                .is_err(),
            "search_images_by_tag must propagate errors"
        );
        assert!(
            engine
                .search_clip_inner(&vec, 10, 0)
                .await
                .expect("stream constructed")
                .try_collect::<Vec<_>>()
                .await
                .is_err(),
            "search_clip_inner must propagate errors"
        );
        assert!(
            engine
                .search_dinov3_inner(&vec, 10, 0)
                .await
                .expect("stream constructed")
                .try_collect::<Vec<_>>()
                .await
                .is_err(),
            "search_dinov3_inner must propagate errors"
        );
        assert!(
            engine
                .search_dinov3_by_id([1, 2], 10, 0)
                .await
                .expect("stream constructed")
                .try_collect::<Vec<_>>()
                .await
                .is_err(),
            "search_dinov3_by_id must propagate errors"
        );
        assert!(
            engine.random_posts(7, 10, 0).await.is_err(),
            "random_posts must propagate errors"
        );
        assert!(
            engine.random_images(7, 10, 0).await.is_err(),
            "random_images must propagate errors"
        );
    }

    #[tokio::test]
    async fn lazy_slot_drops_loader_and_cancels_reaper_when_last_clone_drops() {
        struct DropCounter(Arc<AtomicUsize>);
        impl Drop for DropCounter {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let loader_drops = Arc::new(AtomicUsize::new(0));
        let session_drops = Arc::new(AtomicUsize::new(0));

        let loader_guard = DropCounter(Arc::clone(&loader_drops));
        let session_drops_for_loader = Arc::clone(&session_drops);
        let slot = LazySlot::new(
            "test_drop",
            move || {
                let _ = &loader_guard;
                Ok(DropCounter(Arc::clone(&session_drops_for_loader)))
            },
            Some(Duration::from_secs(60)),
        );

        let reaper_handle = slot.reaper_abort_handle().expect("reaper spawned");
        let s = slot.session().await.expect("load session");
        drop(s);

        let slot_clone = slot.clone();
        drop(slot_clone);
        tokio::task::yield_now().await;
        assert_eq!(loader_drops.load(Ordering::SeqCst), 0);
        assert_eq!(session_drops.load(Ordering::SeqCst), 0);
        assert!(
            !reaper_handle.is_finished(),
            "dropping one clone must not stop reaper while another clone exists"
        );

        drop(slot);
        for _ in 0..50 {
            if reaper_handle.is_finished()
                && loader_drops.load(Ordering::SeqCst) == 1
                && session_drops.load(Ordering::SeqCst) == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            reaper_handle.is_finished(),
            "reaper task must terminate when last LazySlot drops"
        );
        assert_eq!(
            loader_drops.load(Ordering::SeqCst),
            1,
            "loader closure must be dropped instead of leaked"
        );
        assert_eq!(
            session_drops.load(Ordering::SeqCst),
            1,
            "cached session must be dropped when last LazySlot drops"
        );
    }

    #[tokio::test]
    async fn lazy_slot_skips_eviction_while_borrowed_then_evicts_when_idle() {
        struct DropCounter(Arc<AtomicUsize>);
        impl Drop for DropCounter {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let loads = Arc::new(AtomicUsize::new(0));
        let session_drops = Arc::new(AtomicUsize::new(0));
        let loads_c = Arc::clone(&loads);
        let drops_c = Arc::clone(&session_drops);

        let slot = LazySlot::new(
            "test_borrow",
            move || {
                loads_c.fetch_add(1, Ordering::SeqCst);
                Ok(DropCounter(Arc::clone(&drops_c)))
            },
            Some(Duration::from_millis(25)),
        );

        let borrowed = slot.session().await.expect("initial load");
        assert_eq!(loads.load(Ordering::SeqCst), 1);

        // Hold active borrow well past idle_timeout: reaper must NOT evict it.
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert_eq!(
            session_drops.load(Ordering::SeqCst),
            0,
            "reaper must not evict session while caller holds Arc"
        );
        let second = slot.session().await.expect("reuse active session");
        assert!(Arc::ptr_eq(&borrowed, &second));
        assert_eq!(loads.load(Ordering::SeqCst), 1);

        // Release all caller borrows: reaper must now evict once idle.
        drop(second);
        drop(borrowed);
        for _ in 0..80 {
            if session_drops.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            session_drops.load(Ordering::SeqCst),
            1,
            "reaper must evict session once unborrowed and idle"
        );

        let reloaded = slot.session().await.expect("reload after idle eviction");
        assert_eq!(loads.load(Ordering::SeqCst), 2);
        drop(reloaded);
    }

    #[tokio::test]
    async fn embedding_caches_are_isolated_per_engine_instance() {
        let engine_a = Engine::connect_lazy_without_models("postgres://user:pass@127.0.0.1:1/db")
            .expect("engine a");
        let engine_b = Engine::connect_lazy_without_models("postgres://user:pass@127.0.0.1:1/db")
            .expect("engine b");
        let engine_c = Engine::connect_lazy_without_models("postgres://user:pass@127.0.0.1:1/db")
            .expect("engine c");

        // 1. clip_text_cache (advanced.rs)
        engine_a
            .clip_text_cache
            .insert("sunset".to_string(), Arc::new(vec![1.0, 0.0]))
            .await;
        engine_b
            .clip_text_cache
            .insert("sunset".to_string(), Arc::new(vec![0.0, 1.0]))
            .await;
        assert_eq!(
            *engine_a.clip_text_vec_cached("sunset").await.unwrap(),
            vec![1.0, 0.0]
        );
        assert_eq!(
            *engine_b.clip_text_vec_cached("sunset").await.unwrap(),
            vec![0.0, 1.0]
        );
        assert!(
            engine_c.clip_text_vec_cached("sunset").await.is_err(),
            "fresh engine must not read another engine's clip_text_cache"
        );

        // 2. dinov3_upload_cache (advanced.rs)
        let img_bytes = b"identical-image-payload".to_vec();
        let img_key = site_access::sha256_hex(&img_bytes);
        engine_a
            .dinov3_upload_cache
            .insert(img_key.clone(), Arc::new(vec![2.0, 0.0]))
            .await;
        engine_b
            .dinov3_upload_cache
            .insert(img_key, Arc::new(vec![0.0, 3.0]))
            .await;
        assert_eq!(
            *engine_a
                .dinov3_upload_vec_cached(img_bytes.clone())
                .await
                .unwrap(),
            vec![2.0, 0.0]
        );
        assert_eq!(
            *engine_b
                .dinov3_upload_vec_cached(img_bytes.clone())
                .await
                .unwrap(),
            vec![0.0, 3.0]
        );
        assert!(
            engine_c.dinov3_upload_vec_cached(img_bytes.clone()).await.is_err(),
            "fresh engine must not read another engine's dinov3_upload_cache"
        );

        // 3. clip_search_cache (search_clip_cached)
        let hv = Arc::new(HalfVector::from_f32_slice(&[1.0, 0.0, 0.0, 0.0]));
        engine_a
            .clip_search_cache
            .insert(vec!["sunset".to_string()], Arc::clone(&hv))
            .await;
        assert!(
            engine_a.search_clip_cached(["sunset"], 5, 0).await.is_ok(),
            "engine_a should hit its own clip_search_cache without needing a tokenizer"
        );
        assert!(
            engine_c.search_clip_cached(["sunset"], 5, 0).await.is_err(),
            "engine_c must not inherit engine_a's clip_search_cache"
        );

        // 4. dinov3_search_cache (search_dinov3_cached)
        let batch_key = sha256_bytes_batch_key(std::slice::from_ref(&img_bytes));
        engine_a
            .dinov3_search_cache
            .insert(batch_key, hv)
            .await;
        assert!(
            engine_a
                .search_dinov3_cached([Cursor::new(img_bytes.clone())], 5, 0)
                .await
                .is_ok(),
            "engine_a should hit its own dinov3_search_cache without needing dinov3_session"
        );
        assert!(
            engine_c
                .search_dinov3_cached([Cursor::new(img_bytes)], 5, 0)
                .await
                .is_err(),
            "engine_c must not inherit engine_a's dinov3_search_cache"
        );
    }

    #[test]
    fn sha256_bytes_batch_key_avoids_boundary_and_order_collisions() {
        let k_ab_c = sha256_bytes_batch_key(&[b"ab".to_vec(), b"c".to_vec()]);
        let k_a_bc = sha256_bytes_batch_key(&[b"a".to_vec(), b"bc".to_vec()]);
        let k_abc = sha256_bytes_batch_key(&[b"abc".to_vec()]);
        let k_c_ab = sha256_bytes_batch_key(&[b"c".to_vec(), b"ab".to_vec()]);

        assert_ne!(k_ab_c, k_a_bc);
        assert_ne!(k_ab_c, k_abc);
        assert_ne!(k_a_bc, k_abc);
        assert_ne!(k_ab_c, k_c_ab);
        assert_eq!(
            k_ab_c,
            sha256_bytes_batch_key(&[b"ab".to_vec(), b"c".to_vec()])
        );
    }
}
