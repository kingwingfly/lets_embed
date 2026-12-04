use std::{sync::Arc, time::Duration};

use anyhow::ensure;
use search_types::RandomBounds;
use sqlx::{PgPool, Row as _};
use tokio::{
    sync::{Mutex, RwLock},
    time::Instant,
};

/// In-process full-refresh interval for compact primary-key ID run directories.
/// Incremental appends (`WHERE id > cached_max`) are picked up immediately on
/// new rolls; deletions self-heal immediately when a primary-key fetch misses.
const ID_DIR_FULL_REFRESH_TTL: Duration = Duration::from_secs(300);

/// Cooldown before re-checking `MAX(id)` when a pinned URL asks for `max`
/// beyond the current table tip, preventing repeated DB probes on synthetic URLs.
const ID_DIR_TIP_CHECK_COOLDOWN: Duration = Duration::from_secs(2);

/// Small-domain cutoff below which we use an exact Fisher-Yates shuffle over
/// `0..len` (covers all `len!` permutations uniformly in O(len) time).
const SMALL_PERMUTATION_CUTOFF: u64 = 64;

/// Even round count for the asymmetric cycle-walking Feistel network (`len > 64`).
/// Must be even so the `(left_bits, right_bits)` partition returns to its original
/// alignment after the final round.
const FEISTEL_ROUNDS: usize = 8;

/// Golden-ratio 64-bit mixing increment (standard SplitMix64 constant).
const SPLITMIX_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

/// Table target for compact primary-key ID directory queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RandomTable {
    Posts,
    Images,
}

const POSTS_BOUNDS_SQL: &str = "SELECT MIN(id) AS min_id, MAX(id) AS max_id FROM posts";
const IMAGES_BOUNDS_SQL: &str = "SELECT MIN(id) AS min_id, MAX(id) AS max_id FROM images";

/// Streaming Index-Only Scan collapsing all existing `posts.id` values into
/// maximal contiguous `[run_start, run_end]` intervals with O(1) Postgres memory
/// (no `RANDOM()`, no `GROUP BY`, no `HashAggregate`, and `CASE`-guarded
/// overflow safety across the full `BIGINT` range).
pub(crate) const LOAD_POSTS_ID_RUNS_SQL: &str = r#"
WITH edges AS (
    SELECT
        id,
        LAG(id) OVER (ORDER BY id ASC) AS prev_id,
        LEAD(id) OVER (ORDER BY id ASC) AS next_id
    FROM posts
),
flagged AS (
    SELECT
        id,
        CASE
            WHEN prev_id IS NULL THEN TRUE
            WHEN prev_id = 9223372036854775807::BIGINT THEN TRUE
            ELSE prev_id + 1 <> id
        END AS is_start,
        CASE
            WHEN next_id IS NULL THEN TRUE
            WHEN id = 9223372036854775807::BIGINT THEN TRUE
            ELSE id + 1 <> next_id
        END AS is_end
    FROM edges
),
boundaries AS (
    SELECT id, is_start, is_end
    FROM flagged
    WHERE is_start OR is_end
),
paired AS (
    SELECT
        id AS run_start,
        is_start,
        CASE
            WHEN is_end THEN id
            ELSE LEAD(id) OVER (ORDER BY id ASC)
        END AS run_end
    FROM boundaries
)
SELECT run_start, run_end
FROM paired
WHERE is_start
ORDER BY run_start ASC
"#;

/// Incremental version of [`LOAD_POSTS_ID_RUNS_SQL`] scanning only newly
/// appended `posts.id > $1`.
pub(crate) const LOAD_POSTS_ID_RUNS_AFTER_SQL: &str = r#"
WITH edges AS (
    SELECT
        id,
        LAG(id) OVER (ORDER BY id ASC) AS prev_id,
        LEAD(id) OVER (ORDER BY id ASC) AS next_id
    FROM posts
    WHERE id > $1
),
flagged AS (
    SELECT
        id,
        CASE
            WHEN prev_id IS NULL THEN TRUE
            WHEN prev_id = 9223372036854775807::BIGINT THEN TRUE
            ELSE prev_id + 1 <> id
        END AS is_start,
        CASE
            WHEN next_id IS NULL THEN TRUE
            WHEN id = 9223372036854775807::BIGINT THEN TRUE
            ELSE id + 1 <> next_id
        END AS is_end
    FROM edges
),
boundaries AS (
    SELECT id, is_start, is_end
    FROM flagged
    WHERE is_start OR is_end
),
paired AS (
    SELECT
        id AS run_start,
        is_start,
        CASE
            WHEN is_end THEN id
            ELSE LEAD(id) OVER (ORDER BY id ASC)
        END AS run_end
    FROM boundaries
)
SELECT run_start, run_end
FROM paired
WHERE is_start
ORDER BY run_start ASC
"#;

/// Streaming Index-Only Scan collapsing all existing `images.id` values into
/// maximal contiguous `[run_start, run_end]` intervals; see [`LOAD_POSTS_ID_RUNS_SQL`].
pub(crate) const LOAD_IMAGES_ID_RUNS_SQL: &str = r#"
WITH edges AS (
    SELECT
        id,
        LAG(id) OVER (ORDER BY id ASC) AS prev_id,
        LEAD(id) OVER (ORDER BY id ASC) AS next_id
    FROM images
),
flagged AS (
    SELECT
        id,
        CASE
            WHEN prev_id IS NULL THEN TRUE
            WHEN prev_id = 9223372036854775807::BIGINT THEN TRUE
            ELSE prev_id + 1 <> id
        END AS is_start,
        CASE
            WHEN next_id IS NULL THEN TRUE
            WHEN id = 9223372036854775807::BIGINT THEN TRUE
            ELSE id + 1 <> next_id
        END AS is_end
    FROM edges
),
boundaries AS (
    SELECT id, is_start, is_end
    FROM flagged
    WHERE is_start OR is_end
),
paired AS (
    SELECT
        id AS run_start,
        is_start,
        CASE
            WHEN is_end THEN id
            ELSE LEAD(id) OVER (ORDER BY id ASC)
        END AS run_end
    FROM boundaries
)
SELECT run_start, run_end
FROM paired
WHERE is_start
ORDER BY run_start ASC
"#;

/// Incremental version of [`LOAD_IMAGES_ID_RUNS_SQL`] scanning only newly
/// appended `images.id > $1`.
pub(crate) const LOAD_IMAGES_ID_RUNS_AFTER_SQL: &str = r#"
WITH edges AS (
    SELECT
        id,
        LAG(id) OVER (ORDER BY id ASC) AS prev_id,
        LEAD(id) OVER (ORDER BY id ASC) AS next_id
    FROM images
    WHERE id > $1
),
flagged AS (
    SELECT
        id,
        CASE
            WHEN prev_id IS NULL THEN TRUE
            WHEN prev_id = 9223372036854775807::BIGINT THEN TRUE
            ELSE prev_id + 1 <> id
        END AS is_start,
        CASE
            WHEN next_id IS NULL THEN TRUE
            WHEN id = 9223372036854775807::BIGINT THEN TRUE
            ELSE id + 1 <> next_id
        END AS is_end
    FROM edges
),
boundaries AS (
    SELECT id, is_start, is_end
    FROM flagged
    WHERE is_start OR is_end
),
paired AS (
    SELECT
        id AS run_start,
        is_start,
        CASE
            WHEN is_end THEN id
            ELSE LEAD(id) OVER (ORDER BY id ASC)
        END AS run_end
    FROM boundaries
)
SELECT run_start, run_end
FROM paired
WHERE is_start
ORDER BY run_start ASC
"#;

impl RandomTable {
    fn bounds_sql(self) -> &'static str {
        match self {
            Self::Posts => POSTS_BOUNDS_SQL,
            Self::Images => IMAGES_BOUNDS_SQL,
        }
    }

    fn load_runs_sql(self) -> &'static str {
        match self {
            Self::Posts => LOAD_POSTS_ID_RUNS_SQL,
            Self::Images => LOAD_IMAGES_ID_RUNS_SQL,
        }
    }

    fn load_runs_after_sql(self) -> &'static str {
        match self {
            Self::Posts => LOAD_POSTS_ID_RUNS_AFTER_SQL,
            Self::Images => LOAD_IMAGES_ID_RUNS_AFTER_SQL,
        }
    }
}

/// SplitMix64 finalizer — a fast, full-avalanche 64-bit bijection.
fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Unbiased uniform integer in `0..bound` using SplitMix64 + rejection sampling.
fn next_bounded(state: &mut u64, bound: u64) -> u64 {
    debug_assert!(bound > 0);
    let threshold = bound.wrapping_neg() % bound;
    loop {
        *state = state.wrapping_add(SPLITMIX_GAMMA);
        let r = mix64(*state);
        if r >= threshold {
            return r % bound;
        }
    }
}

/// Evaluate one 8-round asymmetric Feistel bijection on `0..(1 << (left_bits + right_bits))`.
#[inline]
fn feistel_encrypt(
    x: u64,
    right_bits: u32,
    left_mask: u64,
    right_mask: u64,
    round_keys: &[u64; FEISTEL_ROUNDS],
) -> u64 {
    let mut left = x >> right_bits;
    let mut right = x & right_mask;
    for (round, &rk) in round_keys.iter().enumerate() {
        let f = mix64(right ^ rk);
        let mask = if round % 2 == 0 {
            left_mask
        } else {
            right_mask
        };
        let next_right = left ^ (f & mask);
        left = right;
        right = next_right;
    }
    (left << right_bits) | right
}

/// Deterministic, unbiased permutation slice `[offset, offset + take)` over `0..len`.
///
/// - For `len <= 64`: exact Fisher-Yates shuffle over `0..len` (uniform over all `len!`).
/// - For `len > 64`: 8-round asymmetric cycle-walking Feistel PRP over `0..len`
///   (exact bijection with `< 2` expected cycle-walk steps per element and O(1) seek
///   to any `offset`).
///
/// Every rank in `0..len` appears **at most once** across all pages for a given
/// `(seed, len)`, and **every rank has equal probability `1 / len`** at any position.
pub(crate) fn permute_ranks(seed: i64, len: u64, take: usize, offset: u64) -> Vec<u64> {
    if len == 0 || take == 0 || offset >= len {
        return Vec::new();
    }
    let count = (len - offset).min(take as u64) as usize;
    if len == 1 {
        return vec![0];
    }

    let base_key = mix64((seed as u64) ^ mix64(len.wrapping_mul(SPLITMIX_GAMMA)));

    if len <= SMALL_PERMUTATION_CUTOFF {
        let n = len as usize;
        let mut perm: [u64; SMALL_PERMUTATION_CUTOFF as usize] =
            core::array::from_fn(|i| i as u64);
        let mut state = base_key;
        for i in (1..n).rev() {
            let j = next_bounded(&mut state, (i + 1) as u64) as usize;
            perm.swap(i, j);
        }
        let start = offset as usize;
        return perm[start..start + count].to_vec();
    }

    // Asymmetric split: `bits = ceil(log2(len))`, so `2^(bits - 1) < len <= 2^bits`
    // and `len / 2^bits > 0.5` (expected cycle-walk iterations < 2).
    let bits = 64 - (len - 1).leading_zeros();
    let left_bits = bits / 2;
    let right_bits = bits - left_bits;
    let left_mask = (1u64 << left_bits) - 1;
    let right_mask = (1u64 << right_bits) - 1;

    let mut round_keys = [0u64; FEISTEL_ROUNDS];
    for (r, slot) in round_keys.iter_mut().enumerate() {
        *slot = mix64(base_key.wrapping_add((r as u64).wrapping_mul(SPLITMIX_GAMMA)));
    }

    let mut out = Vec::with_capacity(count);
    for step in 0..count {
        let mut x = offset + step as u64;
        loop {
            x = feistel_encrypt(x, right_bits, left_mask, right_mask, &round_keys);
            if x < len {
                out.push(x);
                break;
            }
        }
    }
    out
}

/// Maximal inclusive contiguous run `[start, end]` of existing primary-key IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IdRun {
    start: i64,
    end: i64,
    /// Total existing IDs in all preceding runs (`0` for the first run).
    prefix_count: u64,
}

impl IdRun {
    #[inline]
    fn len_u128(self) -> u128 {
        (i128::from(self.end) - i128::from(self.start) + 1) as u128
    }
}

/// Compact run-length encoded directory of all existing primary-key IDs in a table.
///
/// Dense tables collapse to a single `IdRun` (24 bytes); sparse tables with `G`
/// gaps collapse to `G + 1` runs, allowing exact O(log(runs)) uniform sampling
/// over any pinned `[min, max]` interval with zero gap bias.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct IdDirectory {
    runs: Vec<IdRun>,
    total_count: u64,
}

impl IdDirectory {
    /// Build a validated, coalesced directory from ascending `(start, end)` runs.
    pub(crate) fn from_runs(raw_runs: Vec<(i64, i64)>) -> anyhow::Result<Self> {
        let mut dir = Self {
            runs: Vec::with_capacity(raw_runs.len()),
            total_count: 0,
        };
        dir.append_runs_in_place(&raw_runs)?;
        Ok(dir)
    }

    /// Return a new directory with strictly higher `(start, end)` runs appended
    /// (merging into the final run if contiguous).
    pub(crate) fn with_appended_runs(&self, new_runs: &[(i64, i64)]) -> anyhow::Result<Self> {
        if new_runs.is_empty() {
            return Ok(self.clone());
        }
        let mut next = self.clone();
        next.append_runs_in_place(new_runs)?;
        Ok(next)
    }

    fn append_runs_in_place(&mut self, new_runs: &[(i64, i64)]) -> anyhow::Result<()> {
        for &(start, end) in new_runs {
            ensure!(
                start <= end,
                "invalid ID run: start ({start}) > end ({end})"
            );
            let run_len_u128 = (i128::from(end) - i128::from(start) + 1) as u128;
            let run_len = u64::try_from(run_len_u128)
                .map_err(|_| anyhow::anyhow!("ID run length overflows u64"))?;

            if let Some(last) = self.runs.last_mut() {
                ensure!(
                    start > last.end,
                    "overlapping or unsorted ID run: prev end {}, next start {start}",
                    last.end
                );
                let new_total = self
                    .total_count
                    .checked_add(run_len)
                    .ok_or_else(|| anyhow::anyhow!("total ID count overflows u64"))?;
                if last.end.checked_add(1) == Some(start) {
                    last.end = end;
                } else {
                    self.runs.push(IdRun {
                        start,
                        end,
                        prefix_count: self.total_count,
                    });
                }
                self.total_count = new_total;
            } else {
                self.runs.push(IdRun {
                    start,
                    end,
                    prefix_count: 0,
                });
                self.total_count = run_len;
            }
        }
        Ok(())
    }

    pub(crate) fn min_id(&self) -> Option<i64> {
        self.runs.first().map(|r| r.start)
    }

    pub(crate) fn max_id(&self) -> Option<i64> {
        self.runs.last().map(|r| r.end)
    }

    pub(crate) fn bounds(&self) -> Option<RandomBounds> {
        self.min_id()
            .zip(self.max_id())
            .and_then(|(min, max)| RandomBounds::new(min, max))
    }

    /// Number of existing IDs strictly `< target`.
    fn rank_below(&self, target: i64) -> u64 {
        let idx = self.runs.partition_point(|r| r.end < target);
        let Some(run) = self.runs.get(idx) else {
            return self.total_count;
        };
        if target <= run.start {
            run.prefix_count
        } else {
            let delta = (i128::from(target) - i128::from(run.start)) as u64;
            run.prefix_count + delta
        }
    }

    /// Number of existing IDs `<= target`.
    fn rank_le(&self, target: i64) -> u64 {
        let idx = self.runs.partition_point(|r| r.end <= target);
        let Some(run) = self.runs.get(idx) else {
            return self.total_count;
        };
        if target < run.start {
            run.prefix_count
        } else {
            let delta = (i128::from(target) - i128::from(run.start) + 1) as u64;
            run.prefix_count + delta
        }
    }

    /// Return `(start_rank, count)` of existing IDs inside inclusive `[bounds.min, bounds.max]`.
    fn range_ranks(&self, bounds: RandomBounds) -> (u64, u64) {
        if bounds.min > bounds.max || self.runs.is_empty() {
            return (0, 0);
        }
        let start = self.rank_below(bounds.min);
        let end = self.rank_le(bounds.max);
        (start, end.saturating_sub(start))
    }

    /// Return the existing ID at 0-based global `rank` (`rank < self.total_count`).
    fn id_at_rank(&self, rank: u64) -> i64 {
        debug_assert!(rank < self.total_count);
        let idx = self.runs.partition_point(|r| r.prefix_count <= rank) - 1;
        let run = self.runs[idx];
        let offset = rank - run.prefix_count;
        debug_assert!(u128::from(offset) < run.len_u128());
        (i128::from(run.start) + i128::from(offset)) as i64
    }

    /// Sample page `[offset, offset + limit)` uniformly without replacement from
    /// all existing IDs within `bounds`.
    pub(crate) fn sample_page(
        &self,
        seed: i64,
        bounds: RandomBounds,
        limit: i64,
        offset: i64,
    ) -> Vec<i64> {
        if limit <= 0 || offset < 0 || bounds.min > bounds.max {
            return Vec::new();
        }
        let (start_rank, count) = self.range_ranks(bounds);
        let offset_u64 = offset as u64;
        if count == 0 || offset_u64 >= count {
            return Vec::new();
        }
        let take = (count - offset_u64).min(limit as u64) as usize;
        permute_ranks(seed, count, take, offset_u64)
            .into_iter()
            .map(|rel_rank| self.id_at_rank(start_rank + rel_rank))
            .collect()
    }
}

#[derive(Debug, Clone)]
struct CachedIdDirectory {
    dir: Arc<IdDirectory>,
    full_refreshed_at: Instant,
    tip_checked_at: Instant,
}

/// Concurrent, single-flight cache of a table's [`IdDirectory`].
#[derive(Debug, Default)]
pub(crate) struct IdDirectoryCache {
    state: RwLock<Option<CachedIdDirectory>>,
    refresh_lock: Mutex<()>,
}

impl IdDirectoryCache {
    pub(crate) fn new() -> Self {
        Self {
            state: RwLock::new(None),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Resolve `bounds` (live `MIN(id)..=MAX(id)` when `None`, or the caller's
    /// pinned snapshot when `Some`) and return an up-to-date [`IdDirectory`].
    pub(crate) async fn resolve_and_load(
        &self,
        pool: &PgPool,
        table: RandomTable,
        requested_bounds: Option<RandomBounds>,
    ) -> anyhow::Result<Option<(Arc<IdDirectory>, RandomBounds)>> {
        match requested_bounds {
            Some(b) if b.min > b.max => Ok(None),
            Some(b) => self.load_for_pinned_bounds(pool, table, b).await,
            None => self.load_for_live_bounds(pool, table).await,
        }
    }

    async fn load_for_pinned_bounds(
        &self,
        pool: &PgPool,
        table: RandomTable,
        bounds: RandomBounds,
    ) -> anyhow::Result<Option<(Arc<IdDirectory>, RandomBounds)>> {
        if let Some(dir) = self.try_cached_for_pinned(bounds).await {
            return Ok(Some((dir, bounds)));
        }

        let _guard = self.refresh_lock.lock().await;
        if let Some(dir) = self.try_cached_for_pinned(bounds).await {
            return Ok(Some((dir, bounds)));
        }

        let existing = self.state.read().await.clone();
        if let Some(cached) = existing
            && cached.full_refreshed_at.elapsed() < ID_DIR_FULL_REFRESH_TTL
        {
            match fetch_table_bounds(pool, table).await? {
                None => {
                    let now = Instant::now();
                    let empty = Arc::new(IdDirectory::default());
                    *self.state.write().await = Some(CachedIdDirectory {
                        dir: Arc::clone(&empty),
                        full_refreshed_at: now,
                        tip_checked_at: now,
                    });
                    return Ok(Some((empty, bounds)));
                }
                Some(live)
                    if cached.dir.min_id() == Some(live.min)
                        && cached.dir.max_id() == Some(live.max) =>
                {
                    let now = Instant::now();
                    *self.state.write().await = Some(CachedIdDirectory {
                        dir: Arc::clone(&cached.dir),
                        full_refreshed_at: cached.full_refreshed_at,
                        tip_checked_at: now,
                    });
                    return Ok(Some((cached.dir, bounds)));
                }
                Some(live)
                    if cached.dir.min_id() == Some(live.min)
                        && cached.dir.max_id().is_some_and(|m| live.max > m) =>
                {
                    let prev_max = cached.dir.max_id().expect("checked above");
                    let new_runs = fetch_runs_after(pool, table, prev_max).await?;
                    let updated = Arc::new(cached.dir.with_appended_runs(&new_runs)?);
                    *self.state.write().await = Some(CachedIdDirectory {
                        dir: Arc::clone(&updated),
                        full_refreshed_at: cached.full_refreshed_at,
                        tip_checked_at: Instant::now(),
                    });
                    return Ok(Some((updated, bounds)));
                }
                Some(_) => {
                    // Lower bound shifted or upper bound shrank: perform full reload.
                }
            }
        }

        let dir = self.reload_locked(pool, table).await?;
        Ok(Some((dir, bounds)))
    }

    async fn load_for_live_bounds(
        &self,
        pool: &PgPool,
        table: RandomTable,
    ) -> anyhow::Result<Option<(Arc<IdDirectory>, RandomBounds)>> {
        let Some(live) = fetch_table_bounds(pool, table).await? else {
            let now = Instant::now();
            *self.state.write().await = Some(CachedIdDirectory {
                dir: Arc::new(IdDirectory::default()),
                full_refreshed_at: now,
                tip_checked_at: now,
            });
            return Ok(None);
        };

        if let Some(dir) = self.try_cached_for_live(live).await {
            return Ok(Some((dir, live)));
        }

        let _guard = self.refresh_lock.lock().await;
        if let Some(dir) = self.try_cached_for_live(live).await {
            return Ok(Some((dir, live)));
        }

        let existing = self.state.read().await.clone();
        if let Some(cached) = existing
            && cached.full_refreshed_at.elapsed() < ID_DIR_FULL_REFRESH_TTL
            && cached.dir.min_id() == Some(live.min)
            && let Some(prev_max) = cached.dir.max_id()
            && live.max > prev_max
        {
            let new_runs = fetch_runs_after(pool, table, prev_max).await?;
            let updated = Arc::new(cached.dir.with_appended_runs(&new_runs)?);
            let resolved = updated.bounds().unwrap_or(live);
            *self.state.write().await = Some(CachedIdDirectory {
                dir: Arc::clone(&updated),
                full_refreshed_at: cached.full_refreshed_at,
                tip_checked_at: Instant::now(),
            });
            return Ok(Some((updated, resolved)));
        }

        let dir = self.reload_locked(pool, table).await?;
        Ok(dir.bounds().map(|resolved| (dir, resolved)))
    }

    /// Force a fresh full reload when a primary-key lookup observes a missing
    /// (deleted) ID from `stale_dir`. Coalesces concurrent reloads via `Arc::ptr_eq`.
    pub(crate) async fn force_reload(
        &self,
        pool: &PgPool,
        table: RandomTable,
        stale_dir: &Arc<IdDirectory>,
    ) -> anyhow::Result<Arc<IdDirectory>> {
        let _guard = self.refresh_lock.lock().await;
        if let Some(cached) = self.state.read().await.as_ref()
            && !Arc::ptr_eq(&cached.dir, stale_dir)
        {
            return Ok(Arc::clone(&cached.dir));
        }
        self.reload_locked(pool, table).await
    }

    async fn try_cached_for_pinned(&self, bounds: RandomBounds) -> Option<Arc<IdDirectory>> {
        let guard = self.state.read().await;
        let cached = guard.as_ref()?;
        if cached.full_refreshed_at.elapsed() >= ID_DIR_FULL_REFRESH_TTL {
            return None;
        }
        if cached.dir.max_id().is_some_and(|m| m >= bounds.max)
            || cached.tip_checked_at.elapsed() < ID_DIR_TIP_CHECK_COOLDOWN
        {
            return Some(Arc::clone(&cached.dir));
        }
        None
    }

    async fn try_cached_for_live(&self, live: RandomBounds) -> Option<Arc<IdDirectory>> {
        let guard = self.state.read().await;
        let cached = guard.as_ref()?;
        if cached.full_refreshed_at.elapsed() < ID_DIR_FULL_REFRESH_TTL
            && cached.dir.min_id() == Some(live.min)
            && cached.dir.max_id() == Some(live.max)
        {
            return Some(Arc::clone(&cached.dir));
        }
        None
    }

    async fn reload_locked(
        &self,
        pool: &PgPool,
        table: RandomTable,
    ) -> anyhow::Result<Arc<IdDirectory>> {
        let runs = fetch_all_runs(pool, table).await?;
        let dir = Arc::new(IdDirectory::from_runs(runs)?);
        let now = Instant::now();
        *self.state.write().await = Some(CachedIdDirectory {
            dir: Arc::clone(&dir),
            full_refreshed_at: now,
            tip_checked_at: now,
        });
        Ok(dir)
    }
}

async fn fetch_table_bounds(
    pool: &PgPool,
    table: RandomTable,
) -> anyhow::Result<Option<RandomBounds>> {
    let row = sqlx::query(table.bounds_sql()).fetch_one(pool).await?;
    let min_id: Option<i64> = row.try_get("min_id")?;
    let max_id: Option<i64> = row.try_get("max_id")?;
    Ok(min_id
        .zip(max_id)
        .and_then(|(min, max)| RandomBounds::new(min, max)))
}

async fn fetch_all_runs(pool: &PgPool, table: RandomTable) -> anyhow::Result<Vec<(i64, i64)>> {
    let rows = sqlx::query(table.load_runs_sql()).fetch_all(pool).await?;
    parse_run_rows(rows)
}

async fn fetch_runs_after(
    pool: &PgPool,
    table: RandomTable,
    after_id: i64,
) -> anyhow::Result<Vec<(i64, i64)>> {
    let rows = sqlx::query(table.load_runs_after_sql())
        .bind(after_id)
        .fetch_all(pool)
        .await?;
    parse_run_rows(rows)
}

fn parse_run_rows(rows: Vec<sqlx::postgres::PgRow>) -> anyhow::Result<Vec<(i64, i64)>> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let start: i64 = row.try_get("run_start")?;
        let end: i64 = row.try_get("run_end")?;
        out.push((start, end));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap};

    fn runs_from_sorted_ids(ids: &[i64]) -> Vec<(i64, i64)> {
        let mut out: Vec<(i64, i64)> = Vec::new();
        for &id in ids {
            if let Some(last) = out.last_mut()
                && last.1.checked_add(1) == Some(id)
            {
                last.1 = id;
            } else {
                out.push((id, id));
            }
        }
        out
    }

    #[test]
    fn permute_ranks_is_exact_bijection_across_small_and_large_domains() {
        let mut sizes: Vec<u64> = (1..=200).collect();
        sizes.extend([255, 256, 257, 511, 512, 513, 1000, 1024, 1025, 4096, 4097]);

        for len in sizes {
            for seed in [0_i64, 1, -1, 42, 123_456_789, i64::MAX, i64::MIN] {
                let full = permute_ranks(seed, len, len as usize, 0);
                assert_eq!(full.len(), len as usize, "len={len} seed={seed}");
                let unique: BTreeSet<u64> = full.iter().copied().collect();
                assert_eq!(unique.len(), len as usize, "bijection violated for len={len}");
                assert_eq!(*unique.first().unwrap(), 0);
                assert_eq!(*unique.last().unwrap(), len - 1);

                // Paging by slices must reconstruct the exact same sequence.
                let page_size = 17_usize;
                let mut paged = Vec::with_capacity(len as usize);
                let mut offset = 0_u64;
                while offset < len {
                    let page = permute_ranks(seed, len, page_size, offset);
                    assert!(!page.is_empty());
                    paged.extend_from_slice(&page);
                    offset += page_size as u64;
                }
                assert_eq!(paged, full, "paged slice mismatch for len={len} seed={seed}");
                assert!(permute_ranks(seed, len, page_size, len).is_empty());
                assert!(permute_ranks(seed, len, page_size, len + 100).is_empty());
            }
        }

        assert!(permute_ranks(7, 0, 50, 0).is_empty());
        assert!(permute_ranks(7, 100, 0, 0).is_empty());
    }

    #[test]
    fn sparse_table_sampling_is_unbiased_across_seeds_despite_giant_gaps() {
        // 80 dense IDs + 20 IDs sitting behind massive gaps (up to 10M empty slots).
        // Under the old `>= target` seek fallback, the post-gap boundary IDs appeared
        // on ~99.9% of rolls; under IdDirectory + Feistel PRP every ID must have
        // uniform probability 1/100 regardless of its preceding gap size.
        let mut all_ids: Vec<i64> = (1..=80).collect();
        let post_gap_ids: [i64; 20] = [
            100_000, 100_001, 250_000, 500_000, 500_001, 1_000_000, 1_500_000, 2_000_000,
            2_000_001, 3_000_000, 4_000_000, 5_000_000, 6_000_000, 7_000_000, 8_000_000,
            9_000_000, 10_000_000, 10_000_001, 15_000_000, 25_000_000,
        ];
        all_ids.extend_from_slice(&post_gap_ids);
        let dir = IdDirectory::from_runs(runs_from_sorted_ids(&all_ids)).unwrap();
        let bounds = dir.bounds().unwrap();
        assert_eq!(bounds, RandomBounds { min: 1, max: 25_000_000 });

        let num_seeds = 4_000_i64;
        let page_size = 10_i64;
        let mut hits: HashMap<i64, usize> = all_ids.iter().map(|&id| (id, 0)).collect();
        let mut pos0_hits: HashMap<i64, usize> = all_ids.iter().map(|&id| (id, 0)).collect();

        for s in 0..num_seeds {
            let seed = mix64(s as u64 ^ 0x517c_c1b7_2722_0a95) as i64;
            let page = dir.sample_page(seed, bounds, page_size, 0);
            assert_eq!(page.len(), page_size as usize);
            *pos0_hits.get_mut(&page[0]).unwrap() += 1;
            for id in page {
                *hits.get_mut(&id).unwrap() += 1;
            }
        }

        // Expected hits per ID = 4000 * 10 / 100 = 400 (stddev ~ 19).
        // Chi-squared with df = 99 has mean 99, stddev ~ 14; threshold 180 has p < 1e-6.
        let expected = (num_seeds * page_size) as f64 / all_ids.len() as f64;
        let chi_sq: f64 = hits
            .values()
            .map(|&obs| {
                let diff = obs as f64 - expected;
                diff * diff / expected
            })
            .sum();
        let min_hits = *hits.values().min().unwrap();
        let max_hits = *hits.values().max().unwrap();
        assert!(
            chi_sq < 180.0,
            "non-uniform hit distribution across sparse IDs: chi_sq={chi_sq:.1}, min={min_hits}, max={max_hits}"
        );
        // Post-gap boundary IDs (like 25_000_000 behind a 10M gap) must have the
        // exact same hit rate as dense IDs (like id=42).
        for &boundary in &[1_i64, 42, 100_000, 10_000_000, 25_000_000] {
            let c = hits[&boundary];
            assert!(
                (300..=500).contains(&c),
                "ID {boundary} hit {c} times (expected ~400)"
            );
        }

        // Position 0 must also be uniform across all 100 IDs (expected = 40, df = 99).
        let pos0_expected = num_seeds as f64 / all_ids.len() as f64;
        let pos0_chi_sq: f64 = pos0_hits
            .values()
            .map(|&obs| {
                let diff = obs as f64 - pos0_expected;
                diff * diff / pos0_expected
            })
            .sum();
        assert!(
            pos0_chi_sq < 180.0,
            "non-uniform position-0 distribution: chi_sq={pos0_chi_sq:.1}"
        );
    }

    #[test]
    fn different_seeds_produce_distinct_orders_and_same_url_is_stable_across_growth() {
        let initial_runs = vec![(1, 500), (200_001, 200_300), (900_000, 900_199)];
        let dir = IdDirectory::from_runs(initial_runs).unwrap();
        let bounds = dir.bounds().unwrap();
        assert_eq!(bounds, RandomBounds { min: 1, max: 900_199 });

        // Same (seed, bounds) reproduces bit-for-bit across all pages.
        let p0_a = dir.sample_page(777, bounds, 50, 0);
        let p1_a = dir.sample_page(777, bounds, 50, 50);
        let p0_b = dir.sample_page(777, bounds, 50, 0);
        let p1_b = dir.sample_page(777, bounds, 50, 50);
        assert_eq!(p0_a, p0_b);
        assert_eq!(p1_a, p1_b);

        // Pages of the same seed never repeat any ID and cover every row exactly once.
        let mut seen = BTreeSet::new();
        let mut offset = 0_i64;
        loop {
            let page = dir.sample_page(777, bounds, 50, offset);
            if page.is_empty() {
                break;
            }
            for id in page {
                assert!(seen.insert(id), "duplicate ID {id} across pages");
            }
            offset += 50;
        }
        assert_eq!(seen.len(), 1_000);

        // Different seeds produce genuinely different pages with small overlap.
        let other_seed_p0 = dir.sample_page(888, bounds, 50, 0);
        assert_ne!(p0_a, other_seed_p0);
        let s1: BTreeSet<i64> = p0_a.iter().copied().collect();
        let overlap = other_seed_p0.iter().filter(|id| s1.contains(id)).count();
        assert!(overlap < 15, "unexpectedly high overlap between seeds: {overlap}");

        // Appending new rows strictly past `bounds.max` (both contiguous and gapped)
        // must leave EVERY page for the pinned URL `bounds` 100% unchanged!
        let grown = dir
            .with_appended_runs(&[(900_200, 900_500), (2_000_000, 2_000_999)])
            .unwrap();
        assert_eq!(grown.runs.len(), 4, "contiguous run (900_200..=900_500) must merge");
        assert_eq!(grown.sample_page(777, bounds, 50, 0), p0_a);
        assert_eq!(grown.sample_page(777, bounds, 50, 50), p1_a);
        // Exhaustive check across all 20 pages of the pinned snapshot:
        for page_idx in 0..21 {
            assert_eq!(
                grown.sample_page(777, bounds, 50, page_idx * 50),
                dir.sample_page(777, bounds, 50, page_idx * 50),
                "page {page_idx} drifted after table growth"
            );
        }
    }

    #[test]
    fn id_directory_handles_extreme_i64_bounds_and_partial_slices_without_overflow() {
        let runs = vec![
            (i64::MIN, i64::MIN + 2),
            (-5, 5),
            (100, 100),
            (i64::MAX - 2, i64::MAX),
        ];
        let dir = IdDirectory::from_runs(runs).unwrap();
        let full_bounds = RandomBounds {
            min: i64::MIN,
            max: i64::MAX,
        };
        let all = dir.sample_page(42, full_bounds, 50, 0);
        assert_eq!(all.len(), 3 + 11 + 1 + 3);
        let expected_all: BTreeSet<i64> = [
            i64::MIN,
            i64::MIN + 1,
            i64::MIN + 2,
            -5,
            -4,
            -3,
            -2,
            -1,
            0,
            1,
            2,
            3,
            4,
            5,
            100,
            i64::MAX - 2,
            i64::MAX - 1,
            i64::MAX,
        ]
        .into_iter()
        .collect();
        assert_eq!(all.into_iter().collect::<BTreeSet<_>>(), expected_all);

        // Slice splitting inside runs: [-2, 2] -> 5 IDs.
        let mid = dir.sample_page(99, RandomBounds { min: -2, max: 2 }, 50, 0);
        assert_eq!(
            mid.into_iter().collect::<BTreeSet<_>>(),
            (-2..=2).collect::<BTreeSet<_>>()
        );

        // Slice landing purely in an empty gap: [6, 99] -> empty.
        assert!(dir.sample_page(99, RandomBounds { min: 6, max: 99 }, 50, 0).is_empty());

        // Single-element slice at i64::MAX.
        assert_eq!(
            dir.sample_page(
                99,
                RandomBounds {
                    min: i64::MAX,
                    max: i64::MAX,
                },
                50,
                0
            ),
            vec![i64::MAX]
        );

        // Invalid / empty arguments.
        assert!(dir.sample_page(99, full_bounds, 0, 0).is_empty());
        assert!(dir.sample_page(99, full_bounds, -5, 0).is_empty());
        assert!(dir.sample_page(99, full_bounds, 10, -1).is_empty());
        assert!(
            dir.sample_page(99, RandomBounds { min: 10, max: 5 }, 10, 0)
                .is_empty()
        );
    }

    #[test]
    fn id_run_loader_sql_contracts_are_streaming_overflow_safe_and_unbiased() {
        for (label, sql, has_after_filter) in [
            ("posts_full", LOAD_POSTS_ID_RUNS_SQL, false),
            ("posts_after", LOAD_POSTS_ID_RUNS_AFTER_SQL, true),
            ("images_full", LOAD_IMAGES_ID_RUNS_SQL, false),
            ("images_after", LOAD_IMAGES_ID_RUNS_AFTER_SQL, true),
        ] {
            let upper = sql.to_ascii_uppercase();
            assert!(
                !upper.contains("RANDOM()"),
                "{label} must not full-scan with RANDOM()"
            );
            assert!(
                !upper.contains("GROUP BY"),
                "{label} should stream runs via LAG/LEAD without HashAggregate GROUP BY"
            );
            assert!(
                sql.contains("LAG(id) OVER (ORDER BY id ASC)")
                    && sql.contains("LEAD(id) OVER (ORDER BY id ASC)"),
                "{label} must use streaming Index-Only Scan LAG/LEAD window functions"
            );
            assert!(
                sql.contains("WHEN prev_id = 9223372036854775807::BIGINT THEN TRUE")
                    && sql.contains("WHEN id = 9223372036854775807::BIGINT THEN TRUE"),
                "{label} must guard +1 arithmetic with short-circuit CASE at i64::MAX"
            );
            assert_eq!(
                sql.contains("WHERE id > $1"),
                has_after_filter,
                "{label} incremental filter mismatch"
            );
        }
    }
}
