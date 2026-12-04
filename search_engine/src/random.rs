use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::ensure;
use futures::TryStreamExt as _;
use search_types::RandomBounds;
use sqlx::{Executor as _, PgPool, Postgres, Row as _, Transaction};
use tokio::{
    sync::{Mutex, RwLock},
    time::Instant,
};

use crate::safety;

/// Transaction-local Postgres statement timeout for full-catalog primary-key
/// run directory scans (matching `SITEMAP_STATEMENT_TIMEOUT_SQL`).
pub(crate) const ID_DIR_STATEMENT_TIMEOUT_SQL: &str = "SET LOCAL statement_timeout = '30s'";

/// In-process full-refresh interval for compact primary-key ID run directories.
/// Incremental appends (`WHERE id > cached_max`) are picked up immediately on
/// new rolls; deletions self-heal immediately when a primary-key fetch misses.
const ID_DIR_FULL_REFRESH_TTL: Duration = Duration::from_secs(300);

/// Cooldown before re-checking the *exact* same out-of-range pinned edge
/// (`bounds.min < live.min` or `bounds.max > live.max`) after verifying it
/// against Postgres, preventing repeated probes on synthetic URLs without
/// hiding distinct newly appended bounds.
const ID_DIR_OUT_OF_RANGE_COOLDOWN: Duration = Duration::from_secs(2);

/// Maximum number of distinct confirmed-missing edges remembered per side.
const MAX_CONFIRMED_MISSING_EDGES: usize = 16;

/// Maximum number of `IdRun` intervals stored in one immutable chunk.
/// Tail appends only clone the final partial chunk while sharing all historical chunks.
const RUN_CHUNK_CAP: usize = 1024;

/// Small-domain cutoff below which we use a Fisher-Yates shuffle over `0..len`
/// seeded from a 64-bit key (O(len) for `len <= 64`).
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
#[inline]
fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Rejection-sampled integer in `0..bound` driven by SplitMix64.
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

/// Deterministic bijection slice `[offset, offset + take)` over `0..len`.
///
/// - For `len <= 64`: Fisher-Yates shuffle over `0..len`.
/// - For `len > 64`: 8-round asymmetric cycle-walking Feistel PRP over `0..len`
///   (`< 2` expected cycle-walk steps per element and O(1) seek to any `offset`).
///
/// For any fixed `(seed, len)`, paging through `0..len` visits every rank
/// **exactly once** with zero gap weighting; across 64-bit seeds the selected
/// traversal order is pseudorandom.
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

/// Result of sampling one deterministic page from an [`IdDirectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SampledPage {
    pub(crate) ids: Vec<i64>,
    /// True iff strictly more existing IDs remain in `[bounds.min, bounds.max]`
    /// past `offset + ids.len()`.
    pub(crate) has_more: bool,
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

/// Immutable chunk of up to [`RUN_CHUNK_CAP`] ascending [`IdRun`] entries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RunChunk {
    runs: Vec<IdRun>,
    first_start: i64,
    last_end: i64,
    /// Total existing IDs in all preceding chunks (`0` for the first chunk).
    prefix_count: u64,
    /// Total existing IDs inside this chunk.
    count: u64,
}

/// Compact chunked run-length encoded directory of all existing primary-key IDs.
///
/// Dense tables collapse to a single `IdRun` in one chunk; sparse tables with `G`
/// gaps collapse to `G + 1` runs across `ceil((G + 1) / 1024)` shared chunks so
/// tail appends never copy historical chunks, and O(limit * log(runs)) rank
/// sampling stays microsecond-fast even on multi-million-row catalogs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct IdDirectory {
    chunks: Vec<Arc<RunChunk>>,
    total_count: u64,
}

impl IdDirectory {
    /// Append one ascending inclusive run `[start, end]`, coalescing into the
    /// trailing run when contiguous and sharing all earlier chunks via `Arc`.
    pub(crate) fn push_run(&mut self, start: i64, end: i64) -> anyhow::Result<()> {
        ensure!(
            start <= end,
            "invalid ID run: start ({start}) > end ({end})"
        );
        let run_len_u128 = (i128::from(end) - i128::from(start) + 1) as u128;
        let run_len = u64::try_from(run_len_u128)
            .map_err(|_| anyhow::anyhow!("ID run length overflows u64"))?;

        if let Some(last_chunk_arc) = self.chunks.last_mut() {
            ensure!(
                start > last_chunk_arc.last_end,
                "overlapping or unsorted ID run: prev end {}, next start {start}",
                last_chunk_arc.last_end
            );
            let new_total = self
                .total_count
                .checked_add(run_len)
                .ok_or_else(|| anyhow::anyhow!("total ID count overflows u64"))?;

            if last_chunk_arc.last_end.checked_add(1) == Some(start) {
                let last_chunk = Arc::make_mut(last_chunk_arc);
                last_chunk
                    .runs
                    .last_mut()
                    .expect("chunk is non-empty")
                    .end = end;
                last_chunk.last_end = end;
                last_chunk.count += run_len;
            } else if last_chunk_arc.runs.len() < RUN_CHUNK_CAP {
                let last_chunk = Arc::make_mut(last_chunk_arc);
                last_chunk.runs.push(IdRun {
                    start,
                    end,
                    prefix_count: self.total_count,
                });
                last_chunk.last_end = end;
                last_chunk.count += run_len;
            } else {
                self.chunks.push(Arc::new(RunChunk {
                    runs: vec![IdRun {
                        start,
                        end,
                        prefix_count: self.total_count,
                    }],
                    first_start: start,
                    last_end: end,
                    prefix_count: self.total_count,
                    count: run_len,
                }));
            }
            self.total_count = new_total;
        } else {
            self.chunks.push(Arc::new(RunChunk {
                runs: vec![IdRun {
                    start,
                    end,
                    prefix_count: 0,
                }],
                first_start: start,
                last_end: end,
                prefix_count: 0,
                count: run_len,
            }));
            self.total_count = run_len;
        }
        Ok(())
    }

    /// Build a validated, coalesced directory from an iterator of ascending `(start, end)` runs.
    #[cfg(test)]
    pub(crate) fn from_runs(raw_runs: impl IntoIterator<Item = (i64, i64)>) -> anyhow::Result<Self> {
        let mut dir = Self::default();
        for (start, end) in raw_runs {
            dir.push_run(start, end)?;
        }
        Ok(dir)
    }

    pub(crate) fn min_id(&self) -> Option<i64> {
        self.chunks.first().map(|c| c.first_start)
    }

    pub(crate) fn max_id(&self) -> Option<i64> {
        self.chunks.last().map(|c| c.last_end)
    }

    pub(crate) fn bounds(&self) -> Option<RandomBounds> {
        self.min_id()
            .zip(self.max_id())
            .and_then(|(min, max)| RandomBounds::new(min, max))
    }

    /// True when both edges of `bounds` lie within `[min_id, max_id]`.
    pub(crate) fn covers(&self, bounds: RandomBounds) -> bool {
        self.min_id().is_some_and(|min| min <= bounds.min)
            && self.max_id().is_some_and(|max| max >= bounds.max)
    }

    /// Number of existing IDs strictly `< target`.
    fn rank_below(&self, target: i64) -> u64 {
        let ci = self.chunks.partition_point(|c| c.last_end < target);
        let Some(chunk) = self.chunks.get(ci) else {
            return self.total_count;
        };
        if target <= chunk.first_start {
            return chunk.prefix_count;
        }
        let ri = chunk.runs.partition_point(|r| r.end < target);
        let run = chunk.runs[ri];
        if target <= run.start {
            run.prefix_count
        } else {
            let delta = (i128::from(target) - i128::from(run.start)) as u64;
            run.prefix_count + delta
        }
    }

    /// Number of existing IDs `<= target`.
    fn rank_le(&self, target: i64) -> u64 {
        let ci = self.chunks.partition_point(|c| c.last_end <= target);
        let Some(chunk) = self.chunks.get(ci) else {
            return self.total_count;
        };
        if target < chunk.first_start {
            return chunk.prefix_count;
        }
        let ri = chunk.runs.partition_point(|r| r.end <= target);
        let run = chunk.runs[ri];
        if target < run.start {
            run.prefix_count
        } else {
            let delta = (i128::from(target) - i128::from(run.start) + 1) as u64;
            run.prefix_count + delta
        }
    }

    /// Return `(start_rank, count)` of existing IDs inside inclusive `[bounds.min, bounds.max]`.
    fn range_ranks(&self, bounds: RandomBounds) -> (u64, u64) {
        if bounds.min > bounds.max || self.chunks.is_empty() {
            return (0, 0);
        }
        let start = self.rank_below(bounds.min);
        let end = self.rank_le(bounds.max);
        (start, end.saturating_sub(start))
    }

    /// Return the existing ID at 0-based global `rank` (`rank < self.total_count`).
    fn id_at_rank(&self, rank: u64) -> i64 {
        debug_assert!(rank < self.total_count);
        let ci = self.chunks.partition_point(|c| c.prefix_count <= rank) - 1;
        let chunk = &self.chunks[ci];
        let ri = chunk.runs.partition_point(|r| r.prefix_count <= rank) - 1;
        let run = chunk.runs[ri];
        let offset = rank - run.prefix_count;
        debug_assert!(u128::from(offset) < run.len_u128());
        (i128::from(run.start) + i128::from(offset)) as i64
    }

    /// Sample page `[offset, offset + limit)` in O(limit * log(runs)) without
    /// replacement from all existing IDs within `bounds`.
    pub(crate) fn sample_page(
        &self,
        seed: i64,
        bounds: RandomBounds,
        limit: i64,
        offset: i64,
    ) -> SampledPage {
        if limit <= 0 || offset < 0 || bounds.min > bounds.max {
            return SampledPage {
                ids: Vec::new(),
                has_more: false,
            };
        }
        let (start_rank, count) = self.range_ranks(bounds);
        let offset_u64 = offset as u64;
        if count == 0 || offset_u64 >= count {
            return SampledPage {
                ids: Vec::new(),
                has_more: false,
            };
        }
        let take = (count - offset_u64).min(limit as u64) as usize;
        let has_more = offset_u64 + (take as u64) < count;
        let ids = permute_ranks(seed, count, take, offset_u64)
            .into_iter()
            .map(|rel_rank| self.id_at_rank(start_rank + rel_rank))
            .collect();
        SampledPage { ids, has_more }
    }
}

/// Resolved directory snapshot paired with its full-rebuild generation and bounds.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedDirectory {
    pub(crate) dir: Arc<IdDirectory>,
    pub(crate) full_rebuild_gen: u64,
    pub(crate) bounds: RandomBounds,
}

#[derive(Debug, Clone)]
struct CachedIdDirectory {
    dir: Arc<IdDirectory>,
    /// Incremented ONLY on full rebuilds (preserved across incremental appends).
    full_rebuild_gen: u64,
    full_refreshed_at: Instant,
    /// Exact out-of-range lower edges (`bounds.min < live.min`) recently verified
    /// against Postgres. Only the exact probed edge hits cooldown, never distinct
    /// edges that may correspond to a newly visible row.
    confirmed_missing_mins: Vec<(i64, Instant)>,
    /// Exact out-of-range upper edges (`bounds.max > live.max`) recently verified
    /// against Postgres.
    confirmed_missing_maxs: Vec<(i64, Instant)>,
}

impl CachedIdDirectory {
    fn is_fresh(&self) -> bool {
        self.full_refreshed_at.elapsed() < ID_DIR_FULL_REFRESH_TTL
    }

    fn has_fresh_missing_edge(edges: &[(i64, Instant)], target: i64) -> bool {
        edges
            .iter()
            .any(|&(edge, at)| edge == target && at.elapsed() < ID_DIR_OUT_OF_RANGE_COOLDOWN)
    }

    fn record_missing_edge(edges: &mut Vec<(i64, Instant)>, target: i64, now: Instant) {
        edges.retain(|&(_, at)| at.elapsed() < ID_DIR_OUT_OF_RANGE_COOLDOWN);
        if let Some((_, at)) = edges.iter_mut().find(|(edge, _)| *edge == target) {
            *at = now;
            return;
        }
        if edges.len() >= MAX_CONFIRMED_MISSING_EDGES {
            edges.remove(0);
        }
        edges.push((target, now));
    }

    fn edge_covered_or_confirmed_missing(&self, bounds: RandomBounds) -> bool {
        if self.dir.covers(bounds) {
            return true;
        }
        let min_ok = self.dir.min_id().is_some_and(|min| min <= bounds.min)
            || Self::has_fresh_missing_edge(&self.confirmed_missing_mins, bounds.min);
        let max_ok = self.dir.max_id().is_some_and(|max| max >= bounds.max)
            || Self::has_fresh_missing_edge(&self.confirmed_missing_maxs, bounds.max);
        min_ok && max_ok
    }

    fn record_confirmed_missing(&mut self, now: Instant, requested: RandomBounds) {
        if !self.dir.min_id().is_some_and(|min| min <= requested.min) {
            Self::record_missing_edge(&mut self.confirmed_missing_mins, requested.min, now);
        }
        if !self.dir.max_id().is_some_and(|max| max >= requested.max) {
            Self::record_missing_edge(&mut self.confirmed_missing_maxs, requested.max, now);
        }
    }
}

/// Outcome of coalesced deletion recovery on [`IdDirectoryCache`].
pub(crate) enum RebuildOutcome<'a> {
    /// Another caller already completed a full rebuild after `stale_full_rebuild_gen`.
    Reused {
        dir: Arc<IdDirectory>,
        full_rebuild_gen: u64,
    },
    /// This caller ran a full rebuild inside a `REPEATABLE READ READ ONLY`
    /// transaction that remains open so the retry PK fetch executes against
    /// the exact same database snapshot.
    FreshTx {
        dir: Arc<IdDirectory>,
        tx: Transaction<'a, Postgres>,
    },
}

/// Snapshot-consistent retry transaction returned by
/// [`IdDirectoryCache::open_consistent_retry_tx`].
pub(crate) struct ConsistentRetryTx<'a> {
    pub(crate) dir: Arc<IdDirectory>,
    pub(crate) tx: Transaction<'a, Postgres>,
    /// True when `dir` was reused from a newer coalesced full rebuild rather
    /// than streamed inside `tx`, so the caller must verify all sampled IDs
    /// exist in `tx` and rebuild inside `tx` only if another deletion raced.
    pub(crate) reused_dir: bool,
}

/// Concurrent, single-flight cache of a table's [`IdDirectory`].
#[derive(Debug, Default)]
pub(crate) struct IdDirectoryCache {
    state: RwLock<Option<CachedIdDirectory>>,
    refresh_lock: Mutex<()>,
    next_full_rebuild_gen: AtomicU64,
}

impl IdDirectoryCache {
    pub(crate) fn new() -> Self {
        Self {
            state: RwLock::new(None),
            refresh_lock: Mutex::new(()),
            next_full_rebuild_gen: AtomicU64::new(1),
        }
    }

    fn alloc_full_rebuild_gen(&self) -> u64 {
        self.next_full_rebuild_gen.fetch_add(1, Ordering::Relaxed)
    }

    /// Resolve `bounds` (live `MIN(id)..=MAX(id)` when `None`, or the caller's
    /// pinned snapshot when `Some`) and return an up-to-date [`ResolvedDirectory`].
    pub(crate) async fn resolve_and_load(
        &self,
        pool: &PgPool,
        table: RandomTable,
        requested_bounds: Option<RandomBounds>,
    ) -> anyhow::Result<Option<ResolvedDirectory>> {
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
    ) -> anyhow::Result<Option<ResolvedDirectory>> {
        if let Some(resolved) = self.try_cached_for_pinned(bounds).await {
            return Ok(Some(resolved));
        }

        let _guard = self.refresh_lock.lock().await;
        if let Some(resolved) = self.try_cached_for_pinned(bounds).await {
            return Ok(Some(resolved));
        }

        let existing = self.state.read().await.clone();
        if let Some(mut cached) = existing
            && cached.is_fresh()
        {
            match fetch_table_bounds(pool, table).await? {
                None => {
                    let now = Instant::now();
                    let (full_rebuild_gen, mut entry) = if cached.dir.min_id().is_none() {
                        // Already cached empty: retain unexpired confirmed-missing
                        // edge cooldowns and avoid bumping `full_rebuild_gen`.
                        let rebuild_gen = cached.full_rebuild_gen;
                        (rebuild_gen, cached)
                    } else {
                        let rebuild_gen = self.alloc_full_rebuild_gen();
                        let entry = CachedIdDirectory {
                            dir: Arc::new(IdDirectory::default()),
                            full_rebuild_gen: rebuild_gen,
                            full_refreshed_at: now,
                            confirmed_missing_mins: Vec::new(),
                            confirmed_missing_maxs: Vec::new(),
                        };
                        (rebuild_gen, entry)
                    };
                    entry.record_confirmed_missing(now, bounds);
                    let dir = Arc::clone(&entry.dir);
                    *self.state.write().await = Some(entry);
                    return Ok(Some(ResolvedDirectory {
                        dir,
                        full_rebuild_gen,
                        bounds,
                    }));
                }
                Some(live)
                    if cached.dir.min_id() == Some(live.min)
                        && cached.dir.max_id() == Some(live.max) =>
                {
                    let now = Instant::now();
                    cached.record_confirmed_missing(now, bounds);
                    let dir = Arc::clone(&cached.dir);
                    let full_rebuild_gen = cached.full_rebuild_gen;
                    *self.state.write().await = Some(cached);
                    return Ok(Some(ResolvedDirectory {
                        dir,
                        full_rebuild_gen,
                        bounds,
                    }));
                }
                Some(live)
                    if cached.dir.min_id() == Some(live.min)
                        && cached.dir.max_id().is_some_and(|m| live.max > m) =>
                {
                    let prev_max = cached.dir.max_id().expect("checked above");
                    let updated = Arc::new(
                        stream_append_runs_after(pool, table, &cached.dir, prev_max).await?,
                    );
                    let now = Instant::now();
                    let mut entry = CachedIdDirectory {
                        dir: Arc::clone(&updated),
                        full_rebuild_gen: cached.full_rebuild_gen,
                        full_refreshed_at: cached.full_refreshed_at,
                        confirmed_missing_mins: cached.confirmed_missing_mins,
                        confirmed_missing_maxs: Vec::new(),
                    };
                    entry.record_confirmed_missing(now, bounds);
                    let full_rebuild_gen = entry.full_rebuild_gen;
                    *self.state.write().await = Some(entry);
                    return Ok(Some(ResolvedDirectory {
                        dir: updated,
                        full_rebuild_gen,
                        bounds,
                    }));
                }
                Some(_) => {
                    // Lower bound shifted, upper bound shrank, or cache was empty: full rebuild.
                }
            }
        }

        let (dir, full_rebuild_gen) = self.reload_locked(pool, table, Some(bounds)).await?;
        Ok(Some(ResolvedDirectory {
            dir,
            full_rebuild_gen,
            bounds,
        }))
    }

    async fn load_for_live_bounds(
        &self,
        pool: &PgPool,
        table: RandomTable,
    ) -> anyhow::Result<Option<ResolvedDirectory>> {
        let pre_probe_full_gen = self.state.read().await.as_ref().map(|c| c.full_rebuild_gen);
        let Some(live) = fetch_table_bounds(pool, table).await? else {
            // If a previously non-empty directory is cached, confirm emptiness
            // under `refresh_lock` before clearing it so a subsequent
            // repopulation with the same min/max cannot hit stale interior runs.
            if self
                .state
                .read()
                .await
                .as_ref()
                .is_some_and(|c| c.dir.min_id().is_some())
            {
                let _guard = self.refresh_lock.lock().await;
                if fetch_table_bounds(pool, table).await?.is_none() {
                    let now = Instant::now();
                    let full_rebuild_gen = self.alloc_full_rebuild_gen();
                    *self.state.write().await = Some(CachedIdDirectory {
                        dir: Arc::new(IdDirectory::default()),
                        full_rebuild_gen,
                        full_refreshed_at: now,
                        confirmed_missing_mins: Vec::new(),
                        confirmed_missing_maxs: Vec::new(),
                    });
                }
            }
            return Ok(None);
        };

        if let Some(resolved) = self.try_cached_for_live(live).await {
            return Ok(Some(resolved));
        }

        let _guard = self.refresh_lock.lock().await;
        if let Some(resolved) = self.try_cached_for_live(live).await {
            return Ok(Some(resolved));
        }

        let existing = self.state.read().await.clone();
        // If our pre-lock probe proved that an edge of this *exact* cached
        // generation disappeared (shrink), honor that shrink and force a full
        // rebuild even if a later append pushed `MAX(id)` back up.
        let observed_shrink_on_same_gen = existing.as_ref().is_some_and(|cached| {
            pre_probe_full_gen == Some(cached.full_rebuild_gen)
                && (cached.dir.min_id().is_some_and(|m| live.min > m)
                    || cached.dir.max_id().is_some_and(|m| live.max < m))
        });

        if !observed_shrink_on_same_gen
            && let Some(cached) = existing
            && cached.is_fresh()
        {
            let effective_live = if cached.dir.min_id() != Some(live.min)
                || cached.dir.max_id().is_some_and(|m| m > live.max)
            {
                match fetch_table_bounds(pool, table).await? {
                    Some(refreshed) => refreshed,
                    None => {
                        let now = Instant::now();
                        let full_rebuild_gen = self.alloc_full_rebuild_gen();
                        *self.state.write().await = Some(CachedIdDirectory {
                            dir: Arc::new(IdDirectory::default()),
                            full_rebuild_gen,
                            full_refreshed_at: now,
                            confirmed_missing_mins: Vec::new(),
                            confirmed_missing_maxs: Vec::new(),
                        });
                        return Ok(None);
                    }
                }
            } else {
                live
            };

            if cached.dir.min_id() == Some(effective_live.min) {
                if cached.dir.max_id() == Some(effective_live.max) {
                    return Ok(Some(ResolvedDirectory {
                        dir: cached.dir,
                        full_rebuild_gen: cached.full_rebuild_gen,
                        bounds: effective_live,
                    }));
                }
                if let Some(prev_max) = cached.dir.max_id()
                    && effective_live.max > prev_max
                {
                    let updated = Arc::new(
                        stream_append_runs_after(pool, table, &cached.dir, prev_max).await?,
                    );
                    let resolved = updated.bounds().unwrap_or(effective_live);
                    let full_rebuild_gen = cached.full_rebuild_gen;
                    *self.state.write().await = Some(CachedIdDirectory {
                        dir: Arc::clone(&updated),
                        full_rebuild_gen,
                        full_refreshed_at: cached.full_refreshed_at,
                        confirmed_missing_mins: cached.confirmed_missing_mins,
                        confirmed_missing_maxs: Vec::new(),
                    });
                    return Ok(Some(ResolvedDirectory {
                        dir: updated,
                        full_rebuild_gen,
                        bounds: resolved,
                    }));
                }
            }
        }

        let (dir, full_rebuild_gen) = self.reload_locked(pool, table, None).await?;
        Ok(dir.bounds().map(|bounds| ResolvedDirectory {
            dir,
            full_rebuild_gen,
            bounds,
        }))
    }

    async fn try_newer_full_rebuild(
        &self,
        stale_full_rebuild_gen: u64,
    ) -> Option<(Arc<IdDirectory>, u64)> {
        let guard = self.state.read().await;
        let cached = guard.as_ref()?;
        if cached.full_rebuild_gen > stale_full_rebuild_gen {
            Some((Arc::clone(&cached.dir), cached.full_rebuild_gen))
        } else {
            None
        }
    }

    /// Coalesced full-directory recovery after a primary-key lookup misses a
    /// deleted row. Incremental appends do NOT advance `full_rebuild_gen`, so
    /// they can never suppress a deletion repair.
    pub(crate) async fn recover_after_miss<'a>(
        &self,
        pool: &'a PgPool,
        table: RandomTable,
        stale_full_rebuild_gen: u64,
    ) -> anyhow::Result<RebuildOutcome<'a>> {
        if let Some((dir, full_rebuild_gen)) =
            self.try_newer_full_rebuild(stale_full_rebuild_gen).await
        {
            return Ok(RebuildOutcome::Reused {
                dir,
                full_rebuild_gen,
            });
        }
        let _guard = self.refresh_lock.lock().await;
        if let Some((dir, full_rebuild_gen)) =
            self.try_newer_full_rebuild(stale_full_rebuild_gen).await
        {
            return Ok(RebuildOutcome::Reused {
                dir,
                full_rebuild_gen,
            });
        }
        let (dir, tx) = self.rebuild_tx_locked(pool, table).await?;
        Ok(RebuildOutcome::FreshTx { dir, tx })
    }

    /// Open a snapshot-consistent retry transaction while coalescing full
    /// rebuilds when multiple waiters missed the same `stale_full_rebuild_gen`.
    ///
    /// If another waiter already published a newer full rebuild, returns that
    /// directory with `reused_dir = true` and a fresh `REPEATABLE READ`
    /// transaction without re-scanning the table; otherwise performs one full
    /// rebuild inside the returned transaction (`reused_dir = false`).
    pub(crate) async fn open_consistent_retry_tx<'a>(
        &self,
        pool: &'a PgPool,
        table: RandomTable,
        stale_full_rebuild_gen: u64,
    ) -> anyhow::Result<ConsistentRetryTx<'a>> {
        let guard = self.refresh_lock.lock().await;
        if let Some((dir, _)) = self.try_newer_full_rebuild(stale_full_rebuild_gen).await {
            drop(guard);
            let mut tx = safety::begin_repeatable_read_tx(pool).await?;
            tx.execute(ID_DIR_STATEMENT_TIMEOUT_SQL).await?;
            return Ok(ConsistentRetryTx {
                dir,
                tx,
                reused_dir: true,
            });
        }
        let (dir, tx) = self.rebuild_tx_locked(pool, table).await?;
        Ok(ConsistentRetryTx {
            dir,
            tx,
            reused_dir: false,
        })
    }

    /// Publish a fallback rebuild ONLY after the caller has committed/dropped
    /// its DB transaction (never awaiting `refresh_lock` while holding a pooled
    /// connection) and ONLY if the cached `Arc<IdDirectory>` is still pointer-
    /// identical to `expected_prev` (so neither a newer rebuild nor a newer
    /// incremental append is ever overwritten).
    pub(crate) async fn publish_if_unchanged(
        &self,
        dir: Arc<IdDirectory>,
        expected_prev: &Arc<IdDirectory>,
    ) {
        let _guard = self.refresh_lock.lock().await;
        let unchanged = self
            .state
            .read()
            .await
            .as_ref()
            .is_some_and(|c| Arc::ptr_eq(&c.dir, expected_prev));
        if unchanged {
            let full_rebuild_gen = self.alloc_full_rebuild_gen();
            let now = Instant::now();
            *self.state.write().await = Some(CachedIdDirectory {
                dir,
                full_rebuild_gen,
                full_refreshed_at: now,
                confirmed_missing_mins: Vec::new(),
                confirmed_missing_maxs: Vec::new(),
            });
        }
    }

    async fn rebuild_tx_locked<'a>(
        &self,
        pool: &'a PgPool,
        table: RandomTable,
    ) -> anyhow::Result<(Arc<IdDirectory>, Transaction<'a, Postgres>)> {
        let mut tx = safety::begin_repeatable_read_tx(pool).await?;
        tx.execute(ID_DIR_STATEMENT_TIMEOUT_SQL).await?;
        let dir = Arc::new(stream_all_runs_in_tx(&mut tx, table).await?);
        let full_rebuild_gen = self.alloc_full_rebuild_gen();
        let now = Instant::now();
        *self.state.write().await = Some(CachedIdDirectory {
            dir: Arc::clone(&dir),
            full_rebuild_gen,
            full_refreshed_at: now,
            confirmed_missing_mins: Vec::new(),
            confirmed_missing_maxs: Vec::new(),
        });
        Ok((dir, tx))
    }

    async fn try_cached_for_pinned(&self, bounds: RandomBounds) -> Option<ResolvedDirectory> {
        let guard = self.state.read().await;
        let cached = guard.as_ref()?;
        if cached.is_fresh() && cached.edge_covered_or_confirmed_missing(bounds) {
            return Some(ResolvedDirectory {
                dir: Arc::clone(&cached.dir),
                full_rebuild_gen: cached.full_rebuild_gen,
                bounds,
            });
        }
        None
    }

    async fn try_cached_for_live(&self, live: RandomBounds) -> Option<ResolvedDirectory> {
        let guard = self.state.read().await;
        let cached = guard.as_ref()?;
        if cached.is_fresh()
            && cached.dir.min_id() == Some(live.min)
            && cached.dir.max_id() == Some(live.max)
        {
            return Some(ResolvedDirectory {
                dir: Arc::clone(&cached.dir),
                full_rebuild_gen: cached.full_rebuild_gen,
                bounds: live,
            });
        }
        None
    }

    async fn reload_locked(
        &self,
        pool: &PgPool,
        table: RandomTable,
        pinned_request: Option<RandomBounds>,
    ) -> anyhow::Result<(Arc<IdDirectory>, u64)> {
        let mut tx = safety::begin_repeatable_read_tx(pool).await?;
        tx.execute(ID_DIR_STATEMENT_TIMEOUT_SQL).await?;
        let dir = Arc::new(stream_all_runs_in_tx(&mut tx, table).await?);
        tx.commit().await?;

        let full_rebuild_gen = self.alloc_full_rebuild_gen();
        let now = Instant::now();
        let mut entry = CachedIdDirectory {
            dir: Arc::clone(&dir),
            full_rebuild_gen,
            full_refreshed_at: now,
            confirmed_missing_mins: Vec::new(),
            confirmed_missing_maxs: Vec::new(),
        };
        if let Some(bounds) = pinned_request {
            entry.record_confirmed_missing(now, bounds);
        }
        *self.state.write().await = Some(entry);
        Ok((dir, full_rebuild_gen))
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

pub(crate) async fn stream_all_runs_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    table: RandomTable,
) -> anyhow::Result<IdDirectory> {
    let mut dir = IdDirectory::default();
    let mut stream = sqlx::query(table.load_runs_sql()).fetch(&mut **tx);
    while let Some(row) = stream.try_next().await? {
        let start: i64 = row.try_get("run_start")?;
        let end: i64 = row.try_get("run_end")?;
        dir.push_run(start, end)?;
    }
    Ok(dir)
}

async fn stream_append_runs_after(
    pool: &PgPool,
    table: RandomTable,
    base: &IdDirectory,
    after_id: i64,
) -> anyhow::Result<IdDirectory> {
    let mut tx = safety::begin_repeatable_read_tx(pool).await?;
    tx.execute(ID_DIR_STATEMENT_TIMEOUT_SQL).await?;
    let mut dir = base.clone();
    {
        let mut stream = sqlx::query(table.load_runs_after_sql())
            .bind(after_id)
            .fetch(&mut *tx);
        while let Some(row) = stream.try_next().await? {
            let start: i64 = row.try_get("run_start")?;
            let end: i64 = row.try_get("run_end")?;
            dir.push_run(start, end)?;
        }
    }
    tx.commit().await?;
    Ok(dir)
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
        let mut all_ids: Vec<i64> = (1..=80).collect();
        let post_gap_ids: [i64; 20] = [
            100_000, 100_001, 250_000, 500_000, 500_001, 1_000_000, 1_500_000, 2_000_000,
            2_000_001, 3_000_000, 4_000_000, 5_000_000, 6_000_000, 7_000_000, 8_000_000,
            9_000_000, 10_000_000, 10_000_001, 15_000_000, 25_000_000,
        ];
        all_ids.extend_from_slice(&post_gap_ids);
        let dir = IdDirectory::from_runs(runs_from_sorted_ids(&all_ids)).unwrap();
        let bounds = dir.bounds().unwrap();
        assert_eq!(
            bounds,
            RandomBounds {
                min: 1,
                max: 25_000_000
            }
        );

        let num_seeds = 4_000_i64;
        let page_size = 10_i64;
        let mut hits: HashMap<i64, usize> = all_ids.iter().map(|&id| (id, 0)).collect();
        let mut pos0_hits: HashMap<i64, usize> = all_ids.iter().map(|&id| (id, 0)).collect();

        for s in 0..num_seeds {
            let seed = mix64(s as u64 ^ 0x517c_c1b7_2722_0a95) as i64;
            let page = dir.sample_page(seed, bounds, page_size, 0);
            assert_eq!(page.ids.len(), page_size as usize);
            assert!(page.has_more);
            *pos0_hits.get_mut(&page.ids[0]).unwrap() += 1;
            for id in page.ids {
                *hits.get_mut(&id).unwrap() += 1;
            }
        }

        let expected = (num_seeds * page_size) as f64 / all_ids.len() as f64;
        let chi_sq: f64 = hits
            .values()
            .map(|&obs| {
                let diff = obs as f64 - expected;
                diff * diff / expected
            })
            .sum();
        assert!(chi_sq < 180.0, "non-uniform hit distribution: chi_sq={chi_sq:.1}");
        for &boundary in &[1_i64, 42, 100_000, 10_000_000, 25_000_000] {
            let c = hits[&boundary];
            assert!((300..=500).contains(&c), "ID {boundary} hit {c} times");
        }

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
    fn pinned_url_is_stable_across_growth_and_chunked_append_shares_historical_chunks() {
        let initial_run_count = (RUN_CHUNK_CAP + 25) as i64;
        let mut dir = IdDirectory::default();
        for i in 0..initial_run_count {
            let id = i * 3 + 1;
            dir.push_run(id, id).unwrap();
        }
        assert_eq!(dir.chunks.len(), 2);
        let bounds = dir.bounds().unwrap();
        let page0 = dir.sample_page(777, bounds, 50, 0);
        let page1 = dir.sample_page(777, bounds, 50, 50);
        assert!(page0.has_more && page1.has_more);

        // Exhaustive pagination covers every existing ID exactly once and sets has_more=false on last page.
        let mut seen = BTreeSet::new();
        let mut offset = 0_i64;
        loop {
            let page = dir.sample_page(777, bounds, 50, offset);
            for id in &page.ids {
                assert!(seen.insert(*id), "duplicate ID {id} across pages");
            }
            if !page.has_more {
                break;
            }
            offset += 50;
        }
        assert_eq!(seen.len(), initial_run_count as usize);

        // Append a new tail run to a clone: historical chunk 0 must be shared by Arc::ptr_eq!
        let mut grown = dir.clone();
        let next_start = bounds.max + 1;
        grown.push_run(next_start, next_start + 100).unwrap();
        grown.push_run(next_start + 500, next_start + 600).unwrap();
        assert!(
            Arc::ptr_eq(&dir.chunks[0], &grown.chunks[0]),
            "historical chunk must be shared without copying on tail append"
        );

        // Pinned snapshot pages remain bit-for-bit identical after growth.
        assert_eq!(grown.sample_page(777, bounds, 50, 0), page0);
        assert_eq!(grown.sample_page(777, bounds, 50, 50), page1);
    }

    #[test]
    fn pinned_bounds_cooldown_applies_only_to_the_exact_checked_edge() {
        let now = Instant::now();
        let dir = Arc::new(IdDirectory::from_runs([(10, 100)]).unwrap());
        let mut entry = CachedIdDirectory {
            dir,
            full_rebuild_gen: 1,
            full_refreshed_at: now,
            confirmed_missing_mins: Vec::new(),
            confirmed_missing_maxs: Vec::new(),
        };

        // Normal covered bounds are served immediately.
        assert!(entry.edge_covered_or_confirmed_missing(RandomBounds { min: 10, max: 100 }));
        assert!(entry.edge_covered_or_confirmed_missing(RandomBounds { min: 20, max: 80 }));

        // Freshly created entry never suppresses uncovered edges.
        assert!(!entry.edge_covered_or_confirmed_missing(RandomBounds { min: 10, max: 101 }));
        assert!(!entry.edge_covered_or_confirmed_missing(RandomBounds { min: 5, max: 100 }));

        // Confirming max=101 missing suppresses repeated max=101, NOT distinct max=102!
        entry.record_confirmed_missing(now, RandomBounds { min: 10, max: 101 });
        assert!(entry.edge_covered_or_confirmed_missing(RandomBounds { min: 10, max: 101 }));
        assert!(!entry.edge_covered_or_confirmed_missing(RandomBounds { min: 10, max: 102 }));
        assert!(!entry.edge_covered_or_confirmed_missing(RandomBounds { min: 10, max: 999_999 }));

        // Confirming min=5 missing suppresses repeated min=5, NOT distinct min=4 or min=1!
        entry.record_confirmed_missing(now, RandomBounds { min: 5, max: 100 });
        assert!(entry.edge_covered_or_confirmed_missing(RandomBounds { min: 5, max: 100 }));
        assert!(!entry.edge_covered_or_confirmed_missing(RandomBounds { min: 4, max: 100 }));
        assert!(!entry.edge_covered_or_confirmed_missing(RandomBounds { min: 1, max: 100 }));

        // On an empty directory, recording a second pinned URL must retain the first's edges.
        let mut empty_entry = CachedIdDirectory {
            dir: Arc::new(IdDirectory::default()),
            full_rebuild_gen: 1,
            full_refreshed_at: now,
            confirmed_missing_mins: Vec::new(),
            confirmed_missing_maxs: Vec::new(),
        };
        let pin_a = RandomBounds { min: 1, max: 500 };
        let pin_b = RandomBounds { min: 1, max: 900 };
        empty_entry.record_confirmed_missing(now, pin_a);
        empty_entry.record_confirmed_missing(now, pin_b);
        assert!(empty_entry.edge_covered_or_confirmed_missing(pin_a));
        assert!(empty_entry.edge_covered_or_confirmed_missing(pin_b));
        assert!(!empty_entry.edge_covered_or_confirmed_missing(RandomBounds { min: 1, max: 700 }));
    }

    #[test]
    fn id_directory_handles_extreme_i64_bounds_and_partial_slices_without_overflow() {
        let dir = IdDirectory::from_runs([
            (i64::MIN, i64::MIN + 2),
            (-5, 5),
            (100, 100),
            (i64::MAX - 2, i64::MAX),
        ])
        .unwrap();
        let full_bounds = RandomBounds {
            min: i64::MIN,
            max: i64::MAX,
        };
        assert!(dir.covers(full_bounds));
        let all = dir.sample_page(42, full_bounds, 50, 0);
        assert_eq!(all.ids.len(), 18);
        assert!(!all.has_more);

        // Multi-million-row contiguous run samples in O(limit) without iterating the range.
        let huge = IdDirectory::from_runs([(1, 10_000_000)]).unwrap();
        let huge_page = huge.sample_page(123, RandomBounds { min: 1, max: 10_000_000 }, 50, 0);
        assert_eq!(huge_page.ids.len(), 50);
        assert!(huge_page.has_more);

        let mid = dir.sample_page(99, RandomBounds { min: -2, max: 2 }, 50, 0);
        assert_eq!(
            mid.ids.into_iter().collect::<BTreeSet<_>>(),
            (-2..=2).collect::<BTreeSet<_>>()
        );
        assert!(
            dir.sample_page(99, RandomBounds { min: 6, max: 99 }, 50, 0)
                .ids
                .is_empty()
        );
        assert_eq!(
            dir.sample_page(
                99,
                RandomBounds {
                    min: i64::MAX,
                    max: i64::MAX,
                },
                50,
                0
            )
            .ids,
            vec![i64::MAX]
        );
    }

    #[test]
    fn id_run_loader_sql_contracts_are_streaming_overflow_safe_and_unbiased() {
        assert_eq!(ID_DIR_STATEMENT_TIMEOUT_SQL, "SET LOCAL statement_timeout = '30s'");
        for (label, sql, has_after_filter) in [
            ("posts_full", LOAD_POSTS_ID_RUNS_SQL, false),
            ("posts_after", LOAD_POSTS_ID_RUNS_AFTER_SQL, true),
            ("images_full", LOAD_IMAGES_ID_RUNS_SQL, false),
            ("images_after", LOAD_IMAGES_ID_RUNS_AFTER_SQL, true),
        ] {
            let upper = sql.to_ascii_uppercase();
            assert!(!upper.contains("RANDOM()"), "{label} must not full-scan with RANDOM()");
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
            assert_eq!(sql.contains("WHERE id > $1"), has_after_filter);
        }
    }
}
