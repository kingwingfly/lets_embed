use std::{
    collections::{HashMap, HashSet},
    io::Cursor,
    iter::repeat,
    path::PathBuf,
    sync::{Arc, LazyLock},
    thread::available_parallelism,
    time::Duration,
};

use anyhow::{bail, ensure};
use clap::Parser;
use futures::{StreamExt, TryFutureExt as _, stream};
use opendal::{
    Operator,
    layers::{RetryLayer, TimeoutLayer},
    raw::{
        Service,
        oio::{Read as _, ReadStream as _},
    },
    services::{Fs, Http, S3},
};
use opentelemetry::{
    global,
    metrics::{Counter, Histogram},
};
use ort::session::Session;
use pgvector::HalfVector;
use sqlx::postgres::PgPool;
use starve_not::{Decision, DrainBounded, Gate, IdleProbe, Pacer, Policy, Ticket};
use tokio::{
    sync::mpsc,
    task::{JoinError, JoinSet},
};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, field::Empty};
use wd_tagger::Tag;

use crate::phase::{Phase, Tracker};

#[derive(Debug, Parser)]
#[clap(version)]
pub struct EmbedCli {
    /// storage url of image data directory: e.g. `fs:./images`, `http://127.0.0.1:3000/path/to/images`,
    /// leave none to use s3/r2
    #[arg(short, long)]
    storage: Option<url::Url>,

    /// wd-tagger onnx model path
    #[arg(
        long,
        alias = "wd",
        default_value = "models/wd-eva02-large-tagger-v3/onnx/model.onnx"
    )]
    wd_tagger_model: PathBuf,

    /// wd-tagger selected tags csv
    #[arg(
        long,
        alias = "tags",
        default_value = "models/wd-eva02-large-tagger-v3/selected_tags.csv"
    )]
    selected_tags: PathBuf,

    /// wd-tagger top_k (retained for CLI compatibility; Policy v3 persists all tags >= `--min-persisted-score`)
    #[arg(long, alias = "tk", default_value_t = 36)]
    top_k: usize,

    /// wd-tagger threshold for general tags (retained for CLI compatibility)
    #[arg(long, alias = "gth", default_value_t = 0.3)]
    general_threshold: f32,

    /// wd-tagger threshold for character tags (retained for CLI compatibility)
    #[arg(long, alias = "cth", default_value_t = 0.75)]
    character_threshold: f32,

    /// Policy v3 minimum persisted tag score floor in `(0.0, 1.0]`. Every tag with
    /// `score >= min_persisted_score` is stored without `top_k` truncation, alongside
    /// all 4 category-9 rating tags and all 20 built-in safety tags unconditionally.
    #[arg(
        long,
        default_value_t = wd_tagger::DEFAULT_MIN_PERSISTED_SCORE,
        value_parser = parse_min_persisted_score
    )]
    min_persisted_score: f32,

    /// CLIP vision onnx model path
    #[arg(
        long,
        alias = "cv",
        default_value = "models/siglip2-so400m-patch14-384/onnx/vision_model.onnx"
    )]
    clip_vision_model: PathBuf,

    /// DINOv3 onnx model path
    #[arg(
        long,
        alias = "dn",
        default_value = "models/dinov3-vitb16-pretrain-lvd1689m/onnx/model.onnx"
    )]
    dinov3_model: PathBuf,

    /// images per inference batch fed to the device
    #[arg(long, alias = "bs", default_value_t = 4)]
    batch_size: usize,

    /// target (seconds) for draining claimed images after SIGINT; the number of images in flight
    /// grows while the device starves, but not past what completes within this, or within 1.5×
    /// the fastest observed per-image time when that alone is longer
    #[arg(long, alias = "drain", default_value_t = 10)]
    max_drain_secs: u64,

    /// per-IO timeout (seconds) for remote storage reads
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
    io_timeout_secs: u64,

    /// seconds after which an image still `processing` counts as stranded (its worker crashed or
    /// failed mid-flight) and any worker may claim it again; keep well above the worst-case time
    /// an image spends claimed (retried downloads plus drain)
    #[arg(long, alias = "reclaim", default_value_t = 1800, value_parser = clap::value_parser!(u64).range(1..))]
    reclaim_after_secs: u64,

    /// whether to quit if `SELECT ... FOR UPDATE SKIP LOCKED` got no record
    #[arg(long, alias = "nq")]
    no_quit_while_empty: bool,

    /// extra canonical WD-Tagger tag names to always persist regardless of `top_k` and
    /// `general_threshold` (in addition to category-9 rating tags and built-in safety presets)
    #[arg(long, value_delimiter = ',')]
    safety_tags: Vec<String>,

    /// backfill mode: re-run WD-Tagger only on already-`completed` images that are missing any
    /// category-9 rating tag (`general`, `sensitive`, `questionable`, `explicit`), upserting
    /// rating and safety tags without modifying embeddings or image status
    #[arg(long)]
    retag_safety: bool,
}

fn parse_min_persisted_score(raw: &str) -> Result<f32, String> {
    let v: f32 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid min-persisted-score '{raw}'"))?;
    if !v.is_finite() || v <= 0.0 || v > 1.0 {
        return Err(format!(
            "min-persisted-score {v} must be finite and in (0.0, 1.0]"
        ));
    }
    Ok(v)
}

#[derive(Debug)]
struct Config {
    endpoint: String,
    bucket: String,
    key_id: String,
    secret: String,
    region: String,
}

impl Config {
    fn new() -> Result<Self, dotenvy::Error> {
        dotenvy::dotenv().ok();
        Ok(Self {
            endpoint: dotenvy::var("R2_ENDPOINT").or_else(|_| dotenvy::var("S3_ENDPOINT"))?,
            bucket: dotenvy::var("R2_BUCKET").or_else(|_| dotenvy::var("S3_BUCKET"))?,
            key_id: dotenvy::var("R2_KEY_ID").or_else(|_| dotenvy::var("S3_KEY_ID"))?,
            secret: dotenvy::var("R2_SECRET_KEY").or_else(|_| dotenvy::var("S3_SECRET_KEY"))?,
            region: dotenvy::var("R2_REGION")
                .or_else(|_| dotenvy::var("S3_REGION"))
                .unwrap_or("auto".to_string()),
        })
    }
}

impl EmbedCli {
    pub async fn run(self, cancel: CancellationToken) -> anyhow::Result<()> {
        let pool = PgPool::connect(&dotenvy::var("DATABASE_URL")?).await?;
        let io_timeout = Duration::from_secs(self.io_timeout_secs);

        let op = match self.storage {
            Some(url) => match url.scheme() {
                "fs" | "file" => {
                    let root = url.path();
                    tracing::info!(dal = "fs", root, "building OpenDAL");
                    let fs = Fs::default().root(root);
                    Operator::new(fs)?
                }
                "http" | "https" => {
                    let endpoint = url.as_str();
                    tracing::info!(dal = "http", endpoint, "building OpenDAL");
                    let http = Http::default().endpoint(endpoint);
                    Operator::new(http)?
                }
                _ => bail!("Unsupported storage"),
            },
            None => {
                let config = Config::new()?;
                tracing::info!(dal = "r2/s3", config.endpoint, "building OpenDAL");
                Operator::new(
                    S3::default()
                        .endpoint(&config.endpoint)
                        .bucket(&config.bucket)
                        .region(&config.region)
                        .access_key_id(&config.key_id)
                        .secret_access_key(&config.secret),
                )?
            }
        }
        .layer(TimeoutLayer::new().with_io_timeout(io_timeout))
        .layer(
            RetryLayer::new()
                .with_max_times(3)
                .with_min_delay(Duration::from_millis(200))
                .with_max_delay(Duration::from_secs(10))
                .with_jitter(),
        );

        let tags = wd_tagger::tags(self.selected_tags)?;
        let vocab_digest = Arc::new(wd_tagger::compute_vocab_digest(&tags));
        let min_persisted_score = self.min_persisted_score;
        let _ = (self.top_k, self.general_threshold, self.character_threshold);
        let tags = tags.leak::<'static>();

        let mut safety_tag_set = wd_tagger::default_safety_tag_set();
        for tag in self.safety_tags {
            let trimmed = tag.trim();
            if !trimmed.is_empty() {
                safety_tag_set.insert(trimmed.to_string());
            }
        }
        let always_keep_tags = Arc::new(safety_tag_set);

        let ort_env = ort::init().with_name("embed").build()?;
        let wd_tagger_session = wd_tagger::model_with_env(&ort_env, self.wd_tagger_model)?;

        if self.retag_safety {
            return run_retag_safety(
                pool,
                op,
                wd_tagger_session,
                tags,
                always_keep_tags,
                RetagParams {
                    min_persisted_score,
                    vocab_digest,
                    batch_size: self.batch_size.max(1),
                },
                cancel,
            )
            .await;
        }

        let clip_vision_session = siglip2::model_with_env(&ort_env, self.clip_vision_model)?;
        let dinov3_session = dinov3::model_with_env(&ort_env, self.dinov3_model)?;

        let batch_size = self.batch_size.max(1);
        let decode_concurrency = available_parallelism().map(|num| num.get()).unwrap_or(1);

        let floor = 2 * batch_size;
        let gate = Gate::new(floor);
        let device = IdleProbe::new();
        let policy = DrainBounded::builder()
            .floor(floor)
            .drain_target(Duration::from_secs(self.max_drain_secs))
            .build();
        let pacer = Pacer::builder(&gate, policy)
            .probe(&device)
            .on_decision(report_decisions())
            .build()
            .spawn();

        let mut jhs = JoinSet::new();

        let (tx, rx) = mpsc::channel(1);
        jhs.spawn(fetch_batch(
            pool.clone(),
            gate.clone(),
            tx,
            Duration::from_secs(self.reclaim_after_secs),
            self.no_quit_while_empty,
            cancel,
        ));
        // room for every in-progress decode plus two batches, so decoding never waits on the device
        let (tx, rx_) = mpsc::channel(decode_concurrency + 2 * batch_size);
        jhs.spawn(convert_image(op, rx, tx, decode_concurrency));
        // `record` merges whatever queues here into its next write, so let `infer` run ahead
        let (tx, rx__) = mpsc::channel(32);
        jhs.spawn_blocking(move || {
            infer(
                wd_tagger_session,
                tags,
                always_keep_tags,
                min_persisted_score,
                clip_vision_session,
                dinov3_session,
                batch_size,
                rx_,
                tx,
                device,
            )
        });
        jhs.spawn(record(pool, rx__, min_persisted_score, vocab_digest));

        let mut failure: Option<Result<anyhow::Error, JoinError>> = None;
        while let Some(res) = jhs.join_next().await {
            let err = match res {
                Ok(Ok(())) => continue,
                Ok(Err(e)) => Ok(e),
                Err(e) => Err(e),
            };
            gate.close();
            if failure.as_ref().is_none_or(|f| f.is_ok() && err.is_err()) {
                failure = Some(err);
            }
        }
        drop(pacer);

        match failure {
            None => Ok(()),
            Some(Ok(e)) => Err(e),
            Some(Err(e)) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Some(Err(e)) => Err(e.into()),
        }
    }
}

/// Log each pacer decision, and export it as `embed.pacer.*` gauges.
fn report_decisions() -> impl FnMut(&Decision, &DrainBounded) + Send + 'static {
    let meter = global::meter("embed");
    let limit = meter
        .f64_gauge("embed.pacer.limit")
        .with_description("in-flight limit")
        .build();
    let in_flight = meter
        .f64_gauge("embed.pacer.in_flight")
        .with_description("images in flight")
        .build();
    // one gauge per value the policy reports, such as `embed.pacer.residence`
    let mut diagnostics = HashMap::new();
    move |d: &Decision, policy: &DrainBounded| {
        let explained = policy.diagnostics();
        tracing::debug!(
            limit = d.limit,
            target = d.target,
            in_flight = d.sample.in_flight,
            diagnostics = %explained,
            "in-flight limit"
        );
        limit.record(d.target as f64, &[]);
        in_flight.record(d.sample.in_flight as f64, &[]);
        for (name, value) in explained.iter() {
            diagnostics
                .entry(name)
                .or_insert_with(|| meter.f64_gauge(format!("embed.pacer.{name}")).build())
                .record(value, &[]);
        }
    }
}

const FETCH_BATCH_SQL: &str = r#"
    -- one branch per partial index: an `OR` of the two turns this into a sequential
    -- scan of the whole table on every claim
    WITH pending AS (
        SELECT id FROM images
        WHERE status = 'pending'::process_status AND attempt <= 5
        LIMIT $1
        FOR UPDATE SKIP LOCKED
    ), stranded AS (
        -- stranded by a worker that crashed or failed mid-flight; only scanned when
        -- pending rows don't fill the claim
        SELECT id FROM images
        WHERE status = 'processing'::process_status AND attempt <= 5
            AND claimed_at < NOW() - make_interval(secs => $2)
        LIMIT $1
        FOR UPDATE SKIP LOCKED
    ), next_jobs AS (
        SELECT id FROM pending
        UNION ALL
        SELECT id FROM stranded
        LIMIT $1
    )
    UPDATE images SET
    status = 'processing'::process_status, attempt = attempt + 1, lease_gen = lease_gen + 1, claimed_at = NOW()
    FROM next_jobs WHERE images.id = next_jobs.id
    RETURNING images.id, images.name, images.lease_gen
"#;

const VERIFY_CLAIMED_LEASES_SQL: &str = r#"
    SELECT i.id
    FROM images i
    JOIN unnest($1::BIGINT[], $2::BIGINT[]) AS claimed(id, lease_gen)
      ON claimed.id = i.id
    WHERE i.status = 'processing'::process_status
      AND i.lease_gen = claimed.lease_gen
    ORDER BY i.id
    FOR NO KEY UPDATE OF i
"#;

const COMPLETE_IMAGES_SQL: &str = r#"
    UPDATE images
    SET dinov3_embedding = embeddings.dinov3_embedding,
        clip_embedding = embeddings.clip_embedding,
        status = 'completed'::process_status,
        wd_min_persisted_score = $5,
        wd_vocab_digest = $6
    FROM unnest($1::BIGINT[], $2::BIGINT[], $3::halfvec[], $4::halfvec[])
        AS embeddings(id, lease_gen, dinov3_embedding, clip_embedding)
    WHERE embeddings.id = images.id
      AND images.status = 'processing'::process_status
      AND images.lease_gen = embeddings.lease_gen
"#;

const RESET_FAILED_IMAGES_SQL: &str = r#"
    UPDATE images
    SET status = 'pending'::process_status,
        claimed_at = NULL
    FROM unnest($1::BIGINT[], $2::BIGINT[]) AS claimed(id, lease_gen)
    WHERE claimed.id = images.id
      AND images.status = 'processing'::process_status
      AND images.lease_gen = claimed.lease_gen
"#;

const SELECT_RETAG_BATCH_SQL: &str = r#"
    SELECT i.id, i.name, i.content_version, i.lease_gen
    FROM images i
    WHERE i.status = 'completed'::process_status
      AND i.id > $1
      AND (
          i.wd_min_persisted_score IS NULL
          OR i.wd_min_persisted_score > $4
          OR i.wd_vocab_digest IS DISTINCT FROM $5
          OR (
              SELECT COUNT(*)
              FROM wd_tag_images wti
              JOIN wd_tags wt ON wt.id = wti.wd_tag_id
              WHERE wti.image_id = i.id
                AND wt.name = ANY($2)
          ) < $3
      )
    ORDER BY i.id ASC
    LIMIT $6
"#;

const VERIFY_RETAG_SNAPSHOTS_SQL: &str = r#"
    SELECT i.id
    FROM images i
    JOIN unnest($1::BIGINT[], $2::TEXT[], $3::BIGINT[])
        AS expected(id, content_version, lease_gen)
      ON expected.id = i.id
    WHERE i.status = 'completed'::process_status
      AND i.content_version IS NOT DISTINCT FROM expected.content_version
      AND i.lease_gen = expected.lease_gen
    ORDER BY i.id
    FOR NO KEY UPDATE OF i
"#;

const UPDATE_RETAG_IMAGES_SQL: &str = r#"
    UPDATE images
    SET wd_min_persisted_score = $4,
        wd_vocab_digest = $5
    FROM unnest($1::BIGINT[], $2::TEXT[], $3::BIGINT[])
        AS expected(id, content_version, lease_gen)
    WHERE images.id = expected.id
      AND images.status = 'completed'::process_status
      AND images.content_version IS NOT DISTINCT FROM expected.content_version
      AND images.lease_gen = expected.lease_gen
"#;

const RETAG_OUTSTANDING_COUNT_SQL: &str = r#"
    SELECT COUNT(*)
    FROM images i
    WHERE i.status = 'completed'::process_status
      AND (
          i.wd_min_persisted_score IS NULL
          OR i.wd_min_persisted_score > $3
          OR i.wd_vocab_digest IS DISTINCT FROM $4
          OR (
              SELECT COUNT(*)
              FROM wd_tag_images wti
              JOIN wd_tags wt ON wt.id = wti.wd_tag_id
              WHERE wti.image_id = i.id
                AND wt.name = ANY($1)
          ) < $2
      )
"#;

const RETAG_READ_MAX_ATTEMPTS: usize = 3;
const RETAG_READ_RETRY_BASE_DELAY: Duration = Duration::from_millis(200);
const RETAG_MAX_SAMPLE_FAILED_IDS: usize = 20;

/// Monotonic lease token claimed by `fetch_batch` and verified after locking inside `record`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClaimedLease {
    id: i64,
    lease_gen: i64,
}

/// Snapshot captured when selecting a completed image for `run_retag_safety` and verified
/// under row locks before writing backfilled tags so concurrent content replacements are
/// never overwritten by stale inference results.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RetagSnapshot {
    id: i64,
    content_version: Option<String>,
    lease_gen: i64,
}

type InferenceOutput = (Vec<(&'static Tag, f32)>, Vec<f32>, Vec<f32>);

#[tracing::instrument(skip_all, err)]
async fn fetch_batch(
    pool: PgPool,
    gate: Gate,
    tx: mpsc::Sender<Vec<(ClaimedLease, String, Ticket, Tracker)>>,
    reclaim_after: Duration,
    no_quit_while_empty: bool,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let reclaim_after = reclaim_after.as_secs_f64();
    loop {
        // claim as many images as the gate lets in right now
        let mut ticket = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            ticket = gate.acquire_up_to(usize::MAX) => match ticket {
                Ok(ticket) => ticket,
                // closed: a downstream stage failed
                Err(_) => break,
            },
        };
        let claim = ticket.len();
        // every permit counts as claiming until the query says how many images it got
        let mut trackers = (0..claim)
            .map(|_| Tracker::new(Phase::Claim))
            .collect::<Vec<_>>();
        let span = tracing::info_span!(parent: None, "claim", permits = claim, images = Empty);

        let records: Vec<(i64, String, i64)> = sqlx::query_as(FETCH_BATCH_SQL)
            .bind(claim as i64)
            .bind(reclaim_after)
            .fetch_all(&pool)
            // logged inside the span, which marks the claim's trace as failed
            .inspect_err(|e| tracing::error!(err = %e, "claim failed"))
            .instrument(span.clone())
            .await?;
        span.record("images", records.len());
        drop(span);
        // fewer rows than permits: the rest never became images, and their permits go back
        trackers.drain(records.len()..).for_each(Tracker::discard);
        let records = records
            .into_iter()
            .zip(trackers)
            .map(|((id, name, lease_gen), tracker)| {
                (
                    ClaimedLease { id, lease_gen },
                    name,
                    ticket.split(1),
                    tracker,
                )
            })
            .collect::<Vec<_>>();
        ticket.release();

        if records.is_empty() {
            match no_quit_while_empty {
                true => {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    continue;
                }
                false => break,
            }
        }
        tx.send(records).await?;
    }
    Ok(())
}

/// The stored name is the literal WebP stem, including when metadata has a content version.
async fn read_webp(op: &Operator, name: &str) -> opendal::Result<opendal::Buffer> {
    let key = format!("{name}.webp");
    if key.trim_start() == key {
        return op.read(&key).await;
    }
    // The high-level reader trims leading whitespace. Use the same layered service
    // with the literal key so a sibling with a trimmed name cannot be selected.
    let reader = op.service().read(op.context(), &key, Default::default())?;
    let (_, mut stream) = reader.open(Default::default()).await?;
    stream.read_all().await
}

/// Download and decode images one by one; `infer` batches them.
///
/// Every claimed image is downloaded at once (their number is already capped by the in-flight
/// limit), a slow image never holds back the others, and each read runs in its own task so the
/// network keeps pulling while this stage waits on the downstream channel.
#[tracing::instrument(skip_all, err)]
#[allow(clippy::type_complexity)]
async fn convert_image(
    op: Operator,
    rx: mpsc::Receiver<Vec<(ClaimedLease, String, Ticket, Tracker)>>,
    tx: mpsc::Sender<(ClaimedLease, Option<(Vec<f32>, Vec<f32>, Vec<f32>)>, Ticket, Tracker)>,
    decode_concurrency: usize,
) -> anyhow::Result<()> {
    static DOWNLOAD_BYTES: LazyLock<Counter<u64>> = LazyLock::new(|| {
        global::meter("embed")
            .u64_counter("embed.download.bytes")
            .with_description("bytes read from storage")
            .build()
    });

    let images = ReceiverStream::new(rx)
        .flat_map(stream::iter)
        .map(|(lease, name, ticket, mut tracker)| {
            let id = lease.id;
            let op = op.clone();
            tracker.enter(Phase::Download);
            let span = tracing::info_span!(parent: None, "download", image.id = id, bytes = Empty);
            // the image moves on inside the task, so a download that finishes while this stage
            // waits on the downstream channel stops counting as downloading
            let download = tokio::spawn(
                async move {
                    let buf = read_webp(&op, &name)
                        .await
                        .inspect(|buf| {
                            tracing::Span::current().record("bytes", buf.len());
                            DOWNLOAD_BYTES.add(buf.len() as u64, &[]);
                        })
                        .inspect_err(|e| tracing::warn!(id, err = %e, "read image"))
                        .ok();
                    tracker.enter(Phase::DecodeQueue);
                    (buf, tracker)
                }
                .instrument(span),
            );
            // a panic fails only this image, which goes back to `pending` like a failed read
            async move {
                let (buf, tracker) = download.await.unwrap_or_else(|e| {
                    tracing::error!(id, err = %e, "download task");
                    (None, Tracker::new(Phase::DecodeQueue))
                });
                (lease, buf, ticket, tracker)
            }
        })
        .buffer_unordered(usize::MAX)
        .map(|(lease, buf, ticket, mut tracker)| async move {
            let id = lease.id;
            tracker.enter(Phase::Decode);
            let span = tracing::info_span!(parent: None, "decode", image.id = id);
            // the image moves on inside the task, as with the download
            let (decoded, tracker) = tokio::task::spawn_blocking(move || {
                let _span = span.enter();
                let decoded = buf.and_then(|buf| {
                    let buf = buf.to_bytes();
                    Some((
                        wd_tagger::convert_image(Cursor::new(buf.clone()))
                            .inspect_err(
                                |e| tracing::warn!(id, err = %e, "wd_tagger convert image"),
                            )
                            .ok()?,
                        siglip2::convert_image(Cursor::new(buf.clone()))
                            .inspect_err(|e| tracing::warn!(id, err = %e, "siglip2 convert image"))
                            .ok()?,
                        dinov3::convert_image(Cursor::new(buf))
                            .inspect_err(|e| tracing::warn!(id, err = %e, "dinov3 convert image"))
                            .ok()?,
                    ))
                });
                tracker.enter(Phase::InferQueue);
                (decoded, tracker)
            })
            .await
            .unwrap_or_else(|e| {
                tracing::error!(id, err = %e, "decode task");
                (None, Tracker::new(Phase::InferQueue))
            });
            (lease, decoded, ticket, tracker)
        })
        .buffer_unordered(decode_concurrency);
    let mut images = std::pin::pin!(images);

    while let Some(image) = images.next().await {
        tx.send(image).await?;
    }
    Ok(())
}

#[tracing::instrument(skip_all, err)]
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn infer(
    mut wd_tagger_session: Session,
    tags: &'static [Tag],
    always_keep_tags: Arc<HashSet<String>>,
    min_persisted_score: f32,
    mut clip_vision_session: Session,
    mut dinov3_session: Session,
    batch_size: usize,
    mut rx: mpsc::Receiver<(ClaimedLease, Option<(Vec<f32>, Vec<f32>, Vec<f32>)>, Ticket, Tracker)>,
    tx: mpsc::Sender<(
        Vec<(ClaimedLease, Option<InferenceOutput>)>,
        Ticket,
        Vec<Tracker>,
    )>,
    device: IdleProbe,
) -> anyhow::Result<()> {
    // waiting for input is the device starving; waiting on `record` below isn't, since more
    // images in flight wouldn't help
    while let Some((lease, image, mut ticket, tracker)) = {
        let _idle = device.idle();
        rx.blocking_recv()
    } {
        // take whatever else is decoded, up to a batch: a backlogged device runs full batches,
        // an idle one starts on what it has instead of waiting for slow downloads
        let mut images = vec![(lease, image)];
        let mut trackers = vec![tracker];
        while images.len() < batch_size
            && let Ok((lease, image, more, tracker)) = rx.try_recv()
        {
            images.push((lease, image));
            ticket.merge(more);
            trackers.push(tracker);
        }
        for tracker in &mut trackers {
            tracker.enter(Phase::Infer);
        }
        let span =
            tracing::info_span!(parent: None, "infer batch", images = images.len()).entered();
        let (some_leases, wd_images, clip_images, dino_images, none_leases) = images.into_iter().fold(
            (vec![], vec![], vec![], vec![], vec![]),
            |(mut sleases, mut wd_images, mut clip_images, mut dino_images, mut nleases),
             (lease, opt)| {
                match opt {
                    Some((a, b, c)) => {
                        sleases.push(lease);
                        wd_images.push(a);
                        clip_images.push(b);
                        dino_images.push(c);
                    }
                    None => nleases.push(lease),
                }
                (sleases, wd_images, clip_images, dino_images, nleases)
            },
        );
        // nothing decoded: skip the device instead of running three zero-size batches
        let res = if some_leases.is_empty() {
            none_leases.into_iter().zip(repeat(None)).collect::<Vec<_>>()
        } else {
            match wd_tagger::infer_tag_with_coverage(
                &mut wd_tagger_session,
                wd_images,
                tags,
                min_persisted_score,
                Some(&always_keep_tags),
            )
            .and_then(|tags| {
                Ok((
                    tags,
                    siglip2::infer_vision(&mut clip_vision_session, clip_images)?,
                ))
            })
            .and_then(|(tags, clip_embeddings)| {
                Ok((
                    tags,
                    clip_embeddings,
                    dinov3::infer_vision(&mut dinov3_session, dino_images)?,
                ))
            }) {
                Ok((wd_res, clip_res, dino_res)) => {
                    check_batch_lengths(
                        some_leases.len(),
                        &[
                            ("WD-Tagger", wd_res.len()),
                            ("SigLIP2", clip_res.len()),
                            ("DINOv3", dino_res.len()),
                        ],
                    )?;
                    let outputs = wd_res.into_iter().zip(clip_res).zip(dino_res);
                    some_leases
                        .into_iter()
                        .zip(outputs)
                        .map(|(lease, ((tags, clip), dino))| (lease, Some((tags, clip, dino))))
                        .chain(none_leases.into_iter().map(|lease| (lease, None)))
                        .collect()
                }
                // A malformed model output invalidates the batch before it reaches the writer.
                Err(e) if e.is::<model_output::InvalidOutput>() => return Err(e),
                Err(e) => {
                    tracing::error!("{e}");
                    some_leases
                        .into_iter()
                        .chain(none_leases)
                        .zip(repeat(None))
                        .collect::<Vec<_>>()
                }
            }
        };
        // the span ends here: waiting on `record` isn't inference
        drop(span);
        for tracker in &mut trackers {
            tracker.enter(Phase::RecordQueue);
        }
        tx.blocking_send((res, ticket, trackers))?;
    }
    Ok(())
}

fn check_batch_lengths(expected: usize, outputs: &[(&str, usize)]) -> anyhow::Result<()> {
    for &(model, rows) in outputs {
        ensure!(
            rows == expected,
            "{model} returned {rows} rows for {expected} images"
        );
    }
    Ok(())
}

/// Deduplicate a coalesced write batch by `image_id`, keeping the entry with the
/// strictly highest monotonic `lease_gen` regardless of arrival order across async stages.
fn dedupe_record_batch<T>(
    batch: Vec<(ClaimedLease, Option<T>)>,
) -> std::collections::BTreeMap<i64, (i64, Option<T>)> {
    let mut deduped: std::collections::BTreeMap<i64, (i64, Option<T>)> =
        std::collections::BTreeMap::new();
    for (lease, opt_out) in batch {
        match deduped.entry(lease.id) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert((lease.lease_gen, opt_out));
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                if lease.lease_gen > slot.get().0 {
                    slot.insert((lease.lease_gen, opt_out));
                }
            }
        }
    }
    deduped
}

struct CompletedWritePayload {
    completed_ids: Vec<i64>,
    completed_lease_gens: Vec<i64>,
    wd_ids: Vec<i64>,
    tag_names: Vec<&'static str>,
    scores: Vec<f32>,
    clip_embeddings: Vec<HalfVector>,
    dino_embeddings: Vec<HalfVector>,
    dropped_stale: usize,
}

fn build_valid_completed_write_payload(
    candidates: Vec<(ClaimedLease, InferenceOutput)>,
    valid_ids: &HashSet<i64>,
) -> CompletedWritePayload {
    let mut completed_ids = Vec::new();
    let mut completed_lease_gens = Vec::new();
    let mut wd_ids = Vec::new();
    let mut tag_names = Vec::new();
    let mut scores = Vec::new();
    let mut clip_embeddings = Vec::new();
    let mut dino_embeddings = Vec::new();
    let mut dropped_stale = 0usize;

    for (lease, (tags, clip_embedding, dino_embedding)) in candidates {
        if !valid_ids.contains(&lease.id) {
            dropped_stale += 1;
            continue;
        }
        for (tag, score) in tags {
            wd_ids.push(lease.id);
            tag_names.push(tag.name.as_str());
            scores.push(score);
        }
        completed_ids.push(lease.id);
        completed_lease_gens.push(lease.lease_gen);
        clip_embeddings.push(HalfVector::from_f32_slice(&clip_embedding));
        dino_embeddings.push(HalfVector::from_f32_slice(&dino_embedding));
    }

    CompletedWritePayload {
        completed_ids,
        completed_lease_gens,
        wd_ids,
        tag_names,
        scores,
        clip_embeddings,
        dino_embeddings,
        dropped_stale,
    }
}

fn filter_valid_failed_leases(
    candidates: &[ClaimedLease],
    valid_ids: &HashSet<i64>,
) -> (Vec<i64>, Vec<i64>, usize) {
    let mut ids = Vec::new();
    let mut lease_gens = Vec::new();
    let mut dropped_stale = 0usize;
    for lease in candidates {
        if valid_ids.contains(&lease.id) {
            ids.push(lease.id);
            lease_gens.push(lease.lease_gen);
        } else {
            dropped_stale += 1;
        }
    }
    (ids, lease_gens, dropped_stale)
}

#[tracing::instrument(skip_all, err)]
#[allow(clippy::type_complexity)]
async fn record(
    pool: PgPool,
    mut rx: mpsc::Receiver<(
        Vec<(ClaimedLease, Option<InferenceOutput>)>,
        Ticket,
        Vec<Tracker>,
    )>,
    min_persisted_score: f32,
    vocab_digest: Arc<String>,
) -> anyhow::Result<()> {
    /// batches merged into one write, see below
    const COALESCE: usize = 16;
    /// writes in flight at once
    const CONCURRENCY: usize = 4;

    static WRITE_IMAGES: LazyLock<Histogram<u64>> = LazyLock::new(|| {
        global::meter("embed")
            .u64_histogram("embed.write.images")
            .with_description("images in one write")
            // up to COALESCE batches: 512 images at `--batch-size 32`
            .with_boundaries(vec![1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0])
            .build()
    });

    // each write costs up to 5 sequential DB round trips (checking its connection, then one per
    // statement), which dominate on a remote database: merge whatever batches queued up
    // meanwhile into one write, and overlap writes, so `infer` doesn't block on handing over
    // results. Writes touch disjoint images, and new tag names are inserted in sorted order, so
    // concurrent writes can't deadlock each other.
    // (A plain loop over spawned writes rather than stream combinators: holding those across
    // `.await` with `&'static Tag` inside trips rust-lang/rust#100013.)
    let reap = |write: Result<anyhow::Result<()>, JoinError>| match write {
        Ok(write) => write,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    };
    let mut writes = JoinSet::new();
    let mut failure = None;
    while failure.is_none() {
        let (mut res, mut ticket, mut trackers) = tokio::select! {
            Some(write) = writes.join_next(), if !writes.is_empty() => {
                failure = reap(write).err();
                continue;
            }
            batch = rx.recv(), if writes.len() < CONCURRENCY => match batch {
                Some(batch) => batch,
                None => break,
            },
        };
        for _ in 1..COALESCE {
            match rx.try_recv() {
                Ok((more, more_ticket, more_trackers)) => {
                    res.extend(more);
                    ticket.merge(more_ticket);
                    trackers.extend(more_trackers);
                }
                Err(_) => break,
            }
        }
        for tracker in &mut trackers {
            tracker.enter(Phase::Write);
        }
        WRITE_IMAGES.record(res.len() as u64, &[]);
        let span = tracing::info_span!(parent: None, "write", images = res.len(), failed = Empty);

        let pool = pool.clone();
        let vocab_digest = Arc::clone(&vocab_digest);
        writes.spawn(
            async move {
                // Deduplicate by image_id (keeping the strictly highest monotonic lease_gen per id)
                // so a reclaimed or replaced duplicate in the same batch cannot trigger Postgres
                // error 21000 on ON CONFLICT or let an older lease overwrite a newer one.
                let deduped = dedupe_record_batch(res);
                let mut completed_candidates = Vec::new();
                let mut failed_candidates = Vec::new();
                for (id, (lease_gen, opt_out)) in deduped {
                    let lease = ClaimedLease { id, lease_gen };
                    match opt_out {
                        Some(output) => completed_candidates.push((lease, output)),
                        None => failed_candidates.push(lease),
                    }
                }
                tracing::Span::current().record("failed", failed_candidates.len());

                // one connection for the whole write: the pool checks each connection it hands
                // out with a round trip, which doubled the cost of every statement
                let mut conn = pool
                    .acquire()
                    .instrument(tracing::info_span!("acquire connection"))
                    .await?;

                // Wrap lease verification, tag replacement, embedding persistence,
                // status='completed', and WD coverage metadata inside a single transaction so
                // stale/reclaimed workers can never overwrite newer tags or embeddings and partial
                // failures can never strand images as completed with NULL coverage (Cycle 2 A-5).
                // Acquire deterministic ascending row locks on parent posts, sibling videos,
                // and images before mutating so concurrent writers cannot deadlock on
                // Policy v3 facts_rev trigger updates (Cycle 3 H9 / Cycle 4 I5).
                let mut completed_count = 0usize;
                if !completed_candidates.is_empty() {
                    use sqlx::Connection as _;

                    let candidate_leases: Vec<ClaimedLease> = completed_candidates
                        .iter()
                        .map(|(lease, _)| *lease)
                        .collect();
                    let mut tx = conn
                        .begin()
                        .instrument(tracing::info_span!("begin record transaction"))
                        .await?;

                    let valid_ids =
                        lock_and_verify_claimed_leases(&mut tx, &candidate_leases).await?;
                    let payload =
                        build_valid_completed_write_payload(completed_candidates, &valid_ids);
                    if payload.dropped_stale > 0 {
                        tracing::warn!(
                            dropped_stale = payload.dropped_stale,
                            "skipping completed write for stale or reclaimed image leases"
                        );
                    }

                    if !payload.completed_ids.is_empty() {
                        sqlx::query(
                            r#"DELETE FROM wd_tag_images WHERE image_id = ANY($1::BIGINT[])"#,
                        )
                        .bind(&payload.completed_ids)
                        .execute(&mut *tx)
                        .instrument(tracing::info_span!("clear stale wd_tag_images"))
                        .await?;

                        if !payload.tag_names.is_empty() {
                            sqlx::query!(
                                r#"
            INSERT INTO wd_tags (name)
            SELECT DISTINCT name FROM unnest($1::TEXT[]) AS _(name)
            WHERE trim(name) != ''
            ORDER BY name
            ON CONFLICT DO NOTHING
        "#,
                                &payload.tag_names as _
                            )
                            .execute(&mut *tx)
                            .instrument(tracing::info_span!("insert wd_tags"))
                            .await?;

                            sqlx::query!(
                                r#"
            INSERT INTO wd_tag_images (wd_tag_id, image_id, score)
            SELECT wt.id, i.id, i.score
            FROM unnest($1::BIGINT[], $2::TEXT[], $3::REAL[]) AS i(id, name, score)
            JOIN wd_tags wt USING (name)
            ON CONFLICT (wd_tag_id, image_id) DO UPDATE
            SET score = EXCLUDED.score
        "#,
                                &payload.wd_ids,
                                &payload.tag_names as _,
                                &payload.scores
                            )
                            .execute(&mut *tx)
                            .instrument(tracing::info_span!("upsert wd_tag_images"))
                            .await?;
                        }

                        // Embeddings, status='completed', and Policy v3 tag coverage in ONE
                        // single UPDATE so `images` writes only one row version per batch
                        // (avoiding double HNSW writes and double facts_rev triggers), guarded
                        // by the verified `(status = 'processing', lease_gen = claimed.lease_gen)`
                        // lease token.
                        sqlx::query(COMPLETE_IMAGES_SQL)
                            .bind(&payload.completed_ids)
                            .bind(&payload.completed_lease_gens)
                            .bind(&payload.dino_embeddings)
                            .bind(&payload.clip_embeddings)
                            .bind(min_persisted_score)
                            .bind(vocab_digest.as_str())
                            .execute(&mut *tx)
                            .instrument(tracing::info_span!("complete images with wd coverage"))
                            .await?;

                        completed_count = payload.completed_ids.len();
                        tx.commit()
                            .instrument(tracing::info_span!("commit record transaction"))
                            .await?;
                    } else {
                        tx.rollback()
                            .instrument(tracing::info_span!("rollback stale record transaction"))
                            .await?;
                    }
                }

                if !failed_candidates.is_empty() {
                    use sqlx::Connection as _;

                    let mut tx = conn
                        .begin()
                        .instrument(tracing::info_span!("begin reset failed transaction"))
                        .await?;
                    let valid_ids =
                        lock_and_verify_claimed_leases(&mut tx, &failed_candidates).await?;
                    let (valid_failed_ids, valid_failed_lease_gens, dropped_stale) =
                        filter_valid_failed_leases(&failed_candidates, &valid_ids);
                    if dropped_stale > 0 {
                        tracing::warn!(
                            dropped_stale,
                            "skipping pending reset for stale or reclaimed image leases"
                        );
                    }
                    if !valid_failed_ids.is_empty() {
                        sqlx::query(RESET_FAILED_IMAGES_SQL)
                            .bind(&valid_failed_ids)
                            .bind(&valid_failed_lease_gens)
                            .execute(&mut *tx)
                            .instrument(tracing::info_span!("reset failed images"))
                            .await?;
                        tx.commit()
                            .instrument(tracing::info_span!("commit reset failed transaction"))
                            .await?;
                    } else {
                        tx.rollback()
                            .instrument(tracing::info_span!(
                                "rollback stale reset failed transaction"
                            ))
                            .await?;
                    }
                }

                static COMPLETE_COUNTER: LazyLock<Counter<u64>> = LazyLock::new(|| {
                    let infer = global::meter("infer");
                    infer
                        .u64_counter("infer.complete")
                        .with_description("infer counter of the completed")
                        .with_unit("1")
                        .build()
                });
                (*COMPLETE_COUNTER).add(completed_count as u64, &[]);

                // only successes count as throughput: fast failures (e.g. a storage outage) must not
                // grow the in-flight limit and burn retry attempts across the table
                ticket.complete_n(completed_count);
                ticket.release();
                // the images leave the pipeline with their permits
                drop(trackers);
                anyhow::Ok(())
            }
            // logged inside the span, which marks the write's trace as failed; its last statement
            // span is the one that failed
            .inspect_err(|e| tracing::error!(err = %e, "write failed"))
            .instrument(span),
        );
    }
    while let Some(write) = writes.join_next().await {
        if let Err(e) = reap(write) {
            failure.get_or_insert(e);
        }
    }
    failure.map_or(Ok(()), Err)
}

async fn lock_parent_posts_and_sibling_videos(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    image_ids: &[i64],
) -> anyhow::Result<()> {
    sqlx::query(
        r#"SELECT id FROM posts
           WHERE id IN (SELECT post_id FROM post_images WHERE image_id = ANY($1::BIGINT[]))
           ORDER BY id FOR NO KEY UPDATE"#,
    )
    .bind(image_ids)
    .execute(&mut **tx)
    .instrument(tracing::info_span!("lock parent posts"))
    .await?;

    sqlx::query(
        r#"SELECT id FROM videos
           WHERE id IN (
               SELECT pv.video_id FROM post_videos pv
               JOIN post_images pi ON pi.post_id = pv.post_id
               WHERE pi.image_id = ANY($1::BIGINT[])
           )
           ORDER BY id FOR NO KEY UPDATE"#,
    )
    .bind(image_ids)
    .execute(&mut **tx)
    .instrument(tracing::info_span!("lock sibling videos"))
    .await?;

    Ok(())
}

/// Acquire deterministic ascending row locks on parent `posts`, sibling `videos`,
/// and still-active claimed `images`, returning the subset of image IDs whose
/// `(status = 'processing', lease_gen = claimed_lease_gen)` lease is still valid.
async fn lock_and_verify_claimed_leases(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    leases: &[ClaimedLease],
) -> anyhow::Result<HashSet<i64>> {
    if leases.is_empty() {
        return Ok(HashSet::new());
    }
    let ids: Vec<i64> = leases.iter().map(|lease| lease.id).collect();
    let lease_gens: Vec<i64> = leases.iter().map(|lease| lease.lease_gen).collect();

    lock_parent_posts_and_sibling_videos(tx, &ids).await?;

    let valid_ids: Vec<i64> = sqlx::query_scalar(VERIFY_CLAIMED_LEASES_SQL)
        .bind(&ids)
        .bind(&lease_gens)
        .fetch_all(&mut **tx)
        .instrument(tracing::info_span!("lock and verify claimed images"))
        .await?;

    Ok(valid_ids.into_iter().collect())
}

/// Acquire deterministic ascending row locks on parent `posts`, sibling `videos`,
/// and still-unchanged `completed` `images` for `run_retag_safety`, returning the
/// subset of image IDs whose `(status = 'completed', content_version, lease_gen)`
/// snapshot still matches what was selected before downloading and inference.
async fn lock_and_verify_retag_snapshots(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    snapshots: &[RetagSnapshot],
) -> anyhow::Result<HashSet<i64>> {
    if snapshots.is_empty() {
        return Ok(HashSet::new());
    }
    let ids: Vec<i64> = snapshots.iter().map(|snap| snap.id).collect();
    let content_versions: Vec<Option<String>> = snapshots
        .iter()
        .map(|snap| snap.content_version.clone())
        .collect();
    let lease_gens: Vec<i64> = snapshots.iter().map(|snap| snap.lease_gen).collect();

    lock_parent_posts_and_sibling_videos(tx, &ids).await?;

    let valid_ids: Vec<i64> = sqlx::query_scalar(VERIFY_RETAG_SNAPSHOTS_SQL)
        .bind(&ids)
        .bind(&content_versions)
        .bind(&lease_gens)
        .fetch_all(&mut **tx)
        .instrument(tracing::info_span!("lock and verify retag snapshots"))
        .await?;

    Ok(valid_ids.into_iter().collect())
}

struct RetagWritePayload {
    valid_ids: Vec<i64>,
    valid_content_versions: Vec<Option<String>>,
    valid_lease_gens: Vec<i64>,
    wd_ids: Vec<i64>,
    tag_names: Vec<&'static str>,
    scores: Vec<f32>,
    dropped_stale: usize,
}

fn build_valid_retag_write_payload(
    candidates: Vec<(RetagSnapshot, Vec<(&'static Tag, f32)>)>,
    valid_ids: &HashSet<i64>,
) -> RetagWritePayload {
    let mut kept_ids = Vec::new();
    let mut kept_versions = Vec::new();
    let mut kept_lease_gens = Vec::new();
    let mut wd_ids = Vec::new();
    let mut tag_names = Vec::new();
    let mut scores = Vec::new();
    let mut dropped_stale = 0usize;

    for (snap, img_tags) in candidates {
        if !valid_ids.contains(&snap.id) {
            dropped_stale += 1;
            continue;
        }
        for (tag, score) in img_tags {
            wd_ids.push(snap.id);
            tag_names.push(tag.name.as_str());
            scores.push(score);
        }
        kept_ids.push(snap.id);
        kept_versions.push(snap.content_version);
        kept_lease_gens.push(snap.lease_gen);
    }

    RetagWritePayload {
        valid_ids: kept_ids,
        valid_content_versions: kept_versions,
        valid_lease_gens: kept_lease_gens,
        wd_ids,
        tag_names,
        scores,
        dropped_stale,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetagCompletion {
    Completed { outstanding: u64 },
    Interrupted,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct RetagFailures {
    read_errors: u64,
    decode_errors: u64,
    sample_ids: Vec<i64>,
}

impl RetagFailures {
    fn record_read_error(&mut self, id: i64) {
        self.read_errors += 1;
        self.push_sample(id);
    }

    fn record_decode_error(&mut self, id: i64) {
        self.decode_errors += 1;
        self.push_sample(id);
    }

    fn push_sample(&mut self, id: i64) {
        if self.sample_ids.len() < RETAG_MAX_SAMPLE_FAILED_IDS {
            self.sample_ids.push(id);
        }
    }

    fn total_failed(&self) -> u64 {
        self.read_errors + self.decode_errors
    }

    fn finish(self, processed: u64, completion: RetagCompletion) -> anyhow::Result<()> {
        let failed = self.total_failed();
        let sample_suffix = if self.sample_ids.is_empty() {
            String::new()
        } else if (self.sample_ids.len() as u64) < failed {
            format!(
                "; sample failed image IDs (first {} of {failed}): {:?}",
                self.sample_ids.len(),
                self.sample_ids
            )
        } else {
            format!("; failed image IDs: {:?}", self.sample_ids)
        };
        match completion {
            RetagCompletion::Completed { outstanding: 0 } if failed == 0 => Ok(()),
            RetagCompletion::Completed { outstanding } => bail!(
                "retag-safety incomplete: processed={processed}, failed={failed} (read_errors={}, decode_errors={}), outstanding={outstanding}{sample_suffix}",
                self.read_errors,
                self.decode_errors
            ),
            RetagCompletion::Interrupted => bail!(
                "retag-safety interrupted by cancellation: processed={processed}, failed={failed} (read_errors={}, decode_errors={}){sample_suffix}",
                self.read_errors,
                self.decode_errors
            ),
        }
    }
}

async fn retry_transient_read<F, Fut>(
    mut read_fn: F,
    max_attempts: usize,
    base_delay: Duration,
    cancel: &CancellationToken,
) -> opendal::Result<opendal::Buffer>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = opendal::Result<opendal::Buffer>>,
{
    let attempts = max_attempts.max(1);
    for attempt in 1..=attempts {
        match read_fn().await {
            Ok(buf) => return Ok(buf),
            Err(err) if err.is_temporary() && attempt < attempts => {
                let delay = base_delay.saturating_mul(1u32 << (attempt - 1).min(5));
                tracing::warn!(
                    attempt,
                    max_attempts = attempts,
                    delay_ms = delay.as_millis() as u64,
                    err = %err,
                    "retag-safety: transient read error, retrying"
                );
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(err),
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("loop always returns on final attempt")
}

async fn load_retag_batch(
    op: &Operator,
    rows: Vec<(RetagSnapshot, String)>,
    max_read_attempts: usize,
    retry_base_delay: Duration,
    cancel: &CancellationToken,
    failures: &mut RetagFailures,
) -> anyhow::Result<(Vec<RetagSnapshot>, Vec<Vec<f32>>)> {
    let mut batch_snapshots = Vec::with_capacity(rows.len());
    let mut batch_inputs = Vec::with_capacity(rows.len());

    for (snapshot, name) in rows {
        if cancel.is_cancelled() {
            break;
        }
        let id = snapshot.id;
        let buf = match retry_transient_read(
            || read_webp(op, &name),
            max_read_attempts,
            retry_base_delay,
            cancel,
        )
        .await
        {
            Ok(buf) => buf.to_bytes(),
            Err(e) => {
                if cancel.is_cancelled() {
                    break;
                }
                tracing::warn!(id, err = %e, "retag-safety: failed to read image");
                failures.record_read_error(id);
                continue;
            }
        };
        match tokio::task::spawn_blocking(move || wd_tagger::convert_image(Cursor::new(buf)))
            .await?
        {
            Ok(hwc) => {
                batch_snapshots.push(snapshot);
                batch_inputs.push(hwc);
            }
            Err(e) => {
                tracing::warn!(id, err = %e, "retag-safety: failed to decode image");
                failures.record_decode_error(id);
            }
        }
    }

    Ok((batch_snapshots, batch_inputs))
}

#[derive(Debug, Clone)]
struct RetagParams {
    min_persisted_score: f32,
    vocab_digest: Arc<String>,
    batch_size: usize,
}

/// Backfills WD-Tagger floor-coverage tags, category-9 rating tags, safety-vocabulary
/// tags, `wd_min_persisted_score`, and `wd_vocab_digest` for already-`completed` images
/// that are missing any rating tag, lack floor coverage, have a looser floor than
/// `min_persisted_score`, or carry a different vocabulary digest.
///
/// Uses runtime `sqlx::query` so `.sqlx` offline query metadata for the main
/// ingestion pipeline remains unchanged.
#[tracing::instrument(skip_all, err)]
async fn run_retag_safety(
    pool: PgPool,
    op: Operator,
    mut wd_tagger_session: Session,
    tags: &'static [Tag],
    always_keep_tags: Arc<HashSet<String>>,
    params: RetagParams,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let rating_names: Vec<String> = wd_tagger::RATING_TAG_NAMES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let mut last_id: i64 = 0;
    let mut processed: u64 = 0;
    let mut failures = RetagFailures::default();

    loop {
        if cancel.is_cancelled() {
            break;
        }

        let raw_rows: Vec<(i64, String, Option<String>, i64)> =
            sqlx::query_as(SELECT_RETAG_BATCH_SQL)
                .bind(last_id)
                .bind(&rating_names)
                .bind(rating_names.len() as i64)
                .bind(params.min_persisted_score)
                .bind(params.vocab_digest.as_str())
                .bind(params.batch_size as i64)
                .fetch_all(&pool)
                .await?;

        if raw_rows.is_empty() {
            break;
        }

        let rows: Vec<(RetagSnapshot, String)> = raw_rows
            .into_iter()
            .map(|(id, name, content_version, lease_gen)| {
                (
                    RetagSnapshot {
                        id,
                        content_version,
                        lease_gen,
                    },
                    name,
                )
            })
            .collect();

        last_id = rows.last().map(|(snap, _)| snap.id).unwrap_or(last_id);

        let (batch_snapshots, batch_inputs) = load_retag_batch(
            &op,
            rows,
            RETAG_READ_MAX_ATTEMPTS,
            RETAG_READ_RETRY_BASE_DELAY,
            &cancel,
            &mut failures,
        )
        .await?;

        if batch_snapshots.is_empty() {
            continue;
        }

        let keep = Arc::clone(&always_keep_tags);
        let min_score = params.min_persisted_score;
        let (session_back, inferred) = tokio::task::spawn_blocking(move || {
            let res = wd_tagger::infer_tag_with_coverage(
                &mut wd_tagger_session,
                batch_inputs,
                tags,
                min_score,
                Some(&keep),
            );
            (wd_tagger_session, res)
        })
        .await?;
        wd_tagger_session = session_back;
        let inferred = inferred?;
        check_batch_lengths(batch_snapshots.len(), &[("WD-Tagger", inferred.len())])?;

        let mut tx = pool.begin().await?;
        let valid_ids = lock_and_verify_retag_snapshots(&mut tx, &batch_snapshots).await?;
        let payload = build_valid_retag_write_payload(
            batch_snapshots.into_iter().zip(inferred).collect(),
            &valid_ids,
        );
        if payload.dropped_stale > 0 {
            tracing::warn!(
                dropped_stale = payload.dropped_stale,
                "retag-safety: skipping stale or replaced images"
            );
        }

        if payload.valid_ids.is_empty() {
            tx.rollback().await?;
            continue;
        }

        // Atomically replace all WD-Tagger scores for every verified image in this batch
        // so stale high scores that now fall below `min_persisted_score` never remain active!
        sqlx::query("DELETE FROM wd_tag_images WHERE image_id = ANY($1::BIGINT[])")
            .bind(&payload.valid_ids)
            .execute(&mut *tx)
            .await?;

        if !payload.tag_names.is_empty() {
            sqlx::query(
                r#"
                INSERT INTO wd_tags (name)
                SELECT DISTINCT name FROM unnest($1::TEXT[]) AS _(name)
                WHERE trim(name) != ''
                ORDER BY name
                ON CONFLICT DO NOTHING
                "#,
            )
            .bind(&payload.tag_names)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO wd_tag_images (wd_tag_id, image_id, score)
                SELECT wt.id, i.id, i.score
                FROM unnest($1::BIGINT[], $2::TEXT[], $3::REAL[]) AS i(id, name, score)
                JOIN wd_tags wt USING (name)
                ON CONFLICT (wd_tag_id, image_id) DO UPDATE
                SET score = EXCLUDED.score
                "#,
            )
            .bind(&payload.wd_ids)
            .bind(&payload.tag_names)
            .bind(&payload.scores)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(UPDATE_RETAG_IMAGES_SQL)
            .bind(&payload.valid_ids)
            .bind(&payload.valid_content_versions)
            .bind(&payload.valid_lease_gens)
            .bind(params.min_persisted_score)
            .bind(params.vocab_digest.as_str())
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;

        processed += payload.valid_ids.len() as u64;
        tracing::info!(
            processed,
            last_id,
            batch = payload.valid_ids.len(),
            dropped_stale = payload.dropped_stale,
            failed = failures.total_failed(),
            "retag-safety batch updated"
        );
    }

    let completion = if cancel.is_cancelled() {
        tracing::warn!(
            processed,
            failed = failures.total_failed(),
            "retag-safety backfill interrupted before completion"
        );
        RetagCompletion::Interrupted
    } else {
        let count: i64 = sqlx::query_scalar(RETAG_OUTSTANDING_COUNT_SQL)
            .bind(&rating_names)
            .bind(rating_names.len() as i64)
            .bind(params.min_persisted_score)
            .bind(params.vocab_digest.as_str())
            .fetch_one(&pool)
            .await?;
        let outstanding = u64::try_from(count).unwrap_or(0);
        if failures.total_failed() == 0 && outstanding == 0 {
            tracing::info!(processed, "retag-safety backfill complete");
        }
        RetagCompletion::Completed { outstanding }
    };

    failures.finish(processed, completion)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Valid 1x1 red PNG (decodable by `image::ImageReader` via guessed format).
    const TINY_PNG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    #[tokio::test]
    async fn webp_reads_preserve_literal_leading_whitespace() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let op = Operator::new(Fs::default().root(root.path().to_str().unwrap()))?;
        let siblings = [
            ("photo", "plain"),
            (" photo", "space"),
            ("\u{a0}photo", "nbsp"),
        ];
        for (name, bytes) in siblings {
            std::fs::write(root.path().join(format!("{name}.webp")), bytes)?;
        }
        for (name, expected) in siblings {
            assert_eq!(
                read_webp(&op, name).await?.to_bytes().as_ref(),
                expected.as_bytes()
            );
        }
        assert_eq!(
            read_webp(&op, "  photo").await.unwrap_err().kind(),
            opendal::ErrorKind::NotFound
        );
        Ok(())
    }

    #[test]
    fn incomplete_or_extra_model_rows_reject_the_whole_batch() {
        let complete = [("WD-Tagger", 2), ("SigLIP2", 2), ("DINOv3", 2)];
        assert!(check_batch_lengths(2, &complete).is_ok());
        for index in 0..complete.len() {
            for wrong in [0, 1, 3] {
                let mut counts = complete;
                counts[index].1 = wrong;
                assert!(check_batch_lengths(2, &counts).is_err());
            }
        }
        assert!(check_batch_lengths(2, &[("WD-Tagger", 1)]).is_err());
    }

    #[test]
    fn cli_defaults_min_persisted_score_and_validates_bounds() {
        let cli = EmbedCli::try_parse_from(["embed"]).expect("default CLI args parse");
        assert!((cli.min_persisted_score - wd_tagger::DEFAULT_MIN_PERSISTED_SCORE).abs() < 1e-6);

        let custom = EmbedCli::try_parse_from(["embed", "--min-persisted-score", "0.02"])
            .expect("custom floor parses");
        assert!((custom.min_persisted_score - 0.02).abs() < 1e-6);

        for invalid in ["0", "0.0", "-0.05", "1.01", "NaN", "inf", "abc"] {
            assert!(
                EmbedCli::try_parse_from(["embed", "--min-persisted-score", invalid]).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn dedupe_record_batch_keeps_highest_monotonic_lease_gen_regardless_of_order() {
        // Newer lease_gen arrives BEFORE stale lease_gen (reordered by concurrent download/decode):
        let batch = vec![
            (ClaimedLease { id: 10, lease_gen: 3 }, Some("new")),
            (ClaimedLease { id: 10, lease_gen: 1 }, None),
            (ClaimedLease { id: 20, lease_gen: 1 }, Some("old")),
            (ClaimedLease { id: 20, lease_gen: 3 }, None),
            (ClaimedLease { id: 30, lease_gen: 1 }, Some("only")),
        ];
        let deduped = dedupe_record_batch(batch);
        assert_eq!(deduped.get(&10), Some(&(3, Some("new"))));
        assert_eq!(deduped.get(&20), Some(&(3, None)));
        assert_eq!(deduped.get(&30), Some(&(1, Some("only"))));
    }

    #[test]
    fn record_payload_filters_out_stale_completed_and_failed_leases() {
        let csv = "tag_id,name,category,count\n0,general,9,100\n1,1girl,0,100\n";
        let tags: &'static [Tag] = wd_tagger::parse_tags_csv(csv.as_bytes()).unwrap().leak();
        let candidates = vec![
            (
                ClaimedLease { id: 1, lease_gen: 1 },
                (vec![(&tags[0], 0.9)], vec![1.0; 2], vec![2.0; 2]),
            ),
            (
                ClaimedLease { id: 2, lease_gen: 3 },
                (vec![(&tags[1], 0.8)], vec![3.0; 2], vec![4.0; 2]),
            ),
            (
                ClaimedLease { id: 3, lease_gen: 1 },
                (vec![(&tags[0], 0.7)], vec![5.0; 2], vec![6.0; 2]),
            ),
        ];
        // Only image 2 still holds a valid lease; images 1 & 3 were reclaimed or replaced.
        let valid_ids = HashSet::from([2]);
        let payload = build_valid_completed_write_payload(candidates, &valid_ids);
        assert_eq!(payload.completed_ids, vec![2]);
        assert_eq!(payload.completed_lease_gens, vec![3]);
        assert_eq!(payload.wd_ids, vec![2]);
        assert_eq!(payload.tag_names, vec!["1girl"]);
        assert_eq!(payload.scores, vec![0.8]);
        assert_eq!(payload.clip_embeddings.len(), 1);
        assert_eq!(payload.dino_embeddings.len(), 1);
        assert_eq!(payload.dropped_stale, 2);

        let failed_candidates = vec![
            ClaimedLease { id: 10, lease_gen: 1 },
            ClaimedLease { id: 11, lease_gen: 3 },
        ];
        let (valid_failed_ids, valid_failed_lease_gens, dropped) =
            filter_valid_failed_leases(&failed_candidates, &HashSet::from([11]));
        assert_eq!(valid_failed_ids, vec![11]);
        assert_eq!(valid_failed_lease_gens, vec![3]);
        assert_eq!(dropped, 1);
    }

    #[test]
    fn retag_payload_filters_out_replaced_images_and_sql_fences_version_and_lease_gen() {
        let csv = "tag_id,name,category,count\n0,general,9,100\n1,explicit,9,100\n";
        let tags: &'static [Tag] = wd_tagger::parse_tags_csv(csv.as_bytes()).unwrap().leak();
        let candidates = vec![
            (
                RetagSnapshot {
                    id: 1,
                    content_version: Some("v1".into()),
                    lease_gen: 1,
                },
                vec![(&tags[0], 0.95)],
            ),
            (
                RetagSnapshot {
                    id: 2,
                    content_version: None,
                    lease_gen: 4,
                },
                vec![(&tags[1], 0.88)],
            ),
        ];
        // Image 1 was replaced mid-backfill (only image 2 passed snapshot verification).
        let payload = build_valid_retag_write_payload(candidates, &HashSet::from([2]));
        assert_eq!(payload.valid_ids, vec![2]);
        assert_eq!(payload.valid_content_versions, vec![None]);
        assert_eq!(payload.valid_lease_gens, vec![4]);
        assert_eq!(payload.wd_ids, vec![2]);
        assert_eq!(payload.tag_names, vec!["explicit"]);
        assert_eq!(payload.scores, vec![0.88]);
        assert_eq!(payload.dropped_stale, 1);

        assert!(SELECT_RETAG_BATCH_SQL.contains("SELECT i.id, i.name, i.content_version, i.lease_gen"));
        assert!(VERIFY_RETAG_SNAPSHOTS_SQL.contains("i.status = 'completed'::process_status"));
        assert!(VERIFY_RETAG_SNAPSHOTS_SQL.contains("i.content_version IS NOT DISTINCT FROM expected.content_version"));
        assert!(VERIFY_RETAG_SNAPSHOTS_SQL.contains("i.lease_gen = expected.lease_gen"));
        assert!(VERIFY_RETAG_SNAPSHOTS_SQL.contains("ORDER BY i.id"));
        assert!(VERIFY_RETAG_SNAPSHOTS_SQL.contains("FOR NO KEY UPDATE OF i"));
        assert!(UPDATE_RETAG_IMAGES_SQL.contains("images.status = 'completed'::process_status"));
        assert!(UPDATE_RETAG_IMAGES_SQL.contains("images.content_version IS NOT DISTINCT FROM expected.content_version"));
        assert!(UPDATE_RETAG_IMAGES_SQL.contains("images.lease_gen = expected.lease_gen"));
    }

    #[test]
    fn lease_sql_statements_return_and_verify_monotonic_lease_gen_token() {
        assert!(FETCH_BATCH_SQL.contains("lease_gen = lease_gen + 1"));
        assert!(FETCH_BATCH_SQL.contains("RETURNING images.id, images.name, images.lease_gen"));
        assert!(VERIFY_CLAIMED_LEASES_SQL.contains("i.status = 'processing'::process_status"));
        assert!(VERIFY_CLAIMED_LEASES_SQL.contains("i.lease_gen = claimed.lease_gen"));
        assert!(VERIFY_CLAIMED_LEASES_SQL.contains("ORDER BY i.id"));
        assert!(VERIFY_CLAIMED_LEASES_SQL.contains("FOR NO KEY UPDATE"));
        assert!(COMPLETE_IMAGES_SQL.contains("images.status = 'processing'::process_status"));
        assert!(COMPLETE_IMAGES_SQL.contains("images.lease_gen = embeddings.lease_gen"));
        assert!(RESET_FAILED_IMAGES_SQL.contains("images.status = 'processing'::process_status"));
        assert!(RESET_FAILED_IMAGES_SQL.contains("images.lease_gen = claimed.lease_gen"));
    }

    #[tokio::test]
    async fn retag_retry_retries_transient_errors_only_and_bounds_attempts() {
        let cancel = CancellationToken::new();

        // 1. Transient error succeeds on attempt 3
        let calls = AtomicUsize::new(0);
        let res = retry_transient_read(
            || {
                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    if n < 3 {
                        Err(opendal::Error::new(
                            opendal::ErrorKind::Unexpected,
                            "temporary network hiccup",
                        )
                        .set_temporary())
                    } else {
                        Ok(opendal::Buffer::from(&b"ok"[..]))
                    }
                }
            },
            3,
            Duration::from_millis(1),
            &cancel,
        )
        .await;
        assert_eq!(res.unwrap().to_bytes().as_ref(), b"ok");
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // 2. Permanent NotFound fails immediately without retrying
        let calls = AtomicUsize::new(0);
        let err = retry_transient_read(
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Err(opendal::Error::new(opendal::ErrorKind::NotFound, "missing")) }
            },
            3,
            Duration::from_millis(1),
            &cancel,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), opendal::ErrorKind::NotFound);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 3. Persistent transient errors stop after max_attempts
        let calls = AtomicUsize::new(0);
        let err = retry_transient_read(
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async {
                    Err(opendal::Error::new(
                        opendal::ErrorKind::RateLimited,
                        "rate limited",
                    )
                    .set_temporary())
                }
            },
            3,
            Duration::from_millis(1),
            &cancel,
        )
        .await
        .unwrap_err();
        assert!(err.is_temporary());
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // 4. Cancellation aborts retry wait immediately
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let calls = AtomicUsize::new(0);
        let err = retry_transient_read(
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async {
                    Err(opendal::Error::new(
                        opendal::ErrorKind::Unexpected,
                        "temporary error",
                    )
                    .set_temporary())
                }
            },
            3,
            Duration::from_secs(60),
            &cancelled,
        )
        .await
        .unwrap_err();
        assert!(err.is_temporary());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn load_retag_batch_tracks_read_and_decode_failures_and_errors_on_finish()
    -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let op = Operator::new(Fs::default().root(root.path().to_str().unwrap()))?;
        std::fs::write(root.path().join("good.webp"), TINY_PNG)?;
        std::fs::write(root.path().join("corrupt.webp"), b"not a valid image")?;

        let rows = vec![
            (
                RetagSnapshot {
                    id: 101,
                    content_version: Some("v1".into()),
                    lease_gen: 1,
                },
                "good".to_string(),
            ),
            (
                RetagSnapshot {
                    id: 102,
                    content_version: Some("v1".into()),
                    lease_gen: 1,
                },
                "missing".to_string(),
            ),
            (
                RetagSnapshot {
                    id: 103,
                    content_version: None,
                    lease_gen: 2,
                },
                "corrupt".to_string(),
            ),
        ];
        let mut failures = RetagFailures::default();
        let (batch_snapshots, batch_inputs) = load_retag_batch(
            &op,
            rows,
            2,
            Duration::from_millis(1),
            &CancellationToken::new(),
            &mut failures,
        )
        .await?;

        assert_eq!(
            batch_snapshots,
            vec![RetagSnapshot {
                id: 101,
                content_version: Some("v1".into()),
                lease_gen: 1,
            }]
        );
        assert_eq!(batch_inputs.len(), 1);
        assert_eq!(failures.read_errors, 1);
        assert_eq!(failures.decode_errors, 1);
        assert_eq!(failures.total_failed(), 2);
        assert_eq!(failures.sample_ids, vec![102, 103]);

        let err = failures
            .finish(1, RetagCompletion::Completed { outstanding: 2 })
            .unwrap_err()
            .to_string();
        assert!(err.contains("processed=1"), "{err}");
        assert!(err.contains("failed=2"), "{err}");
        assert!(err.contains("read_errors=1"), "{err}");
        assert!(err.contains("decode_errors=1"), "{err}");
        assert!(err.contains("outstanding=2"), "{err}");
        assert!(err.contains("[102, 103]"), "{err}");

        // Outstanding rows alone (even with 0 read/decode errors) must also fail
        let rem_err = RetagFailures::default()
            .finish(5, RetagCompletion::Completed { outstanding: 1 })
            .unwrap_err()
            .to_string();
        assert!(rem_err.contains("outstanding=1"), "{rem_err}");

        // Clean run with 0 failures and 0 outstanding succeeds
        assert!(
            RetagFailures::default()
                .finish(5, RetagCompletion::Completed { outstanding: 0 })
                .is_ok()
        );

        // Cancelled run with 0 errors must still fail as interrupted
        let cancel_err = RetagFailures::default()
            .finish(5, RetagCompletion::Interrupted)
            .unwrap_err()
            .to_string();
        assert!(cancel_err.contains("interrupted"), "{cancel_err}");
        assert!(cancel_err.contains("processed=5"), "{cancel_err}");
        Ok(())
    }
}
