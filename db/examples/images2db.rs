use std::{
    any::Any,
    fmt,
    fs::File,
    future::Future,
    io::{BufReader, Read},
    thread::{self, available_parallelism},
};

use anyhow::{Context as _, anyhow, bail};
use db::{Image, Meta, upsert_metas};
use futures::StreamExt as _;
use serde::de::{Deserialize, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use sqlx::PgPool;
use tokio::{sync::mpsc, time::Instant};
use tokio_stream::wrappers::ReceiverStream;

const BATCH_SIZE: usize = 4; // each meta has 80 or so images
const MIN_CHANNEL_CAPACITY: usize = 4;

fn channel_capacity(concurrency: usize) -> usize {
    concurrency.saturating_mul(2).max(MIN_CHANNEL_CAPACITY)
}

#[derive(Debug, Default, serde::Deserialize)]
struct InputImage {
    #[serde(default)]
    name: String,
    #[serde(default)]
    width: i32,
    #[serde(default)]
    height: i32,
    #[serde(default)]
    content_version: Option<String>,
}

impl From<InputImage> for Image {
    fn from(img: InputImage) -> Self {
        Self {
            name: img.name,
            width: img.width,
            height: img.height,
            content_version: img.content_version,
        }
    }
}

struct InputMeta(Meta);

impl<'de> Deserialize<'de> for InputMeta {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct MetaVisitor;

        impl<'de> Visitor<'de> for MetaVisitor {
            type Value = InputMeta;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a metadata JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut meta = Meta::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "title" => meta.title = map.next_value()?,
                        "authors" | "cosplayers" => meta.authors = map.next_value()?,
                        "characters" | "tags" => {
                            let items: Vec<String> = map.next_value()?;
                            meta.tags.extend(items);
                        }
                        "images" => {
                            let items: Vec<InputImage> = map.next_value()?;
                            meta.images = items.into_iter().map(Into::into).collect();
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(InputMeta(meta))
            }
        }

        deserializer.deserialize_map(MetaVisitor)
    }
}

struct StreamMetaArraySeed<F> {
    batch_size: usize,
    emit: F,
}

impl<'de, F> DeserializeSeed<'de> for StreamMetaArraySeed<F>
where
    F: FnMut(Vec<Meta>) -> Result<(), String>,
{
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ArrayVisitor<F> {
            batch_size: usize,
            emit: F,
        }

        impl<'de, F> Visitor<'de> for ArrayVisitor<F>
        where
            F: FnMut(Vec<Meta>) -> Result<(), String>,
        {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON array of metadata objects")
            }

            fn visit_seq<A>(mut self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let cap = self.batch_size.max(1);
                let mut batch = Vec::with_capacity(cap);
                while let Some(InputMeta(meta)) = seq.next_element()? {
                    batch.push(meta);
                    if batch.len() >= cap {
                        (self.emit)(std::mem::take(&mut batch))
                            .map_err(serde::de::Error::custom)?;
                    }
                }
                if !batch.is_empty() {
                    (self.emit)(batch).map_err(serde::de::Error::custom)?;
                }
                Ok(())
            }
        }

        deserializer.deserialize_seq(ArrayVisitor {
            batch_size: self.batch_size,
            emit: self.emit,
        })
    }
}

fn stream_metas_from_reader<R: Read>(
    reader: R,
    batch_size: usize,
    tx: mpsc::Sender<Vec<Meta>>,
) -> anyhow::Result<()> {
    let mut de = serde_json::Deserializer::from_reader(reader);
    let seed = StreamMetaArraySeed {
        batch_size: batch_size.max(1),
        emit: |batch| {
            tx.blocking_send(batch)
                .map_err(|_| "metadata consumer closed channel early".to_string())
        },
    };
    seed.deserialize(&mut de)
        .map_err(|e| anyhow!("failed to parse metadata JSON stream: {e}"))?;
    de.end()
        .map_err(|e| anyhow!("trailing data after metadata JSON array: {e}"))?;
    Ok(())
}

fn panic_payload_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

fn join_reader_thread(jh: thread::JoinHandle<anyhow::Result<()>>) -> anyhow::Result<()> {
    match jh.join() {
        Ok(res) => res,
        Err(payload) => Err(anyhow!(
            "metadata reader thread panicked: {}",
            panic_payload_message(payload.as_ref())
        )),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ImportStats {
    total_batches: usize,
    failed_batches: usize,
}

async fn run_import<R, F, Fut>(
    reader: R,
    batch_size: usize,
    concurrency: usize,
    channel_cap: usize,
    upsert_batch: F,
) -> anyhow::Result<ImportStats>
where
    R: Read + Send + 'static,
    F: Fn(Vec<Meta>) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let (tx, rx) = mpsc::channel(channel_cap.max(1));

    let jh = thread::spawn(move || stream_metas_from_reader(reader, batch_size, tx));

    let mut total_batches = 0usize;
    let mut failed_batches = 0usize;
    let mut first_error: Option<String> = None;

    let mut stream = ReceiverStream::new(rx)
        .map(upsert_batch)
        .buffer_unordered(concurrency.max(1));
    while let Some(res) = stream.next().await {
        total_batches += 1;
        if let Err(e) = res {
            failed_batches += 1;
            let msg = format!("{e:#}");
            eprintln!("batch upsert failed: {msg}");
            first_error.get_or_insert(msg);
        }
    }

    let producer_res = join_reader_thread(jh);
    match (producer_res, failed_batches) {
        (Ok(()), 0) => Ok(ImportStats {
            total_batches,
            failed_batches: 0,
        }),
        (Err(prod_err), 0) => Err(prod_err),
        (Ok(()), n) => bail!(
            "{n} of {total_batches} batch(es) failed to upsert (first error: {})",
            first_error.unwrap_or_default()
        ),
        (Err(prod_err), n) => bail!(
            "metadata reader failed ({prod_err:#}); additionally {n} of {total_batches} batch(es) failed to upsert (first batch error: {})",
            first_error.unwrap_or_default()
        ),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();

    let pool = PgPool::connect_lazy(
        dotenvy::var("DATABASE_URL")
            .unwrap_or("postgres://postgres:postgres@postgres:5432/postgres".to_string())
            .as_str(),
    )?;

    let file = File::open("metas.json").context("failed to open metas.json")?;
    let reader = BufReader::new(file);
    let concurrency = available_parallelism().map(|num| num.get()).unwrap_or(1);

    let now = Instant::now();
    let stats = run_import(
        reader,
        BATCH_SIZE,
        concurrency,
        channel_capacity(concurrency),
        |metas| {
            let pool = pool.clone();
            async move {
                upsert_metas(&metas, &pool).await?;
                Ok(())
            }
        },
    )
    .await?;

    println!(
        "imported {} batch(es) in {:?}",
        stats.total_batches,
        now.elapsed()
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write as _,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    #[tokio::test]
    async fn streams_json_from_bufreader_file_with_legacy_aliases_and_batching()
    -> anyhow::Result<()> {
        let mut tmp = tempfile::NamedTempFile::new()?;
        writeln!(
            tmp,
            r#"[
                {{
                    "title": "Post 1",
                    "cosplayers": ["Alice"],
                    "characters": ["CharA"],
                    "tags": ["Tag1"],
                    "extra_ignored": {{ "nested": [1, 2, 3] }},
                    "images": [
                        {{ "name": "Post 1/a", "width": 100, "height": 200, "content_version": "sha256:111", "ignored": true }},
                        {{ "name": "Post 1/b", "width": 300, "height": 400, "content_version": null }}
                    ]
                }},
                {{
                    "title": "Post 2",
                    "authors": ["Bob"],
                    "tags": ["Tag2"],
                    "images": [{{ "name": "Post 2/c", "width": 50, "height": 60 }}]
                }},
                {{
                    "title": "Post 3",
                    "authors": ["Carol"],
                    "images": []
                }}
            ]"#
        )?;
        tmp.flush()?;

        let reader = BufReader::new(File::open(tmp.path())?);
        let collected = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<Meta>>::new()));
        let collected_cb = Arc::clone(&collected);

        let stats = run_import(reader, 2, 2, 1, move |batch| {
            let out = Arc::clone(&collected_cb);
            async move {
                out.lock().await.push(batch);
                Ok(())
            }
        })
        .await?;

        assert_eq!(
            stats,
            ImportStats {
                total_batches: 2,
                failed_batches: 0,
            }
        );

        let batches = collected.lock().await;
        assert_eq!(batches.len(), 2);
        let mut all: Vec<Meta> = batches.iter().flatten().cloned().collect();
        all.sort_by(|a, b| a.title.cmp(&b.title));
        assert_eq!(all.len(), 3);

        assert_eq!(all[0].title, "Post 1");
        assert_eq!(all[0].authors, vec!["Alice"]);
        assert_eq!(all[0].tags, vec!["CharA", "Tag1"]);
        assert_eq!(all[0].images.len(), 2);
        assert_eq!(all[0].images[0].content_version.as_deref(), Some("sha256:111"));
        assert_eq!(all[0].images[1].content_version, None);

        assert_eq!(all[1].title, "Post 2");
        assert_eq!(all[1].authors, vec!["Bob"]);
        assert_eq!(all[1].images[0].content_version, None);

        assert_eq!(all[2].title, "Post 3");
        Ok(())
    }

    #[tokio::test]
    async fn empty_json_array_succeeds_with_zero_batches() -> anyhow::Result<()> {
        let stats = run_import(&b"[]"[..], BATCH_SIZE, 2, 2, |_| async { Ok(()) }).await?;
        assert_eq!(
            stats,
            ImportStats {
                total_batches: 0,
                failed_batches: 0,
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn drains_all_batches_and_returns_error_when_any_upsert_fails() {
        let json = r#"[
            {"title": "P1", "images": []},
            {"title": "P2", "images": []},
            {"title": "P3", "images": []},
            {"title": "P4", "images": []}
        ]"#;
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_cb = Arc::clone(&seen);

        let err = run_import(json.as_bytes(), 1, 2, 1, move |batch| {
            let seen = Arc::clone(&seen_cb);
            async move {
                seen.fetch_add(1, Ordering::SeqCst);
                if batch[0].title == "P2" || batch[0].title == "P4" {
                    bail!("simulated sql failure for {}", batch[0].title);
                }
                Ok(())
            }
        })
        .await
        .unwrap_err()
        .to_string();

        assert_eq!(
            seen.load(Ordering::SeqCst),
            4,
            "all remaining batches must be drained before returning error"
        );
        assert!(err.contains("2 of 4 batch(es) failed"), "{err}");
        assert!(err.contains("simulated sql failure"), "{err}");
    }

    #[tokio::test]
    async fn rejects_malformed_json_and_trailing_garbage() {
        let err = run_import(&b"[{\"title\":\"ok\"}, bad]"[..], 1, 1, 2, |_| async {
            Ok(())
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("failed to parse metadata JSON stream"), "{err}");

        let err = run_import(&b"[] trailing"[..], 1, 1, 2, |_| async { Ok(()) })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("trailing data"), "{err}");
    }

    #[test]
    fn join_reader_thread_turns_panic_into_error_without_unwrapping() {
        let jh = thread::spawn(|| -> anyhow::Result<()> {
            panic!("boom from reader");
        });
        let err = join_reader_thread(jh).unwrap_err().to_string();
        assert!(err.contains("metadata reader thread panicked"), "{err}");
        assert!(err.contains("boom from reader"), "{err}");
    }

    #[tokio::test]
    async fn bounded_channel_applies_backpressure_and_delivers_all_batches() -> anyhow::Result<()> {
        let items: Vec<String> = (0..10)
            .map(|i| format!(r#"{{"title":"Post {i}","images":[]}}"#))
            .collect();
        let payload = format!("[{}]", items.join(","));

        let delivered = Arc::new(AtomicUsize::new(0));
        let delivered_cb = Arc::clone(&delivered);
        let stats = run_import(std::io::Cursor::new(payload.into_bytes()), 2, 1, 1, move |batch| {
            let delivered = Arc::clone(&delivered_cb);
            async move {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                delivered.fetch_add(batch.len(), Ordering::SeqCst);
                Ok(())
            }
        })
        .await?;

        assert_eq!(
            stats,
            ImportStats {
                total_batches: 5,
                failed_batches: 0,
            }
        );
        assert_eq!(delivered.load(Ordering::SeqCst), 10);
        Ok(())
    }
}
