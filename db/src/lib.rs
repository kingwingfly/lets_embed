use borrow_key::BorrowKey;
use serde::{Deserialize, Serialize};
use sqlx::{
    Acquire, Database, Postgres,
    postgres::{PgQueryResult, PgRow},
    prelude::*,
};

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[sqlx(type_name = "translation")]
pub struct Translation {
    pub name: String,
    pub translations: Vec<String>,
}

pub async fn upsert_translations<'e, E>(
    translations: &[Translation],
    executor: E,
) -> sqlx::Result<<E::Database as Database>::QueryResult>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query!(
        r#"
        INSERT INTO wd_tag_translations (tag_id, translation)
        SELECT t.id, btrim(x)
        FROM UNNEST($1::translation[]) AS v(name, translations)
        JOIN wd_tags t ON t.name = v.name
        CROSS JOIN LATERAL unnest(v.translations) AS x
        WHERE btrim(x) <> ''
        ON CONFLICT (tag_id, translation) DO NOTHING
        "#,
        &translations as _
    )
    .execute(executor)
    .await
}

#[derive(Debug, Default, Clone, sqlx::Type, BorrowKey, Serialize, Deserialize)]
#[sqlx(type_name = "image")]
pub struct Image {
    #[key(str)]
    pub name: String,
    pub width: i32,
    pub height: i32,
    /// Version of the published WebP. Older metadata files omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_version: Option<String>,
}

#[derive(Debug, Default, Clone, sqlx::Type, BorrowKey, Serialize, Deserialize)]
#[sqlx(type_name = "meta")]
pub struct Meta {
    #[key(str)]
    pub title: String,
    pub authors: Vec<String>,
    pub tags: Vec<String>,
    pub images: Vec<Image>,
}

const PRELOCK_AFFECTED_POSTS: &str = r#"
            WITH input AS (
                SELECT * FROM unnest($1::meta[])
                AS _(title, authors, tags, images)
            ),
            target_titles AS (
                SELECT DISTINCT title
                FROM input
                WHERE trim(title) != ''
            ),
            target_image_names AS (
                SELECT DISTINCT img.name
                FROM input i
                CROSS JOIN LATERAL unnest(i.images::image[])
                    AS img(name, width, height, content_version)
                WHERE trim(img.name) != ''
            ),
            affected_posts AS (
                SELECT p.id
                FROM posts p
                JOIN target_titles t ON t.title = p.title
                UNION
                SELECT pi.post_id AS id
                FROM post_images pi
                JOIN images img ON img.id = pi.image_id
                JOIN target_image_names n ON n.name = img.name
            )
            SELECT p.id
            FROM posts p
            JOIN affected_posts ap ON ap.id = p.id
            ORDER BY p.id
            FOR NO KEY UPDATE OF p
        "#;

const PRELOCK_SIBLING_VIDEOS: &str = r#"
            SELECT v.id
            FROM videos v
            WHERE v.id IN (
                SELECT pv.video_id
                FROM post_videos pv
                WHERE pv.post_id = ANY($1::BIGINT[])
            )
            ORDER BY v.id
            FOR NO KEY UPDATE OF v
        "#;

const PRELOCK_AFFECTED_IMAGES: &str = r#"
            WITH input AS (
                SELECT * FROM unnest($1::meta[])
                AS _(title, authors, tags, images)
            ),
            target_image_names AS (
                SELECT DISTINCT img.name
                FROM input i
                CROSS JOIN LATERAL unnest(i.images::image[])
                    AS img(name, width, height, content_version)
                WHERE trim(img.name) != ''
            ),
            affected_images AS (
                SELECT img.id
                FROM images img
                JOIN target_image_names n ON n.name = img.name
                UNION
                SELECT pi.image_id AS id
                FROM post_images pi
                WHERE pi.post_id = ANY($2::BIGINT[])
            )
            SELECT img.id
            FROM images img
            JOIN affected_images ai ON ai.id = img.id
            ORDER BY img.id
            FOR NO KEY UPDATE OF img
        "#;

const UPSERT_META_OBJECTS: &str = r#"
            WITH input AS (
                SELECT * FROM unnest($1::meta[]) WITH ORDINALITY
                AS _(title, authors, tags, images, meta_ord)
            ),
            ins_posts AS (
                INSERT INTO posts (title)
                SELECT DISTINCT i.title FROM input i
                WHERE trim(i.title) != ''
                  AND NOT EXISTS (SELECT 1 FROM posts p WHERE p.title = i.title)
                ORDER BY i.title
                ON CONFLICT (title) DO NOTHING
            ),
            dedup_images AS (
                SELECT DISTINCT ON (img.name)
                    img.name,
                    img.width,
                    img.height,
                    NULLIF(btrim(img.content_version), '') AS content_version
                FROM input i
                CROSS JOIN LATERAL unnest(i.images::image[]) WITH ORDINALITY
                    AS img(name, width, height, content_version, img_ord)
                WHERE trim(img.name) != ''
                ORDER BY img.name, i.meta_ord DESC, img.img_ord DESC
            ),
            upd_images AS (
                UPDATE images
                SET width = d.width,
                    height = d.height,
                    content_version = d.content_version,
                    status = 'pending', attempt = 0, claimed_at = NULL,
                    lease_gen = images.lease_gen + 1,
                    wd_min_persisted_score = NULL, wd_vocab_digest = NULL,
                    dinov3_embedding = NULL, clip_embedding = NULL,
                    facts_rev = images.facts_rev + 1
                FROM dedup_images d
                WHERE images.name = d.name
                  -- A legacy import without a version cannot confirm the screened bytes.
                  AND (
                      d.content_version IS NULL
                      OR images.content_version IS DISTINCT FROM d.content_version
                      OR images.width IS DISTINCT FROM d.width
                      OR images.height IS DISTINCT FROM d.height
                  )
                RETURNING images.id
            ),
            ins_images AS (
                INSERT INTO images (name, width, height, content_version)
                SELECT d.name, d.width, d.height, d.content_version
                FROM dedup_images d
                WHERE NOT EXISTS (SELECT 1 FROM images img WHERE img.name = d.name)
                ORDER BY d.name
                ON CONFLICT (name) DO UPDATE
                SET width = EXCLUDED.width,
                    height = EXCLUDED.height,
                    content_version = EXCLUDED.content_version,
                    status = 'pending', attempt = 0, claimed_at = NULL,
                    lease_gen = images.lease_gen + 1,
                    wd_min_persisted_score = NULL, wd_vocab_digest = NULL,
                    dinov3_embedding = NULL, clip_embedding = NULL,
                    facts_rev = images.facts_rev + 1
                -- A legacy import without a version cannot confirm the screened bytes.
                WHERE EXCLUDED.content_version IS NULL
                   OR images.content_version IS DISTINCT FROM EXCLUDED.content_version
                   OR images.width IS DISTINCT FROM EXCLUDED.width
                   OR images.height IS DISTINCT FROM EXCLUDED.height
                RETURNING id
            ),
            ins_authors AS (
                INSERT INTO authors (name)
                SELECT DISTINCT u.name
                FROM input i
                CROSS JOIN LATERAL unnest(i.authors::VARCHAR[]) AS u(name)
                WHERE trim(u.name) != ''
                  AND NOT EXISTS (SELECT 1 FROM authors a WHERE a.name = u.name)
                ORDER BY u.name
                ON CONFLICT (name) DO NOTHING
            ),
            ins_tags AS (
                INSERT INTO tags (name)
                SELECT DISTINCT u.name
                FROM input i
                CROSS JOIN LATERAL unnest(i.tags::VARCHAR[]) AS u(name)
                WHERE trim(u.name) != ''
                  AND NOT EXISTS (SELECT 1 FROM tags t WHERE t.name = u.name)
                ORDER BY u.name
                ON CONFLICT (name) DO NOTHING
            )
            SELECT id FROM upd_images
            UNION
            SELECT id FROM ins_images
        "#;

const CLEAR_IMAGE_TAGS: &str = "DELETE FROM wd_tag_images WHERE image_id = ANY($1)";

const UPSERT_META_LINKS: &str = r#"
            WITH input AS (
                SELECT * FROM unnest($1::meta[])
                AS _(title, authors, tags, images)
            ),
            post_images AS (
                INSERT INTO post_images (post_id, image_id)
                SELECT DISTINCT p.id, img.id
                FROM input i
                JOIN posts p ON p.title = i.title
                CROSS JOIN LATERAL unnest(i.images::image[])
                    AS u(name, width, height, content_version)
                JOIN images img ON img.name = u.name
                WHERE trim(i.title) != '' AND trim(u.name) != ''
                ORDER BY p.id, img.id
                ON CONFLICT (post_id, image_id) DO NOTHING
            ),
            author_posts AS (
                INSERT INTO author_posts (author_id, post_id)
                SELECT DISTINCT a.id, p.id
                FROM input i
                JOIN posts p ON p.title = i.title
                CROSS JOIN LATERAL unnest(i.authors::VARCHAR[]) AS u(name)
                JOIN authors a ON a.name = u.name
                WHERE trim(i.title) != '' AND trim(u.name) != ''
                ORDER BY a.id, p.id
                ON CONFLICT (author_id, post_id) DO NOTHING
            )
            INSERT INTO tag_posts (tag_id, post_id)
            SELECT DISTINCT t.id, p.id
            FROM input i
            JOIN posts p ON p.title = i.title
            CROSS JOIN LATERAL unnest(i.tags::VARCHAR[]) AS u(name)
            JOIN tags t ON t.name = u.name
            WHERE trim(i.title) != '' AND trim(u.name) != ''
            ORDER BY t.id, p.id
            ON CONFLICT (tag_id, post_id) DO NOTHING
        "#;

pub async fn upsert_metas<'a, A>(metas: &[Meta], conn: A) -> sqlx::Result<PgQueryResult>
where
    A: Acquire<'a, Database = Postgres>,
{
    if metas.is_empty() {
        return Ok(PgQueryResult::default());
    }

    let mut tx = conn.begin().await?;

    // Pre-lock affected rows in canonical ascending `posts -> videos -> images`
    // order before mutating `images`, `wd_tag_images`, or link tables so
    // trigger-driven Policy v3 `facts_rev` updates cannot deadlock against
    // `embed` workers or concurrent `upsert_metas` batches.
    let locked_post_ids: Vec<i64> = sqlx::query(PRELOCK_AFFECTED_POSTS)
        .bind(metas)
        .try_map(|row: PgRow| row.try_get("id"))
        .fetch_all(&mut *tx)
        .await?;

    if !locked_post_ids.is_empty() {
        sqlx::query(PRELOCK_SIBLING_VIDEOS)
            .bind(&locked_post_ids)
            .execute(&mut *tx)
            .await?;
    }

    sqlx::query(PRELOCK_AFFECTED_IMAGES)
        .bind(metas)
        .bind(&locked_post_ids)
        .execute(&mut *tx)
        .await?;

    let touched_images: Vec<i64> = sqlx::query(UPSERT_META_OBJECTS)
        .bind(metas)
        .try_map(|row: PgRow| row.try_get("id"))
        .fetch_all(&mut *tx)
        .await?;

    if !touched_images.is_empty() {
        sqlx::query(CLEAR_IMAGE_TAGS)
            .bind(&touched_images)
            .execute(&mut *tx)
            .await?;
    }

    let res = sqlx::query(UPSERT_META_LINKS)
        .bind(metas)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(res)
}

#[cfg(test)]
mod tests;
