use super::{
    CLEAR_IMAGE_TAGS, INSERT_MISSING_AUTHORS, INSERT_MISSING_TAGS, Image,
    PRELOCK_AFFECTED_AUTHORS, PRELOCK_AFFECTED_IMAGES, PRELOCK_AFFECTED_POSTS,
    PRELOCK_AFFECTED_TAGS, PRELOCK_SIBLING_VIDEOS, UPSERT_META_LINKS, UPSERT_META_OBJECTS,
    collect_distinct_entity_names,
};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn versioned_and_legacy_image_metadata_round_trip() {
    let old = r#"{"name":"post/img","width":8,"height":6}"#;
    let mut image: Image = serde_json::from_str(old).unwrap();
    assert!(image.content_version.is_none());
    assert_eq!(serde_json::to_string(&image).unwrap(), old);

    image.content_version = Some("sha256:abc".into());
    let encoded = serde_json::to_vec(&image).unwrap();
    let decoded: Image = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded.content_version, image.content_version);
}

#[test]
fn upsert_sql_contracts_prelock_bump_lease_gen_and_match_four_field_image_type() {
    assert!(PRELOCK_AFFECTED_AUTHORS.contains("ORDER BY a.id"));
    assert!(PRELOCK_AFFECTED_AUTHORS.contains("FOR KEY SHARE OF a"));
    assert!(PRELOCK_AFFECTED_AUTHORS.contains("unnest($1::VARCHAR(100)[])"));
    assert!(INSERT_MISSING_AUTHORS.contains("NOT EXISTS (SELECT 1 FROM authors a WHERE a.name = u.name)"));
    assert!(PRELOCK_AFFECTED_TAGS.contains("ORDER BY t.id"));
    assert!(PRELOCK_AFFECTED_TAGS.contains("FOR KEY SHARE OF t"));
    assert!(PRELOCK_AFFECTED_TAGS.contains("unnest($1::VARCHAR(100)[])"));
    assert!(INSERT_MISSING_TAGS.contains("NOT EXISTS (SELECT 1 FROM tags t WHERE t.name = u.name)"));
    assert!(!UPSERT_META_OBJECTS.contains("INSERT INTO authors"));
    assert!(!UPSERT_META_OBJECTS.contains("INSERT INTO tags"));
    assert!(UPSERT_META_LINKS.contains("a.name = u.name::VARCHAR(100)"));
    assert!(UPSERT_META_LINKS.contains("t.name = u.name::VARCHAR(100)"));

    let hundred = "a".repeat(100);
    let hundred_plus_spaces = format!("{hundred}   ");
    assert_eq!(
        collect_distinct_entity_names(["", "   ", "bob", "bob", &hundred, &hundred_plus_spaces]),
        vec![hundred.as_str(), "bob"]
    );
    assert!(PRELOCK_AFFECTED_POSTS.contains("ORDER BY p.id"));
    assert!(PRELOCK_AFFECTED_POSTS.contains("FOR NO KEY UPDATE OF p"));
    assert!(PRELOCK_AFFECTED_POSTS.contains("AS img(name, width, height, content_version)"));
    assert!(PRELOCK_SIBLING_VIDEOS.contains("ORDER BY v.id"));
    assert!(PRELOCK_SIBLING_VIDEOS.contains("FOR NO KEY UPDATE OF v"));
    assert!(PRELOCK_AFFECTED_IMAGES.contains("ORDER BY img.id"));
    assert!(PRELOCK_AFFECTED_IMAGES.contains("FOR NO KEY UPDATE OF img"));
    assert!(PRELOCK_AFFECTED_IMAGES.contains("WHERE pi.post_id = ANY($2::BIGINT[])"));
    assert!(UPSERT_META_OBJECTS.contains("lease_gen = images.lease_gen + 1"));
    assert!(UPSERT_META_OBJECTS.contains("NOT EXISTS (SELECT 1 FROM posts p WHERE p.title = i.title)"));
    assert!(UPSERT_META_OBJECTS.contains("NOT EXISTS (SELECT 1 FROM images img WHERE img.name = d.name)"));
    assert!(UPSERT_META_OBJECTS.contains("upd_images AS ("));
    assert!(UPSERT_META_OBJECTS.contains("SELECT id FROM upd_images"));
    assert!(UPSERT_META_LINKS.contains("AS u(name, width, height, content_version)"));
}

#[test]
#[ignore = "requires initdb and postgres binaries on PATH"]
fn changed_or_unknown_versions_reset_classification_and_identical_replays_keep_it() {
    // Single-user PostgreSQL runs the production statements without a server or pgvector.
    let cluster = tempfile::tempdir().unwrap();
    let init = Command::new("initdb")
        .args(["--no-locale", "--encoding=UTF8", "--no-sync", "-D"])
        .arg(cluster.path())
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    let sql = format!(
        r#"
        CREATE TYPE image AS (name text, width int, height int);
        CREATE TYPE meta AS (title text, authors text[], tags text[], images image[]);
        CREATE TABLE posts (id bigserial PRIMARY KEY, title text UNIQUE);
        CREATE TABLE videos (id bigserial PRIMARY KEY);
        CREATE TABLE authors (id bigserial PRIMARY KEY, name text UNIQUE);
        CREATE TABLE tags (id bigserial PRIMARY KEY, name text UNIQUE);
        CREATE TABLE images (id bigserial PRIMARY KEY, name text UNIQUE, width int, height int,
            status text DEFAULT 'pending', attempt int DEFAULT 0, claimed_at timestamptz,
            wd_min_persisted_score real, wd_vocab_digest text, dinov3_embedding real[],
            clip_embedding real[], facts_rev bigint DEFAULT 1);
        CREATE TABLE post_images (post_id bigint, image_id bigint, UNIQUE(post_id, image_id));
        CREATE TABLE post_videos (post_id bigint, video_id bigint, UNIQUE(post_id, video_id));
        CREATE TABLE author_posts (author_id bigint, post_id bigint, UNIQUE(author_id, post_id));
        CREATE TABLE tag_posts (tag_id bigint, post_id bigint, UNIQUE(tag_id, post_id));
        CREATE TABLE wd_tag_images (image_id bigint);
        {version_migration}
        {lease_gen_migration}
        CREATE FUNCTION prelock_authors(varchar(100)[]) RETURNS SETOF bigint LANGUAGE SQL AS $body$ {PRELOCK_AFFECTED_AUTHORS} $body$;
        CREATE FUNCTION insert_missing_authors(varchar(100)[]) RETURNS void LANGUAGE SQL AS $body$ {INSERT_MISSING_AUTHORS} $body$;
        CREATE FUNCTION prelock_tags(varchar(100)[]) RETURNS SETOF bigint LANGUAGE SQL AS $body$ {PRELOCK_AFFECTED_TAGS} $body$;
        CREATE FUNCTION insert_missing_tags(varchar(100)[]) RETURNS void LANGUAGE SQL AS $body$ {INSERT_MISSING_TAGS} $body$;
        CREATE FUNCTION prelock_posts(meta[]) RETURNS SETOF bigint LANGUAGE SQL AS $body$ {PRELOCK_AFFECTED_POSTS} $body$;
        CREATE FUNCTION prelock_videos(bigint[]) RETURNS SETOF bigint LANGUAGE SQL AS $body$ {PRELOCK_SIBLING_VIDEOS} $body$;
        CREATE FUNCTION prelock_images(meta[], bigint[]) RETURNS SETOF bigint LANGUAGE SQL AS $body$ {PRELOCK_AFFECTED_IMAGES} $body$;
        CREATE FUNCTION import_objects(meta[]) RETURNS SETOF bigint LANGUAGE SQL AS $body$ {UPSERT_META_OBJECTS} $body$;
        CREATE FUNCTION clear_tags(bigint[]) RETURNS void LANGUAGE SQL AS $body$ {CLEAR_IMAGE_TAGS} $body$;
        CREATE FUNCTION import_links(meta[]) RETURNS void LANGUAGE SQL AS $body$ {UPSERT_META_LINKS} $body$;
        CREATE FUNCTION ingest(version text) RETURNS void LANGUAGE plpgsql AS $$
        DECLARE
            batch meta[] := ARRAY[
                ('album', ARRAY['author'], ARRAY['tag'], ARRAY[('album/photo',8,6,version)::image])::meta
            ];
            author_names varchar(100)[] := ARRAY['author'];
            tag_names varchar(100)[] := ARRAY['tag'];
            locked_posts bigint[];
            touched bigint[];
        BEGIN
            IF (SELECT count(*) FROM prelock_authors(author_names)) < cardinality(author_names) THEN
                PERFORM insert_missing_authors(author_names);
                PERFORM prelock_authors(author_names);
            END IF;
            IF (SELECT count(*) FROM prelock_tags(tag_names)) < cardinality(tag_names) THEN
                PERFORM insert_missing_tags(tag_names);
                PERFORM prelock_tags(tag_names);
            END IF;
            SELECT ARRAY(SELECT prelock_posts(batch)) INTO locked_posts;
            PERFORM prelock_videos(locked_posts);
            PERFORM prelock_images(batch, locked_posts);
            SELECT ARRAY(SELECT import_objects(batch)) INTO touched;
            IF coalesce(cardinality(touched), 0) > 0 THEN
                PERFORM clear_tags(touched);
            END IF;
            PERFORM import_links(batch);
        END $$;
        DO $$
        DECLARE
            previous_rev bigint;
            previous_gen bigint;
        BEGIN
            PERFORM ingest('v1');
            UPDATE images SET status='completed', attempt=1, lease_gen=lease_gen+1, claimed_at=now(),
                wd_min_persisted_score=0.3, wd_vocab_digest='old', dinov3_embedding=ARRAY[1], clip_embedding=ARRAY[2];
            INSERT INTO wd_tag_images SELECT id FROM images;
            SELECT facts_rev, lease_gen INTO previous_rev, previous_gen FROM images;
            PERFORM ingest('v1');
            ASSERT (SELECT status='completed' AND facts_rev=previous_rev AND lease_gen=previous_gen FROM images);
            ASSERT EXISTS (SELECT 1 FROM wd_tag_images);
            PERFORM ingest('v2');
            ASSERT (SELECT status='pending' AND facts_rev>previous_rev AND lease_gen>previous_gen
                AND content_version='v2' AND attempt=0 AND claimed_at IS NULL
                AND wd_min_persisted_score IS NULL AND wd_vocab_digest IS NULL
                AND dinov3_embedding IS NULL AND clip_embedding IS NULL FROM images);
            ASSERT NOT EXISTS (SELECT 1 FROM wd_tag_images);
            PERFORM ingest(NULL);
            UPDATE images SET status='completed';
            SELECT facts_rev, lease_gen INTO previous_rev, previous_gen FROM images;
            PERFORM ingest(NULL);
            ASSERT (SELECT status='pending' AND facts_rev>previous_rev AND lease_gen>previous_gen FROM images);
            ASSERT (SELECT last_value = 1 FROM posts_id_seq);
            ASSERT (SELECT last_value = 1 FROM images_id_seq);
            ASSERT (SELECT last_value = 1 FROM authors_id_seq);
            ASSERT (SELECT last_value = 1 FROM tags_id_seq);
        END $$;
    "#,
        version_migration =
            include_str!("../../migrations/20261202000000_image_content_version.up.sql"),
        lease_gen_migration =
            include_str!("../../migrations/20261202020000_image_lease_gen.up.sql"),
    );
    let mut backend = Command::new("postgres")
        .args(["--single", "-D"])
        .arg(cluster.path())
        .args(["-j", "-c", "exit_on_error=on", "postgres"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(backend.stdin.take().unwrap(), "{sql}\n").unwrap();
    let result = backend.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}
