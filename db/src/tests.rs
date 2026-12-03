use super::{CLEAR_IMAGE_TAGS, Image, UPSERT_META_OBJECTS};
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
        CREATE TABLE posts (title text UNIQUE);
        CREATE TABLE authors (name text UNIQUE);
        CREATE TABLE tags (name text UNIQUE);
        CREATE TABLE images (id bigserial PRIMARY KEY, name text UNIQUE, width int, height int,
            status text DEFAULT 'pending', attempt int DEFAULT 0, claimed_at timestamptz,
            wd_min_persisted_score real, wd_vocab_digest text, dinov3_embedding real[],
            clip_embedding real[], facts_rev bigint DEFAULT 1);
        CREATE TABLE wd_tag_images (image_id bigint);
        {migration}
        CREATE FUNCTION import_objects(meta[]) RETURNS SETOF bigint LANGUAGE SQL AS $body$ {UPSERT_META_OBJECTS} $body$;
        CREATE FUNCTION clear_tags(bigint[]) RETURNS void LANGUAGE SQL AS $body$ {CLEAR_IMAGE_TAGS} $body$;
        CREATE FUNCTION ingest(version text) RETURNS void LANGUAGE SQL AS $$
            SELECT clear_tags(ARRAY(SELECT import_objects(ARRAY[
                ('album', ARRAY['author'], ARRAY['tag'], ARRAY[('album/photo',8,6,version)::image])::meta
            ])));
        $$;
        DO $$
        DECLARE previous_rev bigint;
        BEGIN
            PERFORM ingest('v1');
            UPDATE images SET status='completed', attempt=4, claimed_at=now(), wd_min_persisted_score=0.3,
                wd_vocab_digest='old', dinov3_embedding=ARRAY[1], clip_embedding=ARRAY[2];
            INSERT INTO wd_tag_images SELECT id FROM images;
            SELECT facts_rev INTO previous_rev FROM images;
            PERFORM ingest('v1');
            ASSERT (SELECT status='completed' AND facts_rev=previous_rev FROM images);
            ASSERT EXISTS (SELECT 1 FROM wd_tag_images);
            PERFORM ingest('v2');
            ASSERT (SELECT status='pending' AND facts_rev>previous_rev AND content_version='v2'
                AND attempt=0 AND claimed_at IS NULL AND wd_min_persisted_score IS NULL
                AND wd_vocab_digest IS NULL AND dinov3_embedding IS NULL AND clip_embedding IS NULL FROM images);
            ASSERT NOT EXISTS (SELECT 1 FROM wd_tag_images);
            PERFORM ingest(NULL);
            UPDATE images SET status='completed';
            SELECT facts_rev INTO previous_rev FROM images;
            PERFORM ingest(NULL);
            ASSERT (SELECT status='pending' AND facts_rev>previous_rev FROM images);
        END $$;
    "#,
        migration = include_str!("../../migrations/20261202000000_image_content_version.up.sql")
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
