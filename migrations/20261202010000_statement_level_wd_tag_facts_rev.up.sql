-- Replace the row-level `trg_wd_tag_images_facts_rev` trigger with
-- `FOR EACH STATEMENT` transition-table triggers so bulk WD-Tagger deletes,
-- inserts, and upserts bump each affected image, parent post, and sibling
-- video once per statement in deterministic `ORDER BY id` lock order.

CREATE OR REPLACE FUNCTION policy_v3_bump_images_and_siblings(
    p_image_ids BIGINT[],
    p_bump_images BOOLEAN
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
DECLARE
    v_image_ids BIGINT[];
    v_post_ids  BIGINT[];
    v_video_ids BIGINT[];
BEGIN
    IF p_image_ids IS NULL OR cardinality(p_image_ids) = 0 THEN
        RETURN;
    END IF;

    SELECT ARRAY(
        SELECT DISTINCT id
          FROM unnest(p_image_ids) AS u(id)
         WHERE id IS NOT NULL
         ORDER BY id
    ) INTO v_image_ids;

    IF v_image_ids IS NULL OR cardinality(v_image_ids) = 0 THEN
        RETURN;
    END IF;

    SELECT ARRAY(
        SELECT DISTINCT pi.post_id
          FROM post_images pi
         WHERE pi.image_id = ANY(v_image_ids)
         ORDER BY pi.post_id
    ) INTO v_post_ids;

    IF v_post_ids IS NOT NULL AND cardinality(v_post_ids) > 0 THEN
        PERFORM p.id
          FROM posts p
         WHERE p.id = ANY(v_post_ids)
         ORDER BY p.id
           FOR NO KEY UPDATE;

        UPDATE posts
           SET facts_rev = facts_rev + 1
         WHERE id = ANY(v_post_ids);

        SELECT ARRAY(
            SELECT DISTINCT pv.video_id
              FROM post_videos pv
             WHERE pv.post_id = ANY(v_post_ids)
             ORDER BY pv.video_id
        ) INTO v_video_ids;

        IF v_video_ids IS NOT NULL AND cardinality(v_video_ids) > 0 THEN
            PERFORM v.id
              FROM videos v
             WHERE v.id = ANY(v_video_ids)
             ORDER BY v.id
               FOR NO KEY UPDATE;

            UPDATE videos
               SET facts_rev = facts_rev + 1
             WHERE id = ANY(v_video_ids);
        END IF;
    END IF;

    IF p_bump_images THEN
        PERFORM i.id
          FROM images i
         WHERE i.id = ANY(v_image_ids)
         ORDER BY i.id
           FOR NO KEY UPDATE;

        UPDATE images
           SET facts_rev = facts_rev + 1
         WHERE id = ANY(v_image_ids);
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION policy_v3_trg_wd_tag_images_ins()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_image_ids BIGINT[];
BEGIN
    SELECT ARRAY(
        SELECT DISTINCT n.image_id
          FROM new_rows n
         ORDER BY n.image_id
    ) INTO v_image_ids;

    PERFORM policy_v3_bump_images_and_siblings(v_image_ids, TRUE);
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION policy_v3_trg_wd_tag_images_upd()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_image_ids BIGINT[];
BEGIN
    SELECT ARRAY(
        SELECT DISTINCT affected.image_id
          FROM (
              SELECT o.image_id
                FROM old_rows o
                LEFT JOIN new_rows n
                  ON n.wd_tag_id = o.wd_tag_id
                 AND n.image_id = o.image_id
               WHERE n.image_id IS NULL
                  OR o.score IS DISTINCT FROM n.score
              UNION
              SELECT n.image_id
                FROM new_rows n
                LEFT JOIN old_rows o
                  ON o.wd_tag_id = n.wd_tag_id
                 AND o.image_id = n.image_id
               WHERE o.image_id IS NULL
                  OR o.score IS DISTINCT FROM n.score
          ) AS affected
         ORDER BY affected.image_id
    ) INTO v_image_ids;

    PERFORM policy_v3_bump_images_and_siblings(v_image_ids, TRUE);
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION policy_v3_trg_wd_tag_images_del()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_image_ids BIGINT[];
BEGIN
    SELECT ARRAY(
        SELECT DISTINCT o.image_id
          FROM old_rows o
         ORDER BY o.image_id
    ) INTO v_image_ids;

    PERFORM policy_v3_bump_images_and_siblings(v_image_ids, TRUE);
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_wd_tag_images_facts_rev ON wd_tag_images;

DROP TRIGGER IF EXISTS trg_wd_tag_images_facts_rev_ins ON wd_tag_images;
CREATE TRIGGER trg_wd_tag_images_facts_rev_ins
    AFTER INSERT ON wd_tag_images
    REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT
    EXECUTE FUNCTION policy_v3_trg_wd_tag_images_ins();

DROP TRIGGER IF EXISTS trg_wd_tag_images_facts_rev_upd ON wd_tag_images;
CREATE TRIGGER trg_wd_tag_images_facts_rev_upd
    AFTER UPDATE ON wd_tag_images
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT
    EXECUTE FUNCTION policy_v3_trg_wd_tag_images_upd();

DROP TRIGGER IF EXISTS trg_wd_tag_images_facts_rev_del ON wd_tag_images;
CREATE TRIGGER trg_wd_tag_images_facts_rev_del
    AFTER DELETE ON wd_tag_images
    REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT
    EXECUTE FUNCTION policy_v3_trg_wd_tag_images_del();
