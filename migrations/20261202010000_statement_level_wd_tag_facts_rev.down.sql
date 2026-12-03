-- Restore row-level `trg_wd_tag_images_facts_rev` trigger and original
-- `policy_v3_bump_images_and_siblings` helper.

DROP TRIGGER IF EXISTS trg_wd_tag_images_facts_rev_ins ON wd_tag_images;
DROP TRIGGER IF EXISTS trg_wd_tag_images_facts_rev_upd ON wd_tag_images;
DROP TRIGGER IF EXISTS trg_wd_tag_images_facts_rev_del ON wd_tag_images;

DROP FUNCTION IF EXISTS policy_v3_trg_wd_tag_images_ins();
DROP FUNCTION IF EXISTS policy_v3_trg_wd_tag_images_upd();
DROP FUNCTION IF EXISTS policy_v3_trg_wd_tag_images_del();

CREATE OR REPLACE FUNCTION policy_v3_bump_images_and_siblings(
    p_image_ids BIGINT[],
    p_bump_images BOOLEAN
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
DECLARE
    v_post_ids BIGINT[];
BEGIN
    IF p_image_ids IS NULL OR cardinality(p_image_ids) = 0 THEN
        RETURN;
    END IF;

    IF p_bump_images THEN
        UPDATE images
           SET facts_rev = facts_rev + 1
         WHERE id = ANY(p_image_ids);
    END IF;

    SELECT ARRAY(
        SELECT DISTINCT pi.post_id
          FROM post_images pi
         WHERE pi.image_id = ANY(p_image_ids)
    ) INTO v_post_ids;

    IF v_post_ids IS NOT NULL AND cardinality(v_post_ids) > 0 THEN
        UPDATE posts
           SET facts_rev = facts_rev + 1
         WHERE id = ANY(v_post_ids);

        UPDATE videos
           SET facts_rev = facts_rev + 1
         WHERE id IN (
             SELECT DISTINCT pv.video_id
               FROM post_videos pv
              WHERE pv.post_id = ANY(v_post_ids)
         );
    END IF;
END;
$$;

DROP TRIGGER IF EXISTS trg_wd_tag_images_facts_rev ON wd_tag_images;
CREATE TRIGGER trg_wd_tag_images_facts_rev
    AFTER INSERT OR UPDATE OR DELETE ON wd_tag_images
    FOR EACH ROW
    EXECUTE FUNCTION policy_v3_trg_wd_tag_images();
