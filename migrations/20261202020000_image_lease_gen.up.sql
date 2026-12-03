-- Monotonic per-image lease/content generation counter that is never reset on
-- content replacement, preventing ABA lease collisions between `db::upsert_metas`
-- (`attempt = 0`) and `embed` (`attempt = attempt + 1`).
ALTER TABLE images
    ADD COLUMN IF NOT EXISTS lease_gen BIGINT NOT NULL DEFAULT 0;
