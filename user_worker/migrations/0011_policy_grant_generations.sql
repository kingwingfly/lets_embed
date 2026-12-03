-- user_worker D1 migration 0011: Per-slug monotonic high-water mark for
-- Policy v3 `grant_generation` allocation.
--
-- Stored as canonical base-10 text so full `u64` generations survive D1/JS
-- round-trips losslessly without 53-bit float or signed 64-bit truncation.
-- Retained across policy deletions so recreating a slug can never reuse any
-- previously issued generation and reactivate consent granted for different content.
CREATE TABLE IF NOT EXISTS policy_grant_generations (
    policy_id      TEXT PRIMARY KEY,
    max_generation TEXT NOT NULL CHECK (length(max_generation) > 0 AND max_generation GLOB '[1-9]*' AND max_generation NOT GLOB '*[^0-9]*'),
    updated_at     INTEGER NOT NULL DEFAULT (unixepoch())
);
