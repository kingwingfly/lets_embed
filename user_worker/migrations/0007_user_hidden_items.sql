-- Per-user hidden / disliked (blurred) items across posts, images, and videos.
CREATE TABLE IF NOT EXISTS user_hidden_items (
    user_id    TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('post', 'image', 'video')),
    target_id  INTEGER NOT NULL,
    reason     TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, kind, target_id)
);

CREATE INDEX IF NOT EXISTS idx_user_hidden_items_user_created
    ON user_hidden_items(user_id, created_at DESC);
