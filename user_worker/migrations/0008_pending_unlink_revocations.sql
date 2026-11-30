-- Durable outbox for retryable UserAccount DO session revocations after an identity is
-- unlinked from `user_identities`. Inserted atomically in the same D1 batch as the guarded
-- `DELETE FROM user_identities`, replayed idempotently via `op_id` in DO `session_revoke_ops`,
-- and marked completed (`completed_at IS NOT NULL`) by exact `op_id` once DO acknowledges
-- session revocation so a concurrent unlink retry after a relink never falls back to an
-- un-idempotent `op_id: None` revoke against newly issued sessions.
CREATE TABLE IF NOT EXISTS pending_unlink_revocations (
    user_id           TEXT NOT NULL REFERENCES users_v2(id) ON DELETE CASCADE,
    provider_id       TEXT NOT NULL,
    issuer            TEXT NOT NULL,
    subject           TEXT NOT NULL,
    op_id             TEXT NOT NULL,
    identity_key      TEXT,
    strict_only       INTEGER NOT NULL DEFAULT 0,
    revoke_sid        TEXT,
    invalidate_legacy INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL,
    completed_at      INTEGER,
    PRIMARY KEY (user_id, provider_id, issuer, subject)
);
