-- user_worker D1 migration 0013: Record pre-drain permanent merge aborts without
-- rebuilding `account_merges` (whose 0006 CHECK constrains `status IN ('started', 'completed')`).
-- Clearing `legacy_paid_deposits` releases all 0009 identity/merge locks immediately,
-- while a non-NULL `aborted_at` distinguishes aborted rows from pre-0009 legacy rows.
ALTER TABLE account_merges ADD COLUMN aborted_at INTEGER;
