-- user_worker D1 migration 0012: Mirror subscription expiration timestamp
-- (`plan_period_end`) alongside `users_v2.plan` so admin paid-account counts
-- and filters stay accurate after natural plan expiration, and DO alarm
-- expiration reconciliation can guard against clearing a concurrent renewal.
ALTER TABLE users_v2 ADD COLUMN plan_period_end INTEGER;
CREATE INDEX IF NOT EXISTS idx_users_v2_plan_period_end
    ON users_v2(plan, plan_period_end);
