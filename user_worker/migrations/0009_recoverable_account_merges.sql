-- Existing login sessions and approvals refer to the original (empty) binding.
-- Every new link or change of ownership/purpose gets a fresh incarnation.
ALTER TABLE user_identities ADD COLUMN binding_id TEXT NOT NULL DEFAULT '';
CREATE TRIGGER identity_binding_insert AFTER INSERT ON user_identities
WHEN NEW.binding_id = ''
BEGIN
    UPDATE user_identities SET binding_id = lower(hex(randomblob(16))) WHERE rowid = NEW.rowid;
END;

CREATE TABLE merge_tickets (
    merge_id TEXT PRIMARY KEY, -- hash of the secret returned to the browser
    initiator_user_id TEXT NOT NULL,
    other_user_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    assurance TEXT NOT NULL,
    strict_age_ok INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX idx_merge_tickets_identity ON merge_tickets(provider_id, issuer, subject);
CREATE INDEX idx_merge_tickets_expiry ON merge_tickets(expires_at);

CREATE TRIGGER identity_binding_delete AFTER DELETE ON user_identities
BEGIN
    DELETE FROM merge_tickets
    WHERE provider_id = OLD.provider_id AND issuer = OLD.issuer AND subject = OLD.subject;
END;
CREATE TRIGGER identity_binding_change AFTER UPDATE OF user_id, purpose ON user_identities
WHEN NEW.user_id != OLD.user_id OR NEW.purpose != OLD.purpose
BEGIN
    DELETE FROM merge_tickets
    WHERE provider_id = OLD.provider_id AND issuer = OLD.issuer AND subject = OLD.subject;
    UPDATE user_identities SET binding_id = lower(hex(randomblob(16)))
    WHERE rowid = NEW.rowid AND NEW.binding_id = OLD.binding_id;
END;

ALTER TABLE account_merges ADD COLUMN initiator_user_id TEXT;
ALTER TABLE account_merges ADD COLUMN legacy_paid_deposits INTEGER;
ALTER TABLE account_merges ADD COLUMN result_json TEXT;
CREATE INDEX idx_account_merges_open ON account_merges(preserved_user_id, abandoned_user_id)
    WHERE status = 'started' AND legacy_paid_deposits IS NOT NULL;

-- D1 serializes authorization, identity changes, and the final transfer.
CREATE TRIGGER merge_claimed AFTER INSERT ON account_merges
WHEN NEW.initiator_user_id IS NOT NULL
BEGIN
    DELETE FROM merge_tickets WHERE merge_id = NEW.merge_id;
END;
CREATE TRIGGER merge_identity_delete BEFORE DELETE ON user_identities
WHEN EXISTS (SELECT 1 FROM account_merges WHERE status = 'started' AND legacy_paid_deposits IS NOT NULL
             AND OLD.user_id IN (preserved_user_id, abandoned_user_id))
BEGIN
    SELECT RAISE(ABORT, 'account merge in progress');
END;
CREATE TRIGGER merge_identity_change BEFORE UPDATE OF user_id, purpose ON user_identities
WHEN EXISTS (SELECT 1 FROM account_merges WHERE status = 'started' AND legacy_paid_deposits IS NOT NULL
             AND OLD.user_id IN (preserved_user_id, abandoned_user_id))
BEGIN
    SELECT RAISE(ABORT, 'account merge in progress');
END;
CREATE TRIGGER merge_identity_insert BEFORE INSERT ON user_identities
WHEN EXISTS (SELECT 1 FROM users_v2 WHERE id = NEW.user_id AND merged_into IS NOT NULL)
  OR EXISTS (SELECT 1 FROM account_merges WHERE status = 'started' AND legacy_paid_deposits IS NOT NULL
             AND abandoned_user_id = NEW.user_id)
BEGIN
    SELECT RAISE(ABORT, 'account is merging or merged');
END;
CREATE TRIGGER merge_complete_once BEFORE UPDATE OF status ON account_merges
WHEN OLD.status = 'completed'
BEGIN
    SELECT RAISE(ABORT, 'merge already completed');
END;

ALTER TABLE payments ADD COLUMN settlement_do_key TEXT;
-- A pre-upgrade receipt already reassigned by a merge has no provable original DO.
-- Leave ambiguous rows unbound; pending ones need reconciliation before credit.
UPDATE payments AS p
SET settlement_do_key = COALESCE((SELECT account_do_key FROM users_v2 WHERE id = p.address), p.address)
WHERE p.status != 'rejected' AND NOT EXISTS (
    SELECT 1 FROM account_merges m WHERE p.address IN (m.preserved_user_id, m.preserved_do_key)
      AND p.created_at <= COALESCE(m.completed_at, unixepoch())
) AND NOT EXISTS (
    -- Older merges could tombstone a source even when their audit insert failed.
    SELECT 1 FROM users_v2 a JOIN users_v2 k ON k.id = a.merged_into
    WHERE p.address IN (k.id, k.account_do_key)
      AND NOT EXISTS (SELECT 1 FROM account_merges m WHERE m.abandoned_user_id = a.id AND m.preserved_user_id = k.id)
);
CREATE TRIGGER payment_settlement_immutable BEFORE UPDATE OF settlement_do_key ON payments
WHEN OLD.settlement_do_key IS NOT NULL AND NEW.settlement_do_key IS NOT OLD.settlement_do_key
BEGIN
    SELECT RAISE(ABORT, 'payment settlement account is immutable');
END;
