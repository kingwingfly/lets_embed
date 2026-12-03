ALTER TABLE site_settings ADD COLUMN activated_at INTEGER;
UPDATE site_settings SET activated_at = updated_at WHERE activation_status = 'active';

CREATE TRIGGER settings_activation_immutable BEFORE UPDATE OF activated_at ON site_settings
WHEN OLD.activated_at IS NOT NULL AND NEW.activated_at IS NOT OLD.activated_at
BEGIN
    SELECT RAISE(ABORT, 'settings activation time is immutable');
END;

-- An admin worker finishing an acknowledgement during rollout may use the old UPDATE.
CREATE TRIGGER settings_activation_ack AFTER UPDATE OF activation_status ON site_settings
WHEN NEW.activation_status = 'active' AND NEW.activated_at IS NULL
BEGIN
    UPDATE site_settings SET activated_at = unixepoch() WHERE revision = NEW.revision;
END;

-- A delayed ACK for a lower revision cannot supersede a higher revision already in force.
CREATE VIEW effective_settings_revisions AS
SELECT s.revision, s.document, COALESCE(s.activated_at, s.updated_at) AS effective_at
FROM site_settings s
WHERE s.activation_status = 'active' AND NOT EXISTS (
    SELECT 1 FROM site_settings newer
    WHERE newer.revision > s.revision AND newer.activation_status = 'active'
      AND COALESCE(newer.activated_at, newer.updated_at) <= COALESCE(s.activated_at, s.updated_at)
);
