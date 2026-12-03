UPDATE site_settings
SET activation_status = 'active', activated_at = COALESCE(activated_at, unixepoch())
WHERE revision = ?
