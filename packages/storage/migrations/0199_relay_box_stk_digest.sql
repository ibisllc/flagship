-- The box binding travels on box-register f4. Pending rows retain the exact registered
-- ML-DSA public key until the Worker hashes it and signs the row.

DROP TRIGGER IF EXISTS trg_relay_log_box_inserted;
CREATE TRIGGER IF NOT EXISTS trg_relay_log_box_inserted AFTER INSERT ON servers WHEN NEW.revoked_at IS NULL AND length(NEW.identity_pubkey_hex) = 64 AND lower(NEW.identity_pubkey_hex) NOT GLOB '*[^0-9a-f]*' AND length(NEW.server_domain) BETWEEN 3 AND 253 AND lower(NEW.server_domain) NOT GLOB '*[^a-z0-9.-]*' AND NOT EXISTS (SELECT 1 FROM servers s WHERE s.server_domain <> NEW.server_domain AND lower(s.username) = lower(NEW.username) AND lower(s.identity_pubkey_hex) = lower(NEW.identity_pubkey_hex))
BEGIN
  INSERT INTO relay_log (kind, at, account, src, f1, f2, f3, f4, created_at) VALUES ('box-register', CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER), lower(NEW.username), lower(NEW.server_domain), NULL, lower(NEW.identity_pubkey_hex), CAST(NEW.reg_gen AS TEXT), COALESCE((
    SELECT b.mldsa_pub_hex FROM pq_key_bindings b
    WHERE b.role = 'box-stk' AND b.subject_id = lower(NEW.server_domain)
      AND b.ed25519_pub_hex = lower(NEW.identity_pubkey_hex)
      AND length(b.mldsa_pub_hex) = 3904 AND b.mldsa_pub_hex NOT GLOB '*[^0-9a-f]*'
  ), ''), CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)); END;

DROP TRIGGER IF EXISTS trg_relay_log_box_regen;
CREATE TRIGGER IF NOT EXISTS trg_relay_log_box_regen AFTER UPDATE OF reg_gen ON servers WHEN NEW.reg_gen <> OLD.reg_gen AND NEW.reg_gen >= 1 AND NEW.revoked_at IS NULL AND length(NEW.identity_pubkey_hex) = 64 AND lower(NEW.identity_pubkey_hex) NOT GLOB '*[^0-9a-f]*' AND length(NEW.server_domain) BETWEEN 3 AND 253 AND lower(NEW.server_domain) NOT GLOB '*[^a-z0-9.-]*'
BEGIN
  INSERT INTO relay_log (kind, at, account, src, f1, f2, f3, f4, created_at) VALUES ('box-register', CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER), lower(NEW.username), lower(NEW.server_domain), NULL, lower(NEW.identity_pubkey_hex), CAST(NEW.reg_gen AS TEXT), COALESCE((
    SELECT b.mldsa_pub_hex FROM pq_key_bindings b
    WHERE b.role = 'box-stk' AND b.subject_id = lower(NEW.server_domain)
      AND b.ed25519_pub_hex = lower(NEW.identity_pubkey_hex)
      AND length(b.mldsa_pub_hex) = 3904 AND b.mldsa_pub_hex NOT GLOB '*[^0-9a-f]*'
  ), ''), CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)); END;

DROP TRIGGER IF EXISTS trg_relay_log_box_rekeyed;
CREATE TRIGGER IF NOT EXISTS trg_relay_log_box_rekeyed AFTER UPDATE OF identity_pubkey_hex ON servers WHEN lower(NEW.identity_pubkey_hex) <> lower(OLD.identity_pubkey_hex) AND OLD.revoked_at IS NULL AND NEW.revoked_at IS NULL AND NEW.reg_gen >= 1 AND length(NEW.identity_pubkey_hex) = 64 AND lower(NEW.identity_pubkey_hex) NOT GLOB '*[^0-9a-f]*' AND length(NEW.server_domain) BETWEEN 3 AND 253 AND lower(NEW.server_domain) NOT GLOB '*[^a-z0-9.-]*'
BEGIN
  INSERT INTO relay_log (kind, at, account, src, f1, f2, f3, f4, created_at) VALUES ('box-register', CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER), lower(NEW.username), lower(NEW.server_domain), NULL, lower(NEW.identity_pubkey_hex), CAST(NEW.reg_gen AS TEXT), COALESCE((
    SELECT b.mldsa_pub_hex FROM pq_key_bindings b
    WHERE b.role = 'box-stk' AND b.subject_id = lower(NEW.server_domain)
      AND b.ed25519_pub_hex = lower(NEW.identity_pubkey_hex)
      AND length(b.mldsa_pub_hex) = 3904 AND b.mldsa_pub_hex NOT GLOB '*[^0-9a-f]*'
  ), ''), CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)); END;

CREATE TRIGGER IF NOT EXISTS trg_relay_log_box_stk_insert AFTER INSERT ON pq_key_bindings
WHEN NEW.role = 'box-stk' AND length(NEW.mldsa_pub_hex) = 3904 AND NEW.mldsa_pub_hex NOT GLOB '*[^0-9a-f]*'
BEGIN
  INSERT INTO relay_log (kind, at, account, src, f1, f2, f3, f4, created_at)
  SELECT 'box-register', NEW.stored_at, lower(s.username), lower(s.server_domain), NULL,
    lower(s.identity_pubkey_hex), CAST(s.reg_gen AS TEXT), NEW.mldsa_pub_hex, NEW.stored_at
  FROM servers s
  WHERE lower(s.server_domain) = NEW.subject_id AND lower(s.identity_pubkey_hex) = NEW.ed25519_pub_hex
    AND s.revoked_at IS NULL AND s.reg_gen >= 1; END;

CREATE TRIGGER IF NOT EXISTS trg_relay_log_box_stk_update AFTER UPDATE ON pq_key_bindings
WHEN NEW.role = 'box-stk' AND length(NEW.mldsa_pub_hex) = 3904 AND NEW.mldsa_pub_hex NOT GLOB '*[^0-9a-f]*'
  AND (OLD.ed25519_pub_hex <> NEW.ed25519_pub_hex OR OLD.mldsa_pub_hex <> NEW.mldsa_pub_hex)
BEGIN
  INSERT INTO relay_log (kind, at, account, src, f1, f2, f3, f4, created_at)
  SELECT 'box-register', NEW.stored_at, lower(s.username), lower(s.server_domain), NULL,
    lower(s.identity_pubkey_hex), CAST(s.reg_gen AS TEXT), NEW.mldsa_pub_hex, NEW.stored_at
  FROM servers s
  WHERE lower(s.server_domain) = NEW.subject_id AND lower(s.identity_pubkey_hex) = NEW.ed25519_pub_hex
    AND s.revoked_at IS NULL AND s.reg_gen >= 1; END;

-- Publish the binding for boxes registered before the migration.
INSERT INTO relay_log (kind, at, account, src, f1, f2, f3, f4, created_at)
SELECT 'box-register', b.stored_at, lower(s.username), lower(s.server_domain), NULL,
  lower(s.identity_pubkey_hex), CAST(s.reg_gen AS TEXT), b.mldsa_pub_hex, b.stored_at
FROM pq_key_bindings b JOIN servers s
  ON lower(s.server_domain) = b.subject_id AND lower(s.identity_pubkey_hex) = b.ed25519_pub_hex
WHERE b.role = 'box-stk' AND length(b.mldsa_pub_hex) = 3904 AND b.mldsa_pub_hex NOT GLOB '*[^0-9a-f]*' AND s.revoked_at IS NULL AND s.reg_gen >= 1
  AND NOT EXISTS (
    SELECT 1 FROM relay_log r
    WHERE r.kind = 'box-register' AND r.src = lower(s.server_domain)
      AND r.f2 = b.ed25519_pub_hex AND r.f3 = CAST(s.reg_gen AS TEXT)
      AND r.at = b.stored_at AND r.f4 <> ''
  )
ORDER BY lower(s.server_domain);
