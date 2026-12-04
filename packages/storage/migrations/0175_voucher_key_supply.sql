-- The per-key supply ceiling for blind-signed tokens (docs/pq-vouchers-research.md §3.3 and §8).
--
-- voucher_key_supply: one row per signing key: what it is for (`voucher` for the $1 vouchers, `vault-included` for
-- Flagship Vault's included-space grants, `peer-backup` for peer-backup space tokens; a key serves one purpose only),
-- how many tokens `.com` signed under it and how many it accepted as spent. A spend is refused with
-- `voucher-key-exhausted` when it would take `spent` past `signed`, so a forger who breaks a key can take at most that
-- key's unspent float. Both numbers are per key: never an account, a payment, a day or anything about who.
--
-- voucher_supply_alarms: at most one row a key, a UTC day and a kind: `near` (spent reached 90 % of signed),
-- `exhausted` (a spend was refused at the ceiling) or `rate` (the day's spends ran far above the key's baseline or
-- took a large share of its float; the daily cron). Read by `npm run ops -- vouchers`; kept 90 days.
--
-- Triggers keep `spent` equal to the rows spent under the key, in the same statement as the nullifier insert or
-- delete, and count a paid issue's units in the statement that records the payment (voucher_payments, 0153): a retry
-- of the same payment never counts twice. Admin, gym, exchange, Vault and peer-backup issues add to `signed`
-- themselves (packages/storage/src/voucherSupply.ts).
--
-- Backfill: each key already in use starts with what the payments table shows it signed and what the nullifier table
-- shows spent, and never less signed than spent.
--
-- Re-runnable up to the ALTER TABLE ... ADD COLUMN near the end (see README.md): every CREATE is guarded and the
-- backfill only inserts missing rows.
CREATE TABLE IF NOT EXISTS voucher_key_supply (
  key_id  TEXT PRIMARY KEY,
  purpose TEXT NOT NULL,
  signed  INTEGER NOT NULL DEFAULT 0,
  spent   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS voucher_supply_alarms (
  day     TEXT NOT NULL,
  key_id  TEXT NOT NULL,
  kind    TEXT NOT NULL,
  spent   INTEGER NOT NULL,
  signed  INTEGER NOT NULL,
  detail  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, key_id, kind)
);

CREATE INDEX IF NOT EXISTS voucher_nullifiers_day_key ON voucher_nullifiers (spent_day, key_id);
CREATE INDEX IF NOT EXISTS pb_token_serials_spent_at ON pb_token_serials (spent_at);

INSERT OR IGNORE INTO voucher_key_supply (key_id, purpose, signed, spent)
  SELECT key_id, 'voucher', 0, 0 FROM voucher_payments WHERE key_id <> '' AND state = 'signed' AND units > 0
  UNION SELECT key_id, 'voucher', 0, 0 FROM voucher_nullifiers;
UPDATE voucher_key_supply SET
  spent  = (SELECT COUNT(*) FROM voucher_nullifiers n WHERE n.key_id = voucher_key_supply.key_id),
  signed = MAX(
    (SELECT COALESCE(SUM(units), 0) FROM voucher_payments p WHERE p.key_id = voucher_key_supply.key_id AND p.units > 0),
    (SELECT COUNT(*) FROM voucher_nullifiers n WHERE n.key_id = voucher_key_supply.key_id)
  )
  WHERE purpose = 'voucher' AND signed = 0 AND spent = 0;

CREATE TRIGGER IF NOT EXISTS voucher_supply_paid AFTER INSERT ON voucher_payments WHEN NEW.state = 'signed' AND NEW.units > 0 AND NEW.key_id <> '' BEGIN INSERT OR IGNORE INTO voucher_key_supply (key_id, purpose, signed, spent) VALUES (NEW.key_id, 'voucher', 0, 0); UPDATE voucher_key_supply SET signed = signed + NEW.units WHERE key_id = NEW.key_id; END;

CREATE TRIGGER IF NOT EXISTS voucher_supply_spend AFTER INSERT ON voucher_nullifiers BEGIN UPDATE voucher_key_supply SET spent = spent + 1 WHERE key_id = NEW.key_id; END;

CREATE TRIGGER IF NOT EXISTS voucher_supply_unspend AFTER DELETE ON voucher_nullifiers BEGIN UPDATE voucher_key_supply SET spent = spent - 1 WHERE key_id = OLD.key_id AND spent > 0; END;

-- Apply-once (README.md): the key a peer-backup token was spent under, and the trigger that counts it. A re-run stops
-- at the ALTER with "duplicate column name" after everything above has re-run cleanly; the trigger exists from the
-- first run.
ALTER TABLE pb_token_serials ADD COLUMN key_id TEXT NOT NULL DEFAULT '';

CREATE TRIGGER IF NOT EXISTS pb_supply_spend AFTER INSERT ON pb_token_serials WHEN NEW.key_id <> '' BEGIN UPDATE voucher_key_supply SET spent = spent + 1 WHERE key_id = NEW.key_id; END;
