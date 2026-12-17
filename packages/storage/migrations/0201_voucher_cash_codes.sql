-- Cash top-up codes (docs/voici-helpdesk.md §11): money was taken by hand and the code buys that many blind vouchers,
-- once. Only the code's hash (voucherPaymentHash("cash", code)), the units and the UTC day are kept. What a code
-- bought is recorded in voucher_payments like every other rail; voiding one marks that row refunded.
--
-- Re-runnable: CREATE ... IF NOT EXISTS.
CREATE TABLE IF NOT EXISTS voucher_cash_codes (
  code_hash TEXT PRIMARY KEY,
  units     INTEGER NOT NULL,
  day       TEXT NOT NULL
);
