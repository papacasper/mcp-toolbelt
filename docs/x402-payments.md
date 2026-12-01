# x402 payment log

Durable, searchable log of every x402 payment attempt and outcome on the MCP Toolbelt.

- **Store:** SQLite table `x402_payments` in `/var/www/papacasper.com/mcp/metrics.db` (same file as the existing `calls` metrics table).
- **Written by:** `src/metrics.ts`, automatically on each `/pay/*` request after mcp-toolbelt starts with this code.
  - Bare 402 challenges (no payment submitted) → `status = 'challenge-only'` from `settlementMetricsMiddleware` (GET and POST).
  - Submitted payments → `settled` or `failed` from the x402 resource server hooks (`onAfterSettle`, `onSettleFailure`, `onVerifyFailure`, `onVerifiedPaymentCanceled`).
- **Existing data:** The `calls` table and its rows are not altered or deleted. Historical `transport = 'pay'` rows were copied once into `x402_payments` with `source = 'backfill'`. Backfill rows may have a null amount because the old table had no amount column.

Set `METRICS_DB_PATH` to use a different database file (tests do this). Default is `metrics.db` in the process working directory.

## Schema

```sql
CREATE TABLE x402_payments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,          -- unix time in milliseconds
  tool TEXT NOT NULL,           -- tool name, e.g. ssl_cert_check
  endpoint TEXT,                -- /pay/<tool> or the public resource URL
  payer TEXT,                   -- EVM address; null for challenge-only
  amount_atomic TEXT,           -- USDC atomic units (6 decimals)
  amount_usdc TEXT,             -- same amount as a 6-decimal string, e.g. 0.010000
  network TEXT NOT NULL DEFAULT 'eip155:8453',
  chain TEXT NOT NULL DEFAULT 'Base',
  tx_hash TEXT,                 -- settlement transaction if submitted/settled
  status TEXT NOT NULL,         -- settled | failed | challenge-only
  reason TEXT,                  -- failure reason, or 'payment required' for challenges
  method TEXT,                  -- HTTP method when known (GET/POST)
  calls_id INTEGER,             -- matching calls.id for backfilled rows
  source TEXT NOT NULL DEFAULT 'live'  -- live | backfill
);
```

### Indexes

- `idx_x402_payments_ts` on `(ts)`
- `idx_x402_payments_tool` on `(tool)`
- `idx_x402_payments_payer` on `(payer)`
- `idx_x402_payments_amount` on `(amount_usdc)`
- `idx_x402_payments_status` on `(status)`

### View

`v_x402_payments` is the same columns plus `ts_utc` (`datetime(ts / 1000, 'unixepoch')`).

Statuses:

- `challenge-only` — the server returned 402 and no payment payload was submitted.
- `failed` — a payment was submitted but verify/settle failed, or a verified payment was canceled before settlement.
- `settled` — settlement succeeded; `tx_hash` and `payer` should be present.

## Query interface

`scripts/payments-query` is a read-only CLI (Python 3). It talks to `metrics.db` and does not change data.

```bash
cd /var/www/papacasper.com/mcp

# recent rows (default 50)
./scripts/payments-query

# filters
./scripts/payments-query --tool ssl_cert_check
./scripts/payments-query --status settled
./scripts/payments-query --status failed
./scripts/payments-query --status challenge-only
./scripts/payments-query --payer 0x84997667e15cff4a5581209853519cf038e14395
./scripts/payments-query --from 2026-11-17 --to 2026-12-01
./scripts/payments-query --from 2026-12-01T09:00 --limit 20

# one row, counts, or the SQL schema
./scripts/payments-query --id 1
./scripts/payments-query --counts
./scripts/payments-query --schema
```

`--from` / `--to` are America/Chicago. A date-only `--to` is inclusive for that day. Times in the table output are labeled CST/CDT via that zone.

## Example SQL

```sql
sqlite3 /var/www/papacasper.com/mcp/metrics.db

SELECT * FROM v_x402_payments ORDER BY ts DESC LIMIT 20;

SELECT * FROM x402_payments
 WHERE tool = 'ssl_cert_check' AND status = 'challenge-only'
 ORDER BY ts DESC;

SELECT * FROM x402_payments
 WHERE payer = '0x84997667e15cff4a5581209853519cf038e14395' COLLATE NOCASE;

SELECT * FROM x402_payments
 WHERE ts >= 1760000000000 AND ts < 1760100000000;

SELECT * FROM x402_payments WHERE status = 'settled' ORDER BY ts DESC;

SELECT * FROM x402_payments WHERE status = 'failed' ORDER BY ts DESC;

SELECT status, COUNT(*) FROM x402_payments GROUP BY status;
```

Open the database read-only if the Toolbelt is running: `sqlite3 'file:/var/www/papacasper.com/mcp/metrics.db?mode=ro'`.
