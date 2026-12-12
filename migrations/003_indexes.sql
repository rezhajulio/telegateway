-- Status-leading indexes so periodic sweepers, pending gauges, admin listings,
-- and batched pruning avoid full-table scans without requiring ANALYZE.
CREATE INDEX IF NOT EXISTS idx_outbox_status_id
  ON outbox(status, id DESC);
CREATE INDEX IF NOT EXISTS idx_outbox_status_created
  ON outbox(status, created_at);
