-- Partial and status-leading indexes so periodic sweepers, pending gauges,
-- admin listings, and pruning avoid full-table scans over retained rows.
CREATE INDEX IF NOT EXISTS idx_outbox_in_flight
  ON outbox(next_attempt_at) WHERE status = 'in_flight';
CREATE INDEX IF NOT EXISTS idx_outbox_pending_bot
  ON outbox(bot_id) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_outbox_status_created
  ON outbox(status, created_at) WHERE status IN ('delivered', 'dead');
CREATE INDEX IF NOT EXISTS idx_outbox_status_id
  ON outbox(status, id DESC);
