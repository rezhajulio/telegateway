// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! SQLite-backed outbox storage. One row per accepted update; the dispatcher
//! claims due rows atomically so a crash can never lose or double-claim one.
use std::{collections::HashMap, time::Duration};

use sqlx::{
    Row,
    sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
    },
};

use super::now_millis;

/// A queued update claimed for delivery.
#[derive(Debug)]
pub struct OutboxRow {
    /// Database row id.
    pub id: i64,
    /// Which bot this update is for.
    pub bot_id: String,
    /// Telegram's update id; dedupe key together with `bot_id`.
    pub update_id: i64,
    /// Optional chat key for per-chat in-order delivery.
    pub chat_key: Option<i64>,
    /// The raw JSON body Telegram sent.
    pub payload: String,
    /// Delivery attempts so far.
    pub attempts: i64,
}
/// One row in the outbox listing.
#[derive(Debug, serde::Serialize)]
pub struct OutboxEntry {
    /// Database row id.
    pub id: i64,
    /// Which bot this update is for.
    pub bot_id: String,
    /// Telegram's update id.
    pub update_id: i64,
    /// pending, in_flight, delivered, or dead.
    pub status: String,
    /// Delivery attempts so far.
    pub attempts: i64,
    /// Unix millis of the next scheduled attempt, if any.
    pub next_attempt_at: Option<i64>,
    /// Last delivery error, if any.
    pub last_error: Option<String>,
    /// Unix millis when the update was accepted.
    pub created_at: i64,
}

/// Per-status outbox row counts for a single bot.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct OutboxCounts {
    /// Rows waiting to be claimed or backed off for retry.
    pub pending: i64,
    /// Rows currently claimed by a dispatcher.
    pub in_flight: i64,
    /// Rows successfully delivered to the downstream bot.
    pub delivered: i64,
    /// Rows that exhausted retries or failed permanently.
    pub dead: i64,
}

/// Statuses accepted by the list filter.
pub const OUTBOX_STATUSES: &[&str] = &["pending", "in_flight", "delivered", "dead"];

/// Result of an insert that enforces a queue cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    /// The update was stored.
    Inserted,
    /// The `(bot_id, update_id)` pair was already stored; a redelivery.
    Duplicate,
    /// The bot already has `cap` rows pending or in flight; nothing was stored.
    CapExceeded,
}

/// Combined duplicate and queue-depth pre-check result for webhook ingress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngressPrecheck {
    /// Whether `(bot_id, update_id)` already exists in the outbox.
    pub exists: bool,
    /// Current count of `pending` and `in_flight` rows for the bot.
    pub pending_total: i64,
}

/// Per-bot counts of `pending` and `dead` outbox rows fetched in a single query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboxGaugeCounts {
    /// Count of `pending` rows keyed by `bot_id`.
    pub pending: HashMap<String, u64>,
    /// Count of `dead` rows keyed by `bot_id`.
    pub dead: HashMap<String, u64>,
}

/// Summary of resetting stale or startup `in_flight` outbox rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InFlightResetReport {
    /// Number of `in_flight` rows returned to `pending`.
    pub requeued: u64,
    /// Number of `in_flight` rows dead-lettered because they had already
    /// reached `max_attempts`, keyed by `bot_id`.
    pub dead_lettered_by_bot: HashMap<String, u64>,
}

impl InFlightResetReport {
    /// Total number of rows dead-lettered across all bots.
    pub fn total_dead_lettered(&self) -> u64 {
        self.dead_lettered_by_bot.values().copied().sum()
    }
}

/// Result of recording a failed delivery attempt on an outbox row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkFailedOutcome {
    /// The row was requeued as `pending` and will be retried after this delay.
    RetryScheduled(Duration),
    /// The row reached `max_attempts` and transitioned to `dead`.
    DeadLettered,
    /// The row was no longer `in_flight` (e.g. reclaimed concurrently by the
    /// sweeper), so no status transition occurred.
    NotInFlight,
}

/// SQLite-backed outbox storage. Clone is cheap: clones share the pool.
#[derive(Debug, Clone)]
pub struct Store {
    pool: SqlitePool,
}

impl Store {
    /// Open (creating) the database, run migrations, and requeue rows left
    /// `in_flight` by a previous run as `pending` (keeping their attempt
    /// count): they may never have been delivered.
    pub async fn open(path: &str) -> Result<Self, sqlx::Error> {
        Self::open_inner(path, None).await.map(|(store, _)| store)
    }

    /// Open the database and dead-letter any leftover `in_flight` rows that
    /// have already reached `max_attempts`, requeueing the rest as `pending`.
    pub async fn open_with_max_attempts(
        path: &str,
        max_attempts: u32,
    ) -> Result<Self, sqlx::Error> {
        Self::open_inner(path, Some(max_attempts))
            .await
            .map(|(store, _)| store)
    }

    /// Open the database, run migrations, reset any leftover `in_flight` rows
    /// (dead-lettering those at or above `max_attempts` when `Some`), and
    /// return both the [`Store`] and the startup [`InFlightResetReport`].
    pub async fn open_with_report(
        path: &str,
        max_attempts: Option<u32>,
    ) -> Result<(Self, InFlightResetReport), sqlx::Error> {
        Self::open_inner(path, max_attempts).await
    }

    async fn open_inner(
        path: &str,
        max_attempts: Option<u32>,
    ) -> Result<(Self, InFlightResetReport), sqlx::Error> {
        // WAL mode with Synchronous::Normal avoids fsync per transaction while
        // maintaining crash safety against application/OS failure.
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(16)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(options)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        let store = Self { pool };
        let report = store
            .reset_in_flight_with_report(None, max_attempts)
            .await?;
        Ok((store, report))
    }

    /// Count of rows with status 'pending' or 'in_flight' for the given bot.
    pub async fn pending_total(&self, bot_id: &str) -> Result<i64, sqlx::Error> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS count FROM outbox WHERE bot_id = ? AND status IN ('pending', 'in_flight')",
        )
        .bind(bot_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get::<i64, _>("count"))
    }

    /// Close the underlying connection pool.
    pub async fn close(&self) {
        self.pool.close().await;
    }
    /// Cheap liveness check for the readiness probe.
    pub async fn ping(&self) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT 1").fetch_one(&self.pool).await?;
        Ok(())
    }

    /// Requeue `in_flight` rows back to `pending`, keeping their attempt
    /// count intact. With `stale_after`, only rows claimed longer ago than
    /// that are affected (the runtime sweeper); without it, every `in_flight`
    /// row is affected (startup recovery).
    ///
    /// `claim_due` stamps `next_attempt_at` with the claim time while a row is
    /// `in_flight`, so it doubles as the staleness clock here.
    pub async fn reset_in_flight(&self, stale_after: Option<Duration>) -> Result<u64, sqlx::Error> {
        self.reset_in_flight_with_max_attempts(stale_after, None)
            .await
    }

    /// Like [`Store::reset_in_flight`], but when `max_attempts` is `Some`,
    /// stale `in_flight` rows that have already reached `max_attempts` are
    /// dead-lettered instead of requeued, preventing crash-looping rows from
    /// looping forever.
    pub async fn reset_in_flight_with_max_attempts(
        &self,
        stale_after: Option<Duration>,
        max_attempts: Option<u32>,
    ) -> Result<u64, sqlx::Error> {
        let report = self
            .reset_in_flight_with_report(stale_after, max_attempts)
            .await?;
        Ok(report.requeued + report.total_dead_lettered())
    }

    /// Like [`Store::reset_in_flight_with_max_attempts`], returning a
    /// structured [`InFlightResetReport`] with per-bot dead-letter counts so
    /// callers can emit dead-letter metrics accurately.
    pub async fn reset_in_flight_with_report(
        &self,
        stale_after: Option<Duration>,
        max_attempts: Option<u32>,
    ) -> Result<InFlightResetReport, sqlx::Error> {
        let cutoff = stale_after.map(|max_age| {
            let max_age_ms = i64::try_from(max_age.as_millis()).unwrap_or(i64::MAX);
            now_millis().saturating_sub(max_age_ms)
        });

        let mut dead_lettered_by_bot: HashMap<String, u64> = HashMap::new();
        if let Some(max) = max_attempts {
            let dead_bots: Vec<String> = match cutoff {
                Some(cutoff) => {
                    sqlx::query_scalar(
                        "UPDATE outbox
                         SET status = 'dead',
                             next_attempt_at = NULL,
                             last_error = COALESCE(last_error, 'stale in-flight claim exceeded max attempts')
                         WHERE status = 'in_flight'
                           AND attempts >= ?
                           AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
                         RETURNING bot_id",
                    )
                    .bind(i64::from(max))
                    .bind(cutoff)
                    .fetch_all(&self.pool)
                    .await?
                }
                None => {
                    sqlx::query_scalar(
                        "UPDATE outbox
                         SET status = 'dead',
                             next_attempt_at = NULL,
                             last_error = COALESCE(last_error, 'in-flight claim exceeded max attempts')
                         WHERE status = 'in_flight'
                           AND attempts >= ?
                         RETURNING bot_id",
                    )
                    .bind(i64::from(max))
                    .fetch_all(&self.pool)
                    .await?
                }
            };
            let dead_lettered = dead_bots.len() as u64;
            for bot_id in dead_bots {
                *dead_lettered_by_bot.entry(bot_id).or_insert(0) += 1;
            }
            if dead_lettered > 0 {
                tracing::warn!(
                    dead_lettered,
                    stale_only = stale_after.is_some(),
                    "outbox: dead-lettered in-flight updates that exhausted max_attempts"
                );
            }
        }

        let res = match cutoff {
            Some(cutoff) => {
                sqlx::query(
                    "UPDATE outbox SET status = 'pending'
                     WHERE status = 'in_flight'
                       AND (next_attempt_at IS NULL OR next_attempt_at <= ?)",
                )
                .bind(cutoff)
                .execute(&self.pool)
                .await?
            }
            None => {
                sqlx::query("UPDATE outbox SET status = 'pending' WHERE status = 'in_flight'")
                    .execute(&self.pool)
                    .await?
            }
        };
        let requeued = res.rows_affected();
        if requeued > 0 {
            tracing::warn!(
                requeued,
                stale_only = stale_after.is_some(),
                "outbox: requeued in-flight updates"
            );
        }
        Ok(InFlightResetReport {
            requeued,
            dead_lettered_by_bot,
        })
    }

    /// Cheap covering-index check for whether `(bot_id, update_id)` is
    /// already stored (any status), without reading the payload column.
    pub async fn exists(&self, bot_id: &str, update_id: i64) -> Result<bool, sqlx::Error> {
        let found: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM outbox WHERE bot_id = ? AND update_id = ? LIMIT 1")
                .bind(bot_id)
                .bind(update_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(found.is_some())
    }

    /// Combined index-only pre-check for webhook ingress: checks whether
    /// `(bot_id, update_id)` already exists and counts the bot's pending +
    /// in-flight rows in a single SQLite round-trip.
    pub async fn ingress_precheck(
        &self,
        bot_id: &str,
        update_id: i64,
    ) -> Result<IngressPrecheck, sqlx::Error> {
        let row = sqlx::query(
            "SELECT
               EXISTS(SELECT 1 FROM outbox WHERE bot_id = ? AND update_id = ?) AS already_exists,
               (SELECT COUNT(*) FROM outbox WHERE bot_id = ? AND status IN ('pending', 'in_flight')) AS pending_total",
        )
        .bind(bot_id)
        .bind(update_id)
        .bind(bot_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(IngressPrecheck {
            exists: row.get::<i64, _>("already_exists") != 0,
            pending_total: row.get::<i64, _>("pending_total"),
        })
    }
    /// Insert an accepted update with an optional chat key. Returns `false` when
    /// the `(bot_id, update_id)` pair is already queued: a Telegram redelivery.
    pub async fn insert(
        &self,
        bot_id: &str,
        update_id: i64,
        chat_key: Option<i64>,
        payload: &str,
    ) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            "INSERT OR IGNORE INTO outbox(bot_id, update_id, chat_key, payload, created_at)
             VALUES(?, ?, ?, ?, ?)",
        )
        .bind(bot_id)
        .bind(update_id)
        .bind(chat_key)
        .bind(payload)
        .bind(now_millis())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Insert an accepted update only while the bot holds fewer than `cap`
    /// pending or in-flight rows. The count and the insert run in one
    /// statement, so a concurrent burst cannot push the queue past the cap.
    ///
    /// `RETURNING` distinguishes a stored row from either rejection; a zero-row
    /// result is classified by a follow-up existence probe, which runs only on
    /// that rare path.
    pub async fn insert_with_cap(
        &self,
        bot_id: &str,
        update_id: i64,
        chat_key: Option<i64>,
        payload: &str,
        cap: u64,
    ) -> Result<InsertOutcome, sqlx::Error> {
        let cap = i64::try_from(cap).unwrap_or(i64::MAX);
        let inserted: Option<i64> = sqlx::query_scalar(
            "INSERT INTO outbox(bot_id, update_id, chat_key, payload, created_at)
             SELECT ?, ?, ?, ?, ?
             WHERE (SELECT COUNT(*) FROM outbox
                    WHERE bot_id = ? AND status IN ('pending', 'in_flight')) < ?
             ON CONFLICT(bot_id, update_id) DO NOTHING
             RETURNING id",
        )
        .bind(bot_id)
        .bind(update_id)
        .bind(chat_key)
        .bind(payload)
        .bind(now_millis())
        .bind(bot_id)
        .bind(cap)
        .fetch_optional(&self.pool)
        .await?;
        if inserted.is_some() {
            return Ok(InsertOutcome::Inserted);
        }
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM outbox WHERE bot_id = ? AND update_id = ? LIMIT 1")
                .bind(bot_id)
                .bind(update_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(if exists.is_some() {
            InsertOutcome::Duplicate
        } else {
            InsertOutcome::CapExceeded
        })
    }

    /// Atomically claim due rows for one bot and bump their attempt counter.
    /// Returns rows ordered by database id.
    pub async fn claim_due(&self, bot_id: &str, limit: i64) -> Result<Vec<OutboxRow>, sqlx::Error> {
        let now = now_millis();
        let rows = sqlx::query(
            // `next_attempt_at` doubles as the claim stamp while in_flight:
            // the sweeper requeues rows whose stamp is older than its
            // threshold, unblocking per-chat ordering.
            "UPDATE outbox SET status = 'in_flight', attempts = attempts + 1,
                  next_attempt_at = ?
             WHERE id IN (
               SELECT o.id FROM outbox o
               WHERE o.bot_id = ? AND o.status = 'pending'
                 AND (o.next_attempt_at IS NULL OR o.next_attempt_at <= ?)
                 AND (o.chat_key IS NULL OR NOT EXISTS (
                   SELECT 1 FROM outbox p
                   WHERE p.bot_id = o.bot_id AND p.chat_key = o.chat_key AND p.id < o.id
                     AND (p.status = 'in_flight'
                          OR (p.status = 'pending' AND p.next_attempt_at > ?))
                 ))
               ORDER BY o.id LIMIT ?
             )
             RETURNING id, bot_id, update_id, chat_key, payload, attempts",
        )
        .bind(now)
        .bind(bot_id)
        .bind(now)
        .bind(now)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut rows: Vec<OutboxRow> = rows
            .iter()
            .map(|r| OutboxRow {
                id: r.get("id"),
                bot_id: r.get("bot_id"),
                update_id: r.get("update_id"),
                chat_key: r.get("chat_key"),
                payload: r.get("payload"),
                attempts: r.get("attempts"),
            })
            .collect();
        rows.sort_by_key(|r| r.id);
        Ok(rows)
    }

    /// Mark a claimed row delivered and clear its claim timestamp.
    pub async fn mark_delivered(&self, id: i64) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE outbox SET status = 'delivered', next_attempt_at = NULL WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Immediately mark a row dead (permanent failure).
    pub async fn mark_dead(&self, id: i64, error: &str) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            "UPDATE outbox SET status = 'dead', last_error = ? WHERE id = ? AND status = 'in_flight'",
        )
        .bind(error)
        .bind(id)
        .execute(&self.pool)
        .await?;
        let affected = res.rows_affected() > 0;
        if !affected {
            tracing::warn!(id, "outbox mark_dead skipped: row not in_flight");
        }
        Ok(affected)
    }

    /// Record a failed attempt. Returns the backoff when the row is
    /// requeued, or `None` when it crossed `max_attempts` and was
    /// dead-lettered.
    pub async fn mark_failed(
        &self,
        id: i64,
        error: &str,
        max_attempts: u32,
    ) -> Result<Option<Duration>, sqlx::Error> {
        self.mark_failed_with_min_delay(id, error, max_attempts, None)
            .await
    }

    /// Record a failed attempt with an optional minimum delay (e.g. from Retry-After).
    /// Atomically updates the row if `status = 'in_flight'`. Returns `None` if dead-lettered
    /// or if the row is no longer in_flight.
    pub async fn mark_failed_with_min_delay(
        &self,
        id: i64,
        error: &str,
        max_attempts: u32,
        min_delay: Option<Duration>,
    ) -> Result<Option<Duration>, sqlx::Error> {
        match self
            .mark_failed_with_outcome(id, error, max_attempts, min_delay)
            .await?
        {
            MarkFailedOutcome::RetryScheduled(delay) => Ok(Some(delay)),
            MarkFailedOutcome::DeadLettered | MarkFailedOutcome::NotInFlight => Ok(None),
        }
    }

    /// Record a failed attempt with an optional minimum delay (e.g. from
    /// `Retry-After`), distinguishing between a retry schedule, a transition
    /// to `dead`, and a no-op because the row is no longer `in_flight`.
    pub async fn mark_failed_with_outcome(
        &self,
        id: i64,
        error: &str,
        max_attempts: u32,
        min_delay: Option<Duration>,
    ) -> Result<MarkFailedOutcome, sqlx::Error> {
        let now = now_millis();
        let min_delay_ms = min_delay
            .map(|d| d.as_millis().min(3_600_000) as i64)
            .unwrap_or(0);
        let jitter = 0.8 + fastrand::f64() * 0.4;
        let row = sqlx::query(
            "UPDATE outbox
             SET status = CASE WHEN attempts >= ? THEN 'dead' ELSE 'pending' END,
                 next_attempt_at = CASE
                     WHEN attempts >= ? THEN NULL
                     ELSE ? + MAX(?, CAST(MIN(3600000, 5000 * (1 << MIN(MAX(attempts - 1, 0), 10))) * ? AS INTEGER))
                 END,
                 last_error = ?
             WHERE id = ? AND status = 'in_flight'
             RETURNING status, attempts, next_attempt_at",
        )
        .bind(i64::from(max_attempts))
        .bind(i64::from(max_attempts))
        .bind(now)
        .bind(min_delay_ms)
        .bind(jitter)
        .bind(error)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            tracing::warn!(id, "outbox mark_failed skipped: row not in_flight");
            return Ok(MarkFailedOutcome::NotInFlight);
        };

        let status: String = row.get("status");
        if status == "dead" {
            Ok(MarkFailedOutcome::DeadLettered)
        } else {
            let next: Option<i64> = row.get("next_attempt_at");
            let delay_ms = next.unwrap_or(now).saturating_sub(now);
            Ok(MarkFailedOutcome::RetryScheduled(Duration::from_millis(
                delay_ms as u64,
            )))
        }
    }

    /// Outbox rows, newest first. `status` is one of `pending`,
    /// `in_flight`, `delivered`, `dead`, or `all`. Optionally filtered by
    /// bot and capped at `limit` rows.
    pub async fn list(
        &self,
        status: &str,
        bot_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<OutboxEntry>, sqlx::Error> {
        self.list_before(status, bot_id, None, limit).await
    }

    /// Outbox rows, newest first, optionally starting strictly before
    /// `before_id` for cursor pagination. `status` is one of `pending`,
    /// `in_flight`, `delivered`, `dead`, or `all`. Optionally filtered by
    /// bot and capped at `limit` rows (negative limits are clamped to `0`).
    pub async fn list_before(
        &self,
        status: &str,
        bot_id: Option<&str>,
        before_id: Option<i64>,
        limit: i64,
    ) -> Result<Vec<OutboxEntry>, sqlx::Error> {
        let mut builder = sqlx::QueryBuilder::new(
            "SELECT id, bot_id, update_id, status, attempts, next_attempt_at, last_error, created_at FROM outbox WHERE 1 = 1",
        );
        if status != "all" {
            builder.push(" AND status = ").push_bind(status);
        }
        if let Some(bot) = bot_id {
            builder.push(" AND bot_id = ").push_bind(bot);
        }
        if let Some(before) = before_id {
            builder.push(" AND id < ").push_bind(before);
        }
        builder
            .push(" ORDER BY id DESC LIMIT ")
            .push_bind(limit.max(0));

        let rows = builder.build().fetch_all(&self.pool).await?;
        Ok(rows
            .iter()
            .map(|r| OutboxEntry {
                id: r.get("id"),
                bot_id: r.get("bot_id"),
                update_id: r.get("update_id"),
                status: r.get("status"),
                attempts: r.get("attempts"),
                next_attempt_at: r.get("next_attempt_at"),
                last_error: r.get("last_error"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    /// Newest stored payload for a `(bot_id, update_id)` pair, whatever its
    /// status. Used by the replay API.
    pub async fn find_payload(
        &self,
        bot_id: &str,
        update_id: i64,
    ) -> Result<Option<String>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT payload FROM outbox
             WHERE bot_id = ? AND update_id = ?
             ORDER BY id DESC LIMIT 1",
        )
        .bind(bot_id)
        .bind(update_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.get("payload")))
    }

    /// Drop delivered rows older than `delivered_cutoff`, dead rows older
    /// than `dead_cutoff` (both unix millis), and dead letters beyond
    /// `max_dead_per_bot` per bot. Deletes in bounded batches so pruning a
    /// large backlog does not hold SQLite's write lock across the full table.
    pub async fn prune(
        &self,
        delivered_cutoff: i64,
        dead_cutoff: i64,
        max_dead_per_bot: i64,
    ) -> Result<(), sqlx::Error> {
        const BATCH_SIZE: i64 = 1000;

        loop {
            let res = sqlx::query(
                "DELETE FROM outbox WHERE id IN (
                   SELECT id FROM outbox
                   WHERE status = 'delivered' AND created_at < ?
                   LIMIT ?
                 )",
            )
            .bind(delivered_cutoff)
            .bind(BATCH_SIZE)
            .execute(&self.pool)
            .await?;
            if (res.rows_affected() as i64) < BATCH_SIZE {
                break;
            }
            tokio::task::yield_now().await;
        }

        loop {
            let res = sqlx::query(
                "DELETE FROM outbox WHERE id IN (
                   SELECT id FROM outbox
                   WHERE status = 'dead' AND created_at < ?
                   LIMIT ?
                 )",
            )
            .bind(dead_cutoff)
            .bind(BATCH_SIZE)
            .execute(&self.pool)
            .await?;
            if (res.rows_affected() as i64) < BATCH_SIZE {
                break;
            }
            tokio::task::yield_now().await;
        }

        // Cap dead letters per bot in bounded batches using the `(bot_id, status, id)` index.
        let over_cap: Vec<(String, i64)> = sqlx::query(
            "SELECT bot_id, COUNT(*) AS n
             FROM outbox
             WHERE status = 'dead'
             GROUP BY bot_id
             HAVING COUNT(*) > ?",
        )
        .bind(max_dead_per_bot)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|r| (r.get("bot_id"), r.get::<i64, _>("n")))
        .collect();

        for (bot_id, count) in over_cap {
            let mut remaining = count.saturating_sub(max_dead_per_bot);
            while remaining > 0 {
                let batch = remaining.min(BATCH_SIZE);
                let res = sqlx::query(
                    "DELETE FROM outbox WHERE id IN (
                       SELECT id FROM outbox
                       WHERE bot_id = ? AND status = 'dead'
                       ORDER BY id ASC
                       LIMIT ?
                     )",
                )
                .bind(&bot_id)
                .bind(batch)
                .execute(&self.pool)
                .await?;
                let deleted = res.rows_affected() as i64;
                if deleted == 0 {
                    break;
                }
                remaining = remaining.saturating_sub(deleted);
                if remaining > 0 {
                    tokio::task::yield_now().await;
                }
            }
        }

        Ok(())
    }

    /// Requeue claimed (`in_flight`) rows as pending without burning attempts.
    /// Used when the circuit breaker opens mid-drain or during shutdown.
    pub async fn requeue(&self, ids: &[i64]) -> Result<(), sqlx::Error> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut builder = sqlx::QueryBuilder::new(
            "UPDATE outbox SET status = 'pending', attempts = MAX(attempts - 1, 0) WHERE status = 'in_flight' AND id IN (",
        );
        let mut separated = builder.separated(", ");
        for id in ids {
            separated.push_bind(*id);
        }
        separated.push_unseparated(")");
        builder.build().execute(&self.pool).await?;
        Ok(())
    }

    /// Clear backoff timers for a bot's pending rows, so they become due
    /// immediately. Used on circuit-breaker recovery.
    pub async fn wake_pending(&self, bot_id: &str) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE outbox SET next_attempt_at = NULL WHERE bot_id = ? AND status = 'pending'",
        )
        .bind(bot_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Clear the backoff timer of a bot's oldest pending row so a half-open
    /// breaker has a probe candidate instead of waiting out that row's
    /// backoff. Returns `true` when a pending row was woken.
    pub async fn wake_oldest_pending(&self, bot_id: &str) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            "UPDATE outbox SET next_attempt_at = NULL
             WHERE id = (SELECT id FROM outbox
                         WHERE bot_id = ? AND status = 'pending'
                         ORDER BY id LIMIT 1)",
        )
        .bind(bot_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Clear the backoff timer of a bot's oldest pending row other than
    /// `exclude_id`. Used when a half-open probe gets a 4xx (proving
    /// reachability without confirming general downstream health): waking at
    /// most one other row avoids stalling recovery while preserving backoff
    /// on the rest of the queue if normal requests are still failing.
    pub async fn wake_oldest_pending_excluding(
        &self,
        bot_id: &str,
        exclude_id: i64,
    ) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            "UPDATE outbox SET next_attempt_at = NULL
             WHERE id = (SELECT id FROM outbox
                         WHERE bot_id = ? AND status = 'pending' AND id != ?
                         ORDER BY id LIMIT 1)",
        )
        .bind(bot_id)
        .bind(exclude_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Pending row counts per bot, for the `telegateway.outbox.pending` gauge.
    pub async fn pending_counts(&self) -> Result<Vec<(String, i64)>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT bot_id, COUNT(*) AS n FROM outbox WHERE status = 'pending' GROUP BY bot_id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| (r.get("bot_id"), r.get::<i64, _>("n")))
            .collect())
    }

    /// Requeue dead-lettered rows for `bot_id` back to `pending`, resetting
    /// `attempts`, `next_attempt_at`, and `last_error`, and returning the
    /// `update_id`s of the actually requeued rows ordered by outbox row `id`
    /// ascending.
    ///
    /// When `update_ids` is `Some`, deduplicates the input and requeues only
    /// dead rows whose `update_id` is in the slice inside a single SQLite
    /// transaction (an empty slice is a no-op returning an empty `Vec`).
    /// When `update_ids` is `None`, requeues up to `limit` oldest dead rows
    /// (`ORDER BY id ASC`; a non-positive `limit` returns an empty `Vec`).
    pub async fn requeue_dead(
        &self,
        bot_id: &str,
        update_ids: Option<&[i64]>,
        limit: i64,
    ) -> Result<Vec<i64>, sqlx::Error> {
        match update_ids {
            Some(ids) => self.requeue_dead_by_ids(bot_id, ids).await,
            None => self.requeue_dead_limit(bot_id, limit).await,
        }
    }

    async fn requeue_dead_by_ids(
        &self,
        bot_id: &str,
        ids: &[i64],
    ) -> Result<Vec<i64>, sqlx::Error> {
        const CHUNK_SIZE: usize = 500;
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let mut unique_ids = ids.to_vec();
        unique_ids.sort_unstable();
        unique_ids.dedup();

        let mut tx = self.pool.begin().await?;
        let mut requeued: Vec<(i64, i64)> = Vec::new();
        for chunk in unique_ids.chunks(CHUNK_SIZE) {
            let mut builder = sqlx::QueryBuilder::new(
                "UPDATE outbox
                 SET status = 'pending',
                     attempts = 0,
                     next_attempt_at = NULL,
                     last_error = NULL
                 WHERE bot_id = ",
            );
            builder
                .push_bind(bot_id)
                .push(" AND status = 'dead' AND update_id IN (");
            let mut separated = builder.separated(", ");
            for id in chunk {
                separated.push_bind(*id);
            }
            separated.push_unseparated(") RETURNING id, update_id");
            let rows = builder.build().fetch_all(&mut *tx).await?;
            requeued.extend(
                rows.into_iter()
                    .map(|r| (r.get::<i64, _>("id"), r.get::<i64, _>("update_id"))),
            );
        }
        tx.commit().await?;

        requeued.sort_by_key(|(id, _)| *id);
        Ok(requeued.into_iter().map(|(_, uid)| uid).collect())
    }

    async fn requeue_dead_limit(&self, bot_id: &str, limit: i64) -> Result<Vec<i64>, sqlx::Error> {
        if limit <= 0 {
            return Ok(Vec::new());
        }

        let rows = sqlx::query(
            "UPDATE outbox
             SET status = 'pending',
                 attempts = 0,
                 next_attempt_at = NULL,
                 last_error = NULL
             WHERE status = 'dead'
               AND id IN (
                 SELECT id FROM outbox
                 WHERE bot_id = ? AND status = 'dead'
                 ORDER BY id ASC
                 LIMIT ?
               )
             RETURNING id, update_id",
        )
        .bind(bot_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut requeued: Vec<(i64, i64)> = rows
            .into_iter()
            .map(|r| (r.get::<i64, _>("id"), r.get::<i64, _>("update_id")))
            .collect();
        requeued.sort_by_key(|(id, _)| *id);
        Ok(requeued.into_iter().map(|(_, uid)| uid).collect())
    }

    /// Outbox row counts per bot grouped by status, in a single query.
    pub async fn status_counts(&self) -> Result<HashMap<String, OutboxCounts>, sqlx::Error> {
        let rows =
            sqlx::query("SELECT bot_id, status, COUNT(*) AS n FROM outbox GROUP BY bot_id, status")
                .fetch_all(&self.pool)
                .await?;
        let mut counts: HashMap<String, OutboxCounts> = HashMap::new();
        for row in rows {
            let bot_id: String = row.get("bot_id");
            let status: String = row.get("status");
            let n: i64 = row.get("n");
            let entry = counts.entry(bot_id).or_default();
            match status.as_str() {
                "pending" => entry.pending += n,
                "in_flight" => entry.in_flight += n,
                "delivered" => entry.delivered += n,
                "dead" => entry.dead += n,
                _ => {}
            }
        }
        Ok(counts)
    }

    /// Pending and dead-lettered row counts per bot fetched in one SQLite query,
    /// for the `telegateway.outbox.pending` / `telegateway.outbox.dead` gauges
    /// and the optional Prometheus `/metrics` endpoint.
    pub async fn gauge_counts(&self) -> Result<OutboxGaugeCounts, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT bot_id, status, COUNT(*) AS n
             FROM outbox
             WHERE status IN ('pending', 'dead')
             GROUP BY bot_id, status",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut counts = OutboxGaugeCounts::default();
        for row in rows {
            let bot_id: String = row.get("bot_id");
            let status: String = row.get("status");
            let n = u64::try_from(row.get::<i64, _>("n")).unwrap_or(0);
            match status.as_str() {
                "pending" => {
                    counts.pending.insert(bot_id, n);
                }
                "dead" => {
                    counts.dead.insert(bot_id, n);
                }
                _ => {}
            }
        }
        Ok(counts)
    }

    // test support
    #[doc(hidden)]
    pub async fn force_due(&self, id: i64) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE outbox SET next_attempt_at = 0 WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // test support
    #[doc(hidden)]
    pub async fn force_due_by_update(
        &self,
        bot_id: &str,
        update_id: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE outbox SET next_attempt_at = 0 WHERE bot_id = ? AND update_id = ?")
            .bind(bot_id)
            .bind(update_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // test support
    #[doc(hidden)]
    pub async fn status_of(&self, bot_id: &str, update_id: i64) -> Result<String, sqlx::Error> {
        let row = sqlx::query("SELECT status FROM outbox WHERE bot_id = ? AND update_id = ?")
            .bind(bot_id)
            .bind(update_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get("status"))
    }
}

#[cfg(test)]
mod tests {
    use super::{InsertOutcome, OutboxCounts, Store};
    use std::time::Duration;

    async fn fresh_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("outbox.db");
        let path = path.to_str().expect("utf-8 path");
        let store = Store::open(path).await.expect("open store");
        (dir, store)
    }

    #[tokio::test]
    async fn insert_with_cap_reports_duplicate_and_cap() {
        let (_dir, store) = fresh_store().await;
        assert_eq!(
            store
                .insert_with_cap("demo", 1, None, "{}", 1)
                .await
                .expect("insert"),
            InsertOutcome::Inserted
        );
        // Already stored: a redelivery outranks the cap verdict.
        assert_eq!(
            store
                .insert_with_cap("demo", 1, None, "{}", 1)
                .await
                .expect("insert"),
            InsertOutcome::Duplicate
        );
        // New update while the queue is at its cap.
        assert_eq!(
            store
                .insert_with_cap("demo", 2, None, "{}", 1)
                .await
                .expect("insert"),
            InsertOutcome::CapExceeded
        );
        assert_eq!(store.pending_total("demo").await.expect("count"), 1);
    }

    #[tokio::test]
    async fn insert_with_cap_holds_under_concurrent_burst() {
        let (_dir, store) = fresh_store().await;
        let mut set = tokio::task::JoinSet::new();
        for update_id in 0..24 {
            let store = store.clone();
            set.spawn(async move {
                store
                    .insert_with_cap("demo", update_id, None, "{}", 10)
                    .await
                    .expect("insert")
            });
        }
        let mut inserted = 0;
        let mut shed = 0;
        while let Some(outcome) = set.join_next().await {
            match outcome.expect("task") {
                InsertOutcome::Inserted => inserted += 1,
                InsertOutcome::CapExceeded => shed += 1,
                InsertOutcome::Duplicate => panic!("distinct update ids cannot duplicate"),
            }
        }
        assert_eq!(inserted, 10, "only the cap's worth lands");
        assert_eq!(shed, 14);
        assert_eq!(
            store.pending_total("demo").await.expect("count"),
            10,
            "concurrent inserts must not overshoot the cap"
        );
    }

    #[tokio::test]
    async fn sweep_requeues_only_stale_claims_and_keeps_attempts() {
        let (_dir, store) = fresh_store().await;
        store
            .insert("demo", 1, Some(7), "{}")
            .await
            .expect("insert");

        let claimed = store.claim_due("demo", 32).await.expect("claim");
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].attempts, 1);

        // A fresh claim is not stale yet and must stay in_flight.
        let requeued = store
            .reset_in_flight(Some(Duration::from_secs(600)))
            .await
            .expect("sweep");
        assert_eq!(requeued, 0);
        assert_eq!(
            store.status_of("demo", 1).await.expect("status"),
            "in_flight"
        );

        // Past the threshold the row goes back to pending.
        let requeued = store
            .reset_in_flight(Some(Duration::ZERO))
            .await
            .expect("sweep");
        assert_eq!(requeued, 1);
        assert_eq!(store.status_of("demo", 1).await.expect("status"), "pending");

        // Attempt count survives, so repeated stale claims still dead-letter.
        let reclaimed = store.claim_due("demo", 32).await.expect("reclaim");
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].attempts, 2);
    }

    #[tokio::test]
    async fn reset_in_flight_dead_letters_rows_at_max_attempts() {
        let (_dir, store) = fresh_store().await;
        store
            .insert("demo", 1, Some(7), "{}")
            .await
            .expect("insert");

        // Claim twice (attempts = 2, equal to max_attempts = 2).
        store.claim_due("demo", 1).await.expect("claim 1");
        store
            .reset_in_flight_with_max_attempts(Some(Duration::ZERO), Some(2))
            .await
            .expect("sweep 1");
        assert_eq!(store.status_of("demo", 1).await.expect("status"), "pending");

        let claimed = store.claim_due("demo", 1).await.expect("claim 2");
        assert_eq!(claimed[0].attempts, 2);

        // Sweeping with max_attempts = 2 must dead-letter instead of requeuing forever.
        let handled = store
            .reset_in_flight_with_max_attempts(Some(Duration::ZERO), Some(2))
            .await
            .expect("sweep 2");
        assert_eq!(handled, 1);
        assert_eq!(store.status_of("demo", 1).await.expect("status"), "dead");
    }

    #[tokio::test]
    async fn requeue_ignores_non_in_flight_rows() {
        let (_dir, store) = fresh_store().await;
        store.insert("demo", 1, None, "{}").await.expect("insert");
        let rows = store.claim_due("demo", 1).await.expect("claim");
        store.mark_delivered(rows[0].id).await.expect("delivered");

        // Requeueing a delivered row must be a no-op.
        store.requeue(&[rows[0].id]).await.expect("requeue");
        assert_eq!(
            store.status_of("demo", 1).await.expect("status"),
            "delivered"
        );
    }

    #[tokio::test]
    async fn exists_checks_presence_without_reading_payload() {
        let (_dir, store) = fresh_store().await;
        assert!(!store.exists("demo", 42).await.expect("exists false"));
        store.insert("demo", 42, None, "{}").await.expect("insert");
        assert!(store.exists("demo", 42).await.expect("exists true"));
    }

    #[tokio::test]
    async fn ingress_precheck_reports_existence_and_pending_count() {
        let (_dir, store) = fresh_store().await;
        let p0 = store.ingress_precheck("demo", 1).await.expect("precheck 0");
        assert!(!p0.exists);
        assert_eq!(p0.pending_total, 0);

        store.insert("demo", 1, None, "{}").await.expect("insert 1");
        store.insert("demo", 2, None, "{}").await.expect("insert 2");
        let p1 = store.ingress_precheck("demo", 1).await.expect("precheck 1");
        assert!(p1.exists);
        assert_eq!(p1.pending_total, 2);

        let p3 = store.ingress_precheck("demo", 3).await.expect("precheck 3");
        assert!(!p3.exists);
        assert_eq!(p3.pending_total, 2);

        // Delivered rows still count as existing for dedupe, but not pending.
        let claimed = store.claim_due("demo", 1).await.expect("claim");
        store
            .mark_delivered(claimed[0].id)
            .await
            .expect("mark_delivered");
        let entries = store
            .list("delivered", Some("demo"), 10)
            .await
            .expect("list");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].next_attempt_at, None);

        let p_after = store
            .ingress_precheck("demo", 1)
            .await
            .expect("precheck after");
        assert!(p_after.exists);
        assert_eq!(p_after.pending_total, 1);
    }

    #[tokio::test]
    async fn prune_caps_dead_letters_per_bot_keeping_newest() {
        let (_dir, store) = fresh_store().await;
        for id in 1..=5 {
            store.insert("bot-a", id, None, "{}").await.expect("insert");
            let claimed = store.claim_due("bot-a", 1).await.expect("claim");
            store.mark_dead(claimed[0].id, "400").await.expect("dead");
        }
        for id in 1..=3 {
            store.insert("bot-b", id, None, "{}").await.expect("insert");
            let claimed = store.claim_due("bot-b", 1).await.expect("claim");
            store.mark_dead(claimed[0].id, "400").await.expect("dead");
        }

        store.prune(0, 0, 2).await.expect("prune");

        let a_dead = store.list("dead", Some("bot-a"), 10).await.expect("list a");
        let a_ids: Vec<i64> = a_dead.iter().map(|r| r.update_id).collect();
        assert_eq!(a_ids, vec![5, 4]);

        let b_dead = store.list("dead", Some("bot-b"), 10).await.expect("list b");
        let b_ids: Vec<i64> = b_dead.iter().map(|r| r.update_id).collect();
        assert_eq!(b_ids, vec![3, 2]);
    }

    #[tokio::test]
    async fn mark_failed_preserves_jitter_at_one_hour_cap() {
        let (_dir, store) = fresh_store().await;
        store.insert("demo", 1, None, "{}").await.expect("insert");
        // Reach attempt 12 (above the 1h exponential ceiling).
        for _ in 0..12 {
            let rows = store.claim_due("demo", 1).await.expect("claim");
            let delay = store
                .mark_failed(rows[0].id, "err", 25)
                .await
                .expect("mark_failed")
                .expect("retry");
            if rows[0].attempts >= 11 {
                let secs = delay.as_secs_f64();
                assert!(
                    (2880.0..=4320.0).contains(&secs),
                    "attempt {} delay out of jittered 1h range: {secs}",
                    rows[0].attempts
                );
            }
            store.force_due(rows[0].id).await.expect("force_due");
        }
    }

    #[tokio::test]
    async fn list_before_paginates_newest_first_with_filters() {
        let (_dir, store) = fresh_store().await;
        for uid in 1..=5 {
            store
                .insert("bot-a", uid, None, "{}")
                .await
                .expect("insert a");
        }
        for uid in 101..=102 {
            store
                .insert("bot-b", uid, None, "{}")
                .await
                .expect("insert b");
        }

        // Paginate bot-a 2 rows at a time.
        let p1 = store
            .list_before("pending", Some("bot-a"), None, 2)
            .await
            .expect("page 1");
        assert_eq!(
            p1.iter().map(|r| r.update_id).collect::<Vec<_>>(),
            vec![5, 4]
        );

        let p2 = store
            .list_before("pending", Some("bot-a"), Some(p1.last().unwrap().id), 2)
            .await
            .expect("page 2");
        assert_eq!(
            p2.iter().map(|r| r.update_id).collect::<Vec<_>>(),
            vec![3, 2]
        );

        let p3 = store
            .list_before("pending", Some("bot-a"), Some(p2.last().unwrap().id), 2)
            .await
            .expect("page 3");
        assert_eq!(p3.iter().map(|r| r.update_id).collect::<Vec<_>>(), vec![1]);

        let p4 = store
            .list_before("pending", Some("bot-a"), Some(p3.last().unwrap().id), 2)
            .await
            .expect("page 4");
        assert!(p4.is_empty());

        // Paginate across all bots with status = "all".
        let all1 = store.list_before("all", None, None, 3).await.expect("all1");
        assert_eq!(
            all1.iter().map(|r| r.update_id).collect::<Vec<_>>(),
            vec![102, 101, 5]
        );
        let all2 = store
            .list_before("all", None, Some(all1.last().unwrap().id), 10)
            .await
            .expect("all2");
        assert_eq!(
            all2.iter().map(|r| r.update_id).collect::<Vec<_>>(),
            vec![4, 3, 2, 1]
        );
    }

    #[tokio::test]
    async fn requeue_dead_by_limit_and_update_ids_resets_fields_and_ignores_non_dead() {
        let (_dir, store) = fresh_store().await;

        // bot-a: 4 dead rows (update_ids 1..=4), 1 delivered (5), 1 in_flight (6), 1 pending (7).
        for uid in 1..=4 {
            store.insert("bot-a", uid, None, "{}").await.unwrap();
            let claimed = store.claim_due("bot-a", 1).await.unwrap();
            // Fail once then dead-letter on second attempt so attempts=2, last_error is set.
            store.mark_failed(claimed[0].id, "err 1", 2).await.unwrap();
            store.force_due(claimed[0].id).await.unwrap();
            let claimed2 = store.claim_due("bot-a", 1).await.unwrap();
            assert_eq!(claimed2[0].attempts, 2);
            let outcome = store.mark_failed(claimed2[0].id, "err 2", 2).await.unwrap();
            assert!(outcome.is_none());
        }

        // Delivered row (uid 5).
        store.insert("bot-a", 5, None, "{}").await.unwrap();
        let c5 = store.claim_due("bot-a", 1).await.unwrap();
        store.mark_delivered(c5[0].id).await.unwrap();

        // In-flight row (uid 6).
        store.insert("bot-a", 6, None, "{}").await.unwrap();
        let _c6 = store.claim_due("bot-a", 1).await.unwrap();

        // Pending row (uid 7).
        store.insert("bot-a", 7, None, "{}").await.unwrap();

        // bot-b: 1 dead row (uid 1) — must not be touched when requeuing bot-a.
        store.insert("bot-b", 1, None, "{}").await.unwrap();
        let cb = store.claim_due("bot-b", 1).await.unwrap();
        store.mark_dead(cb[0].id, "400").await.unwrap();

        // Non-positive limit and empty update_ids are no-ops.
        assert_eq!(
            store.requeue_dead("bot-a", None, 0).await.unwrap(),
            Vec::<i64>::new()
        );
        assert_eq!(
            store.requeue_dead("bot-a", Some(&[]), 10).await.unwrap(),
            Vec::<i64>::new()
        );

        // Requeue oldest 2 dead rows for bot-a (update_ids 1 and 2).
        let requeued = store.requeue_dead("bot-a", None, 2).await.unwrap();
        assert_eq!(requeued, vec![1, 2]);
        assert_eq!(store.status_of("bot-a", 1).await.unwrap(), "pending");
        assert_eq!(store.status_of("bot-a", 2).await.unwrap(), "pending");
        assert_eq!(store.status_of("bot-a", 3).await.unwrap(), "dead");
        assert_eq!(store.status_of("bot-a", 4).await.unwrap(), "dead");
        assert_eq!(store.status_of("bot-b", 1).await.unwrap(), "dead");

        // Verify attempts, next_attempt_at, and last_error were cleared on requeued rows.
        let pending_a = store.list("pending", Some("bot-a"), 10).await.unwrap();
        for uid in [1, 2] {
            let entry = pending_a
                .iter()
                .find(|e| e.update_id == uid)
                .expect("requeued row in pending list");
            assert_eq!(entry.attempts, 0);
            assert_eq!(entry.next_attempt_at, None);
            assert_eq!(entry.last_error, None);
        }

        // Requeue specific update_ids: includes dead (4, duplicated), non-dead (5, 6, 7), and missing (999).
        let requeued2 = store
            .requeue_dead("bot-a", Some(&[4, 4, 5, 6, 7, 999]), 0)
            .await
            .unwrap();
        assert_eq!(requeued2, vec![4]);
        assert_eq!(store.status_of("bot-a", 4).await.unwrap(), "pending");
        assert_eq!(store.status_of("bot-a", 3).await.unwrap(), "dead");
        assert_eq!(store.status_of("bot-a", 5).await.unwrap(), "delivered");
        assert_eq!(store.status_of("bot-a", 6).await.unwrap(), "in_flight");
        assert_eq!(store.status_of("bot-a", 7).await.unwrap(), "pending");

        // Retrying the same update_ids is idempotent (row 4 is no longer dead).
        let requeued_retry = store.requeue_dead("bot-a", Some(&[4]), 0).await.unwrap();
        assert!(requeued_retry.is_empty());
    }

    #[tokio::test]
    async fn requeue_dead_by_ids_handles_duplicates_and_multiple_chunks_in_order() {
        let (_dir, store) = fresh_store().await;
        // Insert 505 dead rows in descending update_id order so row id order
        // differs from update_id order, verifying deterministic id ASC ordering
        // across chunks (> 500 IDs).
        let expected: Vec<i64> = (1..=505).rev().collect();
        for &uid in &expected {
            store.insert("bot-a", uid, None, "{}").await.unwrap();
            let claimed = store.claim_due("bot-a", 1).await.unwrap();
            store.mark_dead(claimed[0].id, "400").await.unwrap();
        }

        // Pass IDs with duplicates and out-of-order entries.
        let mut input: Vec<i64> = (1..=505).collect();
        input.extend_from_slice(&[1, 250, 505, 9999]);

        let requeued = store.requeue_dead("bot-a", Some(&input), 0).await.unwrap();
        assert_eq!(requeued, expected);
        assert_eq!(store.pending_total("bot-a").await.unwrap(), 505);
    }

    #[tokio::test]
    async fn status_counts_groups_by_bot_and_status() {
        let (_dir, store) = fresh_store().await;
        assert!(store.status_counts().await.unwrap().is_empty());

        // bot-a: 1 delivered, 1 dead, 1 in_flight, 2 pending.
        store.insert("bot-a", 1, None, "{}").await.unwrap();
        let c1 = store.claim_due("bot-a", 1).await.unwrap();
        store.mark_delivered(c1[0].id).await.unwrap();

        store.insert("bot-a", 2, None, "{}").await.unwrap();
        let c2 = store.claim_due("bot-a", 1).await.unwrap();
        store.mark_dead(c2[0].id, "400").await.unwrap();

        store.insert("bot-a", 3, None, "{}").await.unwrap();
        let _c3 = store.claim_due("bot-a", 1).await.unwrap();

        store.insert("bot-a", 4, None, "{}").await.unwrap();
        store.insert("bot-a", 5, None, "{}").await.unwrap();

        // bot-b: 1 dead only.
        store.insert("bot-b", 10, None, "{}").await.unwrap();
        let cb = store.claim_due("bot-b", 1).await.unwrap();
        store.mark_dead(cb[0].id, "400").await.unwrap();

        let counts = store.status_counts().await.unwrap();
        assert_eq!(
            counts.get("bot-a").copied(),
            Some(OutboxCounts {
                pending: 2,
                in_flight: 1,
                delivered: 1,
                dead: 1,
            })
        );
        assert_eq!(
            counts.get("bot-b").copied(),
            Some(OutboxCounts {
                pending: 0,
                in_flight: 0,
                delivered: 0,
                dead: 1,
            })
        );
    }

    #[tokio::test]
    async fn reset_in_flight_with_report_tallies_dead_lettered_per_bot_and_requeued() {
        let (_dir, store) = fresh_store().await;
        // bot-a uids 1 & 2 -> attempts=2, bot-b uid 10 -> attempts=2.
        store.insert("bot-a", 1, None, "{}").await.unwrap();
        store.insert("bot-a", 2, None, "{}").await.unwrap();
        store.insert("bot-b", 10, None, "{}").await.unwrap();
        store.claim_due("bot-a", 10).await.unwrap();
        store.claim_due("bot-b", 10).await.unwrap();
        store.reset_in_flight(None).await.unwrap();
        store.claim_due("bot-a", 10).await.unwrap();
        store.claim_due("bot-b", 10).await.unwrap();
        // bot-a uid 3 -> attempts=1 (requeued, not dead-lettered).
        store.insert("bot-a", 3, None, "{}").await.unwrap();
        store.claim_due("bot-a", 10).await.unwrap();

        let report = store
            .reset_in_flight_with_report(Some(Duration::ZERO), Some(2))
            .await
            .unwrap();
        assert_eq!(report.requeued, 1);
        assert_eq!(report.total_dead_lettered(), 3);
        assert_eq!(report.dead_lettered_by_bot.get("bot-a").copied(), Some(2));
        assert_eq!(report.dead_lettered_by_bot.get("bot-b").copied(), Some(1));
        assert_eq!(store.status_of("bot-a", 1).await.unwrap(), "dead");
        assert_eq!(store.status_of("bot-a", 2).await.unwrap(), "dead");
        assert_eq!(store.status_of("bot-b", 10).await.unwrap(), "dead");
        assert_eq!(store.status_of("bot-a", 3).await.unwrap(), "pending");
    }

    #[tokio::test]
    async fn mark_failed_with_outcome_discriminates_retry_dead_and_not_in_flight() {
        let (_dir, store) = fresh_store().await;
        store.insert("demo", 1, None, "{}").await.unwrap();

        // Attempt 1 with max_attempts = 2 -> RetryScheduled.
        let claimed = store.claim_due("demo", 1).await.unwrap();
        let outcome = store
            .mark_failed_with_outcome(claimed[0].id, "500", 2, None)
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            super::MarkFailedOutcome::RetryScheduled(_)
        ));

        // Calling mark_failed while the row is `pending` (e.g. reclaimed by sweeper) -> NotInFlight.
        let not_in_flight = store
            .mark_failed_with_outcome(claimed[0].id, "500", 2, None)
            .await
            .unwrap();
        assert_eq!(not_in_flight, super::MarkFailedOutcome::NotInFlight);
        assert_eq!(store.status_of("demo", 1).await.unwrap(), "pending");

        // Attempt 2 with max_attempts = 2 -> DeadLettered.
        store.force_due(claimed[0].id).await.unwrap();
        let claimed2 = store.claim_due("demo", 1).await.unwrap();
        assert_eq!(claimed2[0].attempts, 2);
        let dead = store
            .mark_failed_with_outcome(claimed2[0].id, "500", 2, None)
            .await
            .unwrap();
        assert_eq!(dead, super::MarkFailedOutcome::DeadLettered);
        assert_eq!(store.status_of("demo", 1).await.unwrap(), "dead");

        // Calling mark_failed again on an already-dead row -> NotInFlight.
        let already_dead = store
            .mark_failed_with_outcome(claimed2[0].id, "500", 2, None)
            .await
            .unwrap();
        assert_eq!(already_dead, super::MarkFailedOutcome::NotInFlight);
    }

    #[tokio::test]
    async fn list_before_clamps_negative_limit_to_empty() {
        let (_dir, store) = fresh_store().await;
        store.insert("demo", 1, None, "{}").await.unwrap();
        store.insert("demo", 2, None, "{}").await.unwrap();

        let rows = store.list_before("all", None, None, -1).await.unwrap();
        assert!(
            rows.is_empty(),
            "negative limit must return empty instead of SQLite unbounded LIMIT -1"
        );
    }
}
