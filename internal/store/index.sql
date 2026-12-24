-- Speeds up the latest observation, change windows and webhooks. Safe to run on
-- a live database and safe to repeat. Run as the bootstrap administrator,
-- outside a transaction.
CREATE INDEX CONCURRENTLY IF NOT EXISTS events_by_kind ON zonectl.events (tenant, scope, subnet_id, kind, seq);
