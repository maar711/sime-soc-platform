-- Performance indexes for the read paths used by the SOC console,
-- dashboard, reports, asset timeline and false-positive analytics.
-- Idempotent: safe to run repeatedly.

CREATE INDEX IF NOT EXISTS ix_normalized_events_ts_source
    ON normalized_events (event_timestamp DESC, source_type);

CREATE INDEX IF NOT EXISTS ix_normalized_events_asset_ts
    ON normalized_events (asset_id, event_timestamp DESC);

CREATE INDEX IF NOT EXISTS ix_normalized_events_host_ts
    ON normalized_events (hostname, event_timestamp DESC);

CREATE INDEX IF NOT EXISTS ix_normalized_events_srcip_ts
    ON normalized_events (source_ip, event_timestamp DESC);

CREATE INDEX IF NOT EXISTS ix_alerts_asset_first_seen
    ON alerts_state (asset_id, first_seen DESC);

CREATE INDEX IF NOT EXISTS ix_raw_events_source_received
    ON raw_events (source_type, received_at DESC);

CREATE INDEX IF NOT EXISTS ix_fp_feedback_rule_created
    ON fp_feedback (rule_id, created_at DESC);

CREATE INDEX IF NOT EXISTS ix_handoff_subs_active_consumer
    ON handoff_subscriptions (is_active, consumer)
    WHERE deleted_at IS NULL;
