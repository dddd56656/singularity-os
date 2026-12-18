-- Reference ClickHouse DDL for singularity-os telemetry, alerts, incidents, and Kafka ingest.
-- Loaded automatically as init script by `infra/docker/docker-compose.yml` (`lakehouse` profile).

CREATE DATABASE IF NOT EXISTS singularity_lakehouse;

CREATE TABLE IF NOT EXISTS singularity_lakehouse.asset_telemetry
(
    event_id             String,
    asset_id             LowCardinality(String),
    asset_kind           LowCardinality(String), -- truck | robot | sensor
    event_time           DateTime64(3, 'UTC'),
    trace_id             String,
    speed_kmh            Float32,
    fuel_or_battery_pct  Float32,
    corridor_deviation_m Float32,
    lat                  Float64,
    lon                  Float64,
    route_id             LowCardinality(String)
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(event_time)
ORDER BY (asset_id, event_time)
TTL toDateTime(event_time) + INTERVAL 90 DAY;

CREATE TABLE IF NOT EXISTS singularity_lakehouse.asset_alerts
(
    alert_id              String,
    asset_id              LowCardinality(String),
    rule_name             LowCardinality(String), -- low_fuel | off_route | prolonged_stop | geo_fence_violation
    severity              LowCardinality(String),
    trace_id              String,
    event_time            DateTime64(3, 'UTC'),
    processing_latency_ms Float32,
    metric_value          Float32,
    threshold             Float32,
    window_size           UInt16,
    message               String,
    details_json          String,
    ingested_at           DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(ingested_at)
PARTITION BY toYYYYMM(event_time)
ORDER BY (asset_id, rule_name, alert_id);

CREATE TABLE IF NOT EXISTS singularity_lakehouse.truth_evidence_events
(
    seq        UInt64,
    kind       LowCardinality(String),
    actor      LowCardinality(String),
    prev_hash  FixedString(64),
    entry_hash FixedString(64),
    payload    String,
    created_at DateTime64(3, 'UTC')
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(created_at)
ORDER BY (seq, created_at);

-- Optional Kafka ingestion queue (enable once producers emit JSONEachRow payloads)
CREATE TABLE IF NOT EXISTS singularity_lakehouse.asset_alerts_kafka_queue
(
    alert_id              String,
    asset_id              String,
    rule_name             String,
    severity              String,
    trace_id              String,
    event_time            DateTime64(3, 'UTC'),
    processing_latency_ms Float32,
    metric_value          Float32,
    threshold             Float32,
    window_size           UInt16,
    message               String,
    details_json          String
)
ENGINE = Kafka
SETTINGS
    kafka_broker_list = 'kafka:9092',
    kafka_topic_list = 'singularity.asset.alerts',
    kafka_group_name = 'clickhouse_singularity_alerts_consumer',
    kafka_format = 'JSONEachRow',
    kafka_num_consumers = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS singularity_lakehouse.mv_asset_alerts_ingest
TO singularity_lakehouse.asset_alerts AS
SELECT
    alert_id,
    asset_id,
    rule_name,
    severity,
    trace_id,
    event_time,
    processing_latency_ms,
    metric_value,
    threshold,
    window_size,
    message,
    details_json,
    now64(3) AS ingested_at
FROM singularity_lakehouse.asset_alerts_kafka_queue;
