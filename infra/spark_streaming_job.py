"""Reference PySpark Structured Streaming blueprint mirroring `singularity.lakehouse.pipeline`.

This file is a cluster deployment blueprint (syntax-validated via `ast.parse`).
Running it requires Apache Spark 3.5+ with the Kafka connector package:
  spark-submit --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.1 \
      infra/spark_streaming_job.py
"""

from __future__ import annotations

import os


def build_streaming_query() -> None:
    """Construct and start Kafka -> Spark Structured Streaming -> Kafka/ClickHouse alert job."""
    from pyspark.sql import SparkSession
    from pyspark.sql import functions as F
    from pyspark.sql.types import BooleanType, DoubleType, StringType, StructField, StructType

    kafka_bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
    input_topic = os.getenv("KAFKA_TELEMETRY_TOPIC", "singularity.asset.telemetry")
    alert_topic = os.getenv("KAFKA_ALERT_TOPIC", "singularity.asset.alerts")
    checkpoint_dir = os.getenv("SPARK_CHECKPOINT_DIR", "/tmp/singularity_checkpoints/alerts")

    telemetry_schema = StructType(
        [
            StructField("event_id", StringType(), False),
            StructField("asset_id", StringType(), False),
            StructField("asset_kind", StringType(), True),
            StructField("trace_id", StringType(), True),
            StructField("event_time", DoubleType(), False),
            StructField("speed_kmh", DoubleType(), False),
            StructField("fuel_or_battery_pct", DoubleType(), False),
            StructField("corridor_deviation_m", DoubleType(), False),
            StructField("geo_fence_breach", BooleanType(), True),
            StructField("lat", DoubleType(), True),
            StructField("lon", DoubleType(), True),
            StructField("route_id", StringType(), True),
        ]
    )

    spark = (
        SparkSession.builder.appName("SingularityRealtimeAlerts")
        .config("spark.sql.shuffle.partitions", "6")
        .getOrCreate()
    )

    raw_df = (
        spark.readStream.format("kafka")
        .option("kafka.bootstrap.servers", kafka_bootstrap)
        .option("subscribe", input_topic)
        .option("startingOffsets", "latest")
        .load()
    )

    parsed_df = (
        raw_df.selectExpr("CAST(value AS STRING) AS json_payload")
        .select(F.from_json(F.col("json_payload"), telemetry_schema).alias("data"))
        .select("data.*")
        .withColumn("event_ts", F.to_timestamp(F.from_unixtime(F.col("event_time"))))
        .withWatermark("event_ts", "10 minutes")
    )

    # 5-minute sliding window every 1 minute per asset (truck or robot)
    agg_df = (
        parsed_df.groupBy(
            F.col("asset_id"),
            F.window(F.col("event_ts"), "5 minutes", "1 minute"),
        )
        .agg(
            F.count("*").alias("sample_count"),
            F.avg("fuel_or_battery_pct").alias("avg_energy_pct"),
            F.min("fuel_or_battery_pct").alias("min_energy_pct"),
            F.max("speed_kmh").alias("max_speed_kmh"),
            F.min("corridor_deviation_m").alias("min_deviation_m"),
            F.max("corridor_deviation_m").alias("max_deviation_m"),
            F.max(F.coalesce(F.col("geo_fence_breach"), F.lit(False))).alias("any_fence_breach"),
            F.last("trace_id", ignorenulls=True).alias("trace_id"),
        )
    )

    alert_df = (
        agg_df.withColumn(
            "rule_name",
            F.when(F.col("any_fence_breach"), F.lit("geo_fence_violation"))
            .when((F.col("sample_count") >= 2) & (F.col("avg_energy_pct") <= 20.0), F.lit("low_fuel"))
            .when((F.col("sample_count") >= 3) & (F.col("max_speed_kmh") <= 3.0), F.lit("prolonged_stop"))
            .when((F.col("sample_count") >= 2) & (F.col("min_deviation_m") >= 500.0), F.lit("off_route")),
        )
        .filter(F.col("rule_name").isNotNull())
        .select(
            F.col("asset_id").alias("key"),
            F.to_json(
                F.struct(
                    F.col("asset_id"),
                    F.col("rule_name"),
                    F.col("trace_id"),
                    F.col("window.start").alias("window_start"),
                    F.col("window.end").alias("window_end"),
                    F.col("sample_count"),
                    F.round(F.col("avg_energy_pct"), 2).alias("avg_energy_pct"),
                    F.round(F.col("max_speed_kmh"), 2).alias("max_speed_kmh"),
                    F.round(F.col("max_deviation_m"), 2).alias("max_deviation_m"),
                )
            ).alias("value"),
        )
    )

    query = (
        alert_df.writeStream.format("kafka")
        .option("kafka.bootstrap.servers", kafka_bootstrap)
        .option("topic", alert_topic)
        .option("checkpointLocation", checkpoint_dir)
        .outputMode("update")
        .start()
    )

    # Note: In production, add cooldown deduplication via flatMapGroupsWithState or Redis SET NX EX.
    query.awaitTermination()


if __name__ == "__main__":
    build_streaming_query()
