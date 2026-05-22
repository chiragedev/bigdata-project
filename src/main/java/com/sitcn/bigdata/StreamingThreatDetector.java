package com.sitcn.bigdata;

import org.apache.spark.sql.Dataset;
import org.apache.spark.sql.Row;
import org.apache.spark.sql.SparkSession;
import org.apache.spark.sql.streaming.StreamingQuery;
import org.apache.spark.sql.streaming.StreamingQueryException;
import org.apache.spark.sql.streaming.Trigger;
import org.apache.spark.ml.PipelineModel;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.FileSystem;
import org.apache.hadoop.fs.Path;
import java.net.URI;
import java.util.concurrent.TimeoutException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.apache.spark.sql.types.DataTypes;
import org.apache.spark.sql.types.StructType;
import static org.apache.spark.sql.functions.*;

/**
 * Speed Layer — Real-time threat detection with Spark Structured Streaming + Kafka.
 * 
 * Consumes JSON logs from Kafka and detects:
 * 1. Brute-force attempts
 * 2. Known attack signatures (SQLi, XSS, etc.)
 * 3. Anomalous data exfiltration volume
 */
public class StreamingThreatDetector {

    private static final Logger logger = LoggerFactory.getLogger(StreamingThreatDetector.class);

    public static void main(String[] args) throws Exception {
        logger.info("Initializing Speed Layer - Real-time Threat Detection");

        SparkSession spark = SparkSession.builder()
                .appName("CyberSecurityStreamingDetector")
                .getOrCreate();

        // Attach listener for UI metrics
        spark.streams().addListener(new org.apache.spark.sql.streaming.StreamingQueryListener() {
            @Override public void onQueryStarted(QueryStartedEvent event) {}
            @Override public void onQueryTerminated(QueryTerminatedEvent event) {}
            @Override public void onQueryProgress(QueryProgressEvent event) {
                // Keep this specific stdout format because the Node.js backend relies on it to parse metrics
                System.out.println("STREAMING_METRICS_JSON: " + event.progress().json());
            }
        });

        Dataset<Row> streamWithWatermark = ingestAndParseStream(spark);
        streamWithWatermark = applyAIMLModelIfAvailable(streamWithWatermark);

        // Start independent analysis streams
        startBruteForceStream(streamWithWatermark);
        startAttackSignatureStream(streamWithWatermark);
        startDataVolumeStream(streamWithWatermark);
        startThreatScoringStream(streamWithWatermark);

        logger.info("All streaming queries started successfully. Awaiting termination...");
        spark.streams().awaitAnyTermination();
    }

    /**
     * Ingests data from Kafka and applies JSON schema and watermarking.
     */
    private static Dataset<Row> ingestAndParseStream(SparkSession spark) {
        StructType logSchema = new StructType()
                .add("timestamp", DataTypes.StringType)
                .add("source_ip", DataTypes.StringType)
                .add("dest_ip", DataTypes.StringType)
                .add("protocol", DataTypes.StringType)
                .add("action", DataTypes.StringType)
                .add("threat_label", DataTypes.StringType)
                .add("log_type", DataTypes.StringType)
                .add("bytes_transferred", DataTypes.StringType)
                .add("user_agent", DataTypes.StringType)
                .add("request_path", DataTypes.StringType);

        Dataset<Row> rawStream = spark.readStream()
                .format("kafka")
                .option("kafka.bootstrap.servers", Config.KAFKA_BOOTSTRAP_SERVERS)
                .option("subscribe", Config.KAFKA_TOPIC)
                .option("startingOffsets", "latest")
                .option("failOnDataLoss", "false")
                .load();

        return rawStream
                .selectExpr("CAST(value AS STRING) as json_str")
                .select(from_json(col("json_str"), logSchema).alias("data"))
                .select("data.*")
                .withColumn("event_time", to_timestamp(col("timestamp"), "yyyy-MM-dd HH:mm:ss"))
                .withColumn("bytes_num", col("bytes_transferred").cast(DataTypes.LongType))
                .filter(col("event_time").isNotNull())
                .withWatermark("event_time", "2 minutes");
    }

    /**
     * Attempts to load a pre-trained Random Forest model from HDFS for real-time inference.
     */
    private static Dataset<Row> applyAIMLModelIfAvailable(Dataset<Row> stream) {
        try {
            FileSystem fs = FileSystem.get(new URI(Config.HDFS_URI), new Configuration());
            if (fs.exists(new Path(Config.RF_MODEL_PATH.replace(Config.HDFS_URI, "")))) {
                logger.info("[AI LAYER] Random Forest model found. Enabling ML Inference.");
                PipelineModel model = PipelineModel.load(Config.RF_MODEL_PATH);
                return model.transform(stream)
                        .withColumn("ai_confidence", round(element_at(col("probability"), 2).multiply(100), 1))
                        .withColumn("threat_label", concat(lit("[AI: "), col("predicted_threat_label"), lit(" ("), col("ai_confidence"), lit("%) ]")));
            }
        } catch (Exception e) {
            logger.warn("[AI LAYER] Failed to load ML model: {}. Continuing without AI inference.", e.getMessage());
        }
        return stream;
    }

    /**
     * Detects brute-force attempts (excessive blocked actions in a short window).
     */
    private static void startBruteForceStream(Dataset<Row> stream) throws TimeoutException {
        Dataset<Row> alerts = stream
                .filter(col("action").equalTo("blocked"))
                .groupBy(window(col("event_time"), Config.BRUTE_FORCE_WINDOW), col("source_ip"))
                .count()
                .filter(col("count").geq(Config.BRUTE_FORCE_THRESHOLD))
                .withColumn("alert_type", lit("BRUTE_FORCE"))
                .withColumn("severity", lit("HIGH"));

        alerts.writeStream()
                .outputMode("update")
                .format("console")
                .option("truncate", "false")
                .queryName("BruteForceAlerts")
                .trigger(Trigger.ProcessingTime("30 seconds"))
                .start();
    }

    /**
     * Detects known attack signatures in the request path and user agent.
     */
    private static void startAttackSignatureStream(Dataset<Row> stream) throws TimeoutException {
        Dataset<Row> alerts = stream
                .filter(
                        col("user_agent").rlike("(?i)(sqlmap|nikto|nmap|masscan|dirbuster|gobuster)")
                        .or(col("request_path").rlike("(?i)(union.*select|' OR |1=1|<script|/etc/passwd|\\.\\./|cmd\\.exe)"))
                )
                .groupBy(window(col("event_time"), "1 minute"), col("source_ip"), col("threat_label"))
                .agg(
                        count("*").alias("attack_count"),
                        collect_set("request_path").alias("targeted_paths"),
                        collect_set("user_agent").alias("tools_used")
                )
                .withColumn("alert_type", lit("ATTACK_SIGNATURE"))
                .withColumn("severity", when(col("threat_label").equalTo("malicious"), lit("CRITICAL")).otherwise(lit("HIGH")));

        alerts.writeStream()
                .outputMode("update")
                .format("console")
                .option("truncate", "false")
                .queryName("AttackSignatureAlerts")
                .trigger(Trigger.ProcessingTime("30 seconds"))
                .start();
    }

    /**
     * Detects anomalous data volumes that might indicate exfiltration.
     */
    private static void startDataVolumeStream(Dataset<Row> stream) throws TimeoutException {
        Dataset<Row> alerts = stream
                .groupBy(window(col("event_time"), Config.DATA_EXFILTRATION_WINDOW), col("source_ip"))
                .agg(sum("bytes_num").alias("total_bytes"))
                .filter(col("total_bytes").gt(Config.DATA_EXFILTRATION_MB * 1024 * 1024))
                .withColumn("alert_type", lit("DATA_EXFILTRATION"))
                .withColumn("severity", lit("CRITICAL"))
                .withColumn("total_mb", round(col("total_bytes").divide(1024 * 1024), 2));

        alerts.writeStream()
                .outputMode("update")
                .format("console")
                .option("truncate", "false")
                .queryName("VolumeAlerts")
                .trigger(Trigger.ProcessingTime("10 seconds"))
                .start();
    }

    /**
     * Aggregates a dynamic threat score for IP addresses over time.
     */
    private static void startThreatScoringStream(Dataset<Row> stream) throws TimeoutException {
        Dataset<Row> score = stream
                .filter(col("threat_label").isin("suspicious", "malicious"))
                .groupBy(window(col("event_time"), "5 minutes"), col("source_ip"))
                .agg(
                        count("*").alias("event_count"),
                        sum("bytes_num").alias("total_bytes"),
                        countDistinct("dest_ip").alias("distinct_targets"),
                        countDistinct("request_path").alias("distinct_paths"),
                        sum(when(col("action").equalTo("blocked"), 1).otherwise(0)).alias("blocked_count")
                )
                .withColumn("threat_score",
                        least(lit(100),
                                col("event_count").multiply(2)
                                .plus(col("blocked_count").multiply(5))
                                .plus(col("distinct_targets").multiply(3))
                                .plus(col("distinct_paths").multiply(2))
                        )
                )
                .orderBy(col("threat_score").desc());

        score.writeStream()
                .outputMode("complete")
                .format("console")
                .option("truncate", "false")
                .option("numRows", "20")
                .queryName("ThreatScoreRealTime")
                .trigger(Trigger.ProcessingTime("60 seconds"))
                .start();
    }
}
