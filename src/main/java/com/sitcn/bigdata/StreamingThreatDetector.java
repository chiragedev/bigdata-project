package com.sitcn.bigdata;

import org.apache.spark.sql.Dataset;
import org.apache.spark.sql.Row;
import org.apache.spark.sql.SparkSession;
import org.apache.spark.sql.streaming.StreamingQuery;
import org.apache.spark.sql.streaming.Trigger;
import org.apache.spark.ml.PipelineModel;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.FileSystem;
import org.apache.hadoop.fs.Path;
import java.net.URI;
import org.apache.spark.sql.streaming.StreamingQueryListener;
import org.apache.spark.sql.types.DataTypes;
import org.apache.spark.sql.types.StructType;
import static org.apache.spark.sql.functions.*;

/**
 * Couche Speed — Détection de menaces en temps réel avec Spark Structured Streaming + Kafka.
 * 
 * Consomme les logs du topic Kafka "cybersecurity-logs" et détecte :
 * 1. Tentatives de brute-force (5+ connexions bloquées en 1 min)
 * 2. Signatures d'attaques connues (sqlmap, nikto, SQLi)
 * 3. Volume anormal de données transférées (> 10 Mo en 10 sec)
 * 
 * Usage: spark-submit --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.0 \
 *            --class com.sitcn.bigdata.StreamingThreatDetector cybersecurity-detector-1.0-SNAPSHOT.jar
 */
public class StreamingThreatDetector {

    public static void main(String[] args) throws Exception {

        SparkSession spark = SparkSession.builder()
                .appName("CyberSecurityStreamingDetector")
                .getOrCreate();

        spark.streams().addListener(new org.apache.spark.sql.streaming.StreamingQueryListener() {
            @Override public void onQueryStarted(org.apache.spark.sql.streaming.StreamingQueryListener.QueryStartedEvent event) {}
            @Override public void onQueryTerminated(org.apache.spark.sql.streaming.StreamingQueryListener.QueryTerminatedEvent event) {}
            @Override public void onQueryProgress(org.apache.spark.sql.streaming.StreamingQueryListener.QueryProgressEvent event) {
                System.out.println("STREAMING_METRICS_JSON: " + event.progress().json());
            }
        });

        System.out.println("============================================");
        System.out.println("  Couche Speed - Détection Temps Réel");
        System.out.println("============================================");

        // Schéma des messages JSON reçus de Kafka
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

        // Lecture du flux Kafka
        Dataset<Row> rawStream = spark.readStream()
                .format("kafka")
                .option("kafka.bootstrap.servers", "localhost:9092")
                .option("subscribe", "cybersecurity-logs")
                .option("startingOffsets", "latest")
                .option("failOnDataLoss", "false")
                .load();

        // Parsing des messages JSON
        Dataset<Row> parsedStream = rawStream
                .selectExpr("CAST(value AS STRING) as json_str")
                .select(from_json(col("json_str"), logSchema).alias("data"))
                .select("data.*")
                .withColumn("event_time", to_timestamp(col("timestamp"), "yyyy-MM-dd HH:mm:ss"))
                .withColumn("bytes_num", col("bytes_transferred").cast(DataTypes.LongType))
                .filter(col("event_time").isNotNull());

        // Watermark pour gérer le retard des événements
        Dataset<Row> streamWithWatermark = parsedStream
                .withWatermark("event_time", "2 minutes");

        // ===================================================================
        // AI LAYER : Random Forest Inference (Optional)
        // ===================================================================
        String modelPath = "hdfs://hadoop-master:9000/data/cybersecurity/models/rf_threat_model";
        boolean aiEnabled = false;
        try {
            FileSystem fs = FileSystem.get(new URI("hdfs://hadoop-master:9000"), new Configuration());
            if (fs.exists(new Path("/data/cybersecurity/models/rf_threat_model"))) {
                aiEnabled = true;
            }
        } catch (Exception e) {
            System.err.println("Error checking HDFS for model: " + e.getMessage());
        }

        if (aiEnabled) {
            System.out.println(">>> [🤖 AI LAYER] Random Forest model found! Enabling real-time AI Inference.");
            try {
                PipelineModel model = PipelineModel.load(modelPath);
                streamWithWatermark = model.transform(streamWithWatermark)
                        .withColumn("ai_confidence", round(element_at(col("probability"), 2).multiply(100), 1))
                        .withColumn("threat_label", concat(lit("[🤖 AI: "), col("predicted_threat_label"), lit(" ("), col("ai_confidence"), lit("%) ]")));
            } catch (Exception e) {
                System.err.println(">>> [🤖 AI LAYER] Failed to load model: " + e.getMessage());
            }
        } else {
            System.out.println(">>> [🤖 AI LAYER] No pre-trained model found. Skipping AI inference.");
        }

        // ===================================================================
        // ALERTE 1 : Détection de Brute-Force
        // 5+ connexions bloquées depuis la même IP en 1 minute
        // ===================================================================
        Dataset<Row> bruteForceAlerts = streamWithWatermark
                .filter(col("action").equalTo("blocked"))
                .groupBy(
                        window(col("event_time"), "1 minute"),
                        col("source_ip"))
                .count()
                .filter(col("count").geq(5))
                .withColumn("alert_type", lit("BRUTE_FORCE"))
                .withColumn("severity", lit("HIGH"))
                .select(
                        col("window.start").alias("window_start"),
                        col("window.end").alias("window_end"),
                        col("source_ip"),
                        col("count").alias("blocked_count"),
                        col("alert_type"),
                        col("severity")
                );

        // ===================================================================
        // ALERTE 2 : Signatures d'attaques connues
        // Détection de sqlmap, nikto, SQLi dans user_agent ou request_path
        // ===================================================================
        Dataset<Row> attackSignatureAlerts = streamWithWatermark
                .filter(
                        col("user_agent").rlike("(?i)(sqlmap|nikto|nmap|masscan|dirbuster|gobuster)") 
                        .or(col("request_path").rlike("(?i)(union.*select|' OR |1=1|<script|/etc/passwd|\\.\\./|cmd\\.exe)"))
                )
                .groupBy(
                        window(col("event_time"), "1 minute"),
                        col("source_ip"),
                        col("threat_label"))
                .agg(
                        count("*").alias("attack_count"),
                        collect_set("request_path").alias("targeted_paths"),
                        collect_set("user_agent").alias("tools_used")
                )
                .withColumn("alert_type", lit("ATTACK_SIGNATURE"))
                .withColumn("severity",
                        when(col("threat_label").equalTo("malicious"), lit("CRITICAL"))
                        .otherwise(lit("HIGH"))
                );

        // ===================================================================
        // ALERTE 3 : Volume anormal de données
        // Plus de 10 Mo transférés en 10 secondes depuis la même IP
        // ===================================================================
        Dataset<Row> volumeAlerts = streamWithWatermark
                .groupBy(
                        window(col("event_time"), "10 seconds"),
                        col("source_ip"))
                .agg(sum("bytes_num").alias("total_bytes"))
                .filter(col("total_bytes").gt(10 * 1024 * 1024)) // > 10 Mo
                .withColumn("alert_type", lit("DATA_EXFILTRATION"))
                .withColumn("severity", lit("CRITICAL"))
                .withColumn("total_mb", round(col("total_bytes").divide(1024 * 1024), 2));

        // ===================================================================
        // SCORE DE MENACE EN TEMPS RÉEL PAR IP
        // Agrège toutes les activités suspectes sur 5 minutes
        // ===================================================================
        Dataset<Row> threatScore = streamWithWatermark
                .filter(col("threat_label").isin("suspicious", "malicious"))
                .groupBy(
                        window(col("event_time"), "5 minutes"),
                        col("source_ip"))
                .agg(
                        count("*").alias("event_count"),
                        sum("bytes_num").alias("total_bytes"),
                        countDistinct("dest_ip").alias("distinct_targets"),
                        countDistinct("request_path").alias("distinct_paths"),
                        sum(when(col("action").equalTo("blocked"), 1).otherwise(0)).alias("blocked_count")
                )
                // Calcul du score : pondération des différents indicateurs
                .withColumn("threat_score",
                        least(lit(100),
                                col("event_count").multiply(2)
                                .plus(col("blocked_count").multiply(5))
                                .plus(col("distinct_targets").multiply(3))
                                .plus(col("distinct_paths").multiply(2))
                        )
                )
                .orderBy(col("threat_score").desc());

        // ===================================================================
        // DÉMARRAGE DES STREAMS
        // ===================================================================
        String outputBase = "hdfs://hadoop-master:9000/data/cybersecurity/streaming";

        // Stream 1 : Brute-Force → Console
        StreamingQuery bruteForceQuery = bruteForceAlerts.writeStream()
                .outputMode("update")
                .format("console")
                .option("truncate", "false")
                .queryName("BruteForceAlerts")
                .trigger(Trigger.ProcessingTime("30 seconds"))
                .start();

        // Stream 2 : Attack Signatures → Console
        StreamingQuery attackQuery = attackSignatureAlerts.writeStream()
                .outputMode("update")
                .format("console")
                .option("truncate", "false")
                .queryName("AttackSignatureAlerts")
                .trigger(Trigger.ProcessingTime("30 seconds"))
                .start();

        // Stream 3 : Volume Anomaly → Console
        StreamingQuery volumeQuery = volumeAlerts.writeStream()
                .outputMode("update")
                .format("console")
                .option("truncate", "false")
                .queryName("VolumeAlerts")
                .trigger(Trigger.ProcessingTime("10 seconds"))
                .start();

        // Stream 4 : Threat Score → Console
        StreamingQuery scoreQuery = threatScore.writeStream()
                .outputMode("complete")
                .format("console")
                .option("truncate", "false")
                .option("numRows", "20")
                .queryName("ThreatScoreRealTime")
                .trigger(Trigger.ProcessingTime("60 seconds"))
                .start();

        System.out.println(">>> Tous les streams sont démarrés. En attente de données Kafka...");
        System.out.println(">>> Lancer le KafkaLogProducer dans un autre terminal pour alimenter le flux.");

        // Attendre la terminaison
        spark.streams().awaitAnyTermination();
    }
}
