package com.sitcn.bigdata;

import org.apache.spark.sql.Dataset;
import org.apache.spark.sql.Row;
import org.apache.spark.sql.SparkSession;
import static org.apache.spark.sql.functions.*;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.hbase.HBaseConfiguration;
import org.apache.hadoop.hbase.TableName;
import org.apache.hadoop.hbase.client.Connection;
import org.apache.hadoop.hbase.client.ConnectionFactory;
import org.apache.hadoop.hbase.client.Put;
import org.apache.hadoop.hbase.client.Table;
import org.apache.hadoop.hbase.util.Bytes;

import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Batch Layer — Historical analysis of cybersecurity logs.
 * 
 * Performs analytical Spark queries over HDFS data and writes the results 
 * as Parquet files, JSON extracts (for the dashboard), and HBase tables.
 */
public class BatchThreatDetector {

    private static final Logger logger = LoggerFactory.getLogger(BatchThreatDetector.class);
    private static final byte[] CF = Bytes.toBytes("cf");

    public static void main(String[] args) {
        logger.info("Initializing Batch Layer - Historical Analysis");

        SparkSession spark = SparkSession.builder()
                .appName("CyberSecurityBatchAnalyzer")
                .getOrCreate();

        Dataset<Row> logs = spark.read()
                .option("header", "true")
                .option("inferSchema", "true")
                .csv(Config.LOGS_PATH);

        logger.info("Logs loaded successfully. Total events: {}", logs.count());

        // Run analysis workflows
        Dataset<Row> topMaliciousIps = computeTopMaliciousIps(logs);
        Dataset<Row> portScans = computePortScans(logs);
        Dataset<Row> attackPatterns = computeAttackPatterns(logs);
        Dataset<Row> volumeByThreat = computeVolumeByThreat(logs);

        // Persist data
        saveToHDFS(topMaliciousIps, portScans, attackPatterns, volumeByThreat);
        writeToHBase(topMaliciousIps, attackPatterns, volumeByThreat);

        spark.stop();
        logger.info("Batch analysis completed successfully!");
    }

    private static Dataset<Row> computeTopMaliciousIps(Dataset<Row> logs) {
        logger.info("Computing Top Malicious IPs...");
        return logs.filter(col("threat_label").isin("suspicious", "malicious"))
                .groupBy("source_ip")
                .agg(
                    count("*").alias("threat_count"),
                    sum("bytes_transferred").alias("total_bytes"),
                    countDistinct("dest_ip").alias("distinct_targets")
                )
                .orderBy(col("threat_count").desc())
                .limit(10);
    }

    private static Dataset<Row> computePortScans(Dataset<Row> logs) {
        logger.info("Detecting Port Scans...");
        return logs.filter(col("protocol").equalTo("TCP"))
                .groupBy(window(col("timestamp"), Config.PORT_SCAN_WINDOW), col("source_ip"))
                .agg(countDistinct("dest_ip").alias("distinct_targets"))
                .filter(col("distinct_targets").gt(Config.PORT_SCAN_TARGETS));
    }

    private static Dataset<Row> computeAttackPatterns(Dataset<Row> logs) {
        logger.info("Analyzing Attack Patterns...");
        return logs.filter(col("request_path").isNotNull())
                .filter(col("request_path").rlike(
                    "(?i)(union.*select|select.*from|insert.*into|drop.*table|" +
                    "'\\s*OR\\s*|1\\s*=\\s*1|<script|javascript:|sqlmap|nikto|" +
                    "\\.\\.[\\\\/]|/etc/passwd|cmd\\.exe|eval\\(|exec\\()"
                ))
                .groupBy("source_ip", "request_path", "threat_label")
                .count()
                .withColumnRenamed("count", "pattern_frequency")
                .orderBy(col("pattern_frequency").desc());
    }

    private static Dataset<Row> computeVolumeByThreat(Dataset<Row> logs) {
        logger.info("Calculating Data Volume by Threat Label...");
        return logs.groupBy("threat_label")
                .agg(
                        sum("bytes_transferred").alias("total_bytes_transferred"),
                        avg("bytes_transferred").alias("avg_bytes"),
                        count("*").alias("event_count")
                )
                .orderBy(col("total_bytes_transferred").desc());
    }

    private static void saveToHDFS(Dataset<Row> ips, Dataset<Row> scans, Dataset<Row> attacks, Dataset<Row> volume) {
        logger.info("Saving results to HDFS (Parquet and JSON)...");
        
        // Parquet
        ips.write().mode("overwrite").parquet(Config.BATCH_OUTPUT_PATH + "/top_malicious_ips");
        scans.write().mode("overwrite").parquet(Config.BATCH_OUTPUT_PATH + "/port_scans");
        attacks.write().mode("overwrite").parquet(Config.BATCH_OUTPUT_PATH + "/attack_patterns");
        volume.write().mode("overwrite").parquet(Config.BATCH_OUTPUT_PATH + "/volume_by_threat");

        // JSON (Dashboard API ingestion)
        ips.coalesce(1).write().mode("overwrite").json(Config.BATCH_JSON_PATH + "/top_malicious_ips");
        volume.coalesce(1).write().mode("overwrite").json(Config.BATCH_JSON_PATH + "/volume_by_threat");
        attacks.limit(50).coalesce(1).write().mode("overwrite").json(Config.BATCH_JSON_PATH + "/attack_patterns");
    }

    private static void writeToHBase(Dataset<Row> topMaliciousIps, Dataset<Row> attackPatterns, Dataset<Row> volumeByThreat) {
        logger.info("Writing analytics to HBase...");
        Configuration hbaseConf = HBaseConfiguration.create();
        hbaseConf.set("hbase.zookeeper.quorum", Config.HBASE_ZOOKEEPER_QUORUM);
        hbaseConf.set("hbase.zookeeper.property.clientPort", Config.HBASE_ZOOKEEPER_PORT);

        try (Connection connection = ConnectionFactory.createConnection(hbaseConf)) {
            // Table: ip_reputation
            try (Table table = connection.getTable(TableName.valueOf("ip_reputation"))) {
                for (Row row : topMaliciousIps.collectAsList()) {
                    String ip = row.getAs("source_ip").toString();
                    long threatCount = ((Number) row.getAs("threat_count")).longValue();
                    int score = Math.min(100, (int) (threatCount / 10));

                    Put put = new Put(Bytes.toBytes(ip));
                    put.addColumn(CF, Bytes.toBytes("threat_count"), Bytes.toBytes(String.valueOf(threatCount)));
                    put.addColumn(CF, Bytes.toBytes("reputation_score"), Bytes.toBytes(String.valueOf(score)));
                    put.addColumn(CF, Bytes.toBytes("total_bytes"), Bytes.toBytes(row.getAs("total_bytes").toString()));
                    put.addColumn(CF, Bytes.toBytes("distinct_targets"), Bytes.toBytes(row.getAs("distinct_targets").toString()));
                    table.put(put);
                }
            }

            // Table: attack_patterns
            try (Table table = connection.getTable(TableName.valueOf("attack_patterns"))) {
                for (Row row : attackPatterns.limit(100).collectAsList()) {
                    String ip = row.getAs("source_ip").toString();
                    String path = row.getAs("request_path").toString();
                    String rowKey = ip + "|" + path.hashCode();

                    Put put = new Put(Bytes.toBytes(rowKey));
                    put.addColumn(CF, Bytes.toBytes("source_ip"), Bytes.toBytes(ip));
                    put.addColumn(CF, Bytes.toBytes("request_path"), Bytes.toBytes(path));
                    put.addColumn(CF, Bytes.toBytes("threat_label"), Bytes.toBytes(row.getAs("threat_label").toString()));
                    put.addColumn(CF, Bytes.toBytes("pattern_frequency"), Bytes.toBytes(row.getAs("pattern_frequency").toString()));
                    table.put(put);
                }
            }

            // Table: threat_timeline
            try (Table table = connection.getTable(TableName.valueOf("threat_timeline"))) {
                for (Row row : volumeByThreat.collectAsList()) {
                    String threatLabel = row.getAs("threat_label").toString();
                    String rowKey = threatLabel + "|" + System.currentTimeMillis();

                    Put put = new Put(Bytes.toBytes(rowKey));
                    put.addColumn(CF, Bytes.toBytes("threat_label"), Bytes.toBytes(threatLabel));
                    put.addColumn(CF, Bytes.toBytes("total_bytes"), Bytes.toBytes(row.getAs("total_bytes_transferred").toString()));
                    put.addColumn(CF, Bytes.toBytes("avg_bytes"), Bytes.toBytes(row.getAs("avg_bytes").toString()));
                    put.addColumn(CF, Bytes.toBytes("event_count"), Bytes.toBytes(row.getAs("event_count").toString()));
                    table.put(put);
                }
            }
        } catch (Exception e) {
            logger.warn("Failed to write to HBase (Is the cluster running?): {}", e.getMessage(), e);
        }
    }
}