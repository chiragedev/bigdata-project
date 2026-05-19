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

/**
 * Couche Batch — Analyse historique des logs de cybersécurité.
 * 
 * Effectue 4 analyses Spark sur les logs HDFS et écrit les résultats
 * en Parquet + dans les tables HBase (ip_reputation, attack_patterns, threat_timeline).
 */
public class BatchThreatDetector {

    private static final byte[] CF = Bytes.toBytes("cf");

    public static void main(String[] args) {

        // Initialisation de la SparkSession
        SparkSession spark = SparkSession.builder()
                .appName("CyberSecurityBatchAnalyzer")
                .getOrCreate();

        System.out.println("============================================");
        System.out.println("  Couche Batch - Analyse Historique");
        System.out.println("============================================");

        // 1. Chargement des logs historiques depuis HDFS
        Dataset<Row> logs = spark.read()
                .option("header", "true")
                .option("inferSchema", "true")
                .csv("hdfs://hadoop-master:9000/data/cybersecurity/logs/*/*/*");

        long totalLogs = logs.count();
        System.out.println(">>> Logs chargés : " + totalLogs + " événements");

        // ===================================================================
        // A. Top 10 des IPs sources malveillantes
        // ===================================================================
        Dataset<Row> topMaliciousIps = logs
                .filter(col("threat_label").isin("suspicious", "malicious"))
                .groupBy("source_ip")
                .agg(
                    count("*").alias("threat_count"),
                    sum("bytes_transferred").alias("total_bytes"),
                    countDistinct("dest_ip").alias("distinct_targets")
                )
                .orderBy(col("threat_count").desc())
                .limit(10);

        System.out.println("\n>>> A. Top 10 IPs malveillantes :");
        topMaliciousIps.explain(true);
        topMaliciousIps.show(false);

        // ===================================================================
        // B. Détection de scans de ports (TCP, >20 dest distinctes en 5 min)
        // ===================================================================
        Dataset<Row> portScans = logs
                .filter(col("protocol").equalTo("TCP"))
                .groupBy(
                        window(col("timestamp"), "5 minutes"),
                        col("source_ip"))
                .agg(countDistinct("dest_ip").alias("distinct_targets"))
                .filter(col("distinct_targets").gt(20));

        System.out.println(">>> B. Scans de ports détectés :");
        portScans.explain(true);
        portScans.show(10, false);

        // ===================================================================
        // C. Analyse des chemins d'attaque (SQLi / XSS)
        // ===================================================================
        Dataset<Row> attackPatterns = logs
                .filter(col("request_path").isNotNull())
                .filter(col("request_path").rlike(
                    "(?i)(union.*select|select.*from|insert.*into|drop.*table|" +
                    "'\\s*OR\\s*|1\\s*=\\s*1|<script|javascript:|sqlmap|nikto|" +
                    "\\.\\.[\\\\/]|/etc/passwd|cmd\\.exe|eval\\(|exec\\()"
                ))
                .groupBy("source_ip", "request_path", "threat_label")
                .count()
                .withColumnRenamed("count", "pattern_frequency")
                .orderBy(col("pattern_frequency").desc());

        System.out.println(">>> C. Patterns d'attaque détectés :");
        attackPatterns.explain(true);
        attackPatterns.show(10, false);

        // ===================================================================
        // D. Volume de données transférées par type de menace
        // ===================================================================
        Dataset<Row> volumeByThreat = logs
                .groupBy("threat_label")
                .agg(
                        sum("bytes_transferred").alias("total_bytes_transferred"),
                        avg("bytes_transferred").alias("avg_bytes"),
                        count("*").alias("event_count")
                )
                .orderBy(col("total_bytes_transferred").desc());

        System.out.println(">>> D. Volume par type de menace :");
        volumeByThreat.explain(true);
        volumeByThreat.show(false);

        // ===================================================================
        // SAUVEGARDE EN PARQUET SUR HDFS
        // ===================================================================
        String batchBase = "hdfs://hadoop-master:9000/data/cybersecurity/batch";

        topMaliciousIps.write().mode("overwrite")
                .parquet(batchBase + "/top_malicious_ips");
        portScans.write().mode("overwrite")
                .parquet(batchBase + "/port_scans");
        attackPatterns.write().mode("overwrite")
                .parquet(batchBase + "/attack_patterns");
        volumeByThreat.write().mode("overwrite")
                .parquet(batchBase + "/volume_by_threat");

        System.out.println(">>> Résultats Parquet écrits sur HDFS.");

        // ===================================================================
        // SAUVEGARDE EN JSON (pour le Dashboard)
        // ===================================================================
        topMaliciousIps.coalesce(1).write().mode("overwrite")
                .json(batchBase + "/json/top_malicious_ips");
        volumeByThreat.coalesce(1).write().mode("overwrite")
                .json(batchBase + "/json/volume_by_threat");
        attackPatterns.limit(50).coalesce(1).write().mode("overwrite")
                .json(batchBase + "/json/attack_patterns");

        System.out.println(">>> Résultats JSON écrits sur HDFS.");

        // ===================================================================
        // ÉCRITURE DANS HBASE
        // ===================================================================
        try {
            writeToHBase(topMaliciousIps, attackPatterns, volumeByThreat);
            System.out.println(">>> Données écrites dans HBase avec succès !");
        } catch (Exception e) {
            System.err.println(">>> AVERTISSEMENT : Échec écriture HBase (est-il démarré ?) : " + e.getMessage());
            e.printStackTrace();
        }

        spark.stop();
        System.out.println(">>> Couche Batch terminée avec succès !");
    }

    /**
     * Écrit les résultats des analyses dans les tables HBase.
     * Collecte les DataFrames (petits résultats) côté driver puis écrit via API HBase.
     */
    private static void writeToHBase(
            Dataset<Row> topMaliciousIps,
            Dataset<Row> attackPatterns,
            Dataset<Row> volumeByThreat) throws Exception {

        Configuration hbaseConf = HBaseConfiguration.create();
        hbaseConf.set("hbase.zookeeper.quorum", "hadoop-master");
        hbaseConf.set("hbase.zookeeper.property.clientPort", "2181");

        try (Connection connection = ConnectionFactory.createConnection(hbaseConf)) {

            // --- Table ip_reputation ---
            Table ipReputationTable = connection.getTable(TableName.valueOf("ip_reputation"));
            List<Row> ipRows = topMaliciousIps.collectAsList();
            for (Row row : ipRows) {
                String ip = row.getAs("source_ip").toString();
                long threatCount = ((Number) row.getAs("threat_count")).longValue();
                // Score de réputation : plus le count est élevé, plus le score est mauvais (0-100)
                int score = Math.min(100, (int) (threatCount / 10));

                Put put = new Put(Bytes.toBytes(ip));
                put.addColumn(CF, Bytes.toBytes("threat_count"), Bytes.toBytes(String.valueOf(threatCount)));
                put.addColumn(CF, Bytes.toBytes("reputation_score"), Bytes.toBytes(String.valueOf(score)));
                put.addColumn(CF, Bytes.toBytes("total_bytes"), Bytes.toBytes(row.getAs("total_bytes").toString()));
                put.addColumn(CF, Bytes.toBytes("distinct_targets"), Bytes.toBytes(row.getAs("distinct_targets").toString()));
                ipReputationTable.put(put);
            }
            ipReputationTable.close();
            System.out.println("   -> ip_reputation : " + ipRows.size() + " lignes écrites");

            // --- Table attack_patterns ---
            Table attackPatternsTable = connection.getTable(TableName.valueOf("attack_patterns"));
            List<Row> attackRows = attackPatterns.limit(100).collectAsList();
            for (Row row : attackRows) {
                String ip = row.getAs("source_ip").toString();
                String path = row.getAs("request_path").toString();
                String rowKey = ip + "|" + path.hashCode();

                Put put = new Put(Bytes.toBytes(rowKey));
                put.addColumn(CF, Bytes.toBytes("source_ip"), Bytes.toBytes(ip));
                put.addColumn(CF, Bytes.toBytes("request_path"), Bytes.toBytes(path));
                put.addColumn(CF, Bytes.toBytes("threat_label"), Bytes.toBytes(row.getAs("threat_label").toString()));
                put.addColumn(CF, Bytes.toBytes("pattern_frequency"), Bytes.toBytes(row.getAs("pattern_frequency").toString()));
                attackPatternsTable.put(put);
            }
            attackPatternsTable.close();
            System.out.println("   -> attack_patterns : " + attackRows.size() + " lignes écrites");

            // --- Table threat_timeline ---
            Table threatTimelineTable = connection.getTable(TableName.valueOf("threat_timeline"));
            List<Row> timelineRows = volumeByThreat.collectAsList();
            for (Row row : timelineRows) {
                String threatLabel = row.getAs("threat_label").toString();
                String rowKey = threatLabel + "|" + System.currentTimeMillis();

                Put put = new Put(Bytes.toBytes(rowKey));
                put.addColumn(CF, Bytes.toBytes("threat_label"), Bytes.toBytes(threatLabel));
                put.addColumn(CF, Bytes.toBytes("total_bytes"), Bytes.toBytes(row.getAs("total_bytes_transferred").toString()));
                put.addColumn(CF, Bytes.toBytes("avg_bytes"), Bytes.toBytes(row.getAs("avg_bytes").toString()));
                put.addColumn(CF, Bytes.toBytes("event_count"), Bytes.toBytes(row.getAs("event_count").toString()));
                threatTimelineTable.put(put);
            }
            threatTimelineTable.close();
            System.out.println("   -> threat_timeline : " + timelineRows.size() + " lignes écrites");
        }
    }
}