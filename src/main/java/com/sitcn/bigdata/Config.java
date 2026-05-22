package com.sitcn.bigdata;

/**
 * Global Configuration for the Cybersecurity Lambda Architecture.
 * Contains constants for HDFS, Kafka, and Spark configurations to avoid hardcoding.
 */
public class Config {

    // HDFS Configuration
    public static final String HDFS_URI = "hdfs://hadoop-master:9000";
    public static final String LOGS_PATH = HDFS_URI + "/data/cybersecurity/logs/*/*/*";
    public static final String MODELS_PATH = HDFS_URI + "/data/cybersecurity/models";
    public static final String RF_MODEL_PATH = MODELS_PATH + "/rf_threat_model";
    public static final String BATCH_OUTPUT_PATH = HDFS_URI + "/data/cybersecurity/batch";
    public static final String BATCH_JSON_PATH = BATCH_OUTPUT_PATH + "/json";

    // Kafka Configuration
    public static final String KAFKA_BOOTSTRAP_SERVERS = "localhost:9092";
    public static final String KAFKA_TOPIC = "cybersecurity-logs";

    // HBase Configuration
    public static final String HBASE_ZOOKEEPER_QUORUM = "hadoop-master";
    public static final String HBASE_ZOOKEEPER_PORT = "2181";

    // Thresholds & Constants
    public static final int BRUTE_FORCE_THRESHOLD = 5;
    public static final int DATA_EXFILTRATION_MB = 10;
    public static final int PORT_SCAN_TARGETS = 20;
    public static final String BRUTE_FORCE_WINDOW = "1 minute";
    public static final String PORT_SCAN_WINDOW = "5 minutes";
    public static final String DATA_EXFILTRATION_WINDOW = "10 seconds";
}
