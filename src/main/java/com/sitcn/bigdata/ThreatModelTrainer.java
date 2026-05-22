package com.sitcn.bigdata;

import org.apache.spark.ml.Pipeline;
import org.apache.spark.ml.PipelineModel;
import org.apache.spark.ml.PipelineStage;
import org.apache.spark.ml.classification.RandomForestClassifier;
import org.apache.spark.ml.feature.IndexToString;
import org.apache.spark.ml.feature.StringIndexer;
import org.apache.spark.ml.feature.VectorAssembler;
import org.apache.spark.sql.Dataset;
import org.apache.spark.sql.Row;
import org.apache.spark.sql.SparkSession;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AI Layer - Trains a Random Forest Classifier for cybersecurity threats.
 */
public class ThreatModelTrainer {

    private static final Logger logger = LoggerFactory.getLogger(ThreatModelTrainer.class);

    public static void main(String[] args) {
        logger.info("Initializing AI Layer - Random Forest Training");

        SparkSession spark = SparkSession.builder()
                .appName("CyberSecurityAITrainer")
                .getOrCreate();

        // 1. Load historical logs
        logger.info("Loading historical dataset from {}", Config.LOGS_PATH);
        Dataset<Row> logs = spark.read()
                .option("header", "true")
                .option("inferSchema", "true")
                .csv(Config.LOGS_PATH)
                .na().fill(0, new String[]{"bytes_transferred"})
                .na().fill("unknown");

        // 2. Prepare features
        StringIndexer protocolIndexer = new StringIndexer()
                .setInputCol("protocol").setOutputCol("protocol_idx").setHandleInvalid("keep");
        StringIndexer actionIndexer = new StringIndexer()
                .setInputCol("action").setOutputCol("action_idx").setHandleInvalid("keep");
        StringIndexer logTypeIndexer = new StringIndexer()
                .setInputCol("log_type").setOutputCol("log_type_idx").setHandleInvalid("keep");
        
        StringIndexer labelIndexer = new StringIndexer()
                .setInputCol("threat_label").setOutputCol("label").setHandleInvalid("keep");

        VectorAssembler assembler = new VectorAssembler()
                .setInputCols(new String[]{"protocol_idx", "action_idx", "log_type_idx", "bytes_transferred"})
                .setOutputCol("features");

        // 3. Define the Random Forest Model
        RandomForestClassifier rf = new RandomForestClassifier()
                .setLabelCol("label")
                .setFeaturesCol("features")
                .setNumTrees(20)
                .setMaxDepth(5);

        IndexToString labelConverter = new IndexToString()
                .setInputCol("prediction")
                .setOutputCol("predicted_threat_label")
                .setLabels(labelIndexer.fit(logs).labels());

        // 4. Build the Pipeline
        Pipeline pipeline = new Pipeline()
                .setStages(new PipelineStage[] {
                        protocolIndexer, actionIndexer, logTypeIndexer, labelIndexer,
                        assembler, rf, labelConverter
                });

        // 5. Train the Model
        logger.info("Training Random Forest Model on {} records...", logs.count());
        PipelineModel model = pipeline.fit(logs);

        // 6. Save the Model to HDFS
        try {
            logger.info("Saving model to HDFS: {}", Config.RF_MODEL_PATH);
            model.write().overwrite().save(Config.RF_MODEL_PATH);
            logger.info("Model saved successfully!");
        } catch (Exception e) {
            logger.error("Failed to save model: {}", e.getMessage(), e);
        }

        spark.stop();
    }
}