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

import static org.apache.spark.sql.functions.*;

public class ThreatModelTrainer {

    public static void main(String[] args) {
        SparkSession spark = SparkSession.builder()
                .appName("CyberSecurityAITrainer")
                .getOrCreate();

        System.out.println("============================================");
        System.out.println("  🤖 AI Layer - Random Forest Training");
        System.out.println("============================================");

        // 1. Load historical logs
        System.out.println(">>> Loading historical dataset...");
        Dataset<Row> logs = spark.read()
                .option("header", "true")
                .option("inferSchema", "true")
                .csv("hdfs://hadoop-master:9000/data/cybersecurity/logs/*/*/*")
                .na().fill(0, new String[]{"bytes_transferred"})
                .na().fill("unknown");

        // 2. Prepare features
        // Categorical columns to index
        StringIndexer protocolIndexer = new StringIndexer()
                .setInputCol("protocol").setOutputCol("protocol_idx").setHandleInvalid("keep");
        StringIndexer actionIndexer = new StringIndexer()
                .setInputCol("action").setOutputCol("action_idx").setHandleInvalid("keep");
        StringIndexer logTypeIndexer = new StringIndexer()
                .setInputCol("log_type").setOutputCol("log_type_idx").setHandleInvalid("keep");
        
        // Target label to index
        StringIndexer labelIndexer = new StringIndexer()
                .setInputCol("threat_label").setOutputCol("label").setHandleInvalid("keep");

        // Assemble all features into a single vector
        VectorAssembler assembler = new VectorAssembler()
                .setInputCols(new String[]{"protocol_idx", "action_idx", "log_type_idx", "bytes_transferred"})
                .setOutputCol("features");

        // 3. Define the Random Forest Model
        RandomForestClassifier rf = new RandomForestClassifier()
                .setLabelCol("label")
                .setFeaturesCol("features")
                .setNumTrees(20)
                .setMaxDepth(5);

        // Convert the indexed prediction back to original threat_label string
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
        System.out.println(">>> Training Random Forest Model on " + logs.count() + " records...");
        PipelineModel model = pipeline.fit(logs);

        // 6. Save the Model to HDFS
        String modelPath = "hdfs://hadoop-master:9000/data/cybersecurity/models/rf_threat_model";
        try {
            System.out.println(">>> Saving model to HDFS: " + modelPath);
            model.write().overwrite().save(modelPath);
            System.out.println(">>> Model saved successfully!");
        } catch (Exception e) {
            System.err.println("Failed to save model: " + e.getMessage());
            e.printStackTrace();
        }

        spark.stop();
    }
}
+
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            