#!/bin/bash
# =============================================================
# Script de lancement complet — Architecture Lambda
# =============================================================

echo "============================================"
echo "  Lancement du Système Lambda"
echo "============================================"

# 1. Démarrer les services
echo ""
echo ">>> [1/6] Démarrage de Kafka/Zookeeper..."
./start-kafka-zookeeper.sh 2>/dev/null
sleep 5

echo ">>> [2/6] Démarrage de HBase..."
/usr/local/hbase/bin/start-hbase.sh 2>/dev/null
sleep 5

# 3. Créer les tables HBase
echo ">>> [3/6] Création des tables HBase..."
bash /root/setup-hbase-tables.sh 2>/dev/null

# 4. Créer le topic Kafka
echo ">>> [4/6] Création du topic Kafka..."
/usr/local/kafka/bin/kafka-topics.sh --create \
    --topic cybersecurity-logs \
    --partitions 3 \
    --replication-factor 1 \
    --bootstrap-server localhost:9092 \
    2>/dev/null
echo "   Topic créé (ou déjà existant)."

# 5. Lancer l'analyse batch
echo ""
echo ">>> [5/6] Lancement de l'analyse BATCH..."
spark-submit \
    --class com.sitcn.bigdata.BatchThreatDetector \
    --master yarn \
    --deploy-mode client \
    --driver-class-path /usr/local/hbase/lib/*:/usr/local/hbase/conf \
    --conf "spark.executor.extraClassPath=/usr/local/hbase/lib/*:/usr/local/hbase/conf" \
    /root/cybersecurity-detector-1.0-SNAPSHOT.jar

echo ""
echo ">>> [5/6] Batch terminé !"

# 6. Exporter les résultats JSON pour le dashboard
echo ">>> [6/6] Export JSON depuis HDFS..."
mkdir -p /root/dashboard_data
hdfs dfs -getmerge /data/cybersecurity/batch/json/top_malicious_ips /root/dashboard_data/top_malicious_ips.json 2>/dev/null
hdfs dfs -getmerge /data/cybersecurity/batch/json/volume_by_threat /root/dashboard_data/volume_by_threat.json 2>/dev/null
hdfs dfs -getmerge /data/cybersecurity/batch/json/attack_patterns /root/dashboard_data/attack_patterns.json 2>/dev/null
echo "   Fichiers exportés dans /root/dashboard_data/"

echo ""
echo "============================================"
echo "  Système Lambda PRÊT !"
echo "============================================"
echo ""
echo "Prochaines étapes :"
echo "  1. Lancer le streaming :"
echo "     spark-submit --class com.sitcn.bigdata.StreamingThreatDetector \\"
echo "       --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.0 \\"
echo "       --master yarn --deploy-mode client /root/cybersecurity-detector-1.0-SNAPSHOT.jar"
echo ""
echo "  2. Dans un autre terminal, lancer le producteur Kafka :"
echo "     java -cp /root/cybersecurity-detector-1.0-SNAPSHOT.jar:/usr/local/kafka/libs/* \\"
echo "       com.sitcn.bigdata.KafkaLogProducer /root/cybersecurity_threat_detection_logs.csv 50"
echo ""
echo "  3. Copier les JSON du dashboard vers votre machine :"
echo "     docker cp hadoop-master:/root/dashboard_data/ ./dashboard/data/"
echo ""
