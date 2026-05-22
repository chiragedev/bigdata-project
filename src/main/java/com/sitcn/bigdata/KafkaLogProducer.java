package com.sitcn.bigdata;

import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.serialization.StringSerializer;

import com.google.gson.JsonObject;

import java.io.BufferedReader;
import java.io.FileReader;
import java.util.Properties;

/**
 * Producteur Kafka qui simule un flux continu de logs réseau.
 * 
 * Lit le fichier CSV ligne par ligne, convertit en JSON, 
 * et envoie au topic Kafka "cybersecurity-logs".
 * 
 * Usage: java -cp <classpath> com.sitcn.bigdata.KafkaLogProducer <csv_file> [delay_ms]
 */
public class KafkaLogProducer {

    private static final String TOPIC = "cybersecurity-logs";
    private static final String BOOTSTRAP_SERVERS = "localhost:9092";

    public static void main(String[] args) throws Exception {

        // Paramètres
        String csvFile = args.length > 0 ? args[0] : "/root/cybersecurity_threat_detection_logs.csv";
        int delayMs = args.length > 1 ? Integer.parseInt(args[1]) : 100; // 100ms par défaut

        System.out.println("============================================");
        System.out.println("  Producteur Kafka - Simulation de flux");
        System.out.println("============================================");
        System.out.println("Fichier CSV  : " + csvFile);
        System.out.println("Délai        : " + delayMs + " ms entre chaque message");
        System.out.println("Topic        : " + TOPIC);
        System.out.println("Bootstrap    : " + BOOTSTRAP_SERVERS);
        System.out.println("============================================\n");

        // Configuration du producteur Kafka
        Properties props = new Properties();
        props.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, BOOTSTRAP_SERVERS);
        props.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
        props.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
        props.put(ProducerConfig.ACKS_CONFIG, "1");
        props.put(ProducerConfig.BATCH_SIZE_CONFIG, "16384");
        props.put(ProducerConfig.LINGER_MS_CONFIG, "5");

        KafkaProducer<String, String> producer = new KafkaProducer<>(props);

        // Lecture du CSV et envoi au topic Kafka
        try (BufferedReader reader = new BufferedReader(new FileReader(csvFile))) {
            String headerLine = reader.readLine(); // Lire l'en-tête
            if (headerLine == null) {
                System.err.println("Fichier CSV vide !");
                return;
            }
            String[] headers = headerLine.split(",");
            System.out.println("Colonnes détectées : " + String.join(", ", headers));

            String line;
            long count = 0;

            while ((line = reader.readLine()) != null) {
                try {
                    String[] values = parseCsvLine(line);
                    if (values.length < headers.length) continue;

                    // Conversion en JSON
                    JsonObject json = new JsonObject();
                    for (int i = 0; i < headers.length && i < values.length; i++) {
                        json.addProperty(headers[i].trim(), values[i].trim());
                    }

                    // Clé de partitionnement = source_ip (assure l'ordre par IP)
                    String key = json.has("source_ip") ? json.get("source_ip").getAsString() : null;
                    String value = json.toString();

                    ProducerRecord<String, String> record = new ProducerRecord<>(TOPIC, key, value);
                    producer.send(record);

                    count++;
                    if (count % 1000 == 0) {
                        System.out.println(">>> " + count + " messages envoyés...");
                    }

                    if (delayMs > 0) {
                        Thread.sleep(delayMs);
                    }
                } catch (Exception e) {
                    System.err.println("Erreur sur la ligne : " + line);
                    // Continue avec la prochaine ligne
                }
            }

            System.out.println("\n>>> Terminé ! " + count + " messages envoyés au topic '" + TOPIC + "'");

        } finally {
            producer.flush();
            producer.close();
        }
    }

    /**
     * Parse une ligne CSV en gérant les champs entre guillemets et les virgules internes.
     */
    private static String[] parseCsvLine(String line) {
        java.util.List<String> result = new java.util.ArrayList<>();
        boolean inQuotes = false;
        StringBuilder current = new StringBuilder();

        for (char c : line.toCharArray()) {
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ',' && !inQuotes) {
                result.add(current.toString());
                current = new StringBuilder();
            } else {
                current.append(c);
            }
        }
        result.add(current.toString());
        return result.toArray(new String[0]);
    }
}
