#!/bin/bash
# =============================================================
# Script de création des tables HBase pour le projet Lambda
# =============================================================

echo ">>> Création des tables HBase pour le système de cybersécurité..."

/usr/local/hbase/bin/hbase shell <<EOF

# Table 1 : ip_reputation
# Stocke le score de réputation par IP basé sur l'historique batch
create 'ip_reputation', 'cf'

# Table 2 : attack_patterns
# Stocke les patterns d'attaques fréquents (SQLi, XSS, etc.)
create 'attack_patterns', 'cf'

# Table 3 : threat_timeline
# Stocke l'évolution temporelle des menaces
create 'threat_timeline', 'cf'

list

exit
EOF

echo ">>> Tables HBase créées avec succès !"
