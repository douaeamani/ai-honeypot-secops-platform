import json
import time
import re
import os
import sqlite3
import joblib
import pandas as pd
import numpy as np
import threading
import mysql.connector
from mysql.connector import Error
from dotenv import load_dotenv

load_dotenv()

# ==========================================
# ⚙️ CONFIGURATION GENERALE
# ==========================================
DB_CONFIG = {
    'host': os.getenv('DB_HOST', '127.0.0.1'),
    'port': int(os.getenv('DB_PORT', 3307)),
    'user': os.getenv('DB_USER', 'ids_user'),
    'password': os.getenv('DB_PASSWORD'),
    'database': os.getenv('DB_NAME', 'honeypot_security')
}

COWRIE_LOG_PATH = os.getenv("COWRIE_LOG_PATH", "./cowrie/var/log/cowrie/cowrie.json")
DIONAEA_DB_PATH = os.getenv("DIONAEA_DB_PATH", "./dionaea/logs/dionaea.sqlite")

# ==========================================
# 1. CHARGEMENT DES ARTEFACTS IA
# ==========================================
print("🔄 Chargement de l'arsenal d'intelligence artificielle...")

# Modèles Cowrie Durcis (Multi-classe par N-grammes de caractères)
cowrie_model = joblib.load("rf_cowrie_multiclass_model.pkl")
cowrie_vectorizer = joblib.load("tfidf_multiclass_vectorizer.pkl")

# Modèles Dionaea (Honeypot Services)
dionaea_model = joblib.load("rf_dionaea_binary_model.pkl")
dionaea_features = joblib.load("dionaea_model_features.pkl")

print("✅ Tous les modèles d'IA et structures sont synchronisés !")

# ==========================================
# 2. UTILS ET SECURITE DB
# ==========================================
def save_alert_to_mysql(honeypot_type, session_id, source_ip, source_port, dest_port, raw_input, prediction_label, details=""):
    try:
        connection = mysql.connector.connect(**DB_CONFIG)
        if connection.is_connected():
            cursor = connection.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS security_alerts (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    honeypot VARCHAR(50),
                    session VARCHAR(100),
                    source_ip VARCHAR(50),
                    source_port INT,
                    dest_port INT,
                    raw_input TEXT,
                    prediction VARCHAR(100),
                    details TEXT
                )
            """)

            query = """
                INSERT INTO security_alerts
                (honeypot, session, source_ip, source_port, dest_port, raw_input, prediction, details)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """
            cursor.execute(query, (honeypot_type, session_id, source_ip, source_port, dest_port, raw_input, str(prediction_label), details))
            connection.commit()
            cursor.close()
            connection.close()
    except Error as e:
        print(f"❌ [DB ERROR] Échec de l'enregistrement de l'alerte : {e}")

def save_cowrie_alert_to_mysql(session_id, raw_command, predicted_class, class_name):
    try:
        connection = mysql.connector.connect(**DB_CONFIG)
        if connection.is_connected():
            cursor = connection.cursor()
            query = """
                INSERT INTO cowrie_alerts
                (session_id, raw_command, predicted_class, class_name)
                VALUES (%s, %s, %s, %s)
            """
            cursor.execute(query, (session_id, raw_command, int(predicted_class), class_name))
            connection.commit()
            cursor.close()
            connection.close()
    except Error as e:
        print(f"❌ [DB COWRIE ERROR] Échec de l'enregistrement de l'alerte Cowrie : {e}")

# ==========================================
# 3. COMPOSANT A : SURVEILLANCE COWRIE (Durcie)
# ==========================================
def clean_command_cyber(cmd):
    """
    Nettoyage cyber-durci identique à l'entraînement : conserve la sémantique vitale.
    """
    if not isinstance(cmd, str):
        return ""
    cmd = cmd.lower().strip()
    
    # Masquage Threat Intel
    cmd = re.sub(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', 'ipaddr', cmd)
    cmd = re.sub(r'https?://\S+|www\.\S+', 'urlstr', cmd)
    
    # Autorise explicitement les caractères structurels de commande
    cmd = re.sub(r'[^a-z0-9\s_\-\/\.\|;]', '', cmd)
    return " ".join(cmd.split())

COWRIE_CLASSES = {
    0: "🟢 Reconnaissance / Navigation passive (C0)",
    1: "🟡 Infiltration / Téléchargement de Payload (C1)",
    2: "🟠 Escalade de privilèges / Persistance (C2)",
    3: "🔴 Exécution de Malware / Phase Critique (C3)"
}

def process_cowrie_line(line_str):
    try:
        log_data = json.loads(line_str)
        if log_data.get("eventid") == "cowrie.command.input":
            session_id = log_data.get("session", "UNKNOWN")
            raw_cmd = log_data.get("input", "")
            src_ip = log_data.get("src_ip", "UNKNOWN")

            if not raw_cmd:
                return

            # Utilisation du pipeline d'analyse morphologique par N-grammes
            cleaned_cmd = clean_command_cyber(raw_cmd)
            vector = cowrie_vectorizer.transform([cleaned_cmd])

            # Sécurité de secours : Si aucun n-gramme connu n'est trouvé
            if vector.nnz == 0:
                verdict = "⚠️ ALERTE ANOMALIE : COMMANDE ATYPIQUE / INCONNUE"
                predicted_class = -1
                print(f"\n⚠️ [COWRIE] - Session: {session_id} | IP: {src_ip}\n  Commande brute : '{raw_cmd}'\n  Verdict : {verdict}")
            else:
                predicted_class = cowrie_model.predict(vector)[0]
                verdict = COWRIE_CLASSES[predicted_class]
                print(f"\n⚡ [COWRIE] - Session: {session_id} | IP: {src_ip}\n  Commande brute : '{raw_cmd}'\n  Verdict : {verdict}")

            # Envoi des données qualifiées par l'IA vers Grafana via MySQL
            save_cowrie_alert_to_mysql(session_id, raw_cmd, predicted_class, verdict)

    except json.JSONDecodeError:
        pass
    except Exception as e:
        print(f"❌ [COWRIE ERROR] : {e}")

def watch_cowrie():
    print(f"👀 Thread Cowrie lancé : surveillance de {COWRIE_LOG_PATH}...")
    try:
        with open(COWRIE_LOG_PATH, "r") as f:
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                process_cowrie_line(line)
    except FileNotFoundError:
        print(f"❌ Erreur : Log Cowrie introuvable à {COWRIE_LOG_PATH}")

# ==========================================
# 4. COMPOSANT B : SURVEILLANCE DIONAEA (SQLite)
# ==========================================
def process_dionaea_connection(conn_id, transport, protocol, local_port, remote_host, remote_port, connection_type):
    try:
        data_raw = {
            'local_port': [int(local_port)],
            'remote_port': [int(remote_port)],
            f'connection_transport_{transport}': [1],
            f'connection_protocol_{protocol}': [1],
            f'connection_type_{connection_type}': [1]
        }

        df_new = pd.DataFrame(data_raw)

        for col in dionaea_features:
            if col not in df_new.columns:
                df_new[col] = 0

        df_new = df_new[dionaea_features]
        prediction = dionaea_model.predict(df_new)[0]

        if prediction == 1:
            verdict = "🔴 ATTACK DETECTED (Classe 1)"
            print(f"\n🚨 [DIONAEA ATTACK] - Connexion #{conn_id} depuis {remote_host}:{remote_port}")
            print(f"   Service ciblé : {protocol.upper()} sur le port {local_port} ({transport.upper()})")
            print(f"   Type d'événement : {connection_type}")
            print(f"   Verdict : {verdict}")

            save_alert_to_mysql(
                honeypot_type="Dionaea",
                session_id=str(conn_id),
                source_ip=remote_host,
                source_port=remote_port,
                dest_port=local_port,
                raw_input=f"Interaction type: {connection_type} - Protocol: {protocol}",
                prediction_label=verdict,
                details="Alerte générée par le Random Forest Dionaea (23 features)"
            )
        else:
            print(f"🟢 [Dionaea] Connexion passive inoffensive filtrée sur le port {local_port} (IP: {remote_host})")

    except Exception as e:
        print(f"❌ [DIONAEA PREDICT ERROR] : {e}")

def watch_dionaea():
    print(f"👀 Thread Dionaea lancé : surveillance de {DIONAEA_DB_PATH}...")

    while not os.path.exists(DIONAEA_DB_PATH):
        print("⏳ Attente de la création de la base de données Dionaea SQLite...")
        time.sleep(5)

    last_id = 0
    table_exists = False

    while not table_exists:
        try:
            conn = sqlite3.connect(DIONAEA_DB_PATH)
            cursor = conn.cursor()
            cursor.execute("SELECT MAX(connection) FROM connections")
            last_id = cursor.fetchone()[0]
            if last_id is None:
                last_id = 0
            table_exists = True
            print(f"🔍 Dionaea SQLite initialisée et prête. Dernier ID indexé : {last_id}")
            conn.close()
        except sqlite3.OperationalError as e:
            if "no such table: connections" in str(e):
                print("⏳ Base SQLite détectée, mais la table 'connections' n'est pas encore créée par Dionaea...")
                time.sleep(5)
            else:
                print(f"❌ [DIONAEA SQL ERROR] : {e}")
                time.sleep(5)
        except Exception as e:
            print(f"❌ [DIONAEA INIT ERROR] : {e}")
            time.sleep(5)

    try:
        while True:
            conn = sqlite3.connect(DIONAEA_DB_PATH)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute("""
                SELECT * FROM connections
                WHERE connection > ?
                ORDER BY connection ASC
            """, (last_id,))

            rows = cursor.fetchall()

            for row in rows:
                conn_id = row['connection']
                transport = row['connection_transport'] if 'connection_transport' in row.keys() else "tcp"
                protocol = row['connection_protocol'] if 'connection_protocol' in row.keys() else "unknown"
                local_port = row['local_port'] if 'local_port' in row.keys() else 445
                remote_host = row['remote_host'] if 'remote_host' in row.keys() else "unknown"
                remote_port = row['remote_port'] if 'remote_port' in row.keys() else 0
                connection_type = row['connection_type'] if 'connection_type' in row.keys() else "unknown"

                transport = transport if transport else "unknown"
                protocol = protocol if protocol else "unknown"
                connection_type = connection_type if connection_type else "unknown"

                process_dionaea_connection(conn_id, transport, protocol, local_port, remote_host, remote_port, connection_type)
                last_id = conn_id

            conn.close()
            time.sleep(1)

    except Exception as e:
        print(f"❌ [DIONAEA WATCH ERROR] : {e}")

# ==========================================
# 5. ORCHESTRATEUR PRINCIPAL (Multithreading)
# ==========================================
if __name__ == "__main__":
    print("\n==============================================")
    print("🛡️ SOC AI-IDS v2.0 - Orchestrateur Synchrone 🛡️")
    print("==============================================\n")

    thread_cowrie = threading.Thread(target=watch_cowrie, name="Thread-Cowrie")
    thread_dionaea = threading.Thread(target=watch_dionaea, name="Thread-Dionaea")

    thread_cowrie.daemon = True
    thread_dionaea.daemon = True

    thread_cowrie.start()
    thread_dionaea.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n🛑 Arrêt en cours de l'IDS orchestrateur. Reste en sécurité !")