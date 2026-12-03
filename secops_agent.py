import os
import json
import pymysql
import requests
from groq import Groq
from dotenv import load_dotenv

# Charge les variables déclarées dans le fichier .env
load_dotenv()

# ---------------------------------------------------------
# 1. OUTILS D'ACCÈS AUX DONNÉES (MySQL & Prometheus)
# ---------------------------------------------------------

def query_mysql(sql_query: str) -> str:
    """Exécute une requête SQL SELECT (lecture seule) sur la BDD honeypot_security."""
    if not sql_query.strip().upper().startswith("SELECT"):
        return "Erreur de sécurité : seules les requêtes SELECT en lecture seule sont autorisées."

    try:
        connection = pymysql.connect(
            host=os.getenv('DB_HOST', '127.0.0.1'),
            port=int(os.getenv('DB_PORT', 3307)),
            user=os.getenv('DB_USER', 'ids_user'),
            password=os.getenv('DB_PASSWORD'),
            database=os.getenv('DB_NAME', 'honeypot_security'),
            cursorclass=pymysql.cursors.DictCursor
        )
        with connection.cursor() as cursor:
            cursor.execute(sql_query)
            result = cursor.fetchall()
        connection.close()
        return json.dumps(result, default=str)
    except Exception as e:
        return f"Erreur SQL: {str(e)}"

def query_prometheus(promql_query: str) -> str:
    """Interroge l'API de Prometheus et renvoie les résultats."""
    try:
        base_url = os.getenv('PROMETHEUS_URL', 'http://localhost:9090')
        url = f"{base_url}/api/v1/query"
        response = requests.get(url, params={'query': promql_query}, timeout=5)
        return json.dumps(response.json())
    except Exception as e:
        return f"Erreur Prometheus: {str(e)}"

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "query_mysql",
            "description": "Exécute une requête SQL SELECT sur 'honeypot_security'. Tables disponibles: 'cowrie_alerts' (id, timestamp, session_id, raw_command, predicted_class, class_name) et 'security_alerts' (id, timestamp, honeypot, source_ip, raw_input, prediction, details).",
            "parameters": {
                "type": "object",
                "properties": {
                    "sql_query": {
                        "type": "string",
                        "description": "La requête SQL SELECT exacte."
                    }
                },
                "required": ["sql_query"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "query_prometheus",
            "description": "Exécute une requête PromQL sur Prometheus.",
            "parameters": {
                "type": "object",
                "properties": {
                    "promql_query": {
                        "type": "string",
                        "description": "La requête PromQL exacte."
                    }
                },
                "required": ["promql_query"]
            }
        }
    }
]

SYSTEM_INSTRUCTION = """Tu es un expert Senior SecOps et analyste SOC.
Ton rôle est d'analyser les alertes Honeypot et la santé du système.

Attention à la structure de la table 'cowrie_alerts' :
- La colonne 'predicted_class' contient des nombres entiers (0, 1, 2, 3).
- C0 = 0, C1 = 1, C2 = 2, C3 = 3.
- Exemple pour les alertes C3 : SELECT * FROM cowrie_alerts WHERE predicted_class = 3 ORDER BY timestamp DESC LIMIT 5;

Réponds toujours en français structuré, clair et professionnel.
"""

# ---------------------------------------------------------
# 2. MOTEUR DE L'AGENT
# ---------------------------------------------------------

def get_agent_response(prompt_text: str):
    client = Groq(api_key=os.getenv("GROQ_API_KEY"))
    messages = [
        {"role": "system", "content": SYSTEM_INSTRUCTION},
        {"role": "user", "content": prompt_text}
    ]

    try:
        response = client.chat.completions.create(
            model="openai/gpt-oss-120b",
            messages=messages,
            tools=TOOLS,
            tool_choice="auto",
            temperature=0.1
        )

        response_message = response.choices[0].message
        tool_calls = response_message.tool_calls

        if tool_calls:
            messages.append(response_message)

            for tool_call in tool_calls:
                func_name = tool_call.function.name
                func_args = json.loads(tool_call.function.arguments)

                if func_name == "query_mysql":
                    result = query_mysql(func_args.get("sql_query"))
                elif func_name == "query_prometheus":
                    result = query_prometheus(func_args.get("promql_query"))
                else:
                    result = "Fonction inconnue."

                messages.append({
                    "tool_call_id": tool_call.id,
                    "role": "tool",
                    "name": func_name,
                    "content": result
                })

            second_response = client.chat.completions.create(
                model="openai/gpt-oss-120b",
                messages=messages
            )
            return second_response.choices[0].message.content

        return response_message.content

    except Exception as e:
        return f"Erreur lors du traitement : {str(e)}"