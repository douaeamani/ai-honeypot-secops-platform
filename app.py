import io
import os
import warnings
from datetime import datetime
import pandas as pd
import mysql.connector
import streamlit as st
from dotenv import load_dotenv

# ReportLab imports
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

# On importe ton agent LLM connecté à Groq
from secops_agent import get_agent_response

# Charge les variables d'environnement depuis le fichier .env
load_dotenv()

# Supprime les warnings d'avertissement
warnings.filterwarnings('ignore')

# Config de la page Streamlit
st.set_page_config(page_title="SOC AI Assistant & Reporting", page_icon="🛡️", layout="wide")

# ---------------------------------------------------------
# 1. FONCTIONS DE RÉCUPÉRATION BDD ET GÉNÉRATION PDF
# ---------------------------------------------------------

def fetch_data_from_mysql():
    db_config = {
        'host': os.getenv('DB_HOST', '127.0.0.1'),
        'user': os.getenv('DB_USER', 'ids_user'),
        'port': int(os.getenv('DB_PORT', 3307)),
        'password': os.getenv('DB_PASSWORD'),
        'database': os.getenv('DB_NAME', 'honeypot_security'),
        'connect_timeout': 3
    }
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor(dictionary=True)

        query = """
        SELECT timestamp, 'Cowrie' AS honeypot, session_id, 'N/A' AS source_ip,
               raw_command AS raw_command, class_name AS verdict
        FROM cowrie_alerts
        UNION ALL
        SELECT timestamp, honeypot, session AS session_id, source_ip,
               raw_input AS raw_command, prediction AS verdict
        FROM security_alerts
        ORDER BY timestamp DESC;
        """
        cursor.execute(query)
        rows = cursor.fetchall()
        cursor.close()
        conn.close()

        df = pd.DataFrame(rows)
        if df is not None and not df.empty and 'attacker_ip' not in df.columns:
            df['attacker_ip'] = df['source_ip']

        return df
    except Exception as e:
        st.error(f"Erreur de connexion MySQL : {e}")
        return None

def build_pdf_in_memory(df):
    """Génère le document PDF en mémoire (BytesIO) pour Streamlit."""
    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        'DocTitle', parent=styles['Heading1'],
        fontName='Helvetica-Bold', fontSize=18, textColor=colors.HexColor("#1A2B4C"), spaceAfter=6
    )

    subtitle_style = ParagraphStyle(
        'DocSubTitle', parent=styles['Normal'],
        fontName='Helvetica-Oblique', fontSize=10, textColor=colors.HexColor("#555555"), spaceAfter=12
    )

    h2_style = ParagraphStyle(
        'SectionH2', parent=styles['Heading2'],
        fontName='Helvetica-Bold', fontSize=12, textColor=colors.HexColor("#2C3E50"), spaceBefore=10, spaceAfter=6
    )

    body_style = ParagraphStyle(
        'BodyTextCustom', parent=styles['BodyText'],
        fontName='Helvetica', fontSize=9, leading=12, textColor=colors.HexColor("#333333"), spaceAfter=6
    )

    story = []

    # 1. EN-TÊTE
    story.append(Paragraph("🛡️ RAPPORT D'AUDIT ET D'ANALYSE FORENSIQUE IDS", title_style))
    story.append(Paragraph(f"Généré automatiquement le {datetime.now().strftime('%d/%m/%Y à %H:%M:%S')} — Honeypot AI-IDS", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#1A2B4C"), spaceAfter=12))

    # 2. METHODOLOGIE
    story.append(Paragraph("1. Présentation de la Solution et Contexte de Détection", h2_style))
    intro_text = (
        "Ce rapport résume les activités malveillantes capturées par le Honeypot SSH (Cowrie) "
        "et analysées par le moteur IA. Le pipeline s'appuie sur une vectorisation TF-IDF "
        "couplée à un classifieur <b>Random Forest</b> réentraîné pour catégoriser le comportement en 4 niveaux :"
    )
    story.append(Paragraph(intro_text, body_style))

    class_info = [
        [Paragraph("<b>Classe</b>", body_style), Paragraph("<b>Niveau</b>", body_style), Paragraph("<b>Description</b>", body_style)],
        [Paragraph("<font color='#27AE60'><b>C0</b></font>", body_style), Paragraph("Reconnaissance", body_style), Paragraph("Navigation passive, exploration (<i>ls, ps, uname</i>).", body_style)],
        [Paragraph("<font color='#F39C12'><b>C1</b></font>", body_style), Paragraph("Infiltration", body_style), Paragraph("Téléchargement de payloads externes (<i>wget, tftp</i>).", body_style)],
        [Paragraph("<font color='#E67E22'><b>C2</b></font>", body_style), Paragraph("Persistance", body_style), Paragraph("Modifications de privilèges, ajouts d'utilisateurs (<i>useradd, chmod</i>).", body_style)],
        [Paragraph("<font color='#C0392B'><b>C3</b></font>", body_style), Paragraph("Exécution Critique", body_style), Paragraph("Lancement direct de scripts d'attaque (<i>curl|bash, ./exploit</i>).", body_style)]
    ]

    t_info = Table(class_info, colWidths=[50, 110, 375])
    t_info.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#ECF0F1")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#BDC3C7")),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('TOPPADDING', (0,0), (-1,-1), 4),
    ]))
    story.append(t_info)
    story.append(Spacer(1, 10))

    # 3. STATISTIQUES
    story.append(Paragraph("2. Synthèse Statistique", h2_style))
    total_cmds = len(df) if df is not None else 0
    unique_ips = df['attacker_ip'].nunique() if (df is not None and 'attacker_ip' in df) else 0
    unique_sessions = df['session_id'].nunique() if (df is not None and 'session_id' in df) else 0

    stats_summary = (
        f"<b>Volume total de commandes analysées :</b> {total_cmds}<br/>"
        f"<b>Nombre de sessions d'attaque :</b> {unique_sessions}<br/>"
        f"<b>Adresses IP sources uniques :</b> {unique_ips}"
    )
    story.append(Paragraph(stats_summary, body_style))
    story.append(Spacer(1, 10))

    # 4. TABLEAU DE LOGS
    story.append(Paragraph("3. Journal Forensique des Dernières Alertes", h2_style))

    if df is not None and not df.empty:
        table_data = [["Horodatage", "IP Source", "Commande Brute", "Verdict IA"]]

        for _, row in df.head(30).iterrows():
            ts = str(row.get('timestamp', ''))[:19]
            ip = str(row.get('attacker_ip', ''))
            cmd = Paragraph(f"<code>{str(row.get('raw_command', ''))[:50]}</code>", body_style)
            verdict = str(row.get('verdict', ''))

            if "(C3)" in verdict:
                verdict_p = Paragraph(f"<font color='#C0392B'><b>{verdict}</b></font>", body_style)
            elif "(C2)" in verdict:
                verdict_p = Paragraph(f"<font color='#E67E22'><b>{verdict}</b></font>", body_style)
            elif "(C1)" in verdict:
                verdict_p = Paragraph(f"<font color='#F39C12'><b>{verdict}</b></font>", body_style)
            else:
                verdict_p = Paragraph(f"<font color='#27AE60'><b>{verdict}</b></font>", body_style)

            table_data.append([ts, ip, cmd, verdict_p])

        t_alerts = Table(table_data, colWidths=[105, 85, 205, 140])
        t_alerts.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#1A2B4C")),
            ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E0E0E0")),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('BOTTOMPADDING', (0,0), (-1,-1), 3),
            ('TOPPADDING', (0,0), (-1,-1), 3),
        ]))
        story.append(t_alerts)
    else:
        story.append(Paragraph("<i>Aucune donnée d'alerte trouvée dans la base de données.</i>", body_style))

    # 5. CONCLUSION
    story.append(Spacer(1, 10))
    story.append(Paragraph("4. Recommandations SecOps", h2_style))
    recom_text = (
        "<b>Analyse d'impact :</b> Les tentatives de classe C2/C3 démontrent une volonté de prise de contrôle active. "
        "Le pipeline IA permet de filtrer en temps réel le bruit de reconnaissance (C0) pour isoler les vraies menaces."
    )
    story.append(Paragraph(recom_text, body_style))

    # Génération du flux PDF
    doc.build(story)
    buffer.seek(0)
    return buffer

# ---------------------------------------------------------
# 2. INTERFACE UTILISATEUR STREAMLIT
# ---------------------------------------------------------

st.title("🛡️ SOC AI Assistant — Honeypot & IDS")

# --- BARRE LATÉRALE : EXPORT PDF ---
st.sidebar.title("📄 Rapports & Exports")
st.sidebar.write("Générez un rapport PDF complet.")

if st.sidebar.button("🔍 Préparer le Rapport PDF"):
    with st.spinner("Récupération des logs MySQL & Génération du PDF..."):
        df_alerts = fetch_data_from_mysql()
        if df_alerts is not None and not df_alerts.empty:
            pdf_bytes = build_pdf_in_memory(df_alerts)

            st.sidebar.success("Rapport prêt !")
            st.sidebar.download_button(
                label="📥 Télécharger le Rapport (PDF)",
                data=pdf_bytes,
                file_name=f"Rapport_IDS_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                mime="application/pdf"
            )
        else:
            st.sidebar.error("Impossible de récupérer les alertes.")

# --- CHAT ASSISTANT LLM ---
st.subheader("💬 Assistant Virtuel SOC")

if "messages" not in st.session_state:
    st.session_state.messages = [
        {"role": "assistant", "content": "Bonjour ! Je suis votre assistant. Comment puis-je vous aider ?"}
    ]

for msg in st.session_state.messages:
    st.chat_message(msg["role"]).write(msg["content"])

if prompt := st.chat_input("Posez votre question (ex: Donne-moi les 5 dernières alertes C3)..."):
    st.session_state.messages.append({"role": "user", "content": prompt})
    st.chat_message("user").write(prompt)

    with st.chat_message("assistant"):
        with st.spinner("Analyse SecOps en cours..."):
            response = get_agent_response(prompt)
            st.write(response)
            st.session_state.messages.append({"role": "assistant", "content": response})