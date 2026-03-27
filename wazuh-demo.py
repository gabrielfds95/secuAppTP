#!/usr/bin/env python3
"""
Wazuh Demo — Simulateur SIEM en temps réel
Lit logs/security.log (JSON plat normalisé) et applique les mêmes règles
que local_rules.xml pour afficher des alertes colorées dans le terminal.

Architecture simulée :
  App Node.js → Winston → security.log → [ce script] → Alertes

Usage :
    python3 wazuh-demo.py
    python3 wazuh-demo.py --cef   ← affiche aussi le format CEF
"""

import json, time, sys, os, argparse
from datetime import datetime
from collections import defaultdict

LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "security.log")
CEF_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "security.cef")

# ── Couleurs ANSI ─────────────────────────────────────────────
R   = "\033[91m"
Y   = "\033[93m"
G   = "\033[92m"
B   = "\033[94m"
C   = "\033[96m"
W   = "\033[97m"
DIM = "\033[2m"
BLD = "\033[1m"
RST = "\033[0m"

# ── Règles de détection (miroir local_rules.xml) ──────────────
# Format : event → (rule_id, level, label, color)
RULES = {
    "LOGIN_SUCCESS":            (100001, 3,  "Connexion reussie",                G),
    "REGISTER":                 (100006, 3,  "Inscription utilisateur",           G),
    "SETUP_COMPLETE":           (100006, 3,  "Configuration 3FA terminee",        G),
    "SERVER_START":             (100007, 3,  "Serveur demarre",                   B),
    "SERVER_STOP":              (100007, 3,  "Serveur arrete",                    B),
    "MFA_VERIFIED_PENDING_3FA": (100008, 4,  "TOTP valide - empreinte requise",   C),
    "LOGIN_FAILURE":            (100002, 5,  "Echec de connexion",                Y),
    "MFA_FAILED":               (100004, 6,  "Code TOTP invalide",                Y),
    "WEBAUTHN_FAILED":          (100005, 7,  "Empreinte non reconnue",            Y),
    "ACCOUNT_LOCKED":           (100003, 8,  "COMPTE BLOQUE",                            R),
    "BRUTE_FORCE":              (100010, 10, "BRUTE FORCE — Blocage definitif declenche", R),
}

# Historique IP → timestamps d'échecs (règle brute-force 100010)
ip_failures = defaultdict(list)

# ── Utilitaires d'affichage ───────────────────────────────────
def level_bar(level, color):
    filled = "█" * min(level, 10)
    empty  = "░" * (10 - min(level, 10))
    return f"{color}{BLD}[LVL {level:02d}]{RST} {color}{filled}{RST}{DIM}{empty}{RST}"

def print_header():
    os.system("clear")
    print(f"\n{BLD}{C}{'━'*62}{RST}")
    print(f"{BLD}{C}  ⚡  WAZUH SIEM — Alertes Sécurité en temps réel{RST}")
    print(f"{DIM}  Règles : local_rules.xml  |  Décodeur : local_decoder.xml{RST}")
    print(f"{BLD}{C}{'━'*62}{RST}")
    print(f"{DIM}  Fichier : {LOG_FILE}{RST}")
    print(f"{BLD}{C}{'━'*62}{RST}\n")
    print(f"  {BLD}Correspondance niveaux Wazuh :{RST}")
    print(f"  {G}■{RST} Niv 3 — Info        {Y}■{RST} Niv 5-6 — Alerte    {R}■{RST} Niv 7-8 — Critique")
    print()

def format_alert(rule_id, level, title, color, event, show_cef=False):
    ts   = event.get("timestamp", datetime.now().isoformat())[:19].replace("T", " ")
    ip   = event.get("ip",       "—")
    user = event.get("email",    event.get("userId", "—"))
    meth = event.get("method",   "")
    att  = event.get("attempts", "")

    print(f"\n{level_bar(level, color)}")
    print(f"  {BLD}{color}{title}{RST}")
    print(f"  {DIM}Règle {rule_id}  ·  {ts}{RST}")
    if user != "—":  print(f"  {W}Utilisateur :{RST} {user}")
    if ip   != "—":  print(f"  {W}IP source   :{RST} {ip}")
    if meth:         print(f"  {W}Méthode     :{RST} {meth}")
    if att:          print(f"  {W}Tentatives  :{RST} {att}")

    if show_cef:
        # Afficher la ligne CEF correspondante
        cef = build_cef(event)
        print(f"  {DIM}CEF → {cef}{RST}")

    print(f"  {DIM}{'─'*58}{RST}")

def build_cef(event):
    """Construit la ligne CEF pour l'affichage debug."""
    evt = event.get("event", "UNKNOWN")
    sev_map = {"LOGIN_SUCCESS":3,"REGISTER":3,"SERVER_START":3,"SERVER_STOP":3,
               "LOGIN_FAILURE":5,"MFA_FAILED":6,"WEBAUTHN_FAILED":7,"ACCOUNT_LOCKED":8}
    name_map = {"LOGIN_SUCCESS":"Connexion reussie","LOGIN_FAILURE":"Echec de connexion",
                "ACCOUNT_LOCKED":"Compte bloque","MFA_FAILED":"TOTP invalide",
                "WEBAUTHN_FAILED":"Empreinte non reconnue","REGISTER":"Inscription",
                "SERVER_START":"Serveur demarre","SERVER_STOP":"Serveur arrete"}
    sev  = sev_map.get(evt, 5)
    name = name_map.get(evt, evt)
    ext  = []
    if event.get("ip"):      ext.append(f"src={event['ip']}")
    if event.get("email"):   ext.append(f"suser={event['email']}")
    if event.get("userId"):  ext.append(f"duid={event['userId']}")
    if event.get("attempts"):ext.append(f"cnt={event['attempts']}")
    return f"CEF:0|PortfolioAuth|AuthService|1.0|{evt}|{name}|{sev}|{' '.join(ext)}"

# ── Règle brute-force (miroir règle 100010) ───────────────────
def check_brute_force(event):
    """
    5+ échecs (LOGIN_FAILURE + ACCOUNT_LOCKED) depuis la même IP en 120s.
    Miroir de la règle Wazuh 100010 (frequency=5, timeframe=120).
    On compte les deux événements : 4x LOGIN_FAILURE + 1x ACCOUNT_LOCKED = 5 → brute force.
    """
    ip = event.get("ip")
    if not ip:
        return
    now = time.time()
    ip_failures[ip].append(now)
    ip_failures[ip] = [t for t in ip_failures[ip] if now - t <= 120]

    if len(ip_failures[ip]) >= 5:
        ip_failures[ip] = []  # reset pour ne pas spammer
        print(f"\n{R}{BLD}{'!'*62}{RST}")
        print(f"  {R}{BLD}⚠  ALERTE CRITIQUE — BRUTE FORCE DÉTECTÉ{RST}")
        print(f"  {level_bar(10, R)}")
        print(f"  {BLD}Règle 100010{RST} — 5+ échecs depuis {W}{ip}{RST} en < 2 min")
        print(f"  {DIM}Action recommandée : firewall-drop sur {ip}{RST}")
        print(f"{R}{BLD}{'!'*62}{RST}\n")

# ── Parsing d'une ligne de log ────────────────────────────────
def parse_line(line):
    """
    Parse une ligne du security.log (JSON plat normalisé).
    Retourne le dict de l'événement ou None si ignorable.
    """
    line = line.strip()
    if not line:
        return None
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None

    # Compatibilité ancien format Winston imbriqué (transition)
    if isinstance(event.get("message"), dict):
        event = {**event, **event["message"]}

    if not event.get("event"):
        return None
    return event

# ── Boucle principale tail -f ─────────────────────────────────
def follow_log(path, show_cef=False):
    print(f"{DIM}  Lecture des derniers événements...{RST}\n")

    with open(path, "r") as f:
        # Rejouer les 20 dernières lignes pour un feedback immédiat au démarrage
        all_lines = f.readlines()
        recent    = [l for l in all_lines[-20:] if l.strip()]
        nb_recent = 0
        for line in recent:
            event = parse_line(line)
            if not event:
                continue
            evt = event.get("event", "")
            if evt in RULES:
                rule_id, level, title, color = RULES[evt]
                format_alert(rule_id, level, title, color, event, show_cef)
                if evt in ("LOGIN_FAILURE", "ACCOUNT_LOCKED"):
                    check_brute_force(event)
                nb_recent += 1

        if nb_recent == 0:
            print(f"  {DIM}Aucun événement récent — lance l'app avec : npm start{RST}")

        print(f"\n{DIM}  ── En écoute des nouveaux événements (Ctrl+C pour quitter) ──{RST}\n")

        # Positionner à la fin pour écouter les nouveaux événements
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            event = parse_line(line)
            if not event:
                continue
            evt = event.get("event", "")
            if evt in RULES:
                rule_id, level, title, color = RULES[evt]
                format_alert(rule_id, level, title, color, event, show_cef)
                if evt in ("LOGIN_FAILURE", "ACCOUNT_LOCKED"):
                    check_brute_force(event)

# ── Point d'entrée ────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Wazuh SIEM Demo")
    parser.add_argument("--cef", action="store_true", help="Afficher aussi la ligne CEF sous chaque alerte")
    args = parser.parse_args()

    print_header()

    if not os.path.exists(LOG_FILE):
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        open(LOG_FILE, "w").close()
        print(f"{Y}  Fichier log créé. Lance l'app avec : npm start{RST}\n")

    try:
        follow_log(LOG_FILE, show_cef=args.cef)
    except KeyboardInterrupt:
        print(f"\n\n{DIM}  Monitoring arrêté.{RST}\n")
