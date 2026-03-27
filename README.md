# Portfolio — Sécurité des Applications Web

Démonstration full-stack d'une authentification à **3 facteurs** (3FA) avec supervision SIEM,
dans le cadre du BTS SIO option SLAM.

## Présentation

Ce projet transforme un portfolio statique en application Node.js sécurisée démontrant :
- Authentification 3FA : mot de passe + TOTP + WebAuthn biométrique
- Supervision SIEM avec Wazuh et logs structurés Winston
- Bonnes pratiques OWASP (Helmet, rate limiting, sessions sécurisées)
- OAuth 2.0 avec GitHub

---

## Architecture de sécurité — 3FA

```
[Utilisateur]
      │
      ▼
 ① MOT DE PASSE ─── bcrypt cost 12 + lockout 3 tentatives
      │
      ▼
 ② TOTP ─────────── Code 6 chiffres, 30s, HMAC-SHA1 (Google Authenticator)
      │
      ▼
 ③ WEBAUTHN ─────── Challenge-response, clé privée sur l'appareil (Touch ID)
      │
      ▼
  [Accès accordé]
```

Les 3 facteurs correspondent aux 3 catégories FIDO :
- **Connaissance** : ce que tu sais (mot de passe)
- **Possession** : ce que tu as (téléphone avec TOTP)
- **Inhérence** : ce que tu es (biométrie WebAuthn)

La configuration des 3 facteurs est **obligatoire à l'inscription** — aucun accès avant
que le TOTP et l'empreinte soient enregistrés.

---

## Facteur 1 — Mot de passe (bcrypt)

**Bibliothèque :** `bcrypt` (Node.js)

```js
// Hachage à l'inscription
const hash = await bcrypt.hash(password, 12);
// → $2b$12$xxxx... (60 chars, sel intégré)

// Vérification à la connexion
const ok = await bcrypt.compare(inputPassword, storedHash);
```

**Pourquoi bcrypt :**
- **Cost factor 12** : ~300 ms par tentative → rend le brute force hors-ligne impraticable
- **Sel automatique** : intégré au hash, chaque hash est unique même pour le même mot de passe
- **Adaptatif** : le cost factor peut être augmenté au fil du temps

**Blocage de compte :**
- 3 échecs consécutifs → compte bloqué 15 minutes (`locked_until` en base)
- Les tentatives pendant le blocage ne réinitialisent pas le compteur
- Déblocage manuel : `UPDATE users SET failed_attempts=0, locked_until=NULL WHERE email='x@y.com';`

---

## Facteur 2 — TOTP (Google Authenticator)

**Bibliothèque :** `speakeasy`

**Fonctionnement :**
1. À l'inscription : génération d'un secret TOTP unique par utilisateur
2. QR code affiché obligatoirement → scan avec Google Authenticator
3. Confirmation du premier code avant validation du compte
4. À chaque connexion : code 6 chiffres, valide 30 secondes

```js
// Génération du secret
const secret = speakeasy.generateSecret({ length: 20 });

// Génération du QR code
const otpauth = speakeasy.otpauthURL({
  secret: secret.base32,
  label: encodeURIComponent(email),
  issuer: 'PortfolioAuth'
});

// Vérification du code
const ok = speakeasy.totp.verify({
  secret: user.totp_secret,
  encoding: 'base32',
  token: code,
  window: 1  // tolère ±1 intervalle de 30s
});
```

**Standard :** RFC 6238 — compatible Google Authenticator, Authy, Microsoft Authenticator

---

## Facteur 3 — WebAuthn FIDO2 (biométrie)

**Bibliothèque :** `@simplewebauthn/server` + `@simplewebauthn/browser`

**Principe challenge-response :**
1. Serveur génère un **challenge aléatoire** (nonce)
2. Le navigateur demande une vérification biométrique (Touch ID, Face ID)
3. La **clé privée** stockée sur l'appareil signe le challenge
4. Le serveur vérifie la signature avec la **clé publique** enregistrée

```js
// Côté serveur — génération du challenge (enregistrement)
const options = await generateRegistrationOptions({
  rpName: 'Portfolio Auth',
  rpID: 'localhost',
  userID: userId,
  userName: email,
});

// Vérification de la réponse biométrique
const verification = await verifyRegistrationResponse({
  response: attestation,
  expectedChallenge: storedChallenge,
  expectedOrigin: origin,
  expectedRPID: rpId,
});
```

**Points clés :**
- Aucune donnée biométrique ne circule sur le réseau — la biométrie reste sur l'appareil
- Le serveur ne stocke que la **clé publique** (inoffensive si volée)
- Résistant au phishing — le challenge est lié à l'origine (domaine)
- Standard W3C WebAuthn Level 2 / FIDO2

---

## Authentification GitHub (OAuth 2.0)

**Bibliothèque :** `passport` + `passport-github2`

**Flux :**
1. Clic "Se connecter avec GitHub"
2. Redirection vers `github.com/login/oauth/authorize`
3. Utilisateur accepte → GitHub redirige vers `/auth/github/callback`
4. Passport échange le code contre un access token
5. Récupération du profil GitHub → création/connexion du compte local

**Avantage :** l'application ne touche jamais au mot de passe GitHub.

---

## Gestion des sessions

```js
// Cookie de session — HTTP-only empêche l'accès JavaScript (XSS)
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',   // protection CSRF de base
    secure: false,     // true en production HTTPS
    maxAge: 24 * 60 * 60 * 1000
  }
}));
```

---

## Supervision SIEM — Winston + Wazuh

### Logs structurés (Winston)

Chaque événement de sécurité génère une ligne JSON dans `logs/security.log` :

```json
{"timestamp":"2025-01-15T10:00:00.000Z","level":"warn","event":"ACCOUNT_LOCKED","email":"user@example.com","ip":"192.168.1.42","attempts":3,"service":"portfolio-auth"}
```

**Événements loggés :**

| Événement | Niveau | Déclencheur |
|-----------|--------|-------------|
| `REGISTER` | info | Nouvel utilisateur inscrit |
| `LOGIN_SUCCESS` | info | Connexion réussie (+ méthode) |
| `LOGIN_FAILURE` | warn | Mot de passe incorrect |
| `ACCOUNT_LOCKED` | warn | 3 échecs → compte bloqué |
| `MFA_FAILED` | warn | Code TOTP invalide |
| `WEBAUTHN_FAILED` | warn | Empreinte non reconnue |
| `SERVER_START` | info | Démarrage du serveur |
| `SERVER_STOP` | info | Arrêt propre |

### Agent Wazuh (ossec.conf)

Le fichier `wazuh/ossec.conf` configure l'agent Wazuh pour :
- Lire `logs/security.log` et `logs/app.log` (format JSON natif)
- Surveiller les logs système macOS (node, sshd, sudo)
- **FIM** (File Integrity Monitoring) : alerte si `server.js`, `.env` ou `auth.db` sont modifiés
- Inventaire système toutes les heures (processus, ports, paquets)

### Décodeurs personnalisés (local_decoder.xml)

Extraient les champs des logs JSON :

```xml
<decoder name="portfolio-auth-login-failure">
  <parent>portfolio-auth</parent>
  <prematch>"event":"LOGIN_FAILURE"</prematch>
  <regex>"email":"([^"]+)".*"ip":"([\d.:a-f]+)".*"attempts":(\d+)</regex>
  <order>srcuser, srcip, extra_data</order>
</decoder>
```

### Règles de détection (local_rules.xml)

| Règle | Niveau | Déclencheur |
|-------|--------|-------------|
| 100001 | 3 (info) | Connexion réussie |
| 100002 | 5 (warn) | Échec de connexion |
| 100003 | 8 (alerte) | Compte bloqué |
| 100004 | 6 | Code TOTP invalide |
| 100005 | 7 | Empreinte non reconnue |
| 100010 | **10 (critique)** | **Brute force : 5 échecs / 2 min même IP** |

---

## Bonnes pratiques OWASP

| Mesure | Bibliothèque | Protection |
|--------|-------------|------------|
| En-têtes HTTP | `helmet` | CSP, X-Frame-Options, HSTS, X-Content-Type |
| Rate limiting | `express-rate-limit` | 100 req / 15 min par IP sur `/api/auth/*` |
| Sessions | `express-session` | Cookie HTTP-only, SameSite: lax |
| Mots de passe | `bcrypt` | Hachage adaptatif, jamais stocké en clair |
| Lockout | Logic server | 3 échecs → 15 min de blocage automatique |
| Protection pages | Middleware custom | Redirect `/login` si non authentifié |

---

## Installation

```bash
git clone https://github.com/gabrielfds95/secuAPP.git
cd secuAPP

# Dépendances
npm install

# Variables d'environnement
cp .env.example .env
# Éditer .env avec tes valeurs
```

Générer un secret de session fort :
```bash
openssl rand -base64 48
```

### Configuration GitHub OAuth

1. GitHub → Settings → Developer settings → OAuth Apps → New OAuth App
2. Homepage URL : `http://localhost:3000`
3. Callback URL : `http://localhost:3000/auth/github/callback`
4. Copier Client ID et Secret dans `.env`

---

## Lancer le projet

```bash
npm start
# → http://localhost:3000
```

## Parcours de test recommandé

1. Créer un compte → scan du QR TOTP obligatoire → enregistrement empreinte obligatoire
2. Se déconnecter et se reconnecter : mot de passe → code TOTP → empreinte
3. Tester 3 mots de passe incorrects → vérifier le message de blocage
4. Se connecter via GitHub OAuth
5. Observer les logs : `tail -f logs/security.log`

---

## Routes API

| Méthode | Route | Description |
|---------|-------|-------------|
| POST | `/api/auth/register` | Inscription (retourne setupRequired) |
| POST | `/api/auth/login` | Connexion (étape 1) |
| POST | `/api/auth/mfa/verify` | Vérification TOTP (étape 2) |
| POST | `/api/auth/webauthn/authenticate/options` | Challenge WebAuthn (étape 3) |
| POST | `/api/auth/webauthn/authenticate/verify` | Vérification biométrique (étape 3) |
| POST | `/api/auth/logout` | Déconnexion |
| GET  | `/api/auth/me` | Profil utilisateur connecté |
| POST | `/api/auth/setup/mfa/start` | Setup TOTP (après inscription) |
| POST | `/api/auth/setup/mfa/confirm` | Confirmation TOTP |
| POST | `/api/auth/setup/webauthn/options` | Options enregistrement empreinte |
| POST | `/api/auth/setup/webauthn/verify` | Vérification enregistrement empreinte |
| GET  | `/auth/github` | Démarrer OAuth GitHub |
| GET  | `/auth/github/callback` | Callback OAuth GitHub |

---

## Structure des fichiers

```
secuAPP/
├── server.js          # Backend Express + toutes les routes
├── logger.js          # Winston — logs structurés JSON
├── login.html         # Interface de connexion / inscription / setup
├── index.html         # Page principale (protégée)
├── js/auth.js         # Frontend WebAuthn + fetch
├── logs/
│   ├── security.log   # Événements de sécurité (lu par Wazuh)
│   └── app.log        # Tous les événements
├── wazuh/
│   ├── ossec.conf         # Config agent Wazuh (à copier sur le serveur)
│   ├── local_decoder.xml  # Décodeurs JSON → champs Wazuh
│   └── local_rules.xml    # Règles d'alerte personnalisées
├── .env.example       # Variables d'environnement à configurer
└── auth.db            # Base SQLite (auto-créée au démarrage)
```

---

## Guide Wazuh — Mise en place et manipulation

### Option A — Démo rapide (sans Docker, fonctionne immédiatement)

Lance le script Python qui simule les alertes Wazuh en temps réel :

```bash
# Terminal 1 — l'application
npm start

# Terminal 2 — alertes SIEM en temps réel
python3 wazuh-demo.py
```

Fais quelques faux mots de passe sur http://localhost:3000 → les alertes apparaissent
avec les mêmes niveaux et numéros de règles que Wazuh (100002, 100003, 100010...).

---

### Option B — Wazuh Manager complet (Docker)

#### 1. Démarrer le manager

```bash
cd wazuh-docker/manager-only
docker compose up -d
```

Vérifier qu'il tourne :

```bash
docker ps | grep wazuh
```

#### 2. Copier les règles personnalisées dans le container

```bash
docker cp wazuh/local_decoder.xml wazuh-manager:/var/ossec/etc/decoders/local_decoder.xml
docker cp wazuh/local_rules.xml   wazuh-manager:/var/ossec/etc/rules/local_rules.xml
```

Redémarrer Wazuh pour prendre en compte les règles :

```bash
docker exec wazuh-manager /var/ossec/bin/wazuh-control restart
```

#### 3. Installer l'agent macOS

Le fichier `.pkg` est dans `/tmp/wazuh-agent.pkg`. Si absent, re-télécharger :

```bash
curl -L -o /tmp/wazuh-agent.pkg \
  "https://packages.wazuh.com/4.x/macos/wazuh-agent-4.10.0-1.arm64.pkg"
```

Installer et configurer :

```bash
WAZUH_MANAGER="127.0.0.1" WAZUH_AGENT_NAME="portfolio-mac" \
  sudo installer -pkg /tmp/wazuh-agent.pkg -target /

sudo cp wazuh/ossec.conf /Library/Ossec/etc/ossec.conf

sudo /Library/Ossec/bin/wazuh-control start
```

Vérifier que l'agent est connecté :

```bash
docker exec wazuh-manager /var/ossec/bin/agent_control -l
```

#### 4. Voir les alertes en temps réel

```bash
# Alertes JSON brutes dans le manager
docker exec -it wazuh-manager tail -f /var/ossec/logs/alerts/alerts.json

# Ou filtré sur les événements de sécurité
docker exec -it wazuh-manager tail -f /var/ossec/logs/alerts/alerts.json \
  | python3 -c "
import sys, json
for line in sys.stdin:
    try:
        a = json.loads(line)
        rule = a.get('rule', {})
        print(f\"[LVL {rule.get('level',0):02d}] {rule.get('description','')} | IP: {a.get('data',{}).get('srcip','?')}\")
    except: pass
"
```

#### 5. Tester la détection brute force

```bash
# Simuler 5 échecs rapides depuis la même IP
for i in {1..6}; do
  curl -s -X POST http://localhost:3000/api/auth/login \
    -H "Content-Type: application/json" \
    -d '{"email":"test@test.com","password":"mauvais"}' | python3 -m json.tool
  sleep 1
done
```

→ La règle 100010 (niveau 10) doit se déclencher dans les alertes.

---

### Commandes utiles Wazuh

```bash
# Voir les agents enregistrés
docker exec wazuh-manager /var/ossec/bin/agent_control -l

# Redémarrer le manager
docker exec wazuh-manager /var/ossec/bin/wazuh-control restart

# Voir les logs du manager lui-même
docker exec wazuh-manager tail -f /var/ossec/logs/ossec.log

# Tester si une règle est bien chargée
docker exec wazuh-manager grep -r "100010" /var/ossec/etc/rules/

# Arrêter l'agent macOS
sudo /Library/Ossec/bin/wazuh-control stop

# Redémarrer l'agent macOS
sudo /Library/Ossec/bin/wazuh-control restart

# Statut de l'agent macOS
sudo /Library/Ossec/bin/wazuh-control status
```

---

### Architecture des fichiers Wazuh

```
wazuh/
├── ossec.conf          → Config agent macOS (surveille quoi, où envoyer)
├── local_decoder.xml   → Extrait les champs de nos JSON (email, ip, attempts...)
└── local_rules.xml     → Règles d'alerte (niveaux 3 à 10)

wazuh-docker/
├── single-node/        → Stack complète (manager + indexer + dashboard)
│   └── docker-compose.yml
└── manager-only/       → Manager seul, sans OpenSearch (recommandé sur Mac ARM)
    └── docker-compose.yml
```

---

## Notes de sécurité

1. Ne jamais versionner `.env` (contient SESSION_SECRET et clés GitHub)
2. En production : activer `cookie.secure = true` (HTTPS obligatoire)
3. En production : configurer `RP_ID` et `RP_NAME` WebAuthn avec le vrai domaine
4. Si des clés GitHub ont été exposées : les révoquer immédiatement dans GitHub Settings
5. La base `auth.db` contient des données sensibles — ne pas la versionner en production
