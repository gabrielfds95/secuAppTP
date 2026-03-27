# Document d'Architecture Technique
## SecuAPP — Authentification 3FA avec supervision SIEM

**Auteur :** Gabriel Fernandes
**Formation :** BTS SIO option SLAM
**Année :** 2025–2026
**Version :** 1.0

---

## Table des matières

1. [Vue d'ensemble du système](#1-vue-densemble-du-système)
2. [Architecture applicative](#2-architecture-applicative)
3. [Modèle de données](#3-modèle-de-données)
4. [Flux d'authentification](#4-flux-dauthentification)
   - 4.1 Inscription et configuration obligatoire
   - 4.2 Connexion 3FA (mot de passe + TOTP + WebAuthn)
   - 4.3 Connexion OAuth 2.0 GitHub
5. [Architecture SIEM](#5-architecture-siem)
6. [Modèle de menaces — STRIDE](#6-modèle-de-menaces--stride)
7. [Décisions architecturales](#7-décisions-architecturales)

---

## 1. Vue d'ensemble du système

SecuAPP est une application web Node.js qui implémente une authentification à trois facteurs (3FA) et une supervision SIEM en temps réel. Le système repose sur trois couches :

| Couche | Rôle | Technologies |
|--------|------|-------------|
| **Présentation** | Interface utilisateur HTML/CSS/JS | Vanilla JS, WebAuthn Browser API |
| **Application** | Logique métier et routes API | Node.js, Express 5, Passport.js |
| **Données** | Persistance et journalisation | SQLite 3, Winston, Wazuh |

### Périmètre fonctionnel

```
┌─────────────────────────────────────────────────────────┐
│                      INTERNET                           │
│           Navigateur (Touch ID / Face ID)               │
└──────────────────────┬──────────────────────────────────┘
                       │ HTTPS (dev: HTTP)
┌──────────────────────▼──────────────────────────────────┐
│                  APPLICATION NODE.JS                    │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────┐  │
│  │ /login   │  │ /api/auth│  │ /auth/   │  │ Static │  │
│  │ HTML     │  │ REST API │  │ github   │  │ Assets │  │
│  └──────────┘  └──────────┘  └──────────┘  └────────┘  │
│  ┌───────────────────────────────────────────────────┐  │
│  │            Middlewares de sécurité                │  │
│  │  Helmet │ Rate Limiter │ Session │ isAuthenticated │  │
│  └───────────────────────────────────────────────────┘  │
└──────────┬──────────────────────────┬───────────────────┘
           │                          │
┌──────────▼──────────┐   ┌──────────▼──────────────────┐
│    SQLite (auth.db) │   │  Winston → logs/security.log │
│  users              │   │  logs/app.log                │
│  webauthn_creds     │   │  logs/security.cef           │
└─────────────────────┘   └──────────┬───────────────────┘
                                     │ lecture fichier
                          ┌──────────▼──────────────────┐
                          │      Agent Wazuh (macOS)    │
                          │   ossec.conf + FIM          │
                          └──────────┬───────────────────┘
                                     │ TCP 1514
                          ┌──────────▼──────────────────┐
                          │    Wazuh Manager (Docker)   │
                          │  local_rules.xml            │
                          │  local_decoder.xml          │
                          └─────────────────────────────┘
```

---

## 2. Architecture applicative

### Diagramme de composants

```mermaid
graph TD
    subgraph Client["Navigateur"]
        UI[login.html / index.html]
        JS[js/auth.js — WebAuthn API]
    end

    subgraph Server["Serveur Node.js — Express 5"]
        MW[Middlewares: Helmet · Rate Limit · Session]
        R1[POST /api/auth/register]
        R2[POST /api/auth/login]
        R3[POST /api/auth/mfa/verify]
        R4[POST /api/auth/webauthn/authenticate/*]
        R5[GET  /api/auth/me]
        R6[POST /api/auth/logout]
        R7[POST /api/auth/setup/*]
        R8[GET  /auth/github · callback]
        LOG[logger.js — Winston]
    end

    subgraph Data["Persistance"]
        DB[(auth.db — SQLite)]
        SDB[(sessions.db — SQLite)]
        LOGF[logs/security.log]
        LOGCEF[logs/security.cef]
    end

    subgraph SIEM["Supervision"]
        AGT[Agent Wazuh]
        MGR[Wazuh Manager]
    end

    subgraph Ext["Externes"]
        GH[GitHub OAuth API]
        GA[Google Authenticator]
    end

    UI -->|fetch JSON| MW
    JS -->|WebAuthn challenge| R4
    MW --> R1 & R2 & R3 & R4 & R5 & R6 & R7 & R8
    R1 & R2 & R3 & R4 & R6 & R7 --> DB
    MW --> SDB
    R1 & R2 & R3 & R4 & R6 --> LOG
    LOG --> LOGF & LOGCEF
    R8 -->|OAuth 2.0| GH
    GA -->|TOTP 6 chiffres| UI
    LOGF -->|localfile| AGT
    AGT -->|TCP 1514| MGR
```

### Structure des fichiers

```
secuAPP/
├── server.js              # Point d'entrée — routes API + middlewares
├── logger.js              # Winston — JSON plat + CEF
├── package.json
├── .env.example
├── Dockerfile
├── docker-compose.yml     # App + Wazuh manager en une commande
│
├── login.html             # UI : inscription / connexion / setup 3FA
├── index.html             # Page protégée (nécessite session valide)
├── js/auth.js             # Frontend WebAuthn + fetch
├── css/  img/  lib/       # Assets statiques
│
├── logs/
│   ├── security.log       # Événements JSON → Wazuh
│   ├── app.log            # Tous niveaux
│   └── security.cef       # Format CEF (ArcSight/Splunk)
│
├── wazuh/
│   ├── ossec.conf         # Config agent macOS
│   ├── local_decoder.xml  # Décodeurs JSON → champs Wazuh
│   └── local_rules.xml    # Règles d'alerte (niveaux 3–10)
│
├── wazuh-docker/
│   └── manager-only/
│       └── docker-compose.yml
│
└── tests/
    ├── unit/logger.test.js
    └── integration/auth.test.js
```

---

## 3. Modèle de données

### Diagramme entité-relation

```mermaid
erDiagram
    USERS {
        INTEGER id PK
        TEXT    email UK
        TEXT    password_hash
        TEXT    github_id UK
        TEXT    display_name
        TEXT    mfa_secret
        INTEGER mfa_enabled
        INTEGER failed_attempts
        TEXT    locked_until
        INTEGER was_locked
        INTEGER setup_complete
        TEXT    created_at
    }

    WEBAUTHN_CREDENTIALS {
        INTEGER id PK
        INTEGER user_id FK
        TEXT    credential_id UK
        TEXT    public_key
        INTEGER counter
        TEXT    created_at
    }

    SESSIONS {
        TEXT    sid PK
        TEXT    sess
        INTEGER expired
    }

    USERS ||--o{ WEBAUTHN_CREDENTIALS : "possède"
    USERS ||--o{ SESSIONS : "ouvre"
```

### Description des champs clés

| Champ | Type | Rôle de sécurité |
|-------|------|------------------|
| `password_hash` | TEXT | Hash bcrypt (cost 12) — jamais le mot de passe en clair |
| `mfa_secret` | TEXT | Clé TOTP base32 — partagée avec Google Authenticator |
| `mfa_enabled` | INTEGER | 0 jusqu'à confirmation du premier code TOTP |
| `failed_attempts` | INTEGER | Compteur incrémenté à chaque échec de connexion |
| `locked_until` | TEXT | ISO 8601 — `9999-12-31` = blocage définitif |
| `was_locked` | INTEGER | Mémoire du premier cycle de blocage |
| `setup_complete` | INTEGER | 0 = accès refusé tant que 3FA non configuré |
| `public_key` | TEXT | Clé publique WebAuthn en base64 (clé privée reste sur l'appareil) |
| `counter` | INTEGER | Anti-replay WebAuthn — doit toujours croître |

---

## 4. Flux d'authentification

### 4.1 Inscription et configuration obligatoire

```mermaid
sequenceDiagram
    actor U as Utilisateur
    participant B as Navigateur
    participant S as Serveur Express
    participant DB as SQLite

    U->>B: Saisit email + mot de passe
    B->>S: POST /api/auth/register
    S->>S: normalizeEmail() + isValidPassword()
    S->>DB: SELECT — email déjà pris ?
    DB-->>S: non
    S->>S: bcrypt.hash(password, 12)
    S->>DB: INSERT users (setup_complete=0)
    S-->>B: 201 { setupRequired: true }

    note over B,S: Configuration obligatoire — étape TOTP

    B->>S: POST /api/auth/setup/mfa/start
    S->>S: speakeasy.generateSecret()
    S->>DB: UPDATE users SET mfa_secret
    S-->>B: { secret, otpauth_url }
    B->>U: Affiche QR code
    U->>U: Scan avec Google Authenticator

    B->>S: POST /api/auth/setup/mfa/confirm { token }
    S->>S: speakeasy.totp.verify()
    S->>DB: UPDATE users SET mfa_enabled=1
    S-->>B: 200 OK

    note over B,S: Configuration obligatoire — étape WebAuthn

    B->>S: POST /api/auth/setup/webauthn/options
    S->>S: generateRegistrationOptions()
    S->>B: { challenge, rp, user, ... }
    B->>U: Demande Touch ID / Face ID
    U->>B: Empreinte biométrique
    B->>S: POST /api/auth/setup/webauthn/verify
    S->>S: verifyRegistrationResponse()
    S->>DB: INSERT webauthn_credentials (clé publique)
    S->>DB: UPDATE users SET setup_complete=1
    S-->>B: 200 — 3FA configuré
```

### 4.2 Connexion 3FA complète

```mermaid
sequenceDiagram
    actor U as Utilisateur
    participant B as Navigateur
    participant S as Serveur Express
    participant DB as SQLite
    participant GA as Google Authenticator

    note over U,DB: Facteur 1 — Mot de passe

    U->>B: Email + mot de passe
    B->>S: POST /api/auth/login
    S->>DB: SELECT * FROM users WHERE email = ?
    S->>S: Vérification blocage (locked_until)
    S->>S: bcrypt.compare(input, hash)
    alt Échec
        S->>DB: UPDATE failed_attempts + 1
        S-->>B: 401 (ou 429 si ≥ 3 échecs)
    else Succès
        S->>DB: UPDATE failed_attempts = 0
        S->>S: session.pending2faUserId = user.id
        S-->>B: 200 { requires2fa: true }
    end

    note over U,DB: Facteur 2 — TOTP

    GA->>U: Code 6 chiffres (30s)
    U->>B: Saisit le code
    B->>S: POST /api/auth/mfa/verify { token }
    S->>S: speakeasy.totp.verify(secret, token, window=1)
    alt Invalide
        S-->>B: 401 — Code TOTP invalide
    else Valide
        S->>DB: SELECT webauthn_credentials
        S->>S: session.pending3faUserId = user.id
        S-->>B: 200 { requires3fa: true }
    end

    note over U,DB: Facteur 3 — WebAuthn biométrique

    B->>S: POST /api/auth/webauthn/authenticate/options
    S->>S: generateAuthenticationOptions(creds)
    S-->>B: { challenge, allowCredentials }
    B->>U: Demande Touch ID
    U->>B: Empreinte validée
    B->>S: POST /api/auth/webauthn/authenticate/verify
    S->>S: verifyAuthenticationResponse(challenge, publicKey, counter)
    alt Invalide
        S-->>B: 401 — Empreinte non reconnue
    else Valide
        S->>DB: UPDATE counter (anti-replay)
        S->>S: session.authUserId = user.id
        S-->>B: 200 { authenticated: true }
    end
```

### 4.3 Connexion OAuth 2.0 GitHub

```mermaid
sequenceDiagram
    actor U as Utilisateur
    participant B as Navigateur
    participant S as Serveur Express
    participant GH as GitHub OAuth API
    participant DB as SQLite

    U->>B: Clic "Se connecter avec GitHub"
    B->>S: GET /auth/github
    S->>B: Redirect → github.com/login/oauth/authorize
    B->>GH: Autorisation (scope: user:email)
    GH->>U: Page de consentement GitHub
    U->>GH: Accepte
    GH->>B: Redirect → /auth/github/callback?code=xxx
    B->>S: GET /auth/github/callback?code=xxx
    S->>GH: POST /login/oauth/access_token (échange code)
    GH-->>S: access_token
    S->>GH: GET /user (profil + emails)
    GH-->>S: { id, email, displayName }
    S->>DB: SELECT WHERE github_id OR email
    alt Nouveau utilisateur
        S->>DB: INSERT users (github_id, email)
    else Utilisateur existant
        S->>DB: UPDATE github_id si absent
    end
    S->>S: session.authUserId = user.id
    S-->>B: Redirect → /
```

### Logique de blocage de compte

```mermaid
stateDiagram-v2
    [*] --> Normal : Compte actif
    Normal --> Echec1 : 1 échec mot de passe
    Echec1 --> Echec2 : 2e échec
    Echec2 --> BloqueTemp : 3e échec\n(was_locked=1)
    BloqueTemp --> Normal : Expiration\n(failed_attempts=0)
    Normal --> Echec1b : 1 échec (was_locked=1)
    Echec1b --> BloqueDef : 2e échec\n(locked_until=9999)
    BloqueDef --> [*] : Intervention admin requise
```

---

## 5. Architecture SIEM

### Pipeline de traitement des logs

```
Application Node.js
       │
       │ logger.info/warn({event, email, ip, ...})
       ▼
 Winston Logger
  ├── logs/app.log        (JSON — tous niveaux)
  ├── logs/security.log   (JSON — niveau info+)
  └── logs/security.cef   (CEF — format ArcSight)
       │
       │ localfile (lecture fichier)
       ▼
  Agent Wazuh (macOS /Library/Ossec)
  └── ossec.conf
      ├── localfile: security.log (json)
      ├── localfile: system logs
      └── syscheck: FIM (server.js, .env, auth.db)
       │
       │ TCP 1514 (chiffré)
       ▼
  Wazuh Manager (Docker)
  ├── local_decoder.xml → extrait email, ip, attempts
  └── local_rules.xml   → applique les règles
       │
       ▼
  Alertes JSON → /var/ossec/logs/alerts/alerts.json
```

### Règles de détection SIEM

| ID | Niveau | Événement déclencheur | Seuil |
|----|--------|-----------------------|-------|
| 100001 | 3 — Info | `LOGIN_SUCCESS` | 1 occurrence |
| 100002 | 5 — Warning | `LOGIN_FAILURE` | 1 occurrence |
| 100003 | 8 — Alerte | `ACCOUNT_LOCKED` | 1 occurrence |
| 100004 | 6 — Medium | `MFA_FAILED` | 1 occurrence |
| 100005 | 7 — High | `WEBAUTHN_FAILED` | 1 occurrence |
| 100010 | **10 — Critique** | **Brute force** | **5 échecs / 2 min / même IP** |

### Format des événements

**JSON (Wazuh / ELK) :**
```json
{
  "timestamp": "2025-03-15T10:42:00.000Z",
  "level": "warn",
  "event": "ACCOUNT_LOCKED",
  "email": "cible@example.com",
  "ip": "192.168.1.42",
  "attempts": 3,
  "service": "portfolio-auth"
}
```

**CEF (ArcSight / Splunk) :**
```
CEF:0|PortfolioAuth|AuthService|1.0|ACCOUNT_LOCKED|Compte bloque apres 3 tentatives|8|src=192.168.1.42 suser=cible@example.com cnt=3 rt=1710499320000
```

### File Integrity Monitoring (FIM)

Wazuh surveille les modifications de fichiers critiques :

| Fichier surveillé | Risque si modifié |
|-------------------|-------------------|
| `server.js` | Injection de backdoor |
| `.env` | Vol de secrets (SESSION_SECRET, clés GitHub) |
| `auth.db` | Manipulation directe des comptes |
| `wazuh/local_rules.xml` | Désactivation des alertes |

---

## 6. Modèle de menaces — STRIDE

### Périmètre d'analyse

Les composants analysés sont : formulaire de login, API `/api/auth/*`, base SQLite, sessions, logs, agent Wazuh.

### Matrice STRIDE complète

#### S — Spoofing (Usurpation d'identité)

| Menace | Composant | Contre-mesure | Statut |
|--------|-----------|---------------|--------|
| Réutilisation de session volée | Cookie de session | `httpOnly: true` — inaccessible via JS | Mitigé |
| Phishing du code TOTP | Facteur 2 | WebAuthn lié au domaine bloque le phishing | Mitigé |
| Usurpation via GitHub | OAuth callback | Passport vérifie le `github_id` en base | Mitigé |
| Réponse WebAuthn rejouée | Facteur 3 | Compteur anti-replay incrémenté à chaque auth | Mitigé |

#### T — Tampering (Altération)

| Menace | Composant | Contre-mesure | Statut |
|--------|-----------|---------------|--------|
| Modification de `auth.db` | SQLite | FIM Wazuh — alerte si fichier modifié | Mitigé |
| Altération de `server.js` | Fichier source | FIM Wazuh — alerte immédiate | Mitigé |
| Modification du cookie session | Cookie | Signé avec `SESSION_SECRET` (HMAC) | Mitigé |
| Injection SQL | Routes API | Requêtes paramétrées — pas de concaténation | Mitigé |

#### R — Repudiation (Répudiation)

| Menace | Composant | Contre-mesure | Statut |
|--------|-----------|---------------|--------|
| Nier une tentative de connexion | Logs | `LOGIN_FAILURE` loggé avec IP, email, horodatage | Mitigé |
| Nier un accès réussi | Logs | `LOGIN_SUCCESS` avec méthode d'auth loggée | Mitigé |
| Effacement des logs | Logs | Agent Wazuh lit et relaie avant suppression possible | Partiel |

#### I — Information Disclosure (Divulgation)

| Menace | Composant | Contre-mesure | Statut |
|--------|-----------|---------------|--------|
| Énumération des emails | `POST /login` | Message d'erreur générique : "Identifiants invalides" | Mitigé |
| Vol du hash bcrypt | SQLite | Bcrypt cost 12 — brute force hors-ligne impraticable | Mitigé |
| Interception du TOTP sur réseau | TOTP | HTTPS obligatoire en prod — `cookie.secure = true` | Partiel (dev) |
| Exposition de `.env` | Fichiers | `.gitignore` — jamais versionné | Mitigé |
| XSS — vol du cookie session | Cookie | `httpOnly: true` — inaccessible au JS | Mitigé |
| Divulgation dans les logs | Logs | Pas de mot de passe loggé — uniquement email + IP | Mitigé |

#### D — Denial of Service (Déni de service)

| Menace | Composant | Contre-mesure | Statut |
|--------|-----------|---------------|--------|
| Brute force sur `/login` | Rate limiter | 100 req / 15 min par IP (express-rate-limit) | Mitigé |
| Flood de comptes (account stuffing) | Rate limiter | Même rate limit + lockout applicatif | Mitigé |
| Épuisement des sessions SQLite | SQLite | Sessions avec TTL 12h — nettoyage automatique | Mitigé |
| DoS application (pas de limite body) | Express | `express.json()` limite à 100kb par défaut | Mitigé |

#### E — Elevation of Privilege (Élévation de privilèges)

| Menace | Composant | Contre-mesure | Statut |
|--------|-----------|---------------|--------|
| Accès à `/` sans authentification | Middleware | `requireAuthForPages` — redirect `/login` | Mitigé |
| Appel API sans session | Middleware | `isAuthenticated` — 401 si `authUserId` absent | Mitigé |
| Contournement TOTP | Setup | `setup_complete=0` bloque tout accès avant 3FA complet | Mitigé |
| Élévation via IDOR | Routes API | Toutes les opérations sont scopées à `req.session.authUserId` | Mitigé |

### Surface d'attaque résiduelle

| Risque résiduel | Niveau | Recommandation production |
|-----------------|--------|--------------------------|
| HTTPS non activé en dev | Moyen | `cookie.secure = true` + certificat TLS |
| SQLite sans chiffrement | Faible | Chiffrement au repos (SQLCipher) |
| Pas de 2FA sur compte GitHub | Faible | Forcer 3FA également pour OAuth |
| Rotation des secrets TOTP | Faible | Permettre la révocation et re-configuration |

---

## 7. Décisions architecturales

### Pourquoi SQLite plutôt que PostgreSQL ?

SQLite a été choisi pour sa **simplicité de déploiement** (un seul fichier, zéro serveur) et sa pertinence dans un contexte de démonstration BTS. En production, une migration vers PostgreSQL ou MySQL serait recommandée pour la concurrence et les sauvegardes.

### Pourquoi bcrypt cost 12 ?

Le cost factor 12 produit un hash en environ 300 ms sur un hardware moderne. Cela rend une attaque brute-force hors-ligne (sur hash volé) **impraticable** : 10 milliards de tentatives par seconde × 300 ms = moins de 1 % des mots de passe de 10 caractères en un an.

### Pourquoi WebAuthn plutôt que SMS OTP ?

WebAuthn (FIDO2) est **résistant au phishing** : le challenge est cryptographiquement lié au domaine. Un SMS OTP peut être intercepté (SIM swapping, SS7). La clé privée ne quitte jamais l'appareil — le serveur ne stocke que la clé publique.

### Pourquoi Winston + Wazuh plutôt qu'un SIEM cloud ?

Winston produit des logs JSON normalisés et CEF directement consommables par tout SIEM. Wazuh est open-source, auto-hébergeable, et déployable via Docker en moins de 5 minutes. Cette stack est plus représentative d'un environnement professionnel réel qu'une solution SaaS.

### Pourquoi deux formats de logs (JSON + CEF) ?

- **JSON** : nativement lisible par Wazuh, ELK Stack, Grafana Loki
- **CEF** : standard industrie compatible ArcSight, QRadar, Splunk — démontre la maîtrise des standards SIEM

---

*Document généré dans le cadre du BTS SIO SLAM — Épreuve E4*
