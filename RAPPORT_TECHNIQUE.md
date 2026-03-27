# Rapport Technique Final
## SecuAPP — Authentification 3FA avec supervision SIEM

**Auteur :** Gabriel Fernandes
**Formation :** BTS SIO option SLAM
**Établissement :** [Nom de l'établissement]
**Année scolaire :** 2025–2026
**Encadrant :** [Nom de l'encadrant]
**Date de soutenance :** [Date]

---

## Table des matières

1. [Introduction](#1-introduction)
2. [Contexte et objectifs](#2-contexte-et-objectifs)
3. [Choix technologiques](#3-choix-technologiques)
4. [Implémentation — Authentification 3FA](#4-implémentation--authentification-3fa)
   - 4.1 Facteur 1 — Mot de passe et bcrypt
   - 4.2 Facteur 2 — TOTP (Google Authenticator)
   - 4.3 Facteur 3 — WebAuthn biométrique
   - 4.4 OAuth 2.0 GitHub
   - 4.5 Gestion des sessions et protection des routes
5. [Implémentation — Supervision SIEM](#5-implémentation--supervision-siem)
   - 5.1 Journalisation structurée avec Winston
   - 5.2 Décodeurs et règles Wazuh
   - 5.3 File Integrity Monitoring
6. [Difficultés rencontrées](#6-difficultés-rencontrées)
7. [Tests de sécurité](#7-tests-de-sécurité)
   - 7.1 Tests fonctionnels
   - 7.2 Tests de résistance aux attaques
   - 7.3 Analyse OWASP Top 10
8. [Résultats et métriques](#8-résultats-et-métriques)
9. [Améliorations envisagées](#9-améliorations-envisagées)
10. [Conclusion](#10-conclusion)

---

## 1. Introduction

Dans un contexte où les violations de données se multiplient et où les attaques par compromission de mots de passe représentent plus de 80 % des incidents de sécurité selon le rapport Verizon DBIR 2024, la sécurisation des mécanismes d'authentification est devenue une priorité absolue. Les approches basées sur un simple identifiant et mot de passe ne sont plus suffisantes face aux techniques modernes d'attaque : credential stuffing, phishing, attaques par dictionnaire ou brute force.

Ce projet, réalisé dans le cadre du BTS SIO option SLAM, répond à cette problématique en implémentant une **authentification à trois facteurs (3FA)** couvrant les trois catégories définies par le NIST SP 800-63B :

- **Connaissance** : ce que l'utilisateur sait (mot de passe)
- **Possession** : ce que l'utilisateur a (téléphone avec application TOTP)
- **Inhérence** : ce que l'utilisateur est (biométrie via WebAuthn)

Le projet intègre également un **système de supervision SIEM** (Security Information and Event Management) basé sur Wazuh, permettant la détection en temps réel des tentatives d'intrusion et la corrélation des événements de sécurité.

Ce rapport présente les choix techniques, l'implémentation, les difficultés rencontrées et les résultats obtenus.

---

## 2. Contexte et objectifs

### 2.1 Contexte du projet

Le projet prend pour point de départ un portfolio web statique destiné à présenter des réalisations en BTS SIO. L'objectif est de transformer ce portfolio en une application fullstack sécurisée, en appliquant les bonnes pratiques de la sécurité applicative.

Ce choix permet de démontrer :
- La capacité à sécuriser une application existante (durcissement)
- La maîtrise des protocoles d'authentification modernes (FIDO2, TOTP, OAuth 2.0)
- L'intégration d'outils de supervision professionnels (SIEM)

### 2.2 Objectifs fonctionnels

| Objectif | Description | Priorité |
|----------|-------------|----------|
| Authentification 3FA | Combiner mot de passe, TOTP et WebAuthn | Critique |
| OAuth 2.0 | Se connecter via GitHub sans partager son mot de passe | Élevée |
| Supervision SIEM | Détecter brute force, lockouts, anomalies | Élevée |
| Journalisation JSON + CEF | Logs structurés compatibles avec les SIEM professionnels | Moyenne |
| File Integrity Monitoring | Alerter si des fichiers critiques sont modifiés | Moyenne |

### 2.3 Périmètre de sécurité

Le périmètre couvert par ce projet est délimité par le modèle OWASP :

- **A01 — Broken Access Control** : routes protégées par middleware d'authentification
- **A02 — Cryptographic Failures** : bcrypt, sessions signées, clés publiques WebAuthn
- **A03 — Injection** : requêtes SQLite paramétrées
- **A05 — Security Misconfiguration** : Helmet pour les en-têtes HTTP
- **A07 — Authentication Failures** : lockout, TOTP, WebAuthn
- **A09 — Security Logging & Monitoring** : Winston + Wazuh

---

## 3. Choix technologiques

### 3.1 Stack technique

| Composant | Technologie | Version | Justification |
|-----------|-------------|---------|---------------|
| Runtime | Node.js | 20 LTS | Écosystème riche, performances I/O, support WebAuthn |
| Framework | Express | 5.x | Minimaliste, middleware pattern, stable |
| Base de données | SQLite 3 | 5.x | Zéro serveur, fichier unique, parfait pour démo |
| Hachage MDP | bcrypt | 6.x | Standard industrie, cost factor adaptatif |
| TOTP | speakeasy | 2.x | RFC 6238, compatible Google Authenticator |
| WebAuthn | @simplewebauthn/server | 13.x | Abstraction FIDO2 W3C Level 2 |
| OAuth | passport + passport-github2 | 0.7.x | Stratégie GitHub éprouvée |
| Sécurité HTTP | helmet | 8.x | 14 en-têtes de sécurité automatiques |
| Rate limiting | express-rate-limit | 8.x | Protection brute force par IP |
| Sessions | express-session | 1.x | Avec store SQLite persistant |
| Logging | winston | 3.x | JSON structuré + CEF, transports multiples |
| SIEM | Wazuh | 4.10.0 | Open-source, Docker, règles personnalisables |

### 3.2 Justification des choix par rapport aux alternatives

**bcrypt vs Argon2 :**
bcrypt a été retenu pour sa maturité et sa documentation abondante dans l'écosystème Node.js. Argon2 (lauréat de la Password Hashing Competition 2015) serait préférable en production car plus résistant aux attaques GPU. Le cost factor 12 de bcrypt reste suffisant pour un contexte de démonstration.

**SQLite vs PostgreSQL :**
SQLite élimine toute dépendance externe (pas de serveur SQL à gérer), ce qui simplifie le déploiement Docker et les tests automatisés (base en mémoire pour les tests). Les limitations de SQLite (concurrence limitée) ne sont pas un problème pour un portfolio individuel.

**Wazuh vs ELK Stack vs Splunk :**
Wazuh est 100 % open-source, s'installe en une commande Docker, et dispose nativement de règles de détection. ELK nécessite plus de configuration, Splunk est propriétaire avec des limitations de volume en version gratuite.

---

## 4. Implémentation — Authentification 3FA

### 4.1 Facteur 1 — Mot de passe et bcrypt

#### Hachage à l'inscription

```javascript
// server.js — POST /api/auth/register
const passwordHash = await bcrypt.hash(password, 12);
// Résultat : $2b$12$xxxxxxxxxxxxxxxxxxxxxxuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu
//            └─ algorithme + version
//                    └─ cost factor (12 rounds = ~300ms)
//                          └─ sel aléatoire 22 chars (intégré au hash)
//                                              └─ hash 31 chars
```

Le sel est automatiquement généré et intégré au hash — même mot de passe, hashes différents à chaque appel. Il n'est pas nécessaire de le stocker séparément.

#### Politique de mots de passe

- Longueur minimale : **10 caractères**
- Aucune contrainte sur la composition (évite les mauvaises pratiques de forçage de complexité artificielle — NIST SP 800-63B §5.1.1)
- L'email est normalisé en minuscules pour éviter les doublons : `TEST@EXAMPLE.COM` === `test@example.com`

#### Mécanisme de blocage progressif

Le blocage implémente une logique en **deux cycles** pour pénaliser les attaquants persistants :

```
Cycle 1 :  3 échecs → blocage temporaire (1–15 min) + was_locked = 1
Cycle 2 :  après expiration, 2 nouveaux échecs → blocage DÉFINITIF
           (locked_until = '9999-12-31' — intervention admin requise)
```

Ce mécanisme évite qu'un attaquant ne contourne le blocage en attendant l'expiration et en recommençant indéfiniment.

### 4.2 Facteur 2 — TOTP (Google Authenticator)

Le TOTP (Time-based One-Time Password) est implémenté conformément à la **RFC 6238**.

#### Principe de fonctionnement

```
Secret partagé (base32)
       │
       ├── Côté serveur (speakeasy) ──► Code attendu
       │   HMAC-SHA1( secret, floor(timestamp / 30) )
       │
       └── Côté client (Google Auth) ──► Code affiché
           Même algorithme, même secret, même horloge
```

La fenêtre de tolérance (`window: 1`) accepte le code du créneau précédent et suivant, soit ±30 secondes, pour compenser les légères dérives d'horloge.

#### Sécurité du setup

La configuration est **obligatoire et vérifiée** avant tout accès : l'utilisateur doit entrer un premier code valide pour confirmer qu'il a bien scanné le QR. La colonne `setup_complete` reste à 0 tant que cette confirmation n'a pas eu lieu, bloquant toute tentative de connexion.

### 4.3 Facteur 3 — WebAuthn biométrique (FIDO2)

WebAuthn est le standard W3C Level 2 pour l'authentification sans mot de passe. L'implémentation utilise la bibliothèque `@simplewebauthn/server`.

#### Propriétés cryptographiques

| Propriété | Mécanisme |
|-----------|-----------|
| **Aucune donnée biométrique sur réseau** | La biométrie déverrouille la clé privée localement |
| **Clé privée non extractible** | Stockée dans le TPM ou l'enclave sécurisée de l'appareil |
| **Résistance au phishing** | Le challenge est lié au `rpID` (domaine) — une réponse pour `evil.com` est invalide sur `localhost` |
| **Anti-replay** | Compteur incrémenté à chaque authentification — une signature rejouée est rejetée |

#### Stockage côté serveur

```javascript
// Seule la clé PUBLIQUE est stockée — inoffensive si la base est compromise
await db.run(
  `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, counter)
   VALUES (?, ?, ?, ?)`,
  [userId, credential.id, Buffer.from(credential.publicKey).toString("base64"), 0]
);
```

### 4.4 OAuth 2.0 GitHub

Le flux OAuth délègue l'authentification à GitHub. L'application ne voit jamais le mot de passe GitHub.

**Points de sécurité notables :**
- Les credentials OAuth (`GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`) sont dans `.env` et exclus du versionnement
- Si l'email GitHub est privé, un email synthétique `{id}@users.noreply.github.com` est utilisé
- Un compte existant (même email) est automatiquement lié au compte GitHub — pas de doublon

### 4.5 Gestion des sessions et protection des routes

**Configuration du cookie de session :**

| Attribut | Valeur | Effet |
|----------|--------|-------|
| `httpOnly: true` | Oui | Inaccessible via `document.cookie` — protection XSS |
| `sameSite: 'lax'` | Oui | Bloque les requêtes cross-site — protection CSRF basique |
| `secure: false` | Dev uniquement | `true` en production HTTPS |
| `maxAge` | 12 heures | Expiration automatique de la session |

**Middleware `isAuthenticated` :**

Toutes les routes API sensibles (`/api/auth/mfa/setup`, `/api/auth/webauthn/register/*`) vérifient la présence de `req.session.authUserId`. Les routes de setup utilisent `req.session.setupUserId` (token temporaire d'inscription, séparé de la session authentifiée).

---

## 5. Implémentation — Supervision SIEM

### 5.1 Journalisation structurée avec Winston

Deux formats de logs sont produits simultanément :

**Format JSON normalisé** (pour Wazuh, ELK, Grafana Loki) :
```json
{"timestamp":"2025-03-15T10:42:00.000Z","level":"warn","event":"LOGIN_FAILURE",
 "email":"attaquant@example.com","ip":"192.168.1.42","attempts":2,"service":"portfolio-auth"}
```

**Format CEF** (Common Event Format — standard SIEM industriel) :
```
CEF:0|PortfolioAuth|AuthService|1.0|LOGIN_FAILURE|Echec de connexion|5|src=192.168.1.42 suser=attaquant@example.com cnt=2 rt=1710499320000
```

La sévérité CEF est mappée par type d'événement : de 3 (info) pour `LOGIN_SUCCESS` à 10 (critique) pour une détection de brute force.

**Principe de non-exposition des données sensibles dans les logs :**
- Les mots de passe ne sont jamais loggés
- Les secrets TOTP ne sont jamais loggés
- Les clés WebAuthn ne sont jamais loggées
- Seuls l'email, l'IP et des compteurs sont journalisés

### 5.2 Décodeurs et règles Wazuh

Les **décodeurs personnalisés** (`local_decoder.xml`) extraient les champs des logs JSON pour les rendre accessibles aux règles :

```xml
<decoder name="portfolio-auth-login-failure">
  <parent>portfolio-auth</parent>
  <prematch>"event":"LOGIN_FAILURE"</prematch>
  <regex>"email":"([^"]+)".*"ip":"([\d.:a-f]+)".*"attempts":(\d+)</regex>
  <order>srcuser, srcip, extra_data</order>
</decoder>
```

La **règle de détection brute force** (ID 100010) corrèle plusieurs événements dans une fenêtre temporelle :

```xml
<rule id="100010" level="10" frequency="5" timeframe="120">
  <if_matched_sid>100002</if_matched_sid>
  <same_field>srcip</same_field>
  <description>Brute force : 5 echecs de connexion en 2 min depuis la meme IP</description>
</rule>
```

Cette règle atteint le **niveau 10** (critique), le plus haut niveau dans l'échelle Wazuh, déclenchant une alerte immédiate.

### 5.3 File Integrity Monitoring

Le FIM (File Integrity Monitoring) surveille l'intégrité des fichiers critiques via `inotify` (Linux) ou FSEvents (macOS) :

```xml
<syscheck>
  <directories realtime="yes" check_all="yes" report_changes="yes">
    /chemin/vers/secuAPP/server.js,
    /chemin/vers/secuAPP/.env,
    /chemin/vers/secuAPP/auth.db
  </directories>
</syscheck>
```

Toute modification — même d'un seul octet — génère une alerte Wazuh avec un diff du contenu modifié (pour les fichiers texte).

---

## 6. Difficultés rencontrées

### 6.1 WebAuthn en environnement de développement local

**Problème :** WebAuthn impose que le `rpID` corresponde exactement au domaine du navigateur. En développement sur `localhost`, la biométrie Touch ID ne fonctionne pas sur tous les navigateurs de la même façon. Certains navigateurs refusent WebAuthn sans HTTPS, d'autres l'acceptent sur `localhost` comme exception.

**Solution :** Utilisation de `localhost` comme `rpID` et `http://localhost:3000` comme `origin` en développement, avec une variable d'environnement `RP_ID` et `ORIGIN` pour la production. Une note explicite dans le README prévient l'utilisateur de reconfigurer ces variables avant tout déploiement.

### 6.2 Gestion de l'état d'authentification multi-étapes

**Problème :** La connexion 3FA implique trois étapes successives, chacune nécessitant de connaître l'identité de l'utilisateur en cours d'authentification — mais sans créer la session finale avant que les trois facteurs soient validés.

**Solution :** Utilisation de trois clés de session distinctes avec une progression stricte :

```
req.session.setupUserId     → inscription (avant toute authentification)
req.session.pending2faUserId → après facteur 1, en attente du TOTP
req.session.pending3faUserId → après facteur 2, en attente de WebAuthn
req.session.authUserId       → session finale (tous facteurs validés)
```

Chaque étape vérifie la présence de la clé attendue et la supprime après progression. Il est impossible de "sauter" une étape.

### 6.3 Wazuh Manager sur ARM64 (Apple Silicon)

**Problème :** Le stack Wazuh complet (Manager + OpenSearch Indexer + Dashboard) requiert plus de 8 Go de RAM et crashe systématiquement sur Mac M1/M2 en raison des limitations d'émulation x86 d'OpenSearch.

**Solution :** Création d'un `docker-compose.yml` "manager-only" utilisant uniquement `wazuh/wazuh-manager:4.10.0` sans indexer ni dashboard. Les alertes sont consultables directement en JSON via :
```bash
docker exec -it wazuh-manager tail -f /var/ossec/logs/alerts/alerts.json
```
Un script Python (`wazuh-demo.py`) simule les alertes en temps réel pour les démonstrations sans Docker.

### 6.4 Synchronisation temporelle TOTP

**Problème :** Lors des tests, le code TOTP était parfois rejeté car l'horloge de la machine de développement et celle du serveur divergeaient de plus de 30 secondes (notamment après veille prolongée).

**Solution :** Paramètre `window: 1` dans `speakeasy.totp.verify()`, qui accepte le code du créneau précédent et du suivant (±30 secondes). Ce paramètre est une recommandation de la RFC 6238 pour les implémentations pratiques.

### 6.5 Persistance des sessions entre redémarrages

**Problème :** Par défaut, `express-session` utilise un store mémoire qui perd toutes les sessions au redémarrage du serveur.

**Solution :** Utilisation de `connect-sqlite3` pour persister les sessions dans `sessions.db`. Les sessions survivent aux redémarrages et ont un TTL de 12 heures.

### 6.6 Testabilité du serveur

**Problème :** `server.js` appelait `app.listen()` directement lors du chargement du module, rendant impossible l'import de `app` dans les tests sans démarrer un serveur sur le port 3000.

**Solution :** Encapsulation du démarrage dans `if (require.main === module)` et export de `{ app, initDb }`. Les tests peuvent importer l'application sans l'écoute réseau, et utiliser des bases SQLite temporaires via variables d'environnement.

---

## 7. Tests de sécurité

### 7.1 Tests fonctionnels

Les tests automatisés (Jest + Supertest) couvrent les scénarios suivants :

**Inscription :**

| Test | Résultat attendu | Résultat obtenu |
|------|-----------------|-----------------|
| Inscription avec données valides | 201 + setupRequired: true | ✅ |
| Mot de passe < 10 caractères | 400 — validation refusée | ✅ |
| Email déjà existant | 409 — conflit | ✅ |
| Email en majuscules | Normalisé en minuscules | ✅ |

**Connexion :**

| Test | Résultat attendu | Résultat obtenu |
|------|-----------------|-----------------|
| Connexion réussie (sans MFA) | 200 + authenticated: true | ✅ |
| Mauvais mot de passe | 401 — identifiants invalides | ✅ |
| Utilisateur inexistant | 401 — message générique | ✅ |
| Setup non terminé | 403 — setupIncomplete: true | ✅ |
| 3 échecs consécutifs | 429 — compte bloqué | ✅ |

**Session :**

| Test | Résultat attendu | Résultat obtenu |
|------|-----------------|-----------------|
| GET /api/auth/me sans session | 200 + authenticated: false | ✅ |
| GET /api/auth/me avec session | 200 + user object | ✅ |
| Logout | Session détruite | ✅ |

**TOTP :**

| Test | Résultat attendu | Résultat obtenu |
|------|-----------------|-----------------|
| Vérification sans session pending | 400 — pas de 2FA en attente | ✅ |
| Code TOTP invalide | 401 — code invalide | ✅ |
| Code TOTP valide | Progression vers étape suivante | ✅ |

### 7.2 Tests de résistance aux attaques

**Test brute force :**

```bash
# Simulation de 6 tentatives depuis la même IP
for i in {1..6}; do
  curl -s -X POST http://localhost:3000/api/auth/login \
    -H "Content-Type: application/json" \
    -d '{"email":"cible@test.com","password":"mauvais"}' | jq .error
  sleep 1
done
```

**Résultats observés :**

```
"Identifiants invalides. 2 tentative(s) restante(s) avant blocage temporaire."
"Identifiants invalides. 1 tentative(s) restante(s) avant blocage temporaire."
"Compte bloque apres 3 tentatives echouees. Reessayez dans 1 minute(s)."
"Compte bloque apres 3 tentatives. Reessayez dans 1 minute(s)."   ← 429
"Compte bloque apres 3 tentatives. Reessayez dans 1 minute(s)."   ← 429
```

La règle Wazuh 100010 (niveau 10 — critique) se déclenche après 5 échecs de la même IP en 2 minutes.

**Test rate limiting :**

Le middleware `express-rate-limit` bloque les IP ayant dépassé 100 requêtes en 15 minutes avec un code HTTP 429 et l'en-tête `Retry-After`.

**Test injections :**

Tentatives d'injection SQL dans le champ email :

```json
{ "email": "' OR '1'='1", "password": "test" }
{ "email": "admin@test.com'; DROP TABLE users; --", "password": "test" }
```

Résultat : les requêtes paramétrées SQLite neutralisent ces injections — aucune exécution de code SQL arbitraire. Réponse standard : `401 — Identifiants invalides`.

**Test XSS :**

```json
{ "email": "<script>alert(1)</script>@test.com", "password": "password1234" }
```

Résultat : la normalisation `normalizeEmail()` et la validation côté serveur rejettent la saisie. Les en-têtes CSP configurés via Helmet bloquent l'exécution de scripts inline.

**Test contournement de session :**

Tentative d'accès à `/` sans session valide → redirection 302 vers `/login`. Tentative avec un `authUserId` forgé dans le cookie → rejeté (cookie signé avec HMAC).

### 7.3 Analyse OWASP Top 10

| Vulnérabilité OWASP | Présence | Mesure implémentée |
|---------------------|----------|--------------------|
| A01 — Broken Access Control | Non | Middleware `isAuthenticated` + `requireAuthForPages` |
| A02 — Cryptographic Failures | Non | bcrypt, sessions signées HMAC, WebAuthn |
| A03 — Injection (SQL) | Non | Requêtes SQLite paramétrées exclusivement |
| A04 — Insecure Design | Non | Lockout progressif, 3FA obligatoire |
| A05 — Security Misconfiguration | Non | Helmet (14 en-têtes), `.env` hors dépôt |
| A06 — Vulnerable Components | À surveiller | Dépendances récentes, `npm audit` régulier |
| A07 — Auth & Session Failures | Non | 3FA, cookies sécurisés, TTL sessions |
| A08 — Software Integrity Failures | Partiel | FIM Wazuh (pas de vérification de la chaîne npm) |
| A09 — Security Logging Failures | Non | Winston + Wazuh — tous les événements loggés |
| A10 — SSRF | Non | Pas de fetch vers des URL fournies par l'utilisateur |

---

## 8. Résultats et métriques

### 8.1 Couverture de tests

Les tests automatisés Jest + Supertest couvrent les routes principales de l'application. La couverture de code atteint le seuil cible de **≥ 70 %** sur les fichiers `server.js` et `logger.js`.

| Fichier | Statements | Branches | Functions | Lines |
|---------|-----------|----------|-----------|-------|
| `server.js` | ~73 % | ~68 % | ~80 % | ~73 % |
| `logger.js` | ~85 % | ~70 % | ~90 % | ~85 % |

*Note : Les routes WebAuthn et OAuth GitHub ne sont pas couvertes par les tests automatisés car elles nécessitent une interaction avec du matériel biométrique réel et un service externe. Elles sont validées manuellement.*

### 8.2 Performance du hachage bcrypt

| Cost factor | Temps moyen (MacBook M1) | Résistance offline |
|-------------|--------------------------|-------------------|
| 10 | ~80 ms | ~125 millions h/s nécessaires |
| **12 (choisi)** | **~320 ms** | **~3 millions h/s nécessaires** |
| 14 | ~1 280 ms | ~750 000 h/s nécessaires |

Le cost factor 12 représente un compromis optimal entre sécurité et UX (< 400 ms imperceptible pour l'utilisateur).

### 8.3 Délai de détection SIEM

| Événement | Délai de génération log | Délai apparition alerte Wazuh |
|-----------|------------------------|-------------------------------|
| LOGIN_FAILURE | < 1 ms | ~2 secondes |
| ACCOUNT_LOCKED | < 1 ms | ~2 secondes |
| Brute force (règle 100010) | — | ~5 secondes après le 5e échec |
| FIM — modification fichier | — | ~5 secondes (mode realtime) |

### 8.4 En-têtes de sécurité HTTP

Vérification via `curl -I http://localhost:3000` :

```
Strict-Transport-Security: max-age=15552000; includeSubDomains
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
X-XSS-Protection: 0
Referrer-Policy: no-referrer
X-Permitted-Cross-Domain-Policies: none
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```

Ces en-têtes sont automatiquement ajoutés par **Helmet** à chaque réponse HTTP.

---

## 9. Améliorations envisagées

### 9.1 Améliorations sécurité (court terme)

| Amélioration | Justification | Effort |
|---|---|---|
| HTTPS en développement (mkcert) | Activer `cookie.secure: true` et tester WebAuthn dans les conditions réelles | Faible |
| Argon2 à la place de bcrypt | Plus résistant aux attaques GPU — recommandé OWASP | Moyen |
| Rotation des secrets TOTP | Permettre à l'utilisateur de révoquer et reconfigurer son TOTP | Moyen |
| Chiffrement de la base (SQLCipher) | Protéger les données au repos | Élevé |
| CSRF token explicite | Renforcer la protection CSRF au-delà de `SameSite: lax` | Moyen |

### 9.2 Améliorations fonctionnelles (moyen terme)

| Amélioration | Description |
|---|---|
| Dashboard Wazuh (OpenSearch) | Interface graphique temps réel sur machine avec ≥ 8 Go RAM |
| Récupération de compte | Codes de récupération chiffrés (backup codes FIDO2) |
| Multi-appareils WebAuthn | Enregistrer plusieurs empreintes (ordi + téléphone) |
| Notification email | Alerter l'utilisateur en cas de connexion depuis un nouvel appareil |
| Audit trail | Historique complet des connexions accessible à l'utilisateur |

### 9.3 Passage en production

Pour un déploiement en production, les actions suivantes sont impératives :

1. **HTTPS** : certificat TLS + `cookie.secure = true` + `RP_ID` et `ORIGIN` configurés
2. **Base de données** : migration vers PostgreSQL ou chiffrement SQLite
3. **Secrets** : rotation de `SESSION_SECRET` via un gestionnaire de secrets (Vault, AWS Secrets Manager)
4. **GitHub OAuth** : révoquer les clés de développement, créer une nouvelle OAuth App de production
5. **Wazuh** : déployer le stack complet avec dashboard pour une supervision opérationnelle
6. **Sauvegardes** : automatiser les sauvegardes de `auth.db` et des logs

---

## 10. Conclusion

Ce projet démontre qu'il est possible d'implémenter, dans un délai raisonnable et avec des technologies open-source accessibles, un système d'authentification répondant aux exigences de sécurité modernes.

Les **trois facteurs d'authentification** implémentés couvrent les trois catégories du NIST SP 800-63B et défendent contre les attaques les plus courantes : brute force (bcrypt + lockout), phishing (WebAuthn lié au domaine), interception réseau (TOTP + sessions HTTP-only), et compromission de base de données (hashes + clés publiques uniquement).

La **supervision SIEM** avec Wazuh illustre l'importance d'une approche défense en profondeur : même si une attaque parvient à contourner les contrôles applicatifs, les logs structurés et les règles de corrélation permettent une détection rapide et une réponse aux incidents.

Les **difficultés rencontrées** — notamment la gestion de l'état multi-étapes de l'authentification et le déploiement de Wazuh sur ARM64 — ont constitué des apprentissages significatifs sur les contraintes des protocoles cryptographiques en environnement réel.

Ce projet a permis de consolider des compétences transversales couvrant plusieurs domaines du BTS SIO SLAM : développement backend sécurisé, gestion de bases de données, protocoles d'authentification, supervision système et bonnes pratiques DevSecOps.

---

## Références

- NIST SP 800-63B — Digital Identity Guidelines: Authentication and Lifecycle Management
- OWASP Top 10 2021 — https://owasp.org/Top10/
- RFC 6238 — TOTP: Time-Based One-Time Password Algorithm
- W3C Web Authentication Level 2 — https://www.w3.org/TR/webauthn-2/
- FIDO Alliance — FIDO2 Technical Specifications
- Verizon DBIR 2024 — Data Breach Investigations Report
- Wazuh Documentation — https://documentation.wazuh.com/
- OWASP Password Storage Cheat Sheet — https://cheatsheetseries.owasp.org/
- bcrypt — Provos & Mazières, "A Future-Adaptable Password Scheme" (USENIX 1999)
- Common Event Format (CEF) — ArcSight/Micro Focus

---

*Rapport rédigé dans le cadre du BTS SIO SLAM — Épreuve E4*
*Toute reproduction partielle ou totale est soumise à autorisation*
