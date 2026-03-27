# Script de présentation — Sécurité des Applications Web
# 3FA + SIEM · BTS SIO · ~4 minutes

---

## SLIDE 01 — Titre (~15 secondes)

> "Bonjour. Je vais vous présenter mon projet de sécurité des applications web.
> L'objectif était d'implémenter une **authentification à 3 facteurs** sur un portfolio,
> complétée par un système **SIEM** pour surveiller les événements de sécurité en temps réel."

---

## SLIDE 02 — Architecture 3FA (~30 secondes)

> "Le principe de la 3FA repose sur 3 facteurs **indépendants**.
>
> Le premier : quelque chose que vous **connaissez** — le mot de passe.
> Le deuxième : quelque chose que vous **avez** — votre téléphone avec Google Authenticator.
> Le troisième : quelque chose que vous **êtes** — votre empreinte digitale via WebAuthn.
>
> L'important, c'est que si un facteur est compromis, les deux autres protègent toujours le compte.
> Et j'ai rendu cette configuration **obligatoire dès l'inscription** — impossible d'accéder
> à l'application sans avoir configuré les 3 facteurs."

---

## SLIDE 03 — bcrypt (~35 secondes)

> "Pour le mot de passe, j'utilise **bcrypt** avec un coût de 12.
>
> Ce coût signifie que chaque tentative de vérification prend environ 300 millisecondes.
> Ça peut paraître peu, mais face à un dictionnaire de millions de mots de passe,
> ça rend une attaque hors-ligne pratiquement **impossible à temps utile**.
>
> bcrypt intègre aussi un **sel automatique** — même si deux utilisateurs ont le même mot de passe,
> leurs hashs sont différents.
>
> J'ai aussi ajouté un **blocage de compte** : 3 échecs consécutifs et le compte est verrouillé
> 15 minutes automatiquement. C'est une protection contre les attaques en ligne."

*→ Montrer la section lockout dans server.js si demandé*

---

## SLIDE 04 — TOTP (~30 secondes)

> "Le deuxième facteur est le **TOTP** — Time-based One-Time Password, le standard de Google Authenticator.
>
> À l'inscription, l'utilisateur **doit** scanner un QR code avec son téléphone.
> Ce n'est pas optionnel — le compte n'est pas activé tant que ce n'est pas fait.
>
> À chaque connexion, il doit entrer le **code à 6 chiffres** affiché sur son téléphone.
> Ce code change toutes les 30 secondes et est calculé avec HMAC-SHA1 —
> l'intercepter ne sert à rien, il sera périmé avant d'être réutilisé."

---

## SLIDE 05 — WebAuthn (~35 secondes)

> "Le troisième facteur est **WebAuthn**, le standard FIDO2 des clés biométriques.
>
> Le fonctionnement est un challenge-response :
> le serveur envoie un défi aléatoire unique,
> le navigateur demande une vérification **Touch ID ou Face ID**,
> la **clé privée** stockée sur l'appareil signe ce défi,
> et le serveur vérifie la signature avec la **clé publique** qu'il avait enregistrée.
>
> Le point crucial : **aucune donnée biométrique ne circule sur le réseau**.
> La biométrie reste sur l'appareil. Le serveur ne stocke qu'une clé publique —
> inoffensive même si elle est volée."

---

## SLIDE 06 — Logs Winston (~20 secondes)

> "Pour la supervision, j'ai mis en place des **logs structurés** avec Winston.
>
> Chaque événement de sécurité génère une ligne JSON complète avec le timestamp,
> l'IP, l'email et la nature de l'événement.
>
> Ce format JSON est directement lisible par un agent Wazuh sans traitement préalable.
> Les événements couvrent connexions, échecs, blocages, TOTP invalide, WebAuthn raté."

*→ Montrer `tail -f logs/security.log` en terminal pour la démo live*

---

## SLIDE 07 — Wazuh SIEM (~35 secondes)

> "**Wazuh** est un SIEM open source. J'ai configuré 3 couches :
>
> **Collecte** — l'agent Wazuh lit directement mes fichiers de log.
> Il surveille aussi les fichiers sensibles : si `.env` ou la base de données
> sont modifiés, une alerte est générée — c'est le File Integrity Monitoring.
>
> **Décodage** — un fichier XML personnalisé extrait les champs de mes JSON :
> email, IP, nombre de tentatives.
>
> **Alertes** — des règles déclenchent des alertes selon la sévérité.
> La règle 100010 est la plus importante : si 5 échecs viennent de la **même IP
> en moins de 2 minutes**, alerte critique niveau 10 — détection automatique de brute force."

---

## SLIDE 08 — Bonnes pratiques (~20 secondes)

> "En parallèle de la 3FA, l'application applique plusieurs mesures de durcissement.
>
> **Helmet** sécurise les en-têtes HTTP — empêche clickjacking et injection de scripts.
> **Rate limiting** bloque une IP qui fait trop de requêtes.
> Les **sessions** utilisent des cookies HTTP-only invisibles au JavaScript.
> Et **OAuth GitHub** délègue l'authentification à GitHub — l'app ne touche pas aux mots de passe GitHub."

---

## SLIDE 09 — Conclusion (~15 secondes)

> "Pour résumer, j'ai construit un système d'authentification complet avec 3 facteurs indépendants,
> conforme aux standards FIDO2, TOTP RFC 6238 et aux recommandations OWASP.
>
> La supervision SIEM permet de détecter en temps réel les attaques brute force
> et les modifications de fichiers sensibles.
>
> C'est une architecture directement applicable en production."

---

## Durée totale estimée : ~3 min 40 sec

---

## Questions fréquentes — réponses préparées

**Q : Pourquoi SQLite et pas MySQL ?**
> "SQLite est suffisant pour un projet d'apprentissage — zéro configuration, fichier unique.
> En production on migrerait vers PostgreSQL avec un ORM type Sequelize."

**Q : Comment débloquer un compte verrouillé ?**
> "En production via un formulaire de récupération par email. Pour la démo :
> `UPDATE users SET failed_attempts=0, locked_until=NULL WHERE email='x@y.com';`"

**Q : Différence entre rate limiting et lockout ?**
> "Le rate limiting agit au niveau réseau — bloque l'IP quelle que soit la cible.
> Le lockout agit au niveau compte — bloque l'utilisateur quelle que soit l'IP.
> Les deux sont complémentaires."

**Q : C'est production-ready ?**
> "La base est solide. Pour la prod : HTTPS obligatoire, domaine réel pour WebAuthn,
> PostgreSQL, et monitoring Wazuh 24/7 avec alertes email."
