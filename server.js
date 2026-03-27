// ============================================================
// DEPENDANCES
// Chaque module a un role precis dans la securite :
//   - bcrypt      : hachage des mots de passe
//   - speakeasy   : generation et verification des codes TOTP (2FA)
//   - passport    : gestion du flux OAuth 2.0
//   - helmet      : en-tetes HTTP de securite
//   - rateLimit   : limite le nombre de tentatives de connexion
//   - logger      : logs JSON structurés → Wazuh SIEM
// ============================================================
require("dotenv").config();
const logger = require("./logger");

const express = require("express");
const path = require("path");
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcrypt");
const session = require("express-session");
const SQLiteStoreFactory = require("connect-sqlite3");
const speakeasy = require("speakeasy");
const passport = require("passport");
const GitHubStrategy = require("passport-github2").Strategy;
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

// ============================================================
// WEBAUTHN — Authentification biometrique (3e facteur)
// generateRegistrationOptions  : genere les options pour enregistrer une empreinte
// verifyRegistrationResponse   : valide la reponse du navigateur apres enregistrement
// generateAuthenticationOptions: genere le challenge pour la verification
// verifyAuthenticationResponse : valide la signature biometrique
// ============================================================
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require("@simplewebauthn/server");

// RP = Relying Party (ton application)
// RP_ID doit correspondre au domaine exact du navigateur.
// En production, remplace "localhost" par ton vrai domaine.
const RP_ID = process.env.RP_ID || "localhost";
const RP_NAME = "Portfolio Cyber Auth";
function getOrigin() {
  return process.env.ORIGIN || `http://localhost:${PORT}`;
}

const app = express();
const PORT = Number(process.env.PORT || 3000);

// Le secret de session signe les cookies cote serveur.
// En production il doit etre long et aleatoire (voir .env.example).
const SESSION_SECRET = process.env.SESSION_SECRET || "dev_only_change_me";

if (SESSION_SECRET === "dev_only_change_me") {
  console.warn("[SECURITY] SESSION_SECRET utilise une valeur par defaut. Configure .env en production.");
}

// ============================================================
// BASE DE DONNEES SQLITE
// Un seul fichier local auth.db — pas de serveur SQL externe.
// ============================================================
const DB_PATH = process.env.DB_PATH || path.join(__dirname, "auth.db");
const db = new sqlite3.Database(DB_PATH);
const SQLiteStore = SQLiteStoreFactory(session);

// Wrappers Promise pour eviter les callbacks imbriques
function run(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function onRun(err) {
      if (err) return reject(err);
      resolve(this);
    });
  });
}

function get(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) return reject(err);
      resolve(row);
    });
  });
}

// Retourne plusieurs lignes (utile pour lister les credentials WebAuthn d'un user)
function all(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) return reject(err);
      resolve(rows);
    });
  });
}

// Creation automatique de la table au demarrage.
// Une seule table couvre les 3 methodes d'auth :
//   - password_hash  : auth classique (bcrypt)
//   - github_id      : OAuth 2.0
//   - mfa_secret / mfa_enabled    : TOTP 2FA
//   - failed_attempts / locked_until : blocage apres echecs
//   - was_locked : true apres un premier blocage temporaire
//       → au 2ème cycle d'echecs (2 fails), blocage DÉFINITIF
async function initDb() {
  await run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT,
      github_id TEXT UNIQUE,
      display_name TEXT,
      mfa_secret TEXT,
      mfa_enabled INTEGER DEFAULT 0,
      failed_attempts INTEGER DEFAULT 0,
      locked_until TEXT,
      was_locked INTEGER DEFAULT 0,
      setup_complete INTEGER DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Migrations : ajout des colonnes si la table existait avant cette version
  await run("ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0").catch(() => {});
  await run("ALTER TABLE users ADD COLUMN locked_until TEXT").catch(() => {});
  await run("ALTER TABLE users ADD COLUMN was_locked INTEGER DEFAULT 0").catch(() => {});
  // setup_complete = 1 pour les utilisateurs existants (deja inscrits avant cette version)
  await run("ALTER TABLE users ADD COLUMN setup_complete INTEGER DEFAULT 1").catch(() => {});

  // Table pour stocker les credentials WebAuthn (empreinte, Face ID…)
  // Un utilisateur peut enregistrer plusieurs dispositifs.
  // public_key : cle publique en base64, utilisee pour verifier la signature biometrique
  // counter    : compteur anti-rejeu, incremente a chaque utilisation
  await run(`
    CREATE TABLE IF NOT EXISTS webauthn_credentials (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      credential_id TEXT UNIQUE NOT NULL,
      public_key TEXT NOT NULL,
      counter INTEGER DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )
  `);
}

// ============================================================
// UTILITAIRES
// ============================================================

// Normalise l'email pour eviter les doublons dus a la casse
function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

// Mot de passe minimum 10 caracteres
function isValidPassword(password) {
  return typeof password === "string" && password.length >= 10;
}

// Middleware de protection des routes API : verifie la session
function isAuthenticated(req, res, next) {
  if (req.session && req.session.authUserId) return next();
  return res.status(401).json({ error: "Non authentifie." });
}

// ============================================================
// MIDDLEWARES GLOBAUX
// ============================================================

// helmet ajoute automatiquement des en-tetes de securite HTTP
// (X-Frame-Options, X-Content-Type-Options, etc.)
app.use(helmet({
  contentSecurityPolicy: false
}));
app.use(express.json());

// Sessions stockees en SQLite (fichier sessions.db).
// Cookie HTTP-only : inaccessible au JavaScript cote navigateur.
// SameSite lax : protection basique contre le CSRF.
// maxAge 12h : la session expire apres 12 heures d'inactivite.
app.use(
  session({
    store: new SQLiteStore({ db: process.env.SESSIONS_DB_NAME || "sessions.db", dir: process.env.SESSIONS_DB_DIR || __dirname }),
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,   // non accessible via document.cookie
      sameSite: "lax",  // bloque les requetes cross-site
      secure: false,    // passer a true en production avec HTTPS
      maxAge: 1000 * 60 * 60 * 12
    }
  })
);

// Passport gere la serialisation de l'utilisateur dans la session OAuth
app.use(passport.initialize());
app.use(passport.session());

// Serialisation : on stocke uniquement l'id en session
passport.serializeUser((user, done) => done(null, user.id));

// Deserialisation : a chaque requete, on recharge l'utilisateur depuis la BDD
passport.deserializeUser(async (id, done) => {
  try {
    const user = await get(
      "SELECT id, email, display_name, mfa_enabled FROM users WHERE id = ?",
      [id]
    );
    done(null, user || false);
  } catch (error) {
    done(error);
  }
});

// ============================================================
// METHODE 3 : SSO OAUTH 2.0 GITHUB
// La strategie Passport gere le flux complet :
//   1. Redirection vers GitHub
//   2. GitHub rappelle notre callback avec un profil
//   3. On cree ou on retrouve l'utilisateur en BDD
// Le site ne voit jamais le mot de passe GitHub.
// ============================================================
if (process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET) {
  passport.use(
    new GitHubStrategy(
      {
        clientID: process.env.GITHUB_CLIENT_ID,
        clientSecret: process.env.GITHUB_CLIENT_SECRET,
        callbackURL:
          process.env.GITHUB_CALLBACK_URL ||
          `http://localhost:${PORT}/auth/github/callback`
      },
      async (accessToken, refreshToken, profile, done) => {
        try {
          // Recuperation de l'email fourni par GitHub (ou email fictif si prive)
          const emailFromProvider =
            profile.emails && profile.emails[0] && profile.emails[0].value
              ? profile.emails[0].value
              : `${profile.id}@users.noreply.github.com`;

          const email = normalizeEmail(emailFromProvider);
          const displayName = profile.displayName || profile.username || "GitHub User";

          // Recherche par github_id d'abord, puis par email (compte deja existant)
          let user = await get("SELECT * FROM users WHERE github_id = ?", [profile.id]);

          if (!user) {
            user = await get("SELECT * FROM users WHERE email = ?", [email]);
          }

          if (user) {
            // Mise a jour du github_id si le compte existait en auth classique
            await run(
              `UPDATE users
               SET github_id = COALESCE(github_id, ?),
                   display_name = COALESCE(display_name, ?)
               WHERE id = ?`,
              [profile.id, displayName, user.id]
            );
            const updated = await get("SELECT * FROM users WHERE id = ?", [user.id]);
            return done(null, updated);
          }

          // Nouvel utilisateur : creation sans mot de passe (OAuth uniquement)
          const inserted = await run(
            `INSERT INTO users (email, github_id, display_name)
             VALUES (?, ?, ?)`,
            [email, profile.id, displayName]
          );

          const newUser = await get("SELECT * FROM users WHERE id = ?", [inserted.lastID]);
          return done(null, newUser);
        } catch (error) {
          return done(error);
        }
      }
    )
  );
}

// ============================================================
// PROTECTION ANTI-BRUTE-FORCE
// Max 100 tentatives par 15 minutes sur toutes les routes /api/auth
// ============================================================
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: "Trop de requetes, reessayez plus tard." },
  standardHeaders: true,
  legacyHeaders: false
});

app.use("/api/auth", authLimiter);

// ============================================================
// METHODE 1 : AUTHENTIFICATION CLASSIQUE — EMAIL + MOT DE PASSE
// ============================================================

// POST /api/auth/register — Inscription
// Le mot de passe est hache avec bcrypt (12 rounds) avant stockage.
// Jamais de mot de passe en clair dans la base.
app.post("/api/auth/register", async (req, res) => {
  try {
    const email = normalizeEmail(req.body.email);
    const password = req.body.password;

    if (!email || !isValidPassword(password)) {
      return res.status(400).json({
        error: "Email invalide ou mot de passe trop court (10 caracteres minimum)."
      });
    }

    const existing = await get("SELECT id FROM users WHERE email = ?", [email]);
    if (existing) return res.status(409).json({ error: "Email deja utilise." });

    // bcrypt.hash(password, 12) : le 12 est le "cost factor"
    // Plus il est eleve, plus le hash est lent a calculer (protection brute-force)
    const passwordHash = await bcrypt.hash(password, 12);

    const inserted = await run(
      // setup_complete = 0 : l'utilisateur doit configurer TOTP + empreinte avant de pouvoir se connecter
      "INSERT INTO users (email, password_hash, display_name, setup_complete) VALUES (?, ?, ?, 0)",
      [email, passwordHash, email.split("@")[0]]
    );

    // Session de configuration : pas encore authentifie, juste en cours d'inscription
    req.session.setupUserId = inserted.lastID;

    logger.info({ event: "REGISTER", email, ip: req.ip, userId: inserted.lastID });

    return res.status(201).json({
      setupRequired: true,
      message: "Compte cree. Configure maintenant ta 2FA et ton empreinte pour continuer."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// POST /api/auth/login — Connexion
// bcrypt.compare compare le mot de passe entre avec le hash stocke.
// Si la 2FA est activee, on ne cree pas encore la session :
// l'utilisateur doit d'abord valider son code TOTP.
app.post("/api/auth/login", async (req, res) => {
  try {
    const email = normalizeEmail(req.body.email);
    const password = req.body.password;

    const user = await get("SELECT * FROM users WHERE email = ?", [email]);
    if (!user || !user.password_hash) {
      // Message volontairement vague : ne pas indiquer si l'email existe
      return res.status(401).json({ error: "Identifiants invalides." });
    }

    // Bloquer si la configuration initiale (TOTP + empreinte) n'est pas terminee
    if (!user.setup_complete) {
      return res.status(403).json({
        error: "Configuration initiale non terminee. Finalise la 2FA et l'empreinte digitale d'abord.",
        setupIncomplete: true
      });
    }

    // --- VERIFICATION DU BLOCAGE ---
    // Logique en deux cycles :
    //   Cycle 1 : 3 echecs → blocage temporaire (LOCKOUT_MINUTES) + was_locked = 1
    //   Cycle 2 : apres expiration, was_locked=1 → 2 echecs → blocage DEFINITIF
    //
    // Blocage definitif = locked_until = '9999-12-31T...' (n'expire jamais)
    //                     Seul un admin peut le lever via SQLite.
    if (user.locked_until) {
      const lockedUntil = new Date(user.locked_until);
      const isPermanent = lockedUntil.getFullYear() >= 9999;

      if (isPermanent) {
        // Blocage definitif : aucune expiration, message different
        return res.status(429).json({
          error: "Compte bloque definitivement apres tentatives repetees. Contactez l'administrateur."
        });
      }

      if (lockedUntil > new Date()) {
        // Blocage temporaire encore actif
        const remaining = Math.ceil((lockedUntil - new Date()) / 1000 / 60);
        const warningMsg = user.was_locked
          ? ` Attention : prochain blocage definitif apres 2 echecs.`
          : "";
        return res.status(429).json({
          error: `Compte bloque apres 3 tentatives. Reessayez dans ${remaining} minute(s).${warningMsg}`
        });
      }

      // Blocage temporaire expire : remet le compteur a zero MAIS conserve was_locked
      await run("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", [user.id]);
      user.failed_attempts = 0;
      // user.was_locked reste tel quel (toujours 1 si premier cycle deja subi)
    }

    // Comparaison securisee : bcrypt recalcule le hash et compare
    const isMatch = await bcrypt.compare(password, user.password_hash);

    if (!isMatch) {
      const attempts  = (user.failed_attempts || 0) + 1;
      const wasLocked = user.was_locked === 1;

      if (wasLocked && attempts >= 2) {
        // ── BLOCAGE DEFINITIF ──────────────────────────────────────────
        // L'utilisateur a deja subi un blocage temporaire.
        // 2 echecs supplementaires = brute force avere → blocage sans expiration.
        await run(
          "UPDATE users SET failed_attempts = ?, locked_until = '9999-12-31T23:59:59.999Z', was_locked = 1 WHERE id = ?",
          [attempts, user.id]
        );
        logger.warn({ event: "ACCOUNT_LOCKED", email, ip: req.ip, attempts, permanent: true });
        logger.warn({ event: "BRUTE_FORCE",    email, ip: req.ip, attempts });
        return res.status(429).json({
          error: "Compte bloque definitivement apres tentatives repetees. Contactez l'administrateur."
        });
      }

      if (!wasLocked && attempts >= 3) {
        // ── BLOCAGE TEMPORAIRE (premier cycle) ────────────────────────
        // 3 echecs : blocage temporaire + was_locked passe a 1
        const lockoutMinutes = parseInt(process.env.LOCKOUT_MINUTES) || 15;
        const lockedUntil = new Date(Date.now() + lockoutMinutes * 60 * 1000).toISOString();
        await run(
          "UPDATE users SET failed_attempts = ?, locked_until = ?, was_locked = 1 WHERE id = ?",
          [attempts, lockedUntil, user.id]
        );
        logger.warn({ event: "ACCOUNT_LOCKED", email, ip: req.ip, attempts, lockedUntil });
        return res.status(429).json({
          error: `Compte bloque apres 3 tentatives echouees. Reessayez dans ${lockoutMinutes} minute(s).`
        });
      }

      // ── ECHEC SIMPLE ──────────────────────────────────────────────
      await run("UPDATE users SET failed_attempts = ? WHERE id = ?", [attempts, user.id]);
      const maxAttempts = wasLocked ? 2 : 3;
      const remaining   = maxAttempts - attempts;
      const lockType    = wasLocked ? "blocage definitif" : "blocage temporaire";
      logger.warn({ event: "LOGIN_FAILURE", email, ip: req.ip, attempts, remaining });
      return res.status(401).json({
        error: `Identifiants invalides. ${remaining} tentative(s) restante(s) avant ${lockType}.`
      });
    }

    // --- SUCCES : reset complet (failed_attempts, locked_until, was_locked) ---
    await run("UPDATE users SET failed_attempts = 0, locked_until = NULL, was_locked = 0 WHERE id = ?", [user.id]);

    // Si la 2FA est activee : on met l'utilisateur "en attente de TOTP"
    // La session n'est pas encore valide (authUserId reste null)
    if (user.mfa_enabled && user.mfa_secret) {
      req.session.pending2faUserId = user.id;
      req.session.authUserId = null;
      req.session.authMethod = null;

      return res.json({
        requires2fa: true,
        message: "Code 2FA requis."
      });
    }

    // Connexion sans 2FA : on cree la session
    req.session.pending2faUserId = null;
    req.session.authUserId = user.id;
    req.session.authMethod = "password";

    logger.info({ event: "LOGIN_SUCCESS", email, ip: req.ip, method: "password", userId: user.id });

    return res.json({
      authenticated: true,
      message: "Connexion reussie."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// ============================================================
// METHODE 2 : MFA / 2FA AVEC TOTP
// ============================================================

// POST /api/auth/mfa/verify — Verification du code TOTP au moment du login
// Appele apres /login quand requires2fa === true.
// speakeasy compare le code entre avec le secret stocke en base.
app.post("/api/auth/mfa/verify", async (req, res) => {
  try {
    const pendingUserId = req.session.pending2faUserId;
    if (!pendingUserId) {
      return res.status(400).json({ error: "Aucune verification 2FA en attente." });
    }

    // Nettoyage du token : suppression des espaces eventuels
    const token = String(req.body.token || "").replace(/\s+/g, "");
    const user = await get(
      "SELECT id, mfa_secret, mfa_enabled FROM users WHERE id = ?",
      [pendingUserId]
    );

    if (!user || !user.mfa_enabled || !user.mfa_secret) {
      return res.status(400).json({ error: "2FA non configure pour ce compte." });
    }

    // window: 1 = on accepte le code du creneau precedent et suivant (+/- 30s)
    // Compatible Google Authenticator, Aegis, Authy...
    const isValid = speakeasy.totp.verify({
      secret: user.mfa_secret,
      encoding: "base32",
      token,
      window: 1
    });

    if (!isValid) {
      logger.warn({ event: "MFA_FAILED", userId: user.id, ip: req.ip });
      return res.status(401).json({ error: "Code TOTP invalide." });
    }

    // Code TOTP valide — verifier si l'utilisateur a aussi une empreinte (3FA)
    const webauthnCreds = await all(
      "SELECT id FROM webauthn_credentials WHERE user_id = ?",
      [user.id]
    );

    if (webauthnCreds.length > 0) {
      // 3e facteur requis : on met l'utilisateur en attente de verification biometrique
      req.session.pending2faUserId = null;
      req.session.pending3faUserId = user.id;
      logger.info({ event: "MFA_VERIFIED_PENDING_3FA", userId: user.id, ip: req.ip });
      return res.json({ requires3fa: true, message: "Verification biometrique requise." });
    }

    // Pas de WebAuthn enregistre : session complete avec 2 facteurs
    req.session.pending2faUserId = null;
    req.session.authUserId = user.id;
    req.session.authMethod = "password+mfa";

    logger.info({ event: "LOGIN_SUCCESS", userId: user.id, ip: req.ip, method: "password+mfa" });
    return res.json({ authenticated: true, message: "2FA valide." });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// POST /api/auth/mfa/setup — Generation du secret TOTP (etape 1)
// Genere un secret unique par utilisateur et retourne l'URL otpauth
// pour que le front puisse afficher un QR code a scanner.
// mfa_enabled reste a 0 jusqu'a la confirmation.
app.post("/api/auth/mfa/setup", isAuthenticated, async (req, res) => {
  try {
    const currentUser = await get("SELECT id, email FROM users WHERE id = ?", [
      req.session.authUserId
    ]);

    if (!currentUser) return res.status(404).json({ error: "Utilisateur introuvable." });

    const secret = speakeasy.generateSecret({
      name: `Portfolio (${currentUser.email})`,
      issuer: "Portfolio Cyber"
    });

    // On stocke le secret mais on n'active pas encore la 2FA
    await run("UPDATE users SET mfa_secret = ?, mfa_enabled = 0 WHERE id = ?", [
      secret.base32,
      currentUser.id
    ]);

    return res.json({
      secret: secret.base32,
      otpauth_url: secret.otpauth_url, // URL scannee par Google Authenticator
      message: "Secret 2FA genere. Scanne le QR puis confirme avec un code."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// POST /api/auth/mfa/enable — Activation de la 2FA (etape 2)
// L'utilisateur scanne le QR et entre un premier code valide.
// On active la 2FA seulement si ce code est correct :
// garantit que l'utilisateur a bien configure son application TOTP.
app.post("/api/auth/mfa/enable", isAuthenticated, async (req, res) => {
  try {
    const token = String(req.body.token || "").replace(/\s+/g, "");
    const user = await get(
      "SELECT id, mfa_secret FROM users WHERE id = ?",
      [req.session.authUserId]
    );

    if (!user || !user.mfa_secret) {
      return res.status(400).json({ error: "Commence d'abord par generer le secret 2FA." });
    }

    const isValid = speakeasy.totp.verify({
      secret: user.mfa_secret,
      encoding: "base32",
      token,
      window: 1
    });

    if (!isValid) return res.status(401).json({ error: "Code TOTP invalide." });

    // Code confirme : on passe mfa_enabled a 1 en base
    await run("UPDATE users SET mfa_enabled = 1 WHERE id = ?", [user.id]);
    return res.json({ message: "2FA active avec succes." });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// GET /api/auth/me — Etat de la session courante
// Utilise par le front pour savoir si l'utilisateur est connecte
// et avec quelle methode (password, password+mfa, oauth-github).
app.get("/api/auth/me", async (req, res) => {
  try {
    if (!req.session.authUserId) {
      return res.json({ authenticated: false });
    }

    const user = await get(
      "SELECT id, email, display_name, mfa_enabled FROM users WHERE id = ?",
      [req.session.authUserId]
    );

    if (!user) return res.json({ authenticated: false });

    return res.json({
      authenticated: true,
      authMethod: req.session.authMethod || null,
      user: {
        id: user.id,
        email: user.email,
        displayName: user.display_name,
        mfaEnabled: Boolean(user.mfa_enabled)
      }
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// POST /api/auth/logout — Deconnexion
// On detruit la session cote serveur ET on supprime le cookie cote client.
app.post("/api/auth/logout", (req, res) => {
  const userId = req.session.authUserId;
  req.logout(() => {
    req.session.destroy(() => {
      res.clearCookie("connect.sid");
      logger.info({ event: "LOGOUT", userId, ip: req.ip });
      return res.json({ message: "Deconnexion reussie." });
    });
  });
});

// ============================================================
// ROUTES OAUTH 2.0 GITHUB
// ============================================================

// GET /auth/github — Lance le flux OAuth
// Redirige l'utilisateur vers GitHub pour qu'il autorise l'application.
// scope "user:email" demande l'acces a l'adresse email.
app.get("/auth/github", (req, res, next) => {
  if (!process.env.GITHUB_CLIENT_ID || !process.env.GITHUB_CLIENT_SECRET) {
    return res.status(503).send("OAuth GitHub non configure. Completer le fichier .env.");
  }
  return passport.authenticate("github", { scope: ["user:email"] })(req, res, next);
});

// GET /auth/github/callback — GitHub rappelle cette URL apres autorisation
// Passport recupere le profil, on cree la session et on redirige vers le portfolio.
app.get(
  "/auth/github/callback",
  (req, res, next) => {
    if (!process.env.GITHUB_CLIENT_ID || !process.env.GITHUB_CLIENT_SECRET) {
      return res.redirect("/#auth");
    }
    return passport.authenticate("github", { failureRedirect: "/login" })(
      req,
      res,
      next
    );
  },
  (req, res) => {
    req.session.pending2faUserId = null;
    req.session.authUserId = req.user.id;
    req.session.authMethod = "oauth-github";
    logger.info({ event: "LOGIN_SUCCESS", userId: req.user.id, email: req.user.email, ip: req.ip, method: "oauth-github" });
    res.redirect("/");
  }
);

// ============================================================
// CONFIGURATION OBLIGATOIRE A L'INSCRIPTION
// Ces 4 routes utilisent req.session.setupUserId (pas authUserId).
// Elles sont appelees juste apres l'inscription, avant la 1ere connexion.
// Objectif : forcer la configuration de TOTP puis de l'empreinte.
// Quand les deux sont configures, setup_complete passe a 1 en base.
// ============================================================

// POST /api/auth/setup/mfa/start — Genere le secret TOTP pour le nouvel utilisateur
app.post("/api/auth/setup/mfa/start", async (req, res) => {
  try {
    const setupUserId = req.session.setupUserId;
    if (!setupUserId) return res.status(400).json({ error: "Pas de session d'inscription en cours." });

    const user = await get("SELECT id, email FROM users WHERE id = ?", [setupUserId]);
    if (!user) return res.status(404).json({ error: "Utilisateur introuvable." });

    const secret = speakeasy.generateSecret({
      name: `Portfolio (${user.email})`,
      issuer: "Portfolio Cyber"
    });

    await run("UPDATE users SET mfa_secret = ?, mfa_enabled = 0 WHERE id = ?", [
      secret.base32, user.id
    ]);

    return res.json({
      secret: secret.base32,
      otpauth_url: secret.otpauth_url,
      message: "Scanne le QR code avec Google Authenticator puis entre le code."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// POST /api/auth/setup/mfa/confirm — Verifie le premier code TOTP et active la 2FA
app.post("/api/auth/setup/mfa/confirm", async (req, res) => {
  try {
    const setupUserId = req.session.setupUserId;
    if (!setupUserId) return res.status(400).json({ error: "Pas de session d'inscription en cours." });

    const token = String(req.body.token || "").replace(/\s+/g, "");
    const user = await get("SELECT id, mfa_secret FROM users WHERE id = ?", [setupUserId]);

    if (!user || !user.mfa_secret) {
      return res.status(400).json({ error: "Commence par generer le secret TOTP." });
    }

    const isValid = speakeasy.totp.verify({
      secret: user.mfa_secret,
      encoding: "base32",
      token,
      window: 1
    });

    if (!isValid) return res.status(401).json({ error: "Code TOTP invalide. Reessaie." });

    await run("UPDATE users SET mfa_enabled = 1 WHERE id = ?", [user.id]);
    return res.json({ message: "2FA activee. Configure maintenant ton empreinte digitale." });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// POST /api/auth/setup/webauthn/options — Genere les options d'enregistrement WebAuthn
app.post("/api/auth/setup/webauthn/options", async (req, res) => {
  try {
    const setupUserId = req.session.setupUserId;
    if (!setupUserId) return res.status(400).json({ error: "Pas de session d'inscription en cours." });

    const user = await get("SELECT id, email, display_name FROM users WHERE id = ?", [setupUserId]);
    if (!user) return res.status(404).json({ error: "Utilisateur introuvable." });

    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: RP_ID,
      userName: user.email,
      userDisplayName: user.display_name || user.email,
      userID: Buffer.from(String(user.id)),
      attestationType: "none",
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
      },
    });

    req.session.webauthnChallenge = options.challenge;
    return res.json(options);
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// POST /api/auth/setup/webauthn/verify — Verifie l'empreinte et finalise l'inscription
// Marque setup_complete = 1 : l'utilisateur peut desormais se connecter.
app.post("/api/auth/setup/webauthn/verify", async (req, res) => {
  try {
    const setupUserId = req.session.setupUserId;
    if (!setupUserId) return res.status(400).json({ error: "Pas de session d'inscription en cours." });

    const challenge = req.session.webauthnChallenge;
    if (!challenge) return res.status(400).json({ error: "Challenge manquant." });

    const { verified, registrationInfo } = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: challenge,
      expectedOrigin: getOrigin(),
      expectedRPID: RP_ID,
    });

    if (!verified) return res.status(400).json({ error: "Enregistrement biometrique invalide." });

    const { credential } = registrationInfo;

    await run(
      "INSERT INTO webauthn_credentials (user_id, credential_id, public_key, counter) VALUES (?, ?, ?, ?)",
      [
        setupUserId,
        credential.id,
        Buffer.from(credential.publicKey).toString("base64"),
        credential.counter,
      ]
    );

    // Les 3 facteurs sont configures : debloquer le compte
    await run("UPDATE users SET setup_complete = 1 WHERE id = ?", [setupUserId]);

    req.session.webauthnChallenge = null;
    req.session.setupUserId = null;

    logger.info({ event: "SETUP_COMPLETE", userId: setupUserId, ip: req.ip });
    return res.json({ message: "Configuration terminee ! Tu peux maintenant te connecter." });
  } catch (error) {
    console.error(error);
    return res.status(400).json({ error: "Enregistrement biometrique echoue." });
  }
});

// ============================================================
// METHODE 3 (3e FACTEUR) : WEBAUTHN — EMPREINTE DIGITALE / BIOMETRIE
// Flux en 2 etapes pour l'enregistrement et 2 etapes pour la verification.
// ============================================================

// POST /api/auth/webauthn/register/options
// Etape 1 de l'enregistrement : genere un challenge et les options pour le navigateur.
// Necessite d'etre connecte (isAuthenticated).
app.post("/api/auth/webauthn/register/options", isAuthenticated, async (req, res) => {
  try {
    const user = await get(
      "SELECT id, email, display_name FROM users WHERE id = ?",
      [req.session.authUserId]
    );
    if (!user) return res.status(404).json({ error: "Utilisateur introuvable." });

    // Recuperer les credentials deja enregistres pour les exclure (evite les doublons)
    const existingCreds = await all(
      "SELECT credential_id FROM webauthn_credentials WHERE user_id = ?",
      [user.id]
    );

    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: RP_ID,
      userName: user.email,
      userDisplayName: user.display_name || user.email,
      userID: Buffer.from(String(user.id)),
      attestationType: "none",
      excludeCredentials: existingCreds.map((c) => ({
        id: c.credential_id,
        type: "public-key",
      })),
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required", // oblige l'authentificateur a verifier l'utilisateur (empreinte)
      },
    });

    // Stocker le challenge en session pour la verification a l'etape suivante
    req.session.webauthnChallenge = options.challenge;
    return res.json(options);
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// POST /api/auth/webauthn/register/verify
// Etape 2 de l'enregistrement : le navigateur renvoie la reponse du capteur biometrique.
// On verifie la signature et on stocke la cle publique en base.
app.post("/api/auth/webauthn/register/verify", isAuthenticated, async (req, res) => {
  try {
    const challenge = req.session.webauthnChallenge;
    if (!challenge) return res.status(400).json({ error: "Challenge manquant ou expire." });

    const { verified, registrationInfo } = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: challenge,
      expectedOrigin: getOrigin(),
      expectedRPID: RP_ID,
    });

    if (!verified) return res.status(400).json({ error: "Enregistrement biometrique invalide." });

    const { credential } = registrationInfo;

    // Stocker la cle publique en base64 (SQLite ne peut pas stocker des Uint8Array directement)
    await run(
      `INSERT OR REPLACE INTO webauthn_credentials
         (user_id, credential_id, public_key, counter)
       VALUES (?, ?, ?, ?)`,
      [
        req.session.authUserId,
        credential.id,
        Buffer.from(credential.publicKey).toString("base64"),
        credential.counter,
      ]
    );

    req.session.webauthnChallenge = null;
    return res.json({ message: "Empreinte enregistree avec succes. La 3FA est maintenant active." });
  } catch (error) {
    console.error(error);
    return res.status(400).json({ error: "Enregistrement biometrique echoue." });
  }
});

// POST /api/auth/webauthn/authenticate/options
// Etape 1 de la verification (pendant le login) : genere un challenge biometrique.
// N'est accessible qu'apres validation du mot de passe ET du code TOTP (pending3faUserId).
app.post("/api/auth/webauthn/authenticate/options", async (req, res) => {
  try {
    const userId = req.session.pending3faUserId;
    if (!userId) return res.status(400).json({ error: "Aucune verification biometrique en attente." });

    const creds = await all(
      "SELECT credential_id FROM webauthn_credentials WHERE user_id = ?",
      [userId]
    );
    if (!creds.length) return res.status(400).json({ error: "Aucun dispositif biometrique enregistre." });

    const options = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: creds.map((c) => ({
        id: c.credential_id,
        type: "public-key",
      })),
      userVerification: "required",
    });

    req.session.webauthnChallenge = options.challenge;
    return res.json(options);
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erreur interne." });
  }
});

// POST /api/auth/webauthn/authenticate/verify
// Etape 2 de la verification : le navigateur renvoie la signature biometrique.
// On verifie la signature avec la cle publique stockee en base.
// Si valide : on cree la session avec authMethod = "password+mfa+webauthn".
app.post("/api/auth/webauthn/authenticate/verify", async (req, res) => {
  try {
    const userId = req.session.pending3faUserId;
    if (!userId) return res.status(400).json({ error: "Aucune verification biometrique en attente." });

    const challenge = req.session.webauthnChallenge;
    if (!challenge) return res.status(400).json({ error: "Challenge manquant." });

    // Retrouver le credential en base par son ID
    const cred = await get(
      "SELECT * FROM webauthn_credentials WHERE credential_id = ? AND user_id = ?",
      [req.body.id, userId]
    );
    if (!cred) return res.status(400).json({ error: "Dispositif biometrique non reconnu." });

    const { verified, authenticationInfo } = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge: challenge,
      expectedOrigin: getOrigin(),
      expectedRPID: RP_ID,
      credential: {
        id: cred.credential_id,
        publicKey: Buffer.from(cred.public_key, "base64"), // reconvertit en Uint8Array
        counter: cred.counter,
      },
    });

    if (!verified) {
      logger.warn({ event: "WEBAUTHN_FAILED", userId, ip: req.ip });
      return res.status(401).json({ error: "Verification biometrique echouee." });
    }

    // Mise a jour du compteur anti-rejeu (empeche la reutilisation d'une ancienne signature)
    await run(
      "UPDATE webauthn_credentials SET counter = ? WHERE id = ?",
      [authenticationInfo.newCounter, cred.id]
    );

    // 3 facteurs valides : on cree la session complete
    req.session.pending3faUserId = null;
    req.session.webauthnChallenge = null;
    req.session.authUserId = userId;
    req.session.authMethod = "password+mfa+webauthn";

    logger.info({ event: "LOGIN_SUCCESS", userId, ip: req.ip, method: "password+mfa+webauthn" });
    return res.json({ authenticated: true, message: "Authentification 3FA reussie." });
  } catch (error) {
    console.error(error);
    return res.status(401).json({ error: "Verification biometrique echouee." });
  }
});

// ============================================================
// PROTECTION DES PAGES — ACCES RESTREINT AUX UTILISATEURS CONNECTES
// ============================================================

// /login est publique (pas besoin d'etre connecte pour se connecter)
app.get("/login", (_req, res) => {
  res.sendFile(path.join(__dirname, "login.html"));
});

app.get("/login.html", (req, res) => {
  if (req.session && req.session.authUserId) return res.redirect("/");
  res.sendFile(path.join(__dirname, "login.html"));
});

// Les assets statiques (CSS, JS, images) sont toujours accessibles
// car la page de login en a besoin aussi.
const PUBLIC_ASSET_PREFIXES = ["/css/", "/js/", "/img/", "/lib/", "/mail/"];

// Middleware de garde : toute page HTML autre que /login
// necessite une session valide, sinon redirection vers /login.
function requireAuthForPages(req, res, next) {
  if (PUBLIC_ASSET_PREFIXES.some((p) => req.path.startsWith(p))) return next();
  const isAuth = req.session && req.session.authUserId;
  if (!isAuth) return res.redirect("/login");
  next();
}

app.use(requireAuthForPages);
app.use(express.static(path.join(__dirname), { extensions: ["html"] }));

app.use((req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

// ============================================================
// DEMARRAGE DU SERVEUR
// La base est initialisee avant d'accepter des connexions.
// En mode test (require.main !== module), on n'ecoute pas.
// ============================================================
if (require.main === module) {
  initDb()
    .then(() => {
      const server = app.listen(PORT, () => {
        logger.info({ event: "SERVER_START", port: PORT, env: process.env.NODE_ENV || "development" });
        console.log(`Serveur lance sur http://localhost:${PORT}`);
      });

      // Arrêt propre : logger l'événement avant de quitter
      ["SIGTERM", "SIGINT"].forEach((signal) => {
        process.on(signal, () => {
          logger.info({ event: "SERVER_STOP", signal });
          server.close(() => process.exit(0));
        });
      });
    })
    .catch((error) => {
      logger.error({ event: "SERVER_START_ERROR", error: error.message });
      console.error("Impossible d'initialiser la base SQLite:", error);
      process.exit(1);
    });
}

module.exports = { app, initDb };
