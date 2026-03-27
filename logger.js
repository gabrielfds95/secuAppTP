// ============================================================
// LOGGER — Winston
// Produit des logs dans deux formats :
//
//   logs/security.log  — JSON normalisé (plat) → Wazuh / ELK
//   logs/security.cef  — CEF (Common Event Format) → SIEM standard
//   logs/app.log       — JSON complet tous niveaux
//
// Format JSON normalisé — chaque ligne = objet JSON plat :
// {"timestamp":"...","level":"warn","event":"LOGIN_FAILURE",
//  "ip":"127.0.0.1","email":"x@y.com","attempts":2,"service":"portfolio-auth"}
//
// Format CEF (Common Event Format, standard ArcSight) :
// CEF:0|PortfolioAuth|AuthService|1.0|LOGIN_FAILURE|Echec de connexion|5|src=127.0.0.1 suser=x@y.com
// ============================================================
const winston = require("winston");
const path    = require("path");
const fs      = require("fs");

const logDir = path.join(__dirname, "logs");
if (!fs.existsSync(logDir)) fs.mkdirSync(logDir, { recursive: true });

// ─── Sévérités CEF par type d'événement ────────────────────
const CEF_SEVERITY = {
  LOGIN_SUCCESS:           3,
  REGISTER:                3,
  SETUP_COMPLETE:          3,
  SERVER_START:            3,
  SERVER_STOP:             3,
  MFA_VERIFIED_PENDING_3FA:4,
  LOGIN_FAILURE:           5,
  MFA_FAILED:              6,
  WEBAUTHN_FAILED:         7,
  ACCOUNT_LOCKED:          8,
  SERVER_START_ERROR:      9,
};

const CEF_NAMES = {
  LOGIN_SUCCESS:            "Connexion reussie",
  LOGIN_FAILURE:            "Echec de connexion",
  ACCOUNT_LOCKED:           "Compte bloque apres 3 tentatives",
  MFA_FAILED:               "Code TOTP invalide",
  MFA_VERIFIED_PENDING_3FA: "TOTP valide - empreinte requise",
  WEBAUTHN_FAILED:          "Empreinte biometrique non reconnue",
  REGISTER:                 "Inscription nouvel utilisateur",
  SETUP_COMPLETE:           "Configuration 3FA terminee",
  SERVER_START:             "Serveur demarre",
  SERVER_STOP:              "Serveur arrete",
  SERVER_START_ERROR:       "Erreur demarrage serveur",
};

// ─── Format JSON plat normalisé ─────────────────────────────
// Winston place l'objet passé à logger.info({...}) dans info.message.
// Ce format le "déploie" au niveau racine pour un JSON normalisé.
const flatJsonFormat = winston.format.combine(
  winston.format.timestamp(),
  winston.format.printf((info) => {
    const { level, message, timestamp, service } = info;
    // Si message est un objet (logger.info({event:...})), on l'aplatit
    const fields = (typeof message === "object" && message !== null)
      ? message
      : { message };
    // Supprimer les symboles internes Winston avant sérialisation
    const out = { timestamp, level, service, ...fields };
    return JSON.stringify(out);
  })
);

// ─── Format CEF (Common Event Format) ───────────────────────
// Standard industrie SIEM — compatible ArcSight, QRadar, Splunk
// Structure : CEF:Version|Device Vendor|Device Product|Version|Signature ID|Name|Severity|Extension
const cefFormat = winston.format.combine(
  winston.format.timestamp(),
  winston.format.printf((info) => {
    const { level, message, timestamp, service } = info;
    const fields = (typeof message === "object" && message !== null)
      ? message
      : { message };

    const evt      = fields.event || "UNKNOWN";
    const severity = CEF_SEVERITY[evt] || 5;
    const name     = CEF_NAMES[evt]    || evt;

    // Extension CEF : paires clé=valeur normalisées
    const ext = [];
    if (fields.ip)        ext.push(`src=${fields.ip}`);
    if (fields.email)     ext.push(`suser=${fields.email}`);
    if (fields.userId)    ext.push(`duid=${fields.userId}`);
    if (fields.attempts)  ext.push(`cnt=${fields.attempts}`);
    if (fields.port)      ext.push(`dpt=${fields.port}`);
    if (fields.method)    ext.push(`cs1=${fields.method} cs1Label=authMethod`);
    if (fields.error)     ext.push(`msg=${String(fields.error).replace(/\s+/g, "_")}`);
    ext.push(`rt=${new Date(timestamp).getTime()}`);
    ext.push(`app=${service || "portfolio-auth"}`);
    ext.push(`sev=${level}`);

    return `CEF:0|PortfolioAuth|AuthService|1.0|${evt}|${name}|${severity}|${ext.join(" ")}`;
  })
);

// ─── Format console coloré (développement) ──────────────────
const consoleFormat = winston.format.combine(
  winston.format.colorize(),
  winston.format.printf((info) => {
    const { level, message, timestamp } = info;
    const fields = (typeof message === "object" && message !== null) ? message : { message };
    const { event, ...rest } = fields;
    const extra = Object.keys(rest).length ? " " + JSON.stringify(rest) : "";
    return `${timestamp} [${level}] ${event || ""}${extra}`;
  })
);

// ─── Logger principal ────────────────────────────────────────
const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || "info",
  defaultMeta: { service: "portfolio-auth" },
  transports: [
    // JSON normalisé plat — lu nativement par l'agent Wazuh
    new winston.transports.File({
      filename: path.join(logDir, "app.log"),
      format:   flatJsonFormat,
      maxsize:  10 * 1024 * 1024,
      maxFiles: 5,
    }),
    // JSON normalisé plat — dédié aux événements de sécurité
    new winston.transports.File({
      filename: path.join(logDir, "security.log"),
      format:   flatJsonFormat,
      level:    "info",
      maxsize:  10 * 1024 * 1024,
      maxFiles: 10,
    }),
    // CEF — format standard SIEM (ArcSight, Splunk, QRadar compatible)
    new winston.transports.File({
      filename: path.join(logDir, "security.cef"),
      format:   cefFormat,
      level:    "info",
      maxsize:  10 * 1024 * 1024,
      maxFiles: 10,
    }),
    // Console colorée — développement uniquement
    new winston.transports.Console({
      format: consoleFormat,
    }),
  ],
});

module.exports = logger;
