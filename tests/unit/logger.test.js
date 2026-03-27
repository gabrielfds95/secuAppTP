// ============================================================
// Tests unitaires — logger.js
// Vérifie que le module de logging exporte un logger Winston
// valide avec les bonnes propriétés, sans écrire sur disque.
// ============================================================

// Silencer les transports fichiers pendant les tests
jest.mock("winston", () => {
  const actual = jest.requireActual("winston");

  // Remplace File transport par un transport silencieux
  const NullTransport = class extends actual.Transport {
    log(info, callback) { callback(); }
  };

  return {
    ...actual,
    transports: {
      ...actual.transports,
      File: NullTransport,
    },
  };
});

// Également silencer fs.existsSync / mkdirSync
jest.mock("fs", () => ({
  ...jest.requireActual("fs"),
  existsSync: jest.fn().mockReturnValue(true),
  mkdirSync: jest.fn(),
}));

const logger = require("../../logger");

describe("logger — module exports", () => {
  test("exporte un objet (logger winston)", () => {
    expect(logger).toBeDefined();
    expect(typeof logger).toBe("object");
  });

  test("dispose des méthodes de log standard", () => {
    expect(typeof logger.info).toBe("function");
    expect(typeof logger.warn).toBe("function");
    expect(typeof logger.error).toBe("function");
    expect(typeof logger.debug).toBe("function");
  });
});

describe("logger — appels sans erreur", () => {
  test("logger.info({event, ...}) ne lève pas d'exception", () => {
    expect(() => {
      logger.info({ event: "LOGIN_SUCCESS", email: "test@test.com", ip: "127.0.0.1" });
    }).not.toThrow();
  });

  test("logger.warn({event, ...}) ne lève pas d'exception", () => {
    expect(() => {
      logger.warn({ event: "LOGIN_FAILURE", email: "test@test.com", ip: "127.0.0.1", attempts: 1 });
    }).not.toThrow();
  });

  test("logger.warn ACCOUNT_LOCKED ne lève pas d'exception", () => {
    expect(() => {
      logger.warn({ event: "ACCOUNT_LOCKED", email: "test@test.com", ip: "127.0.0.1", attempts: 3 });
    }).not.toThrow();
  });

  test("logger.info REGISTER ne lève pas d'exception", () => {
    expect(() => {
      logger.info({ event: "REGISTER", email: "new@test.com", ip: "127.0.0.1", userId: 1 });
    }).not.toThrow();
  });

  test("logger.info SERVER_START ne lève pas d'exception", () => {
    expect(() => {
      logger.info({ event: "SERVER_START", port: 3000 });
    }).not.toThrow();
  });

  test("logger.warn MFA_FAILED ne lève pas d'exception", () => {
    expect(() => {
      logger.warn({ event: "MFA_FAILED", userId: 42, ip: "10.0.0.1" });
    }).not.toThrow();
  });

  test("logger.warn WEBAUTHN_FAILED ne lève pas d'exception", () => {
    expect(() => {
      logger.warn({ event: "WEBAUTHN_FAILED", userId: 42, ip: "10.0.0.1" });
    }).not.toThrow();
  });

  test("logger accepte un message string", () => {
    expect(() => {
      logger.info("message texte simple");
    }).not.toThrow();
  });
});

describe("logger — meta service", () => {
  test("le defaultMeta contient le service", () => {
    // On vérifie que le logger a bien le defaultMeta configuré
    // En accédant aux options internes Winston
    const meta = logger.defaultMeta;
    expect(meta).toBeDefined();
    expect(meta.service).toBe("portfolio-auth");
  });
});
