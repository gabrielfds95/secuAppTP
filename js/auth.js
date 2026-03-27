(function authClient() {
  const statusEl = document.getElementById("auth-status");
  const setup2faBtn = document.getElementById("setup-2fa-btn");
  const enable2faForm = document.getElementById("enable-2fa-form");
  const logoutBtn = document.getElementById("logout-btn");

  const mfaSetupBlock = document.getElementById("mfa-setup-block");
  const qrImage = document.getElementById("mfa-qr");
  const secretText = document.getElementById("mfa-secret");

  if (!statusEl) return;

  function setStatus(message, isError) {
    statusEl.textContent = message;
    statusEl.className = isError ? "alert alert-danger" : "alert alert-success";
  }

  async function api(url, options = {}) {
    const response = await fetch(url, {
      method: options.method || "GET",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: options.body ? JSON.stringify(options.body) : undefined
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.error || "Erreur inattendue");
    }
    return data;
  }

  async function refreshAuthState() {
    try {
      const data = await api("/api/auth/me");
      if (!data.authenticated) {
        window.location.href = "/login";
        return;
      }

      const method = data.authMethod ? ` (methode: ${data.authMethod})` : "";
      const mfaLabel = data.user.mfaEnabled ? "2FA active" : "2FA inactive";
      setStatus(`Connecte en tant que ${data.user.email}${method}. ${mfaLabel}.`, false);
      mfaSetupBlock.style.display = "block";
    } catch (error) {
      setStatus(error.message, true);
    }
  }

  setup2faBtn.addEventListener("click", async () => {
    try {
      const result = await api("/api/auth/mfa/setup", { method: "POST" });
      const qrData = encodeURIComponent(result.otpauth_url);
      qrImage.src = `https://api.qrserver.com/v1/create-qr-code/?size=180x180&data=${qrData}`;
      qrImage.style.display = "block";
      secretText.textContent = `Secret TOTP: ${result.secret}`;
      setStatus(result.message, false);
    } catch (error) {
      setStatus(error.message, true);
    }
  });

  enable2faForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const token = enable2faForm.querySelector("[name='token']").value;

    try {
      const result = await api("/api/auth/mfa/enable", {
        method: "POST",
        body: { token }
      });
      setStatus(result.message, false);
      enable2faForm.reset();
      await refreshAuthState();
    } catch (error) {
      setStatus(error.message, true);
    }
  });

  logoutBtn.addEventListener("click", async () => {
    try {
      await api("/api/auth/logout", { method: "POST" });
      window.location.href = "/login";
    } catch (error) {
      setStatus(error.message, true);
    }
  });

  // Enregistrement de l'empreinte digitale (3e facteur WebAuthn)
  const setupWebauthnBtn = document.getElementById("setup-webauthn-btn");
  const webauthnStatus = document.getElementById("webauthn-status");

  if (setupWebauthnBtn) {
    setupWebauthnBtn.addEventListener("click", async () => {
      try {
        webauthnStatus.textContent = "En attente de ton empreinte...";

        // Etape 1 : demander les options d'enregistrement au serveur
        const options = await api("/api/auth/webauthn/register/options", { method: "POST" });

        // Etape 2 : le navigateur declenche le capteur biometrique
        const attResp = await SimpleWebAuthnBrowser.startRegistration({ optionsJSON: options });

        // Etape 3 : envoyer la cle publique au serveur pour stockage
        const result = await api("/api/auth/webauthn/register/verify", {
          method: "POST",
          body: attResp
        });

        webauthnStatus.textContent = result.message;
        setStatus(result.message, false);
      } catch (err) {
        webauthnStatus.textContent = err.message || "Enregistrement echoue.";
        setStatus(err.message || "Enregistrement echoue.", true);
      }
    });
  }

  refreshAuthState();
})();
