const TEXT = {
  en: {
    hdrSub: "CIS v8 & DGSSI Native Host Companion",
    tabAudit: "Audit",
    tabCommands: "Commands",
    tabExtensions: "Extensions",
    tabMonitor: "AI Monitor",
    tabSetup: "Native Host",
    pingBtn: "Ping Host",
    lblScore: "Compliance Score",
    lblRisk: "Risk Level",
    lblPriv: "Privilege Mode",
    runAuditBtn: "Run Endpoint Audit",
    runningAudit: "Scanning...",
    fingerprintBtn: "Hardware Profile",
    loadCmdsBtn: "Load 20 Commands",
    runCmdBtn: "Run",
    runningCmd: "Running...",
    cmdPlaceholder: "Select a command and click Run.",
    loadedCmds: "Loaded {0} allowlisted commands.",
    chromeAuditBtn: "Audit Chrome Extensions",
    diskAuditBtn: "On-Disk All Browsers",
    chromeExtSummary: "Chrome extensions: {0} · High-risk: {1} · Sideloaded: {2}",
    diskExtSummary: "Profiles: {0} · Extensions: {1} · High-risk: {2} · Sideloaded: {3}",
    setupTitle: "Native Messaging Origin",
    setupDesc: "Add this origin to your OS Native Messaging manifest so Chrome authorizes communication with ormvaa-native-host:",
    copyOriginBtn: "Copy Allowed Origin",
    copiedBtn: "Copied ✓",
    monitorTitle: "Gemini tab monitor",
    monitorDisclosure: "During an active session (max 15 min), changed screenshots of the consented tab origin are sent to Google Gemini every five seconds. Chrome grants temporary <all_urls> capture permission (required by Chromium's captureVisibleTab API), while AuditCraft restricts capture in software strictly to the consented tab and origin and pauses on all other sites. AuditCraft never saves screenshots, and stopping or closing this panel immediately revokes the temporary host permission. This visual check is advisory only.",
    monitorConsentText: "I understand and consent to temporary tab-capture access and sending active-tab screenshots of the current site origin to Google Gemini during this session.",
    startMonitorBtn: "Start monitoring",
    stopMonitorBtn: "Stop",
    monitorOff: "Monitoring is off.",
    monitorPolicyDisabled: "AI tab monitoring is disabled by enterprise policy.",
    monitorActive: "Monitoring active (capture restricted to consented site origin, auto-stops after 15 min).",
    monitorPaused: "Monitoring paused (original tab/origin is not active or visible).",
    monitorUnchanged: "Screen unchanged — skipped upload.",
    monitorCapturing: "Capturing and analyzing the visible tab…",
    monitorCompleted: "The latest visual check found no clear risk.",
    monitorRisk: "Possible risk detected",
    monitorConfidence: "Confidence",
    monitorRecommendation: "Recommended action",
    monitorNoKey: "Gemini is not configured or disabled by policy. Store credentials in your user-only decision config file (chmod 600 / Windows DPAPI) or set OPENCYBER_GEMINI_API_KEY.",
    monitorPermissionDenied: "Tab capture permission was denied. Allow access to HTTP/HTTPS pages to monitor this tab.",
    monitorNeedHttpPage: "Open a regular HTTP or HTTPS page before starting monitoring.",
    monitorTabChanged: "The active tab changed while authorizing monitoring. Please start monitoring again on the intended tab.",
    monitorOriginChanged: "The active tab origin changed while authorizing monitoring. Please start monitoring again on the intended tab.",
    hostConnected: "Connected",
    hostUnreachable: "Host unreachable",
    elevated: "ADMIN / ROOT",
    standard: "STANDARD USER"
  },
  fr: {
    hdrSub: "Compagnon Hôte Natif CIS v8 & DGSSI",
    tabAudit: "Audit",
    tabCommands: "Commandes",
    tabExtensions: "Extensions",
    tabMonitor: "Surveillance IA",
    tabSetup: "Hôte Natif",
    pingBtn: "Tester Hôte",
    lblScore: "Score Conformité",
    lblRisk: "Niveau Risque",
    lblPriv: "Privilèges",
    runAuditBtn: "Lancer Audit Poste",
    runningAudit: "Analyse...",
    fingerprintBtn: "Profil Matériel",
    loadCmdsBtn: "Charger 20 Cmds",
    runCmdBtn: "Exécuter",
    runningCmd: "Exécution...",
    cmdPlaceholder: "Sélectionnez une commande puis cliquez sur Exécuter.",
    loadedCmds: "{0} commandes autorisées chargées.",
    chromeAuditBtn: "Auditer Chrome",
    diskAuditBtn: "Disque Tous Navigateurs",
    chromeExtSummary: "Extensions Chrome : {0} · Risque élevé : {1} · Non signées : {2}",
    diskExtSummary: "Profils : {0} · Extensions : {1} · Risque élevé : {2} · Non signées : {3}",
    setupTitle: "Origine Native Messaging",
    setupDesc: "Ajoutez cette origine au manifeste Native Messaging de votre OS pour autoriser Chrome :",
    copyOriginBtn: "Copier Origine",
    copiedBtn: "Copié ✓",
    monitorTitle: "Surveillance d'onglet Gemini",
    monitorDisclosure: "Pendant une session active (15 min max), les captures modifiées de l'origine autorisée sont envoyées à Google Gemini toutes les cinq secondes. Chrome accorde temporairement la permission <all_urls> (requise par l'API captureVisibleTab de Chromium), tandis qu'AuditCraft verrouille la capture uniquement sur l'onglet et l'origine autorisés et se met en pause ailleurs. AuditCraft ne sauvegarde aucune capture et révoque immédiatement la permission à l'arrêt ou à la fermeture du panneau.",
    monitorConsentText: "Je comprends et j'accepte l'autorisation temporaire de capture et l'envoi des captures de l'origine actuelle à Google Gemini pendant cette session.",
    startMonitorBtn: "Démarrer la surveillance",
    stopMonitorBtn: "Arrêter",
    monitorOff: "La surveillance est arrêtée.",
    monitorPolicyDisabled: "La surveillance IA d'onglet est désactivée par la politique d'entreprise.",
    monitorActive: "Surveillance active (capture limitée à l'origine autorisée, arrêt auto après 15 min).",
    monitorPaused: "Surveillance en pause (l'onglet ou l'origine d'origine n'est pas actif).",
    monitorUnchanged: "Écran inchangé — envoi ignoré.",
    monitorCapturing: "Capture et analyse de l'onglet visible…",
    monitorCompleted: "La dernière analyse visuelle n'a détecté aucun risque évident.",
    monitorRisk: "Risque potentiel détecté",
    monitorConfidence: "Confiance",
    monitorRecommendation: "Action recommandée",
    monitorNoKey: "Gemini n'est pas configuré ou est désactivé par politique. Enregistrez les identifiants dans le fichier de configuration utilisateur (chmod 600 / DPAPI) ou définissez OPENCYBER_GEMINI_API_KEY.",
    monitorPermissionDenied: "L'autorisation de capture d'onglet a été refusée. Autorisez l'accès aux pages HTTP/HTTPS pour surveiller cet onglet.",
    monitorNeedHttpPage: "Ouvrez une page HTTP ou HTTPS classique avant de démarrer la surveillance.",
    monitorTabChanged: "L'onglet actif a changé pendant l'autorisation. Relancez la surveillance sur l'onglet souhaité.",
    monitorOriginChanged: "L'origine de l'onglet actif a changé pendant l'autorisation. Relancez la surveillance sur l'onglet souhaité.",
    hostConnected: "Connecté",
    hostUnreachable: "Hôte injoignable",
    elevated: "ADMIN / ROOT",
    standard: "UTILISATEUR STANDARD"
  }
};

const RULE_TITLES = {
  en: {
    R01: "Local Administrator Least Privilege",
    R02: "Full Disk Encryption (BitLocker / LUKS)",
    R03: "Host Firewall Enforcement",
    R04: "Endpoint Antivirus / EDR & MAC",
    R05: "Inactivity Screen Lock Timeout",
    R06: "OS Patch & Security Update Hygiene",
    R07: "UAC & Sudo Elevation Enforcement",
    R08: "Remote Access Hardening (RDP / SSH)",
    R09: "SMB & Legacy Name-Resolution Hardening",
    R10: "Removable Media & Autorun Control",
    R11: "Kernel Memory Integrity, VBS & Secure Boot",
    R12: "Audit Logging & Retention",
    R13: "Password Complexity & Account Lockout",
    R14: "Cleartext & Wildcard Listening Ports",
    R15: "Browser Extension Attack Surface"
  },
  fr: {
    R01: "Moindre Privilège Administrateur Local",
    R02: "Chiffrement Intégral du Disque (BitLocker / LUKS)",
    R03: "Activation du Pare-feu Hôte",
    R04: "Antivirus / EDR & Contrôle d'Accès Obligatoire",
    R05: "Verrouillage Automatique d'Inactivité",
    R06: "Hygiène des Correctifs & Mises à Jour OS",
    R07: "Application UAC & Durcissement Sudo",
    R08: "Durcissement Accès Distant (RDP / SSH)",
    R09: "Blocage SMBv1 & Protocoles Hérités",
    R10: "Contrôle des Supports Amovibles & Autorun",
    R11: "Intégrité Mémoire Noyau, VBS & Secure Boot",
    R12: "Journalisation d'Audit & Rétention",
    R13: "Politique Mots de Passe & Verrouillage Compte",
    R14: "Ports en Clair & Écoutes Exposées",
    R15: "Surface d'Attaque Extensions Navigateur"
  }
};

const RISK_LABELS = {
  en: {
    EXCELLENT: "EXCELLENT",
    MODERATE: "MODERATE",
    HIGH_RISK: "HIGH RISK",
    CRITICAL: "CRITICAL"
  },
  fr: {
    EXCELLENT: "EXCELLENT",
    MODERATE: "MODÉRÉ",
    HIGH_RISK: "RISQUE ÉLEVÉ",
    CRITICAL: "CRITIQUE"
  }
};

let lang = "en";
let panelWindowId = null;
let candidateMonitorTab = null;
let monitorTimer = null;
let monitorHeartbeatTimer = null;
let monitorPortRotateTimer = null;
let monitorBusy = false;
let monitorActive = false;
let monitorSessionGen = 0;
let monitorConsecutiveErrors = 0;
let monitorLifecyclePort = null;
let lastScreenshotHash = null;
let panelInitReady = false;
let monitorDisabledByPolicy = false;
let lastRenderedReport = null;

async function refreshCandidateMonitorTab() {
  try {
    const queryOpts = Number.isInteger(panelWindowId)
      ? { active: true, windowId: panelWindowId }
      : { active: true, currentWindow: true };
    const [tab] = await chrome.tabs.query(queryOpts);
    if (tab && Number.isInteger(tab.id)) {
      let origin = null;
      let permissionPattern = null;
      if (typeof tab.url === "string" && /^https?:\/\//i.test(tab.url)) {
        origin = new URL(tab.url).origin;
        permissionPattern = `${origin}/*`;
      }
      candidateMonitorTab = {
        tabId: tab.id,
        windowId: tab.windowId,
        origin,
        permissionPattern
      };
      return candidateMonitorTab;
    }
  } catch {
    // ignore
  }
  candidateMonitorTab = null;
  return null;
}

if (chrome.tabs?.onActivated) {
  chrome.tabs.onActivated.addListener(() => {
    void refreshCandidateMonitorTab();
  });
}
if (chrome.tabs?.onUpdated) {
  chrome.tabs.onUpdated.addListener((_tabId, changeInfo) => {
    if (changeInfo.url || changeInfo.status === "complete") {
      void refreshCandidateMonitorTab();
    }
  });
}
if (chrome.windows?.onFocusChanged) {
  chrome.windows.onFocusChanged.addListener(() => {
    void refreshCandidateMonitorTab();
  });
}

function sendBg(type, payload) {
  const enrichedPayload =
    type === "NATIVE_REQUEST" && payload && typeof payload === "object" && !payload.locale
      ? { ...payload, locale: lang }
      : payload;
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ type, payload: enrichedPayload }, (res) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      if (!res?.ok) {
        reject(new Error(res?.error || "Unknown error"));
        return;
      }
      resolve(res.data);
    });
  });
}

function applyLocale() {
  const t = TEXT[lang];
  document.documentElement.lang = lang;
  document.getElementById("hdrSub").textContent = t.hdrSub;
  document.getElementById("tabAudit").textContent = t.tabAudit;
  document.getElementById("tabCommands").textContent = t.tabCommands;
  document.getElementById("tabExtensions").textContent = t.tabExtensions;
  document.getElementById("tabMonitor").textContent = t.tabMonitor;
  document.getElementById("tabSetup").textContent = t.tabSetup;
  document.getElementById("pingBtn").textContent = t.pingBtn;
  document.getElementById("lblScore").textContent = t.lblScore;
  document.getElementById("lblRisk").textContent = t.lblRisk;
  document.getElementById("lblPriv").textContent = t.lblPriv;
  document.getElementById("runAuditBtn").textContent = t.runAuditBtn;
  document.getElementById("fingerprintBtn").textContent = t.fingerprintBtn;
  document.getElementById("loadCmdsBtn").textContent = t.loadCmdsBtn;
  document.getElementById("runCmdBtn").textContent = t.runCmdBtn;
  document.getElementById("chromeAuditBtn").textContent = t.chromeAuditBtn;
  document.getElementById("diskAuditBtn").textContent = t.diskAuditBtn;
  document.getElementById("setupTitle").textContent = t.setupTitle;
  document.getElementById("setupDesc").textContent = t.setupDesc;
  document.getElementById("copyOriginBtn").textContent = t.copyOriginBtn;
  document.getElementById("monitorTitle").textContent = t.monitorTitle;
  document.getElementById("monitorDisclosure").textContent = t.monitorDisclosure;
  document.getElementById("monitorConsentText").textContent = t.monitorConsentText;
  document.getElementById("startMonitorBtn").textContent = t.startMonitorBtn;
  document.getElementById("stopMonitorBtn").textContent = t.stopMonitorBtn;
  const cmdOut = document.getElementById("cmdOutput");
  if (cmdOut && (cmdOut.textContent === TEXT.en.cmdPlaceholder || cmdOut.textContent === TEXT.fr.cmdPlaceholder)) {
    cmdOut.textContent = t.cmdPlaceholder;
  }
  if (!monitorActive) {
    document.getElementById("monitorStatus").textContent =
      monitorDisabledByPolicy ? t.monitorPolicyDisabled : t.monitorOff;
  }
}

function fmtMsg(template, ...args) {
  return template.replace(/\{(\d+)\}/g, (_m, idx) => String(args[Number(idx)] ?? ""));
}

function statusCodeFromResult(res) {
  const type = res?.type || "";
  if (type === "SUCCESS") return "PASS";
  if (type === "WARNING") return "WARN";
  if (type === "FAILURE") return "FAIL";
  return "ERROR";
}

function showError(msg) {
  const box = document.getElementById("auditErrorBox");
  box.textContent = msg || "";
  box.classList.toggle("hidden", !msg);
}

function showMonitorError(msg) {
  const box = document.getElementById("monitorError");
  box.textContent = msg || "";
  box.classList.toggle("hidden", !msg);
}

function connectLifecyclePort(forceReplace = false) {
  if (monitorLifecyclePort && !forceReplace) return;
  const previousPort = monitorLifecyclePort;
  const portName = Number.isInteger(panelWindowId)
    ? `sidepanel-monitor:${panelWindowId}`
    : "sidepanel-monitor";
  const port = chrome.runtime.connect({ name: portName });
  monitorLifecyclePort = port;
  if (previousPort && previousPort !== port) {
    try {
      previousPort.disconnect();
    } catch {
      // ignore
    }
  }
  port.onDisconnect.addListener(() => {
    if (monitorLifecyclePort !== port) return;
    monitorLifecyclePort = null;
    if (!monitorActive) return;
    // Reconnect synchronously across Chrome MV3's 5-minute forced port cutoff, then verify session state
    try {
      connectLifecyclePort();
    } catch {
      // ignore
    }
    void sendBg("GET_SCREEN_MONITOR_STATE")
      .then((state) => {
        const ownedByOtherWindow =
          Number.isInteger(panelWindowId)
          && Number.isInteger(state?.windowId)
          && state.windowId !== panelWindowId;
        if ((!state?.active || ownedByOtherWindow) && monitorActive) {
          setMonitorActive(false);
          document.getElementById("monitorConsent").checked = false;
        }
      })
      .catch(() => {
        if (monitorActive) {
          setMonitorActive(false);
          document.getElementById("monitorConsent").checked = false;
        }
      });
  });
}

function rotateLifecyclePort() {
  if (!monitorActive) return;
  // Open replacement port before disconnecting previous port so activeMonitorPorts never drops to zero
  connectLifecyclePort(true);
}

function sendMonitorHeartbeat() {
  if (!monitorActive) return;
  if (monitorLifecyclePort) {
    try {
      monitorLifecyclePort.postMessage({ type: "HEARTBEAT" });
    } catch {
      // ignore
    }
  }
  void sendBg("MONITOR_HEARTBEAT", { windowId: panelWindowId }).catch(() => {});
}

function disconnectLifecyclePort() {
  if (monitorLifecyclePort) {
    const port = monitorLifecyclePort;
    monitorLifecyclePort = null;
    try {
      port.disconnect();
    } catch {
      // ignore
    }
  }
}

function setMonitorActive(active) {
  monitorSessionGen += 1;
  monitorActive = active;
  document.getElementById("startMonitorBtn").classList.toggle("hidden", active);
  document.getElementById("stopMonitorBtn").classList.toggle("hidden", !active);
  document.getElementById("monitorConsent").disabled = active || !panelInitReady || monitorDisabledByPolicy;
  document.getElementById("startMonitorBtn").disabled =
    active || !panelInitReady || monitorDisabledByPolicy || !document.getElementById("monitorConsent").checked;
  if (monitorDisabledByPolicy && !active) {
    document.getElementById("monitorStatus").textContent = TEXT[lang].monitorPolicyDisabled;
  } else {
    document.getElementById("monitorStatus").textContent = active ? TEXT[lang].monitorActive : TEXT[lang].monitorOff;
  }
  if (monitorTimer) {
    clearInterval(monitorTimer);
    monitorTimer = null;
  }
  if (monitorHeartbeatTimer) {
    clearInterval(monitorHeartbeatTimer);
    monitorHeartbeatTimer = null;
  }
  if (monitorPortRotateTimer) {
    clearInterval(monitorPortRotateTimer);
    monitorPortRotateTimer = null;
  }
  if (active) {
    monitorBusy = false;
    lastScreenshotHash = null;
    connectLifecyclePort();
    monitorTimer = setInterval(runMonitorCheck, 5000);
    monitorHeartbeatTimer = setInterval(sendMonitorHeartbeat, 15000);
    // Proactively rotate before Chrome MV3's 5-minute runtime.Port hard cutoff
    monitorPortRotateTimer = setInterval(rotateLifecyclePort, 240000);
  } else {
    monitorBusy = false;
    lastScreenshotHash = null;
    disconnectLifecyclePort();
  }
}

async function sha256Base64(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function compressScreenshot(dataUrl) {
  const image = new Image();
  await new Promise((resolve, reject) => {
    image.onload = resolve;
    image.onerror = () => reject(new Error("Could not decode the captured tab image."));
    image.src = dataUrl;
  });

  let scale = Math.min(1, 1280 / Math.max(image.naturalWidth, image.naturalHeight));
  for (let attempt = 0; attempt < 5; attempt++) {
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(image.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(image.naturalHeight * scale));
    const context = canvas.getContext("2d", { alpha: false });
    if (!context) throw new Error("Could not prepare the screenshot for analysis.");
    context.drawImage(image, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.62));
    if (!blob) throw new Error("Could not compress the screenshot.");
    if (blob.size <= 500 * 1024) {
      const compressedDataUrl = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = () => reject(new Error("Could not read the compressed screenshot."));
        reader.readAsDataURL(blob);
      });
      return {
        imageMimeType: "image/jpeg",
        imageData: String(compressedDataUrl).split(",", 2)[1]
      };
    }
    scale *= 0.75;
  }
  throw new Error("Screenshot is too large to send safely. Reduce the browser window size and try again.");
}

function renderMonitorAssessment(assessment) {
  const container = document.getElementById("monitorFindings");
  container.replaceChildren();
  if (!assessment?.riskDetected) {
    document.getElementById("monitorStatus").textContent = TEXT[lang].monitorCompleted;
    return;
  }

  const card = document.createElement("article");
  card.className = "rule-item";
  const heading = document.createElement("h3");
  heading.className = "monitor-risk-title";
  heading.textContent = assessment.title || TEXT[lang].monitorRisk;
  const metadata = document.createElement("div");
  metadata.className = "monitor-risk-meta";
  metadata.textContent = `${assessment.category} · ${assessment.severity} · ${TEXT[lang].monitorConfidence}: ${Math.round(assessment.confidence * 100)}%`;
  const summary = document.createElement("p");
  summary.className = "rule-msg";
  summary.textContent = assessment.summary || "";
  const recommendation = document.createElement("p");
  recommendation.className = "rule-msg";
  recommendation.textContent = `${TEXT[lang].monitorRecommendation}: ${assessment.recommendedAction || ""}`;
  card.append(heading, metadata, summary, recommendation);
  container.appendChild(card);
  document.getElementById("monitorStatus").textContent = TEXT[lang].monitorRisk;
}

async function runMonitorCheck() {
  if (!monitorActive || monitorBusy) return;
  if (document.visibilityState !== "visible") {
    document.getElementById("monitorStatus").textContent = TEXT[lang].monitorPaused;
    return;
  }

  const sessionGen = monitorSessionGen;
  monitorBusy = true;
  try {
    showMonitorError("");
    document.getElementById("monitorStatus").textContent = TEXT[lang].monitorCapturing;
    const capture = await sendBg("CAPTURE_MONITORED_TAB", { windowId: panelWindowId });
    if (!monitorActive || sessionGen !== monitorSessionGen) return;
    if (capture.skipped) {
      document.getElementById("monitorStatus").textContent = TEXT[lang].monitorPaused;
      return;
    }
    const image = await compressScreenshot(capture.screenshot);
    if (!monitorActive || sessionGen !== monitorSessionGen) return;

    const frameHash = await sha256Base64(image.imageData);
    if (!monitorActive || sessionGen !== monitorSessionGen) return;
    if (frameHash === lastScreenshotHash) {
      document.getElementById("monitorStatus").textContent = TEXT[lang].monitorUnchanged;
      return;
    }

    const result = await sendBg("NATIVE_REQUEST", {
      action: "ANALYZE_SCREENSHOT",
      windowId: panelWindowId,
      imageMimeType: image.imageMimeType,
      imageData: image.imageData
    });
    if (!monitorActive || sessionGen !== monitorSessionGen) return;
    if (result.skipped) {
      document.getElementById("monitorStatus").textContent = TEXT[lang].monitorPaused;
      return;
    }
    lastScreenshotHash = frameHash;
    monitorConsecutiveErrors = 0;
    renderMonitorAssessment(result.payload);
  } catch (err) {
    if (sessionGen !== monitorSessionGen) return;
    const message = err?.message || String(err);
    monitorConsecutiveErrors += 1;
    const isFatal =
      /disabled|consented monitoring session|another browser window|not configured|DPAPI|chmod 600/i.test(message)
      || monitorConsecutiveErrors >= 3;
    if (isFatal && monitorActive) {
      await stopScreenMonitor();
    }
    showMonitorError(message);
  } finally {
    if (sessionGen === monitorSessionGen) {
      monitorBusy = false;
    }
  }
}

async function startScreenMonitor() {
  if (!document.getElementById("monitorConsent").checked || monitorDisabledByPolicy) return;
  let permissionGranted = false;
  try {
    showMonitorError("");
    const preCandidate = candidateMonitorTab;
    if (!preCandidate || !Number.isInteger(preCandidate.tabId)) {
      void refreshCandidateMonitorTab();
      throw new Error(TEXT[lang].monitorNeedHttpPage);
    }
    if (preCandidate.origin === null && chrome.permissions?.contains) {
      // If `tabs` is not yet granted, `tab.url` is hidden until permissions.request succeeds below.
    }
    // Request optional `tabs` + `<all_urls>` synchronously as the first await inside the user click gesture
    // so Chromium's captureVisibleTab succeeds across navigations while software locks the origin,
    // and both permissions are revoked immediately when monitoring stops.
    if (chrome.permissions?.request) {
      const granted = await chrome.permissions.request({
        permissions: ["tabs"],
        origins: ["<all_urls>"]
      });
      if (!granted) {
        throw new Error(TEXT[lang].monitorPermissionDenied);
      }
      permissionGranted = true;
    }

    const queryOpts = Number.isInteger(panelWindowId)
      ? { active: true, windowId: panelWindowId }
      : { active: true, lastFocusedWindow: true };
    const postTabs = await chrome.tabs.query(queryOpts);
    const activeTab = postTabs?.[0];
    if (!activeTab || !Number.isInteger(activeTab.id)) {
      throw new Error(TEXT[lang].monitorNeedHttpPage);
    }
    if (preCandidate && Number.isInteger(preCandidate.tabId) && activeTab.id !== preCandidate.tabId) {
      throw new Error(TEXT[lang].monitorTabChanged);
    }
    let expectedOrigin = null;
    if (typeof activeTab.url === "string" && /^https?:\/\//i.test(activeTab.url)) {
      try {
        expectedOrigin = new URL(activeTab.url).origin;
      } catch {
        expectedOrigin = null;
      }
    }
    if (!expectedOrigin) {
      throw new Error(TEXT[lang].monitorNeedHttpPage);
    }
    if (preCandidate?.origin && expectedOrigin !== preCandidate.origin) {
      throw new Error(TEXT[lang].monitorOriginChanged);
    }
    const expectedTabId = activeTab.id;

    const decisionHost = await sendBg("DECISION_REQUEST", { action: "PING" });
    if (!decisionHost.payload?.geminiConfigured) {
      throw new Error(TEXT[lang].monitorNoKey);
    }
    const session = await sendBg("START_SCREEN_MONITOR", {
      expectedTabId,
      expectedOrigin,
      windowId: panelWindowId
    });
    monitorConsecutiveErrors = 0;
    setMonitorActive(true);
    if (session?.origin) {
      document.getElementById("monitorStatus").textContent = `${TEXT[lang].monitorActive} (${session.origin})`;
    }
    await runMonitorCheck();
  } catch (err) {
    if (permissionGranted) {
      await sendBg("STOP_SCREEN_MONITOR", { windowId: panelWindowId }).catch(() => {});
    }
    showMonitorError(err.message);
  }
}

async function stopScreenMonitor() {
  if (monitorTimer) {
    clearInterval(monitorTimer);
    monitorTimer = null;
  }
  try {
    await sendBg("STOP_SCREEN_MONITOR", { windowId: panelWindowId });
  } catch (err) {
    showMonitorError(err.message);
  }
  setMonitorActive(false);
  document.getElementById("monitorConsent").checked = false;
}

function renderAuditReport(report) {
  lastRenderedReport = report;
  showError("");
  document.getElementById("valScore").textContent = `${report.globalScore} / 100`;
  const rawRisk = report.riskLevel || "";
  document.getElementById("valRisk").textContent = RISK_LABELS[lang]?.[rawRisk] || rawRisk || "—";
  document.getElementById("valPriv").textContent = report.endpoint?.elevated ? TEXT[lang].elevated : TEXT[lang].standard;

  const container = document.getElementById("rulesContainer");
  container.replaceChildren();
  for (const ev of report.evaluations || []) {
    const rawId = ev.definition?.id || "";
    const shortCode = /^R\d{2}/.test(rawId) ? rawId.slice(0, 3) : rawId;
    const ruleName = RULE_TITLES[lang]?.[shortCode];
    const status = statusCodeFromResult(ev.result);
    const item = document.createElement("div");
    item.className = "rule-item";

    const head = document.createElement("div");
    head.className = "rule-head";
    const title = document.createElement("span");
    title.textContent = ruleName
      ? `${shortCode} — ${ruleName} (${ev.definition?.cisControlRef || ""})`
      : `${rawId} (${ev.definition?.cisControlRef || ""})`;
    const badge = document.createElement("span");
    badge.className = `status-tag status-${status}`;
    badge.textContent = status;
    head.append(title, badge);

    const msg = document.createElement("div");
    msg.className = "rule-msg";
    msg.textContent = ev.result?.message || "";

    item.append(head, msg);
    container.appendChild(item);
  }
}

async function pingHost() {
  const statusEl = document.getElementById("hostStatusText");
  try {
    const res = await sendBg("NATIVE_REQUEST", { action: "PING" });
    statusEl.textContent = `${TEXT[lang].hostConnected} · v${res.payload.appVersion} · Java ${res.payload.javaVersion}`;
  } catch (err) {
    statusEl.textContent = `${TEXT[lang].hostUnreachable}: ${err.message}`;
  }
}

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`panel-${btn.dataset.tab}`).classList.add("active");
  });
});

document.getElementById("langBtn").addEventListener("click", async () => {
  lang = lang === "en" ? "fr" : "en";
  await chrome.storage.local.set({ preferredLang: lang });
  applyLocale();
  if (lastRenderedReport) {
    renderAuditReport(lastRenderedReport);
  }
  if (document.getElementById("cmdSelect").options.length > 0) {
    await loadAllowlistedCommands(true);
  }
  await pingHost();
});

document.getElementById("pingBtn").addEventListener("click", pingHost);
document.getElementById("monitorConsent").addEventListener("change", (event) => {
  document.getElementById("startMonitorBtn").disabled =
    !panelInitReady || monitorDisabledByPolicy || !event.currentTarget.checked;
  if (event.currentTarget.checked) {
    void refreshCandidateMonitorTab();
  }
});
document.getElementById("startMonitorBtn").addEventListener("click", startScreenMonitor);
document.getElementById("stopMonitorBtn").addEventListener("click", stopScreenMonitor);

document.getElementById("runAuditBtn").addEventListener("click", async (event) => {
  const btn = event.currentTarget;
  btn.disabled = true;
  btn.textContent = TEXT[lang].runningAudit;
  try {
    showError("");
    const res = await sendBg("NATIVE_REQUEST", { action: "RUN_AUDIT" });
    renderAuditReport(res.payload);
  } catch (err) {
    showError(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = TEXT[lang].runAuditBtn;
  }
});

document.getElementById("fingerprintBtn").addEventListener("click", async () => {
  try {
    showError("");
    const res = await sendBg("NATIVE_REQUEST", { action: "GET_HARDWARE_FINGERPRINT" });
    const ep = res.payload;
    document.getElementById("valPriv").textContent = ep.elevated ? TEXT[lang].elevated : TEXT[lang].standard;
    const container = document.getElementById("rulesContainer");
    const pre = document.createElement("pre");
    pre.className = "terminal";
    pre.textContent = JSON.stringify(ep, null, 2);
    container.replaceChildren(pre);
  } catch (err) {
    showError(err.message);
  }
});

async function loadAllowlistedCommands(preserveSelection = false) {
  const out = document.getElementById("cmdOutput");
  const select = document.getElementById("cmdSelect");
  const prevValue = preserveSelection ? select.value : "";
  try {
    const res = await sendBg("NATIVE_REQUEST", { action: "LIST_COMMANDS" });
    select.replaceChildren();
    for (const cmd of res.payload || []) {
      const opt = document.createElement("option");
      opt.value = cmd.id;
      opt.textContent = `${cmd.id} — ${cmd.title || cmd.cisRef} (${cmd.requiresElevation ? "ADMIN" : "USER"})`;
      if (cmd.description) {
        opt.title = cmd.description;
      }
      select.appendChild(opt);
    }
    if (prevValue && Array.from(select.options).some((o) => o.value === prevValue)) {
      select.value = prevValue;
    }
    if (!preserveSelection) {
      out.textContent = fmtMsg(TEXT[lang].loadedCmds, res.payload.length);
    }
  } catch (err) {
    if (!preserveSelection) {
      out.textContent = `Error: ${err.message}`;
    }
  }
}

document.getElementById("loadCmdsBtn").addEventListener("click", () => {
  void loadAllowlistedCommands(false);
});

document.getElementById("runCmdBtn").addEventListener("click", async (event) => {
  const cmdId = document.getElementById("cmdSelect").value;
  const out = document.getElementById("cmdOutput");
  const btn = event.currentTarget;
  if (!cmdId) return;
  btn.disabled = true;
  btn.textContent = TEXT[lang].runningCmd;
  try {
    const res = await sendBg("NATIVE_REQUEST", { action: "RUN_COMMAND", commandId: cmdId });
    const r = res.payload;
    out.textContent = `[${r.commandId}] $ ${r.executedCommand}\nExit=${r.exitCode} (${r.durationMs}ms)\nAnomalies=${JSON.stringify(r.detectedAnomalies)}\n\n${r.stdout || ""}${r.stderr ? "\n--- STDERR ---\n" + r.stderr : ""}`;
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
  } finally {
    btn.disabled = false;
    btn.textContent = TEXT[lang].runCmdBtn;
  }
});

document.getElementById("chromeAuditBtn").addEventListener("click", async () => {
  const list = document.getElementById("extList");
  const summary = document.getElementById("extSummary");
  try {
    const audit = await sendBg("CHROME_MANAGEMENT_AUDIT");
    summary.textContent = fmtMsg(TEXT[lang].chromeExtSummary, audit.totalExtensions, audit.highRiskCount, audit.sideloadedCount);
    list.replaceChildren();
    for (const f of audit.findings) {
      const card = document.createElement("div");
      card.className = "rule-item";
      const head = document.createElement("div");
      head.className = "rule-head";
      const name = document.createElement("span");
      name.textContent = `${f.name} (${f.version})${f.isSelf ? " [AuditCraft]" : ""}`;
      const tag = document.createElement("span");
      tag.className = `status-tag status-${f.severity}`;
      tag.textContent = f.severity;
      head.append(name, tag);
      const msg = document.createElement("div");
      msg.className = "rule-msg";
      msg.textContent = `${f.installType} · perms: ${f.highRiskPermissions.join(", ") || "none"}`;
      card.append(head, msg);
      list.appendChild(card);
    }
  } catch (err) {
    summary.textContent = err.message;
  }
});

document.getElementById("diskAuditBtn").addEventListener("click", async () => {
  const list = document.getElementById("extList");
  const summary = document.getElementById("extSummary");
  try {
    const res = await sendBg("NATIVE_REQUEST", { action: "RUN_BROWSER_AUDIT" });
    const s = res.payload;
    summary.textContent = fmtMsg(TEXT[lang].diskExtSummary, s.profilesScanned, s.totalExtensions, s.highRiskCount, s.sideloadedCount);
    list.replaceChildren();
    for (const f of s.findings || []) {
      const card = document.createElement("div");
      card.className = "rule-item";
      const head = document.createElement("div");
      head.className = "rule-head";
      const name = document.createElement("span");
      const disabledTag = f.enabled === false ? (lang === "fr" ? " [DÉSACTIVÉ]" : " [DISABLED]") : "";
      name.textContent = `${f.browser}/${f.profile} :: ${f.name}${disabledTag}`;
      const tag = document.createElement("span");
      tag.className = `status-tag status-${f.riskSeverity}`;
      tag.textContent = f.riskSeverity;
      head.append(name, tag);
      const msg = document.createElement("div");
      msg.className = "rule-msg";
      msg.textContent = `sideloaded=${f.sideloadedOrUnpacked} · perms: ${(f.highRiskPermissions || []).join(", ") || "none"}`;
      card.append(head, msg);
      list.appendChild(card);
    }
  } catch (err) {
    summary.textContent = err.message;
  }
});

document.getElementById("copyOriginBtn").addEventListener("click", async (event) => {
  const btn = event.currentTarget;
  const origin = document.getElementById("originCode").textContent;
  try {
    await navigator.clipboard.writeText(origin);
    btn.textContent = TEXT[lang].copiedBtn;
    setTimeout(() => {
      btn.textContent = TEXT[lang].copyOriginBtn;
    }, 1500);
  } catch (err) {
    showError(`Clipboard unavailable: ${err?.message || "permission denied"}`);
  }
});

(async function init() {
  try {
    const win = await chrome.windows.getCurrent();
    if (win && Number.isInteger(win.id)) {
      panelWindowId = win.id;
    }
  } catch {
    // ignore
  }
  await refreshCandidateMonitorTab();
  const prefs = await chrome.storage.local.get(["preferredLang", "lastAuditReport"]);
  if (prefs?.preferredLang === "fr" || prefs?.preferredLang === "en") {
    lang = prefs.preferredLang;
  }
  applyLocale();
  try {
    const meta = await sendBg("GET_EXTENSION_META");
    document.getElementById("originCode").textContent = meta.allowedOrigin;
  } catch {
    document.getElementById("originCode").textContent = `chrome-extension://${chrome.runtime?.id || "EXTENSION_ID"}/`;
  }
  if (prefs?.lastAuditReport) {
    renderAuditReport(prefs.lastAuditReport);
  }
  try {
    const managed = await chrome.storage.managed?.get("disableAiMonitor");
    monitorDisabledByPolicy = managed?.disableAiMonitor === true;
  } catch {
    monitorDisabledByPolicy = false;
  }
  // Stop any orphaned monitor session belonging strictly to THIS window without disturbing other windows
  const existingState = await sendBg("GET_SCREEN_MONITOR_STATE").catch(() => null);
  if (existingState?.active && (panelWindowId === null || existingState.windowId === panelWindowId)) {
    await sendBg("STOP_SCREEN_MONITOR", { windowId: panelWindowId }).catch(() => {});
  }
  panelInitReady = true;
  setMonitorActive(false);
  await pingHost();
})();

window.addEventListener("pagehide", () => {
  if (monitorTimer) clearInterval(monitorTimer);
  if (monitorHeartbeatTimer) clearInterval(monitorHeartbeatTimer);
  if (monitorPortRotateTimer) clearInterval(monitorPortRotateTimer);
  if (monitorActive) {
    if (monitorLifecyclePort) {
      try {
        monitorLifecyclePort.postMessage({ type: "PANEL_CLOSING" });
      } catch {
        // ignore
      }
    }
    try {
      chrome.runtime.sendMessage({ type: "STOP_SCREEN_MONITOR", payload: { windowId: panelWindowId } });
    } catch {
      // ignore
    }
  }
  disconnectLifecyclePort();
});
