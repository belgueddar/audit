const POPUP_TEXT = {
  en: {
    lblHost: "Native Host",
    lblLastScore: "Last Score",
    checking: "Checking...",
    online: "Online",
    offline: "Offline",
    openPanelBtn: "Open Audit Side Panel",
    quickExtBtn: "Quick Chrome Extension Check",
    winInit: "Window context initializing — click again.",
    openErr: "Unable to open side panel.",
    extSummary: (total, high, side) =>
      `Scanned ${total} extensions · High-risk: ${high} · Sideloaded: ${side}`
  },
  fr: {
    lblHost: "Hôte Natif",
    lblLastScore: "Dernier Score",
    checking: "Vérification...",
    online: "En ligne",
    offline: "Hors ligne",
    openPanelBtn: "Ouvrir le Panneau d'Audit",
    quickExtBtn: "Vérification Rapide Extensions",
    winInit: "Initialisation de la fenêtre — recliquez.",
    openErr: "Impossible d'ouvrir le panneau latéral.",
    extSummary: (total, high, side) =>
      `${total} extensions analysées · Risque élevé : ${high} · Non signées : ${side}`
  }
};

let lang = "en";
let currentWindowId = null;
let lastHostVersion = null;
let hostOnline = null;

chrome.windows.getCurrent()
  .then((win) => {
    if (win && Number.isInteger(win.id)) {
      currentWindowId = win.id;
    }
  })
  .catch(() => {});

function sendBg(type, payload) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ type, payload }, (res) => {
      if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
      if (!res?.ok) return reject(new Error(res?.error || "Error"));
      resolve(res.data);
    });
  });
}

function applyPopupLocale() {
  const t = POPUP_TEXT[lang];
  document.documentElement.lang = lang;
  document.getElementById("lblHost").textContent = t.lblHost;
  document.getElementById("lblLastScore").textContent = t.lblLastScore;
  document.getElementById("openPanelBtn").textContent = t.openPanelBtn;
  document.getElementById("quickExtBtn").textContent = t.quickExtBtn;
  if (hostOnline === true && lastHostVersion) {
    document.getElementById("hostState").textContent = `${t.online} (v${lastHostVersion})`;
  } else if (hostOnline === false) {
    document.getElementById("hostState").textContent = t.offline;
  } else {
    document.getElementById("hostState").textContent = t.checking;
  }
}

document.getElementById("popupLangBtn").addEventListener("click", async () => {
  lang = lang === "en" ? "fr" : "en";
  await chrome.storage.local.set({ preferredLang: lang });
  applyPopupLocale();
});

document.getElementById("openPanelBtn").addEventListener("click", () => {
  const out = document.getElementById("quickOut");
  if (!Number.isInteger(currentWindowId)) {
    out.textContent = POPUP_TEXT[lang].winInit;
    chrome.windows.getCurrent()
      .then((win) => {
        if (win && Number.isInteger(win.id)) currentWindowId = win.id;
      })
      .catch(() => {});
    return;
  }
  // Call sidePanel.open synchronously inside the click handler to preserve Chromium's user gesture
  chrome.sidePanel.open({ windowId: currentWindowId })
    .then(() => window.close())
    .catch((err) => {
      out.textContent = err?.message || POPUP_TEXT[lang].openErr;
    });
});

document.getElementById("quickExtBtn").addEventListener("click", async () => {
  const out = document.getElementById("quickOut");
  try {
    const audit = await sendBg("CHROME_MANAGEMENT_AUDIT");
    out.textContent = POPUP_TEXT[lang].extSummary(
      audit.totalExtensions,
      audit.highRiskCount,
      audit.sideloadedCount
    );
  } catch (err) {
    out.textContent = err.message;
  }
});

(async () => {
  const stored = await chrome.storage.local.get(["lastAuditReport", "preferredLang"]);
  if (stored?.preferredLang === "fr" || stored?.preferredLang === "en") {
    lang = stored.preferredLang;
  }
  applyPopupLocale();
  if (stored?.lastAuditReport) {
    document.getElementById("lastScore").textContent = `${stored.lastAuditReport.globalScore} / 100`;
  }
  try {
    const res = await sendBg("NATIVE_REQUEST", { action: "PING", locale: lang });
    hostOnline = true;
    lastHostVersion = res.payload.appVersion;
  } catch {
    hostOnline = false;
  }
  applyPopupLocale();
})();
