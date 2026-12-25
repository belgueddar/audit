// AuditCraft Companion — Chrome MV3 Service Worker (ES Module)
// Communicates with Java 25 NativeMessagingHost (`ma.ormvaa.cyberaudit.host`)
// and Python Gemini Decision Host (`ma.ormvaa.cyberaudit.decision`).

import {
  MAX_MONITOR_SESSION_MS,
  MONITOR_WATCHDOG_PERIOD_MINUTES,
  buildActiveTabQuery,
  getNativeHostNameForRequest,
  getNativeRequestTimeoutMs,
  isAllowedDecisionDirectRequest,
  isAllowedMonitorTab,
  matchesSessionWindow,
  shouldExpireMonitorSession,
  shouldNotifyAssessment,
  validateStartTabMatch
} from "./monitoringPolicy.js";

const NATIVE_HOST_NAME = "ma.ormvaa.cyberaudit.host";
const DECISION_HOST_NAME = "ma.ormvaa.cyberaudit.decision";
const MONITOR_SESSION_KEY = "screenMonitorSession";
const MONITOR_EXPIRY_ALARM = "ormvaa-monitor-expiry";
const MONITOR_WATCHDOG_ALARM = "ormvaa-monitor-watchdog";
const NOTIFICATION_TIMES_KEY = "screenMonitorNotificationTimes";
const NOTIFICATION_COOLDOWN_MS = 2 * 60 * 1000;
const NATIVE_PORT_IDLE_MS = 2 * 60 * 1000;
const PORT_RECONNECT_GRACE_MS = 6 * 1000;
const HEARTBEAT_STALE_MS = 25 * 1000;
const MAX_NATIVE_QUEUE_DEPTH = 16;

const HIGH_RISK_PERMISSIONS = new Set([
  "<all_urls>",
  "*://*/*",
  "http://*/*",
  "https://*/*",
  "webRequestBlocking",
  "declarativeNetRequestWithHostAccess",
  "debugger",
  "cookies",
  "nativeMessaging",
  "clipboardRead",
  "management",
  "proxy",
  "privacy",
  "browsingData"
]);

chrome.runtime.onInstalled.addListener(async () => {
  await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: false });
  await chrome.alarms.clear("ormvaa-periodic-ping").catch(() => {});
  await stopMonitorSession();
});

chrome.runtime.onStartup.addListener(async () => {
  await chrome.alarms.clear("ormvaa-periodic-ping").catch(() => {});
  await stopMonitorSession();
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === MONITOR_EXPIRY_ALARM) {
    await stopMonitorSession();
    return;
  }
  if (alarm.name === MONITOR_WATCHDOG_ALARM) {
    const stored = await chrome.storage.session.get(MONITOR_SESSION_KEY);
    const session = stored[MONITOR_SESSION_KEY] || null;
    const lastSeen = session?.lastHeartbeatAt || session?.startedAt || 0;
    const heartbeatStale = Date.now() - lastSeen > HEARTBEAT_STALE_MS;
    if (!session || shouldExpireMonitorSession(session) || (!hasActivePortForSession(session) && heartbeatStale)) {
      await stopMonitorSession();
    }
  }
});

/**
 * Persistent chrome.runtime.connectNative() client with FIFO serialization,
 * idle disconnect, and per-request timeout recovery (prevents permanent deadlocks).
 */
function createPersistentNativeClient(hostName, displayName) {
  let port = null;
  let inFlight = null;
  let idleTimer = null;
  let requestTimer = null;
  const queue = [];

  function clearIdleTimer() {
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  }

  function clearRequestTimer() {
    if (requestTimer !== null) {
      clearTimeout(requestTimer);
      requestTimer = null;
    }
  }

  function disconnectPortQuietly() {
    const active = port;
    port = null;
    if (active) {
      try {
        active.disconnect();
      } catch {
        // ignore
      }
    }
  }

  function scheduleIdleDisconnect() {
    clearIdleTimer();
    idleTimer = setTimeout(() => {
      if (!inFlight && queue.length === 0 && port) {
        disconnectPortQuietly();
      }
    }, NATIVE_PORT_IDLE_MS);
  }

  function failAll(errorMessage) {
    clearIdleTimer();
    clearRequestTimer();
    const err = new Error(errorMessage);
    if (inFlight) {
      const current = inFlight;
      inFlight = null;
      current.reject(err);
    }
    while (queue.length > 0) {
      queue.shift().reject(err);
    }
  }

  function ensureConnected() {
    if (port) return port;
    const nextPort = chrome.runtime.connectNative(hostName);
    nextPort.onMessage.addListener((response) => {
      if (port !== nextPort) {
        return;
      }
      clearRequestTimer();
      const current = inFlight;
      inFlight = null;
      if (current) {
        if (!response) {
          current.reject(new Error(`Empty response from ${displayName}.`));
        } else if (!response.ok) {
          current.reject(new Error(response.error || `${displayName} reported failure.`));
        } else {
          current.resolve(response);
        }
      }
      flush();
    });
    nextPort.onDisconnect.addListener(() => {
      const msg = chrome.runtime.lastError?.message || `${displayName} disconnected unexpectedly.`;
      if (port !== nextPort) {
        return;
      }
      port = null;
      failAll(msg);
    });
    port = nextPort;
    return port;
  }

  function flush() {
    if (inFlight) return;
    if (queue.length === 0) {
      scheduleIdleDisconnect();
      return;
    }
    clearIdleTimer();
    const item = queue.shift();
    inFlight = item;
    try {
      const activePort = ensureConnected();
      const timeoutMs = getNativeRequestTimeoutMs(item.request);
      requestTimer = setTimeout(() => {
        if (inFlight === item) {
          inFlight = null;
          disconnectPortQuietly();
          item.reject(new Error(`${displayName} timed out after ${timeoutMs / 1000}s.`));
          flush();
        }
      }, timeoutMs);
      activePort.postMessage(item.request);
    } catch (err) {
      disconnectPortQuietly();
      failAll(err?.message || String(err));
    }
  }

  return function send(request) {
    return new Promise((resolve, reject) => {
      if (queue.length >= MAX_NATIVE_QUEUE_DEPTH) {
        reject(new Error(`${displayName} request queue is full (${MAX_NATIVE_QUEUE_DEPTH}). Try again shortly.`));
        return;
      }
      queue.push({ request, resolve, reject });
      flush();
    });
  };
}

const sendNativeRequest = createPersistentNativeClient(NATIVE_HOST_NAME, "Native Messaging Host");
const sendDecisionNativeRequest = createPersistentNativeClient(DECISION_HOST_NAME, "Python Decision host");

async function sendRoutedNativeRequest(request) {
  const hostName = getNativeHostNameForRequest(
    request,
    NATIVE_HOST_NAME,
    DECISION_HOST_NAME
  );
  return hostName === DECISION_HOST_NAME
    ? sendDecisionNativeRequest(request)
    : sendNativeRequest(request);
}

async function isAiMonitorDisabledByPolicy() {
  try {
    const managed = await chrome.storage.managed.get("disableAiMonitor");
    return managed?.disableAiMonitor === true;
  } catch {
    return false;
  }
}

async function setMonitorBadge(active) {
  try {
    await chrome.action.setBadgeText({ text: active ? "AI" : "" });
    if (active) {
      await chrome.action.setBadgeBackgroundColor({ color: "#b91c1c" });
    }
  } catch {
    // ignore if unavailable
  }
}

async function getMonitorSession() {
  const stored = await chrome.storage.session.get(MONITOR_SESSION_KEY);
  const session = stored[MONITOR_SESSION_KEY] || null;
  if (session && shouldExpireMonitorSession(session)) {
    await stopMonitorSession();
    return null;
  }
  return session;
}

const activeMonitorPorts = new Map();

function parseMonitorPortWindowId(portName) {
  if (typeof portName !== "string") return null;
  if (portName === "sidepanel-monitor") return null;
  if (portName.startsWith("sidepanel-monitor:")) {
    const parsed = Number.parseInt(portName.slice("sidepanel-monitor:".length), 10);
    return Number.isInteger(parsed) ? parsed : null;
  }
  return undefined;
}

function hasActivePortForSession(session) {
  if (activeMonitorPorts.size === 0) return false;
  if (!session || !Number.isInteger(session.windowId)) {
    return activeMonitorPorts.size > 0;
  }
  for (const winId of activeMonitorPorts.values()) {
    if (winId === null || winId === session.windowId) {
      return true;
    }
  }
  return false;
}

async function revokeAllOptionalPermissions(extraPatterns = []) {
  if (!chrome.permissions?.remove) return;
  // Revoke optional `<all_urls>` host access, optional `tabs` permission, and any legacy origin grants.
  const patterns = new Set(["<all_urls>", ...extraPatterns]);
  let revokeTabs = true;
  if (chrome.permissions?.getAll) {
    try {
      const granted = await chrome.permissions.getAll();
      for (const origin of granted?.origins || []) {
        patterns.add(origin);
      }
      revokeTabs = Array.isArray(granted?.permissions) && granted.permissions.includes("tabs");
    } catch {
      // ignore
    }
  }
  if (patterns.size > 0) {
    try {
      await chrome.permissions.remove({ origins: [...patterns] });
    } catch {
      for (const pattern of patterns) {
        try {
          await chrome.permissions.remove({ origins: [pattern] });
        } catch {
          // ignore ungranted patterns
        }
      }
    }
  }
  if (revokeTabs) {
    try {
      await chrome.permissions.remove({ permissions: ["tabs"] });
    } catch {
      // ignore if not currently granted
    }
  }
}

async function touchMonitorHeartbeat(callerWindowId = null) {
  const stored = await chrome.storage.session.get(MONITOR_SESSION_KEY);
  const session = stored[MONITOR_SESSION_KEY];
  if (session && !shouldExpireMonitorSession(session) && matchesSessionWindow(session, callerWindowId)) {
    session.lastHeartbeatAt = Date.now();
    await chrome.storage.session.set({ [MONITOR_SESSION_KEY]: session });
  }
}

async function stopMonitorSession() {
  const stored = await chrome.storage.session.get(MONITOR_SESSION_KEY);
  const existingSession = stored[MONITOR_SESSION_KEY] || null;
  await chrome.storage.session.remove(MONITOR_SESSION_KEY);
  await chrome.alarms.clear(MONITOR_EXPIRY_ALARM).catch(() => {});
  await chrome.alarms.clear(MONITOR_WATCHDOG_ALARM).catch(() => {});
  await setMonitorBadge(false);
  const extra = existingSession?.permissionPattern ? [existingSession.permissionPattern] : [];
  await revokeAllOptionalPermissions(extra);
}

async function reconcileOrphanedMonitorState() {
  const stored = await chrome.storage.session.get(MONITOR_SESSION_KEY);
  const session = stored[MONITOR_SESSION_KEY] || null;
  // Do NOT call stopMonitorSession() when session is null on routine MV3 worker wakes;
  // doing so races with sidepanel.js startScreenMonitor() between permissions.request() and START_SCREEN_MONITOR.
  if (!session) {
    return;
  }
  if (shouldExpireMonitorSession(session)) {
    await stopMonitorSession();
    return;
  }
  // Allow sidepanel port/heartbeat reconnection across MV3 service-worker idle wakes
  setTimeout(async () => {
    const latest = (await chrome.storage.session.get(MONITOR_SESSION_KEY))[MONITOR_SESSION_KEY] || null;
    if (!latest) return;
    const recentBeat = Date.now() - (latest.lastHeartbeatAt || 0) < PORT_RECONNECT_GRACE_MS;
    if (!hasActivePortForSession(latest) && !recentBeat) {
      await stopMonitorSession();
    }
  }, PORT_RECONNECT_GRACE_MS);
}

void reconcileOrphanedMonitorState();

const closingMonitorPorts = new WeakSet();

// Deterministic per-window cleanup with immediate revocation on explicit panel close
// and short grace window for Chrome MV3's 5-minute port rotation
chrome.runtime.onConnect.addListener((port) => {
  const portWindowId = parseMonitorPortWindowId(port.name);
  if (portWindowId === undefined) return;
  if (port.sender?.id !== chrome.runtime.id) {
    try {
      port.disconnect();
    } catch {
      // ignore
    }
    return;
  }
  activeMonitorPorts.set(port, portWindowId);
  void touchMonitorHeartbeat(portWindowId);
  port.onMessage.addListener((msg) => {
    if (msg?.type === "HEARTBEAT") {
      void touchMonitorHeartbeat(portWindowId);
    } else if (msg?.type === "PANEL_CLOSING") {
      closingMonitorPorts.add(port);
      activeMonitorPorts.delete(port);
      void (async () => {
        const stored = await chrome.storage.session.get(MONITOR_SESSION_KEY);
        const session = stored[MONITOR_SESSION_KEY] || null;
        if (session && matchesSessionWindow(session, portWindowId) && !hasActivePortForSession(session)) {
          await stopMonitorSession();
        }
      })();
    }
  });
  port.onDisconnect.addListener(() => {
    const wasExplicitClose = closingMonitorPorts.has(port);
    activeMonitorPorts.delete(port);
    if (wasExplicitClose) {
      void (async () => {
        const stored = await chrome.storage.session.get(MONITOR_SESSION_KEY);
        const session = stored[MONITOR_SESSION_KEY] || null;
        if (session && matchesSessionWindow(session, portWindowId) && !hasActivePortForSession(session)) {
          await stopMonitorSession();
        }
      })();
      return;
    }
    // Schedule an alarm-backed fallback check so MV3 worker suspension never leaves <all_urls> orphaned
    chrome.alarms.create(MONITOR_WATCHDOG_ALARM, {
      delayInMinutes: 0.1,
      periodInMinutes: MONITOR_WATCHDOG_PERIOD_MINUTES
    });
    setTimeout(async () => {
      const stored = await chrome.storage.session.get(MONITOR_SESSION_KEY);
      const session = stored[MONITOR_SESSION_KEY] || null;
      if (!session) return;
      const recentBeat = Date.now() - (session.lastHeartbeatAt || 0) < 1500;
      if (!hasActivePortForSession(session) && !recentBeat) {
        await stopMonitorSession();
      }
    }, 1500);
  });
});

async function getVisibleMonitoredTab(callerWindowId = null) {
  const session = await getMonitorSession();
  if (!session) {
    throw new Error("Start a consented monitoring session first.");
  }
  if (!matchesSessionWindow(session, callerWindowId)) {
    throw new Error("Monitoring session is active in another browser window.");
  }
  const [activeTab] = await chrome.tabs.query(buildActiveTabQuery(session.windowId));
  if (!isAllowedMonitorTab(activeTab, session)) {
    return null;
  }
  return activeTab;
}

async function notifyAssessment(assessment) {
  if (!shouldNotifyAssessment(assessment)) {
    return;
  }

  const key = `${assessment.category}:${assessment.severity}`;
  const stored = await chrome.storage.session.get(NOTIFICATION_TIMES_KEY);
  const times = stored[NOTIFICATION_TIMES_KEY] || {};
  const now = Date.now();
  if (now - (times[key] || 0) < NOTIFICATION_COOLDOWN_MS) {
    return;
  }
  times[key] = now;
  await chrome.storage.session.set({ [NOTIFICATION_TIMES_KEY]: times });

  try {
    await chrome.notifications.create(`opencyber-${key}`, {
      type: "basic",
      iconUrl: chrome.runtime.getURL("icons/icon128.png"),
      title: chrome.i18n.getMessage("possibleRiskTitle"),
      message: chrome.i18n.getMessage("possibleRiskMessage"),
      priority: 1
    });
  } catch {
    // Do not drop or fail the side-panel assessment if OS/policy blocks notifications
  }
}

function isBroadHostPermission(p) {
  return (
    p === "<all_urls>" ||
    p.startsWith("*://*") ||
    p.startsWith("http://*/") ||
    p.startsWith("https://*/") ||
    p.startsWith("ws://*/*") ||
    p.startsWith("wss://*/*") ||
    p.startsWith("file://")
  );
}

async function runChromeManagementSelfAudit() {
  const all = await chrome.management.getAll();
  const selfId = chrome.runtime.id;
  const findings = [];

  for (const ext of all) {
    if (ext.type !== "extension") continue;
    const isSelf = ext.id === selfId;
    const perms = new Set([...(ext.permissions || []), ...(ext.hostPermissions || [])]);
    const risky = [];
    let hasBroadHost = false;
    for (const p of perms) {
      if (isBroadHostPermission(p)) {
        hasBroadHost = true;
        risky.push(p);
      } else if (HIGH_RISK_PERMISSIONS.has(p)) {
        risky.push(p);
      }
    }
    const sideloaded = ext.installType === "development" || ext.installType === "sideload";
    if (sideloaded && !risky.includes("sideloaded_or_unpacked")) {
      risky.push("sideloaded_or_unpacked");
    }

    let severity = "LOW";
    if (isSelf) severity = "LOW";
    else if (sideloaded && risky.length > 1) severity = "CRITICAL";
    else if (
      sideloaded ||
      perms.has("debugger") ||
      perms.has("nativeMessaging") ||
      (hasBroadHost && (perms.has("cookies") || perms.has("webRequestBlocking")))
    ) {
      severity = "HIGH";
    } else if (risky.length > 0) {
      severity = "MEDIUM";
    }

    findings.push({
      id: ext.id,
      isSelf,
      name: ext.name,
      version: ext.version,
      enabled: ext.enabled,
      installType: ext.installType,
      sideloaded,
      highRiskPermissions: risky,
      severity
    });
  }

  findings.sort((a, b) => {
    const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    return (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9);
  });

  const enabledNonSelf = findings.filter((f) => !f.isSelf && f.enabled !== false);
  return {
    checkedAt: new Date().toISOString(),
    totalExtensions: findings.length,
    sideloadedCount: enabledNonSelf.filter((f) => f.sideloaded).length,
    highRiskCount: enabledNonSelf.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length,
    findings
  };
}

function assertFromSidePanel(sender, errorMessage) {
  if (sender?.url !== chrome.runtime.getURL("sidepanel/sidepanel.html")) {
    throw new Error(errorMessage);
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender?.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: "Unauthorized sender." });
    return false;
  }
  (async () => {
    try {
      if (message?.type === "DECISION_REQUEST") {
        assertFromSidePanel(sender, "Decision host checks can only be requested from the AuditCraft side panel.");
        if (!isAllowedDecisionDirectRequest(message.payload)) {
          throw new Error("Unsupported direct Decision host action.");
        }
        if (await isAiMonitorDisabledByPolicy()) {
          await stopMonitorSession();
          sendResponse({
            ok: true,
            data: {
              ok: true,
              action: "PING",
              payload: {
                status: "PONG",
                host: DECISION_HOST_NAME,
                disabled: true,
                geminiConfigured: false
              }
            }
          });
          return;
        }
        const res = await sendDecisionNativeRequest({ action: "PING" });
        sendResponse({ ok: true, data: res });
        return;
      }
      if (message?.type === "NATIVE_REQUEST") {
        let nativePayload = message.payload;
        if (message.payload?.action === "ANALYZE_SCREENSHOT") {
          assertFromSidePanel(sender, "Screenshot analysis can only be requested from the AuditCraft side panel.");
          if (await isAiMonitorDisabledByPolicy()) {
            await stopMonitorSession();
            throw new Error("AI tab monitoring is disabled by enterprise policy.");
          }
          const callerWinId = message.payload?.windowId;
          const tab = await getVisibleMonitoredTab(callerWinId);
          if (!tab) {
            sendResponse({ ok: true, data: { skipped: true } });
            return;
          }
          const { windowId: _ignoredWindowId, ...cleanPayload } = message.payload;
          nativePayload = cleanPayload;
        }
        const res = await sendRoutedNativeRequest(nativePayload);
        if (message.payload?.action === "RUN_AUDIT") {
          await chrome.storage.local.set({ lastAuditReport: res.payload, lastAuditAt: Date.now() });
        }
        if (message.payload?.action === "ANALYZE_SCREENSHOT") {
          const session = await getMonitorSession();
          if (session && matchesSessionWindow(session, message.payload?.windowId)) {
            await notifyAssessment(res.payload);
          }
        }
        sendResponse({ ok: true, data: res });
        return;
      }
      if (message?.type === "START_SCREEN_MONITOR") {
        assertFromSidePanel(sender, "Monitoring can only be started from the AuditCraft side panel.");
        if (await isAiMonitorDisabledByPolicy()) {
          throw new Error("AI tab monitoring is disabled by enterprise policy.");
        }
        const [tab] = await chrome.tabs.query(buildActiveTabQuery(message.payload?.windowId));
        const check = validateStartTabMatch(
          tab,
          message.payload?.expectedTabId,
          message.payload?.expectedOrigin
        );
        if (!check.ok) {
          throw new Error(check.error);
        }
        const now = Date.now();
        const expiresAt = now + MAX_MONITOR_SESSION_MS;
        await chrome.storage.session.set({
          [MONITOR_SESSION_KEY]: {
            tabId: check.tabId,
            windowId: check.windowId,
            origin: check.origin,
            permissionPattern: check.permissionPattern,
            startedAt: now,
            lastHeartbeatAt: now,
            expiresAt
          }
        });
        await chrome.alarms.clear(MONITOR_EXPIRY_ALARM).catch(() => {});
        await chrome.alarms.clear(MONITOR_WATCHDOG_ALARM).catch(() => {});
        chrome.alarms.create(MONITOR_EXPIRY_ALARM, { when: expiresAt });
        chrome.alarms.create(MONITOR_WATCHDOG_ALARM, { periodInMinutes: MONITOR_WATCHDOG_PERIOD_MINUTES });
        await setMonitorBadge(true);
        sendResponse({ ok: true, data: { active: true, origin: check.origin, expiresAt } });
        return;
      }
      if (message?.type === "STOP_SCREEN_MONITOR") {
        const targetWinId = message.payload?.windowId;
        if (Number.isInteger(targetWinId)) {
          const session = await getMonitorSession();
          if (session && session.windowId !== targetWinId) {
            sendResponse({ ok: true, data: { active: true, skippedOtherWindow: true } });
            return;
          }
        }
        await stopMonitorSession();
        sendResponse({ ok: true, data: { active: false } });
        return;
      }
      if (message?.type === "GET_SCREEN_MONITOR_STATE") {
        const session = await getMonitorSession();
        sendResponse({
          ok: true,
          data: {
            active: Boolean(session),
            windowId: session?.windowId ?? null,
            tabId: session?.tabId ?? null,
            origin: session?.origin || null,
            expiresAt: session?.expiresAt || null
          }
        });
        return;
      }
      if (message?.type === "MONITOR_HEARTBEAT") {
        assertFromSidePanel(sender, "Monitor heartbeats can only be sent from the AuditCraft side panel.");
        const callerWinId = message.payload?.windowId;
        await touchMonitorHeartbeat(callerWinId);
        const session = await getMonitorSession();
        sendResponse({ ok: true, data: { active: Boolean(session && matchesSessionWindow(session, callerWinId)) } });
        return;
      }
      if (message?.type === "CAPTURE_MONITORED_TAB") {
        assertFromSidePanel(sender, "Tab capture can only be requested from the AuditCraft side panel.");
        if (await isAiMonitorDisabledByPolicy()) {
          await stopMonitorSession();
          throw new Error("AI tab monitoring is disabled by enterprise policy.");
        }
        const callerWinId = message.payload?.windowId;
        await touchMonitorHeartbeat(callerWinId);
        const tabBefore = await getVisibleMonitoredTab(callerWinId);
        if (!tabBefore) {
          sendResponse({ ok: true, data: { skipped: true } });
          return;
        }
        const screenshot = await chrome.tabs.captureVisibleTab(tabBefore.windowId, {
          format: "jpeg",
          quality: 60
        });
        // Re-verify active tab & origin after captureVisibleTab resolves to prevent tab-switch TOCTOU leaks
        const tabAfter = await getVisibleMonitoredTab(callerWinId);
        if (!tabAfter || tabAfter.id !== tabBefore.id) {
          sendResponse({ ok: true, data: { skipped: true } });
          return;
        }
        sendResponse({ ok: true, data: { screenshot } });
        return;
      }
      if (message?.type === "CHROME_MANAGEMENT_AUDIT") {
        const audit = await runChromeManagementSelfAudit();
        sendResponse({ ok: true, data: audit });
        return;
      }
      if (message?.type === "GET_EXTENSION_META") {
        sendResponse({
          ok: true,
          data: {
            extensionId: chrome.runtime.id,
            version: chrome.runtime.getManifest().version,
            nativeHostName: NATIVE_HOST_NAME,
            decisionHostName: DECISION_HOST_NAME,
            allowedOrigin: `chrome-extension://${chrome.runtime.id}/`
          }
        });
        return;
      }
      sendResponse({ ok: false, error: "Unsupported message type." });
    } catch (err) {
      sendResponse({ ok: false, error: err.message || String(err) });
    }
  })();
  return true;
});
