export const MAX_MONITOR_SESSION_MS = 15 * 60 * 1000;
export const MONITOR_WATCHDOG_PERIOD_MINUTES = 0.5;
export const NATIVE_DEFAULT_TIMEOUT_MS = 65 * 1000;
export const NATIVE_AUDIT_TIMEOUT_MS = 180 * 1000;

export function extractHttpOrigin(url) {
  if (typeof url !== "string" || !/^https?:\/\//i.test(url)) {
    return null;
  }
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

export function originPermissionPattern(url) {
  const origin = extractHttpOrigin(url);
  return origin ? `${origin}/*` : null;
}

export function buildActiveTabQuery(windowId) {
  return Number.isInteger(windowId)
    ? { active: true, windowId }
    : { active: true, lastFocusedWindow: true };
}

export function getNativeRequestTimeoutMs(request) {
  return request?.action === "RUN_AUDIT"
    ? NATIVE_AUDIT_TIMEOUT_MS
    : NATIVE_DEFAULT_TIMEOUT_MS;
}

export function validateStartTabMatch(tab, expectedTabId, expectedOrigin) {
  const origin = extractHttpOrigin(tab?.url);
  const permissionPattern = originPermissionPattern(tab?.url);
  if (!tab || !Number.isInteger(tab.id) || !Number.isInteger(tab.windowId) || !origin || !permissionPattern) {
    return {
      ok: false,
      error: "Open a regular HTTP or HTTPS page before starting monitoring."
    };
  }
  if (
    (Number.isInteger(expectedTabId) && tab.id !== expectedTabId)
    || (typeof expectedOrigin === "string" && expectedOrigin && origin !== expectedOrigin)
  ) {
    return {
      ok: false,
      error: "The active tab changed while authorizing monitoring. Please start monitoring again on the intended tab."
    };
  }
  return {
    ok: true,
    tabId: tab.id,
    windowId: tab.windowId,
    origin,
    permissionPattern
  };
}

export function shouldExpireMonitorSession(session, now = Date.now()) {
  if (!session) return false;
  return typeof session.expiresAt !== "number" || now > session.expiresAt;
}

export function isAllowedMonitorTab(tab, session, now = Date.now()) {
  if (!tab || !session) return false;
  if (!Number.isInteger(tab.id) || !Number.isInteger(tab.windowId)) return false;
  if (tab.id !== session.tabId || tab.windowId !== session.windowId) return false;
  if (typeof session.expiresAt === "number" && now > session.expiresAt) return false;

  const origin = extractHttpOrigin(tab.url);
  if (!origin) return false;
  if (session.origin && origin !== session.origin) return false;
  return true;
}

export function matchesSessionWindow(session, callerWindowId) {
  if (!session) return false;
  if (!Number.isInteger(callerWindowId) || !Number.isInteger(session.windowId)) {
    return true;
  }
  return session.windowId === callerWindowId;
}

export function isAllowedDecisionDirectRequest(request) {
  return request?.action === "PING";
}

export function shouldNotifyAssessment(assessment) {
  return Boolean(
    assessment?.riskDetected
    && assessment.confidence >= 0.75
    && ["MEDIUM", "HIGH", "CRITICAL"].includes(assessment.severity)
  );
}

export function getNativeHostNameForRequest(request, javaHostName, decisionHostName) {
  return request?.action === "ANALYZE_SCREENSHOT"
    ? decisionHostName
    : javaHostName;
}
