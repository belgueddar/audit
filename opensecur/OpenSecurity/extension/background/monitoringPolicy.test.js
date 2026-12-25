import test from "node:test";
import assert from "node:assert/strict";

import {
  NATIVE_AUDIT_TIMEOUT_MS,
  NATIVE_DEFAULT_TIMEOUT_MS,
  buildActiveTabQuery,
  getNativeHostNameForRequest,
  getNativeRequestTimeoutMs,
  isAllowedDecisionDirectRequest,
  isAllowedMonitorTab,
  matchesSessionWindow,
  originPermissionPattern,
  shouldExpireMonitorSession,
  shouldNotifyAssessment,
  validateStartTabMatch
} from "./monitoringPolicy.js";

test("monitoring enforces consented tab, window, origin lock, and session expiry", () => {
  const now = 1_700_000_000_000;
  const session = {
    tabId: 12,
    windowId: 4,
    origin: "https://example.test",
    expiresAt: now + 60_000
  };
  assert.equal(isAllowedMonitorTab({ id: 12, windowId: 4, url: "https://example.test/page" }, session, now), true);
  // Navigating to a different origin (e.g., webmail/banking) must block capture
  assert.equal(isAllowedMonitorTab({ id: 12, windowId: 4, url: "https://mail.corp.test/inbox" }, session, now), false);
  // Expired session must block capture
  assert.equal(isAllowedMonitorTab({ id: 12, windowId: 4, url: "https://example.test/page" }, session, now + 60_001), false);
  assert.equal(isAllowedMonitorTab({ id: 13, windowId: 4, url: "https://example.test" }, session, now), false);
  assert.equal(isAllowedMonitorTab({ id: 12, windowId: 5, url: "https://example.test" }, session, now), false);
  assert.equal(isAllowedMonitorTab({ id: 12, windowId: 4, url: "chrome://settings" }, session, now), false);
  assert.equal(isAllowedMonitorTab(null, session, now), false);
});

test("direct DECISION_REQUEST only allows PING", () => {
  assert.equal(isAllowedDecisionDirectRequest({ action: "PING" }), true);
  assert.equal(isAllowedDecisionDirectRequest({ action: "ANALYZE_SCREENSHOT" }), false);
  assert.equal(isAllowedDecisionDirectRequest(null), false);
});

test("notifications require a risk, supported severity, and confidence threshold", () => {
  assert.equal(shouldNotifyAssessment({
    riskDetected: true,
    severity: "HIGH",
    confidence: 0.75
  }), true);
  assert.equal(shouldNotifyAssessment({
    riskDetected: true,
    severity: "LOW",
    confidence: 0.99
  }), false);
  assert.equal(shouldNotifyAssessment({
    riskDetected: true,
    severity: "CRITICAL",
    confidence: 0.74
  }), false);
  assert.equal(shouldNotifyAssessment({
    riskDetected: false,
    severity: "HIGH",
    confidence: 1
  }), false);
});

test("screenshot requests route only to the Python Decision host", () => {
  assert.equal(
    getNativeHostNameForRequest(
      { action: "ANALYZE_SCREENSHOT" },
      "ma.ormvaa.cyberaudit.host",
      "ma.ormvaa.cyberaudit.decision"
    ),
    "ma.ormvaa.cyberaudit.decision"
  );
  assert.equal(
    getNativeHostNameForRequest(
      { action: "PING" },
      "ma.ormvaa.cyberaudit.host",
      "ma.ormvaa.cyberaudit.decision"
    ),
    "ma.ormvaa.cyberaudit.host"
  );
});

test("originPermissionPattern narrows host permissions to the active HTTP/HTTPS origin", () => {
  assert.equal(originPermissionPattern("https://portal.ormvaa.ma/admin?tab=1"), "https://portal.ormvaa.ma/*");
  assert.equal(originPermissionPattern("http://localhost:3000/dashboard"), "http://localhost:3000/*");
  assert.equal(originPermissionPattern("chrome://extensions"), null);
  assert.equal(originPermissionPattern("file:///etc/passwd"), null);
  assert.equal(originPermissionPattern(undefined), null);
});

test("validateStartTabMatch rejects tab switches and non-HTTP tabs before monitoring", () => {
  const valid = validateStartTabMatch(
    { id: 7, windowId: 2, url: "https://portal.ormvaa.ma/app" },
    7,
    "https://portal.ormvaa.ma"
  );
  assert.equal(valid.ok, true);
  assert.equal(valid.origin, "https://portal.ormvaa.ma");

  const switchedTab = validateStartTabMatch(
    { id: 9, windowId: 2, url: "https://portal.ormvaa.ma/app" },
    7,
    "https://portal.ormvaa.ma"
  );
  assert.equal(switchedTab.ok, false);

  const switchedOrigin = validateStartTabMatch(
    { id: 7, windowId: 2, url: "https://other.example/login" },
    7,
    "https://portal.ormvaa.ma"
  );
  assert.equal(switchedOrigin.ok, false);

  const internalPage = validateStartTabMatch({ id: 7, windowId: 2, url: "chrome://settings" }, 7, null);
  assert.equal(internalPage.ok, false);
});

test("buildActiveTabQuery, getNativeRequestTimeoutMs, and shouldExpireMonitorSession enforce lifecycle", () => {
  assert.deepEqual(buildActiveTabQuery(42), { active: true, windowId: 42 });
  assert.deepEqual(buildActiveTabQuery(null), { active: true, lastFocusedWindow: true });
  assert.deepEqual(buildActiveTabQuery(undefined), { active: true, lastFocusedWindow: true });

  assert.equal(getNativeRequestTimeoutMs({ action: "RUN_AUDIT" }), NATIVE_AUDIT_TIMEOUT_MS);
  assert.equal(getNativeRequestTimeoutMs({ action: "PING" }), NATIVE_DEFAULT_TIMEOUT_MS);
  assert.equal(getNativeRequestTimeoutMs(null), NATIVE_DEFAULT_TIMEOUT_MS);

  const now = 1_700_000_000_000;
  assert.equal(shouldExpireMonitorSession(null, now), false);
  assert.equal(shouldExpireMonitorSession({ expiresAt: now + 1000 }, now), false);
  assert.equal(shouldExpireMonitorSession({ expiresAt: now - 1 }, now), true);
  assert.equal(shouldExpireMonitorSession({}, now), true);
});

test("matchesSessionWindow prevents stale side panels in another window from hijacking capture", () => {
  const session = { tabId: 12, windowId: 4 };
  assert.equal(matchesSessionWindow(session, 4), true);
  assert.equal(matchesSessionWindow(session, 9), false);
  assert.equal(matchesSessionWindow(session, null), true);
  assert.equal(matchesSessionWindow(null, 4), false);
});



