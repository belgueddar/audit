package ma.ormvaa.cyberaudit.model;

import java.util.List;

/**
 * Aggregated browser extension attack-surface summary across Chrome, Chromium, Edge, and Firefox.
 */
public record BrowserAuditSummary(
        int profilesScanned,
        int totalExtensions,
        int highRiskCount,
        int sideloadedCount,
        List<BrowserExtensionFinding> findings,
        List<String> errors) {
}

