package ma.ormvaa.cyberaudit.model;

import java.time.Instant;

/**
 * Historical audit snapshot entry used for session history and delta comparison.
 */
public record ScanHistoryEntry(
        String reportId,
        Instant timestamp,
        boolean simulated,
        int score,
        Integer deltaFromPrevious,
        RiskLevel riskLevel,
        long durationMs,
        int passedCount,
        int warningCount,
        int failedCount,
        int errorCount,
        AuditReport snapshot) {
}

