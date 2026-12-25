package ma.ormvaa.cyberaudit.model;

/**
 * Evaluation outcome for a single audit rule including duration and override provenance.
 */
public record AuditRuleEvaluation(
        AuditRuleDefinition definition,
        CheckResult result,
        long durationMs,
        boolean manualOverride,
        String probeStatus) {
}

