package ma.ormvaa.cyberaudit.model;

/**
 * Live Virtual Thread scan progress update dispatched to UI listeners.
 */
public record ScanProgressEvent(
        int completedRules,
        int totalRules,
        RuleId currentRule,
        String currentRuleStatus,
        long elapsedMs,
        String threadInfo,
        boolean finished) {
}

