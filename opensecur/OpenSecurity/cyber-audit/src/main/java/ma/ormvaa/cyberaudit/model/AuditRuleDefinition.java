package ma.ormvaa.cyberaudit.model;

/**
 * Static definition of an endpoint audit rule aligned with CIS v8 & DGSSI.
 */
public record AuditRuleDefinition(
        RuleId id,
        int weight,
        RuleCategory category,
        String cisControlRef,
        String dgssiRef,
        String titleKey,
        String descriptionKey,
        String remediationKey,
        String windowsCommandHint,
        String linuxCommandHint,
        boolean requiresElevation) {
}

