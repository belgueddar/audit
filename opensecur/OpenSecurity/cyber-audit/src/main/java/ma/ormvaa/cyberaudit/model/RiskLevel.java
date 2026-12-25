package ma.ormvaa.cyberaudit.model;

/**
 * 4-threshold endpoint risk classification aligned with SOC scoring.
 */
public enum RiskLevel {
    CRITICAL("risk.critical"),
    HIGH_RISK("risk.high_risk"),
    MODERATE("risk.moderate"),
    EXCELLENT("risk.excellent");

    private final String i18nKey;

    RiskLevel(String i18nKey) {
        this.i18nKey = i18nKey;
    }

    public String getI18nKey() {
        return i18nKey;
    }

    public static RiskLevel fromScore(int score) {
        if (score >= 85) {
            return EXCELLENT;
        }
        if (score >= 65) {
            return MODERATE;
        }
        if (score >= 40) {
            return HIGH_RISK;
        }
        return CRITICAL;
    }
}

