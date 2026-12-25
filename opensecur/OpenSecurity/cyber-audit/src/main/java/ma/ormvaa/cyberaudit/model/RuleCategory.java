package ma.ormvaa.cyberaudit.model;

/**
 * CIS Controls v8 & DGSSI domain categories for the 15 endpoint audit rules.
 */
public enum RuleCategory {
    IDENTITY_ACCESS("category.identity_access"),
    DATA_PROTECTION("category.data_protection"),
    NETWORK_PERIMETER("category.network_perimeter"),
    ENDPOINT_HARDENING("category.endpoint_hardening"),
    PATCH_APPLICATION("category.patch_application"),
    LOGGING_MONITORING("category.logging_monitoring");

    private final String i18nKey;

    RuleCategory(String i18nKey) {
        this.i18nKey = i18nKey;
    }

    public String getI18nKey() {
        return i18nKey;
    }
}

