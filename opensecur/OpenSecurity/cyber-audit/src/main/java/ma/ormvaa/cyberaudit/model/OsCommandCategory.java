package ma.ormvaa.cyberaudit.model;

/**
 * Categories for the 20 curated OS inspection commands in the Command Hub.
 */
public enum OsCommandCategory {
    IDENTITY_PRIVILEGES("cmd.cat.identity"),
    ENCRYPTION_STORAGE("cmd.cat.encryption"),
    NETWORK_FIREWALL("cmd.cat.network"),
    KERNEL_MEMORY("cmd.cat.kernel"),
    PATCH_SERVICES("cmd.cat.patch"),
    LOGGING_BROWSER("cmd.cat.logging");

    private final String i18nKey;

    OsCommandCategory(String i18nKey) {
        this.i18nKey = i18nKey;
    }

    public String getI18nKey() {
        return i18nKey;
    }
}

