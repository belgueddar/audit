package ma.ormvaa.cyberaudit.model;

/**
 * Canonical identifiers for the 15 CIS v8 / DGSSI endpoint audit rules.
 */
public enum RuleId {
    R01_LOCAL_ADMIN_PRIVILEGES("R01"),
    R02_DISK_ENCRYPTION("R02"),
    R03_HOST_FIREWALL("R03"),
    R04_ANTIVIRUS_EDR_MAC("R04"),
    R05_SCREEN_LOCK_TIMEOUT("R05"),
    R06_OS_PATCH_HYGIENE("R06"),
    R07_UAC_SUDO_ENFORCEMENT("R07"),
    R08_REMOTE_ACCESS_HARDENING("R08"),
    R09_SMB_LEGACY_PROTOCOLS("R09"),
    R10_REMOVABLE_MEDIA_CONTROL("R10"),
    R11_MEMORY_INTEGRITY_VBS("R11"),
    R12_AUDIT_LOGGING_RETENTION("R12"),
    R13_PASSWORD_POLICY("R13"),
    R14_CLEARTEXT_PORTS("R14"),
    R15_BROWSER_EXTENSIONS("R15");

    private final String code;

    RuleId(String code) {
        this.code = code;
    }

    public String getCode() {
        return code;
    }
}

