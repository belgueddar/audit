package ma.ormvaa.cyberaudit.service;

/**
 * Gate for JavaFX auditor score overrides. A blank or default placeholder reason
 * is not enough to rewrite a live probe result.
 */
public final class ManualOverridePolicy {

    public static final int MIN_REASON_LENGTH = 8;

    private ManualOverridePolicy() {
    }

    public static boolean isAcceptableReason(String reason) {
        return reason != null && reason.trim().length() >= MIN_REASON_LENGTH;
    }
}
