package ma.ormvaa.cyberaudit.model;

import java.util.Locale;

/**
 * Supported endpoint operating system platforms.
 */
public enum OsPlatform {
    WINDOWS,
    LINUX,
    OTHER;

    public static OsPlatform current() {
        return fromOsName(System.getProperty("os.name", ""));
    }

    public static OsPlatform fromOsName(String osName) {
        if (osName == null) {
            return OTHER;
        }
        String lower = osName.toLowerCase(Locale.ROOT);
        if (lower.contains("win")) {
            return WINDOWS;
        }
        if (lower.contains("nux") || lower.contains("nix") || lower.contains("aix")) {
            return LINUX;
        }
        return OTHER;
    }
}

