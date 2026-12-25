package ma.ormvaa.cyberaudit.model;

import java.util.List;

/**
 * Single browser extension finding discovered on disk during R15 / CMD_20 audit.
 */
public record BrowserExtensionFinding(
        String browser,
        String profile,
        String extensionId,
        String name,
        String version,
        boolean sideloadedOrUnpacked,
        boolean enabled,
        List<String> highRiskPermissions,
        String riskSeverity,
        String manifestPath) {
}

