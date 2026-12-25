package ma.ormvaa.cyberaudit.model;

import java.util.List;

/**
 * Curated allowlisted OS diagnostic command specification (CMD_01 .. CMD_20).
 */
public record OsCommandSpec(
        String id,
        OsCommandCategory category,
        String titleKey,
        String descriptionKey,
        String cisRef,
        String dgssiRef,
        List<String> windowsArgs,
        List<String> linuxArgs,
        String windowsDisplayCmd,
        String linuxDisplayCmd,
        List<String> criticalIndicators,
        String remediationSnippet,
        boolean requiresElevation,
        boolean usesInternalBrowserService) {
}

