package ma.ormvaa.cyberaudit.ui.fx;

import ma.ormvaa.cyberaudit.i18n.I18n;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

class FxDesignSystemTest {

    @AfterEach
    void resetDefaults() {
        I18n.setLocale(Locale.ENGLISH);
        if (FxTheme.isDark()) {
            FxTheme.toggle();
        }
    }

    @Test
    void stylesheetAndThemePropertySwitchCleanly() throws Exception {
        assertNotNull(FxTheme.class.getResource("/fx/auditcraft.css"), "JavaFX stylesheet must be bundled");
        try (var in = FxTheme.class.getResourceAsStream("/fx/auditcraft.css")) {
            String css = new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            assertTrue(css.contains(".brand-mark"), "modern brand mark style missing");
            assertTrue(css.contains(".empty-hero"), "modern empty-state style missing");
            assertTrue(css.contains(".banner-stack"), "inset banner stack style missing");
        }
        assertFalse(FxTheme.isDark());
        FxTheme.toggle();
        assertTrue(FxTheme.isDark());
        FxTheme.toggle();
        assertFalse(FxTheme.isDark());
    }

    @Test
    void vectorIconsAndAnsiSanitizerWorkWithoutActiveStage() {
        for (String name : new String[]{"shield", "terminal", "history", "network", "play", "search", "globe", "sun", "moon", "export", "sparkles", "copy", "check", "key"}) {
            assertNotNull(FxIcons.icon(name, 16), "Missing FX icon: " + name);
        }
        assertEquals("clean text", CommandHubView.stripAnsi("\u001B[31mclean text\u001B[0m"));
    }

    @Test
    void everyAuditRuleMapsToAllowlistedCommandHubDiagnostic() {
        for (ma.ormvaa.cyberaudit.model.RuleId r : ma.ormvaa.cyberaudit.model.RuleId.values()) {
            String cmdId = ma.ormvaa.cyberaudit.service.DecisionAiService.commandHubIdForRule(r);
            assertTrue(ma.ormvaa.cyberaudit.service.OsCommandCatalog.findById(cmdId).isPresent(),
                    "Rule " + r + " mapped to unknown command: " + cmdId);
        }
    }
}
