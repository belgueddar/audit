package ma.ormvaa.cyberaudit.i18n;

import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.OsCommandSpec;
import ma.ormvaa.cyberaudit.service.AuditRuleCatalog;
import ma.ormvaa.cyberaudit.service.OsCommandCatalog;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Locale;
import java.util.ResourceBundle;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class I18nTest {

    @Test
    void resourceBundlesHaveExactKeyParityAcrossDefaultFrenchAndEnglish() {
        ResourceBundle def = I18n.getBundle(Locale.ROOT);
        ResourceBundle en = I18n.getBundle(Locale.ENGLISH);
        ResourceBundle fr = I18n.getBundle(Locale.FRENCH);

        Set<String> defKeys = def.keySet();
        Set<String> enKeys = en.keySet();
        Set<String> frKeys = fr.keySet();

        Set<String> missingInFr = new HashSet<>(enKeys);
        missingInFr.removeAll(frKeys);
        assertTrue(missingInFr.isEmpty(), "Keys missing in messages_fr.properties: " + missingInFr);

        Set<String> missingInEn = new HashSet<>(frKeys);
        missingInEn.removeAll(enKeys);
        assertTrue(missingInEn.isEmpty(), "Keys missing in messages_en.properties: " + missingInEn);

        assertEquals(defKeys, enKeys, "Default messages.properties must match messages_en.properties");
    }

    @Test
    void allRulesAndCommandsResolveInBothFrenchAndEnglish() {
        for (Locale locale : new Locale[]{Locale.ENGLISH, Locale.FRENCH}) {
            I18n.setLocale(locale);
            for (AuditRuleDefinition rule : AuditRuleCatalog.allRules()) {
                assertFalse(I18n.get(rule.titleKey()).startsWith("!"), "Missing title for " + rule.id());
                assertFalse(I18n.get(rule.descriptionKey()).startsWith("!"), "Missing desc for " + rule.id());
                assertFalse(I18n.get(rule.remediationKey()).startsWith("!"), "Missing remediation for " + rule.id());
            }
            for (OsCommandSpec cmd : OsCommandCatalog.allCommands()) {
                assertFalse(I18n.get(cmd.titleKey()).startsWith("!"), "Missing cmd title for " + cmd.id());
                assertFalse(I18n.get(cmd.descriptionKey()).startsWith("!"), "Missing cmd desc for " + cmd.id());
            }
        }
        I18n.setLocale(Locale.ENGLISH);
    }

    @Test
    void parameterizedMessagesSubstitutePlaceholdersInBothFrenchAndEnglish() {
        for (Locale locale : new Locale[]{Locale.ENGLISH, Locale.FRENCH}) {
            I18n.setLocale(locale);
            ResourceBundle bundle = I18n.getBundle(locale);
            for (String key : bundle.keySet()) {
                String raw = bundle.getString(key);
                if (raw.contains("{0}")) {
                    String formatted = I18n.get(key, "ARG0", "ARG1", "ARG2", "ARG3");
                    assertTrue(formatted.contains("ARG0"),
                            "Placeholder {0} was not substituted for locale=" + locale + " key=" + key + " -> " + formatted);
                    assertFalse(formatted.contains("{0}"),
                            "Literal {0} remained for locale=" + locale + " key=" + key + " -> " + formatted);
                }
            }
        }
        I18n.setLocale(Locale.ENGLISH);
    }
}

