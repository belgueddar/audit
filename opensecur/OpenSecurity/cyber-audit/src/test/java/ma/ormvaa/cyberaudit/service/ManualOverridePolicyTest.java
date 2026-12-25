package ma.ormvaa.cyberaudit.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ManualOverridePolicyTest {

    @Test
    void rejectsBlankShortAndAcceptsExplicitAuditorReason() {
        assertFalse(ManualOverridePolicy.isAcceptableReason(null));
        assertFalse(ManualOverridePolicy.isAcceptableReason(""));
        assertFalse(ManualOverridePolicy.isAcceptableReason("short"));
        assertFalse(ManualOverridePolicy.isAcceptableReason("       "));
        assertTrue(ManualOverridePolicy.isAcceptableReason("Verified compensating control"));
    }
}
