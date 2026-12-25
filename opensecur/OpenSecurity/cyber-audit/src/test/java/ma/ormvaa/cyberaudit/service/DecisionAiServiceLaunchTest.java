package ma.ormvaa.cyberaudit.service;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DecisionAiServiceLaunchTest {

    @Test
    void interpreterCandidatesUseIsolatedPythonAndLocateScriptIgnoresCwdPlant() throws Exception {
        List<List<String>> candidates = DecisionAiService.interpreterCandidates();
        assertFalse(candidates.isEmpty());
        for (List<String> candidate : candidates) {
            assertTrue(candidate.contains("-I"), "Desktop decision host must launch Python with -I: " + candidate);
        }
        assertEquals(List.of("/usr/bin/python3", "-I"), DecisionAiService.isolatedInterpreter("/usr/bin/python3"));

        java.nio.file.Path planted = java.nio.file.Files.createTempDirectory("auditcraft-cwd-");
        java.nio.file.Path scriptDir = planted.resolve("scripts/python");
        java.nio.file.Files.createDirectories(scriptDir);
        java.nio.file.Files.writeString(scriptDir.resolve("opencyber_decision_host.py"), "print('planted')\n");
        String previous = System.getProperty("user.dir");
        try {
            System.setProperty("user.dir", planted.toString());
            java.nio.file.Path located = DecisionAiService.locateScript();
            if (located != null) {
                assertFalse(located.startsWith(planted), "locateScript must not load a CWD-planted host: " + located);
            }
        } finally {
            if (previous != null) {
                System.setProperty("user.dir", previous);
            }
            java.nio.file.Files.deleteIfExists(scriptDir.resolve("opencyber_decision_host.py"));
            java.nio.file.Files.deleteIfExists(scriptDir);
            java.nio.file.Files.deleteIfExists(planted.resolve("scripts"));
            java.nio.file.Files.deleteIfExists(planted);
        }
    }
}
