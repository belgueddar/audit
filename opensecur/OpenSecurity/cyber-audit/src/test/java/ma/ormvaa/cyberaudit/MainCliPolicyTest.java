package ma.ormvaa.cyberaudit;

import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.service.AuditRuleCatalog;
import ma.ormvaa.cyberaudit.service.ParallelAuditScannerService;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MainCliPolicyTest {

    @Test
    void exitCodeIsZeroOnlyWhenScanHasNoFailErrorOrCriticalRisk() {
        assertEquals(0, Main.exitCodeForReport(report(true)));
        assertEquals(3, Main.exitCodeForReport(report(false)));
        assertEquals(1, Main.exitCodeForReport(null));
    }

    @Test
    void scanArgsWithoutElevateKeepsScanAndDropsElevateFlag() {
        List<String> cleaned = Main.scanArgsWithoutElevate(
                new String[]{"--scan", "--elevate", "--format", "json", "--locale", "en"});
        assertEquals(List.of("--scan", "--format", "json", "--locale", "en"), cleaned);
        assertFalse(cleaned.contains("--elevate"));
        assertTrue(Main.scanArgsWithoutElevate(new String[]{"--elevate"}).contains("--scan"));
    }

    private static AuditReport report(boolean allPass) {
        EndpointProfile profile = new EndpointProfile("h", "Linux", "6", "1", OsPlatform.LINUX, "amd64",
                "u", false, "v", "m", "cpu", 4, 1L, 1L, "fp", List.of());
        List<AuditRuleEvaluation> evals = new ArrayList<>();
        for (AuditRuleDefinition def : AuditRuleCatalog.allRules()) {
            CheckResult result = allPass
                    ? new CheckResult.Success("ok", "ev")
                    : new CheckResult.Failure("bad", "ev", "fix");
            evals.add(new AuditRuleEvaluation(def, result, 1L, false, result.statusCode()));
        }
        return ParallelAuditScannerService.assembleReport(profile, evals, 1L, false, "");
    }
}
