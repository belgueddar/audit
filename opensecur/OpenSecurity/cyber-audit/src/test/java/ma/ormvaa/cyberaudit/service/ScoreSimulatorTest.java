package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScoreSimulatorTest {

    private static AuditReport report() {
        EndpointProfile profile = new EndpointProfile("h", "Linux", "6", "1", OsPlatform.LINUX, "amd64",
                "u", false, "v", "m", "cpu", 4, 1L, 1L, "fp", List.of());
        List<AuditRuleEvaluation> evals = new ArrayList<>();
        int i = 0;
        for (AuditRuleDefinition d : AuditRuleCatalog.allRules()) {
            CheckResult r = i++ < 2
                    ? new CheckResult.Failure("bad", "ev", "fix")
                    : new CheckResult.Success("ok", "ev");
            evals.add(new AuditRuleEvaluation(d, r, 1L, false, r.statusCode()));
        }
        return ParallelAuditScannerService.assembleReport(profile, evals, 1L, false, null);
    }

    @Test
    void fixingAllFailuresReachesPerfectScoreAndGainsAreMonotonic() {
        AuditReport rep = report();
        List<String> failing = rep.evaluations().stream()
                .filter(e -> !e.result().isCompliant())
                .map(e -> e.definition().id().getCode()).toList();
        assertEquals(2, failing.size());
        assertEquals(rep.globalScore(), ScoreSimulator.project(rep, Set.of()));
        assertEquals(100, ScoreSimulator.project(rep, Set.copyOf(failing)));

        List<ScoreSimulator.Step> steps = ScoreSimulator.cumulative(rep, failing);
        assertEquals(2, steps.size());
        assertTrue(steps.get(0).gain() > 0);
        assertEquals(100, steps.get(1).scoreAfter());
    }
}
