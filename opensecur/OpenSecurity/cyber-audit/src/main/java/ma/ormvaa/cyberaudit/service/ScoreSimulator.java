package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Deterministic "what if" calculator: projects the global score if rules were fully remediated,
 * using the exact weighting of {@link ParallelAuditScannerService#assembleReport}.
 */
public final class ScoreSimulator {

    /** Projected score after fixing the first N rules of an ordered list. */
    public record Step(String ruleId, int scoreAfter, int gain) {
    }

    private ScoreSimulator() {
    }

    public static int project(AuditReport report, Set<String> fixedRuleIds) {
        int totalWeight = 0;
        double earned = 0.0;
        for (AuditRuleEvaluation ev : report.evaluations()) {
            int w = ev.definition().weight();
            totalWeight += w;
            earned += fixedRuleIds.contains(ev.definition().id().getCode())
                    ? w
                    : ev.result().scoreContribution(w);
        }
        if (totalWeight == 0) {
            return 0;
        }
        return Math.max(0, Math.min(100, (int) Math.round(earned / totalWeight * 100.0)));
    }

    /** Cumulative projection following the given fix order (unknown ids are ignored). */
    public static List<Step> cumulative(AuditReport report, List<String> orderedRuleIds) {
        List<Step> steps = new ArrayList<>();
        java.util.Set<String> fixed = new java.util.LinkedHashSet<>();
        int previous = report.globalScore();
        for (String id : orderedRuleIds) {
            if (!fixed.add(id)) {
                continue;
            }
            int after = project(report, fixed);
            steps.add(new Step(id, after, after - previous));
            previous = after;
        }
        return steps;
    }
}
