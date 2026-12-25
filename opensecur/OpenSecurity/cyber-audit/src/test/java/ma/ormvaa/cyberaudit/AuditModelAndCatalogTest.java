package ma.ormvaa.cyberaudit;

import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.RiskLevel;
import ma.ormvaa.cyberaudit.model.RuleId;
import ma.ormvaa.cyberaudit.service.AuditRuleCatalog;
import ma.ormvaa.cyberaudit.service.OsCommandCatalog;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AuditModelAndCatalogTest {

    @Test
    void catalogContainsAll15RulesWithTotalWeight100() {
        assertEquals(15, AuditRuleCatalog.allRules().size());
        assertEquals(RuleId.values().length, AuditRuleCatalog.allRules().size());
        assertEquals(100, AuditRuleCatalog.totalWeight());
    }

    @Test
    void commandCatalogContains20AllowlistedCommands() {
        assertEquals(20, OsCommandCatalog.allCommands().size());
        assertTrue(OsCommandCatalog.findById("CMD_01").isPresent());
        assertTrue(OsCommandCatalog.findById("CMD_20").orElseThrow().usesInternalBrowserService());
        assertTrue(OsCommandCatalog.findById("CMD_99").isEmpty());
    }

    @Test
    void checkResultEnforcesFailClosedScoring() {
        assertEquals(10.0, new CheckResult.Success("ok", "ev").scoreContribution(10));
        assertEquals(5.0, new CheckResult.Warning("warn", "ev", "fix").scoreContribution(10));
        assertEquals(0.0, new CheckResult.Failure("fail", "ev", "fix").scoreContribution(10));
        assertEquals(0.0, new CheckResult.ExecutionError("ERR", "err", "ev", "fix").scoreContribution(10));
    }

    @Test
    void riskLevelUsesFourThresholds() {
        assertEquals(RiskLevel.CRITICAL, RiskLevel.fromScore(0));
        assertEquals(RiskLevel.CRITICAL, RiskLevel.fromScore(39));
        assertEquals(RiskLevel.HIGH_RISK, RiskLevel.fromScore(40));
        assertEquals(RiskLevel.HIGH_RISK, RiskLevel.fromScore(64));
        assertEquals(RiskLevel.MODERATE, RiskLevel.fromScore(65));
        assertEquals(RiskLevel.MODERATE, RiskLevel.fromScore(84));
        assertEquals(RiskLevel.EXCELLENT, RiskLevel.fromScore(85));
        assertEquals(RiskLevel.EXCELLENT, RiskLevel.fromScore(100));
    }
}

