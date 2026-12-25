package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportVerifierTest {

    @Test
    void verifiesJsonHtmlAndSarifSealsAndRejectsTampering(@TempDir Path tempDir) throws Exception {
        AuditReport report = signedReport();
        AuditReportGeneratorService generator = new AuditReportGeneratorService();

        Path json = tempDir.resolve("report.json");
        Path html = tempDir.resolve("report.html");
        Path sarif = tempDir.resolve("report.sarif");
        Files.writeString(json, generator.generateJsonReport(report), StandardCharsets.UTF_8);
        Files.writeString(html, generator.generateHtmlReport(report), StandardCharsets.UTF_8);
        Files.writeString(sarif, generator.generateSarifReport(report), StandardCharsets.UTF_8);

        assertTrue(ReportVerifier.verify(json).valid());
        assertTrue(ReportVerifier.verify(html).valid());
        assertTrue(ReportVerifier.verify(sarif).valid());

        Files.writeString(json, generator.generateJsonReport(report).replace(report.reportId(), "TAMPERED"),
                StandardCharsets.UTF_8);
        ReportVerifier.Result tampered = ReportVerifier.verify(json);
        assertFalse(tampered.valid());
        assertEquals("json", tampered.format());
    }

    private static AuditReport signedReport() {
        EndpointProfile profile = new EndpointProfile("h", "Linux", "6", "1", OsPlatform.LINUX, "amd64",
                "u", false, "v", "m", "cpu", 4, 1L, 1L, "fp", List.of());
        List<AuditRuleEvaluation> evals = new ArrayList<>();
        for (AuditRuleDefinition def : AuditRuleCatalog.allRules()) {
            evals.add(new AuditRuleEvaluation(def, new CheckResult.Success("ok", "ev"), 1L, false, "PASS"));
        }
        return ParallelAuditScannerService.assembleReport(profile, evals, 1L, false, "");
    }
}
