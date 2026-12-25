package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.NetworkInterfaceInfo;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.RiskLevel;
import ma.ormvaa.cyberaudit.model.RuleId;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AuditReportGeneratorServiceTest {

    @Test
    void htmlReportEscapesXssPayloadsEnforcesCspAndDisplaysSimulationWatermark() {
        String xssPayload = "<script>alert('xss')</script>";
        EndpointProfile profile = new EndpointProfile(
                "host-" + xssPayload,
                "Linux " + xssPayload,
                "6.8",
                "1",
                OsPlatform.LINUX,
                "amd64",
                "user<img>",
                false,
                "Vendor&Co",
                "Model\"X\"",
                "CPU'Y'",
                8,
                16L * 1024 * 1024 * 1024,
                3600L,
                "deadbeef",
                List.of(new NetworkInterfaceInfo("eth0<script>", "Adapter", "00:11:22:33:44:55",
                        List.of("10.0.0.5"), List.of(), 1500, true, 1000)));

        AuditRuleEvaluation eval = new AuditRuleEvaluation(
                AuditRuleCatalog.get(RuleId.R01_LOCAL_ADMIN_PRIVILEGES),
                new CheckResult.Failure("Bad " + xssPayload, "Evidence " + xssPayload, "Fix " + xssPayload),
                12L,
                true,
                "FAIL");

        Instant ts = Instant.parse("2026-11-13T10:00:00Z");
        String checksum = AuditReportGeneratorService.computeSha256Checksum(
                "ORMVAA-TEST", ts, profile, List.of(eval), 20, RiskLevel.CRITICAL, true, "Preset <xss>");

        ReportSealService.SignedSeal seal = ReportSealService.signChecksum(checksum);
        AuditReport report = new AuditReport(
                "ORMVAA-TEST", ts, profile, List.of(eval), 20, RiskLevel.CRITICAL, 12L,
                0, 0, 1, 0, true, "Preset <xss>", checksum, seal.signatureHex(), seal.publicKeyBase64());

        AuditReportGeneratorService gen = new AuditReportGeneratorService();
        String html = gen.generateHtmlReport(report);

        assertFalse(html.contains("<script>alert('xss')</script>"));
        assertTrue(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
        assertTrue(html.contains("http-equiv=\"Content-Security-Policy\""));
        assertTrue(html.contains("default-src 'none'; style-src 'unsafe-inline';"));
        assertTrue(html.contains("SIMULATION / MANUAL OVERRIDE — NOT A LIVE SCAN"));

        // Verify deterministic checksum
        String checksumAgain = AuditReportGeneratorService.computeSha256Checksum(
                "ORMVAA-TEST", ts, profile, List.of(eval), 20, RiskLevel.CRITICAL, true, "Preset <xss>");
        assertEquals(checksum, checksumAgain);
        assertEquals(64, checksum.length());
        assertTrue(ReportSealService.verify(checksum, seal.signatureHex(), seal.publicKeyBase64()));
        assertFalse(ReportSealService.verify(checksum, seal.signatureHex().replace('a', 'b'), seal.publicKeyBase64()));
        assertTrue(html.contains(seal.signatureHex()));

        // Verify French HTML localization via --locale fr
        try {
            ma.ormvaa.cyberaudit.i18n.I18n.setLocale(java.util.Locale.FRENCH);
            String frHtml = gen.generateHtmlReport(report);
            assertTrue(frHtml.contains("<html lang=\"fr\">"));
            assertTrue(frHtml.contains("Rapport d&#x27;Audit Cyber-Hygiène Poste Client AuditCraft"));
            assertTrue(frHtml.contains("SIMULATION / FORÇAGE MANUEL — CE N&#x27;EST PAS UN SCAN RÉEL"));
        } finally {
            ma.ormvaa.cyberaudit.i18n.I18n.setLocale(java.util.Locale.ENGLISH);
        }

        // Verify OASIS SARIF 2.1.0 report output (compliant kind + relative GitHub Code Scanning URI)
        String sarif = gen.generateSarifReport(report);
        assertTrue(sarif.contains("\"version\" : \"2.1.0\""));
        assertTrue(sarif.contains("\"ruleId\" : \"R01\""));
        assertTrue(sarif.contains("\"kind\" : \"fail\""));
        assertTrue(sarif.contains("\"level\" : \"error\""));
        assertTrue(sarif.contains("\"uri\" : \"endpoints/"));
        assertFalse(sarif.contains("endpoint://"));
        assertTrue(sarif.contains(checksum));

        AuditRuleEvaluation passEval = new AuditRuleEvaluation(
                AuditRuleCatalog.get(RuleId.R01_LOCAL_ADMIN_PRIVILEGES),
                new CheckResult.Success("Compliant", "Evidence"),
                5L,
                false,
                "PASS");
        AuditReport passReport = new AuditReport(
                "ORMVAA-PASS", ts, profile, List.of(passEval), 100, RiskLevel.EXCELLENT, 5L,
                1, 0, 0, 0, false, "", checksum, seal.signatureHex(), seal.publicKeyBase64());
        String passSarif = gen.generateSarifReport(passReport);
        assertTrue(passSarif.contains("\"kind\" : \"pass\""));
        assertTrue(passSarif.contains("\"level\" : \"none\""));
    }

    @Test
    void writeSecureReportEnforcesOwnerOnlyPermissionsAndRejectsSymlink(
            @org.junit.jupiter.api.io.TempDir java.nio.file.Path tempDir) throws Exception {
        java.nio.file.Path out = tempDir.resolve("report.json");
        AuditReportGeneratorService.writeSecureReport(out, "{\"ok\":true}", null);
        assertEquals("{\"ok\":true}", java.nio.file.Files.readString(out));
        try {
            String perms = java.nio.file.attribute.PosixFilePermissions.toString(
                    java.nio.file.Files.getPosixFilePermissions(out));
            assertEquals("rw-------", perms);
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem
        }

        java.nio.file.Path link = tempDir.resolve("link.json");
        try {
            java.nio.file.Files.createSymbolicLink(link, out);
            assertThrows(java.io.IOException.class,
                    () -> AuditReportGeneratorService.writeSecureReport(link, "{\"bad\":true}"));

            // Ancestor symlink directory traversal (/tmp/.../symdir/nested/report.json) must also be rejected
            java.nio.file.Path realDir = java.nio.file.Files.createDirectories(tempDir.resolve("real-dir"));
            java.nio.file.Path symDir = tempDir.resolve("sym-dir");
            java.nio.file.Files.createSymbolicLink(symDir, realDir);
            assertThrows(java.io.IOException.class,
                    () -> AuditReportGeneratorService.writeSecureReport(symDir.resolve("nested/report.json"), "{\"bad\":true}"));
        } catch (UnsupportedOperationException | SecurityException ignored) {
            // Windows without symlink privilege
        }
    }

    @Test
    void cachedAiDecisionIsEmbeddedAndEscapedAcrossHtmlJsonAndSarifExports() throws Exception {
        EndpointProfile profile = new EndpointProfile(
                "host-ai", "Linux", "6.8", "1", OsPlatform.LINUX, "amd64",
                "user", false, "Vendor", "Model", "CPU", 4, 8L * 1024 * 1024 * 1024, 120L,
                "fp123", List.of());
        AuditRuleEvaluation eval = new AuditRuleEvaluation(
                AuditRuleCatalog.get(RuleId.R09_SMB_LEGACY_PROTOCOLS),
                new CheckResult.Failure("SMBv1 active", "NT1", "Disable SMBv1"),
                10L, false, "FAIL");
        Instant ts = Instant.parse("2026-12-24T12:00:00Z");
        String sha = AuditReportGeneratorService.computeSha256Checksum(
                "ORMVAA-AI", ts, profile, List.of(eval), 40, RiskLevel.CRITICAL, false, "");
        ReportSealService.SignedSeal seal = ReportSealService.signChecksum(sha);
        AuditReport report = new AuditReport(
                "ORMVAA-AI", ts, profile, List.of(eval), 40, RiskLevel.CRITICAL, 10L,
                0, 0, 1, 0, false, "", sha, seal.signatureHex(), seal.publicKeyBase64());

        var mapper = JsonSupport.compactMapper();
        var aiNode = mapper.readTree("""
                {
                  "overallRisk": "HIGH",
                  "executiveSummary": "Summary with <script>bad()</script> tag",
                  "priorities": [
                    {"ruleId": "R09", "priority": "HIGH", "effort": "LOW", "rationale": "Relay risk", "action": "Set SMB2_10"}
                  ],
                  "quickWins": ["Disable NT1"]
                }
                """);
        DecisionAiService.putCachedDecision(sha, aiNode);

        AuditReportGeneratorService gen = new AuditReportGeneratorService();
        String html = gen.generateHtmlReport(report);
        assertFalse(html.contains("<script>bad()</script>"));
        assertTrue(html.contains("&lt;script&gt;bad()&lt;/script&gt;"));
        assertTrue(html.contains("Set SMB2_10"));

        String json = gen.generateJsonReport(report);
        assertTrue(json.contains("\"aiDecision\""));
        assertTrue(json.contains("Set SMB2_10"));

        String sarif = gen.generateSarifReport(report);
        assertTrue(sarif.contains("\"aiDecision\""));
    }
}

