package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.ScanHistoryEntry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanHistoryStoreTest {

    @Test
    void persistsOwnerOnlyHistoryAndDropsTamperedSnapshots(@TempDir Path tempDir) throws Exception {
        String previous = System.getProperty(ScanHistoryStore.HISTORY_DIR_PROPERTY);
        System.setProperty(ScanHistoryStore.HISTORY_DIR_PROPERTY, tempDir.toString());
        try {
            AuditReport report = signedReport();
            ScanHistoryEntry entry = new ScanHistoryEntry(
                    report.reportId(), report.generatedAt(), report.isSimulated(),
                    report.globalScore(), null, report.riskLevel(), report.scanDurationMs(),
                    report.passedCount(), report.warningCount(), report.failedCount(), report.errorCount(),
                    report);
            ScanHistoryStore.save(List.of(entry));

            Path historyFile = ScanHistoryStore.historyFile();
            assertTrue(Files.isRegularFile(historyFile));
            try {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(historyFile)));
            } catch (UnsupportedOperationException ignored) {
                // Non-POSIX filesystems skip permission assertions.
            }

            List<ScanHistoryEntry> loaded = ScanHistoryStore.load();
            assertEquals(1, loaded.size());
            assertEquals(report.reportId(), loaded.getFirst().reportId());
            assertEquals(report.sha256Checksum(), loaded.getFirst().snapshot().sha256Checksum());

            String original = Files.readString(historyFile, StandardCharsets.UTF_8);
            String tampered = original.replaceFirst(
                    "\"globalScore\"\\s*:\\s*" + report.globalScore(),
                    "\"globalScore\": 1");
            assertTrue(!tampered.equals(original), "tamper replacement should change the stored score");
            Files.writeString(historyFile, tampered, StandardCharsets.UTF_8);
            assertTrue(ScanHistoryStore.load().isEmpty());

            ScanHistoryStore.clear();
            assertTrue(ScanHistoryStore.load().isEmpty());
        } finally {
            if (previous == null) {
                System.clearProperty(ScanHistoryStore.HISTORY_DIR_PROPERTY);
            } else {
                System.setProperty(ScanHistoryStore.HISTORY_DIR_PROPERTY, previous);
            }
        }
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
