package ma.ormvaa.cyberaudit.nativehost;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.BrowserAuditSummary;
import ma.ormvaa.cyberaudit.model.BrowserExtensionFinding;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.RiskLevel;
import ma.ormvaa.cyberaudit.service.AuditRuleCatalog;
import ma.ormvaa.cyberaudit.service.BrowserExtensionAuditService;
import ma.ormvaa.cyberaudit.service.CommandExecutionService;
import ma.ormvaa.cyberaudit.service.EndpointTelemetryService;
import ma.ormvaa.cyberaudit.service.JsonSupport;
import ma.ormvaa.cyberaudit.service.ParallelAuditScannerService;
import ma.ormvaa.cyberaudit.service.ReportSealService;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.when;

class NativeMessagingHostTest {

    @Test
    void binaryLengthPrefixedFramingHandlesPingListCommandsFingerprintAndUnknownActions() throws Exception {
        EndpointTelemetryService mockTelemetry = Mockito.mock(EndpointTelemetryService.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        ParallelAuditScannerService mockScanner = Mockito.mock(ParallelAuditScannerService.class);
        CommandExecutionService mockCmd = Mockito.mock(CommandExecutionService.class);

        EndpointProfile stubProfile = new EndpointProfile(
                "workstation-01", "Linux", "6.8", "1", OsPlatform.LINUX, "amd64",
                "auditor", false, "Lenovo", "ThinkPad", "Ryzen", 8, 16_000_000_000L,
                1200L, "abc123fingerprint", List.of());
        when(mockTelemetry.collectProfile()).thenReturn(stubProfile);
        when(mockBrowser.auditInstalledBrowsers()).thenReturn(new BrowserAuditSummary(1, 0, 0, 0, List.of(), List.of()));

        ByteArrayOutputStream incomingFrames = new ByteArrayOutputStream();
        incomingFrames.write(NativeMessagingHost.encodeFrame("{\"action\":\"PING\"}"));
        incomingFrames.write(NativeMessagingHost.encodeFrame("{\"action\":\"LIST_COMMANDS\"}"));
        incomingFrames.write(NativeMessagingHost.encodeFrame("{\"action\":\"GET_HARDWARE_FINGERPRINT\"}"));
        incomingFrames.write(NativeMessagingHost.encodeFrame("{\"action\":\"DROP_ALL_TABLES\"}"));

        ByteArrayInputStream in = new ByteArrayInputStream(incomingFrames.toByteArray());
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        NativeMessagingHost host = new NativeMessagingHost(
                in, out, mockTelemetry, mockBrowser, mockScanner, mockCmd);
        host.run();

        ByteArrayInputStream responseStream = new ByteArrayInputStream(out.toByteArray());
        ObjectMapper mapper = JsonSupport.compactMapper();

        JsonNode pingResp = mapper.readTree(new String(NativeMessagingHost.readFrame(responseStream), StandardCharsets.UTF_8));
        assertTrue(pingResp.path("ok").asBoolean());
        assertEquals("PONG", pingResp.path("payload").path("status").asText());

        JsonNode listResp = mapper.readTree(new String(NativeMessagingHost.readFrame(responseStream), StandardCharsets.UTF_8));
        assertTrue(listResp.path("ok").asBoolean());
        assertEquals(20, listResp.path("payload").size());

        JsonNode fpResp = mapper.readTree(new String(NativeMessagingHost.readFrame(responseStream), StandardCharsets.UTF_8));
        assertTrue(fpResp.path("ok").asBoolean());
        assertEquals("abc123fingerprint", fpResp.path("payload").path("hardwareFingerprintSha256").asText());

        JsonNode unknownResp = mapper.readTree(new String(NativeMessagingHost.readFrame(responseStream), StandardCharsets.UTF_8));
        assertFalse(unknownResp.path("ok").asBoolean());
        assertTrue(unknownResp.path("error").asText().contains("Unsupported action"));

        assertNull(NativeMessagingHost.readFrame(responseStream));
    }

    @Test
    void oversizedAuditReportIsGracefullyTrimmedToFitNativeMessagingFrameLimit() throws Exception {
        EndpointTelemetryService mockTelemetry = Mockito.mock(EndpointTelemetryService.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        ParallelAuditScannerService mockScanner = Mockito.mock(ParallelAuditScannerService.class);
        CommandExecutionService mockCmd = Mockito.mock(CommandExecutionService.class);

        EndpointProfile stubProfile = new EndpointProfile(
                "workstation-02", "Linux", "6.8", "1", OsPlatform.LINUX, "amd64",
                "auditor", false, "Lenovo", "ThinkPad", "Ryzen", 8, 16_000_000_000L,
                1200L, "def456fingerprint", List.of());

        String hugeEvidence = "E".repeat(120_000);
        List<AuditRuleEvaluation> hugeEvals = new ArrayList<>();
        for (var def : AuditRuleCatalog.allRules()) {
            hugeEvals.add(new AuditRuleEvaluation(
                    def,
                    new CheckResult.Success("Compliant " + def.id(), hugeEvidence),
                    42L,
                    false,
                    "PASS"));
        }
        AuditReport hugeReport = new AuditReport(
                "RPT-HUGE-001", Instant.now(), stubProfile, hugeEvals,
                100, RiskLevel.EXCELLENT, 500L, hugeEvals.size(), 0, 0, 0,
                false, null, "deadbeef", "", "");
        when(mockScanner.runLiveScan()).thenReturn(hugeReport);

        ByteArrayInputStream in = new ByteArrayInputStream(NativeMessagingHost.encodeFrame("{\"action\":\"RUN_AUDIT\"}"));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        NativeMessagingHost host = new NativeMessagingHost(
                in, out, mockTelemetry, mockBrowser, mockScanner, mockCmd);
        host.run();

        ByteArrayInputStream responseStream = new ByteArrayInputStream(out.toByteArray());
        byte[] frame = NativeMessagingHost.readFrame(responseStream);
        assertNotNull(frame);
        assertTrue(frame.length <= NativeMessagingHost.MAX_MESSAGE_BYTES);

        JsonNode resp = JsonSupport.compactMapper().readTree(new String(frame, StandardCharsets.UTF_8));
        assertTrue(resp.path("ok").asBoolean());
        assertEquals("RPT-HUGE-001", resp.path("payload").path("reportId").asText());
        assertEquals(hugeEvals.size(), resp.path("payload").path("evaluations").size());
        assertTrue(resp.path("payload").path("evaluations").get(0).path("result").path("technicalEvidence").asText()
                .contains("trimmed for 1 MiB Native Messaging transport"));
        String checksum = resp.path("payload").path("sha256Checksum").asText();
        assertNotEquals("deadbeef", checksum);
        assertTrue(checksum.matches("^[0-9a-f]{64}$"));
        String signature = resp.path("payload").path("signature").asText();
        String publicKey = resp.path("payload").path("signerPublicKey").asText();
        assertTrue(ReportSealService.verify(checksum, signature, publicKey));
    }

    @Test
    void oversizedBrowserAuditSummaryIsGracefullyTrimmedToFitNativeMessagingFrameLimit() throws Exception {
        EndpointTelemetryService mockTelemetry = Mockito.mock(EndpointTelemetryService.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        ParallelAuditScannerService mockScanner = Mockito.mock(ParallelAuditScannerService.class);
        CommandExecutionService mockCmd = Mockito.mock(CommandExecutionService.class);

        String longPath = "/home/user/.config/google-chrome/Default/Extensions/" + "p".repeat(1500) + "/manifest.json";
        List<BrowserExtensionFinding> hugeFindings = new ArrayList<>();
        for (int i = 0; i < 1200; i++) {
            hugeFindings.add(new BrowserExtensionFinding(
                    "Google Chrome", "Default", "ext" + i, "Extension-" + i, "1.0.0",
                    false, true, List.of("*://*/*"), "MEDIUM", longPath));
        }
        when(mockBrowser.auditInstalledBrowsers()).thenReturn(new BrowserAuditSummary(
                1, hugeFindings.size(), 0, 0, hugeFindings, List.of()));

        ByteArrayInputStream in = new ByteArrayInputStream(
                NativeMessagingHost.encodeFrame("{\"action\":\"RUN_BROWSER_AUDIT\"}"));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        NativeMessagingHost host = new NativeMessagingHost(
                in, out, mockTelemetry, mockBrowser, mockScanner, mockCmd);
        host.run();

        ByteArrayInputStream responseStream = new ByteArrayInputStream(out.toByteArray());
        byte[] frame = NativeMessagingHost.readFrame(responseStream);
        assertNotNull(frame);
        assertTrue(frame.length <= NativeMessagingHost.MAX_MESSAGE_BYTES);

        JsonNode resp = JsonSupport.compactMapper().readTree(new String(frame, StandardCharsets.UTF_8));
        assertTrue(resp.path("ok").asBoolean());
        assertEquals(hugeFindings.size(), resp.path("payload").path("totalExtensions").asInt());
        assertTrue(resp.path("payload").path("findings").size() <= 500);
        assertTrue(resp.path("payload").path("errors").toString().contains("Truncated findings"));
    }

    @Test
    void listCommandsResolvesLocalizedTitlesAndDescriptions() {
        NativeMessagingHost host = new NativeMessagingHost(
                new ByteArrayInputStream(new byte[0]),
                new ByteArrayOutputStream(),
                Mockito.mock(EndpointTelemetryService.class),
                Mockito.mock(BrowserExtensionAuditService.class),
                Mockito.mock(ParallelAuditScannerService.class),
                Mockito.mock(CommandExecutionService.class));
        try {
            NativeResponse frResp = host.handleFrame(
                    "{\"action\":\"LIST_COMMANDS\",\"locale\":\"fr\"}".getBytes(StandardCharsets.UTF_8));
            assertTrue(frResp.ok());
            JsonNode first = JsonSupport.compactMapper().valueToTree(frResp.payload()).get(0);
            assertEquals("CMD_01", first.path("id").asText());
            assertTrue(first.path("title").asText().contains("Administrateurs"));
            assertFalse(first.path("description").asText().isBlank());
        } finally {
            ma.ormvaa.cyberaudit.i18n.I18n.setLocale(java.util.Locale.ENGLISH);
        }
    }
}


