package ma.ormvaa.cyberaudit.nativehost;

import com.fasterxml.jackson.databind.ObjectMapper;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.BrowserAuditSummary;
import ma.ormvaa.cyberaudit.model.BrowserExtensionFinding;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.CommandExecutionResult;
import ma.ormvaa.cyberaudit.model.OsCommandCategory;
import ma.ormvaa.cyberaudit.model.OsCommandSpec;
import ma.ormvaa.cyberaudit.service.AuditReportGeneratorService;
import ma.ormvaa.cyberaudit.service.BrowserExtensionAuditService;
import ma.ormvaa.cyberaudit.service.CommandExecutionService;
import ma.ormvaa.cyberaudit.service.EndpointTelemetryService;
import ma.ormvaa.cyberaudit.service.JsonSupport;
import ma.ormvaa.cyberaudit.service.OsCommandCatalog;
import ma.ormvaa.cyberaudit.service.ParallelAuditScannerService;
import ma.ormvaa.cyberaudit.service.ReportSealService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Chrome Native Messaging Host implementing 4-byte little-endian length-prefixed UTF-8 JSON framing.
 * Logs strictly to stderr/file via logback.xml so binary stdout framing is never corrupted.
 */
public class NativeMessagingHost {

    private static final Logger LOG = LoggerFactory.getLogger(NativeMessagingHost.class);
    public static final int MAX_MESSAGE_BYTES = 1_048_576; // Chrome max incoming frame = 1 MiB

    private final InputStream in;
    private final OutputStream out;
    private final EndpointTelemetryService telemetryService;
    private final BrowserExtensionAuditService browserAuditService;
    private final ParallelAuditScannerService scannerService;
    private final CommandExecutionService commandExecutionService;
    private final ObjectMapper mapper = JsonSupport.compactMapper();

    public NativeMessagingHost(
            InputStream in,
            OutputStream out,
            EndpointTelemetryService telemetryService,
            BrowserExtensionAuditService browserAuditService,
            ParallelAuditScannerService scannerService,
            CommandExecutionService commandExecutionService) {
        this.in = in;
        this.out = out;
        this.telemetryService = telemetryService;
        this.browserAuditService = browserAuditService;
        this.scannerService = scannerService;
        this.commandExecutionService = commandExecutionService;
    }

    public void run() throws IOException {
        LOG.info("ORMVAA NativeMessagingHost started on Java {}", Runtime.version());
        while (true) {
            byte[] frame = readFrame(in);
            if (frame == null) {
                LOG.info("NativeMessagingHost EOF received; shutting down.");
                break;
            }
            NativeResponse response = handleFrame(frame);
            writeMessage(out, response);
        }
    }

    public NativeResponse handleFrame(byte[] frame) {
        NativeRequest request;
        try {
            request = mapper.readValue(frame, NativeRequest.class);
        } catch (Exception e) {
            LOG.warn("Invalid NativeRequest JSON: {}", e.getMessage());
            return NativeResponse.failure("UNKNOWN", "Malformed JSON request.");
        }

        if (request == null || request.action() == null || request.action().isBlank()) {
            return NativeResponse.failure("UNKNOWN", "Missing required 'action' field.");
        }

        Locale requestLocale = I18n.getLocale();
        if (request.locale() != null && !request.locale().isBlank()) {
            requestLocale = "fr".equalsIgnoreCase(request.locale().trim()) ? Locale.FRENCH : Locale.ENGLISH;
            I18n.setLocale(requestLocale);
        }

        String action = request.action().trim().toUpperCase(Locale.ROOT);
        return I18n.withLocale(requestLocale, () -> {
            try {
                return switch (action) {
                    case "PING" -> NativeResponse.success(action, Map.of(
                            "status", "PONG",
                            "appVersion", "2.1.0",
                            "javaVersion", Runtime.version().toString(),
                            "osName", System.getProperty("os.name", "unknown")));
                    case "LIST_COMMANDS" -> NativeResponse.success(action, localizedCommands());
                    case "GET_HARDWARE_FINGERPRINT" -> NativeResponse.success(action, telemetryService.collectProfile());
                    case "RUN_BROWSER_AUDIT" -> NativeResponse.success(action, browserAuditService.auditInstalledBrowsers());
                    case "RUN_AUDIT" -> NativeResponse.success(action, scannerService.runLiveScan());
                    case "RUN_COMMAND" -> {
                        if (request.commandId() == null || request.commandId().isBlank()) {
                            yield NativeResponse.failure(action, "Missing 'commandId' for RUN_COMMAND.");
                        }
                        yield NativeResponse.success(action, commandExecutionService.executeById(request.commandId()));
                    }
                    default -> NativeResponse.failure(action, "Unsupported action: " + action);
                };
            } catch (IllegalArgumentException e) {
                LOG.warn("Rejected action {}: {}", action, e.getMessage());
                return NativeResponse.failure(action, e.getMessage());
            } catch (Exception e) {
                LOG.error("Error handling action {}: {}", action, e.getMessage(), e);
                return NativeResponse.failure(action, "Internal host error while executing " + action + ".");
            }
        });
    }

    public static byte[] readFrame(InputStream in) throws IOException {
        byte[] lenBytes = in.readNBytes(4);
        if (lenBytes.length == 0) {
            return null; // Clean EOF
        }
        if (lenBytes.length < 4) {
            throw new EOFException("Truncated 4-byte Native Messaging length header");
        }
        int length = ByteBuffer.wrap(lenBytes).order(ByteOrder.LITTLE_ENDIAN).getInt();
        if (length <= 0 || length > MAX_MESSAGE_BYTES) {
            throw new IOException("Invalid Native Messaging frame length: " + length);
        }
        byte[] payload = in.readNBytes(length);
        if (payload.length < length) {
            throw new EOFException("Truncated Native Messaging payload: expected " + length + ", got " + payload.length);
        }
        return payload;
    }

    private static final String TRIMMED_SUFFIX = "\n...[trimmed for 1 MiB Native Messaging transport]";
    private static final int[] REPORT_EVIDENCE_LIMITS = {8192, 2048, 512, 128, 0};
    private static final int[] COMMAND_STREAM_LIMITS = {262_144, 65_536, 16_384, 4096, 1024};
    private static final int[] BROWSER_FINDING_LIMITS = {500, 200, 50, 15, 0};

    public void writeMessage(OutputStream out, NativeResponse response) throws IOException {
        byte[] jsonBytes = mapper.writeValueAsBytes(response);
        if (jsonBytes.length > MAX_MESSAGE_BYTES && response != null && response.ok()) {
            jsonBytes = tryTrimOversizedResponse(response, jsonBytes);
        }
        if (jsonBytes.length > MAX_MESSAGE_BYTES) {
            String action = response != null ? response.action() : "UNKNOWN";
            NativeResponse truncated = NativeResponse.failure(action,
                    "Response exceeded 1 MiB Native Messaging limit (" + jsonBytes.length + " bytes).");
            jsonBytes = mapper.writeValueAsBytes(truncated);
        }
        byte[] header = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(jsonBytes.length).array();
        out.write(header);
        out.write(jsonBytes);
        out.flush();
    }

    private byte[] tryTrimOversizedResponse(NativeResponse response, byte[] originalBytes) throws IOException {
        Object payload = response.payload();
        if (payload instanceof AuditReport report) {
            for (int limit : REPORT_EVIDENCE_LIMITS) {
                AuditReport trimmed = trimAuditReportEvidence(report, limit);
                NativeResponse candidate = new NativeResponse(
                        response.ok(), response.action(), trimmed, response.error(), response.timestamp());
                byte[] candidateBytes = mapper.writeValueAsBytes(candidate);
                if (candidateBytes.length <= MAX_MESSAGE_BYTES) {
                    LOG.warn("Trimmed AuditReport technicalEvidence to <= {} chars ({} -> {} bytes) for Native Messaging transport",
                            limit, originalBytes.length, candidateBytes.length);
                    return candidateBytes;
                }
            }
        } else if (payload instanceof CommandExecutionResult cmdRes) {
            for (int limit : COMMAND_STREAM_LIMITS) {
                CommandExecutionResult trimmed = new CommandExecutionResult(
                        cmdRes.commandId(),
                        cmdRes.executedCommand(),
                        cmdRes.exitCode(),
                        trimText(cmdRes.stdout(), limit),
                        trimText(cmdRes.stderr(), limit),
                        cmdRes.durationMs(),
                        cmdRes.timedOut(),
                        cmdRes.detectedAnomalies(),
                        cmdRes.executedAt());
                NativeResponse candidate = new NativeResponse(
                        response.ok(), response.action(), trimmed, response.error(), response.timestamp());
                byte[] candidateBytes = mapper.writeValueAsBytes(candidate);
                if (candidateBytes.length <= MAX_MESSAGE_BYTES) {
                    LOG.warn("Trimmed CommandExecutionResult streams to <= {} chars ({} -> {} bytes) for Native Messaging transport",
                            limit, originalBytes.length, candidateBytes.length);
                    return candidateBytes;
                }
            }
        } else if (payload instanceof BrowserAuditSummary summary) {
            for (int limit : BROWSER_FINDING_LIMITS) {
                BrowserAuditSummary trimmed = trimBrowserAuditSummary(summary, limit);
                NativeResponse candidate = new NativeResponse(
                        response.ok(), response.action(), trimmed, response.error(), response.timestamp());
                byte[] candidateBytes = mapper.writeValueAsBytes(candidate);
                if (candidateBytes.length <= MAX_MESSAGE_BYTES) {
                    LOG.warn("Trimmed BrowserAuditSummary findings to <= {} entries ({} -> {} bytes) for Native Messaging transport",
                            limit, originalBytes.length, candidateBytes.length);
                    return candidateBytes;
                }
            }
        }
        return originalBytes;
    }

    private static BrowserAuditSummary trimBrowserAuditSummary(BrowserAuditSummary summary, int maxFindings) {
        List<BrowserExtensionFinding> origFindings = summary.findings() == null ? List.of() : summary.findings();
        int keepCount = Math.min(origFindings.size(), Math.max(0, maxFindings));
        List<BrowserExtensionFinding> trimmedFindings = new ArrayList<>(keepCount);
        for (int i = 0; i < keepCount; i++) {
            BrowserExtensionFinding f = origFindings.get(i);
            trimmedFindings.add(new BrowserExtensionFinding(
                    f.browser(),
                    f.profile(),
                    f.extensionId(),
                    trimText(f.name(), 120),
                    trimText(f.version(), 40),
                    f.sideloadedOrUnpacked(),
                    f.enabled(),
                    f.highRiskPermissions(),
                    f.riskSeverity(),
                    trimText(f.manifestPath(), 256)));
        }
        List<String> origErrors = summary.errors() == null ? List.of() : summary.errors();
        List<String> trimmedErrors = new ArrayList<>();
        int maxErrors = Math.min(origErrors.size(), 10);
        for (int i = 0; i < maxErrors; i++) {
            trimmedErrors.add(trimText(origErrors.get(i), 256));
        }
        if (origFindings.size() > keepCount) {
            trimmedErrors.add("Truncated findings from " + origFindings.size() + " to " + keepCount
                    + " entries for 1 MiB Native Messaging transport.");
        }
        return new BrowserAuditSummary(
                summary.profilesScanned(),
                summary.totalExtensions(),
                summary.highRiskCount(),
                summary.sideloadedCount(),
                List.copyOf(trimmedFindings),
                List.copyOf(trimmedErrors));
    }

    private static AuditReport trimAuditReportEvidence(AuditReport report, int maxEvidenceChars) {
        List<AuditRuleEvaluation> evals = report.evaluations();
        List<AuditRuleEvaluation> trimmedEvals = new ArrayList<>(evals == null ? 0 : evals.size());
        if (evals != null) {
            for (AuditRuleEvaluation eval : evals) {
                trimmedEvals.add(new AuditRuleEvaluation(
                        eval.definition(),
                        trimCheckResultEvidence(eval.result(), maxEvidenceChars),
                        eval.durationMs(),
                        eval.manualOverride(),
                        eval.probeStatus()));
            }
        }
        String checksum = (report.reportId() != null
                && report.generatedAt() != null
                && report.endpoint() != null
                && report.riskLevel() != null)
                ? AuditReportGeneratorService.computeSha256Checksum(
                        report.reportId(),
                        report.generatedAt(),
                        report.endpoint(),
                        trimmedEvals,
                        report.globalScore(),
                        report.riskLevel(),
                        report.isSimulated(),
                        report.simulationReason())
                : report.sha256Checksum();
        ReportSealService.SignedSeal seal = ReportSealService.signChecksum(checksum);
        return new AuditReport(
                report.reportId(),
                report.generatedAt(),
                report.endpoint(),
                trimmedEvals,
                report.globalScore(),
                report.riskLevel(),
                report.scanDurationMs(),
                report.passedCount(),
                report.warningCount(),
                report.failedCount(),
                report.errorCount(),
                report.isSimulated(),
                report.simulationReason(),
                checksum,
                seal.signatureHex(),
                seal.publicKeyBase64());
    }

    private static CheckResult trimCheckResultEvidence(CheckResult result, int maxChars) {
        if (result == null || result.technicalEvidence() == null
                || result.technicalEvidence().length() <= maxChars) {
            return result;
        }
        String clipped = trimText(result.technicalEvidence(), maxChars);
        return switch (result) {
            case CheckResult.Success s -> new CheckResult.Success(s.message(), clipped);
            case CheckResult.Warning w -> new CheckResult.Warning(w.message(), clipped, w.remediationHint());
            case CheckResult.Failure f -> new CheckResult.Failure(f.message(), clipped, f.remediation());
            case CheckResult.ExecutionError e -> new CheckResult.ExecutionError(
                    e.errorCode(), e.message(), clipped, e.remediation());
        };
    }

    private static String trimText(String value, int maxChars) {
        if (value == null || value.length() <= maxChars) {
            return value;
        }
        if (maxChars <= 0) {
            return "[trimmed for 1 MiB Native Messaging transport]";
        }
        return value.substring(0, maxChars) + TRIMMED_SUFFIX;
    }

    private record LocalizedCommandView(
            String id,
            OsCommandCategory category,
            String categoryLabel,
            String titleKey,
            String title,
            String descriptionKey,
            String description,
            String cisRef,
            String dgssiRef,
            String windowsDisplayCmd,
            String linuxDisplayCmd,
            List<String> criticalIndicators,
            String remediationSnippet,
            boolean requiresElevation,
            boolean usesInternalBrowserService) {

        static LocalizedCommandView from(OsCommandSpec spec) {
            return new LocalizedCommandView(
                    spec.id(),
                    spec.category(),
                    I18n.get(spec.category().getI18nKey()),
                    spec.titleKey(),
                    I18n.get(spec.titleKey()),
                    spec.descriptionKey(),
                    I18n.get(spec.descriptionKey()),
                    spec.cisRef(),
                    spec.dgssiRef(),
                    spec.windowsDisplayCmd(),
                    spec.linuxDisplayCmd(),
                    spec.criticalIndicators(),
                    spec.remediationSnippet(),
                    spec.requiresElevation(),
                    spec.usesInternalBrowserService());
        }
    }

    private static List<LocalizedCommandView> localizedCommands() {
        return OsCommandCatalog.allCommands().stream()
                .map(LocalizedCommandView::from)
                .toList();
    }

    public static byte[] encodeFrame(String json) {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        byte[] header = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(bytes.length).array();
        byte[] combined = new byte[4 + bytes.length];
        System.arraycopy(header, 0, combined, 0, 4);
        System.arraycopy(bytes, 0, combined, 4, bytes.length);
        return combined;
    }
}

