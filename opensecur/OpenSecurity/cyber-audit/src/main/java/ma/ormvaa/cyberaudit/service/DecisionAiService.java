package ma.ormvaa.cyberaudit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.RuleId;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Bridges the desktop app to the Python 3 decision host (ma.ormvaa.cyberaudit.decision)
 * using the same 4-byte little-endian length-prefixed JSON protocol as Chrome Native Messaging.
 * The Gemini API key never reaches the JVM: the Python host reads it from its own protected config.
 */
public final class DecisionAiService {

    private static final Logger LOG = LoggerFactory.getLogger(DecisionAiService.class);
    private static final ObjectMapper MAPPER = JsonSupport.compactMapper();
    private static final int MAX_REPLY_FRAME = 1_048_576;
    private static final int MAX_DESKTOP_REQUEST_FRAME = 8 * 1024 * 1024;
    private static final long MAX_MULTIMODAL_FILE_BYTES = 4L * 1024 * 1024;
    private static final long TIMEOUT_SECONDS = 75;
    public static final String SCRIPT_ENV = "OPENCYBER_DECISION_HOST_SCRIPT";
    public static final String PYTHON_ENV = "OPENCYBER_PYTHON";
    private static final Map<String, JsonNode> DECISION_CACHE = new ConcurrentHashMap<>();
    private static final Map<String, JsonNode> LATEST_DECISION_BY_SHA = new ConcurrentHashMap<>();
    private static final Object PIPE_LOCK = new Object();
    private static PersistentPipe sharedPipe;

    /** Returns the most recently generated AI decision for a given report SHA-256 checksum, if any. */
    public static JsonNode findCachedDecision(String sha256Checksum) {
        if (sha256Checksum == null || sha256Checksum.isBlank()) {
            return null;
        }
        return LATEST_DECISION_BY_SHA.get(sha256Checksum);
    }

    /** Records an AI decision under a report checksum (used by tests and analyze()). */
    public static void putCachedDecision(String sha256Checksum, JsonNode decision) {
        if (sha256Checksum != null && !sha256Checksum.isBlank() && decision != null) {
            LATEST_DECISION_BY_SHA.put(sha256Checksum, decision);
        }
    }

    /** Result of a decision request: either a payload or a user-presentable error. */
    public record Outcome(JsonNode payload, String error, boolean cached) {
        public Outcome(JsonNode payload, String error) {
            this(payload, error, false);
        }

        public boolean ok() {
            return error == null;
        }
    }

    /** Maps each CIS/DGSSI audit rule to its primary allowlisted Command Hub diagnostic ID. */
    public static String commandHubIdForRule(RuleId ruleId) {
        return switch (ruleId) {
            case R01_LOCAL_ADMIN_PRIVILEGES -> "CMD_01";
            case R02_DISK_ENCRYPTION -> "CMD_04";
            case R03_HOST_FIREWALL -> "CMD_07";
            case R04_ANTIVIRUS_EDR_MAC -> "CMD_14";
            case R05_SCREEN_LOCK_TIMEOUT -> "CMD_02";
            case R06_OS_PATCH_HYGIENE -> "CMD_15";
            case R07_UAC_SUDO_ENFORCEMENT -> "CMD_03";
            case R08_REMOTE_ACCESS_HARDENING -> "CMD_10";
            case R09_SMB_LEGACY_PROTOCOLS -> "CMD_09";
            case R10_REMOVABLE_MEDIA_CONTROL -> "CMD_06";
            case R11_MEMORY_INTEGRITY_VBS -> "CMD_12";
            case R12_AUDIT_LOGGING_RETENTION -> "CMD_18";
            case R13_PASSWORD_POLICY -> "CMD_02";
            case R14_CLEARTEXT_PORTS -> "CMD_08";
            case R15_BROWSER_EXTENSIONS -> "CMD_20";
        };
    }

    /** Builds the minimal, evidence-bounded audit summary sent to the host. */
    public ObjectNode buildReportSummary(AuditReport report, String mode, String strategy) {
        ObjectNode root = MAPPER.createObjectNode();
        root.put("language", I18n.getLocale().getLanguage().equals("fr") ? "fr" : "en");
        root.put("mode", mode);
        root.put("strategy", strategy);
        root.put("score", report.globalScore());
        root.put("riskLevel", report.riskLevel().name());
        root.put("platform", report.endpoint().platform().name());
        ArrayNode findings = root.putArray("findings");
        for (AuditRuleEvaluation ev : report.evaluations()) {
            CheckResult r = ev.result();
            if (r.isCompliant()) {
                continue;
            }
            ObjectNode f = findings.addObject();
            f.put("ruleId", ev.definition().id().getCode());
            f.put("title", I18n.get(ev.definition().titleKey()));
            f.put("category", ev.definition().category().name());
            f.put("status", r.statusCode());
            f.put("weight", ev.definition().weight());
            f.put("evidence", r.technicalEvidence() == null ? "" : r.technicalEvidence());
        }
        return root;
    }

    public Outcome analyze(AuditReport report, String mode, String strategy) {
        String lang = I18n.getLocale().getLanguage().equals("fr") ? "fr" : "en";
        String cacheKey = report.sha256Checksum() + "|" + lang + "|" + mode + "|" + strategy;
        JsonNode hit = DECISION_CACHE.get(cacheKey);
        if (hit != null) {
            putCachedDecision(report.sha256Checksum(), hit);
            return new Outcome(hit, null, true);
        }
        ObjectNode summary = buildReportSummary(report, mode, strategy);
        if (summary.get("findings").isEmpty()) {
            return new Outcome(null, I18n.get("ai.error.no_findings"));
        }
        ObjectNode request = MAPPER.createObjectNode();
        request.put("action", "ANALYZE_AUDIT");
        request.set("report", summary);
        Outcome out = sendRequest(request);
        if (out.ok() && out.payload() != null) {
            DECISION_CACHE.put(cacheKey, out.payload());
            putCachedDecision(report.sha256Checksum(), out.payload());
        }
        return out;
    }

    /** Compares an older baseline scan against a newer scan to explain posture drift, regressions, and gains. */
    public Outcome compareScans(AuditReport baseline, AuditReport current) {
        ObjectNode request = MAPPER.createObjectNode();
        request.put("action", "COMPARE_SCANS");
        request.set("baseline", buildReportSummaryAllRules(baseline));
        request.set("current", buildReportSummaryAllRules(current));
        return sendRequest(request);
    }

    /** Sends a single rule evaluation to the Python host for deep OS-specific Explain & Fix guidance. */
    public Outcome explainRule(AuditRuleEvaluation eval, OsPlatform platform, boolean elevated) {
        AuditRuleDefinition def = eval.definition();
        CheckResult res = eval.result();
        ObjectNode rule = MAPPER.createObjectNode();
        rule.put("language", I18n.getLocale().getLanguage().equals("fr") ? "fr" : "en");
        rule.put("platform", platform.name());
        rule.put("elevated", elevated);
        rule.put("ruleId", def.id().getCode());
        rule.put("title", I18n.get(def.titleKey()));
        rule.put("category", def.category().name());
        rule.put("standards", def.cisControlRef() + " / " + def.dgssiRef());
        rule.put("status", res.statusCode());
        rule.put("weight", def.weight());
        String ev = (res.message() == null ? "" : res.message()) + "\n"
                + (res.technicalEvidence() == null ? "" : res.technicalEvidence());
        rule.put("evidence", ev);
        rule.put("remediationHint", platform == OsPlatform.WINDOWS ? def.windowsCommandHint() : def.linuxCommandHint());

        ObjectNode request = MAPPER.createObjectNode();
        request.put("action", "EXPLAIN_RULE");
        request.set("rule", rule);
        return sendRequest(request);
    }

    /** Interactive Q&A ("Ask the Auditor") grounded on the current audit report. */
    public Outcome askAuditor(AuditReport report, String question) {
        if (question == null || question.isBlank()) {
            return new Outcome(null, I18n.get("ai.ask.empty"));
        }
        ObjectNode summary = buildReportSummaryAllRules(report);
        ObjectNode request = MAPPER.createObjectNode();
        request.put("action", "ASK_AUDITOR");
        request.set("report", summary);
        request.put("question", question.trim());
        return sendRequest(request);
    }

    /**
     * Real-time Screen Guard evaluation via Gemini Decision 2 ({@code /v1beta/decisions})
     * with optional System-1 -> System-2 escalation for uncertain probabilities (0.50..0.89).
     */
    public Outcome decideScreenGuard(byte[] jpegBytes, List<String> packs,
                                     boolean escalateUncertain, boolean forceExplain) {
        if (jpegBytes == null || jpegBytes.length == 0) {
            return new Outcome(null, "Empty screen capture.");
        }
        ObjectNode req = MAPPER.createObjectNode();
        req.put("action", "DECIDE_SCREEN_GUARD");
        req.put("language", I18n.getLocale().getLanguage().equals("fr") ? "fr" : "en");
        req.put("imageMimeType", "image/jpeg");
        req.put("imageData", Base64.getEncoder().encodeToString(jpegBytes));
        req.put("escalateUncertain", escalateUncertain);
        req.put("forceExplain", forceExplain);
        ArrayNode packArr = req.putArray("packs");
        if (packs != null) {
            for (String p : packs) {
                packArr.add(p);
            }
        }
        return sendRequest(req);
    }

    /**
     * Evaluates a non-clickable defanged URL &amp; its unfurled redirect chain with Gemini Decision 2.
     */
    public Outcome decideLinkThreat(LinkSecurityService.UnfurlResult unfurled) {
        ObjectNode link = MAPPER.createObjectNode();
        link.put("language", I18n.getLocale().getLanguage().equals("fr") ? "fr" : "en");
        link.put("defangedOriginal", unfurled.defangedOriginal());
        link.put("defangedFinal", unfurled.defangedFinal());
        ArrayNode hops = link.putArray("hops");
        for (LinkSecurityService.Hop h : unfurled.hops()) {
            hops.add("#" + h.step() + " [" + h.statusCode() + "] " + h.defangedUrl() + " (" + h.note() + ")");
        }
        ArrayNode flags = link.putArray("localFlags");
        for (String f : unfurled.heuristicFlags()) {
            flags.add(f);
        }
        ObjectNode req = MAPPER.createObjectNode();
        req.put("action", "DECIDE_LINK_THREAT");
        req.set("link", link);
        return sendRequest(req);
    }

    /**
     * Multimodal file threat inspection (PDF document fraud/quishing, image lures, or audio vishing)
     * powered by Gemini Decision 2.
     */
    public Outcome decideMultimodalAsset(Path file, String mimeType, String localSpoofWarning) {
        try {
            long size = Files.size(file);
            if (size <= 0) {
                return new Outcome(null, I18n.get("guard.asset.empty"));
            }
            if (size > MAX_MULTIMODAL_FILE_BYTES) {
                return new Outcome(null, I18n.get("guard.asset.too_large"));
            }
            byte[] raw = Files.readAllBytes(file);
            ObjectNode asset = MAPPER.createObjectNode();
            asset.put("language", I18n.getLocale().getLanguage().equals("fr") ? "fr" : "en");
            asset.put("fileName", file.getFileName() == null ? "asset" : file.getFileName().toString());
            asset.put("mimeType", mimeType);
            asset.put("data", Base64.getEncoder().encodeToString(raw));
            if (localSpoofWarning != null && !localSpoofWarning.isBlank()) {
                asset.put("localSpoofWarning", localSpoofWarning);
            }
            ObjectNode req = MAPPER.createObjectNode();
            req.put("action", "DECIDE_MULTIMODAL_ASSET");
            req.set("asset", asset);
            return sendRequest(req);
        } catch (IOException e) {
            return new Outcome(null, "Failed to read file: " + e.getMessage());
        }
    }

    /** Queries the Python decision host for current Gemini API key status (never returns the raw secret). */
    public Outcome getConfigStatus() {
        ObjectNode req = MAPPER.createObjectNode();
        req.put("action", "GET_CONFIG_STATUS");
        return sendRequest(req);
    }

    /** Saves the Gemini API key (and optional model names) into the Python host's protected local store (DPAPI / 0600). */
    public Outcome saveApiKey(String apiKey, String geminiModel, String decisionModel) {
        if (apiKey == null || apiKey.isBlank()) {
            return new Outcome(null, I18n.get("ai.key.error.empty"));
        }
        ObjectNode req = MAPPER.createObjectNode();
        req.put("action", "SET_API_KEY");
        req.put("apiKey", apiKey.trim());
        if (geminiModel != null && !geminiModel.isBlank()) {
            req.put("geminiModel", geminiModel.trim());
        }
        if (decisionModel != null && !decisionModel.isBlank()) {
            req.put("decisionModel", decisionModel.trim());
        }
        return sendRequest(req);
    }

    /** Removes the stored Gemini API key from the Python host's local config file. */
    public Outcome clearApiKey() {
        ObjectNode req = MAPPER.createObjectNode();
        req.put("action", "CLEAR_API_KEY");
        return sendRequest(req);
    }

    /** Cleanly closes the shared persistent Python decision host pipe on application shutdown. */
    public static void shutdownPersistentHost() {
        synchronized (PIPE_LOCK) {
            if (sharedPipe != null) {
                sharedPipe.close();
                sharedPipe = null;
            }
        }
    }

    private ObjectNode buildReportSummaryAllRules(AuditReport report) {
        ObjectNode root = MAPPER.createObjectNode();
        root.put("language", I18n.getLocale().getLanguage().equals("fr") ? "fr" : "en");
        root.put("mode", "TECHNICAL");
        root.put("strategy", "RISK");
        root.put("score", report.globalScore());
        root.put("riskLevel", report.riskLevel().name());
        root.put("platform", report.endpoint().platform().name());
        ArrayNode findings = root.putArray("findings");
        for (AuditRuleEvaluation ev : report.evaluations()) {
            CheckResult r = ev.result();
            ObjectNode f = findings.addObject();
            f.put("ruleId", ev.definition().id().getCode());
            f.put("title", I18n.get(ev.definition().titleKey()));
            f.put("category", ev.definition().category().name());
            f.put("status", r.statusCode());
            f.put("weight", ev.definition().weight());
            f.put("evidence", r.technicalEvidence() == null ? "" : r.technicalEvidence());
        }
        return root;
    }

    private Outcome sendRequest(ObjectNode request) {
        Path script = locateScript();
        if (script == null) {
            return new Outcome(null, I18n.get("ai.error.no_script"));
        }
        byte[] body;
        try {
            body = MAPPER.writeValueAsBytes(request);
        } catch (IOException e) {
            return new Outcome(null, I18n.get("ai.error.generic"));
        }
        if (body.length > MAX_DESKTOP_REQUEST_FRAME) {
            return new Outcome(null, I18n.get("ai.error.too_large"));
        }

        synchronized (PIPE_LOCK) {
            for (int attempt = 0; attempt < 2; attempt++) {
                try {
                    if (sharedPipe == null || !sharedPipe.isAlive()) {
                        if (sharedPipe != null) {
                            sharedPipe.close();
                        }
                        sharedPipe = openPersistentPipe(script);
                    }
                    if (sharedPipe == null) {
                        return new Outcome(null, I18n.get("ai.error.no_python"));
                    }
                    byte[] reply = sharedPipe.roundTrip(body);
                    JsonNode node = MAPPER.readTree(reply);
                    if (node.path("ok").asBoolean(false)) {
                        return new Outcome(node.path("payload"), null);
                    }
                    String err = node.path("error").asText("");
                    return new Outcome(null, err.isBlank() ? I18n.get("ai.error.generic") : err);
                } catch (IOException e) {
                    LOG.debug("Decision host pipe attempt {} failed: {}", attempt + 1, e.getMessage());
                    if (sharedPipe != null) {
                        sharedPipe.close();
                        sharedPipe = null;
                    }
                }
            }
        }
        return new Outcome(null, I18n.get("ai.error.no_python"));
    }

    private static PersistentPipe openPersistentPipe(Path script) {
        for (List<String> interpreter : interpreterCandidates()) {
            List<String> cmd = new ArrayList<>(interpreter);
            cmd.add(script.toString());
            cmd.add("--desktop-pipe");
            try {
                Process proc = new ProcessBuilder(cmd)
                        .redirectError(ProcessBuilder.Redirect.DISCARD)
                        .start();
                return new PersistentPipe(proc);
            } catch (IOException e) {
                LOG.debug("Decision host launch failed with {}: {}", interpreter, e.getClass().getSimpleName());
            }
        }
        return null;
    }

    private static final class PersistentPipe {
        private final Process process;
        private final OutputStream out;
        private final DataInputStream in;

        PersistentPipe(Process process) {
            this.process = process;
            this.out = process.getOutputStream();
            this.in = new DataInputStream(process.getInputStream());
        }

        boolean isAlive() {
            return process.isAlive();
        }

        byte[] roundTrip(byte[] body) throws IOException {
            out.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(body.length).array());
            out.write(body);
            out.flush();

            CompletableFuture<byte[]> reader = new CompletableFuture<>();
            Thread.ofVirtual().name("decision-pipe-read").start(() -> {
                try {
                    byte[] header = new byte[4];
                    in.readFully(header);
                    int len = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN).getInt();
                    if (len <= 0 || len > MAX_REPLY_FRAME) {
                        throw new IOException("Invalid frame length: " + len);
                    }
                    byte[] buf = new byte[len];
                    in.readFully(buf);
                    reader.complete(buf);
                } catch (IOException e) {
                    reader.completeExceptionally(e);
                }
            });

            try {
                return reader.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            } catch (TimeoutException te) {
                close();
                throw new IOException("Decision host timed out", te);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                close();
                throw new IOException("Decision host interrupted", ie);
            } catch (ExecutionException ee) {
                close();
                Throwable cause = ee.getCause();
                throw (cause instanceof IOException ioe) ? ioe : new IOException(cause);
            }
        }

        void close() {
            try {
                out.close();
            } catch (IOException ignored) {
            }
            try {
                in.close();
            } catch (IOException ignored) {
            }
            process.destroy();
            try {
                if (!process.waitFor(500, TimeUnit.MILLISECONDS)) {
                    process.destroyForcibly();
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                process.destroyForcibly();
            }
        }
    }

    static List<List<String>> interpreterCandidates() {
        List<List<String>> out = new ArrayList<>();
        String override = System.getenv(PYTHON_ENV);
        if (override != null && !override.isBlank()) {
            out.add(isolatedInterpreter(override.trim()));
        }
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        if (windows) {
            out.add(List.of("py", "-3", "-I"));
            out.add(List.of("python", "-I"));
        } else {
            out.add(List.of("python3", "-I"));
            out.add(List.of("python", "-I"));
        }
        return out;
    }

    static List<String> isolatedInterpreter(String executable) {
        if (executable.endsWith(" -I") || executable.contains(" -I ")) {
            return List.of(executable.split("\\s+"));
        }
        return List.of(executable, "-I");
    }

    static Path locateScript() {
        String override = System.getenv(SCRIPT_ENV);
        if (override != null && !override.isBlank()) {
            Path p = Path.of(override.trim());
            return Files.isRegularFile(p) ? p : null;
        }
        String rel = "scripts/python/opencyber_decision_host.py";
        List<Path> bases = new ArrayList<>();
        try {
            Path code = Path.of(DecisionAiService.class.getProtectionDomain().getCodeSource().getLocation().toURI())
                    .toAbsolutePath();
            Path dir = Files.isDirectory(code) ? code : code.getParent();
            for (int i = 0; i < 6 && dir != null; i++, dir = dir.getParent()) {
                bases.add(dir);
                bases.add(dir.resolve("app"));
                bases.add(dir.resolve("cyber-audit"));
            }
        } catch (Exception ignored) {
            // fall through to remaining candidates
        }
        for (Path base : bases) {
            Path p = base.resolve(rel);
            if (Files.isRegularFile(p)) {
                return p;
            }
        }
        return null;
    }
}
