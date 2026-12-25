package ma.ormvaa.cyberaudit.service;

import com.fasterxml.jackson.databind.JsonNode;
import ma.ormvaa.cyberaudit.model.AuditReport;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Verifies exported AuditCraft reports. JSON reports are fully recomputed and
 * signature-checked. HTML and SARIF seals are verified against the embedded checksum.
 */
public final class ReportVerifier {

    private static final long MAX_REPORT_BYTES = 16L * 1024L * 1024L;
    private static final Pattern HTML_CHECKSUM = Pattern.compile("data-sha256=\"([0-9a-fA-F]{64})\"");
    private static final Pattern HTML_SIGNATURE = Pattern.compile("data-signature=\"([0-9a-fA-F]{128})\"");
    private static final Pattern HTML_PUBKEY = Pattern.compile("data-pubkey=\"([A-Za-z0-9+/=]+)\"");

    public record Result(boolean valid, String format, String detail) {
    }

    private ReportVerifier() {
    }

    public static Result verify(Path reportPath) throws IOException {
        if (reportPath == null || !Files.isRegularFile(reportPath)) {
            return new Result(false, "unknown", "Report file not found");
        }
        if (Files.size(reportPath) > MAX_REPORT_BYTES) {
            return new Result(false, "unknown", "Report exceeds " + MAX_REPORT_BYTES + " bytes");
        }
        String content = Files.readString(reportPath, StandardCharsets.UTF_8);
        String name = reportPath.getFileName().toString().toLowerCase(Locale.ROOT);
        if (name.endsWith(".json") || content.stripLeading().startsWith("{")) {
            JsonNode root = JsonSupport.prettyMapper().readTree(content);
            if (root.has("runs") && root.has("version")) {
                return verifySarif(root);
            }
            return verifyJson(content);
        }
        if (name.endsWith(".sarif")) {
            return verifySarif(JsonSupport.prettyMapper().readTree(content));
        }
        if (name.endsWith(".html") || name.endsWith(".htm") || content.contains("<html")) {
            return verifyHtml(content);
        }
        return new Result(false, "unknown", "Unsupported report format");
    }

    static Result verifyJson(String content) throws IOException {
        AuditReport report = JsonSupport.prettyMapper().readValue(content, AuditReport.class);
        if (report == null || report.endpoint() == null || report.evaluations() == null) {
            return new Result(false, "json", "JSON report is missing required fields");
        }
        String recomputed = AuditReportGeneratorService.computeSha256Checksum(
                report.reportId(),
                report.generatedAt(),
                report.endpoint(),
                report.evaluations(),
                report.globalScore(),
                report.riskLevel(),
                report.isSimulated(),
                report.simulationReason());
        if (report.sha256Checksum() == null || !report.sha256Checksum().equalsIgnoreCase(recomputed)) {
            return new Result(false, "json", "SHA-256 checksum does not match report content");
        }
        if (!ReportSealService.verify(report.sha256Checksum(), report.signature(), report.signerPublicKey())) {
            return new Result(false, "json", "Ed25519 signature is missing or invalid");
        }
        return new Result(true, "json", "JSON checksum and Ed25519 signature verified");
    }

    static Result verifySarif(JsonNode root) {
        JsonNode props = root.path("runs").path(0).path("properties");
        String checksum = props.path("sha256Checksum").asText("");
        String signature = props.path("signature").asText("");
        String publicKey = props.path("signerPublicKey").asText("");
        if (!ReportSealService.verify(checksum, signature, publicKey)) {
            return new Result(false, "sarif", "SARIF Ed25519 seal is missing or invalid");
        }
        return new Result(true, "sarif", "SARIF Ed25519 signature verified against embedded checksum");
    }

    static Result verifyHtml(String content) {
        String checksum = firstGroup(HTML_CHECKSUM, content);
        String signature = firstGroup(HTML_SIGNATURE, content);
        String publicKey = firstGroup(HTML_PUBKEY, content);
        if (!ReportSealService.verify(checksum, signature, publicKey)) {
            return new Result(false, "html", "HTML Ed25519 seal is missing or invalid");
        }
        return new Result(true, "html", "HTML Ed25519 signature verified against embedded checksum");
    }

    private static String firstGroup(Pattern pattern, String content) {
        Matcher matcher = pattern.matcher(content == null ? "" : content);
        return matcher.find() ? matcher.group(1) : "";
    }
}
