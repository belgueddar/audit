package ma.ormvaa.cyberaudit.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.NetworkInterfaceInfo;
import ma.ormvaa.cyberaudit.model.RiskLevel;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Generates XSS-hardened HTML5 reports (with strict CSP and HTML entity escaping),
 * SIEM-ready JSON reports, OASIS SARIF 2.1.0 reports, SHA-256 content hashes, and Ed25519 signatures.
 */
public class AuditReportGeneratorService {

    private static final DateTimeFormatter ISO_FMT = DateTimeFormatter.ISO_OFFSET_DATE_TIME.withZone(ZoneOffset.UTC);

    public String generateJsonReport(AuditReport report) {
        try {
            JsonNode cachedAi = DecisionAiService.findCachedDecision(report.sha256Checksum());
            if (cachedAi == null) {
                return JsonSupport.prettyMapper().writeValueAsString(report);
            }
            ObjectNode tree = (ObjectNode) JsonSupport.prettyMapper().valueToTree(report);
            tree.set("aiDecision", cachedAi);
            return JsonSupport.prettyMapper().writeValueAsString(tree);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize AuditReport to JSON", e);
        }
    }

    /**
     * Generates an OASIS SARIF 2.1.0 JSON document compatible with GitHub Code Scanning,
     * GitLab Security Dashboard, and Microsoft Sentinel / Defender for Endpoint.
     */
    public String generateSarifReport(AuditReport report) {
        try {
            Map<String, Object> sarif = new LinkedHashMap<>();
            sarif.put("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
            sarif.put("version", "2.1.0");

            List<Map<String, Object>> rules = new ArrayList<>();
            List<Map<String, Object>> results = new ArrayList<>();

            for (AuditRuleEvaluation eval : report.evaluations()) {
                String ruleId = eval.definition().id().getCode();
                Map<String, Object> ruleObj = new LinkedHashMap<>();
                ruleObj.put("id", ruleId);
                ruleObj.put("name", eval.definition().id().name());
                ruleObj.put("shortDescription", Map.of("text", I18n.get(eval.definition().titleKey())));
                ruleObj.put("fullDescription", Map.of("text", I18n.get(eval.definition().descriptionKey())));
                ruleObj.put("help", Map.of("text", I18n.get(eval.definition().remediationKey())));
                ruleObj.put("properties", Map.of(
                        "cisControl", eval.definition().cisControlRef(),
                        "dgssiRef", eval.definition().dgssiRef(),
                        "weight", eval.definition().weight()
                ));
                rules.add(ruleObj);

                CheckResult res = eval.result();
                String sarifKind = switch (res) {
                    case CheckResult.Success _ -> "pass";
                    case CheckResult.Warning _ -> "fail";
                    case CheckResult.Failure _ -> "fail";
                    case CheckResult.ExecutionError _ -> "open";
                };
                String sarifLevel = switch (res) {
                    case CheckResult.Success _ -> "none";
                    case CheckResult.Warning _ -> "warning";
                    case CheckResult.Failure _ -> "error";
                    case CheckResult.ExecutionError _ -> "none";
                };

                Map<String, Object> resultObj = new LinkedHashMap<>();
                resultObj.put("ruleId", ruleId);
                resultObj.put("kind", sarifKind);
                resultObj.put("level", sarifLevel);
                resultObj.put("message", Map.of(
                        "text", res.message() + " | Evidence: " + res.technicalEvidence()
                ));
                String rawHost = (report.endpoint().hostname() == null || report.endpoint().hostname().isBlank())
                        ? "unknown" : report.endpoint().hostname();
                String encodedHost = URLEncoder.encode(rawHost, StandardCharsets.UTF_8).replace("+", "%20");
                resultObj.put("locations", List.of(Map.of(
                        "physicalLocation", Map.of(
                                "artifactLocation", Map.of(
                                        "uri", "endpoints/" + encodedHost + "/" + ruleId
                                )
                        ),
                        "logicalLocations", List.of(Map.of(
                                "name", rawHost,
                                "fullyQualifiedName", rawHost + "/" + ruleId,
                                "kind", "machine"
                        ))
                )));
                resultObj.put("properties", Map.of(
                        "statusCode", res.statusCode(),
                        "manualOverride", eval.manualOverride(),
                        "durationMs", eval.durationMs()
                ));
                results.add(resultObj);
            }

            Map<String, Object> driver = new LinkedHashMap<>();
            driver.put("name", "AuditCraft");
            driver.put("semanticVersion", "2.1.0");
            driver.put("informationUri", "https://auditcraft.dev");
            driver.put("rules", rules);

            Map<String, Object> runProps = new LinkedHashMap<>();
            runProps.put("reportId", report.reportId());
            runProps.put("generatedAt", ISO_FMT.format(report.generatedAt()));
            runProps.put("globalScore", report.globalScore());
            runProps.put("riskLevel", report.riskLevel().name());
            runProps.put("isSimulated", report.isSimulated());
            runProps.put("sha256Checksum", report.sha256Checksum());
            runProps.put("signatureAlgorithm", ReportSealService.ALGORITHM);
            runProps.put("signature", report.signature());
            runProps.put("signerPublicKey", report.signerPublicKey());
            runProps.put("hardwareFingerprintSha256", report.endpoint().hardwareFingerprintSha256());
            JsonNode cachedAi = DecisionAiService.findCachedDecision(report.sha256Checksum());
            if (cachedAi != null) {
                runProps.put("aiDecision", cachedAi);
            }

            Map<String, Object> run = new LinkedHashMap<>();
            run.put("tool", Map.of("driver", driver));
            run.put("results", results);
            run.put("properties", runProps);

            sarif.put("runs", List.of(run));
            return JsonSupport.prettyMapper().writeValueAsString(sarif);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize SARIF 2.1.0 report", e);
        }
    }

    public String generateHtmlReport(AuditReport report) {
        EndpointProfile ep = report.endpoint();
        String lang = I18n.getLocale().getLanguage();
        StringBuilder sb = new StringBuilder(8192);
        sb.append("""
                <!DOCTYPE html>
                <html lang=\"""")
                .append(escapeHtml(lang))
                .append("""
                ">
                <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
                """);
        sb.append("<title>").append(escapeHtml(I18n.get("app.title"))).append(" - ").append(escapeHtml(report.reportId())).append("</title>\n");
        sb.append("""
                <style>
                  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; }
                  .container { max-width: 1180px; margin: 0 auto; }
                  .header { background: #0f172a; color: #f8fafc; padding: 24px; border-radius: 10px; margin-bottom: 18px; }
                  .sim-banner { background: #fef3c7; border: 2px solid #d97706; color: #92400e; padding: 14px 18px; border-radius: 8px; font-weight: 700; margin-bottom: 18px; }
                  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 18px; }
                  .card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; }
                  .score { font-size: 34px; font-weight: 800; }
                  .badge { display: inline-block; padding: 3px 10px; border-radius: 4px; font-size: 12px; font-weight: 700; }
                  .badge-PASS, .badge-EXCELLENT { background: #dcfce7; color: #166534; }
                  .badge-WARN, .badge-MODERATE { background: #fef3c7; color: #92400e; }
                  .badge-FAIL, .badge-HIGH_RISK, .badge-CRITICAL { background: #fee2e2; color: #991b1b; }
                  .badge-ERROR { background: #e2e8f0; color: #334155; }
                  table { width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; margin-bottom: 18px; }
                  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; font-size: 13px; }
                  th { background: #f1f5f9; font-weight: 700; color: #334155; }
                  pre { margin: 4px 0 0 0; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; background: #f8fafc; padding: 6px; border-radius: 4px; border: 1px solid #e2e8f0; }
                  .seal { font-family: monospace; font-size: 12px; color: #475569; word-break: break-all; }
                </style>
                </head>
                <body>
                <div class="container">
                """);

        sb.append("<div class=\"header\">\n");
        sb.append("<h1>").append(escapeHtml(I18n.get("report.title"))).append("</h1>\n");
        sb.append("<p>").append(escapeHtml(I18n.get("report.meta",
                report.reportId(),
                ISO_FMT.format(report.generatedAt()),
                report.scanDurationMs()))).append("</p>\n");
        sb.append("</div>\n");

        if (report.isSimulated()) {
            sb.append("<div class=\"sim-banner\">");
            sb.append(escapeHtml(I18n.get("report.sim.banner")));
            if (report.simulationReason() != null && !report.simulationReason().isBlank()) {
                sb.append(" (").append(escapeHtml(report.simulationReason())).append(")");
            }
            sb.append("</div>\n");
        }

        sb.append("<div class=\"grid\">\n");
        sb.append("<div class=\"card\"><div>").append(escapeHtml(I18n.get("report.card.score")))
                .append("</div><div class=\"score\">")
                .append(report.globalScore()).append("/100</div><span class=\"badge badge-")
                .append(escapeHtml(report.riskLevel().name())).append("\">")
                .append(escapeHtml(I18n.get(report.riskLevel().getI18nKey()))).append("</span></div>\n");

        sb.append("<div class=\"card\"><div>").append(escapeHtml(I18n.get("report.card.endpoint")))
                .append("</div><strong>").append(escapeHtml(ep.hostname())).append("</strong><div>")
                .append(escapeHtml(ep.osName())).append(" (").append(escapeHtml(ep.architecture())).append(")</div><div>")
                .append(escapeHtml(I18n.get("report.card.user_elevated", ep.currentUser(), ep.elevated())))
                .append("</div></div>\n");

        sb.append("<div class=\"card\"><div>").append(escapeHtml(I18n.get("report.card.dist"))).append("</div><div>")
                .append(escapeHtml(I18n.get("report.card.passed"))).append(" <strong>").append(report.passedCount()).append("</strong></div><div>")
                .append(escapeHtml(I18n.get("report.card.warnings"))).append(" <strong>").append(report.warningCount()).append("</strong></div><div>")
                .append(escapeHtml(I18n.get("report.card.failures"))).append(" <strong>").append(report.failedCount()).append("</strong> | ")
                .append(escapeHtml(I18n.get("report.card.errors"))).append(" <strong>").append(report.errorCount()).append("</strong></div></div>\n");

        sb.append("<div class=\"card\"><div>").append(escapeHtml(I18n.get("report.card.hardware"))).append("</div><div>")
                .append(escapeHtml(ep.manufacturer())).append(" ").append(escapeHtml(ep.model())).append("</div><div>CPU: ")
                .append(escapeHtml(ep.cpuName())).append(" (").append(escapeHtml(I18n.get("report.card.cores", ep.logicalCores()))).append(")</div><div>RAM: ")
                .append(String.format(Locale.ROOT, "%.1f GB", ep.totalMemoryBytes() / (1024.0 * 1024.0 * 1024.0))).append("</div></div>\n");
        sb.append("</div>\n");

        JsonNode cachedAi = DecisionAiService.findCachedDecision(report.sha256Checksum());
        if (cachedAi != null) {
            appendAiDecisionHtml(sb, cachedAi);
        }

        sb.append("<h2>").append(escapeHtml(I18n.get("report.matrix.title"))).append("</h2>\n<table>\n<thead><tr>");
        sb.append("<th>").append(escapeHtml(I18n.get("report.matrix.col.rule"))).append("</th>")
                .append("<th>").append(escapeHtml(I18n.get("report.matrix.col.weight"))).append("</th>")
                .append("<th>").append(escapeHtml(I18n.get("report.matrix.col.standards"))).append("</th>")
                .append("<th>").append(escapeHtml(I18n.get("report.matrix.col.status"))).append("</th>")
                .append("<th>").append(escapeHtml(I18n.get("report.matrix.col.finding"))).append("</th>")
                .append("<th>").append(escapeHtml(I18n.get("report.matrix.col.remediation"))).append("</th>");
        sb.append("</tr></thead>\n<tbody>\n");

        for (AuditRuleEvaluation eval : report.evaluations()) {
            CheckResult res = eval.result();
            String statusCode = res.statusCode();
            sb.append("<tr>");
            sb.append("<td><strong>").append(escapeHtml(eval.definition().id().getCode())).append("</strong><br>")
                    .append(escapeHtml(I18n.get(eval.definition().titleKey())))
                    .append(eval.manualOverride() ? "<br><em>" + escapeHtml(I18n.get("report.matrix.manual_override")) + "</em>" : "")
                    .append("</td>");
            sb.append("<td>").append(eval.definition().weight()).append("%</td>");
            sb.append("<td>").append(escapeHtml(eval.definition().cisControlRef())).append("<br>")
                    .append(escapeHtml(eval.definition().dgssiRef())).append("</td>");
            sb.append("<td><span class=\"badge badge-").append(escapeHtml(statusCode)).append("\">")
                    .append(escapeHtml(statusCode)).append("</span></td>");
            sb.append("<td>").append(escapeHtml(res.message()))
                    .append("<pre>").append(escapeHtml(res.technicalEvidence())).append("</pre></td>");
            sb.append("<td>").append(escapeHtml(res.remediationText())).append("</td>");
            sb.append("</tr>\n");
        }
        sb.append("</tbody>\n</table>\n");

        sb.append("<h2>").append(escapeHtml(I18n.get("report.nic.title"))).append("</h2>\n<table>\n<thead><tr>");
        sb.append("<th>").append(escapeHtml(I18n.get("report.nic.col.iface"))).append("</th>")
                .append("<th>").append(escapeHtml(I18n.get("report.nic.col.mac"))).append("</th>")
                .append("<th>").append(escapeHtml(I18n.get("report.nic.col.ipv4"))).append("</th>")
                .append("<th>").append(escapeHtml(I18n.get("report.nic.col.ipv6"))).append("</th>")
                .append("<th>").append(escapeHtml(I18n.get("report.nic.col.mtu"))).append("</th>")
                .append("<th>").append(escapeHtml(I18n.get("report.nic.col.state"))).append("</th>");
        sb.append("</tr></thead>\n<tbody>\n");
        for (NetworkInterfaceInfo nif : ep.networkInterfaces()) {
            sb.append("<tr>");
            sb.append("<td><strong>").append(escapeHtml(nif.name())).append("</strong><br>")
                    .append(escapeHtml(nif.displayName())).append("</td>");
            sb.append("<td>").append(escapeHtml(nif.macAddress())).append("</td>");
            sb.append("<td>").append(escapeHtml(String.join(", ", nif.ipv4Addresses()))).append("</td>");
            sb.append("<td>").append(escapeHtml(String.join(", ", nif.ipv6Addresses()))).append("</td>");
            sb.append("<td>").append(nif.mtu()).append("</td>");
            sb.append("<td>").append(nif.up() ? "UP" : "DOWN").append("</td>");
            sb.append("</tr>\n");
        }
        sb.append("</tbody>\n</table>\n");

        sb.append("<div class=\"card\"><div class=\"seal\" data-sha256=\"").append(escapeHtml(report.sha256Checksum()))
                .append("\" data-signature=\"").append(escapeHtml(report.signature()))
                .append("\" data-pubkey=\"").append(escapeHtml(report.signerPublicKey()))
                .append("\"><strong>").append(escapeHtml(I18n.get("report.seal.integrity"))).append("</strong> ")
                .append(escapeHtml(report.sha256Checksum())).append("<br><strong>").append(escapeHtml(I18n.get("report.seal.signature"))).append("</strong> ")
                .append(escapeHtml(report.signature())).append("<br><strong>").append(escapeHtml(I18n.get("report.seal.pubkey"))).append("</strong> ")
                .append(escapeHtml(report.signerPublicKey())).append("<br><strong>").append(escapeHtml(I18n.get("report.seal.fingerprint"))).append("</strong> ")
                .append(escapeHtml(ep.hardwareFingerprintSha256())).append("</div></div>\n");
        sb.append("</div>\n</body>\n</html>\n");
        return sb.toString();
    }

    private static void appendAiDecisionHtml(StringBuilder sb, JsonNode ai) {
        sb.append("<h2>").append(escapeHtml(I18n.get("ai.title"))).append("</h2>\n");
        String risk = ai.path("overallRisk").asText("MEDIUM");
        sb.append("<div class=\"card\" style=\"margin-bottom:18px;border-left:4px solid #0f766e;\">");
        sb.append("<p><strong>").append(escapeHtml(I18n.get("ai.overall_risk"))).append(":</strong> ")
                .append("<span class=\"badge badge-").append(escapeHtml(risk)).append("\">")
                .append(escapeHtml(risk)).append("</span></p>");
        sb.append("<p>").append(escapeHtml(ai.path("executiveSummary").asText(""))).append("</p>");
        JsonNode prios = ai.path("priorities");
        if (prios.isArray() && !prios.isEmpty()) {
            sb.append("<table><thead><tr><th>#</th><th>Rule</th><th>Priority</th><th>Effort</th><th>Rationale &amp; Action</th></tr></thead><tbody>");
            int idx = 1;
            for (JsonNode p : prios) {
                sb.append("<tr><td>").append(idx++).append("</td><td><strong>")
                        .append(escapeHtml(p.path("ruleId").asText())).append("</strong></td><td>")
                        .append(escapeHtml(p.path("priority").asText())).append("</td><td>")
                        .append(escapeHtml(p.path("effort").asText(""))).append("</td><td>")
                        .append(escapeHtml(p.path("rationale").asText())).append("<pre>")
                        .append(escapeHtml(p.path("action").asText())).append("</pre></td></tr>");
            }
            sb.append("</tbody></table>");
        }
        JsonNode wins = ai.path("quickWins");
        if (wins.isArray() && !wins.isEmpty()) {
            sb.append("<p><strong>").append(escapeHtml(I18n.get("ai.quick_wins"))).append(":</strong></p><ul>");
            for (JsonNode w : wins) {
                sb.append("<li>").append(escapeHtml(w.asText())).append("</li>");
            }
            sb.append("</ul>");
        }
        sb.append("<p><em>").append(escapeHtml(I18n.get("ai.disclaimer"))).append("</em></p></div>\n");
    }

    /**
     * Strict HTML entity escaping preventing XSS injection across all dynamic report fields.
     */
    public static String escapeHtml(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(input.length() + 16);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#x27;");
                default -> out.append(c);
            }
        }
        return out.toString();
    }

    public static String computeSha256Checksum(
            String reportId,
            Instant generatedAt,
            EndpointProfile endpoint,
            List<AuditRuleEvaluation> evaluations,
            int globalScore,
            RiskLevel riskLevel,
            boolean isSimulated,
            String simulationReason) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            updateLengthPrefixed(md, "opencyber-seal-v2");
            updateLengthPrefixed(md, reportId);
            updateLengthPrefixed(md, String.valueOf(generatedAt.toEpochMilli()));
            updateLengthPrefixed(md, endpoint.hostname());
            updateLengthPrefixed(md, endpoint.hardwareFingerprintSha256());
            updateLengthPrefixed(md, String.valueOf(globalScore));
            updateLengthPrefixed(md, riskLevel.name());
            updateLengthPrefixed(md, String.valueOf(isSimulated));
            updateLengthPrefixed(md, simulationReason == null ? "" : simulationReason);

            for (AuditRuleEvaluation eval : evaluations) {
                updateLengthPrefixed(md, eval.definition().id().name());
                updateLengthPrefixed(md, eval.result().statusCode());
                updateLengthPrefixed(md, String.valueOf(eval.manualOverride()));
                updateLengthPrefixed(md, eval.result().message());
                updateLengthPrefixed(md, eval.result().technicalEvidence());
                updateLengthPrefixed(md, eval.result().remediationText());
            }

            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", e);
        }
    }

    /**
     * Writes an audit report safely without following symlinks, using owner-only (0600)
     * POSIX permissions when supported and atomic temp-file replacement.
     */
    public static void writeSecureReport(Path target, String content) throws IOException {
        writeSecureReport(target, content, null);
    }

    private static final Set<Path> PERMITTED_SYSTEM_ROOT_SYMLINKS = Set.of(
            Path.of("/tmp"),
            Path.of("/var"),
            Path.of("/var/tmp"),
            Path.of("/home"),
            Path.of("/Users"));

    private static void assertNoUnsafeAncestorSymlinks(Path parent) throws IOException {
        if (Files.isSymbolicLink(parent) && !PERMITTED_SYSTEM_ROOT_SYMLINKS.contains(parent)) {
            throw new IOException("Refusing to write report inside symbolic-link directory: " + parent);
        }
        Path cur = parent.getParent();
        while (cur != null) {
            if (Files.isSymbolicLink(cur) && !PERMITTED_SYSTEM_ROOT_SYMLINKS.contains(cur)) {
                throw new IOException("Refusing to write report through symbolic-link ancestor directory: " + cur);
            }
            cur = cur.getParent();
        }
    }

    /**
     * Writes an audit report safely without following symlinks, using owner-only (0600)
     * POSIX permissions when supported (optionally transferring ownership to a validated
     * desktop owner when exported by a root/sudo session) and atomic temp-file replacement.
     */
    public static void writeSecureReport(Path target, String content, String posixOwner) throws IOException {
        Path normalized = target.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(normalized)) {
            throw new IOException("Refusing to write report to symbolic link: " + normalized);
        }
        Path parent = normalized.getParent();
        if (parent == null) {
            throw new IOException("Invalid report target path: " + normalized);
        }
        assertNoUnsafeAncestorSymlinks(parent);
        Files.createDirectories(parent);
        assertNoUnsafeAncestorSymlinks(parent);
        Path tmp;
        try {
            Set<PosixFilePermission> ownerOnly = PosixFilePermissions.fromString("rw-------");
            tmp = Files.createTempFile(parent, ".opencyber-report-", ".tmp",
                    PosixFilePermissions.asFileAttribute(ownerOnly));
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem (e.g. Windows)
            tmp = Files.createTempFile(parent, ".opencyber-report-", ".tmp");
        }
        try {
            Files.writeString(tmp, content, StandardCharsets.UTF_8);
            if (posixOwner != null && !posixOwner.isBlank()) {
                try {
                    PosixFileAttributeView view = Files.getFileAttributeView(tmp, PosixFileAttributeView.class);
                    if (view != null) {
                        var lookup = tmp.getFileSystem().getUserPrincipalLookupService();
                        UserPrincipal ownerPrincipal = lookup.lookupPrincipalByName(posixOwner.trim());
                        view.setOwner(ownerPrincipal);
                        try {
                            GroupPrincipal groupPrincipal = lookup.lookupPrincipalByGroupName(posixOwner.trim());
                            view.setGroup(groupPrincipal);
                        } catch (IOException | UnsupportedOperationException ignored) {
                            // Primary group name may differ from username on some distros
                        }
                    }
                } catch (UnsupportedOperationException ignored) {
                    // Non-POSIX filesystem
                }
            }
            try {
                Files.move(tmp, normalized, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, normalized, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException ex) {
            Files.deleteIfExists(tmp);
            throw ex;
        }
    }

    private static void updateLengthPrefixed(MessageDigest md, String value) {
        byte[] bytes = (value == null ? "" : value).getBytes(StandardCharsets.UTF_8);
        md.update(ByteBuffer.allocate(4).putInt(bytes.length).array());
        md.update(bytes);
    }
}

