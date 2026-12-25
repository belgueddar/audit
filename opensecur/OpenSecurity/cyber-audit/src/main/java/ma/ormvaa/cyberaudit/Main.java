package ma.ormvaa.cyberaudit;

import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.RiskLevel;
import ma.ormvaa.cyberaudit.nativehost.NativeMessagingHost;
import ma.ormvaa.cyberaudit.probe.DefaultOsProbeExecutor;
import ma.ormvaa.cyberaudit.probe.OsProbeExecutor;
import ma.ormvaa.cyberaudit.service.AuditEvaluatorService;
import ma.ormvaa.cyberaudit.service.AuditReportGeneratorService;
import ma.ormvaa.cyberaudit.service.BrowserExtensionAuditService;
import ma.ormvaa.cyberaudit.service.CommandExecutionService;
import ma.ormvaa.cyberaudit.service.EndpointTelemetryService;
import ma.ormvaa.cyberaudit.service.ParallelAuditScannerService;
import ma.ormvaa.cyberaudit.service.ReportVerifier;
import ma.ormvaa.cyberaudit.ui.fx.AppState;
import ma.ormvaa.cyberaudit.ui.fx.AuditApp;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.awt.GraphicsEnvironment;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Unified entry point supporting:
 * 1. Chrome Native Messaging Host mode (`--native-host` or `chrome-extension://...`)
 * 2. Headless CLI scan mode (`--scan --format json|html|sarif --out <path> [--locale en|fr] [--elevate]`)
 * 3. Cross-platform HiDPI JavaFX 25 Desktop Dashboard mode
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) {
        if (isNativeHostInvocation(args)) {
            // Isolate binary stdout stream BEFORE SLF4J/Logback or any library initializes
            InputStream nativeIn = System.in;
            OutputStream nativeOut = System.out;
            System.setOut(System.err);
            configureWritableLogDir();
            runNativeHostMode(nativeIn, nativeOut);
            return;
        }
        configureWritableLogDir();

        if (hasFlag(args, "--help") || hasFlag(args, "-h")) {
            printUsage();
            return;
        }
        if (hasFlag(args, "--verify")) {
            int code = runCliVerifyMode(args);
            System.exit(code);
            return;
        }
        if (hasFlag(args, "--scan")) {
            int elevateCode = relaunchElevatedScanIfRequested(args);
            if (elevateCode >= 0) {
                System.exit(elevateCode);
                return;
            }
            int code = runCliScanMode(args);
            System.exit(code);
            return;
        }
        runDesktopGuiMode();
    }

    private static Logger log() {
        return LoggerFactory.getLogger(Main.class);
    }

    static void configureWritableLogDir() {
        if (System.getProperty("opencyber.log.dir") != null) {
            return;
        }
        Path preferred;
        if (OsPlatform.current() == OsPlatform.WINDOWS) {
            String localAppData = System.getenv("LOCALAPPDATA");
            preferred = (localAppData != null && !localAppData.isBlank())
                    ? Path.of(localAppData, "OpenCyber", "logs")
                    : Path.of(System.getProperty("user.home", "."), ".ormvaa-audit", "logs");
        } else {
            String xdgState = System.getenv("XDG_STATE_HOME");
            preferred = (xdgState != null && !xdgState.isBlank())
                    ? Path.of(xdgState, "opencyber", "logs")
                    : Path.of(System.getProperty("user.home", "/tmp"), ".ormvaa-audit", "logs");
        }

        if (ensureWritableDir(preferred)) {
            System.setProperty("opencyber.log.dir", preferred.toAbsolutePath().toString());
            return;
        }
        Path fallback = createPrivateTempLogDir();
        if (fallback != null) {
            System.setProperty("opencyber.log.dir", fallback.toAbsolutePath().toString());
        }
    }

    private static boolean ensureWritableDir(Path dir) {
        try {
            if (Files.exists(dir, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    && Files.isSymbolicLink(dir)) {
                return false;
            }
            if (OsPlatform.current() != OsPlatform.WINDOWS) {
                var ownerPerms = java.nio.file.attribute.PosixFilePermissions.fromString("rwx------");
                Files.createDirectories(dir, java.nio.file.attribute.PosixFilePermissions.asFileAttribute(ownerPerms));
                try {
                    Files.setPosixFilePermissions(dir, ownerPerms);
                } catch (UnsupportedOperationException | SecurityException ignored) {
                }
            } else {
                Files.createDirectories(dir);
            }
            return Files.isDirectory(dir, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    && Files.isWritable(dir);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static Path createPrivateTempLogDir() {
        try {
            if (OsPlatform.current() != OsPlatform.WINDOWS) {
                var perms = java.nio.file.attribute.PosixFilePermissions.fromString("rwx------");
                return Files.createTempDirectory("opencyber-logs-",
                        java.nio.file.attribute.PosixFilePermissions.asFileAttribute(perms));
            }
            return Files.createTempDirectory("opencyber-logs-");
        } catch (Exception ignored) {
            return null;
        }
    }

    static boolean isNativeHostInvocation(String[] args) {
        if (args == null) {
            return false;
        }
        for (String arg : args) {
            if ("--native-host".equalsIgnoreCase(arg)
                    || (arg != null && arg.startsWith("chrome-extension://"))) {
                return true;
            }
        }
        return false;
    }

    static boolean hasFlag(String[] args, String flag) {
        if (args == null) {
            return false;
        }
        for (String arg : args) {
            if (flag.equalsIgnoreCase(arg)) {
                return true;
            }
        }
        return false;
    }

    static String getArgValue(String[] args, String key, String defaultValue) {
        if (args == null) {
            return defaultValue;
        }
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (arg == null) {
                continue;
            }
            if (arg.equalsIgnoreCase(key) && i + 1 < args.length && args[i + 1] != null) {
                return args[i + 1];
            }
            if (arg.toLowerCase(Locale.ROOT).startsWith(key.toLowerCase(Locale.ROOT) + "=")) {
                return arg.substring(key.length() + 1);
            }
        }
        return defaultValue;
    }

    static int runCliVerifyMode(String[] args) {
        String pathArg = getArgValue(args, "--verify", "");
        if (pathArg == null || pathArg.isBlank()) {
            System.err.println("Missing --verify <report.json|html|sarif>.");
            return 2;
        }
        try {
            ReportVerifier.Result result = ReportVerifier.verify(Path.of(pathArg));
            if (result.valid()) {
                System.err.println("VERIFY OK (" + result.format() + "): " + result.detail());
                return 0;
            }
            System.err.println("VERIFY FAILED (" + result.format() + "): " + result.detail());
            return 4;
        } catch (Exception e) {
            System.err.println("VERIFY ERROR: " + e.getMessage());
            return 1;
        }
    }

    static int runCliScanMode(String[] args) {
        String format = getArgValue(args, "--format", "json").toLowerCase(Locale.ROOT);
        String outArg = getArgValue(args, "--out", "");
        String localeArg = getArgValue(args, "--locale", "en");
        if ("fr".equalsIgnoreCase(localeArg)) {
            I18n.setLocale(Locale.FRENCH);
        } else {
            I18n.setLocale(Locale.ENGLISH);
        }

        if (!"json".equals(format) && !"html".equals(format) && !"sarif".equals(format)) {
            System.err.println("Unsupported --format '" + format + "'. Expected 'json', 'html', or 'sarif'.");
            return 2;
        }

        try {
            OsProbeExecutor probeExecutor = new DefaultOsProbeExecutor();
            BrowserExtensionAuditService browserAuditService = new BrowserExtensionAuditService(probeExecutor);
            EndpointTelemetryService telemetryService = new EndpointTelemetryService(probeExecutor);
            AuditEvaluatorService evaluatorService = new AuditEvaluatorService(probeExecutor, browserAuditService);
            ParallelAuditScannerService scannerService = new ParallelAuditScannerService(evaluatorService, telemetryService);
            AuditReportGeneratorService reportGenerator = new AuditReportGeneratorService();

            AuditReport report = scannerService.runLiveScan();
            String output = switch (format) {
                case "html" -> reportGenerator.generateHtmlReport(report);
                case "sarif" -> reportGenerator.generateSarifReport(report);
                default -> reportGenerator.generateJsonReport(report);
            };

            if (outArg != null && !outArg.isBlank()) {
                Path outPath = Path.of(outArg);
                String exportOwner = (probeExecutor.currentPlatform() == OsPlatform.LINUX && probeExecutor.isElevated())
                        ? probeExecutor.resolveSudoUser().orElse(null)
                        : null;
                AuditReportGeneratorService.writeSecureReport(outPath, output, exportOwner);
                System.err.println("AuditCraft CLI audit report written to: " + outPath.toAbsolutePath());
            } else {
                System.out.println(output);
            }
            reportPrivilegeAndFindingStatus(report);
            return exitCodeForReport(report);
        } catch (Exception e) {
            log().error("Headless CLI scan failed: {}", e.getMessage(), e);
            System.err.println("ERROR: " + e.getMessage());
            return 1;
        }
    }

    /**
     * Exit 0 only when the scan completed with no FAIL/ERROR findings and the
     * risk band is above CRITICAL. Findings still write the report first.
     */
    static int exitCodeForReport(AuditReport report) {
        if (report == null) {
            return 1;
        }
        if (report.failedCount() > 0
                || report.errorCount() > 0
                || report.riskLevel() == RiskLevel.CRITICAL) {
            return 3;
        }
        return 0;
    }

    static void reportPrivilegeAndFindingStatus(AuditReport report) {
        if (report == null) {
            return;
        }
        if (report.endpoint() != null && !report.endpoint().elevated()) {
            System.err.println(I18n.get("cli.scan.unprivileged", report.endpoint().currentUser()));
        }
        if (exitCodeForReport(report) == 3) {
            System.err.println(I18n.get("cli.scan.findings",
                    report.globalScore(),
                    report.riskLevel().name(),
                    report.failedCount(),
                    report.errorCount()));
        }
    }

    /**
     * When {@code --elevate} is set and the process is unprivileged, relaunch the
     * same scan under {@code sudo} on Linux. Returns {@code -1} when the current
     * process should continue, otherwise the elevated child's exit code.
     */
    static int relaunchElevatedScanIfRequested(String[] args) {
        if (!hasFlag(args, "--elevate")) {
            return -1;
        }
        OsProbeExecutor probeExecutor = new DefaultOsProbeExecutor();
        if (probeExecutor.isElevated()) {
            return -1;
        }
        if (probeExecutor.currentPlatform() != OsPlatform.LINUX) {
            System.err.println(I18n.get("cli.elevate.windows"));
            return 2;
        }
        List<String> command = new ArrayList<>();
        command.add("sudo");
        command.add("--");
        command.addAll(currentLaunchCommand());
        command.addAll(scanArgsWithoutElevate(args));
        try {
            Process process = new ProcessBuilder(command).inheritIO().start();
            return process.waitFor();
        } catch (Exception e) {
            System.err.println(I18n.get("cli.elevate.failed", e.getMessage()));
            return 1;
        }
    }

    public static List<String> currentLaunchCommand() {
        String appPath = System.getProperty("jpackage.app-path");
        if (appPath != null && !appPath.isBlank()) {
            return List.of(appPath);
        }
        String javaBin = Path.of(System.getProperty("java.home", "."), "bin",
                OsPlatform.current() == OsPlatform.WINDOWS ? "java.exe" : "java").toString();
        String classPath = System.getProperty("java.class.path", "");
        if (!classPath.contains(File.pathSeparator) && classPath.endsWith(".jar")) {
            return List.of(javaBin, "--enable-native-access=ALL-UNNAMED", "-jar", classPath);
        }
        return List.of(javaBin, "--enable-native-access=ALL-UNNAMED", "-cp", classPath,
                "ma.ormvaa.cyberaudit.Main");
    }

    static List<String> scanArgsWithoutElevate(String[] args) {
        List<String> cleaned = new ArrayList<>();
        if (args == null) {
            cleaned.add("--scan");
            return cleaned;
        }
        boolean sawScan = false;
        for (String arg : args) {
            if (arg == null) {
                continue;
            }
            if ("--elevate".equalsIgnoreCase(arg)) {
                continue;
            }
            if ("--scan".equalsIgnoreCase(arg)) {
                sawScan = true;
            }
            cleaned.add(arg);
        }
        if (!sawScan) {
            cleaned.add(0, "--scan");
        }
        return cleaned;
    }

    private static void printUsage() {
        System.out.println("""
                AuditCraft v2.1.0 (Java 25 LTS) — https://auditcraft.dev
                Usage:
                  AuditCraft                                      Launch desktop dashboard GUI
                  ormvaa-native-host                              Run Chrome Native Messaging Host over stdio
                  auditcraft-cli --scan [options]                 Run headless CLI audit (Windows console launcher)
                  AuditCraft --scan [options]                     Run headless CLI audit (Linux / JAR)
                    --format json|html|sarif                      Output format (default: json)
                    --out <path>                                  Write report to file (default: stdout)
                    --locale en|fr                                Report locale (default: en)
                    --elevate                                     Re-launch the Linux CLI scan with sudo
                  AuditCraft --verify <report.json|html|sarif>    Verify SHA-256 / Ed25519 report seal

                Exit codes:
                  0  Scan completed with no FAIL/ERROR findings and risk above CRITICAL
                     (or --verify succeeded)
                  1  Scan failed to run
                  2  Usage error
                  3  Scan completed with FAIL, ERROR, or CRITICAL risk
                  4  --verify found a missing or invalid report seal
                """);
    }

    private static void runNativeHostMode(InputStream nativeIn, OutputStream nativeOut) {
        OsProbeExecutor probeExecutor = new DefaultOsProbeExecutor();
        BrowserExtensionAuditService browserAuditService = new BrowserExtensionAuditService(probeExecutor);
        EndpointTelemetryService telemetryService = new EndpointTelemetryService(probeExecutor);
        AuditEvaluatorService evaluatorService = new AuditEvaluatorService(probeExecutor, browserAuditService);
        ParallelAuditScannerService scannerService = new ParallelAuditScannerService(evaluatorService, telemetryService);

        try (CommandExecutionService commandService = new CommandExecutionService(probeExecutor, browserAuditService)) {
            NativeMessagingHost host = new NativeMessagingHost(
                    nativeIn,
                    nativeOut,
                    telemetryService,
                    browserAuditService,
                    scannerService,
                    commandService);
            host.run();
        } catch (Exception e) {
            log().error("NativeMessagingHost terminated with error: {}", e.getMessage(), e);
            System.exit(1);
        }
    }

    private static void runDesktopGuiMode() {
        if (GraphicsEnvironment.isHeadless()) {
            System.err.println("Headless environment detected (no GUI display available). Use --scan for headless CLI mode.");
            printUsage();
            System.exit(2);
            return;
        }
        System.setProperty("prism.lcdtext", "false");

        // Share a single OS probe executor (reusing cached elevation checks) and browser auditor,
        // constructed before launching JavaFX so startup never blocks UI painting.
        OsProbeExecutor probeExecutor = new DefaultOsProbeExecutor();
        BrowserExtensionAuditService browserAuditService = new BrowserExtensionAuditService(probeExecutor);
        EndpointTelemetryService telemetryService = new EndpointTelemetryService(probeExecutor);
        AuditEvaluatorService evaluatorService = new AuditEvaluatorService(probeExecutor, browserAuditService);
        ParallelAuditScannerService scannerService = new ParallelAuditScannerService(evaluatorService, telemetryService);
        AuditReportGeneratorService reportGenerator = new AuditReportGeneratorService();
        CommandExecutionService commandService = new CommandExecutionService(probeExecutor, browserAuditService);

        AppState appState = new AppState(
                scannerService,
                telemetryService,
                reportGenerator,
                commandService);
        AuditApp.launchDesktop(appState);
    }
}
