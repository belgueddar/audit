package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.BrowserAuditSummary;
import ma.ormvaa.cyberaudit.model.BrowserExtensionFinding;
import ma.ormvaa.cyberaudit.model.CommandExecutionResult;
import ma.ormvaa.cyberaudit.model.OsCommandSpec;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.probe.CommandProbeResult;
import ma.ormvaa.cyberaudit.probe.DefaultOsProbeExecutor;
import ma.ormvaa.cyberaudit.probe.OsProbeExecutor;
import ma.ormvaa.cyberaudit.probe.ProbeStatus;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * Executes strictly allowlisted Command Hub diagnostics via a managed Virtual Thread executor.
 * Never fabricates exitCode=0 simulation outputs when a command fails or lacks privileges.
 */
public class CommandExecutionService implements AutoCloseable {

    private static final Duration COMMAND_TIMEOUT = Duration.ofSeconds(15);
    private static final int MAX_RESULT_STREAM_CHARS = 256 * 1024;

    private final OsProbeExecutor probeExecutor;
    private final BrowserExtensionAuditService browserAuditService;
    private final ExecutorService managedExecutor = Executors.newVirtualThreadPerTaskExecutor();

    public CommandExecutionService() {
        this(new DefaultOsProbeExecutor());
    }

    private CommandExecutionService(OsProbeExecutor probeExecutor) {
        this(probeExecutor, new BrowserExtensionAuditService(probeExecutor));
    }

    public CommandExecutionService(OsProbeExecutor probeExecutor, BrowserExtensionAuditService browserAuditService) {
        this.probeExecutor = probeExecutor;
        this.browserAuditService = browserAuditService;
    }

    public CommandExecutionResult executeById(String commandId) {
        OsCommandSpec spec = OsCommandCatalog.findById(commandId)
                .orElseThrow(() -> new IllegalArgumentException("Command ID not allowlisted: " + commandId));

        if (spec.usesInternalBrowserService()) {
            return executeBrowserAuditCommand(spec);
        }

        OsPlatform platform = probeExecutor.currentPlatform();
        List<String> args = (platform == OsPlatform.WINDOWS)
                ? spec.windowsArgs()
                : resolveLinuxCommandArgs(spec);
        String displayCmd = (platform == OsPlatform.WINDOWS)
                ? spec.windowsDisplayCmd()
                : resolveLinuxDisplayCmd(spec, args);

        if (args == null || args.isEmpty()) {
            return new CommandExecutionResult(
                    spec.id(),
                    displayCmd,
                    -1,
                    "",
                    "No command arguments defined for platform " + platform,
                    0L,
                    false,
                    List.of("UNSUPPORTED_PLATFORM"),
                    Instant.now());
        }

        long start = System.nanoTime();
        CommandProbeResult probeResult;
        int psCommandIdx = findPowerShellCommandIndex(args);
        if (platform == OsPlatform.WINDOWS && psCommandIdx >= 0 && psCommandIdx + 1 < args.size()) {
            // Execute via CLM-safe UTF-8 PowerShell block with InvariantCulture preamble and 4-slot semaphore
            probeResult = probeExecutor.executePowerShell(args.get(psCommandIdx + 1), COMMAND_TIMEOUT);
        } else {
            probeResult = probeExecutor.executeCommand(args, COMMAND_TIMEOUT);
        }
        long elapsedMs = Math.max(probeResult.durationMs(), TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start));

        List<String> anomalies = detectAnomalies(spec, args, probeResult.stdout(), probeResult.stderr(), probeResult.exitCode());
        return new CommandExecutionResult(
                spec.id(),
                displayCmd,
                probeResult.exitCode(),
                boundText(probeResult.stdout(), MAX_RESULT_STREAM_CHARS),
                boundText(probeResult.stderr(), MAX_RESULT_STREAM_CHARS),
                elapsedMs,
                probeResult.status() == ProbeStatus.TIMEOUT,
                anomalies,
                Instant.now());
    }

    static int findPowerShellCommandIndex(List<String> args) {
        if (args == null || args.size() < 3) {
            return -1;
        }
        String bin = args.getFirst();
        if (!"powershell".equalsIgnoreCase(bin) && !"powershell.exe".equalsIgnoreCase(bin)) {
            return -1;
        }
        for (int i = 1; i < args.size() - 1; i++) {
            if ("-Command".equalsIgnoreCase(args.get(i))) {
                return i;
            }
        }
        return -1;
    }

    private static String boundText(String text, int maxChars) {
        if (text == null || text.length() <= maxChars) {
            return text == null ? "" : text;
        }
        return text.substring(0, maxChars) + "\n...[truncated at " + maxChars + " chars]";
    }

    public List<CommandExecutionResult> executeAllAllowlisted() {
        List<OsCommandSpec> all = OsCommandCatalog.allCommands();
        int maxParallel = (probeExecutor.currentPlatform() == OsPlatform.WINDOWS) ? 4 : 8;
        Semaphore limiter = new Semaphore(maxParallel, true);
        List<Future<CommandExecutionResult>> futures = new ArrayList<>(all.size());
        for (OsCommandSpec spec : all) {
            futures.add(managedExecutor.submit(() -> {
                limiter.acquire();
                try {
                    return executeById(spec.id());
                } finally {
                    limiter.release();
                }
            }));
        }
        List<CommandExecutionResult> results = new ArrayList<>(all.size());
        try {
            for (Future<CommandExecutionResult> f : futures) {
                results.add(f.get());
            }
            return results;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Virtual Thread execution interrupted: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new IllegalStateException("Virtual Thread execution failed: " + e.getMessage(), e);
        } finally {
            for (Future<CommandExecutionResult> f : futures) {
                if (!f.isDone()) {
                    f.cancel(true);
                }
            }
        }
    }

    private CommandExecutionResult executeBrowserAuditCommand(OsCommandSpec spec) {
        long start = System.nanoTime();
        BrowserAuditSummary summary = browserAuditService.auditInstalledBrowsers();
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

        StringBuilder out = new StringBuilder();
        out.append("=== ORMVAA Native Browser Extension Surface Audit ===\n");
        out.append("Profiles scanned    : ").append(summary.profilesScanned()).append('\n');
        out.append("Total extensions    : ").append(summary.totalExtensions()).append('\n');
        out.append("High/Critical risk  : ").append(summary.highRiskCount()).append('\n');
        out.append("Sideloaded/Unpacked : ").append(summary.sideloadedCount()).append("\n\n");

        for (BrowserExtensionFinding f : summary.findings()) {
            out.append(String.format("[%s] %s (%s) :: %s v%s [%s] | enabled=%s | sideloaded=%s | perms=%s%n",
                    f.riskSeverity(),
                    f.browser(),
                    f.profile(),
                    f.name(),
                    f.version(),
                    f.extensionId(),
                    f.enabled(),
                    f.sideloadedOrUnpacked(),
                    f.highRiskPermissions()));
        }
        String stderr = summary.errors().isEmpty() ? "" : String.join("\n", summary.errors());
        int exitCode = (summary.sideloadedCount() > 0 || summary.highRiskCount() > 0) ? 2 : 0;
        List<String> anomalies = detectBrowserAnomalies(summary, exitCode);
        String displayCmd = spec.windowsDisplayCmd().equals(spec.linuxDisplayCmd())
                ? spec.linuxDisplayCmd()
                : (probeExecutor.currentPlatform() == OsPlatform.WINDOWS
                        ? spec.windowsDisplayCmd() : spec.linuxDisplayCmd());

        return new CommandExecutionResult(
                spec.id(),
                displayCmd,
                exitCode,
                boundText(out.toString().trim(), MAX_RESULT_STREAM_CHARS),
                boundText(stderr, MAX_RESULT_STREAM_CHARS),
                elapsedMs,
                false,
                anomalies,
                Instant.now());
    }

    private List<String> resolveLinuxCommandArgs(OsCommandSpec spec) {
        if ("CMD_07".equals(spec.id())) {
            if (hasAnyFile("/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw")) {
                return List.of("ufw", "status", "verbose");
            }
            if (hasAnyFile("/usr/bin/firewall-cmd", "/bin/firewall-cmd")) {
                return List.of("firewall-cmd", "--state");
            }
            if (hasAnyFile("/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft")) {
                return List.of("nft", "list", "ruleset");
            }
            if (hasAnyFile("/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables")) {
                return List.of("iptables", "-S");
            }
        } else if ("CMD_15".equals(spec.id())) {
            if (hasAnyFile("/usr/bin/apt-get", "/bin/apt-get")) {
                return List.of("apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade");
            }
            if (hasAnyFile("/usr/bin/dnf", "/bin/dnf")) {
                return List.of("dnf", "-q", "--cacheonly", "check-update", "--security");
            }
            if (hasAnyFile("/usr/bin/zypper", "/bin/zypper")) {
                return List.of("zypper", "--no-refresh", "--non-interactive", "list-patches", "--category", "security");
            }
            if (hasAnyFile("/usr/bin/pacman", "/bin/pacman")) {
                return List.of("pacman", "-Qu");
            }
        }
        return spec.linuxArgs();
    }

    private static String resolveLinuxDisplayCmd(OsCommandSpec spec, List<String> resolvedArgs) {
        if (resolvedArgs == null || resolvedArgs.isEmpty() || resolvedArgs.equals(spec.linuxArgs())) {
            return spec.linuxDisplayCmd();
        }
        return String.join(" ", resolvedArgs);
    }

    private boolean hasAnyFile(String... paths) {
        for (String p : paths) {
            if (probeExecutor.fileExists(Path.of(p))) {
                return true;
            }
        }
        return false;
    }

    static List<String> detectBrowserAnomalies(BrowserAuditSummary summary, int exitCode) {
        Set<String> hits = new LinkedHashSet<>();
        for (BrowserExtensionFinding f : summary.findings()) {
            if (!f.enabled()) {
                continue;
            }
            if ("CRITICAL".equalsIgnoreCase(f.riskSeverity())) {
                hits.add("CRITICAL");
            } else if ("HIGH".equalsIgnoreCase(f.riskSeverity())) {
                hits.add("HIGH");
            }
            if (f.sideloadedOrUnpacked()) {
                hits.add("sideloaded");
            }
            for (String perm : f.highRiskPermissions()) {
                if ("debugger".equals(perm) || BrowserExtensionAuditService.isBroadHostPermission(perm)) {
                    hits.add(perm);
                }
            }
        }
        if (exitCode != 0 && hits.isEmpty()) {
            hits.add("non_zero_exit:" + exitCode);
        }
        return List.copyOf(hits);
    }

    private static List<String> detectAnomalies(
            OsCommandSpec spec, List<String> executedArgs, String stdout, String stderr, int exitCode) {
        List<String> hits = new ArrayList<>();
        String combined = ((stdout == null ? "" : stdout) + "\n" + (stderr == null ? "" : stderr))
                .toLowerCase(Locale.ROOT);
        for (String indicator : spec.criticalIndicators()) {
            if (combined.contains(indicator.toLowerCase(Locale.ROOT))) {
                hits.add(indicator);
            }
        }
        if ("CMD_15".equals(spec.id()) && executedArgs != null && !executedArgs.isEmpty()) {
            String bin = executedArgs.getFirst();
            // Arch `pacman -Qu` returns exit code 1 with empty output when no upgrades are pending
            if ("pacman".equals(bin) && exitCode == 1
                    && (stdout == null || stdout.isBlank())
                    && (stderr == null || stderr.isBlank())) {
                return List.copyOf(hits);
            }
            // Fedora/RHEL `dnf check-update --security` returns exit code 100 when security updates exist
            if ("dnf".equals(bin) && exitCode == 100) {
                hits.add("security_updates_pending");
                return List.copyOf(hits);
            }
        }
        if (exitCode != 0 && hits.isEmpty()) {
            hits.add("non_zero_exit:" + exitCode);
        }
        return List.copyOf(hits);
    }

    @Override
    public void close() {
        managedExecutor.shutdown();
        try {
            if (!managedExecutor.awaitTermination(3, TimeUnit.SECONDS)) {
                managedExecutor.shutdownNow();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            managedExecutor.shutdownNow();
        }
    }
}

