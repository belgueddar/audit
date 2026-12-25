package ma.ormvaa.cyberaudit.probe;

import ma.ormvaa.cyberaudit.model.OsPlatform;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Stream;

/**
 * Production OS probe executor using CLM-safe argument-passed PowerShell blocks (no -EncodedCommand /
 * -ExecutionPolicy Bypass and no interactive -Command - stdin REPL) with bounded Windows concurrency,
 * and direct argument-array ProcessBuilder invocations on Linux.
 */
public class DefaultOsProbeExecutor implements OsProbeExecutor {

    private static final Logger LOG = LoggerFactory.getLogger(DefaultOsProbeExecutor.class);
    private static final int MAX_STREAM_BYTES = 1024 * 1024; // 1 MiB cap per stream
    private static final int MAX_FILE_BYTES = 4 * 1024 * 1024; // 4 MiB cap per config/proc file
    // Cap concurrent PowerShell spawns on Windows to prevent RAM spikes, timeouts, and EDR storm heuristics
    private static final Semaphore WINDOWS_PS_SEMAPHORE = new Semaphore(4, true);
    // Generous queue wait budget so queued probes never starve into false TIMEOUTs under EDR inspection
    private static final long WINDOWS_PS_QUEUE_WAIT_MS = 90_000L;

    private volatile Boolean cachedElevated;

    static final String PS_PREAMBLE = """
            if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {
                [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
                $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
                [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::InvariantCulture
                [System.Threading.Thread]::CurrentThread.CurrentUICulture = [System.Globalization.CultureInfo]::InvariantCulture
            }
            """;

    @Override
    public OsPlatform currentPlatform() {
        return OsPlatform.current();
    }

    @Override
    public boolean isElevated() {
        Boolean cached = this.cachedElevated;
        if (cached != null) {
            return cached;
        }
        boolean elevated = detectElevated();
        this.cachedElevated = elevated;
        return elevated;
    }

    private boolean detectElevated() {
        OsPlatform platform = currentPlatform();
        if (platform == OsPlatform.LINUX) {
            Optional<String> status = readFileIfReadable(Path.of("/proc/self/status"));
            if (status.isPresent()) {
                for (String line : status.get().split("\n")) {
                    if (line.startsWith("Uid:")) {
                        String[] parts = line.substring(4).trim().split("\\s+");
                        if (parts.length >= 2 && "0".equals(parts[1])) {
                            return true;
                        }
                    }
                }
            }
            CommandProbeResult idRes = executeCommand(List.of("id", "-u"), Duration.ofSeconds(3));
            return idRes.exitCode() == 0 && "0".equals(idRes.stdout().trim());
        }
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult whoami = executeCommand(
                    List.of(windowsWhoamiExe(), "/groups", "/fo", "csv"), Duration.ofSeconds(5));
            if (whoami.exitCode() == 0) {
                String out = whoami.stdout();
                if (out.contains("S-1-16-12288") || out.contains("S-1-16-16384")) {
                    return true;
                }
            }
            CommandProbeResult res = executePowerShell("""
                    if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {
                        ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                    } else {
                        $false
                    }
                    """, Duration.ofSeconds(5));
            return res.exitCode() == 0 && "True".equalsIgnoreCase(res.stdout().trim());
        }
        return false;
    }

    static String buildPowerShellCommandBlock(String script) {
        String normalized = script == null ? "" : script.replace("\r\n", "\n").strip();
        return "& {\n" + PS_PREAMBLE.strip() + "\n" + normalized + "\n}";
    }

    /**
     * Escapes embedded double quotes (and any immediately preceding backslashes) for Windows
     * CommandLineToArgvW / MSVC CRT parsing because OpenJDK's Windows ProcessImpl wraps space-containing
     * arguments in outer quotes without escaping internal '"' characters (JDK-8131908).
     */
    static String escapeWindowsCommandLineArg(String arg) {
        if (arg == null || arg.indexOf('"') < 0) {
            return arg == null ? "" : arg;
        }
        StringBuilder out = new StringBuilder(arg.length() + 16);
        int backslashes = 0;
        for (int i = 0; i < arg.length(); i++) {
            char c = arg.charAt(i);
            if (c == '\\') {
                backslashes++;
                out.append('\\');
            } else if (c == '"') {
                // Double preceding backslashes so CommandLineToArgvW preserves them, then escape '"' as '\"'
                for (int b = 0; b < backslashes; b++) {
                    out.append('\\');
                }
                out.append("\\\"");
                backslashes = 0;
            } else {
                backslashes = 0;
                out.append(c);
            }
        }
        return out.toString();
    }

    static String resolveWindowsSystemExe(String relativeUnderSystem32) {
        String sysRoot = System.getenv("SystemRoot");
        if (sysRoot == null || sysRoot.isBlank()) {
            sysRoot = System.getenv("WINDIR");
        }
        if (sysRoot == null || sysRoot.isBlank() || !sysRoot.matches("^[A-Za-z]:\\\\.*")) {
            sysRoot = "C:\\Windows";
        }
        while (sysRoot.endsWith("\\") || sysRoot.endsWith("/")) {
            sysRoot = sysRoot.substring(0, sysRoot.length() - 1);
        }
        return sysRoot + "\\System32\\" + relativeUnderSystem32;
    }

    static String windowsPowerShellExe() {
        return resolveWindowsSystemExe("WindowsPowerShell\\v1.0\\powershell.exe");
    }

    static String windowsWhoamiExe() {
        return resolveWindowsSystemExe("whoami.exe");
    }

    static List<String> buildWindowsPowerShellArgs(String wrappedBlock) {
        String psExe = windowsPowerShellExe();
        if ("false".equalsIgnoreCase(System.getProperty("jdk.lang.Process.allowAmbiguousCommands"))) {
            String encoded = Base64.getEncoder().encodeToString(wrappedBlock.getBytes(StandardCharsets.UTF_16LE));
            return List.of(psExe, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded);
        }
        return List.of(
                psExe,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                escapeWindowsCommandLineArg(wrappedBlock));
    }

    @Override
    public CommandProbeResult executePowerShell(String script, Duration timeout) {
        if (script == null || script.isBlank()) {
            return CommandProbeResult.error(-1, "", "", "Empty PowerShell script");
        }
        String wrappedBlock = buildPowerShellCommandBlock(script);
        List<String> psArgs = buildWindowsPowerShellArgs(wrappedBlock);
        if (psArgs.getLast().length() > 30_000) {
            return CommandProbeResult.error(-1, "", "", "PowerShell script exceeds safe Windows command-line length");
        }
        long execTimeoutMs = Math.max(1000L, timeout.toMillis());
        long queueWaitMs = Math.max(WINDOWS_PS_QUEUE_WAIT_MS, execTimeoutMs * 4L);
        long waitStart = System.nanoTime();
        boolean acquired = false;
        try {
            acquired = WINDOWS_PS_SEMAPHORE.tryAcquire(queueWaitMs, TimeUnit.MILLISECONDS);
            if (!acquired) {
                long waitedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - waitStart);
                return CommandProbeResult.timeout(waitedMs,
                        "Timed out waiting for PowerShell concurrency slot after " + waitedMs + " ms");
            }
            // Grant the probe its full execution timeout once a concurrency slot is acquired so queue wait time
            // under Defender/EDR inspection never starves queued rules into false TIMEOUT failures.
            // Pass the script inside a CommandLineToArgvW-escaped `& { ... }` block so PowerShell 5.1
            // preserves embedded double quotes, multi-line compound blocks, and explicit exit codes.
            return executeCommandWithStdin(psArgs, null, Duration.ofMillis(execTimeoutMs));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return CommandProbeResult.error(-1, "", e.getMessage(), "Interrupted waiting for PowerShell slot");
        } finally {
            if (acquired) {
                WINDOWS_PS_SEMAPHORE.release();
            }
        }
    }

    @Override
    public CommandProbeResult executeCommand(List<String> args, Duration timeout) {
        return executeCommandWithStdin(args, null, timeout);
    }

    private CommandProbeResult executeCommandWithStdin(List<String> args, byte[] stdinPayload, Duration timeout) {
        if (args == null || args.isEmpty()) {
            return CommandProbeResult.error(-1, "", "", "Empty command argument list");
        }
        long start = System.nanoTime();
        ProcessBuilder pb = new ProcessBuilder(args);
        Map<String, String> env = pb.environment();
        env.put("LC_ALL", "C");
        env.put("LANG", "C");
        if (currentPlatform() == OsPlatform.LINUX) {
            env.put("PATH", ensureLinuxSbinInPath(env.get("PATH")));
        }

        Process process;
        try {
            process = pb.start();
        } catch (IOException e) {
            String msg = e.getMessage() == null ? "" : e.getMessage();
            String lower = msg.toLowerCase(Locale.ROOT);
            if (lower.contains("no such file") || lower.contains("cannot find the file")
                    || lower.contains("error=2") || lower.contains("not found")) {
                return CommandProbeResult.toolMissing(args.getFirst(), msg);
            }
            if (lower.contains("permission denied") || lower.contains("access is denied") || lower.contains("error=13")) {
                return CommandProbeResult.insufficientPrivileges(msg, "Permission denied executing " + args.getFirst());
            }
            LOG.debug("Process start failure for {}: {}", args.getFirst(), msg);
            return CommandProbeResult.error(-1, "", msg, "Failed to start command: " + args.getFirst());
        }

        Future<?> stdinFuture = null;
        if (stdinPayload != null) {
            stdinFuture = CompletableFuture.runAsync(() -> {
                try (OutputStream os = process.getOutputStream()) {
                    os.write(stdinPayload);
                    os.flush();
                } catch (IOException ignored) {
                }
            }, Thread.ofVirtual()::start);
        } else {
            closeQuietly(process.getOutputStream());
        }

        var stdoutBuffer = new java.io.ByteArrayOutputStream();
        var stderrBuffer = new java.io.ByteArrayOutputStream();
        Future<String> stdoutFuture = supplyOnVirtualThread(() -> readStreamBounded(process.getInputStream(), stdoutBuffer));
        Future<String> stderrFuture = supplyOnVirtualThread(() -> readStreamBounded(process.getErrorStream(), stderrBuffer));

        try {
            long timeoutMs = Math.max(500L, timeout.toMillis());
            boolean finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

            if (!finished) {
                destroyProcessTreeAndCloseStreams(process);
                if (stdinFuture != null) stdinFuture.cancel(true);
                long streamDrainMs = Math.min(2000L, Math.max(500L, timeoutMs));
                String stdout = getFutureSafe(stdoutFuture, streamDrainMs, process.getInputStream(), stdoutBuffer);
                String stderr = getFutureSafe(stderrFuture, streamDrainMs, process.getErrorStream(), stderrBuffer);
                return CommandProbeResult.timeout(elapsedMs, stdout, stderr,
                        "Command timed out after " + timeoutMs + " ms: " + args.getFirst());
            }

            int exitCode = process.exitValue();
            if (stdinFuture != null) {
                stdinFuture.cancel(true);
            }
            long streamDrainMs = Math.min(2000L, Math.max(500L, timeoutMs));
            String stdout = getFutureSafe(stdoutFuture, streamDrainMs, process.getInputStream(), stdoutBuffer);
            String stderr = getFutureSafe(stderrFuture, streamDrainMs, process.getErrorStream(), stderrBuffer);

            return classifyProcessOutcome(currentPlatform(), args.getFirst(), exitCode, stdout, stderr, elapsedMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            destroyProcessTreeAndCloseStreams(process);
            if (stdinFuture != null) stdinFuture.cancel(true);
            stdoutFuture.cancel(true);
            stderrFuture.cancel(true);
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
            return CommandProbeResult.error(-1, "", e.getMessage(),
                    "Interrupted while executing " + args.getFirst() + " after " + elapsedMs + " ms");
        }
    }

    @FunctionalInterface
    private interface IoStringSupplier {
        String get() throws IOException;
    }

    private static CompletableFuture<String> supplyOnVirtualThread(IoStringSupplier supplier) {
        CompletableFuture<String> cf = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                cf.complete(supplier.get());
            } catch (Throwable t) {
                cf.completeExceptionally(t);
            }
        });
        return cf;
    }

    private static void destroyProcessTreeAndCloseStreams(Process process) {
        try {
            process.descendants().forEach(ProcessHandle::destroyForcibly);
        } catch (Exception ignored) {
        }
        process.destroyForcibly();
        closeQuietly(process.getOutputStream());
        closeQuietly(process.getInputStream());
        closeQuietly(process.getErrorStream());
        try {
            process.waitFor(1, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    private static void closeQuietly(Closeable c) {
        if (c == null) {
            return;
        }
        try {
            c.close();
        } catch (IOException ignored) {
        }
    }

    static String sanitizeLinuxSystemPath(String existingPath) {
        LinkedHashSet<String> dirs = new LinkedHashSet<>(List.of(
                "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"));
        if (existingPath != null && !existingPath.isBlank()) {
            for (String raw : existingPath.split(":")) {
                String seg = raw.trim();
                // Preserve only immutable OS profile paths (e.g. NixOS), never CWD, /tmp, or /home
                if (seg.startsWith("/run/current-system/") || seg.startsWith("/nix/var/nix/profiles/default/")) {
                    dirs.add(seg);
                }
            }
        }
        return String.join(":", dirs);
    }

    static String ensureLinuxSbinInPath(String existingPath) {
        return sanitizeLinuxSystemPath(existingPath);
    }

    static CommandProbeResult classifyProcessOutcome(String binary, int exitCode, String stdout, String stderr,
            long elapsedMs) {
        return classifyProcessOutcome(OsPlatform.current(), binary, exitCode, stdout, stderr, elapsedMs);
    }

    static CommandProbeResult classifyProcessOutcome(OsPlatform platform, String binary, int exitCode,
            String stdout, String stderr, long elapsedMs) {
        String stderrLower = (stderr == null ? "" : stderr).toLowerCase(Locale.ROOT);
        String combinedLower = (stderrLower + "\n" + (stdout == null ? "" : stdout)).toLowerCase(Locale.ROOT);
        boolean hasValidStdout = stdout != null && !stdout.isBlank();
        // When exitCode == 0 and non-empty stdout was produced, do not let partial stderr warnings corrupt the exit
        String inspectText = (exitCode == 0) ? (hasValidStdout ? "" : stderrLower) : combinedLower;

        if (exitCode == 127 || inspectText.contains("command not found")
                || inspectText.contains("is not recognized as the name of a cmdlet")
                || inspectText.contains("is not recognized as an internal or external command")) {
            return new CommandProbeResult(ProbeStatus.TOOL_MISSING, exitCode, safe(stdout), safe(stderr), elapsedMs,
                    "Required tool or cmdlet missing: " + binary);
        }

        if ((platform == OsPlatform.WINDOWS && exitCode == 5)
                || exitCode == 126
                || inspectText.contains("access is denied")
                || inspectText.contains("accès refusé")
                || inspectText.contains("acces refuse")
                || inspectText.contains("unauthorizedaccessexception")
                || inspectText.contains("unauthorized operation")
                || inspectText.contains("opération non autorisée")
                || inspectText.contains("operation non autorisee")
                || inspectText.contains("permission denied")
                || inspectText.contains("operation not permitted")
                || inspectText.contains("must be root")
                || inspectText.contains("you need to be root")
                || inspectText.contains("authentication is required")
                || inspectText.contains("sudo: a password is required")) {
            return new CommandProbeResult(ProbeStatus.INSUFFICIENT_PRIVILEGES, exitCode, safe(stdout), safe(stderr),
                    elapsedMs, "Insufficient privileges for " + binary + " (elevate to Admin/root)");
        }

        if (exitCode == 0) {
            return new CommandProbeResult(ProbeStatus.PASS, 0, safe(stdout), safe(stderr), elapsedMs, "OK");
        }

        return new CommandProbeResult(ProbeStatus.ERROR, exitCode, safe(stdout), safe(stderr), elapsedMs,
                binary + " exited with code " + exitCode);
    }

    @Override
    public Optional<String> readFileIfReadable(Path path) {
        return readFileBytes(path).map(bytes -> new String(bytes, StandardCharsets.UTF_8));
    }

    @Override
    public List<Path> listDirectoryFiles(Path directory) {
        if (directory == null || !Files.isDirectory(directory) || !Files.isReadable(directory)) {
            return List.of();
        }
        try (Stream<Path> stream = Files.list(directory)) {
            return stream.filter(Files::isRegularFile).sorted().toList();
        } catch (IOException | SecurityException e) {
            LOG.debug("Cannot list directory {}: {}", directory, e.getMessage());
            return List.of();
        }
    }

    @Override
    public boolean isDirectoryUnreadable(Path directory) {
        if (directory == null || !Files.exists(directory) || !Files.isDirectory(directory)) {
            return false;
        }
        if (!Files.isReadable(directory)) {
            return true;
        }
        try (Stream<Path> stream = Files.list(directory)) {
            stream.findFirst();
            return false;
        } catch (IOException | SecurityException e) {
            LOG.debug("Directory {} exists but cannot be listed: {}", directory, e.getMessage());
            return true;
        }
    }

    @Override
    public boolean fileExists(Path path) {
        return path != null && Files.exists(path);
    }

    @Override
    public Optional<byte[]> readFileBytes(Path path) {
        if (path == null) {
            return Optional.empty();
        }
        try {
            if (Files.isRegularFile(path) && Files.isReadable(path)) {
                try (InputStream in = Files.newInputStream(path)) {
                    var out = new java.io.ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    int total = 0;
                    int read;
                    while ((read = in.read(buf)) != -1) {
                        int remaining = MAX_FILE_BYTES - total;
                        if (remaining <= 0) {
                            LOG.warn("File {} exceeded {} byte safety cap; truncating read", path, MAX_FILE_BYTES);
                            break;
                        }
                        int toWrite = Math.min(read, remaining);
                        out.write(buf, 0, toWrite);
                        total += toWrite;
                    }
                    return Optional.of(out.toByteArray());
                }
            }
        } catch (IOException | SecurityException e) {
            LOG.debug("Cannot read bytes {}: {}", path, e.getMessage());
        }
        return Optional.empty();
    }

    @Override
    public Optional<Instant> fileLastModified(Path path) {
        if (path == null || !Files.exists(path)) {
            return Optional.empty();
        }
        try {
            return Optional.of(Files.getLastModifiedTime(path).toInstant());
        } catch (IOException | SecurityException e) {
            LOG.debug("Cannot stat {}: {}", path, e.getMessage());
            return Optional.empty();
        }
    }

    @Override
    public Optional<String> resolveSudoUser() {
        if (!isElevated() || currentPlatform() != OsPlatform.LINUX) {
            return Optional.empty();
        }
        return LinuxUserContext.resolveElevatedDesktopSession(this)
                .map(LinuxUserContext.DesktopSession::username);
    }

    private static String readStreamBounded(InputStream in, java.io.ByteArrayOutputStream out) throws IOException {
        byte[] buffer = new byte[4096];
        int total = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            int remaining = MAX_STREAM_BYTES - total;
            if (remaining > 0) {
                int toWrite = Math.min(read, remaining);
                out.write(buffer, 0, toWrite);
                total += toWrite;
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static String getFutureSafe(
            Future<String> future,
            long timeoutMs,
            Closeable stream,
            java.io.ByteArrayOutputStream partialBuffer) {
        try {
            return future.get(Math.max(100L, timeoutMs), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            closeQuietly(stream);
            future.cancel(true);
            return partialBuffer.toString(StandardCharsets.UTF_8);
        } catch (ExecutionException | TimeoutException e) {
            closeQuietly(stream);
            future.cancel(true);
            return partialBuffer.toString(StandardCharsets.UTF_8);
        }
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }
}
