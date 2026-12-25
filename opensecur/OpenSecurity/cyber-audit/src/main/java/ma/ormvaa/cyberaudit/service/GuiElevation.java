package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.Main;
import ma.ormvaa.cyberaudit.model.OsPlatform;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Builds a privilege-elevation relaunch of the desktop dashboard.
 * Linux uses {@code pkexec}, grants X11/XWayland root access via {@code xhost +SI:localuser:root},
 * forwards only safe display/session variables needed by JavaFX, detaches child stdio to avoid SIGPIPE,
 * and signals readiness once the elevated window is shown.
 */
public final class GuiElevation {

    public static final String READY_FILE_ENV = "AUDITCRAFT_READY_FILE";

    private static final Pattern DISPLAY = Pattern.compile("^:?[A-Za-z0-9._:-]{1,64}$");
    private static final Pattern SAFE_ENV_VALUE = Pattern.compile("^[^\\n\\r\\u0000]{1,512}$");
    private static final List<String> LINUX_GUI_ENV = List.of(
            "DISPLAY",
            "XAUTHORITY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "XDG_CURRENT_DESKTOP",
            "XDG_SESSION_TYPE",
            "DESKTOP_SESSION",
            "LANG",
            "LC_ALL");

    public record LaunchHandle(Process process, Path readyFile, Path logFile) {
    }

    private GuiElevation() {
    }

    public static boolean supportedOnCurrentPlatform() {
        OsPlatform platform = OsPlatform.current();
        return platform == OsPlatform.LINUX || platform == OsPlatform.WINDOWS;
    }

    public static List<String> relaunchCommand() {
        return relaunchCommand(OsPlatform.current(), Main.currentLaunchCommand(), System.getenv());
    }

    static List<String> relaunchCommand(OsPlatform platform, List<String> launchCommand, Map<String, String> env) {
        if (launchCommand == null || launchCommand.isEmpty()) {
            throw new IllegalArgumentException("Launch command is required");
        }
        if (platform == OsPlatform.WINDOWS) {
            return windowsRunAsCommand(launchCommand);
        }
        if (platform == OsPlatform.LINUX) {
            return linuxPkexecCommand(launchCommand, env == null ? Map.of() : env);
        }
        throw new IllegalStateException("GUI elevation is only supported on Linux and Windows");
    }

    static List<String> linuxPkexecCommand(List<String> launchCommand, Map<String, String> env) {
        List<String> command = new ArrayList<>();
        command.add("pkexec");
        command.add("env");
        Map<String, String> forwarded = sanitizedLinuxGuiEnv(env);
        if (forwarded.containsKey("DISPLAY")) {
            // JavaFX GTK3 renders over X11/XWayland; forcing x11 prevents root GTK from failing on
            // the user's Wayland socket or hanging on the accessibility bus.
            forwarded.remove("WAYLAND_DISPLAY");
            forwarded.put("GDK_BACKEND", "x11");
            forwarded.put("NO_AT_BRIDGE", "1");
            if (!forwarded.containsKey("XAUTHORITY") && env != null) {
                String home = env.get("HOME");
                if (isSafeAbsolutePath(home)) {
                    String candidate = home.endsWith("/") ? home + ".Xauthority" : home + "/.Xauthority";
                    if (OsPlatform.current() == OsPlatform.LINUX && Files.isRegularFile(Path.of(candidate))) {
                        forwarded.put("XAUTHORITY", candidate);
                    }
                }
            }
        }
        if (env != null) {
            String readyFile = env.get(READY_FILE_ENV);
            if (isSafeAbsolutePath(readyFile)) {
                forwarded.put(READY_FILE_ENV, readyFile);
            }
        }
        for (Map.Entry<String, String> entry : forwarded.entrySet()) {
            command.add(entry.getKey() + "=" + entry.getValue());
        }
        command.addAll(launchCommand);
        return List.copyOf(command);
    }

    static List<String> windowsRunAsCommand(List<String> launchCommand) {
        String file = launchCommand.getFirst();
        StringBuilder args = new StringBuilder();
        for (int i = 1; i < launchCommand.size(); i++) {
            if (i > 1) {
                args.append(' ');
            }
            args.append(quotePowerShellSingle(launchCommand.get(i)));
        }
        String script = args.isEmpty()
                ? "Start-Process -FilePath " + quotePowerShellSingle(file) + " -Verb RunAs"
                : "Start-Process -FilePath " + quotePowerShellSingle(file)
                + " -ArgumentList " + args + " -Verb RunAs";
        return List.of(
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script);
    }

    static Map<String, String> sanitizedLinuxGuiEnv(Map<String, String> env) {
        Map<String, String> forwarded = new LinkedHashMap<>();
        if (env == null) {
            return forwarded;
        }
        for (String key : LINUX_GUI_ENV) {
            String value = env.get(key);
            if (value == null || value.isBlank() || !SAFE_ENV_VALUE.matcher(value).matches()) {
                continue;
            }
            if ("DISPLAY".equals(key) && !DISPLAY.matcher(value).matches()) {
                continue;
            }
            if (("XAUTHORITY".equals(key) || "XDG_RUNTIME_DIR".equals(key)) && !isSafeAbsolutePath(value)) {
                continue;
            }
            forwarded.put(key, value);
        }
        return forwarded;
    }

    static boolean isSafeAbsolutePath(String value) {
        if (value == null || value.isBlank() || value.indexOf('\0') >= 0 || value.contains("..")
                || value.indexOf('\\') >= 0) {
            return false;
        }
        // Linux GUI elevation always forwards POSIX paths. Path.isAbsolute() is false for
        // "/home/..." when these unit tests run on Windows CI.
        return value.startsWith("/") && !value.startsWith("//");
    }

    public static Process startRelaunch() throws Exception {
        return startRelaunchManaged().process();
    }

    public static LaunchHandle startRelaunchManaged() throws Exception {
        OsPlatform platform = OsPlatform.current();
        Map<String, String> env = new LinkedHashMap<>(System.getenv());
        Path readyFile = null;
        Path logFile = null;

        if (platform == OsPlatform.LINUX) {
            Path pkexec = Path.of("/usr/bin/pkexec");
            if (!Files.isExecutable(pkexec) && !Files.isExecutable(Path.of("/bin/pkexec"))) {
                throw new IllegalStateException("pkexec is not installed");
            }
            grantLinuxXhostRootAccess(env);
            readyFile = createPrivateTempFile("auditcraft-elevated-ready-", ".flag");
            logFile = createPrivateTempFile("auditcraft-elevate-", ".log");
            if (readyFile != null) {
                env.put(READY_FILE_ENV, readyFile.toAbsolutePath().toString());
            }
        }

        List<String> command = relaunchCommand(platform, Main.currentLaunchCommand(), env);
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        if (platform == OsPlatform.LINUX) {
            File devNull = new File("/dev/null");
            if (devNull.exists()) {
                builder.redirectInput(ProcessBuilder.Redirect.from(devNull));
            }
        }
        if (logFile != null) {
            builder.redirectOutput(ProcessBuilder.Redirect.to(logFile.toFile()));
        } else {
            builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        }
        Process process = builder.start();
        return new LaunchHandle(process, readyFile, logFile);
    }

    /** Called by the elevated desktop GUI immediately after its primary stage is shown. */
    public static void signalElevatedReady() {
        String raw = System.getenv(READY_FILE_ENV);
        if (!isSafeAbsolutePath(raw)) {
            return;
        }
        try {
            Path ready = Path.of(raw);
            if (Files.exists(ready, LinkOption.NOFOLLOW_LINKS)
                    && Files.isRegularFile(ready, LinkOption.NOFOLLOW_LINKS)) {
                Files.writeString(ready, "READY\n", StandardCharsets.UTF_8);
            }
        } catch (IOException ignored) {
            // Non-fatal: parent will simply keep running if ready signal cannot be written.
        }
    }

    public static boolean isElevatedReady(Path readyFile) {
        if (readyFile == null) {
            return false;
        }
        try {
            if (!Files.isRegularFile(readyFile, LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            return Files.readString(readyFile, StandardCharsets.UTF_8).contains("READY");
        } catch (IOException ignored) {
            return false;
        }
    }

    public static String readDiagnosticTail(Path logFile) {
        if (logFile == null) {
            return "";
        }
        try {
            if (!Files.isRegularFile(logFile, LinkOption.NOFOLLOW_LINKS)) {
                return "";
            }
            List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
            int start = Math.max(0, lines.size() - 4);
            String joined = String.join(" | ", lines.subList(start, lines.size())).trim();
            return joined.length() > 260 ? joined.substring(0, 260) : joined;
        } catch (IOException ignored) {
            return "";
        }
    }

    private static void grantLinuxXhostRootAccess(Map<String, String> env) {
        String display = env.get("DISPLAY");
        if (display == null || display.isBlank() || !DISPLAY.matcher(display).matches()) {
            return;
        }
        try {
            Process p = new ProcessBuilder("xhost", "+SI:localuser:root")
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start();
            p.waitFor(2, TimeUnit.SECONDS);
        } catch (Exception ignored) {
            // Best-effort: continue even if xhost is unavailable (e.g. XAUTHORITY already authorizes root).
        }
    }

    private static Path createPrivateTempFile(String prefix, String suffix) {
        try {
            String logDirProp = System.getProperty("opencyber.log.dir");
            Path baseDir = (logDirProp != null && !logDirProp.isBlank() && Files.isDirectory(Path.of(logDirProp)))
                    ? Path.of(logDirProp)
                    : null;
            if (OsPlatform.current() != OsPlatform.WINDOWS) {
                var perms = PosixFilePermissions.fromString("rw-------");
                return baseDir != null
                        ? Files.createTempFile(baseDir, prefix, suffix, PosixFilePermissions.asFileAttribute(perms))
                        : Files.createTempFile(prefix, suffix, PosixFilePermissions.asFileAttribute(perms));
            }
            return baseDir != null
                    ? Files.createTempFile(baseDir, prefix, suffix)
                    : Files.createTempFile(prefix, suffix);
        } catch (IOException ignored) {
            return null;
        }
    }

    private static String quotePowerShellSingle(String value) {
        String raw = value == null ? "" : value;
        return "'" + raw.replace("'", "''") + "'";
    }
}
