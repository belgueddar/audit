package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.Main;
import ma.ormvaa.cyberaudit.model.OsPlatform;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Builds a privilege-elevation relaunch of the desktop dashboard.
 * Linux uses {@code pkexec} and forwards only display/session variables needed by JavaFX.
 */
public final class GuiElevation {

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
        List<String> command = relaunchCommand();
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        if (OsPlatform.current() == OsPlatform.LINUX) {
            Path pkexec = Path.of("/usr/bin/pkexec");
            if (!Files.isExecutable(pkexec) && !Files.isExecutable(Path.of("/bin/pkexec"))) {
                throw new IllegalStateException("pkexec is not installed");
            }
        }
        return builder.start();
    }

    private static String quotePowerShellSingle(String value) {
        String raw = value == null ? "" : value;
        return "'" + raw.replace("'", "''") + "'";
    }
}
