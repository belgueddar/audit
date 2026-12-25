package ma.ormvaa.cyberaudit.probe;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Resolves the real desktop user context when a Linux audit process is launched under sudo.
 * Supports local /etc/passwd accounts as well as SSSD / Active Directory / FreeIPA / LDAP accounts via NSS getent.
 */
public final class LinuxUserContext {

    // Supports POSIX, enterprise dotted (e.g. k.benali), uppercase, and SSSD/AD domain usernames while blocking leading '-' and path/passwd separators
    private static final Pattern POSIX_USERNAME = Pattern.compile("^[a-zA-Z_][a-zA-Z0-9._@-]{0,63}[$]?$");
    private static final Pattern NUMERIC_UID = Pattern.compile("^\\d{1,10}$");

    public record DesktopSession(String username, String uid, Path homeDir) {
    }

    private LinuxUserContext() {
    }

    /**
     * Resolves a validated non-root SUDO_USER first from /etc/passwd, falling back to NSS (`getent passwd`)
     * so enterprise SSSD / Active Directory / FreeIPA / LDAP domain workstations resolve accurately.
     */
    public static Optional<DesktopSession> resolve(String sudoUser, OsProbeExecutor executor) {
        if (sudoUser == null || sudoUser.isBlank() || "root".equals(sudoUser.trim()) || executor == null) {
            return Optional.empty();
        }
        String target = sudoUser.trim();
        if (!POSIX_USERNAME.matcher(target).matches()) {
            return Optional.empty();
        }
        String passwd = executor.readFileIfReadable(Path.of("/etc/passwd")).orElse("");
        Optional<DesktopSession> local = resolveFromPasswd(target, passwd);
        if (local.isPresent()) {
            return local;
        }
        CommandProbeResult nss = executor.executeCommand(
                List.of("getent", "passwd", "--", target), Duration.ofSeconds(3));
        if (nss != null && nss.isSuccessExit() && !nss.stdout().isBlank()) {
            return resolveFromPasswd(target, nss.stdout());
        }
        return Optional.empty();
    }

    /**
     * Resolves the original desktop account for an elevated Linux process.
     * sudo sets {@code SUDO_USER}; pkexec sets {@code PKEXEC_UID}.
     */
    public static Optional<DesktopSession> resolveElevatedDesktopSession(OsProbeExecutor executor) {
        if (executor == null) {
            return Optional.empty();
        }
        Optional<DesktopSession> fromSudo = resolve(System.getenv("SUDO_USER"), executor);
        if (fromSudo.isPresent()) {
            return fromSudo;
        }
        String passwd = executor.readFileIfReadable(Path.of("/etc/passwd")).orElse("");
        Optional<DesktopSession> fromPkexec = resolveUid(System.getenv("PKEXEC_UID"), passwd);
        if (fromPkexec.isPresent()) {
            return fromPkexec;
        }
        return resolveUid(System.getenv("SUDO_UID"), passwd);
    }

    public static Optional<DesktopSession> resolveUid(String uid, String etcPasswdContent) {
        if (uid == null || !NUMERIC_UID.matcher(uid.trim()).matches() || "0".equals(uid.trim())) {
            return Optional.empty();
        }
        String targetUid = uid.trim();
        if (etcPasswdContent == null || etcPasswdContent.isBlank()) {
            return Optional.empty();
        }
        for (String line : etcPasswdContent.split("\\R")) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] parts = line.split(":", -1);
            if (parts.length >= 6 && targetUid.equals(parts[2].trim())) {
                return resolveFromPasswd(parts[0].trim(), etcPasswdContent);
            }
        }
        return Optional.empty();
    }

    public static Optional<DesktopSession> resolveFromPasswd(String sudoUser, String etcPasswdContent) {
        if (sudoUser == null || sudoUser.isBlank() || "root".equals(sudoUser.trim())) {
            return Optional.empty();
        }
        String target = sudoUser.trim();
        if (!POSIX_USERNAME.matcher(target).matches()) {
            return Optional.empty();
        }
        if (etcPasswdContent == null || etcPasswdContent.isBlank()) {
            return Optional.empty();
        }
        for (String line : etcPasswdContent.split("\\R")) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] parts = line.split(":", -1);
            if (parts.length >= 6 && target.equals(parts[0].trim())) {
                String uid = parts[2].trim();
                if (!NUMERIC_UID.matcher(uid).matches() || "0".equals(uid)) {
                    return Optional.empty();
                }
                String home = parts[5].trim();
                if (home.isBlank() || !home.startsWith("/")) {
                    return Optional.empty();
                }
                // Already verified home starts with '/'; do not use Path.isAbsolute() because a POSIX-rooted
                // path without a drive letter is not "absolute" on Windows hosts analysing Linux fixtures.
                Path homePath = Path.of(home).normalize();
                return Optional.of(new DesktopSession(target, uid, homePath));
            }
        }
        return Optional.empty();
    }

    /**
     * Wraps a desktop-session tool (e.g. gsettings, kreadconfig6) with runuser + DBus/XDG env when running under sudo.
     */
    public static List<String> wrapForDesktopSession(List<String> command, DesktopSession session) {
        if (session == null || command == null || command.isEmpty()) {
            return command;
        }
        if (!POSIX_USERNAME.matcher(session.username()).matches()) {
            return command;
        }
        List<String> wrapped = new ArrayList<>();
        wrapped.add("runuser");
        wrapped.add("-u");
        wrapped.add(session.username());
        wrapped.add("--");
        wrapped.add("env");
        // homeDir is validated as POSIX-rooted at construction; avoid toAbsolutePath() which would prepend a
        // drive letter on Windows hosts, and normalise separators so the env value is always a POSIX path.
        wrapped.add("HOME=" + session.homeDir().normalize().toString().replace('\\', '/'));
        if (NUMERIC_UID.matcher(session.uid()).matches()) {
            String runtimeDir = "/run/user/" + session.uid();
            wrapped.add("XDG_RUNTIME_DIR=" + runtimeDir);
            wrapped.add("DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus");
        }
        wrapped.addAll(command);
        return wrapped;
    }
}
