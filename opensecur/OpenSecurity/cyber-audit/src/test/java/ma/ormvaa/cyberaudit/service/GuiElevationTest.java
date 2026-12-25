package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.OsPlatform;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GuiElevationTest {

    @Test
    void linuxPkexecForwardsOnlySafeDisplayEnvironment() {
        List<String> command = GuiElevation.linuxPkexecCommand(
                List.of("/opt/auditcraft/bin/AuditCraft"),
                Map.of(
                        "DISPLAY", ":0.0",
                        "XAUTHORITY", "/home/analyst/.Xauthority",
                        "LD_PRELOAD", "/tmp/evil.so",
                        "XDG_RUNTIME_DIR", "/run/user/1001",
                        "DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1001/bus"));
        assertEquals("pkexec", command.getFirst());
        assertEquals("env", command.get(1));
        assertTrue(command.contains("DISPLAY=:0.0"));
        assertTrue(command.contains("XAUTHORITY=/home/analyst/.Xauthority"));
        assertTrue(command.contains("XDG_RUNTIME_DIR=/run/user/1001"));
        assertFalse(command.stream().anyMatch(arg -> arg.startsWith("LD_PRELOAD=")));
        assertEquals("/opt/auditcraft/bin/AuditCraft", command.getLast());
    }

    @Test
    void linuxPkexecDropsUnsafeDisplayAndRelativeAuthorityPaths() {
        Map<String, String> sanitized = GuiElevation.sanitizedLinuxGuiEnv(Map.of(
                "DISPLAY", ":0; rm -rf /",
                "XAUTHORITY", "../.Xauthority",
                "WAYLAND_DISPLAY", "wayland-0"));
        assertFalse(sanitized.containsKey("DISPLAY"));
        assertFalse(sanitized.containsKey("XAUTHORITY"));
        assertEquals("wayland-0", sanitized.get("WAYLAND_DISPLAY"));
        assertTrue(GuiElevation.isSafeAbsolutePath("/home/analyst/.Xauthority"));
        assertFalse(GuiElevation.isSafeAbsolutePath("C:\\Users\\analyst\\.Xauthority"));
    }

    @Test
    void windowsRunAsQuotesLauncherPath() {
        List<String> command = GuiElevation.relaunchCommand(
                OsPlatform.WINDOWS,
                List.of("C:\\Program Files\\AuditCraft\\AuditCraft.exe"),
                Map.of());
        assertEquals("powershell.exe", command.getFirst());
        assertTrue(command.getLast().contains("Start-Process"));
        assertTrue(command.getLast().contains("-Verb RunAs"));
        assertTrue(command.getLast().contains("C:\\Program Files\\AuditCraft\\AuditCraft.exe"));
    }
}
