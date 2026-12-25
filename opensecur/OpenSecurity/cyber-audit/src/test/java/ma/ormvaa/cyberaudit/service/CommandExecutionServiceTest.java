package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.BrowserAuditSummary;
import ma.ormvaa.cyberaudit.model.BrowserExtensionFinding;
import ma.ormvaa.cyberaudit.model.CommandExecutionResult;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.probe.CommandProbeResult;
import ma.ormvaa.cyberaudit.probe.OsProbeExecutor;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class CommandExecutionServiceTest {

    @Test
    void rejectsNonAllowlistedCommandIds() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        try (CommandExecutionService svc = new CommandExecutionService(mockExec, mockBrowser)) {
            assertThrows(IllegalArgumentException.class, () -> svc.executeById("CMD_999; rm -rf /"));
        }
    }

    @Test
    void surfacesAuthenticNonZeroExitCodeWithoutSandboxSimulationFallback() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(anyList(), any(Duration.class)))
                .thenReturn(CommandProbeResult.insufficientPrivileges("sudo: permission denied", "Need root"));

        try (CommandExecutionService svc = new CommandExecutionService(mockExec, mockBrowser)) {
            CommandExecutionResult res = svc.executeById("CMD_07");
            assertEquals(5, res.exitCode());
            assertFalse(res.stdout().contains("Sandbox Simulation Mode"));
            assertTrue(res.stderr().contains("permission denied"));
        }
    }

    @Test
    void routesCmd20DirectlyToBrowserExtensionAuditService() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockBrowser.auditInstalledBrowsers()).thenReturn(new BrowserAuditSummary(
                1, 1, 1, 1,
                List.of(new BrowserExtensionFinding("Google Chrome", "Default", "ext1", "BadExt", "1.0",
                        true, true, List.of("<all_urls>", "debugger"), "CRITICAL", "/tmp/manifest.json")),
                List.of()));

        try (CommandExecutionService svc = new CommandExecutionService(mockExec, mockBrowser)) {
            CommandExecutionResult res = svc.executeById("CMD_20");
            assertEquals("CMD_20", res.commandId());
            assertEquals(2, res.exitCode());
            assertTrue(res.stdout().contains("BadExt"));
            assertTrue(res.detectedAnomalies().contains("CRITICAL"));
            assertTrue(res.detectedAnomalies().contains("sideloaded"));
            assertTrue(res.detectedAnomalies().contains("<all_urls>"));
            assertTrue(res.detectedAnomalies().contains("debugger"));
            verifyNoInteractions(mockExec);
        }
    }

    @Test
    void cmd20CleanBrowserAndDisabledExtensionsProduceZeroFalsePositiveAnomalies() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockBrowser.auditInstalledBrowsers()).thenReturn(new BrowserAuditSummary(
                2, 1, 0, 0,
                List.of(new BrowserExtensionFinding("Google Chrome", "Default", "extDisabled", "DisabledExt", "1.0",
                        true, false, List.of("<all_urls>", "debugger"), "CRITICAL", "/tmp/manifest.json")),
                List.of()));

        try (CommandExecutionService svc = new CommandExecutionService(mockExec, mockBrowser)) {
            CommandExecutionResult res = svc.executeById("CMD_20");
            assertEquals("CMD_20", res.commandId());
            assertEquals(0, res.exitCode());
            assertTrue(res.stdout().contains("enabled=false"));
            assertTrue(res.detectedAnomalies().isEmpty(),
                    "Clean / disabled-only CMD_20 output must never trigger false-positive anomalies: " + res.detectedAnomalies());
            verifyNoInteractions(mockExec);
        }
    }

    @Test
    void cmd07AndCmd15ResolveCrossDistroLinuxToolsWithoutShell() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.fileExists(java.nio.file.Path.of("/usr/bin/firewall-cmd"))).thenReturn(true);
        when(mockExec.fileExists(java.nio.file.Path.of("/usr/bin/dnf"))).thenReturn(true);
        when(mockExec.executeCommand(List.of("firewall-cmd", "--state"), Duration.ofSeconds(15)))
                .thenReturn(CommandProbeResult.pass("running\n", "OK"));
        when(mockExec.executeCommand(List.of("dnf", "-q", "--cacheonly", "check-update", "--security"), Duration.ofSeconds(15)))
                .thenReturn(CommandProbeResult.pass("", "OK"));

        try (CommandExecutionService svc = new CommandExecutionService(mockExec, mockBrowser)) {
            CommandExecutionResult fw = svc.executeById("CMD_07");
            assertEquals(0, fw.exitCode());
            assertEquals("firewall-cmd --state", fw.executedCommand());

            CommandExecutionResult patch = svc.executeById("CMD_15");
            assertEquals(0, patch.exitCode());
            assertEquals("dnf -q --cacheonly check-update --security", patch.executedCommand());

            // dnf exit code 100 indicates pending security updates
            when(mockExec.executeCommand(List.of("dnf", "-q", "--cacheonly", "check-update", "--security"), Duration.ofSeconds(15)))
                    .thenReturn(CommandProbeResult.error(100, "openssl.x86_64 3.2.2 updates\n", "", "updates available"));
            CommandExecutionResult dnfUpdates = svc.executeById("CMD_15");
            assertEquals(100, dnfUpdates.exitCode());
            assertTrue(dnfUpdates.detectedAnomalies().contains("security_updates_pending"));
        }

        // Arch pacman -Qu exits 1 with blank output when fully up to date (must produce zero anomalies)
        OsProbeExecutor archExec = Mockito.mock(OsProbeExecutor.class);
        when(archExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(archExec.fileExists(java.nio.file.Path.of("/usr/bin/pacman"))).thenReturn(true);
        when(archExec.executeCommand(List.of("pacman", "-Qu"), Duration.ofSeconds(15)))
                .thenReturn(CommandProbeResult.error(1, "", "", "up to date"));
        try (CommandExecutionService archSvc = new CommandExecutionService(archExec, mockBrowser)) {
            CommandExecutionResult archClean = archSvc.executeById("CMD_15");
            assertEquals(1, archClean.exitCode());
            assertTrue(archClean.detectedAnomalies().isEmpty(),
                    "Clean pacman -Qu exit=1 with blank output must not produce false-positive anomalies");
        }

        // CMD_20 detects MV3 wildcard host permissions (*://*/*) alongside <all_urls>
        when(mockBrowser.auditInstalledBrowsers()).thenReturn(new BrowserAuditSummary(
                1, 1, 1, 0,
                List.of(new BrowserExtensionFinding("Google Chrome", "Default", "extWild", "WildExt", "1.0",
                        false, true, List.of("*://*/*", "cookies"), "HIGH", "/tmp/manifest.json")),
                List.of()));
        try (CommandExecutionService wildSvc = new CommandExecutionService(mockExec, mockBrowser)) {
            CommandExecutionResult res = wildSvc.executeById("CMD_20");
            assertTrue(res.detectedAnomalies().contains("*://*/*"));
            assertTrue(res.detectedAnomalies().contains("HIGH"));
        }
    }
}

