package ma.ormvaa.cyberaudit.probe;

import ma.ormvaa.cyberaudit.model.OsPlatform;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class DefaultOsProbeExecutorTest {

    @Test
    void buildPowerShellCommandBlockWrapsScriptForNonInteractiveCommandArgument() {
        String wrapped = DefaultOsProbeExecutor.buildPowerShellCommandBlock("if ($true) {\n  exit 5\n}\n");
        assertTrue(wrapped.startsWith("& {\n"));
        assertTrue(wrapped.endsWith("\n}"));
        assertTrue(wrapped.contains("LanguageMode -eq 'FullLanguage'"));
        assertTrue(wrapped.contains("exit 5"));
    }

    @Test
    void classifyProcessOutcomeHandlesPlatformSpecificExit5AndBenignStdout() {
        // Exit code 5 on Linux is generic non-zero error, not Windows ACCESS_DENIED
        CommandProbeResult linuxExit5 = DefaultOsProbeExecutor.classifyProcessOutcome(
                OsPlatform.LINUX, "apt-get", 5, "some output", "", 10L);
        assertEquals(ProbeStatus.ERROR, linuxExit5.status());

        // Exit code 5 on Windows indicates insufficient privileges
        CommandProbeResult winExit5 = DefaultOsProbeExecutor.classifyProcessOutcome(
                OsPlatform.WINDOWS, "powershell.exe", 5, "", "Access denied", 10L);
        assertEquals(ProbeStatus.INSUFFICIENT_PRIVILEGES, winExit5.status());

        // Exit code 0 ignores benign occurrences of phrases like "permission denied" in stdout
        CommandProbeResult benignStdout = DefaultOsProbeExecutor.classifyProcessOutcome(
                OsPlatform.LINUX, "auditctl", 0, "rule_note=permission denied test", "", 10L);
        assertEquals(ProbeStatus.PASS, benignStdout.status());

        // Exit code 0 still flags explicit stderr privilege/missing-tool diagnostics when stdout is blank
        CommandProbeResult stderrPriv = DefaultOsProbeExecutor.classifyProcessOutcome(
                OsPlatform.LINUX, "ufw", 0, "", "ERROR: You need to be root to run this script", 10L);
        assertEquals(ProbeStatus.INSUFFICIENT_PRIVILEGES, stderrPriv.status());

        // Exit code 0 with valid non-empty stdout is not corrupted by partial stderr permission warnings
        CommandProbeResult partialWarnPass = DefaultOsProbeExecutor.classifyProcessOutcome(
                OsPlatform.LINUX, "ss", 0, "State Recv-Q Send-Q Local Address:Port\n", "ss: permission denied on one pid", 10L);
        assertEquals(ProbeStatus.PASS, partialWarnPass.status());
    }

    @Test
    void escapeWindowsCommandLineArgRoundTripsThroughMsvcCommandLineToArgvW() {
        String[] trickyScripts = {
                // R01 CIM filter & parenthesized Write-Error
                "$g = Get-CimInstance -Filter \"SID='S-1-5-32-544' AND LocalAccount=True\"; Write-Error \"Failed '$grpName' (exit $LASTEXITCODE)\"",
                // R05 Registry path with spaces and backslashes
                "Get-ItemProperty \"Registry::HKEY_USERS\\$sid\\Control Panel\\Desktop\"",
                // R13 secedit with PowerShell backtick-escaped quotes
                "Start-Process secedit.exe -ArgumentList \"/export /cfg `\"$tmp`\" /quiet\"",
                // Trailing backslash immediately preceding embedded quote
                "$dir = \"C:\\Program Files\\OpenCyber\\\""
        };
        for (String script : trickyScripts) {
            String block = DefaultOsProbeExecutor.buildPowerShellCommandBlock(script);
            String escaped = DefaultOsProbeExecutor.escapeWindowsCommandLineArg(block);
            // Simulate OpenJDK ProcessImpl.createCommandLine(VERIFICATION_LEGACY) wrapping in outer quotes
            String openJdkWireArg = "\"" + escaped + "\"";
            String decodedByWindowsCrt = simulateWindowsCommandLineToArgvSingleArg(openJdkWireArg);
            assertEquals(block, decodedByWindowsCrt);
        }
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void liveWindowsProcessBuilderPreservesEmbeddedQuotesBackslashesAndExitCodes() {
        DefaultOsProbeExecutor exec = new DefaultOsProbeExecutor();
        CommandProbeResult quoted = exec.executePowerShell("""
                $msg = "Filter='S-1-5-32-544' (Control Panel\\Desktop) `\"quoted`\" C:\\Windows\\"
                Write-Output $msg
                """, Duration.ofSeconds(10));
        assertEquals(ProbeStatus.PASS, quoted.status(), () -> "stderr: " + quoted.stderr());
        assertEquals("Filter='S-1-5-32-544' (Control Panel\\Desktop) \"quoted\" C:\\Windows\\", quoted.stdout().trim());

        CommandProbeResult denied = exec.executePowerShell("""
                if ("a b" -eq "a b") { exit 5 }
                """, Duration.ofSeconds(10));
        assertEquals(ProbeStatus.INSUFFICIENT_PRIVILEGES, denied.status());
        assertEquals(5, denied.exitCode());
    }

    /** Exact state machine for MSVC / Windows CommandLineToArgvW parsing of a single quoted argument. */
    private static String simulateWindowsCommandLineToArgvSingleArg(String cmdLine) {
        StringBuilder out = new StringBuilder();
        boolean inQuotes = false;
        int i = 0;
        while (i < cmdLine.length()) {
            char c = cmdLine.charAt(i);
            if (c == '\\') {
                int bs = 0;
                while (i < cmdLine.length() && cmdLine.charAt(i) == '\\') {
                    bs++;
                    i++;
                }
                if (i < cmdLine.length() && cmdLine.charAt(i) == '"') {
                    out.append("\\".repeat(bs / 2));
                    if (bs % 2 == 1) {
                        out.append('"');
                    } else {
                        inQuotes = !inQuotes;
                    }
                    i++;
                } else {
                    out.append("\\".repeat(bs));
                }
            } else if (c == '"') {
                inQuotes = !inQuotes;
                i++;
            } else {
                if (!inQuotes && Character.isWhitespace(c)) {
                    break;
                }
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }

    @Test
    void hardensWindowsSystemBinaryPathsLinuxPathAndWinEventUnauthorizedClassification() {
        List<String> psArgs = DefaultOsProbeExecutor.buildWindowsPowerShellArgs("& { Write-Output 1 }");
        assertTrue(psArgs.getFirst().toLowerCase(java.util.Locale.ROOT)
                .endsWith("\\system32\\windowspowershell\\v1.0\\powershell.exe"));
        assertTrue(DefaultOsProbeExecutor.windowsWhoamiExe().toLowerCase(java.util.Locale.ROOT)
                .endsWith("\\system32\\whoami.exe"));

        String safePath = DefaultOsProbeExecutor.sanitizeLinuxSystemPath(
                "/tmp/evil:.:/home/user/bin:/run/current-system/sw/bin");
        assertTrue(safePath.startsWith("/usr/sbin:/usr/bin:/sbin:/bin"));
        assertFalse(safePath.contains("/tmp/evil"));
        assertFalse(safePath.contains("/home/user/bin"));
        assertTrue(safePath.contains("/run/current-system/sw/bin"));

        CommandProbeResult winEventDenied = DefaultOsProbeExecutor.classifyProcessOutcome(
                OsPlatform.WINDOWS,
                "powershell.exe",
                1,
                "",
                "Get-WinEvent : Could not retrieve information about the Security log. Error: Attempted to perform an unauthorized operation.",
                15L);
        assertEquals(ProbeStatus.INSUFFICIENT_PRIVILEGES, winEventDenied.status());

        CommandProbeResult frWinDenied = DefaultOsProbeExecutor.classifyProcessOutcome(
                OsPlatform.WINDOWS,
                "powershell.exe",
                1,
                "",
                "Get-WinEvent : Tentative d'exécution d'une opération non autorisée (Accès refusé).",
                12L);
        assertEquals(ProbeStatus.INSUFFICIENT_PRIVILEGES, frWinDenied.status());
    }
}
