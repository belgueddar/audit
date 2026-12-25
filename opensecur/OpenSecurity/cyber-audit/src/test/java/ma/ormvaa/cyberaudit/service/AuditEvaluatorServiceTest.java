package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.BrowserAuditSummary;
import ma.ormvaa.cyberaudit.model.BrowserExtensionFinding;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.RuleId;
import ma.ormvaa.cyberaudit.probe.CommandProbeResult;
import ma.ormvaa.cyberaudit.probe.OsProbeExecutor;
import ma.ormvaa.cyberaudit.probe.ProbeStatus;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.when;

class AuditEvaluatorServiceTest {

    @Test
    void windowsBitLockerPassAndFailAreEvaluatedFromCimJson() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);

        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"SystemDrive\":\"C:\",\"Volumes\":[{\"DriveLetter\":\"C:\",\"ProtectionStatus\":1,\"ConversionStatus\":1}]}",
                        "OK"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation passEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R02_DISK_ENCRYPTION));
        assertInstanceOf(CheckResult.Success.class, passEval.result());

        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"SystemDrive\":\"C:\",\"Volumes\":[{\"DriveLetter\":\"C:\",\"ProtectionStatus\":0,\"ConversionStatus\":0}]}",
                        "OK"));

        AuditRuleEvaluation failEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R02_DISK_ENCRYPTION));
        assertInstanceOf(CheckResult.Failure.class, failEval.result());
    }

    @Test
    void windowsAndLinuxFailClosedOnTimeoutInsufficientPrivilegesAndToolMissing() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // Windows TIMEOUT -> ExecutionError (never Success)
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.timeout(12000L, "Timed out"));
        AuditRuleEvaluation timeoutEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL));
        assertInstanceOf(CheckResult.ExecutionError.class, timeoutEval.result());
        assertEquals("TIMEOUT", ((CheckResult.ExecutionError) timeoutEval.result()).errorCode());

        // Windows INSUFFICIENT_PRIVILEGES -> ExecutionError (never Success)
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.insufficientPrivileges("Access is denied", "Elevate"));
        AuditRuleEvaluation privEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R12_AUDIT_LOGGING_RETENTION));
        assertInstanceOf(CheckResult.ExecutionError.class, privEval.result());
        assertEquals("INSUFFICIENT_PRIVILEGES", ((CheckResult.ExecutionError) privEval.result()).errorCode());

        // Linux TOOL_MISSING -> ExecutionError (never Success)
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(anyList(), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("lsblk", "No such file"));
        AuditRuleEvaluation missingEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R02_DISK_ENCRYPTION));
        assertInstanceOf(CheckResult.ExecutionError.class, missingEval.result());
        assertEquals("TOOL_MISSING", ((CheckResult.ExecutionError) missingEval.result()).errorCode());
    }

    @Test
    void linuxFirewallInsufficientPrivilegesNeverReturnsSuccess() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(anyList(), any(Duration.class)))
                .thenReturn(CommandProbeResult.insufficientPrivileges("ERROR: You need to be root to run this script", "Need root"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL));
        assertInstanceOf(CheckResult.ExecutionError.class, eval.result());
        assertFalse(eval.result().isCompliant());
    }

    @Test
    void linuxMemoryIntegrityR11InspectsLockdownLsmAndSecureBootWithoutFallthrough() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);

        when(mockExec.readFileIfReadable(Path.of("/sys/kernel/security/lockdown")))
                .thenReturn(Optional.of("none [integrity] confidentiality"));
        when(mockExec.readFileIfReadable(Path.of("/sys/kernel/security/lsm")))
                .thenReturn(Optional.of("lockdown,capability,yama,apparmor"));
        when(mockExec.readFileIfReadable(Path.of("/proc/sys/kernel/kptr_restrict")))
                .thenReturn(Optional.of("1"));
        when(mockExec.executeCommand(eq(List.of("mokutil", "--sb-state")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("SecureBoot enabled", "OK"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation passEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R11_MEMORY_INTEGRITY_VBS));
        assertInstanceOf(CheckResult.Success.class, passEval.result());

        // Now verify fail-closed when securityfs is absent and mokutil disabled
        when(mockExec.readFileIfReadable(Path.of("/sys/kernel/security/lockdown"))).thenReturn(Optional.empty());
        when(mockExec.readFileIfReadable(Path.of("/sys/kernel/security/lsm"))).thenReturn(Optional.empty());
        when(mockExec.executeCommand(eq(List.of("mokutil", "--sb-state")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("SecureBoot disabled", "OK"));

        AuditRuleEvaluation errEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R11_MEMORY_INTEGRITY_VBS));
        assertInstanceOf(CheckResult.ExecutionError.class, errEval.result());
    }

    @Test
    void linuxProcNetTcpParserDetectsCleartextPortsAndWildcardDatabases() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);

        // 00000000:0017 = 0.0.0.0:23 (Telnet, st=0A), 0100007F:0CEA = 127.0.0.1:3306 (safe loopback), 00000000:18EB = 0.0.0.0:6379 (wildcard Redis)
        String procTcp = """
                  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 00000000:0017 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234
                   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1235
                   2: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1236
                """;
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp"))).thenReturn(Optional.of(procTcp));
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp6"))).thenReturn(Optional.empty());

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R14_CLEARTEXT_PORTS));
        assertInstanceOf(CheckResult.Failure.class, eval.result());
        assertTrue(eval.result().message().contains("0.0.0.0:23"));
        assertTrue(eval.result().message().contains("0.0.0.0:6379"));
        assertFalse(eval.result().message().contains("127.0.0.1:3306"));
    }

    @Test
    void exceptionInProbeIsCaughtFailClosed() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenThrow(new RuntimeException("Simulated unexpected probe crash"));
        when(mockBrowser.auditInstalledBrowsers()).thenReturn(new BrowserAuditSummary(0, 0, 0, 0, List.of(), List.of()));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R01_LOCAL_ADMIN_PRIVILEGES));
        assertInstanceOf(CheckResult.ExecutionError.class, eval.result());
        assertEquals(ProbeStatus.ERROR.name(), eval.probeStatus());
    }

    @Test
    void linuxFirewallR03RejectsDockerDefaultOpenAcceptChains() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(eq(List.of("ufw", "status", "verbose")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("Status: inactive", "OK"));
        when(mockExec.executeCommand(eq(List.of("firewall-cmd", "--state")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("firewall-cmd", "Not installed"));
        when(mockExec.executeCommand(eq(List.of("nft", "list", "ruleset")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("""
                        table ip filter {
                          chain DOCKER-USER {
                            return
                          }
                          chain INPUT {
                            type filter hook input priority 0; policy accept;
                          }
                        }
                        """, "OK"));
        when(mockExec.executeCommand(eq(List.of("iptables", "-S")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("""
                        -P INPUT ACCEPT
                        -P FORWARD DROP
                        -P OUTPUT ACCEPT
                        -N DOCKER
                        -N DOCKER-USER
                        -A DOCKER-USER -j RETURN
                        """, "OK"));
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "ufw", "firewalld", "nftables")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("inactive\ninactive\ninactive", "OK"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL));
        assertInstanceOf(CheckResult.Failure.class, eval.result());
    }

    @Test
    void linuxFirewallR03PassesOnEnforcingNftInputDropPolicy() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(eq(List.of("ufw", "status", "verbose")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("ufw", "Missing"));
        when(mockExec.executeCommand(eq(List.of("firewall-cmd", "--state")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("firewall-cmd", "Missing"));
        when(mockExec.executeCommand(eq(List.of("nft", "list", "ruleset")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("""
                        table inet filter {
                          chain input {
                            type filter hook input priority filter; policy drop;
                            ct state established,related accept
                          }
                        }
                        """, "OK"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL));
        assertInstanceOf(CheckResult.Success.class, eval.result());
    }

    @Test
    void linuxPatchHygieneR06FlagsStaleAptCacheEvenWhenSimulatedUpgradesAreZero() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.fileExists(Path.of("/usr/bin/apt-get"))).thenReturn(true);
        when(mockExec.executeCommand(
                eq(List.of("apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade")),
                any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.", "OK"));
        when(mockExec.fileLastModified(Path.of("/var/cache/apt/pkgcache.bin")))
                .thenReturn(Optional.of(java.time.Instant.now().minus(Duration.ofDays(45))));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R06_OS_PATCH_HYGIENE));
        assertInstanceOf(CheckResult.Failure.class, eval.result());
        assertEquals(ProbeStatus.FAIL.name(), eval.probeStatus());
    }

    @Test
    void linuxPasswordPolicyR13ReadsInlinePamPwqualityAndWindowsSeceditMapsInsufficientPrivileges() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.readFileIfReadable(Path.of("/etc/security/pwquality.conf"))).thenReturn(Optional.empty());
        when(mockExec.readFileIfReadable(Path.of("/etc/pam.d/common-password")))
                .thenReturn(Optional.of("password requisite pam_pwquality.so retry=3 minlen=14 dcredit=-1"));
        when(mockExec.readFileIfReadable(Path.of("/etc/pam.d/common-auth")))
                .thenReturn(Optional.of("auth required pam_faillock.so deny=5 unlock_time=900"));
        when(mockExec.readFileIfReadable(Path.of("/etc/login.defs"))).thenReturn(Optional.of("PASS_MAX_DAYS 90"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation linuxPass = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R13_PASSWORD_POLICY));
        assertInstanceOf(CheckResult.Success.class, linuxPass.result());

        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.insufficientPrivileges("Access is denied", "Run as Administrator"));
        AuditRuleEvaluation winPriv = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R13_PASSWORD_POLICY));
        assertInstanceOf(CheckResult.ExecutionError.class, winPriv.result());
        assertEquals(ProbeStatus.INSUFFICIENT_PRIVILEGES.name(), winPriv.probeStatus());
    }

    @Test
    void windowsR04DecodesSecurityCenterProductStateBitmaskAndDoesNotFalsePass() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // Defender disabled while still registered in SecurityCenter2 with inactive productState (0x60100 = 393472) -> FAIL
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"Defender\":{\"AntivirusEnabled\":false,\"RealTimeProtectionEnabled\":false,\"AntivirusSignatureAge\":1},"
                                + "\"SecurityCenter\":[{\"displayName\":\"Windows Defender\",\"productState\":393472}]}",
                        "OK"));
        AuditRuleEvaluation disabledEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R04_ANTIVIRUS_EDR_MAC));
        assertInstanceOf(CheckResult.Failure.class, disabledEval.result());

        // Defender active with stale signatures -> WARNING (not shadowed by SecurityCenter2)
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"Defender\":{\"AntivirusEnabled\":true,\"RealTimeProtectionEnabled\":true,\"AntivirusSignatureAge\":21},"
                                + "\"SecurityCenter\":[{\"displayName\":\"Windows Defender\",\"productState\":397584}]}",
                        "OK"));
        AuditRuleEvaluation staleEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R04_ANTIVIRUS_EDR_MAC));
        assertInstanceOf(CheckResult.Warning.class, staleEval.result());

        // Active & up-to-date third-party EDR (0x61000 = 397312) -> PASS
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"Defender\":null,\"SecurityCenter\":[{\"displayName\":\"CrowdStrike Falcon\",\"productState\":397312}]}",
                        "OK"));
        AuditRuleEvaluation edrPass = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R04_ANTIVIRUS_EDR_MAC));
        assertInstanceOf(CheckResult.Success.class, edrPass.result());

        // Active third-party AV with out-of-date signatures (0x61010 = 397328) -> WARNING
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"Defender\":null,\"SecurityCenter\":[{\"displayName\":\"ThirdParty AV\",\"productState\":397328}]}",
                        "OK"));
        AuditRuleEvaluation edrStale = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R04_ANTIVIRUS_EDR_MAC));
        assertInstanceOf(CheckResult.Warning.class, edrStale.result());
    }

    @Test
    void windowsR03FailsWhenDefaultInboundActionIsAllow() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "[{\"Name\":\"Domain\",\"Enabled\":true,\"DefaultInboundAction\":4},"
                                + "{\"Name\":\"Private\",\"Enabled\":true,\"DefaultInboundAction\":\"Allow\"},"
                                + "{\"Name\":\"Public\",\"Enabled\":true,\"DefaultInboundAction\":4}]",
                        "OK"));
        AuditRuleEvaluation allowEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL));
        assertInstanceOf(CheckResult.Failure.class, allowEval.result());
        assertTrue(allowEval.result().message().contains("Private"));

        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "[{\"Name\":\"Domain\",\"Enabled\":true,\"DefaultInboundAction\":4},"
                                + "{\"Name\":\"Private\",\"Enabled\":true,\"DefaultInboundAction\":4},"
                                + "{\"Name\":\"Public\",\"Enabled\":true,\"DefaultInboundAction\":4}]",
                        "OK"));
        AuditRuleEvaluation blockEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL));
        assertInstanceOf(CheckResult.Success.class, blockEval.result());
    }

    @Test
    void linuxCommentedLinesAndSubstringsDoNotProduceFalseResultsAcrossR05R09R10R12R13() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(anyList(), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(1, "", "", "inactive"));
        when(mockExec.listDirectoryFiles(any(Path.class))).thenReturn(List.of());
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // R05: commented #IdleAction=lock must NOT PASS
        when(mockExec.readFileIfReadable(Path.of("/etc/systemd/logind.conf")))
                .thenReturn(Optional.of("[Login]\n#IdleAction=lock\n"));
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT)).result());

        // R09: commented NT1 and [PRINT1] share name must NOT FAIL
        when(mockExec.readFileIfReadable(Path.of("/etc/samba/smb.conf")))
                .thenReturn(Optional.of("[global]\n# server min protocol = NT1\n[PRINT1]\npath = /srv/print\n"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R09_SMB_LEGACY_PROTOCOLS)).result());

        // R09: active server min protocol = NT1 MUST FAIL
        when(mockExec.readFileIfReadable(Path.of("/etc/samba/smb.conf")))
                .thenReturn(Optional.of("[global]\nserver min protocol = NT1\n"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R09_SMB_LEGACY_PROTOCOLS)).result());

        // R10: commented modprobe line must NOT PASS
        Path modFile = Path.of("/etc/modprobe.d/usb.conf");
        when(mockExec.listDirectoryFiles(Path.of("/etc/modprobe.d"))).thenReturn(List.of(modFile));
        when(mockExec.readFileIfReadable(modFile)).thenReturn(Optional.of("# install usb-storage /bin/false\n"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R10_REMOVABLE_MEDIA_CONTROL)).result());

        // R12: commented #Storage=persistent without /var/log/journal must NOT PASS
        when(mockExec.fileExists(Path.of("/var/log/journal"))).thenReturn(false);
        when(mockExec.readFileIfReadable(Path.of("/etc/systemd/journald.conf")))
                .thenReturn(Optional.of("[Journal]\n#Storage=persistent\n"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R12_AUDIT_LOGGING_RETENTION)).result());

        // R13: commented pam_faillock must NOT PASS
        when(mockExec.readFileIfReadable(Path.of("/etc/security/pwquality.conf"))).thenReturn(Optional.of("minlen = 14\n"));
        when(mockExec.readFileIfReadable(Path.of("/etc/pam.d/common-auth")))
                .thenReturn(Optional.of("# auth required pam_faillock.so deny=5\n"));
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R13_PASSWORD_POLICY)).result());
    }

    @Test
    void linuxR08RespectsSshdTAndFirstMatchWinsDropInPrecedenceAndMatchBlocks() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "ssh", "sshd")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("active\ninactive", "OK"));
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp"))).thenReturn(Optional.empty());
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp6"))).thenReturn(Optional.empty());
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // Case 1: sshd -T available -> authoritative effective config
        when(mockExec.executeCommand(eq(List.of("sshd", "-T")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("permitrootlogin yes\npasswordauthentication no\n", "OK"));
        when(mockExec.readFileIfReadable(Path.of("/etc/ssh/sshd_config")))
                .thenReturn(Optional.of("PermitRootLogin no\nPasswordAuthentication no\n"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R08_REMOTE_ACCESS_HARDENING)).result());

        // Case 2: sshd -T unavailable -> Include expanded in place with first-match-wins + Match stops global parse
        when(mockExec.executeCommand(eq(List.of("sshd", "-T")), any(Duration.class)))
                .thenReturn(CommandProbeResult.insufficientPrivileges("permission denied", "need root"));
        Path dropIn = Path.of("/etc/ssh/sshd_config.d/01-override.conf");
        when(mockExec.listDirectoryFiles(Path.of("/etc/ssh/sshd_config.d"))).thenReturn(List.of(dropIn));
        when(mockExec.readFileIfReadable(dropIn)).thenReturn(Optional.of("PermitRootLogin yes\n"));
        when(mockExec.readFileIfReadable(Path.of("/etc/ssh/sshd_config"))).thenReturn(Optional.of("""
                Include /etc/ssh/sshd_config.d/*.conf
                PermitRootLogin no
                Match User restricted
                    PasswordAuthentication no
                """));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R08_REMOTE_ACCESS_HARDENING)).result());
    }

    @Test
    void linuxR03DoesNotCreditInactiveUfwServiceAndR06PrefersInReleaseOverPkgcache() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // R03: ufw.service is active (exited) while ufw.conf says ENABLED=no -> stay INSUFFICIENT_PRIVILEGES
        when(mockExec.executeCommand(eq(List.of("ufw", "status", "verbose")), any(Duration.class)))
                .thenReturn(CommandProbeResult.insufficientPrivileges("need root", "root"));
        when(mockExec.executeCommand(eq(List.of("firewall-cmd", "--state")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("firewall-cmd", "missing"));
        when(mockExec.executeCommand(eq(List.of("nft", "list", "ruleset")), any(Duration.class)))
                .thenReturn(CommandProbeResult.insufficientPrivileges("need root", "root"));
        when(mockExec.executeCommand(eq(List.of("iptables", "-S")), any(Duration.class)))
                .thenReturn(CommandProbeResult.insufficientPrivileges("need root", "root"));
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "ufw", "firewalld", "nftables")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("active\ninactive\ninactive", "OK"));
        when(mockExec.readFileIfReadable(Path.of("/etc/ufw/ufw.conf")))
                .thenReturn(Optional.of("ENABLED=no\n"));
        AuditRuleEvaluation r03 = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL));
        assertInstanceOf(CheckResult.ExecutionError.class, r03.result());
        assertEquals(ProbeStatus.INSUFFICIENT_PRIVILEGES.name(), r03.probeStatus());

        // R06: fresh pkgcache.bin must NOT mask a stale InRelease file
        when(mockExec.fileExists(Path.of("/usr/bin/apt-get"))).thenReturn(true);
        when(mockExec.executeCommand(
                eq(List.of("apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade")),
                any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("0 upgraded, 0 newly installed.", "OK"));
        Path inRelease = Path.of("/var/lib/apt/lists/deb.debian.org_debian_dists_bookworm_InRelease");
        when(mockExec.listDirectoryFiles(Path.of("/var/lib/apt/lists"))).thenReturn(List.of(inRelease));
        when(mockExec.fileLastModified(inRelease))
                .thenReturn(Optional.of(java.time.Instant.now().minus(Duration.ofDays(40))));
        when(mockExec.fileLastModified(Path.of("/var/cache/apt/pkgcache.bin")))
                .thenReturn(Optional.of(java.time.Instant.now()));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R06_OS_PATCH_HYGIENE)).result());
    }

    @Test
    void defaultOsProbeExecutorTimeoutDoesNotHangOnGrandchildHoldingStdout() {
        if (OsPlatform.current() != OsPlatform.LINUX) {
            return;
        }
        var realExec = new ma.ormvaa.cyberaudit.probe.DefaultOsProbeExecutor();
        long start = System.nanoTime();
        CommandProbeResult res = realExec.executeCommand(
                List.of("sh", "-c", "sleep 20 & sleep 20"), Duration.ofMillis(700));
        long elapsedMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertEquals(ProbeStatus.TIMEOUT, res.status());
        assertTrue(elapsedMs < 5000, "Executor hung waiting for grandchild pipe EOF: " + elapsedMs + "ms");
    }

    @Test
    void windowsR14AllowsMandatoryRpcPort135WhileFlaggingCleartextPorts() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // Windows standard RPC port 135 must PASS
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "[{\"LocalAddress\":\"0.0.0.0\",\"LocalPort\":135},{\"LocalAddress\":\"::\",\"LocalPort\":135}]",
                        "OK"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R14_CLEARTEXT_PORTS)).result());

        // Telnet 23 on Windows must still FAIL
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "[{\"LocalAddress\":\"0.0.0.0\",\"LocalPort\":135},{\"LocalAddress\":\"0.0.0.0\",\"LocalPort\":23}]",
                        "OK"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R14_CLEARTEXT_PORTS)).result());
    }

    @Test
    void linuxR03FailsOnUfwDefaultAllowAndFirewalldTrustedZone() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        when(mockExec.executeCommand(eq(List.of("ufw", "status", "verbose")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("Status: active\nDefault: allow (incoming), allow (outgoing)", "OK"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL)).result());

        when(mockExec.executeCommand(eq(List.of("ufw", "status", "verbose")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("ufw", "missing"));
        when(mockExec.executeCommand(eq(List.of("firewall-cmd", "--state")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("running", "OK"));
        when(mockExec.executeCommand(eq(List.of("firewall-cmd", "--get-default-zone")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("trusted", "OK"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL)).result());
    }

    @Test
    void linuxR10TreatsBlacklistOnlyAsWarningAndInstallFalseAsPass() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(anyList(), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(1, "", "", "no gsettings"));
        Path modFile = Path.of("/etc/modprobe.d/usb.conf");
        when(mockExec.listDirectoryFiles(Path.of("/etc/modprobe.d"))).thenReturn(List.of(modFile));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        when(mockExec.readFileIfReadable(modFile)).thenReturn(Optional.of("blacklist usb-storage\n"));
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R10_REMOVABLE_MEDIA_CONTROL)).result());

        when(mockExec.readFileIfReadable(modFile)).thenReturn(Optional.of("install usb-storage /bin/false\n"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R10_REMOVABLE_MEDIA_CONTROL)).result());
    }

    @Test
    void windowsR01PassesWhenElevatedWithCompliantAdminsAndFailsOnGuestAccount() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"Source\":\"Get-LocalGroupMember\",\"Count\":2,\"CurrentSessionElevated\":true,"
                                + "\"Members\":[{\"Name\":\"WORKSTATION\\\\Administrator\"},{\"Name\":\"WORKSTATION\\\\ITAdmin\"}]}",
                        "OK"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R01_LOCAL_ADMIN_PRIVILEGES)).result());

        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"Source\":\"Get-LocalGroupMember\",\"Count\":2,\"CurrentSessionElevated\":true,"
                                + "\"Members\":[{\"Name\":\"WORKSTATION\\\\Administrator\"},{\"Name\":\"WORKSTATION\\\\Guest\"}]}",
                        "OK"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R01_LOCAL_ADMIN_PRIVILEGES)).result());
    }

    @Test
    void linuxR03PassesOnRhelIptablesRejectInputRule() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(eq(List.of("ufw", "status", "verbose")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("ufw", "missing"));
        when(mockExec.executeCommand(eq(List.of("firewall-cmd", "--state")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("firewall-cmd", "missing"));
        when(mockExec.executeCommand(eq(List.of("nft", "list", "ruleset")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("nft", "missing"));
        when(mockExec.executeCommand(eq(List.of("iptables", "-S")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("""
                        -P INPUT ACCEPT
                        -P FORWARD ACCEPT
                        -P OUTPUT ACCEPT
                        -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
                        -A INPUT -i lo -j ACCEPT
                        -A INPUT -j REJECT --reject-with icmp-host-prohibited
                        """, "OK"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL)).result());
    }

    @Test
    void linuxR13DropInOverridesBaseAndInlinePamTakesPrecedence() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        Path dropIn = Path.of("/etc/security/pwquality.conf.d/99-hardening.conf");
        when(mockExec.listDirectoryFiles(Path.of("/etc/security/pwquality.conf.d"))).thenReturn(List.of(dropIn));
        when(mockExec.readFileIfReadable(Path.of("/etc/security/pwquality.conf"))).thenReturn(Optional.of("minlen = 8\n"));
        when(mockExec.readFileIfReadable(dropIn)).thenReturn(Optional.of("minlen = 14\n"));
        when(mockExec.readFileIfReadable(Path.of("/etc/pam.d/common-password")))
                .thenReturn(Optional.of("password requisite pam_pwquality.so retry=3\n"));
        when(mockExec.readFileIfReadable(Path.of("/etc/pam.d/common-auth")))
                .thenReturn(Optional.of("auth required pam_faillock.so deny=5 unlock_time=900\n"));
        when(mockExec.readFileIfReadable(Path.of("/etc/login.defs"))).thenReturn(Optional.of("PASS_MAX_DAYS 90\n"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R13_PASSWORD_POLICY)).result());

        // Inline pam_pwquality.so minlen=8 overrides drop-in minlen=14 -> WARNING; minlen=6 -> FAIL
        when(mockExec.readFileIfReadable(Path.of("/etc/pam.d/common-password")))
                .thenReturn(Optional.of("password requisite pam_pwquality.so retry=3 minlen=8\n"));
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R13_PASSWORD_POLICY)).result());

        when(mockExec.readFileIfReadable(Path.of("/etc/pam.d/common-password")))
                .thenReturn(Optional.of("password requisite pam_pwquality.so retry=3 minlen=6\n"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R13_PASSWORD_POLICY)).result());
    }

    @Test
    void linuxR14DetectsIpv4MappedIpv6WildcardDatabase() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);

        // 0000000000000000FFFF000000000000:18EB = ::ffff:0.0.0.0:6379 (wildcard Redis on dual-stack socket)
        String procTcp6 = """
                  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 0000000000000000FFFF000000000000:18EB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2345
                """;
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp"))).thenReturn(Optional.empty());
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp6"))).thenReturn(Optional.of(procTcp6));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R14_CLEARTEXT_PORTS));
        assertInstanceOf(CheckResult.Failure.class, eval.result());
        assertTrue(eval.result().message().contains("6379"));
    }

    @Test
    void linuxR04UnverifiedAppArmorR06UnknownAptAgeAndLoopbackVncBehaveFailClosedAndConsistently() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(anyList(), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(1, "", "", "inactive"));
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // R04: AV active + AppArmor enabled but profiles unreadable (non-root) -> WARNING, not PASS
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "clamav-daemon")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("active", "OK"));
        when(mockExec.readFileIfReadable(Path.of("/sys/module/apparmor/parameters/enabled")))
                .thenReturn(Optional.of("Y\n"));
        when(mockExec.readFileIfReadable(Path.of("/sys/kernel/security/apparmor/profiles")))
                .thenReturn(Optional.empty());
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R04_ANTIVIRUS_EDR_MAC)).result());

        // R06: missing APT freshness stamps -> WARNING (never silent PASS)
        when(mockExec.fileExists(Path.of("/usr/bin/apt-get"))).thenReturn(true);
        when(mockExec.executeCommand(
                eq(List.of("apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade")),
                any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("0 upgraded, 0 newly installed.", "OK"));
        when(mockExec.listDirectoryFiles(Path.of("/var/lib/apt/lists"))).thenReturn(List.of());
        when(mockExec.fileLastModified(any(Path.class))).thenReturn(Optional.empty());
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R06_OS_PATCH_HYGIENE)).result());

        // R08 & R14: VNC (5900 = 0x170C) bound strictly to 127.0.0.1 passes; 0.0.0.0:5900 fails
        String loopbackVnc = """
                  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 0100007F:170C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234
                """;
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp"))).thenReturn(Optional.of(loopbackVnc));
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp6"))).thenReturn(Optional.empty());
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R08_REMOTE_ACCESS_HARDENING)).result());
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R14_CLEARTEXT_PORTS)).result());
    }

    @Test
    void thirdPassHardeningCoversSudoersFirewalldAptSshSocketJournaldAndMappedLoopback() {
        // Inline comment stripping & APT pocket matching helpers
        assertEquals("alice ALL=(ALL) ALL ", AuditEvaluatorService.stripInlineHashComment("alice ALL=(ALL) ALL # NOPASSWD"));
        assertFalse(AuditEvaluatorService.isAptSecurityUpgradeLine("Inst libsecurity-foo [1.0] (1.1 Ubuntu:24.04/noble-updates [amd64])"));
        assertTrue(AuditEvaluatorService.isAptSecurityUpgradeLine("Inst openssl [3.0.13-1] (3.0.13-2 Ubuntu:24.04/noble-security [amd64])"));

        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // R07: Defaults !use_pty must NOT pass; unreadable drop-in must fail closed
        when(mockExec.fileExists(Path.of("/etc/sudoers"))).thenReturn(true);
        when(mockExec.readFileIfReadable(Path.of("/etc/sudoers"))).thenReturn(Optional.of("Defaults !use_pty\nalice ALL=(ALL) ALL # previously NOPASSWD\n"));
        when(mockExec.listDirectoryFiles(Path.of("/etc/sudoers.d"))).thenReturn(List.of());
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R07_UAC_SUDO_ENFORCEMENT)).result());

        Path dropIn = Path.of("/etc/sudoers.d/99-restricted");
        when(mockExec.listDirectoryFiles(Path.of("/etc/sudoers.d"))).thenReturn(List.of(dropIn));
        when(mockExec.readFileIfReadable(dropIn)).thenReturn(Optional.empty());
        assertInstanceOf(CheckResult.ExecutionError.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R07_UAC_SUDO_ENFORCEMENT)).result());

        // R03: firewalld running with unreadable default zone must NOT pass
        when(mockExec.executeCommand(eq(List.of("ufw", "status", "verbose")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("ufw", "missing"));
        when(mockExec.executeCommand(eq(List.of("firewall-cmd", "--state")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("running", "OK"));
        when(mockExec.executeCommand(eq(List.of("firewall-cmd", "--get-default-zone")), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(1, "", "Authorization failed", "error"));
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL)).result());

        // R12: explicit Storage=volatile overrides existing /var/log/journal
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "auditd")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("active", "OK"));
        when(mockExec.fileExists(Path.of("/var/log/journal"))).thenReturn(true);
        when(mockExec.readFileIfReadable(Path.of("/etc/systemd/journald.conf")))
                .thenReturn(Optional.of("[Journal]\nStorage=volatile\n"));
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R12_AUDIT_LOGGING_RETENTION)).result());

        // R08 & R14: dual-stack IPv4-mapped loopback ::ffff:127.0.0.1:5900 passes
        String mappedLoopbackVnc = """
                  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 0000000000000000FFFF00000100007F:170C 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2345
                """;
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp"))).thenReturn(Optional.empty());
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp6"))).thenReturn(Optional.of(mappedLoopbackVnc));
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "ssh", "sshd")), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(3, "inactive", "", "inactive"));
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "ssh.socket")), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(3, "inactive", "", "inactive"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R08_REMOTE_ACCESS_HARDENING)).result());
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R14_CLEARTEXT_PORTS)).result());

        // R08: socket-activated ssh.socket triggers SSH config check
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "ssh.socket")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("active", "OK"));
        when(mockExec.executeCommand(eq(List.of("sshd", "-T")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("permitrootlogin yes\npasswordauthentication yes\n", "OK"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R08_REMOTE_ACCESS_HARDENING)).result());
    }

    @Test
    void pass4HardeningCoversIp6tablesWuauservDisabledAndUnreadableSshInclude() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // Linux R03: IPv4 iptables DROP + unverified ip6tables -> WARNING (never silent PASS)
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(eq(List.of("ufw", "status", "verbose")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("ufw", "missing"));
        when(mockExec.executeCommand(eq(List.of("firewall-cmd", "--state")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("firewall-cmd", "missing"));
        when(mockExec.executeCommand(eq(List.of("nft", "list", "ruleset")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("nft", "missing"));
        when(mockExec.executeCommand(eq(List.of("iptables", "-S")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("-P INPUT DROP\n", "OK"));
        when(mockExec.executeCommand(eq(List.of("ip6tables", "-S")), any(Duration.class)))
                .thenReturn(CommandProbeResult.insufficientPrivileges("Permission denied", "Need root"));
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL)).result());

        // Linux R03: IPv6 disabled via sysctl allows IPv4 iptables DROP to PASS
        when(mockExec.readFileIfReadable(Path.of("/proc/sys/net/ipv6/conf/all/disable_ipv6")))
                .thenReturn(Optional.of("1\n"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R03_HOST_FIREWALL)).result());

        // Linux R08: unreadable sshd_config.d include triggers fail-closed WARNING
        Path sshInclude = Path.of("/etc/ssh/sshd_config.d/99-locked.conf");
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "ssh", "sshd")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("active", "OK"));
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "ssh.socket")), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(3, "inactive", "", "inactive"));
        when(mockExec.executeCommand(eq(List.of("sshd", "-T")), any(Duration.class)))
                .thenReturn(CommandProbeResult.insufficientPrivileges("Permission denied", "Need root"));
        when(mockExec.readFileIfReadable(Path.of("/etc/ssh/sshd_config")))
                .thenReturn(Optional.of("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication no\n"));
        when(mockExec.listDirectoryFiles(Path.of("/etc/ssh/sshd_config.d")))
                .thenReturn(List.of(sshInclude));
        when(mockExec.readFileIfReadable(sshInclude)).thenReturn(Optional.empty());
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R08_REMOTE_ACCESS_HARDENING)).result());

        // Windows R06: wuauserv StartupType Disabled -> FAIL even if a recent hotfix exists
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"UpdateServiceStatus\":\"Stopped\",\"UpdateServiceStartType\":\"Disabled\",\"LatestHotFix\":\"KB5046617\",\"LatestInstalledOn\":\""
                                + java.time.LocalDate.now() + "\"}",
                        "OK"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R06_OS_PATCH_HYGIENE)).result());
    }

    @Test
    void pass5HardeningCoversSudoersDotFilesBtrfsMountpointsNftIpv6UdpTftpAndLanDbPorts() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // 1. sudoers.d dot-files / ~ backups / README are ignored just like sudo(8)
        assertFalse(AuditEvaluatorService.isActiveSudoersDropIn(Path.of("/etc/sudoers.d/README")));
        assertFalse(AuditEvaluatorService.isActiveSudoersDropIn(Path.of("/etc/sudoers.d/legacy.disabled")));
        assertFalse(AuditEvaluatorService.isActiveSudoersDropIn(Path.of("/etc/sudoers.d/backup~")));
        assertTrue(AuditEvaluatorService.isActiveSudoersDropIn(Path.of("/etc/sudoers.d/10-hardening")));

        // 2. R02 Btrfs multi-subvolume LUKS2 (`mountpoints` array contains "/") -> PASS
        when(mockExec.executeCommand(
                eq(List.of("lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT,MOUNTPOINTS")),
                any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("""
                        {
                          "blockdevices": [{
                            "name": "nvme0n1p2",
                            "type": "part",
                            "fstype": "crypto_LUKS",
                            "mountpoint": null,
                            "children": [{
                              "name": "cryptroot",
                              "type": "crypt",
                              "fstype": "btrfs",
                              "mountpoint": "/home",
                              "mountpoints": ["/home", "/var", "/"]
                            }]
                          }]
                        }
                        """, "OK"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R02_DISK_ENCRYPTION)).result());

        // 3. R03 nftables IPv4-only `table ip` without IPv6 protection -> WARNING; catch-all `accept` inside policy drop -> rejected
        var v4Only = AuditEvaluatorService.analyzeNftInputPolicy("""
                table ip filter {
                  chain input {
                    type filter hook input priority 0; policy drop;
                  }
                }
                """);
        assertTrue(v4Only.ipv4Enforced());
        assertFalse(v4Only.ipv6Enforced());

        var catchAllAccept = AuditEvaluatorService.analyzeNftInputPolicy("""
                table inet filter {
                  chain input {
                    type filter hook input priority 0; policy drop;
                    accept
                  }
                }
                """);
        assertFalse(catchAllAccept.ipv4Enforced());

        // 4. R14 UDP TFTP (0045 = port 69) and LAN-bound Redis (192.168.1.50 = 3201A8C0, port 6379 = 18EB) -> FAIL
        String procTcpLanDb = """
                  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 3201A8C0:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234
                """;
        String procUdpTftp = """
                  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
                   0: 00000000:0045 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 5678 2 00000000 0
                """;
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp"))).thenReturn(Optional.of(procTcpLanDb));
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp6"))).thenReturn(Optional.empty());
        when(mockExec.readFileIfReadable(Path.of("/proc/net/udp"))).thenReturn(Optional.of(procUdpTftp));
        when(mockExec.readFileIfReadable(Path.of("/proc/net/udp6"))).thenReturn(Optional.empty());
        AuditRuleEvaluation r14 = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R14_CLEARTEXT_PORTS));
        assertInstanceOf(CheckResult.Failure.class, r14.result());
        assertTrue(r14.result().message().contains("192.168.1.50:6379"));
        assertTrue(r14.result().message().contains("udp/0.0.0.0:69"));
    }

    @Test
    void pass6HardeningCoversLogindIdleSecNftCounterAcceptIptablesAcceptOrderSshdSocketAndWindowsR09R11() {
        // 1. systemd duration parser & R05 logind.conf IdleActionSec check
        assertEquals(300L, AuditEvaluatorService.parseSystemdDurationSeconds("5min", 1800L));
        assertEquals(600L, AuditEvaluatorService.parseSystemdDurationSeconds("600s", 1800L));

        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(anyList(), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(1, "", "", "inactive"));
        when(mockExec.listDirectoryFiles(any(Path.class))).thenReturn(List.of());
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // IdleAction=lock alone uses systemd's 30min (1800s > 600s) default -> FAIL
        when(mockExec.readFileIfReadable(Path.of("/etc/systemd/logind.conf")))
                .thenReturn(Optional.of("[Login]\nIdleAction=lock\n"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT)).result());

        // IdleAction=lock + IdleActionSec=5min (300s <= 600s) -> PASS
        when(mockExec.readFileIfReadable(Path.of("/etc/systemd/logind.conf")))
                .thenReturn(Optional.of("[Login]\nIdleAction=lock\nIdleActionSec=5min\n"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT)).result());

        // 2. nft `counter packets 12 bytes 840 accept` inside policy drop is rejected; iptables `-A INPUT -j ACCEPT` before DROP is rejected
        var nftCounterAccept = AuditEvaluatorService.analyzeNftInputPolicy("""
                table inet filter {
                  chain input {
                    type filter hook input priority 0; policy drop;
                    counter packets 12 bytes 840 accept
                  }
                }
                """);
        assertFalse(nftCounterAccept.ipv4Enforced());
        assertFalse(AuditEvaluatorService.hasEnforcingIptablesInputPolicy("""
                -P INPUT ACCEPT
                -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
                -A INPUT -j ACCEPT
                -A INPUT -j DROP
                """));
        assertFalse(AuditEvaluatorService.hasEnforcingIptablesInputPolicy("""
                -P INPUT DROP
                -A INPUT -j ACCEPT
                """));

        // 3. Windows R09 disabled LanmanServer passes when LLMNR disabled; Windows R11 SecureBootAccessDenied maps to INSUFFICIENT_PRIVILEGES
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"EnableSMB1Protocol\":null,\"RequireSecuritySignature\":null,\"LanmanStartType\":\"Disabled\",\"LanmanStatus\":\"Stopped\",\"LlmnrEnableMulticast\":0}",
                        "OK"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R09_SMB_LEGACY_PROTOCOLS)).result());

        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"VbsStatus\":-1,\"ServicesRunning\":[],\"SecureBootUEFI\":null,\"SecureBootAccessDenied\":true}",
                        "OK"));
        AuditRuleEvaluation r11Denied = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R11_MEMORY_INTEGRITY_VBS));
        assertInstanceOf(CheckResult.ExecutionError.class, r11Denied.result());
        assertEquals(ProbeStatus.INSUFFICIENT_PRIVILEGES.name(), r11Denied.probeStatus());
    }

    @Test
    void pass7HardeningCoversWindowsR01R04R08AndLinuxSudoersUidIncludesAndUnreadableDir() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // 1. Windows R04: Defender UInt32.MaxValue (4294967295) or -1 must NOT wrap/pass as <= 7
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"Defender\":{\"AntivirusEnabled\":true,\"RealTimeProtectionEnabled\":true,\"AntivirusSignatureAge\":4294967295},\"SecurityCenter\":[]}",
                        "OK"));
        AuditRuleEvaluation r04MaxUint = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R04_ANTIVIRUS_EDR_MAC));
        assertInstanceOf(CheckResult.Warning.class, r04MaxUint.result());

        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"Defender\":{\"AntivirusEnabled\":true,\"RealTimeProtectionEnabled\":true,\"AntivirusSignatureAge\":-1},\"SecurityCenter\":[]}",
                        "OK"));
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R04_ANTIVIRUS_EDR_MAC)).result());

        // 2. Windows R01: Count == 0 fails closed as ExecutionError (cannot silently PASS on empty parse)
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"Source\":\"net_localgroup\",\"Count\":0,\"CurrentSessionElevated\":false,\"Members\":[]}",
                        "OK"));
        assertInstanceOf(CheckResult.ExecutionError.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R01_LOCAL_ADMIN_PRIVILEGES)).result());

        // 3. Windows R08: GPO override probe includes Terminal Services policy path and handles GPO-disabled RDP
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"fDenyTSConnections\":1,\"UserAuthenticationNLA\":1,\"PolicySource\":\"GPO\"}",
                        "OK"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R08_REMOTE_ACCESS_HARDENING)).result());

        // 4. Linux sudoers comment stripper preserves numeric UIDs/GIDs while stripping genuine comments
        assertEquals("#1000 ALL=(ALL) NOPASSWD: ALL ",
                AuditEvaluatorService.stripSudoersComment("#1000 ALL=(ALL) NOPASSWD: ALL # trailing"));
        assertEquals("%#1000 ALL=(#0) ALL",
                AuditEvaluatorService.stripSudoersComment("%#1000 ALL=(#0) ALL"));
        assertEquals("", AuditEvaluatorService.stripSudoersComment("# NOPASSWD: ALL"));

        // 5. Linux R07 detects #1000 NOPASSWD and #include targets
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.fileExists(Path.of("/etc/sudoers"))).thenReturn(true);
        when(mockExec.isDirectoryUnreadable(Path.of("/etc/sudoers.d"))).thenReturn(false);
        when(mockExec.listDirectoryFiles(Path.of("/etc/sudoers.d"))).thenReturn(List.of());
        when(mockExec.readFileIfReadable(Path.of("/etc/sudoers")))
                .thenReturn(Optional.of("Defaults use_pty\n#include /etc/sudoers.custom\n"));
        when(mockExec.readFileIfReadable(Path.of("/etc/sudoers.custom")))
                .thenReturn(Optional.of("#1000 ALL=(ALL) NOPASSWD: ALL\n"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R07_UAC_SUDO_ENFORCEMENT)).result());

        // 6. Linux R07 fails closed when /etc/sudoers is readable but /etc/sudoers.d is unreadable (0750)
        when(mockExec.readFileIfReadable(Path.of("/etc/sudoers")))
                .thenReturn(Optional.of("Defaults use_pty\nroot ALL=(ALL:ALL) ALL\n"));
        when(mockExec.isDirectoryUnreadable(Path.of("/etc/sudoers.d"))).thenReturn(true);
        AuditRuleEvaluation r07UnreadableDir = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R07_UAC_SUDO_ENFORCEMENT));
        assertInstanceOf(CheckResult.ExecutionError.class, r07UnreadableDir.result());
        assertEquals(ProbeStatus.INSUFFICIENT_PRIVILEGES.name(), r07UnreadableDir.probeStatus());

        // 7. Linux R07 evaluates #include inline (later Defaults use_pty overrides earlier #include !use_pty)
        //    and does not treat a missing optional #include file as INSUFFICIENT_PRIVILEGES
        when(mockExec.isDirectoryUnreadable(Path.of("/etc/sudoers.d"))).thenReturn(false);
        when(mockExec.readFileIfReadable(Path.of("/etc/sudoers")))
                .thenReturn(Optional.of("#include /etc/sudoers.missing\n#include /etc/sudoers.early\nDefaults use_pty\nroot ALL=(ALL:ALL) ALL\n"));
        when(mockExec.fileExists(Path.of("/etc/sudoers.missing"))).thenReturn(false);
        when(mockExec.readFileIfReadable(Path.of("/etc/sudoers.missing"))).thenReturn(Optional.empty());
        when(mockExec.readFileIfReadable(Path.of("/etc/sudoers.early")))
                .thenReturn(Optional.of("Defaults !use_pty\n"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R07_UAC_SUDO_ENFORCEMENT)).result());
    }

    @Test
    void pass8HardeningCoversUnreadableSshdIncludeDirKdeDefaultLockWindowsR06ClockSkewLinuxR09NullSmbdAndR15DisabledLabel() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // 1. Linux R08 fails closed when an Include directory (sshd_config.d) is unreadable
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(anyList(), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(1, "", "", "inactive"));
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "ssh", "sshd")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("inactive\nactive\n", "OK"));
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp")))
                .thenReturn(Optional.of("  sl  local_address rem_address   st\n"));
        when(mockExec.readFileIfReadable(Path.of("/proc/net/tcp6"))).thenReturn(Optional.empty());
        when(mockExec.readFileIfReadable(Path.of("/etc/ssh/sshd_config")))
                .thenReturn(Optional.of("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication no\n"));
        when(mockExec.isDirectoryUnreadable(Path.of("/etc/ssh/sshd_config.d"))).thenReturn(true);
        AuditRuleEvaluation r08UnreadableDir = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R08_REMOTE_ACCESS_HARDENING));
        assertInstanceOf(CheckResult.Warning.class, r08UnreadableDir.result());
        assertTrue(r08UnreadableDir.result().technicalEvidence().contains("Include expansion"));

        // 2. Linux R05 passes on default-enabled KDE Plasma (empty kreadconfig6 stdout + kscreenlockerrc present)
        when(mockExec.fileExists(Path.of("/etc/xdg/kscreenlockerrc"))).thenReturn(true);
        when(mockExec.executeCommand(List.of("kreadconfig6", "--file", "kscreenlockerrc", "--group", "Daemon", "--key", "Autolock"), Duration.ofSeconds(3)))
                .thenReturn(CommandProbeResult.pass("", "OK"));
        when(mockExec.executeCommand(List.of("kreadconfig6", "--file", "kscreenlockerrc", "--group", "Daemon", "--key", "Timeout"), Duration.ofSeconds(3)))
                .thenReturn(CommandProbeResult.pass("", "OK"));
        AuditRuleEvaluation r05KdeDefault = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT));
        assertInstanceOf(CheckResult.Success.class, r05KdeDefault.result());
        assertTrue(r05KdeDefault.result().technicalEvidence().contains("KDE default"));

        // 3. Linux R09 handles null smbd CommandProbeResult without NullPointerException
        when(mockExec.executeCommand(List.of("systemctl", "is-active", "smbd"), Duration.ofSeconds(3))).thenReturn(null);
        when(mockExec.readFileIfReadable(Path.of("/etc/samba/smb.conf"))).thenReturn(Optional.empty());
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R09_SMB_LEGACY_PROTOCOLS)).result());

        // 4. Windows R06 returns WARNING when LatestInstalledOn is in the future (negative days clock skew)
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        String futureDate = java.time.LocalDate.now().plusDays(10).toString();
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"UpdateServiceStatus\":\"Running\",\"UpdateServiceStartType\":\"Manual\",\"LatestHotFix\":\"KB999999\",\"LatestInstalledOn\":\"" + futureDate + "\"}",
                        "OK"));
        AuditRuleEvaluation r06Future = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R06_OS_PATCH_HYGIENE));
        assertInstanceOf(CheckResult.Warning.class, r06Future.result());

        // 5. R15 marks disabled high-risk extensions as [DISABLED] in evidence while passing
        when(mockBrowser.auditInstalledBrowsers()).thenReturn(new BrowserAuditSummary(
                1, 1, 0, 0,
                List.of(new BrowserExtensionFinding("Google Chrome", "Default", "extOff", "OffExt", "1.0",
                        false, false, List.of("<all_urls>"), "HIGH", "/tmp/manifest.json")),
                List.of()));
        AuditRuleEvaluation r15Disabled = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R15_BROWSER_EXTENSIONS));
        assertInstanceOf(CheckResult.Success.class, r15Disabled.result());
        assertTrue(r15Disabled.result().technicalEvidence().contains("[DISABLED]"));

        // 6. Elevated Linux R05 resolves sudo user's Path home directory for KDE kscreenlockerrc detection
        OsProbeExecutor sudoExec = Mockito.mock(OsProbeExecutor.class);
        AuditEvaluatorService sudoSvc = new AuditEvaluatorService(sudoExec, mockBrowser);
        when(sudoExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(sudoExec.isElevated()).thenReturn(true);
        when(sudoExec.resolveSudoUser()).thenReturn(Optional.of("analyst"));
        when(sudoExec.readFileIfReadable(Path.of("/etc/passwd")))
                .thenReturn(Optional.of("root:x:0:0:root:/root:/bin/bash\nanalyst:x:1001:1001::/home/analyst:/bin/bash\n"));
        when(sudoExec.fileExists(Path.of("/home/analyst/.config/kscreenlockerrc"))).thenReturn(true);
        when(sudoExec.executeCommand(anyList(), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(1, "", "", "inactive"));
        when(sudoExec.executeCommand(
                ma.ormvaa.cyberaudit.probe.LinuxUserContext.wrapForDesktopSession(
                        List.of("kreadconfig6", "--file", "kscreenlockerrc", "--group", "Daemon", "--key", "Autolock"),
                        new ma.ormvaa.cyberaudit.probe.LinuxUserContext.DesktopSession("analyst", "1001", Path.of("/home/analyst"))),
                Duration.ofSeconds(3)))
                .thenReturn(CommandProbeResult.pass("", "OK"));
        when(sudoExec.executeCommand(
                ma.ormvaa.cyberaudit.probe.LinuxUserContext.wrapForDesktopSession(
                        List.of("kreadconfig6", "--file", "kscreenlockerrc", "--group", "Daemon", "--key", "Timeout"),
                        new ma.ormvaa.cyberaudit.probe.LinuxUserContext.DesktopSession("analyst", "1001", Path.of("/home/analyst"))),
                Duration.ofSeconds(3)))
                .thenReturn(CommandProbeResult.pass("", "OK"));
        AuditRuleEvaluation r05SudoKde = sudoSvc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT));
        assertInstanceOf(CheckResult.Success.class, r05SudoKde.result());
    }

    @Test
    void pass9HardeningCoversWindowsR05StringTruthinessAndR13TimeoutPreservation() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        when(mockExec.isElevated()).thenReturn(false);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // 1. Windows R05 checks explicit '1' string equality (avoiding PowerShell `-not "0"` bug) with CLM fallback
        var psCaptor = org.mockito.ArgumentCaptor.forClass(String.class);
        when(mockExec.executePowerShell(psCaptor.capture(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"InactivityTimeoutSecs\":-1,\"ScreenSaveActive\":\"1\",\"ScreenSaverIsSecure\":\"1\",\"ScreenSaveTimeOut\":300}",
                        "OK"));
        AuditRuleEvaluation r05 = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT));
        assertInstanceOf(CheckResult.Success.class, r05.result());
        assertFalse(psCaptor.getValue().contains("-not $desk.ScreenSaveActive"));
        assertTrue(psCaptor.getValue().contains("ScreenSaveActive -eq '1'"));
        assertTrue(psCaptor.getValue().contains("Win32_UserProfile"));

        // 2. Windows R13 preserves TIMEOUT instead of overwriting it as INSUFFICIENT_PRIVILEGES when non-elevated
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.timeout(12000L, "Timed out"));
        AuditRuleEvaluation r13Timeout = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R13_PASSWORD_POLICY));
        assertInstanceOf(CheckResult.ExecutionError.class, r13Timeout.result());
        assertEquals("TIMEOUT", ((CheckResult.ExecutionError) r13Timeout.result()).errorCode());

        // Non-elevated generic secedit error still maps cleanly to INSUFFICIENT_PRIVILEGES
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(1, "", "secedit failed", "exited 1"));
        AuditRuleEvaluation r13Priv = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R13_PASSWORD_POLICY));
        assertInstanceOf(CheckResult.ExecutionError.class, r13Priv.result());
        assertEquals("INSUFFICIENT_PRIVILEGES", ((CheckResult.ExecutionError) r13Priv.result()).errorCode());
    }

    @Test
    void pass10HardeningCoversWindowsR14EmptyJsonAndSuseZypperNoRefresh() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // 1. Windows R14 handles empty PowerShell 5.1 JSON output cleanly without NPE
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("", "OK"));
        assertInstanceOf(CheckResult.Success.class,
                svc.evaluateRule(AuditRuleCatalog.get(RuleId.R14_CLEARTEXT_PORTS)).result());

        // 2. Linux R06 passes --no-refresh to zypper so non-root/offline SUSE endpoints work
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.fileExists(Path.of("/usr/bin/zypper"))).thenReturn(true);
        when(mockExec.executeCommand(
                eq(List.of("zypper", "--no-refresh", "--non-interactive", "list-patches", "--category", "security")),
                any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("No updates found.\n", "OK"));
        assertInstanceOf(CheckResult.Success.class,
                svc.evaluateRule(AuditRuleCatalog.get(RuleId.R06_OS_PATCH_HYGIENE)).result());
    }

    @Test
    void pass11HardeningCoversWindowsR06LocaleSafeDateFallbackAndStaleZypperCache() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // 1. Windows R06 uses CLM-safe explicit regex date parsing instead of culture-dependent [datetime]$_.InstalledOn
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        var psCaptor = org.mockito.ArgumentCaptor.forClass(String.class);
        when(mockExec.executePowerShell(psCaptor.capture(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"UpdateServiceStatus\":\"Running\",\"UpdateServiceStartType\":\"Manual\",\"LatestHotFix\":\"KB5050001\",\"LatestInstalledOn\":\""
                                + java.time.LocalDate.now() + "\"}",
                        "OK"));
        assertInstanceOf(CheckResult.Success.class,
                svc.evaluateRule(AuditRuleCatalog.get(RuleId.R06_OS_PATCH_HYGIENE)).result());
        assertFalse(psCaptor.getValue().contains("[datetime]$_.InstalledOn"));
        assertTrue(psCaptor.getValue().contains("Get-Date -Year ([int]$Matches[3]) -Month ([int]$Matches[1]) -Day ([int]$Matches[2])"));

        // 2. Linux R06 flags stale SUSE /var/cache/zypp/solv metadata (>30d) as WARNING under --no-refresh
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.fileExists(Path.of("/usr/bin/zypper"))).thenReturn(true);
        when(mockExec.executeCommand(
                eq(List.of("zypper", "--no-refresh", "--non-interactive", "list-patches", "--category", "security")),
                any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("No updates found.\n", "OK"));
        when(mockExec.fileLastModified(Path.of("/var/cache/zypp/solv")))
                .thenReturn(Optional.of(java.time.Instant.now().minus(Duration.ofDays(45))));
        assertInstanceOf(CheckResult.Warning.class,
                svc.evaluateRule(AuditRuleCatalog.get(RuleId.R06_OS_PATCH_HYGIENE)).result());
    }

    @Test
    void pass12HardeningCoversLocalizedWindowsClmPrivilegeClassificationForR02AndR12() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        when(mockExec.isElevated()).thenReturn(false);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // Non-elevated generic localized error maps to INSUFFICIENT_PRIVILEGES on R02 & R12
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(1, "", "Erreur WMI générique", "exited 1"));
        AuditRuleEvaluation r02Priv = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R02_DISK_ENCRYPTION));
        assertInstanceOf(CheckResult.ExecutionError.class, r02Priv.result());
        assertEquals("INSUFFICIENT_PRIVILEGES", ((CheckResult.ExecutionError) r02Priv.result()).errorCode());

        AuditRuleEvaluation r12Priv = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R12_AUDIT_LOGGING_RETENTION));
        assertInstanceOf(CheckResult.ExecutionError.class, r12Priv.result());
        assertEquals("INSUFFICIENT_PRIVILEGES", ((CheckResult.ExecutionError) r12Priv.result()).errorCode());

        // TIMEOUT is still preserved (never overwritten by INSUFFICIENT_PRIVILEGES)
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.timeout(12000L, "Timed out"));
        AuditRuleEvaluation r02Timeout = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R02_DISK_ENCRYPTION));
        assertInstanceOf(CheckResult.ExecutionError.class, r02Timeout.result());
        assertEquals("TIMEOUT", ((CheckResult.ExecutionError) r02Timeout.result()).errorCode());
    }

    @Test
    void pass13DeepReviewCoversSudoScopedPtyTimeoutSshMatchInlineSmbUsbguardFaillockAndVolumeType() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        // 1. Windows R02 ignores removable USB sticks (VolumeType=2) while flagging fixed data volumes (VolumeType=1)
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.WINDOWS);
        when(mockExec.executePowerShell(anyString(), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "{\"SystemDrive\":\"C:\",\"Volumes\":["
                                + "{\"DriveLetter\":\"C:\",\"ProtectionStatus\":1,\"ConversionStatus\":1,\"VolumeType\":0},"
                                + "{\"DriveLetter\":\"E:\",\"ProtectionStatus\":0,\"ConversionStatus\":0,\"VolumeType\":2}]}",
                        "OK"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R02_DISK_ENCRYPTION)).result());

        // 2. Linux R07 flags negative timestamp_timeout (-1) as FAIL and scoped `Defaults:bob !use_pty` as WARNING
        //    even when followed by `Defaults:alice use_pty`
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.fileExists(Path.of("/etc/sudoers"))).thenReturn(true);
        when(mockExec.isDirectoryUnreadable(Path.of("/etc/sudoers.d"))).thenReturn(false);
        Path drop1 = Path.of("/etc/sudoers.d/10-bob");
        Path drop2 = Path.of("/etc/sudoers.d/20-alice");
        when(mockExec.listDirectoryFiles(Path.of("/etc/sudoers.d"))).thenReturn(List.of(drop1, drop2));
        when(mockExec.readFileIfReadable(Path.of("/etc/sudoers")))
                .thenReturn(Optional.of("Defaults use_pty\n"));
        when(mockExec.readFileIfReadable(drop1)).thenReturn(Optional.of("Defaults:bob !use_pty\n"));
        when(mockExec.readFileIfReadable(drop2)).thenReturn(Optional.of("Defaults:alice use_pty\n"));
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R07_UAC_SUDO_ENFORCEMENT)).result());

        when(mockExec.listDirectoryFiles(Path.of("/etc/sudoers.d"))).thenReturn(List.of());
        when(mockExec.readFileIfReadable(Path.of("/etc/sudoers")))
                .thenReturn(Optional.of("Defaults use_pty, timestamp_timeout=-1\n"));
        assertInstanceOf(CheckResult.Failure.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R07_UAC_SUDO_ENFORCEMENT)).result());

        // 3. Linux R08 detects permissive `Match` block re-enabling PasswordAuthentication yes
        assertTrue(AuditEvaluatorService.hasPermissiveSshdMatchBlock(
                "PermitRootLogin no\nPasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n"));
        assertFalse(AuditEvaluatorService.hasPermissiveSshdMatchBlock(
                "PermitRootLogin no\nPasswordAuthentication no\nMatch User sftp\n  PasswordAuthentication no\n"));

        // 4. Linux R09 catches inline-commented SMBv1 (`server min protocol = NT1 # legacy`) without leaking entire smb.conf
        assertTrue(AuditEvaluatorService.hasLegacySmbProtocol("[global]\nserver min protocol = NT1 # legacy override\n"));

        // 5. Linux R10 passes when USBGuard daemon is active
        when(mockExec.listDirectoryFiles(Path.of("/etc/modprobe.d"))).thenReturn(List.of());
        when(mockExec.listDirectoryFiles(Path.of("/etc/udev/rules.d"))).thenReturn(List.of());
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "usbguard")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("active\n", "OK"));
        assertInstanceOf(CheckResult.Success.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R10_REMOVABLE_MEDIA_CONTROL)).result());

        // 6. Linux R13 rejects faillock.conf with `deny = 0` (disabled lockout)
        when(mockExec.readFileIfReadable(Path.of("/etc/pam.d/common-password")))
                .thenReturn(Optional.of("password requisite pam_pwquality.so minlen=14\n"));
        when(mockExec.readFileIfReadable(Path.of("/etc/pam.d/common-auth")))
                .thenReturn(Optional.of("auth required pam_faillock.so\n"));
        when(mockExec.readFileIfReadable(Path.of("/etc/security/faillock.conf")))
                .thenReturn(Optional.of("deny = 0\n"));
        assertInstanceOf(CheckResult.Warning.class, svc.evaluateRule(AuditRuleCatalog.get(RuleId.R13_PASSWORD_POLICY)).result());
    }

    @Test
    void extractUint32ReadsGsettingsTypedIdleDelayRatherThanTypeWidth() {
        assertEquals(300, AuditEvaluatorService.extractUint32("uint32 300"));
        assertEquals(32, AuditEvaluatorService.extractUint32("uint32 32"));
        assertEquals(900, AuditEvaluatorService.extractUint32("uint32 900"));
        assertEquals(0, AuditEvaluatorService.extractUint32("uint32 0"));
        assertEquals(300, AuditEvaluatorService.extractUint32("300"));
        assertEquals(-1, AuditEvaluatorService.extractUint32(""));
        assertEquals(-1, AuditEvaluatorService.extractUint32(null));
    }

    @Test
    void linuxR05UsesIdleDelaySecondsFromUint32AndFailsWhenTimeoutExceeds600() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.isElevated()).thenReturn(false);
        when(mockExec.executeCommand(
                eq(List.of("gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled")),
                any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("true", "OK"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);

        when(mockExec.executeCommand(
                eq(List.of("gsettings", "get", "org.gnome.desktop.session", "idle-delay")),
                any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("uint32 300", "OK"));
        AuditRuleEvaluation passEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT));
        assertInstanceOf(CheckResult.Success.class, passEval.result());
        assertTrue(passEval.result().message().contains("300s"), passEval.result().message());

        when(mockExec.executeCommand(
                eq(List.of("gsettings", "get", "org.gnome.desktop.session", "idle-delay")),
                any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("uint32 900", "OK"));
        AuditRuleEvaluation failEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT));
        assertInstanceOf(CheckResult.Failure.class, failEval.result());
        assertTrue(failEval.result().message().contains("900s"), failEval.result().message());
    }

    @Test
    void linuxR06UsesAptListWhenAvailableAndScoresPartialDistUpgradeTimeout() {
        assertTrue(AuditEvaluatorService.isAptListUpgradableLine(
                "openssl/stable-security 3.0.14-1 amd64 [upgradable from: 3.0.13-1]"));
        assertTrue(AuditEvaluatorService.isAptListSecurityUpgradeLine(
                "openssl/stable-security 3.0.14-1 amd64 [upgradable from: 3.0.13-1]"));
        assertFalse(AuditEvaluatorService.isAptListSecurityUpgradeLine(
                "bash/stable 5.2 amd64 [upgradable from: 5.1]"));

        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.fileExists(Path.of("/usr/bin/apt-get"))).thenReturn(true);
        when(mockExec.executeCommand(eq(List.of("apt", "list", "--upgradable")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(
                        "Listing...\nopenssl/stable-security 3.0.14-1 amd64 [upgradable from: 3.0.13-1]\n",
                        "OK"));
        when(mockExec.fileLastModified(Path.of("/var/lib/apt/periodic/update-success-stamp")))
                .thenReturn(Optional.of(java.time.Instant.now()));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation securityEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R06_OS_PATCH_HYGIENE));
        assertInstanceOf(CheckResult.Failure.class, securityEval.result());
        assertTrue(securityEval.result().message().contains("security"), securityEval.result().message());

        when(mockExec.executeCommand(eq(List.of("apt", "list", "--upgradable")), any(Duration.class)))
                .thenReturn(CommandProbeResult.toolMissing("apt", "missing"));
        when(mockExec.executeCommand(
                eq(List.of("apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade")),
                any(Duration.class)))
                .thenReturn(CommandProbeResult.timeout(
                        60_000L,
                        "Inst openssl [3.0.13-1] (3.0.14-1 Ubuntu:24.04/noble-security [amd64])\n",
                        "",
                        "Command timed out after 60000 ms: apt-get"));
        when(mockExec.readFileIfReadable(Path.of("/etc/os-release")))
                .thenReturn(Optional.of("ID=ubuntu\n"));
        AuditRuleEvaluation timeoutEval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R06_OS_PATCH_HYGIENE));
        assertInstanceOf(CheckResult.Failure.class, timeoutEval.result());
        assertTrue(timeoutEval.result().technicalEvidence().contains("truncated"),
                timeoutEval.result().technicalEvidence());
    }

    @Test
    void linuxDesktopClassificationAndXfceR05IgnoresLeftoverGnomeKeys() {
        assertEquals(AuditEvaluatorService.LinuxDesktop.XFCE,
                AuditEvaluatorService.classifyLinuxDesktop("XFCE", "lightdm-xsession"));
        assertEquals(AuditEvaluatorService.LinuxDesktop.GNOME,
                AuditEvaluatorService.classifyLinuxDesktop("ubuntu:GNOME", "gnome"));
        assertEquals(AuditEvaluatorService.LinuxDesktop.MATE,
                AuditEvaluatorService.classifyLinuxDesktop("MATE", "mate"));

        String previous = System.getProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY);
        System.setProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY, "XFCE");
        try {
            OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
            BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
            when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
            when(mockExec.isElevated()).thenReturn(false);
            when(mockExec.executeCommand(anyList(), any(Duration.class)))
                    .thenReturn(CommandProbeResult.error(1, "", "", "missing"));
            when(mockExec.executeCommand(
                    eq(List.of("gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled")),
                    any(Duration.class)))
                    .thenReturn(CommandProbeResult.pass("true", "OK"));
            when(mockExec.executeCommand(
                    eq(List.of("gsettings", "get", "org.gnome.desktop.session", "idle-delay")),
                    any(Duration.class)))
                    .thenReturn(CommandProbeResult.pass("uint32 300", "OK"));
            when(mockExec.executeCommand(
                    eq(List.of("xfconf-query", "-c", "xfce4-screensaver", "-p", "/lock/enabled")),
                    any(Duration.class)))
                    .thenReturn(CommandProbeResult.pass("true", "OK"));
            when(mockExec.executeCommand(
                    eq(List.of("xfconf-query", "-c", "xfce4-screensaver", "-p", "/saver/idle-activation/enabled")),
                    any(Duration.class)))
                    .thenReturn(CommandProbeResult.pass("true", "OK"));
            when(mockExec.executeCommand(
                    eq(List.of("xfconf-query", "-c", "xfce4-screensaver", "-p", "/saver/idle-activation/delay")),
                    any(Duration.class)))
                    .thenReturn(CommandProbeResult.pass("5", "OK"));
            when(mockExec.executeCommand(
                    eq(List.of("xfce4-screensaver-command", "-q")),
                    any(Duration.class)))
                    .thenReturn(CommandProbeResult.pass("The screensaver is inactive\n", "OK"));
            when(mockExec.listDirectoryFiles(any(Path.class))).thenReturn(List.of());

            AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
            AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT));
            assertInstanceOf(CheckResult.Success.class, eval.result());
            assertTrue(eval.result().message().contains("XFCE"), eval.result().message());
            assertFalse(eval.result().technicalEvidence().contains("GNOME lock-enabled"));
        } finally {
            if (previous == null) {
                System.clearProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY);
            } else {
                System.setProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY, previous);
            }
        }
    }

    @Test
    void linuxR05XfceUsesCompiledScreensaverDefaultsWhenXfconfKeysAreUnset() {
        String previous = System.getProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY);
        System.setProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY, "XFCE");
        try {
            OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
            BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
            when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
            when(mockExec.isElevated()).thenReturn(false);
            when(mockExec.executeCommand(anyList(), any(Duration.class)))
                    .thenReturn(CommandProbeResult.error(1, "", "Property does not exist", "missing"));
            when(mockExec.executeCommand(
                    eq(List.of("xfconf-query", "-c", "xfce4-screensaver", "-l")),
                    any(Duration.class)))
                    .thenReturn(CommandProbeResult.pass("/lock/embedded-keyboard/enabled\n", "OK"));
            when(mockExec.executeCommand(
                    eq(List.of("xfce4-screensaver-command", "-q")),
                    any(Duration.class)))
                    .thenReturn(CommandProbeResult.pass("The screensaver is inactive\n", "OK"));
            when(mockExec.listDirectoryFiles(any(Path.class))).thenReturn(List.of());

            AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
            AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT));
            assertInstanceOf(CheckResult.Success.class, eval.result());
            assertTrue(eval.result().message().contains("300s"), eval.result().message());
            assertTrue(eval.result().technicalEvidence().contains("default"), eval.result().technicalEvidence());
        } finally {
            if (previous == null) {
                System.clearProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY);
            } else {
                System.setProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY, previous);
            }
        }
    }

    @Test
    void linuxR05XfceFailsWhenScreensaverDaemonIsNotRunning() {
        String previous = System.getProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY);
        System.setProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY, "XFCE");
        try {
            OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
            BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
            when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
            when(mockExec.isElevated()).thenReturn(false);
            when(mockExec.executeCommand(anyList(), any(Duration.class)))
                    .thenReturn(CommandProbeResult.error(1, "", "Property does not exist", "missing"));
            when(mockExec.executeCommand(
                    eq(List.of("xfconf-query", "-c", "xfce4-screensaver", "-l")),
                    any(Duration.class)))
                    .thenReturn(CommandProbeResult.pass("/lock/embedded-keyboard/enabled\n", "OK"));
            when(mockExec.executeCommand(
                    eq(List.of("xfce4-screensaver-command", "-q")),
                    any(Duration.class)))
                    .thenReturn(CommandProbeResult.error(1, "", "screensaver daemon is not running",
                            "xfce4-screensaver-command exited with code 1"));
            when(mockExec.listDirectoryFiles(any(Path.class))).thenReturn(List.of());

            AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
            AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R05_SCREEN_LOCK_TIMEOUT));
            assertInstanceOf(CheckResult.Failure.class, eval.result());
            assertTrue(eval.result().message().contains("daemon"), eval.result().message());
        } finally {
            if (previous == null) {
                System.clearProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY);
            } else {
                System.setProperty(AuditEvaluatorService.LINUX_DESKTOP_PROPERTY, previous);
            }
        }
    }

    @Test
    void linuxR04DetectsWazuhAgentAlongsideMacEnforcement() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        when(mockExec.executeCommand(anyList(), any(Duration.class)))
                .thenReturn(CommandProbeResult.error(1, "", "", "inactive"));
        when(mockExec.executeCommand(eq(List.of("systemctl", "is-active", "wazuh-agent")), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass("active", "OK"));
        when(mockExec.readFileIfReadable(Path.of("/sys/module/apparmor/parameters/enabled")))
                .thenReturn(Optional.of("Y\n"));
        when(mockExec.readFileIfReadable(Path.of("/sys/kernel/security/apparmor/profiles")))
                .thenReturn(Optional.of("docker-default (enforce)\n"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R04_ANTIVIRUS_EDR_MAC));
        assertInstanceOf(CheckResult.Success.class, eval.result());
        assertTrue(eval.result().message().contains("wazuh-agent"), eval.result().message());
    }

    @Test
    void linuxR04UsesBatchedSystemctlIsActiveOutput() {
        OsProbeExecutor mockExec = Mockito.mock(OsProbeExecutor.class);
        BrowserExtensionAuditService mockBrowser = Mockito.mock(BrowserExtensionAuditService.class);
        when(mockExec.currentPlatform()).thenReturn(OsPlatform.LINUX);
        String[] lines = new String[AuditEvaluatorService.LINUX_AV_EDR_SERVICES.size()];
        java.util.Arrays.fill(lines, "inactive");
        int wazuh = AuditEvaluatorService.LINUX_AV_EDR_SERVICES.indexOf("wazuh-agent");
        lines[wazuh] = "active";
        when(mockExec.executeCommand(eq(AuditEvaluatorService.linuxAvEdrProbeCommand()), any(Duration.class)))
                .thenReturn(CommandProbeResult.pass(String.join("\n", lines), "OK"));
        when(mockExec.readFileIfReadable(Path.of("/sys/module/apparmor/parameters/enabled")))
                .thenReturn(Optional.of("Y\n"));
        when(mockExec.readFileIfReadable(Path.of("/sys/kernel/security/apparmor/profiles")))
                .thenReturn(Optional.of("docker-default (enforce)\n"));

        AuditEvaluatorService svc = new AuditEvaluatorService(mockExec, mockBrowser);
        AuditRuleEvaluation eval = svc.evaluateRule(AuditRuleCatalog.get(RuleId.R04_ANTIVIRUS_EDR_MAC));
        assertInstanceOf(CheckResult.Success.class, eval.result());
        assertTrue(eval.result().message().contains("wazuh-agent"), eval.result().message());
    }
}




