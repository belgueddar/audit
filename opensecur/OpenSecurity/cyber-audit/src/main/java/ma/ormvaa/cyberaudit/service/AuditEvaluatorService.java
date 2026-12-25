package ma.ormvaa.cyberaudit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.BrowserAuditSummary;
import ma.ormvaa.cyberaudit.model.BrowserExtensionFinding;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.RuleId;
import ma.ormvaa.cyberaudit.probe.CommandProbeResult;
import ma.ormvaa.cyberaudit.probe.DefaultOsProbeExecutor;
import ma.ormvaa.cyberaudit.probe.LinuxUserContext;
import ma.ormvaa.cyberaudit.probe.OsProbeExecutor;
import ma.ormvaa.cyberaudit.probe.ProbeStatus;

import java.nio.file.FileSystems;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Fail-closed cross-platform rule evaluator for the 15 CIS v8 / DGSSI rules.
 * Never yields {@link CheckResult.Success} on timeouts, missing tools, insufficient privileges, or errors.
 */
public class AuditEvaluatorService {

    private static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(12);
    // apt-get/dnf/zypper simulations regularly exceed the 12–15s probe budget on real hosts.
    static final Duration PATCH_PROBE_TIMEOUT = Duration.ofSeconds(60);
    private static final int MAX_EVIDENCE_CHARS = 24_576;
    // Port 135 (Windows MSRPC Endpoint Mapper) is mandatory OS infrastructure on Windows; exclude it there.
    private static final Set<Integer> LINUX_CLEARTEXT_PORTS = Set.of(21, 23, 69, 135, 139, 161, 512, 513, 514);
    private static final Set<Integer> WINDOWS_CLEARTEXT_PORTS = Set.of(21, 23, 69, 161, 512, 513, 514);
    private static final Set<Integer> EXPOSED_DB_PORTS = Set.of(1433, 3306, 5432, 6379, 9200, 27017);
    static final String LINUX_DESKTOP_PROPERTY = "opencyber.linux.desktop";
    static List<String> linuxAvEdrProbeCommand() {
        List<String> command = new ArrayList<>();
        command.add("systemctl");
        command.add("is-active");
        command.addAll(LINUX_AV_EDR_SERVICES);
        return List.copyOf(command);
    }

    static final List<String> LINUX_AV_EDR_SERVICES = List.of(
            "clamav-daemon", "clamd@scan", "falcon-sensor", "sentinelone", "mdatp",
            "wazuh-agent", "ossec", "osqueryd", "elastic-agent",
            "sav-protect", "sav-rms", "sophos-spl", "ds_agent", "ds_monitor",
            "bdsec", "bdsec_daemon", "cbsensor", "cbagentd", "cbdaemon",
            "cylancesvc", "xagt", "mfetpd", "mfecanary", "esets", "eea",
            "klnagent", "kesl", "traps_pmd", "cortex-xdr", "qualys-cloud-agent");

    private final OsProbeExecutor executor;
    private final BrowserExtensionAuditService browserAuditService;
    private final ObjectMapper mapper = JsonSupport.compactMapper();

    public AuditEvaluatorService() {
        this(new DefaultOsProbeExecutor());
    }

    private AuditEvaluatorService(OsProbeExecutor executor) {
        this(executor, new BrowserExtensionAuditService(executor));
    }

    public AuditEvaluatorService(OsProbeExecutor executor, BrowserExtensionAuditService browserAuditService) {
        this.executor = executor;
        this.browserAuditService = browserAuditService;
    }

    public AuditRuleEvaluation evaluateRule(AuditRuleDefinition def) {
        long start = System.nanoTime();
        ProbeOutcome outcome;
        try {
            OsPlatform platform = executor.currentPlatform();
            outcome = switch (def.id()) {
                case R01_LOCAL_ADMIN_PRIVILEGES -> evaluateR01(platform);
                case R02_DISK_ENCRYPTION -> evaluateR02(platform);
                case R03_HOST_FIREWALL -> evaluateR03(platform);
                case R04_ANTIVIRUS_EDR_MAC -> evaluateR04(platform);
                case R05_SCREEN_LOCK_TIMEOUT -> evaluateR05(platform);
                case R06_OS_PATCH_HYGIENE -> evaluateR06(platform);
                case R07_UAC_SUDO_ENFORCEMENT -> evaluateR07(platform);
                case R08_REMOTE_ACCESS_HARDENING -> evaluateR08(platform);
                case R09_SMB_LEGACY_PROTOCOLS -> evaluateR09(platform);
                case R10_REMOVABLE_MEDIA_CONTROL -> evaluateR10(platform);
                case R11_MEMORY_INTEGRITY_VBS -> evaluateR11(platform);
                case R12_AUDIT_LOGGING_RETENTION -> evaluateR12(platform);
                case R13_PASSWORD_POLICY -> evaluateR13(platform);
                case R14_CLEARTEXT_PORTS -> evaluateR14(platform);
                case R15_BROWSER_EXTENSIONS -> evaluateR15();
            };
        } catch (Exception e) {
            outcome = new ProbeOutcome(
                    ProbeStatus.ERROR,
                    new CheckResult.ExecutionError(
                            "EVALUATION_EXCEPTION",
                            "Rule evaluation aborted safely (fail-closed): " + e.getMessage(),
                            e.getClass().getName() + ": " + e.getMessage(),
                            "Review diagnostic logs and re-run with appropriate permissions."));
        }
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        return new AuditRuleEvaluation(def, boundCheckResultEvidence(outcome.result()), elapsedMs, false, outcome.probeStatus().name());
    }

    private static CheckResult boundCheckResultEvidence(CheckResult result) {
        if (result == null || result.technicalEvidence() == null
                || result.technicalEvidence().length() <= MAX_EVIDENCE_CHARS) {
            return result;
        }
        String clipped = result.technicalEvidence().substring(0, MAX_EVIDENCE_CHARS)
                + "\n...[truncated at " + MAX_EVIDENCE_CHARS + " chars]";
        return switch (result) {
            case CheckResult.Success s -> new CheckResult.Success(s.message(), clipped);
            case CheckResult.Warning w -> new CheckResult.Warning(w.message(), clipped, w.remediationHint());
            case CheckResult.Failure f -> new CheckResult.Failure(f.message(), clipped, f.remediation());
            case CheckResult.ExecutionError e -> new CheckResult.ExecutionError(
                    e.errorCode(), e.message(), clipped, e.remediation());
        };
    }

    private record ProbeOutcome(ProbeStatus probeStatus, CheckResult result) {
    }

    // ==================== R01: Local Admin Privileges ====================

    private ProbeOutcome evaluateR01(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $admins = @()
                    $source = 'Get-LocalGroupMember'
                    $grpName = $null
                    try {
                        $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object Name,ObjectClass,PrincipalSource)
                    } catch {
                        $source = 'Win32_GroupUser'
                        try {
                            $grp = Get-CimInstance -ClassName Win32_Group -Filter "SID='S-1-5-32-544' AND LocalAccount=True" -ErrorAction Stop
                            if ($grp) {
                                $grpName = $grp.Name
                                $admins = @(Get-CimAssociatedInstance -InputObject $grp -Association Win32_GroupUser -ErrorAction Stop |
                                    Select-Object @{N='Name';E={$_.Caption}}, @{N='ObjectClass';E={$_.CreationClassName}}, @{N='PrincipalSource';E={$_.Domain}})
                            } else {
                                throw 'Local Administrators group SID S-1-5-32-544 not found'
                            }
                        } catch {
                            $source = 'net_localgroup'
                            if (-not $grpName -and $ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {
                                try {
                                    $grpName = ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\\')[-1]
                                } catch { }
                            }
                            if (-not $grpName) { $grpName = 'Administrators' }
                            $raw = @(& "$env:SystemRoot\\System32\\net.exe" localgroup $grpName 2>&1)
                            if ($LASTEXITCODE -ne 0) {
                                Write-Error "Failed to enumerate local group '$grpName' (exit $LASTEXITCODE): $($raw -join ' ')"
                                exit 1
                            }
                            $capture = $false
                            $members = @()
                            foreach ($line in $raw) {
                                if ($line -match '^-{4,}') { $capture = $true; continue }
                                if ($capture -and -not [string]::IsNullOrWhiteSpace($line)) { $members += $line.Trim() }
                            }
                            if ($members.Count -gt 1) { $members = @($members[0..($members.Count - 2)]) } else { $members = @() }
                            foreach ($m in $members) {
                                $admins += [PSCustomObject]@{ Name = $m; ObjectClass = 'Account'; PrincipalSource = 'NetLocalgroup' }
                            }
                        }
                    }
                    $who = & "$env:SystemRoot\\System32\\whoami.exe" /groups /fo csv 2>$null | Out-String
                    $isAdmin = ($who -match 'S-1-16-12288') -or ($who -match 'S-1-16-16384')
                    [PSCustomObject]@{ Source = $source; Count = $admins.Count; Members = $admins; CurrentSessionElevated = $isAdmin } | ConvertTo-Json -Depth 3
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res,
                        "Querying local Administrators group (SID S-1-5-32-544) failed.",
                        "Run `Get-LocalGroupMember -SID 'S-1-5-32-544'` in an elevated PowerShell.");
            }
            try {
                JsonNode node = mapper.readTree(res.stdout());
                int count = node.path("Count").asInt(-1);
                boolean sessionElevated = node.path("CurrentSessionElevated").asBoolean(false);
                if (count <= 0) {
                    return new ProbeOutcome(ProbeStatus.ERROR, new CheckResult.ExecutionError("PARSE_ERROR",
                            "Unable to enumerate local Administrators members (reported count=" + count + ").",
                            res.stdout(),
                            "Verify PowerShell LocalAccounts module or localized Administrators group query."));
                }
                List<String> bannedMembers = new ArrayList<>();
                JsonNode members = node.path("Members");
                if (members.isArray()) {
                    for (JsonNode member : members) {
                        String mName = member.path("Name").asText("");
                        String lower = mName.toLowerCase(Locale.ROOT);
                        if (lower.endsWith("\\guest") || lower.equals("guest")
                                || lower.equals("everyone") || lower.contains("anonymous")) {
                            bannedMembers.add(mName);
                        }
                    }
                }
                if (!bannedMembers.isEmpty()) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "Unauthorized principal(s) in local Administrators group: " + String.join(", ", bannedMembers),
                            res.stdout().trim(),
                            "Remove unauthorized accounts from SID S-1-5-32-544 immediately (CIS 5.4)."));
                }
                if (count >= 1 && count <= 2) {
                    String elevationNote = sessionElevated
                            ? " (audit process running elevated as required for privileged rules)."
                            : " (standard user session).";
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "Local Administrators group minimized (" + count + " members)" + elevationNote,
                            res.stdout().trim()));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Excessive local Administrators detected (" + count + " members).",
                        res.stdout().trim(),
                        "Remove non-essential accounts from SID S-1-5-32-544 (CIS 5.4)."));
            } catch (Exception e) {
                return parseErrorOutcome("R01 Windows JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            Optional<String> passwd = executor.readFileIfReadable(Path.of("/etc/passwd"));
            Optional<String> group = executor.readFileIfReadable(Path.of("/etc/group"));
            if (passwd.isEmpty() || group.isEmpty()) {
                return new ProbeOutcome(ProbeStatus.INSUFFICIENT_PRIVILEGES, new CheckResult.ExecutionError(
                        "INSUFFICIENT_PRIVILEGES",
                        "Cannot read /etc/passwd or /etc/group.",
                        "Files unreadable in current context.",
                        "Verify file permissions on /etc/passwd and /etc/group."));
            }
            SudoersScan sudoScan = scanSudoers();
            Set<String> targetAdminGroups = new LinkedHashSet<>(List.of("sudo", "wheel", "admin"));
            targetAdminGroups.addAll(sudoScan.sudoGroups());

            List<String> extraUid0 = new ArrayList<>();
            Set<String> sudoMembers = new LinkedHashSet<>();
            Set<String> adminGids = new HashSet<>();
            List<String> groupSources = new ArrayList<>();
            groupSources.add(group.get());
            CommandProbeResult getentGroups = executor.executeCommand(
                     buildGetentGroupArgs(targetAdminGroups), Duration.ofSeconds(4));
            if (getentGroups != null && getentGroups.isSuccessExit() && !getentGroups.stdout().isBlank()) {
                groupSources.add(getentGroups.stdout());
            }
            for (String grpSource : groupSources) {
                for (String line : grpSource.split("\\R")) {
                    String[] parts = line.split(":");
                    if (parts.length >= 3 && targetAdminGroups.contains(parts[0].trim())) {
                        if (!parts[2].isBlank()) {
                            adminGids.add(parts[2].trim());
                        }
                        if (parts.length >= 4) {
                            for (String m : parts[3].split(",")) {
                                if (!m.isBlank()) {
                                    sudoMembers.add(m.trim());
                                }
                            }
                        }
                    }
                }
            }
            for (String line : passwd.get().split("\\R")) {
                String[] parts = line.split(":");
                if (parts.length >= 4) {
                    String uname = parts[0].trim();
                    String uid = parts[2].trim();
                    String gid = parts[3].trim();
                    if ("0".equals(uid) && !"root".equals(uname)) {
                        extraUid0.add(uname);
                    }
                    if (!"root".equals(uname) && adminGids.contains(gid)) {
                        sudoMembers.add(uname);
                    }
                }
            }
            sudoMembers.addAll(sudoScan.directUsers());
            List<String> nopasswdHits = sudoScan.nopasswd();
            boolean unreadableSudoers = !sudoScan.unreadableFiles().isEmpty();

            String evidence = "Extra UID 0 accounts: " + extraUid0
                    + "\nsudo/wheel/admin members: " + sudoMembers
                    + "\nNOPASSWD directives: " + nopasswdHits
                    + (unreadableSudoers ? "\nUnreadable sudoers path(s): " + sudoScan.unreadableFiles() : "");

            if (!extraUid0.isEmpty() || !nopasswdHits.isEmpty()) {
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Critical privilege exposure: extra UID 0 (" + extraUid0.size() + ") or NOPASSWD rules (" + nopasswdHits.size() + ").",
                        evidence,
                        "Remove non-root UID 0 accounts and eliminate NOPASSWD entries in /etc/sudoers."));
            }
            if (unreadableSudoers) {
                return new ProbeOutcome(ProbeStatus.INSUFFICIENT_PRIVILEGES, new CheckResult.ExecutionError(
                        "INSUFFICIENT_PRIVILEGES",
                        "Cannot inspect /etc/sudoers or drop-in file(s) without elevated privileges (fail-closed).",
                        evidence,
                        "Re-run audit with sudo to verify /etc/sudoers and /etc/sudoers.d/*."));
            }
            if (sudoMembers.size() > 2) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "Multiple accounts hold sudo/wheel membership (" + sudoMembers.size() + ").",
                        evidence,
                        "Review sudo/wheel membership and remove unused administrative users."));
            }
            return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                    "Least privilege verified: no extra UID 0, no NOPASSWD, sudoers count=" + sudoMembers.size() + ".",
                    evidence));
        }
        return unsupportedPlatformOutcome();
    }

    // ==================== R02: Disk Encryption ====================

    private ProbeOutcome evaluateR02(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    try {
                        $vols = @(Get-CimInstance -Namespace Root\\CIMV2\\Security\\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -ErrorAction Stop |
                            Select-Object DriveLetter, ProtectionStatus, ConversionStatus, EncryptionMethod, VolumeType)
                        [PSCustomObject]@{ SystemDrive = $env:SystemDrive; Volumes = $vols } | ConvertTo-Json -Depth 3
                    } catch {
                        if ($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match 'AccessDenied|Unauthorized' -or $_.Exception.Message -match 'Access is denied|0x80041003|WBEM_E_ACCESS_DENIED|Accès refusé') {
                            Write-Error "Access is denied: $($_.Exception.Message)"
                            exit 5
                        }
                        Write-Error $_.Exception.Message
                        exit 1
                    }
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                if (res.status() == ProbeStatus.INSUFFICIENT_PRIVILEGES
                        || (res.status() == ProbeStatus.ERROR && !executor.isElevated())) {
                    CommandProbeResult privProbe = new CommandProbeResult(
                            ProbeStatus.INSUFFICIENT_PRIVILEGES,
                            res.exitCode() == 0 ? 5 : res.exitCode(),
                            res.stdout(),
                            res.stderr(),
                            res.durationMs(),
                            "Insufficient privileges for Win32_EncryptableVolume (elevate to Administrator)");
                    return failClosedFromProbe(privProbe,
                            "BitLocker WMI/CIM query requires Administrator privileges.",
                            "Run ORMVAA Cyber Audit as Administrator to inspect Win32_EncryptableVolume.");
                }
                return failClosedFromProbe(res,
                        "BitLocker WMI/CIM query failed or BitLocker feature is unavailable.",
                        "Run ORMVAA Cyber Audit as Administrator to inspect Win32_EncryptableVolume.");
            }
            try {
                JsonNode root = mapper.readTree(res.stdout());
                String sysDrive = root.path("SystemDrive").asText("C:");
                JsonNode vols = root.path("Volumes");
                if (!vols.isArray() || vols.isEmpty()) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "No BitLocker encryptable volumes reported.",
                            res.stdout().trim(),
                            "Enable BitLocker Drive Encryption on OS volume " + sysDrive + "."));
                }
                boolean systemDriveFound = false;
                int sysProtection = 0;
                int sysConversion = 0;
                List<String> unencryptedDataDrives = new ArrayList<>();
                for (JsonNode v : vols) {
                    String dl = v.path("DriveLetter").asText("").trim();
                    int protection = v.path("ProtectionStatus").asInt(0);
                    int conversion = v.path("ConversionStatus").asInt(0);
                    // Win32_EncryptableVolume VolumeType: 0=OS, 1=Fixed Data, 2=Portable/Removable (BitLocker To Go)
                    int volumeType = v.path("VolumeType").asInt(1);
                    if (sysDrive.equalsIgnoreCase(dl)) {
                        systemDriveFound = true;
                        sysProtection = protection;
                        sysConversion = conversion;
                    } else if (!dl.isEmpty() && volumeType != 2 && protection != 1) {
                        unencryptedDataDrives.add(dl);
                    }
                }
                if (!systemDriveFound) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "System drive " + sysDrive + " missing from BitLocker inventory.",
                            res.stdout().trim(),
                            "Enable BitLocker on OS drive " + sysDrive + "."));
                }
                if (sysProtection == 1) {
                    if (!unencryptedDataDrives.isEmpty()) {
                        return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                                "BitLocker active on system volume " + sysDrive + ", but additional volume(s) lack protection: "
                                        + String.join(", ", unencryptedDataDrives),
                                res.stdout().trim(),
                                "Enable BitLocker on fixed data volumes (" + String.join(", ", unencryptedDataDrives) + ")."));
                    }
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "BitLocker ProtectionStatus=1 (Active) on system volume " + sysDrive + ".",
                            res.stdout().trim()));
                }
                if (sysConversion == 2) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "BitLocker encryption is in progress on " + sysDrive + ".",
                            res.stdout().trim(),
                            "Wait for BitLocker encryption completion and verify key backup."));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "System volume " + sysDrive + " is NOT protected by BitLocker (ProtectionStatus=" + sysProtection + ").",
                        res.stdout().trim(),
                        "Enable BitLocker on " + sysDrive + " and escrow recovery key to AD/MDM."));
            } catch (Exception e) {
                return parseErrorOutcome("R02 BitLocker CIM JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            CommandProbeResult lsblk = executor.executeCommand(
                    List.of("lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT,MOUNTPOINTS"), DEFAULT_TIMEOUT);
            if (lsblk.status() == ProbeStatus.ERROR) {
                // Fallback for older util-linux (< 2.37) without MOUNTPOINTS column
                lsblk = executor.executeCommand(
                        List.of("lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"), DEFAULT_TIMEOUT);
            }
            if (!lsblk.isSuccessExit()) {
                return failClosedFromProbe(lsblk,
                        "Unable to query block device encryption via lsblk.",
                        "Ensure util-linux (lsblk) is installed and inspect /etc/crypttab.");
            }
            try {
                JsonNode root = mapper.readTree(lsblk.stdout());
                List<String> encryptedMounts = new ArrayList<>();
                boolean rootEncrypted = inspectLsblkTree(root.path("blockdevices"), false, encryptedMounts);
                Optional<String> crypttab = executor.readFileIfReadable(Path.of("/etc/crypttab"));
                String evidence = "lsblk JSON:\n" + lsblk.stdout().trim()
                        + (crypttab.map(s -> "\n/etc/crypttab:\n" + s.trim()).orElse(""));

                if (rootEncrypted) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "LUKS/dm-crypt full disk encryption verified on root filesystem.",
                            evidence));
                }
                if (!encryptedMounts.isEmpty()) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Encrypted volumes found (" + String.join(", ", encryptedMounts) + "), but root (/) is unencrypted.",
                            evidence,
                            "Provision full-disk LUKS2 encryption covering root (/) and swap."));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "No active LUKS/dm-crypt encrypted partitions detected.",
                        evidence,
                        "Enable LUKS2 disk encryption (CIS 3.6 / DGSSI-DNSSI-DAT-02)."));
            } catch (Exception e) {
                return parseErrorOutcome("R02 lsblk JSON", lsblk.stdout(), e);
            }
        }
        return unsupportedPlatformOutcome();
    }

    private boolean inspectLsblkTree(JsonNode devices, boolean underCrypt, List<String> encryptedMounts) {
        if (!devices.isArray()) {
            return false;
        }
        boolean rootEnc = false;
        for (JsonNode dev : devices) {
            String type = dev.path("type").asText("");
            String fstype = dev.path("fstype").asText("");
            boolean isCrypt = underCrypt || "crypt".equalsIgnoreCase(type) || "crypto_LUKS".equalsIgnoreCase(fstype);
            if (isCrypt) {
                Set<String> mounts = new LinkedHashSet<>();
                String singleMount = dev.path("mountpoint").asText("");
                if (!singleMount.isBlank()) {
                    mounts.add(singleMount);
                }
                JsonNode multiMounts = dev.path("mountpoints");
                if (multiMounts.isArray()) {
                    for (JsonNode mNode : multiMounts) {
                        if (mNode != null && mNode.isTextual() && !mNode.asText("").isBlank()) {
                            mounts.add(mNode.asText().trim());
                        }
                    }
                }
                for (String mount : mounts) {
                    if (!encryptedMounts.contains(mount)) {
                        encryptedMounts.add(mount);
                    }
                    if ("/".equals(mount)) {
                        rootEnc = true;
                    }
                }
            }
            if (dev.has("children")) {
                if (inspectLsblkTree(dev.path("children"), isCrypt, encryptedMounts)) {
                    rootEnc = true;
                }
            }
        }
        return rootEnc;
    }

    // ==================== R03: Host Firewall ====================

    private ProbeOutcome evaluateR03(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell(
                    "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction | ConvertTo-Json",
                    DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res,
                        "Failed to query Windows Defender Firewall profiles.",
                        "Run `Get-NetFirewallProfile` and enable Domain, Private, and Public profiles.");
            }
            try {
                JsonNode profiles = mapper.readTree(res.stdout());
                List<String> disabled = new ArrayList<>();
                List<String> openInbound = new ArrayList<>();
                int total = 0;
                List<JsonNode> profileNodes = new ArrayList<>();
                if (profiles.isArray()) {
                    profiles.forEach(profileNodes::add);
                } else if (profiles.isObject()) {
                    profileNodes.add(profiles);
                }
                for (JsonNode p : profileNodes) {
                    total++;
                    String name = p.path("Name").asText("Unknown");
                    if (!isTruthyEnabled(p.path("Enabled"))) {
                        disabled.add(name);
                    } else if (isInboundActionAllow(p.path("DefaultInboundAction"))) {
                        openInbound.add(name);
                    }
                }
                if (total == 0) {
                    return new ProbeOutcome(ProbeStatus.ERROR, new CheckResult.ExecutionError(
                            "EMPTY_FIREWALL_PROFILES", "No firewall profiles returned.", res.stdout(),
                            "Verify Windows Defender Firewall service (mpssvc) is running."));
                }
                if (disabled.isEmpty() && openInbound.isEmpty()) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "All " + total + " Windows Firewall profiles (Domain/Private/Public) are enabled and block unsolicited inbound traffic by default.",
                            res.stdout().trim()));
                }
                if (disabled.isEmpty()) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "Windows Firewall profile(s) enabled but DefaultInboundAction=Allow: " + String.join(", ", openInbound),
                            res.stdout().trim(),
                            "Run `Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultInboundAction Block`."));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Disabled Windows Firewall profile(s): " + String.join(", ", disabled),
                        res.stdout().trim(),
                        "Run `Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True`."));
            } catch (Exception e) {
                return parseErrorOutcome("R03 Firewall JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            StringBuilder evidence = new StringBuilder();
            boolean sawInsufficientPrivs = false;

            // 1. Check UFW (verbose required to verify Default: deny/reject incoming)
            CommandProbeResult ufw = executor.executeCommand(List.of("ufw", "status", "verbose"), DEFAULT_TIMEOUT);
            evidence.append("[ufw status verbose] ").append(ufw.status()).append(": ").append(ufw.stdout().trim()).append("\n");
            if (ufw.status() == ProbeStatus.PASS) {
                String lower = ufw.stdout().toLowerCase(Locale.ROOT);
                if (lower.contains("status: active")) {
                    if (lower.contains("default: deny (incoming)") || lower.contains("default: reject (incoming)")) {
                        return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                                "Host firewall active via UFW with default-deny/reject incoming policy.", evidence.toString().trim()));
                    }
                    if (lower.contains("default: allow (incoming)")) {
                        return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                                "UFW is active, but default incoming policy is ALLOW.",
                                evidence.toString().trim(),
                                "Run `sudo ufw default deny incoming && sudo ufw reload`."));
                    }
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "UFW reports active, but default incoming policy could not be verified as deny/reject.",
                            evidence.toString().trim(),
                            "Run `sudo ufw status verbose` and ensure `Default: deny (incoming)`."));
                }
            } else if (ufw.status() == ProbeStatus.INSUFFICIENT_PRIVILEGES) {
                sawInsufficientPrivs = true;
            }

            // 2. Check firewalld (reject 'trusted' allow-all default zone)
            CommandProbeResult fwCmd = executor.executeCommand(List.of("firewall-cmd", "--state"), DEFAULT_TIMEOUT);
            evidence.append("[firewall-cmd --state] ").append(fwCmd.status()).append(": ").append(fwCmd.stdout().trim()).append("\n");
            if (fwCmd.status() == ProbeStatus.PASS && fwCmd.stdout().toLowerCase(Locale.ROOT).contains("running")) {
                CommandProbeResult zoneRes = executor.executeCommand(List.of("firewall-cmd", "--get-default-zone"), DEFAULT_TIMEOUT);
                String defaultZone = (zoneRes != null && zoneRes.status() == ProbeStatus.PASS)
                        ? zoneRes.stdout().trim().toLowerCase(Locale.ROOT) : "";
                evidence.append("[firewall-cmd --get-default-zone] ").append(defaultZone).append("\n");
                if ("trusted".equals(defaultZone)) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "firewalld is running, but default zone is 'trusted' (permits all inbound traffic).",
                            evidence.toString().trim(),
                            "Set default zone to 'public' or 'drop': `sudo firewall-cmd --set-default-zone=public`."));
                }
                if ("fedoraworkstation".equals(defaultZone)) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "firewalld is running, but default zone 'FedoraWorkstation' permits all inbound ports 1025-65535.",
                            evidence.toString().trim(),
                            "Harden default zone to 'public' or 'drop': `sudo firewall-cmd --set-default-zone=public`."));
                }
                if (defaultZone.isBlank()) {
                    ProbeStatus zoneStatus = (zoneRes != null && zoneRes.status() == ProbeStatus.INSUFFICIENT_PRIVILEGES)
                            ? ProbeStatus.INSUFFICIENT_PRIVILEGES : ProbeStatus.WARNING;
                    if (zoneStatus == ProbeStatus.INSUFFICIENT_PRIVILEGES) {
                        return new ProbeOutcome(ProbeStatus.INSUFFICIENT_PRIVILEGES, new CheckResult.ExecutionError(
                                "INSUFFICIENT_PRIVILEGES",
                                "firewalld reports running, but default zone could not be verified without elevated privileges.",
                                evidence.toString().trim(),
                                "Re-run with sudo and verify `firewall-cmd --get-default-zone` is not 'trusted'."));
                    }
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "firewalld reports running, but default zone could not be determined.",
                            evidence.toString().trim(),
                            "Run `sudo firewall-cmd --get-default-zone` and ensure it is not 'trusted'."));
                }
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "Host firewall active via firewalld (zone=" + defaultZone + ").",
                        evidence.toString().trim()));
            } else if (fwCmd.status() == ProbeStatus.INSUFFICIENT_PRIVILEGES) {
                sawInsufficientPrivs = true;
            }

            // 3. Check nftables (verify dual-stack inet or ip+ip6 coverage unless IPv6 disabled)
            CommandProbeResult nft = executor.executeCommand(List.of("nft", "list", "ruleset"), DEFAULT_TIMEOUT);
            evidence.append("[nft list ruleset] ").append(nft.status()).append("\n");
            if (nft.status() == ProbeStatus.PASS) {
                NftPolicyCoverage nftCov = analyzeNftInputPolicy(nft.stdout());
                if (nftCov.ipv4Enforced()) {
                    boolean ipv6Disabled = executor.readFileIfReadable(Path.of("/proc/sys/net/ipv6/conf/all/disable_ipv6"))
                            .map(s -> "1".equals(s.trim()))
                            .orElse(false);
                    if (nftCov.ipv6Enforced() || ipv6Disabled) {
                        return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                                "Host firewall active via nftables (enforcing input drop/reject policy).", evidence.toString().trim()));
                    }
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "nftables enforces IPv4 (`table ip`) input drop/reject, but IPv6 (`inet` or `ip6`) input is unprotected.",
                            evidence.toString().trim(),
                            "Migrate nftables filter table to `table inet filter` so both IPv4 and IPv6 inbound traffic are filtered."));
                }
            } else if (nft.status() == ProbeStatus.INSUFFICIENT_PRIVILEGES) {
                sawInsufficientPrivs = true;
            }

            // 4. Check iptables (+ ip6tables / sysctl disable_ipv6 check if IPv6 enabled)
            CommandProbeResult ipt = executor.executeCommand(List.of("iptables", "-S"), DEFAULT_TIMEOUT);
            evidence.append("[iptables -S] ").append(ipt.status()).append("\n");
            if (ipt.status() == ProbeStatus.PASS && hasEnforcingIptablesInputPolicy(ipt.stdout())) {
                boolean ipv6Disabled = executor.readFileIfReadable(Path.of("/proc/sys/net/ipv6/conf/all/disable_ipv6"))
                        .map(s -> "1".equals(s.trim()))
                        .orElse(false);
                if (!ipv6Disabled) {
                    CommandProbeResult ip6t = executor.executeCommand(List.of("ip6tables", "-S"), DEFAULT_TIMEOUT);
                    if (ip6t != null) {
                        evidence.append("[ip6tables -S] ").append(ip6t.status()).append("\n");
                        if (ip6t.status() == ProbeStatus.PASS && !hasEnforcingIptablesInputPolicy(ip6t.stdout())) {
                            evidence.append("[ip6tables -S] INPUT not enforcing DROP/REJECT\n");
                            return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                                    "IPv4 iptables enforces INPUT DROP/REJECT, but IPv6 ip6tables INPUT is default-open.",
                                    evidence.toString().trim(),
                                    "Configure matching IPv6 rules (`sudo ip6tables -P INPUT DROP`) or migrate to nftables inet table."));
                        }
                        if (ip6t.status() == ProbeStatus.INSUFFICIENT_PRIVILEGES
                                || ip6t.status() == ProbeStatus.TOOL_MISSING
                                || ip6t.status() == ProbeStatus.ERROR
                                || ip6t.status() == ProbeStatus.TIMEOUT) {
                            return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                                    "IPv4 iptables enforces INPUT DROP/REJECT, but IPv6 ip6tables rules could not be verified (" + ip6t.status() + ").",
                                    evidence.toString().trim(),
                                    "Run as root and verify IPv6 firewall policy (`sudo ip6tables -S`) or disable IPv6 if unused."));
                        }
                    }
                } else {
                    evidence.append("[ipv6] disabled via /proc/sys/net/ipv6/conf/all/disable_ipv6=1\n");
                }
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "Host firewall active via iptables (enforcing INPUT DROP/REJECT).", evidence.toString().trim()));
            } else if (ipt.status() == ProbeStatus.INSUFFICIENT_PRIVILEGES) {
                sawInsufficientPrivs = true;
            }

            // 5. Fallback systemd service active check (requires root verification; ufw.conf must have ENABLED=yes)
            CommandProbeResult sysctl = executor.executeCommand(
                    List.of("systemctl", "is-active", "ufw", "firewalld", "nftables"), DEFAULT_TIMEOUT);
            evidence.append("[systemctl is-active] ").append(sysctl.stdout().trim());
            List<String> svcStates = sysctl.stdout().lines().map(String::trim).toList();
            boolean ufwSvcActive = !svcStates.isEmpty() && "active".equalsIgnoreCase(svcStates.get(0));
            boolean firewalldSvcActive = svcStates.size() > 1 && "active".equalsIgnoreCase(svcStates.get(1));
            boolean nftSvcActive = svcStates.size() > 2 && "active".equalsIgnoreCase(svcStates.get(2));
            if (ufwSvcActive) {
                Optional<String> ufwConf = executor.readFileIfReadable(Path.of("/etc/ufw/ufw.conf"));
                boolean ufwConfEnabled = ufwConf
                        .flatMap(c -> lastSystemdValue(c, "ENABLED"))
                        .map("yes"::equalsIgnoreCase)
                        .orElse(false);
                if (!ufwConfEnabled) {
                    ufwSvcActive = false;
                    evidence.append(" (ufw.conf ENABLED!=yes)");
                }
            }
            if ((ufwSvcActive || firewalldSvcActive || nftSvcActive) && sawInsufficientPrivs) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "Firewall service is active, but rule verification requires root privileges.",
                        evidence.toString().trim(),
                        "Re-run as root (sudo) to verify firewall rulesets directly."));
            }

            if (sawInsufficientPrivs) {
                return new ProbeOutcome(ProbeStatus.INSUFFICIENT_PRIVILEGES, new CheckResult.ExecutionError(
                        "INSUFFICIENT_PRIVILEGES",
                        "Root privileges required to inspect Linux firewall rules (ufw/nft/iptables).",
                        evidence.toString().trim(),
                        "Run AuditCraft with sudo to inspect active firewall rules."));
            }

            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "No active Linux host firewall (ufw, firewalld, nftables, or iptables) detected.",
                    evidence.toString().trim(),
                    "Enable and configure ufw (`sudo ufw default deny incoming && sudo ufw enable`) or firewalld/nftables."));
        }
        return unsupportedPlatformOutcome();
    }

    // ==================== R04: Antivirus / EDR / MAC ====================

    private ProbeOutcome evaluateR04(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,AntivirusSignatureAge
                    $sc = @(Get-CimInstance -Namespace root\\SecurityCenter2 -ClassName AntivirusProduct -ErrorAction SilentlyContinue | Select-Object displayName,productState)
                    [PSCustomObject]@{ Defender = $mp; SecurityCenter = $sc } | ConvertTo-Json -Depth 3
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res,
                        "Unable to query Windows Defender / SecurityCenter2 AV status.",
                        "Verify Windows Defender or EDR agent status.");
            }
            try {
                JsonNode root = mapper.readTree(res.stdout());
                JsonNode def = root.path("Defender");
                boolean rtEnabled = def.path("RealTimeProtectionEnabled").asBoolean(false);
                boolean avEnabled = def.path("AntivirusEnabled").asBoolean(false);
                long sigAge = def.path("AntivirusSignatureAge").asLong(-1L);
                JsonNode sc = root.path("SecurityCenter");
                if (sc.isObject()) {
                    // ConvertTo-Json unwraps single-element arrays in some PowerShell versions.
                    sc = mapper.createArrayNode().add(sc);
                }

                if (rtEnabled && avEnabled && sigAge >= 0L && sigAge <= 7L) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "Microsoft Defender Real-Time Protection enabled (signature age: " + sigAge + "d).",
                            res.stdout().trim()));
                }
                if (rtEnabled && avEnabled) {
                    String ageDetail = (sigAge < 0L || sigAge >= 4_294_967_295L)
                            ? "uninitialized/unknown"
                            : sigAge + " days old";
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Defender active but signatures are stale or uninitialized (" + ageDetail + ").",
                            res.stdout().trim(),
                            "Run `Update-MpSignature` to refresh AV definitions."));
                }
                // Third-party AV/EDR: decode SecurityCenter2 productState bitmask.
                int activeProducts = 0;
                int activeStaleProducts = 0;
                if (sc.isArray()) {
                    for (JsonNode product : sc) {
                        long state = product.path("productState").asLong(-1L);
                        if (state < 0) {
                            continue;
                        }
                        if (isSecurityCenterProductActive(state)) {
                            if (isSecurityCenterProductUpToDate(state)) {
                                activeProducts++;
                            } else {
                                activeStaleProducts++;
                            }
                        }
                    }
                }
                if (activeProducts > 0) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "Registered Antivirus/EDR product is active with up-to-date signatures (SecurityCenter2 productState).",
                            res.stdout().trim()));
                }
                if (activeStaleProducts > 0) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Registered Antivirus/EDR product is active but reports out-of-date signatures.",
                            res.stdout().trim(),
                            "Update the antivirus/EDR definitions."));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Real-Time Antivirus/EDR protection is disabled or missing.",
                        res.stdout().trim(),
                        "Enable Microsoft Defender Real-Time Protection or enterprise EDR."));
            } catch (Exception e) {
                return parseErrorOutcome("R04 Windows AV JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            List<String> activeServices = probeActiveLinuxAvEdrServices();
            boolean avRunning = !activeServices.isEmpty();
            boolean macEnforced = false;
            boolean macUnverified = false;
            String macDetail = "None";
            Optional<String> aaParam = executor.readFileIfReadable(Path.of("/sys/module/apparmor/parameters/enabled"));
            if (aaParam.isPresent() && aaParam.get().trim().equalsIgnoreCase("Y")) {
                Optional<String> profiles = executor.readFileIfReadable(Path.of("/sys/kernel/security/apparmor/profiles"));
                if (profiles.isPresent()) {
                    long enforcedCount = profiles.get().lines().filter(l -> l.contains("(enforce)")).count();
                    if (enforcedCount > 0) {
                        macEnforced = true;
                        macDetail = "AppArmor enforcing (" + enforcedCount + " profiles)";
                    } else {
                        macDetail = "AppArmor loaded but 0 profiles in enforce mode";
                    }
                } else {
                    // Non-root cannot read securityfs profiles; do not falsely assume enforced profiles exist
                    macUnverified = true;
                    macDetail = "AppArmor module enabled (run as root to verify enforced profiles)";
                }
            } else {
                Optional<String> seParam = executor.readFileIfReadable(Path.of("/sys/fs/selinux/enforce"));
                if (seParam.isPresent() && seParam.get().trim().equals("1")) {
                    macEnforced = true;
                    macDetail = "SELinux Enforcing";
                } else {
                    CommandProbeResult getenforce = executor.executeCommand(List.of("getenforce"), Duration.ofSeconds(3));
                    if (getenforce.exitCode() == 0 && "Enforcing".equalsIgnoreCase(getenforce.stdout().trim())) {
                        macEnforced = true;
                        macDetail = "SELinux Enforcing";
                    }
                }
            }

            String evidence = "Active AV/EDR daemons: " + activeServices + "\nMAC Enforcement: " + macDetail;
            if (avRunning && macEnforced) {
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "Active AV/EDR (" + String.join(", ", activeServices) + ") and MAC (" + macDetail + ") verified.",
                        evidence));
            }
            if (avRunning && macUnverified) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "AV/EDR daemon active (" + String.join(", ", activeServices)
                                + "), but AppArmor profile enforcement could not be verified without root.",
                        evidence,
                        "Re-run with sudo to verify AppArmor profiles are in enforce mode."));
            }
            if (macEnforced || macUnverified) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "Mandatory Access Control status: " + macDetail + "; no enterprise AV/EDR daemon detected.",
                        evidence,
                        "Deploy enterprise Linux EDR (MDE/CrowdStrike/SentinelOne) or clamav-daemon and run with sudo to confirm enforcement."));
            }
            if (avRunning) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "AV/EDR daemon active (" + String.join(", ", activeServices) + "), but AppArmor/SELinux is not enforcing.",
                        evidence,
                        "Enable AppArmor or SELinux in enforcing mode."));
            }
            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "Neither AV/EDR daemon nor AppArmor/SELinux enforcement detected.",
                    evidence,
                    "Install/enable ClamAV or EDR agent and enforce AppArmor/SELinux (CIS 10.1)."));
        }
        return unsupportedPlatformOutcome();
    }

    private List<String> probeActiveLinuxAvEdrServices() {
        List<String> activeServices = new ArrayList<>();
        CommandProbeResult batch = executor.executeCommand(linuxAvEdrProbeCommand(), Duration.ofSeconds(8));
        if (batch != null && batch.stdout() != null && !batch.stdout().isBlank()) {
            String[] lines = batch.stdout().split("\\R");
            int n = Math.min(lines.length, LINUX_AV_EDR_SERVICES.size());
            for (int i = 0; i < n; i++) {
                if ("active".equalsIgnoreCase(lines[i].trim())) {
                    activeServices.add(LINUX_AV_EDR_SERVICES.get(i));
                }
            }
            if (lines.length >= LINUX_AV_EDR_SERVICES.size() || !activeServices.isEmpty()) {
                return activeServices;
            }
        }
        for (String svc : LINUX_AV_EDR_SERVICES) {
            CommandProbeResult r = executor.executeCommand(List.of("systemctl", "is-active", svc), Duration.ofSeconds(4));
            if (r != null && r.exitCode() == 0 && "active".equalsIgnoreCase(r.stdout().trim())) {
                activeServices.add(svc);
            }
        }
        return activeServices;
    }

    // ==================== R05: Screen Lock Timeout ====================

    private ProbeOutcome evaluateR05(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $pol = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name InactivityTimeoutSecs -ErrorAction SilentlyContinue
                    $desk = Get-ItemProperty 'HKCU:\\Control Panel\\Desktop' -ErrorAction SilentlyContinue
                    $hasActiveDeskLock = ($null -ne $desk) -and ([string]$desk.ScreenSaveActive -eq '1') -and ([string]$desk.ScreenSaverIsSecure -eq '1')
                    if (-not $hasActiveDeskLock) {
                        $targetSid = $null
                        if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {
                            try {
                                $interactiveUser = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName
                                if ($interactiveUser) {
                                    $targetSid = ([System.Security.Principal.NTAccount]$interactiveUser).Translate([System.Security.Principal.SecurityIdentifier]).Value
                                }
                            } catch { }
                        }
                        if (-not $targetSid) {
                            try {
                                $curProf = $env:USERPROFILE
                                $loaded = @(Get-CimInstance -ClassName Win32_UserProfile -Filter "Special=False AND Loaded=True" -ErrorAction SilentlyContinue | Where-Object { $_.LocalPath -and (-not $curProf -or $_.LocalPath -ine $curProf) })
                                if ($loaded.Count -ge 1) { $targetSid = $loaded[0].SID }
                            } catch { }
                        }
                        if ($targetSid) {
                            $userDesk = Get-ItemProperty "Registry::HKEY_USERS\\$targetSid\\Control Panel\\Desktop" -ErrorAction SilentlyContinue
                            if ($userDesk) { $desk = $userDesk }
                        }
                    }
                    $timeoutVal = -1
                    if ($desk -and $desk.ScreenSaveTimeOut -match '^\\d+$') { $timeoutVal = [int]$desk.ScreenSaveTimeOut }
                    [PSCustomObject]@{
                        InactivityTimeoutSecs = if ($pol -and $null -ne $pol.InactivityTimeoutSecs) { [int]$pol.InactivityTimeoutSecs } else { -1 }
                        ScreenSaveActive = if ($desk -and $null -ne $desk.ScreenSaveActive) { [string]$desk.ScreenSaveActive } else { '0' }
                        ScreenSaverIsSecure = if ($desk -and $null -ne $desk.ScreenSaverIsSecure) { [string]$desk.ScreenSaverIsSecure } else { '0' }
                        ScreenSaveTimeOut = $timeoutVal
                    } | ConvertTo-Json
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res, "Failed to query Windows screen lock policies.",
                        "Set Machine inactivity limit <= 600s via GPO.");
            }
            try {
                JsonNode n = mapper.readTree(res.stdout());
                int policyTimeout = n.path("InactivityTimeoutSecs").asInt(-1);
                boolean ssActive = "1".equals(n.path("ScreenSaveActive").asText("0"));
                boolean ssSecure = "1".equals(n.path("ScreenSaverIsSecure").asText("0"));
                int ssTimeout = n.path("ScreenSaveTimeOut").asInt(-1);

                if (policyTimeout > 0 && policyTimeout <= 600) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "Machine inactivity lock enforced at " + policyTimeout + "s (<= 600s).",
                            res.stdout().trim()));
                }
                if (ssActive && ssSecure && ssTimeout > 0 && ssTimeout <= 600) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "Secure screen saver lock configured at " + ssTimeout + "s.",
                            res.stdout().trim()));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Screen lock timeout missing or exceeds 600s (policy=" + policyTimeout + "s, saver=" + ssTimeout + "s).",
                        res.stdout().trim(),
                        "Configure InactivityTimeoutSecs <= 600 in HKLM\\...\\Policies\\System."));
            } catch (Exception e) {
                return parseErrorOutcome("R05 Screen Lock JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            LinuxDesktop desktop = detectActiveLinuxDesktop();
            if (desktop == LinuxDesktop.GNOME || desktop == LinuxDesktop.UNKNOWN) {
                ProbeOutcome gnome = evaluateGnomeLikeScreenLock(
                        "GNOME",
                        "org.gnome.desktop.screensaver",
                        "org.gnome.desktop.session",
                        false);
                if (gnome != null) {
                    return gnome;
                }
            }
            if (desktop == LinuxDesktop.CINNAMON) {
                ProbeOutcome cinnamon = evaluateGnomeLikeScreenLock(
                        "Cinnamon",
                        "org.cinnamon.desktop.screensaver",
                        "org.cinnamon.desktop.session",
                        false);
                if (cinnamon != null) {
                    return cinnamon;
                }
            }
            if (desktop == LinuxDesktop.MATE) {
                ProbeOutcome mate = evaluateGnomeLikeScreenLock(
                        "MATE",
                        "org.mate.screensaver",
                        "org.mate.session",
                        true);
                if (mate != null) {
                    return mate;
                }
            }
            if (desktop == LinuxDesktop.XFCE) {
                ProbeOutcome xfce = evaluateXfceScreenLock();
                if (xfce != null) {
                    return xfce;
                }
            }
            if (desktop == LinuxDesktop.KDE || desktop == LinuxDesktop.UNKNOWN) {
                ProbeOutcome kde = evaluateKdeScreenLock();
                if (kde != null) {
                    return kde;
                }
            }

            // Fallback: check logind.conf IdleAction=lock AND IdleActionSec <= 600s (systemd default is 30min = 1800s)
            String logind = readSystemdConfWithDropIns("/etc/systemd/logind.conf", "/etc/systemd/logind.conf.d");
            if (lastSystemdValue(logind, "IdleAction").map("lock"::equalsIgnoreCase).orElse(false)) {
                long idleActionSecs = lastSystemdValue(logind, "IdleActionSec")
                        .map(v -> parseSystemdDurationSeconds(v, 1800L))
                        .orElse(1800L);
                if (idleActionSecs > 0 && idleActionSecs <= 600L) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "systemd-logind IdleAction=lock configured with IdleActionSec=" + idleActionSecs + "s (<= 600s).",
                            "Found IdleAction=lock, IdleActionSec=" + idleActionSecs + "s in /etc/systemd/logind.conf"));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "systemd-logind IdleAction=lock is enabled, but IdleActionSec (" + idleActionSecs + "s) exceeds 600s CIS limit.",
                        "Found IdleAction=lock, effective IdleActionSec=" + idleActionSecs + "s (systemd default is 30min)",
                        "Set `IdleAction=lock` and `IdleActionSec=10min` (<= 600s) in /etc/systemd/logind.conf."));
            }

            return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                    "No desktop session screen lock configuration verified for " + desktop.label
                            + " (headless or custom WM).",
                    "Active desktop=" + desktop.label + "; GNOME leftover keys are ignored unless GNOME is active.",
                    "Configure the active desktop screen lock <= 10m or systemd IdleAction=lock."));
        }
        return unsupportedPlatformOutcome();
    }

    // ==================== R06: OS Patch Hygiene ====================

    private ProbeOutcome evaluateR06(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $svc = Get-Service -Name wuauserv -ErrorAction SilentlyContinue
                    $hotfix = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1 HotFixID, InstalledOn
                    if (-not $hotfix) {
                        $hotfix = Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction SilentlyContinue |
                            Where-Object { $_.InstalledOn } |
                            ForEach-Object {
                                $raw = $_.InstalledOn
                                $dt = $null
                                if ($raw -is [datetime]) {
                                    $dt = $raw
                                } elseif ("$raw" -match '^(\\d{1,2})/(\\d{1,2})/(\\d{4})') {
                                    try { $dt = Get-Date -Year ([int]$Matches[3]) -Month ([int]$Matches[1]) -Day ([int]$Matches[2]) -Hour 0 -Minute 0 -Second 0 } catch { }
                                } elseif ("$raw" -match '^(\\d{4})-(\\d{2})-(\\d{2})') {
                                    try { $dt = Get-Date -Year ([int]$Matches[1]) -Month ([int]$Matches[2]) -Day ([int]$Matches[3]) -Hour 0 -Minute 0 -Second 0 } catch { }
                                }
                                if ($dt) { [PSCustomObject]@{ HotFixID = $_.HotFixID; InstalledOn = $dt } }
                            } | Sort-Object InstalledOn -Descending | Select-Object -First 1
                    }
                    [PSCustomObject]@{
                        UpdateServiceStatus = if ($svc) { $svc.Status.ToString() } else { 'Missing' }
                        UpdateServiceStartType = if ($svc) { $svc.StartType.ToString() } else { 'Missing' }
                        LatestHotFix = if ($hotfix) { $hotfix.HotFixID } else { 'None' }
                        LatestInstalledOn = if ($hotfix -and $hotfix.InstalledOn) { try { (Get-Date $hotfix.InstalledOn -Format 'yyyy-MM-dd') } catch { '' } } else { '' }
                    } | ConvertTo-Json
                    """, Duration.ofSeconds(18));
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res, "Unable to inspect Windows Update service / hotfix history.",
                        "Ensure wuauserv is enabled and check Windows Update status.");
            }
            try {
                JsonNode n = mapper.readTree(res.stdout());
                String dateStr = n.path("LatestInstalledOn").asText("");
                String hotfixId = n.path("LatestHotFix").asText("None");
                String svcStatus = n.path("UpdateServiceStatus").asText("Missing");
                String startType = n.path("UpdateServiceStartType").asText("");
                if ("Missing".equalsIgnoreCase(svcStatus)) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "Windows Update service (wuauserv) is missing.",
                            res.stdout().trim(),
                            "Restore and enable Windows Update service (wuauserv)."));
                }
                if ("Disabled".equalsIgnoreCase(startType)) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "Windows Update service (wuauserv) startup type is Disabled.",
                            res.stdout().trim(),
                            "Re-enable Windows Update service (`Set-Service -Name wuauserv -StartupType Manual`) and install pending security updates."));
                }
                if (dateStr.isBlank()) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Could not verify recent Windows hotfix installation date.",
                            res.stdout().trim(),
                            "Run Windows Update and verify monthly Patch Tuesday cumulative updates."));
                }
                java.time.LocalDate installed = java.time.LocalDate.parse(dateStr);
                long days = java.time.temporal.ChronoUnit.DAYS.between(installed, java.time.LocalDate.now());
                if (days < 0) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Latest hotfix (" + hotfixId + ") timestamp (" + dateStr + ") is in the future (" + days + " days); verify system clock accuracy.",
                            res.stdout().trim(),
                            "Synchronize Windows Time (w32tm /resync) and re-run the patch hygiene audit."));
                }
                if (days <= 35) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "Latest hotfix " + hotfixId + " installed " + days + " days ago (" + dateStr + ").",
                            res.stdout().trim()));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "OS patches stale: latest hotfix (" + hotfixId + ") was " + days + " days ago.",
                        res.stdout().trim(),
                        "Install pending Windows cumulative & security updates immediately."));
            } catch (Exception e) {
                return parseErrorOutcome("R06 Hotfix JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            if (executor.fileExists(Path.of("/usr/bin/apt-get")) || executor.fileExists(Path.of("/bin/apt-get"))) {
                // Verify APT index freshness before trusting dry-run simulation
                Optional<Instant> aptMtime = latestAptIndexModifiedTime();
                long indexAgeDays = aptMtime.map(t -> ChronoUnit.DAYS.between(t, Instant.now())).orElse(-1L);

                AptPendingSnapshot pending = probeAptPendingPackages();
                if (pending.probeFailure() != null) {
                    return pending.probeFailure();
                }
                List<String> secInstalls = pending.securityLines();
                long totalInstalls = pending.totalInstalls();
                Optional<String> periodic = executor.readFileIfReadable(Path.of("/etc/apt/apt.conf.d/20auto-upgrades"));
                String evidence = "Pending total packages (" + pending.source() + "): " + totalInstalls
                        + ", security: " + secInstalls.size()
                        + "\nAPT index age (days): " + (aptMtime.isEmpty() ? "unknown" : indexAgeDays)
                        + "\n20auto-upgrades: " + periodic.orElse("absent")
                        + (pending.truncated() ? "\nProbe output truncated after timeout; counts may be incomplete." : "");

                if (!secInstalls.isEmpty()) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            secInstalls.size() + " pending security package upgrade(s) detected via APT.",
                            evidence + "\n" + String.join("\n", secInstalls.stream().limit(10).toList()),
                            "Run `sudo apt-get update && sudo apt-get dist-upgrade` and enable unattended-upgrades."));
                }
                if (aptMtime.isEmpty()) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "APT package index freshness could not be verified (missing update-success-stamp and Release metadata).",
                            evidence,
                            "Run `sudo apt-get update` and verify /var/lib/apt/lists metadata is up to date."));
                }
                if (indexAgeDays < 0) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "APT package index timestamp is in the future (clock skew detected); freshness could not be verified.",
                            evidence,
                            "Verify system clock synchronization (NTP/timedatectl) and run `sudo apt-get update`."));
                }
                if (indexAgeDays > 30) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "APT package index is stale (" + indexAgeDays + " days old > 30d limit); update status untrusted.",
                            evidence,
                            "Run `sudo apt-get update && sudo apt-get dist-upgrade` immediately."));
                }
                if (indexAgeDays > 14) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "APT package index is " + indexAgeDays + " days old (> 14d); refresh recommended.",
                            evidence,
                            "Run `sudo apt-get update` and verify unattended-upgrades."));
                }
                boolean rolling = isRollingAptDistro();
                if (rolling && totalInstalls > 0) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            totalInstalls + " package update(s) pending on a rolling-release distro (no separate -security pocket; "
                                    + "all pending upgrades may include security fixes).",
                            evidence + "\nRolling release: true",
                            "Run `sudo apt-get update && sudo apt-get dist-upgrade` regularly."));
                }
                if (totalInstalls <= 5) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "APT package state clean (0 pending security upgrades, index age " + indexAgeDays + "d).",
                            evidence));
                }
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        totalInstalls + " non-security package updates pending via APT.",
                        evidence,
                        "Schedule routine `apt-get dist-upgrade` maintenance."));
            }
            if (executor.fileExists(Path.of("/usr/bin/dnf"))) {
                CommandProbeResult dnf = executor.executeCommand(
                        List.of("dnf", "-q", "check-update", "--security"), PATCH_PROBE_TIMEOUT);
                // dnf check-update returns 0 when up-to-date, 100 when updates are available!
                if (dnf.exitCode() == 0) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "No pending DNF security updates.", dnf.stdout().trim()));
                }
                if (dnf.exitCode() == 100) {
                    long count = dnf.stdout().lines().filter(l -> !l.isBlank()).count();
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            count + " pending DNF security updates detected.",
                            dnf.stdout().trim(),
                            "Run `sudo dnf upgrade --security`."));
                }
                // Air-gapped / offline fallback: inspect local DNF metadata cache without failing on network timeout
                CommandProbeResult dnfCached = executor.executeCommand(
                        List.of("dnf", "-q", "--cacheonly", "check-update", "--security"), Duration.ofSeconds(10));
                if (dnfCached != null && dnfCached.exitCode() == 100) {
                    long count = dnfCached.stdout().lines().filter(l -> !l.isBlank()).count();
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            count + " pending DNF security updates detected in local cache.",
                            dnfCached.stdout().trim(),
                            "Run `sudo dnf upgrade --security`."));
                }
                if (dnfCached != null && dnfCached.exitCode() == 0) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "No pending security updates in local DNF cache, but live repository refresh failed (" + dnf.status() + ").",
                            dnf.detailMessage(),
                            "Verify DNF repository connectivity and refresh metadata (`sudo dnf makecache`)."));
                }
                return failClosedFromProbe(dnf, "DNF security check failed.", "Verify DNF repositories.");
            }
            if (executor.fileExists(Path.of("/usr/bin/zypper"))) {
                CommandProbeResult zypper = executor.executeCommand(
                        List.of("zypper", "--no-refresh", "--non-interactive", "list-patches", "--category", "security"),
                        PATCH_PROBE_TIMEOUT);
                if (!zypper.isSuccessExit()) {
                    return failClosedFromProbe(zypper, "Zypper patch check failed.", "Run `sudo zypper patch --category security`.");
                }
                boolean clean = zypper.stdout().contains("No updates found");
                if (clean) {
                    Optional<Instant> zypperMtime = latestZypperCacheModifiedTime();
                    if (zypperMtime.isPresent()) {
                        long ageDays = ChronoUnit.DAYS.between(zypperMtime.get(), Instant.now());
                        if (ageDays < 0 || ageDays > 30) {
                            return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                                    "No pending Zypper security patches in local cache, but repo metadata age (" + ageDays + "d) is stale or skewed.",
                                    zypper.stdout() + "\nZypper cache age (days): " + ageDays,
                                    "Run `sudo zypper refresh && sudo zypper patch --category security`."));
                        }
                    }
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success("No pending Zypper security patches.", zypper.stdout()));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Pending Zypper security patches detected.", zypper.stdout(),
                        "Run `sudo zypper patch --category security`."));
            }
            if (executor.fileExists(Path.of("/usr/bin/pacman"))) {
                Optional<String> log = executor.readFileIfReadable(Path.of("/var/log/pacman.log"));
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "Arch Linux pacman detected; verify sync freshness manually via `checkupdates`.",
                        log.map(s -> "pacman.log tail bytes: " + s.length()).orElse("pacman.log unavailable"),
                        "Run `sudo pacman -Syu` regularly."));
            }
            return new ProbeOutcome(ProbeStatus.TOOL_MISSING, new CheckResult.ExecutionError(
                    "TOOL_MISSING", "No supported package manager (apt/dnf/zypper/pacman) detected.",
                    "Unable to determine patch state.", "Verify OS package manager availability."));
        }
        return unsupportedPlatformOutcome();
    }

    // ==================== R07: UAC / Sudo Enforcement ====================

    private ProbeOutcome evaluateR07(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $uac = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -ErrorAction Stop |
                        Select-Object EnableLUA, ConsentPromptBehaviorAdmin, PromptOnSecureDesktop
                    $uac | ConvertTo-Json
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res, "Failed to query Windows UAC policy registry keys.",
                        "Inspect HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System.");
            }
            try {
                JsonNode n = mapper.readTree(res.stdout());
                int enableLua = n.path("EnableLUA").asInt(0);
                int consent = n.path("ConsentPromptBehaviorAdmin").asInt(0);
                int secureDesktop = n.path("PromptOnSecureDesktop").asInt(0);
                if (enableLua == 1 && (consent == 1 || consent == 2) && secureDesktop == 1) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "UAC strictly enforced (EnableLUA=1, ConsentPromptBehaviorAdmin=" + consent + ", SecureDesktop=1).",
                            res.stdout().trim()));
                }
                if (enableLua == 1 && consent >= 5) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "UAC enabled, but ConsentPromptBehaviorAdmin=" + consent + " allows silent/non-credential elevation.",
                            res.stdout().trim(),
                            "Set ConsentPromptBehaviorAdmin=2 (Always Notify) and PromptOnSecureDesktop=1."));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "UAC disabled or weakened (EnableLUA=" + enableLua + ", Consent=" + consent + ").",
                        res.stdout().trim(),
                        "Enable UAC with Secure Desktop prompt (CIS 4.7)."));
            } catch (Exception e) {
                return parseErrorOutcome("R07 UAC JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            SudoersScan scan = scanSudoers();
            String evidence = "NOPASSWD=" + scan.nopasswd()
                    + "\n!authenticate=" + scan.noAuth()
                    + "\nuse_pty=" + scan.usePty()
                    + "\n!use_pty=" + scan.disabledUsePty()
                    + (scan.effectiveTimestampTimeout() == null ? "" : "\ntimestamp_timeout=" + scan.effectiveTimestampTimeout())
                    + (scan.unreadableFiles().isEmpty() ? "" : "\nUnreadable=" + scan.unreadableFiles());

            if (!scan.nopasswd().isEmpty() || !scan.noAuth().isEmpty()) {
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Unauthenticated sudo directives found (NOPASSWD or !authenticate).",
                        evidence,
                        "Remove NOPASSWD and !authenticate from /etc/sudoers and /etc/sudoers.d/*."));
            }
            if (scan.effectiveTimestampTimeout() != null && scan.effectiveTimestampTimeout() < 0.0) {
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Sudo credential cache timeout disabled (`timestamp_timeout=" + scan.effectiveTimestampTimeout() + "` never expires).",
                        evidence,
                        "Set `Defaults timestamp_timeout=5` (0..15 minutes) in /etc/sudoers.d/hardening."));
            }
            if (!scan.unreadableFiles().isEmpty()) {
                return new ProbeOutcome(ProbeStatus.INSUFFICIENT_PRIVILEGES, new CheckResult.ExecutionError(
                        "INSUFFICIENT_PRIVILEGES",
                        "Cannot inspect /etc/sudoers or drop-in file(s) without root privileges (fail-closed).",
                        evidence,
                        "Run ORMVAA Cyber Audit with sudo to verify sudoers hardening."));
            }
            if (!Boolean.TRUE.equals(scan.effectiveUsePty()) || scan.hasScopedPtyDisable()) {
                String msg = scan.hasScopedPtyDisable()
                        ? "sudo requires password, but scoped `Defaults` disable PTY isolation (`!use_pty`) for specific targets."
                        : (Boolean.FALSE.equals(scan.effectiveUsePty())
                                ? "sudo requires password, but `Defaults !use_pty` explicitly disables PTY isolation."
                                : "sudo requires password, but `Defaults use_pty` is not explicitly configured.");
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        msg,
                        evidence,
                        "Add `Defaults use_pty` and `Defaults timestamp_timeout=5` to /etc/sudoers.d/hardening."));
            }
            if (scan.effectiveTimestampTimeout() != null && scan.effectiveTimestampTimeout() > 15.0) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "Sudo `timestamp_timeout=" + scan.effectiveTimestampTimeout() + "` exceeds CIS 15-minute limit.",
                        evidence,
                        "Set `Defaults timestamp_timeout=5` (<= 15 minutes) in /etc/sudoers.d/hardening."));
            }
            return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                    "Sudo enforcement hardened (authentication required, use_pty active).", evidence));
        }
        return unsupportedPlatformOutcome();
    }

    // ==================== R08: Remote Access Hardening ====================

    private ProbeOutcome evaluateR08(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $pol = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -ErrorAction SilentlyContinue
                    $ts = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -ErrorAction SilentlyContinue
                    $rdp = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -ErrorAction SilentlyContinue
                    $deny = if ($pol -and $null -ne $pol.fDenyTSConnections) { [int]$pol.fDenyTSConnections } elseif ($ts -and $null -ne $ts.fDenyTSConnections) { [int]$ts.fDenyTSConnections } else { -1 }
                    $nla = if ($pol -and $null -ne $pol.UserAuthentication) { [int]$pol.UserAuthentication } elseif ($rdp -and $null -ne $rdp.UserAuthentication) { [int]$rdp.UserAuthentication } else { -1 }
                    $policySource = if ($pol -and ($null -ne $pol.fDenyTSConnections -or $null -ne $pol.UserAuthentication)) { 'GPO' } else { 'LocalRegistry' }
                    [PSCustomObject]@{
                        fDenyTSConnections = $deny
                        UserAuthenticationNLA = $nla
                        PolicySource = $policySource
                    } | ConvertTo-Json
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res, "Failed to query Windows RDP registry settings.",
                        "Verify Terminal Server registry configuration.");
            }
            try {
                JsonNode n = mapper.readTree(res.stdout());
                int deny = n.path("fDenyTSConnections").asInt(-1);
                int nla = n.path("UserAuthenticationNLA").asInt(-1);
                if (deny == 1) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "Remote Desktop (RDP) is disabled (fDenyTSConnections=1).", res.stdout().trim()));
                }
                if (deny < 0) {
                    return new ProbeOutcome(ProbeStatus.ERROR, new CheckResult.ExecutionError(
                            "PARSE_ERROR",
                            "Unable to read effective Windows RDP policy (fDenyTSConnections missing).",
                            res.stdout().trim(),
                            "Verify Terminal Server GPO and registry keys."));
                }
                if (deny == 0 && nla == 1) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "RDP is enabled with Network Level Authentication (NLA=1).",
                            res.stdout().trim(),
                            "Restrict RDP port 3389 via firewall/VPN if remote access is not required."));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "RDP enabled WITHOUT Network Level Authentication (fDenyTSConnections=0, NLA=" + nla + ").",
                        res.stdout().trim(),
                        "Disable RDP or enforce UserAuthentication=1 (NLA)."));
            } catch (Exception e) {
                return parseErrorOutcome("R08 RDP JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            Optional<String> sshdConfig = executor.readFileIfReadable(Path.of("/etc/ssh/sshd_config"));
            CommandProbeResult sshEffective = executor.executeCommand(List.of("sshd", "-T"), Duration.ofSeconds(6));
            CommandProbeResult sshActive = executor.executeCommand(List.of("systemctl", "is-active", "ssh", "sshd"), Duration.ofSeconds(4));
            boolean sshRunning = sshActive.stdout().lines().anyMatch(l -> "active".equalsIgnoreCase(l.trim()));
            boolean sshSocketActive = false;
            if (!sshRunning) {
                CommandProbeResult sshSock = executor.executeCommand(List.of("systemctl", "is-active", "ssh.socket"), Duration.ofSeconds(4));
                sshSocketActive = sshSock != null && sshSock.stdout().lines().anyMatch(l -> "active".equalsIgnoreCase(l.trim()));
                if (!sshSocketActive) {
                    // RHEL / Fedora / Arch use sshd.socket rather than Debian/Ubuntu's ssh.socket
                    CommandProbeResult sshdSock = executor.executeCommand(List.of("systemctl", "is-active", "sshd.socket"), Duration.ofSeconds(4));
                    sshSocketActive = sshdSock != null && sshdSock.stdout().lines().anyMatch(l -> "active".equalsIgnoreCase(l.trim()));
                }
                sshRunning = sshSocketActive;
            }
            Optional<Set<Integer>> exposedOpt = readLinuxNonLoopbackListeningPorts();
            boolean portsUnverified = exposedOpt.isEmpty();
            Set<Integer> exposedListening = exposedOpt.orElse(Set.of());
            if (!sshRunning && exposedListening.contains(22)) {
                // Non-systemd or standalone sshd daemon listening on TCP port 22
                sshRunning = true;
            }
            boolean rdpOrVncExposed = exposedListening.stream().anyMatch(p -> p == 3389 || isVncPort(p));

            if (!sshRunning && !rdpOrVncExposed) {
                if (portsUnverified) {
                    return new ProbeOutcome(ProbeStatus.INSUFFICIENT_PRIVILEGES, new CheckResult.ExecutionError(
                            "INSUFFICIENT_PRIVILEGES",
                            "Cannot inspect listening sockets (/proc/net/tcp{,6} and ss -tlpn unavailable) to verify ports 3389/5900.",
                            "ssh/sshd/ssh.socket inactive; non-loopback remote desktop exposure unverified.",
                            "Re-run with sufficient permissions or install iproute2 (ss)."));
                }
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "No non-loopback remote desktop (3389/5900) or active SSH daemon exposed.",
                        "ssh/sshd/ssh.socket inactive; no non-loopback listeners on 3389 or 5900."));
            }
            if (rdpOrVncExposed) {
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Remote desktop port (3389 xrdp or 5900 VNC) is listening on a non-loopback interface.",
                        "Exposed non-loopback listening ports: " + exposedListening,
                        "Disable xrdp/VNC or bind exclusively to loopback over SSH/VPN tunnel."));
            }
            boolean useEffective = sshEffective.status() == ProbeStatus.PASS && !sshEffective.stdout().isBlank();
            if (!useEffective && sshdConfig.isEmpty()) {
                return new ProbeOutcome(ProbeStatus.INSUFFICIENT_PRIVILEGES, new CheckResult.ExecutionError(
                        "INSUFFICIENT_PRIVILEGES",
                        "SSH daemon active, but /etc/ssh/sshd_config is unreadable.",
                        "Cannot inspect PermitRootLogin / PasswordAuthentication.",
                        "Run with sudo to audit /etc/ssh/sshd_config."));
            }
            boolean rootBlocked;
            boolean passwordDisabled;
            boolean kbdInteractiveEnabled = false;
            boolean includeTruncated = false;
            boolean permissiveMatchBlock = false;
            String source;
            String expandedSshdCfg = null;
            if (sshdConfig.isPresent()) {
                boolean[] truncatedFlag = new boolean[]{false};
                expandedSshdCfg = expandSshdIncludes(sshdConfig.get(), "/etc/ssh", 0, truncatedFlag);
                if (!useEffective) {
                    includeTruncated = truncatedFlag[0];
                }
                permissiveMatchBlock = hasPermissiveSshdMatchBlock(expandedSshdCfg);
            }
            if (useEffective) {
                // `sshd -T` prints the effective (first-match-wins, Include-expanded) global configuration.
                rootBlocked = hasSshdTValue(sshEffective.stdout(), "permitrootlogin", "no");
                passwordDisabled = hasSshdTValue(sshEffective.stdout(), "passwordauthentication", "no");
                kbdInteractiveEnabled = hasSshdTValue(sshEffective.stdout(), "kbdinteractiveauthentication", "yes")
                        || hasSshdTValue(sshEffective.stdout(), "challengeresponseauthentication", "yes");
                source = "sshd -T";
            } else {
                String cfg = expandedSshdCfg == null ? "" : expandedSshdCfg;
                rootBlocked = effectiveSshdValue(cfg, "PermitRootLogin").map("no"::equalsIgnoreCase).orElse(false);
                passwordDisabled = effectiveSshdValue(cfg, "PasswordAuthentication").map("no"::equalsIgnoreCase).orElse(false);
                kbdInteractiveEnabled = effectiveSshdValue(cfg, "KbdInteractiveAuthentication").map("yes"::equalsIgnoreCase).orElse(false)
                        || effectiveSshdValue(cfg, "ChallengeResponseAuthentication").map("yes"::equalsIgnoreCase).orElse(false);
                source = "sshd_config (first-match-wins, Includes expanded)";
            }
            if (kbdInteractiveEnabled) {
                passwordDisabled = false;
            }
            String ev = "SSH active (" + (sshSocketActive ? "socket-activated ssh.socket" : "service")
                    + ", source: " + source + "); PermitRootLogin=no: " + rootBlocked
                    + ", PasswordAuthentication=no: " + passwordDisabled
                    + (kbdInteractiveEnabled ? ", KbdInteractiveAuthentication=yes" : "")
                    + (permissiveMatchBlock ? "\nWarning: sshd Match block re-enables root or password authentication." : "")
                    + (portsUnverified ? "\nWarning: listening ports 3389/5900 unverified." : "")
                    + (includeTruncated ? "\nWarning: sshd Include expansion reached safety limit." : "");

            if (rootBlocked && passwordDisabled) {
                if (permissiveMatchBlock) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "SSH global directives are hardened, but a `Match` block re-enables root or password authentication.",
                            ev, "Audit `Match` blocks in /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/* to eliminate password/root exceptions."));
                }
                if (portsUnverified || includeTruncated) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "SSH appears hardened, but socket exposure or Include expansion could not be fully verified.",
                            ev, "Re-run with sudo and verify listening sockets (3389/5900) and /etc/ssh/sshd_config.d/*."));
                }
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "SSH hardened (PermitRootLogin no, PasswordAuthentication no).", ev));
            }
            if (rootBlocked) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "SSH PermitRootLogin is disabled, but PasswordAuthentication is not set to no.",
                        ev, "Enforce key-based auth (`PasswordAuthentication no`) in /etc/ssh/sshd_config."));
            }
            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "SSH daemon active without explicit PermitRootLogin no.",
                    ev, "Set `PermitRootLogin no` and `PasswordAuthentication no` in /etc/ssh/sshd_config."));
        }
        return unsupportedPlatformOutcome();
    }

    // ==================== R09: SMB & Legacy Protocols ====================

    private ProbeOutcome evaluateR09(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature
                    $svc = Get-Service -Name LanmanServer -ErrorAction SilentlyContinue
                    $srvParam = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -ErrorAction SilentlyContinue
                    $llmnr = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name EnableMulticast -ErrorAction SilentlyContinue
                    [PSCustomObject]@{
                        EnableSMB1Protocol = if ($smb) { $smb.EnableSMB1Protocol } elseif ($srvParam -and $null -ne $srvParam.SMB1) { [bool]$srvParam.SMB1 } else { $null }
                        RequireSecuritySignature = if ($smb) { $smb.RequireSecuritySignature } elseif ($srvParam -and $null -ne $srvParam.RequireSecuritySignature) { [bool]$srvParam.RequireSecuritySignature } else { $null }
                        LanmanStartType = if ($svc) { $svc.StartType.ToString() } else { '' }
                        LanmanStatus = if ($svc) { $svc.Status.ToString() } else { '' }
                        LlmnrEnableMulticast = if ($llmnr) { $llmnr.EnableMulticast } else { -1 }
                    } | ConvertTo-Json
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res, "Failed to query SMB server configuration.",
                        "Run `Get-SmbServerConfiguration` as Administrator.");
            }
            try {
                JsonNode n = mapper.readTree(res.stdout());
                String lanmanStart = n.path("LanmanStartType").asText("");
                boolean lanmanDisabled = "Disabled".equalsIgnoreCase(lanmanStart);
                if (n.path("EnableSMB1Protocol").isNull()) {
                    if (lanmanDisabled) {
                        int llmnr = n.path("LlmnrEnableMulticast").asInt(-1);
                        if (llmnr == 0) {
                            return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                                    "Windows SMB Server (LanmanServer) is Disabled and LLMNR multicast is disabled.",
                                    res.stdout().trim()));
                        }
                        return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                                "Windows SMB Server (LanmanServer) is Disabled, but LLMNR multicast=" + llmnr + " needs hardening.",
                                res.stdout().trim(),
                                "Set DNSClient EnableMulticast=0 (disable LLMNR)."));
                    }
                    return new ProbeOutcome(ProbeStatus.INSUFFICIENT_PRIVILEGES, new CheckResult.ExecutionError(
                            "INSUFFICIENT_PRIVILEGES",
                            "Get-SmbServerConfiguration requires elevated privileges.",
                            res.stdout().trim(),
                            "Re-run as Administrator to verify SMBv1 status."));
                }
                boolean smb1 = n.path("EnableSMB1Protocol").asBoolean(true);
                boolean signing = n.path("RequireSecuritySignature").asBoolean(false);
                int llmnr = n.path("LlmnrEnableMulticast").asInt(-1);
                if (smb1) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "SMBv1 protocol is ENABLED (critical lateral-movement / WannaCry exposure).",
                            res.stdout().trim(),
                            "Run `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force`."));
                }
                if (!signing || llmnr != 0) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "SMBv1 disabled, but SMB signing=" + signing + " or LLMNR multicast=" + llmnr + " needs hardening.",
                            res.stdout().trim(),
                            "Require SMB signing and set DNSClient EnableMulticast=0 (disable LLMNR)."));
                }
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "SMBv1 disabled, SMB signing required, and LLMNR multicast disabled.", res.stdout().trim()));
            } catch (Exception e) {
                return parseErrorOutcome("R09 SMB JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            Optional<String> smbConf = executor.readFileIfReadable(Path.of("/etc/samba/smb.conf"));
            CommandProbeResult smbd = executor.executeCommand(List.of("systemctl", "is-active", "smbd"), Duration.ofSeconds(3));
            boolean smbdActive = smbd != null && "active".equalsIgnoreCase(smbd.stdout().trim());
            if (!smbdActive) {
                // RHEL / Fedora / Arch name the Samba service `smb.service`
                CommandProbeResult smbRhel = executor.executeCommand(List.of("systemctl", "is-active", "smb"), Duration.ofSeconds(3));
                smbdActive = smbRhel != null && "active".equalsIgnoreCase(smbRhel.stdout().trim());
            }
            CommandProbeResult avahi = executor.executeCommand(List.of("systemctl", "is-active", "avahi-daemon"), Duration.ofSeconds(3));
            boolean avahiActive = avahi != null && "active".equalsIgnoreCase(avahi.stdout().trim());
            String resolvedConf = readSystemdConfWithDropIns("/etc/systemd/resolved.conf", "/etc/systemd/resolved.conf.d");
            boolean llmnrExplicitlyEnabled = lastSystemdValue(resolvedConf, "LLMNR")
                    .map(v -> "yes".equalsIgnoreCase(v) || "true".equalsIgnoreCase(v) || "1".equals(v))
                    .orElse(false);

            if (smbConf.isPresent()) {
                List<String> legacyHits = findLegacySmbDirectives(smbConf.get());
                if (!legacyHits.isEmpty()) {
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "Legacy SMBv1 (NT1) protocol configured in /etc/samba/smb.conf.",
                            "Offending directives: " + String.join("; ", legacyHits),
                            "Set `server min protocol = SMB2_10` and `client min protocol = SMB2_10` in /etc/samba/smb.conf."));
                }
            }
            if (smbdActive || avahiActive || llmnrExplicitlyEnabled) {
                String detail = "smbd=" + smbdActive + ", avahi-daemon=" + avahiActive + ", resolved.conf LLMNR=yes:" + llmnrExplicitlyEnabled;
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "Legacy/multicast network service active or enabled (" + detail + ").",
                        detail,
                        "Disable smbd/avahi-daemon if unnecessary, enforce SMB3 encryption, and set `LLMNR=no` in /etc/systemd/resolved.conf."));
            }
            return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                    "Samba (smbd) & Avahi inactive and no SMBv1/NT1 or explicit LLMNR configuration present.",
                    "smbd status: " + (smbd != null ? smbd.stdout().trim() : "unavailable")));
        }
        return unsupportedPlatformOutcome();
    }

    // ==================== R10: Removable Media Control ====================

    private ProbeOutcome evaluateR10(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $exp = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Name NoDriveTypeAutoRun -ErrorAction SilentlyContinue
                    $usb = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR' -Name Start -ErrorAction SilentlyContinue
                    [PSCustomObject]@{
                        NoDriveTypeAutoRun = if ($exp) { $exp.NoDriveTypeAutoRun } else { -1 }
                        UsbStorStart = if ($usb) { $usb.Start } else { -1 }
                    } | ConvertTo-Json
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res, "Failed to query Windows Autorun / USBSTOR policies.",
                        "Configure NoDriveTypeAutoRun=255 and restrict USBSTOR.");
            }
            try {
                JsonNode n = mapper.readTree(res.stdout());
                int autorun = n.path("NoDriveTypeAutoRun").asInt(-1);
                int usbstor = n.path("UsbStorStart").asInt(-1);
                if (autorun == 255 && usbstor == 4) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "Autorun disabled globally (255) and USB Mass Storage disabled (USBSTOR Start=4).",
                            res.stdout().trim()));
                }
                if (autorun == 255) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Autorun disabled (255), but USB Mass Storage remains enabled (Start=" + usbstor + ").",
                            res.stdout().trim(),
                            "Set USBSTOR Start=4 or enforce RemovableStorageDevices Deny_Write via GPO."));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Removable media Autorun not hardened (NoDriveTypeAutoRun=" + autorun + ").",
                        res.stdout().trim(),
                        "Set NoDriveTypeAutoRun=255 (0xFF) under Policies\\Explorer."));
            } catch (Exception e) {
                return parseErrorOutcome("R10 Removable Media JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            boolean usbInstallBlocked = false;
            boolean usbBlacklistedOnly = false;
            StringBuilder evidence = new StringBuilder();
            for (Path p : executor.listDirectoryFiles(Path.of("/etc/modprobe.d"))) {
                Optional<String> content = executor.readFileIfReadable(p);
                if (content.isPresent()) {
                    if (hardBlocksUsbStorage(content.get())) {
                        usbInstallBlocked = true;
                        evidence.append("Found hard usb-storage install block in ").append(p).append("\n");
                    } else if (blacklistsUsbStorage(content.get())) {
                        usbBlacklistedOnly = true;
                        evidence.append("Found usb-storage blacklist (without install override) in ").append(p).append("\n");
                    }
                }
            }
            CommandProbeResult usbguard = executor.executeCommand(
                    List.of("systemctl", "is-active", "usbguard"), Duration.ofSeconds(3));
            boolean usbguardActive = usbguard != null && "active".equalsIgnoreCase(usbguard.stdout().trim());
            boolean udevUsbRestricted = false;
            for (Path udevRule : executor.listDirectoryFiles(Path.of("/etc/udev/rules.d"))) {
                Optional<String> ruleText = executor.readFileIfReadable(udevRule);
                if (ruleText.isPresent()) {
                    String activeUdev = stripCommentLines(ruleText.get(), '#').toLowerCase(Locale.ROOT);
                    if ((activeUdev.contains("usb-storage") || activeUdev.contains("binterfaceclass") && activeUdev.contains("08"))
                            && (activeUdev.contains("authorized") && activeUdev.contains("\"0\"") || activeUdev.contains("ignore_device"))) {
                        udevUsbRestricted = true;
                        evidence.append("Found udev USB mass-storage restriction in ").append(udevRule).append("\n");
                    }
                }
            }
            LinuxDesktop desktop = detectActiveLinuxDesktop();
            boolean gnomeLikeAutorun = desktop == LinuxDesktop.GNOME
                    || desktop == LinuxDesktop.CINNAMON
                    || desktop == LinuxDesktop.MATE
                    || desktop == LinuxDesktop.UNKNOWN;
            CommandProbeResult gnomeAuto = null;
            boolean autorunNever = false;
            if (gnomeLikeAutorun) {
                String mediaSchema = desktop == LinuxDesktop.CINNAMON
                        ? "org.cinnamon.desktop.media-handling"
                        : (desktop == LinuxDesktop.MATE
                                ? "org.mate.media-handling"
                                : "org.gnome.desktop.media-handling");
                gnomeAuto = executeDesktopSessionCommand(
                        List.of("gsettings", "get", mediaSchema, "autorun-never"), Duration.ofSeconds(3));
                autorunNever = gnomeAuto != null && gnomeAuto.exitCode() == 0
                        && "true".equalsIgnoreCase(gnomeAuto.stdout().trim());
            }
            boolean xfceVolumeManaged = false;
            if (desktop == LinuxDesktop.XFCE) {
                CommandProbeResult thunarVol = executeDesktopSessionCommand(
                        List.of("xfconf-query", "-c", "thunar", "-p", "/misc-volume-management"),
                        Duration.ofSeconds(3));
                xfceVolumeManaged = thunarVol != null && thunarVol.exitCode() == 0
                        && "true".equalsIgnoreCase(thunarVol.stdout().trim());
                evidence.append("XFCE thunar volume-management=")
                        .append(thunarVol == null ? "unavailable" : thunarVol.stdout().trim()).append('\n');
            }
            if (usbguardActive) {
                evidence.append("USBGuard daemon active\n");
            }
            evidence.append("Active desktop=").append(desktop.label).append('\n');
            if (gnomeLikeAutorun) {
                evidence.append("Desktop autorun-never=")
                        .append(gnomeAuto == null ? "unavailable" : gnomeAuto.stdout().trim());
            } else if (desktop == LinuxDesktop.XFCE && xfceVolumeManaged) {
                evidence.append("XFCE automounts removable volumes");
            }

            if (usbInstallBlocked || usbguardActive || udevUsbRestricted) {
                String mechanism = usbInstallBlocked ? "modprobe install override"
                        : (usbguardActive ? "active USBGuard policy daemon" : "udev USB storage rule");
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "Removable USB mass-storage controlled via " + mechanism + ".", evidence.toString().trim()));
            }
            if (usbBlacklistedOnly || autorunNever) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "Partial removable media control (blacklist-only or autorun-never without `install usb-storage /bin/false`).",
                        evidence.toString().trim(),
                        "Add `install usb-storage /bin/false` and `blacklist usb-storage` to /etc/modprobe.d/disable-usb-storage.conf."));
            }
            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "No USB mass-storage restriction or autorun-never policy detected.",
                    evidence.toString().trim(),
                    "Disable usb-storage in /etc/modprobe.d and enforce USBGuard/autorun-never."));
        }
        return unsupportedPlatformOutcome();
    }

    // ==================== R11: Memory Integrity / VBS / Lockdown / Secure Boot ====================

    private ProbeOutcome evaluateR11(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $dg = Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
                    $sb = $null
                    $sbDenied = $false
                    $regSb = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State' -Name UEFISecureBootEnabled -ErrorAction SilentlyContinue
                    if ($regSb -and $null -ne $regSb.UEFISecureBootEnabled) {
                        $sb = ($regSb.UEFISecureBootEnabled -eq 1)
                    } else {
                        try {
                            $sb = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
                        } catch [System.UnauthorizedAccessException] {
                            $sbDenied = $true
                        } catch {
                            if ($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match 'UnauthorizedAccess|AccessDenied' -or $_.Exception.Message -match 'Access is denied|UnauthorizedAccess|privilege|Accès refusé|0x80070005') { $sbDenied = $true }
                            else { $sb = $false }
                        }
                    }
                    [PSCustomObject]@{
                        VbsStatus = if ($dg) { $dg.VirtualizationBasedSecurityStatus } else { -1 }
                        ServicesRunning = if ($dg) { @($dg.SecurityServicesRunning) } else { @() }
                        SecureBootUEFI = $sb
                        SecureBootAccessDenied = $sbDenied
                    } | ConvertTo-Json
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res, "Failed to query DeviceGuard / Secure Boot state.",
                        "Verify UEFI Secure Boot and Core Isolation Memory Integrity (HVCI).");
            }
            try {
                JsonNode n = mapper.readTree(res.stdout());
                if (n.path("SecureBootAccessDenied").asBoolean(false)) {
                    return new ProbeOutcome(ProbeStatus.INSUFFICIENT_PRIVILEGES, new CheckResult.ExecutionError(
                            "INSUFFICIENT_PRIVILEGES",
                            "Inspecting UEFI Secure Boot / DeviceGuard requires Administrator privileges.",
                            res.stdout().trim(),
                            "Run AuditCraft as Administrator to verify UEFI Secure Boot and VBS/HVCI."));
                }
                int vbs = n.path("VbsStatus").asInt(-1);
                boolean sb = n.path("SecureBootUEFI").asBoolean(false);
                boolean hvciRunning = false;
                for (JsonNode svc : n.path("ServicesRunning")) {
                    if (svc.asInt(-1) == 2) {
                        hvciRunning = true;
                    }
                }
                if (vbs == 2 && hvciRunning && sb) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "VBS running, HVCI Memory Integrity active, and UEFI Secure Boot enabled.",
                            res.stdout().trim()));
                }
                if (sb || vbs == 2) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Partial hardware/kernel integrity: SecureBoot=" + sb + ", VBS=" + vbs + ", HVCI=" + hvciRunning,
                            res.stdout().trim(),
                            "Enable Core Isolation Memory Integrity (HVCI) and UEFI Secure Boot."));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Neither UEFI Secure Boot nor VBS/HVCI Memory Integrity is active.",
                        res.stdout().trim(),
                        "Enable UEFI Secure Boot, VBS, and HVCI (CIS 10.5)."));
            } catch (Exception e) {
                return parseErrorOutcome("R11 VBS JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            // Fixed fallthrough bug: inspect actual kernel lockdown, LSMs, kptr_restrict, and Secure Boot
            Optional<String> lockdown = executor.readFileIfReadable(Path.of("/sys/kernel/security/lockdown"));
            Optional<String> lsm = executor.readFileIfReadable(Path.of("/sys/kernel/security/lsm"));
            Optional<String> kptr = executor.readFileIfReadable(Path.of("/proc/sys/kernel/kptr_restrict"));

            Boolean secureBootEnabled = checkLinuxSecureBoot();
            boolean lockdownActive = lockdown.isPresent()
                    && (lockdown.get().contains("[integrity]") || lockdown.get().contains("[confidentiality]"));
            boolean strongLsm = lsm.isPresent()
                    && (lsm.get().contains("apparmor") || lsm.get().contains("selinux"));
            int kptrVal = kptr.map(s -> parseIntSafe(s, -1)).orElse(-1);

            String evidence = "lockdown=" + lockdown.map(String::trim).orElse("unavailable")
                    + "\nlsm=" + lsm.map(String::trim).orElse("unavailable")
                    + "\nkptr_restrict=" + kptr.map(String::trim).orElse("unavailable")
                    + "\nsecure_boot=" + (secureBootEnabled == null ? "unknown/unprivileged" : secureBootEnabled);

            if (Boolean.TRUE.equals(secureBootEnabled) && lockdownActive && strongLsm) {
                if (kptrVal == 0) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Secure Boot, lockdown, and MAC LSM active, but kernel.kptr_restrict=0 exposes kernel symbol pointers.",
                            evidence,
                            "Set `kernel.kptr_restrict = 1` (or `2`) via /etc/sysctl.d/."));
                }
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "Linux kernel lockdown, LSM (" + lsm.get().trim() + "), and UEFI Secure Boot are all active.",
                        evidence));
            }
            if (lockdownActive || Boolean.TRUE.equals(secureBootEnabled) || strongLsm) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "Partial Linux kernel integrity controls active (SecureBoot=" + secureBootEnabled
                                + ", lockdown=" + lockdownActive + ", LSM=" + strongLsm + ").",
                        evidence,
                        "Enable UEFI Secure Boot, kernel `lockdown=integrity`, and AppArmor/SELinux + Yama ptrace_scope."));
            }
            if (lockdown.isEmpty() && lsm.isEmpty()) {
                return new ProbeOutcome(ProbeStatus.ERROR, new CheckResult.ExecutionError(
                        "SECURITYFS_UNAVAILABLE",
                        "Cannot inspect /sys/kernel/security/lockdown or /sys/kernel/security/lsm (fail-closed).",
                        evidence,
                        "Ensure securityfs is mounted and kernel security parameters are readable."));
            }
            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "Kernel lockdown, Secure Boot, and security LSMs are inactive.",
                    evidence,
                    "Enable UEFI Secure Boot and kernel lockdown=integrity."));
        }
        return unsupportedPlatformOutcome();
    }

    private Boolean checkLinuxSecureBoot() {
        CommandProbeResult mokutil = executor.executeCommand(List.of("mokutil", "--sb-state"), Duration.ofSeconds(4));
        if (mokutil.status() == ProbeStatus.PASS) {
            String lower = mokutil.stdout().toLowerCase(Locale.ROOT);
            if (lower.contains("secureboot enabled")) {
                return Boolean.TRUE;
            }
            if (lower.contains("secureboot disabled")) {
                return Boolean.FALSE;
            }
        }
        for (Path p : executor.listDirectoryFiles(Path.of("/sys/firmware/efi/efivars"))) {
            if (p.getFileName().toString().startsWith("SecureBoot-")) {
                Optional<byte[]> bytes = executor.readFileBytes(p);
                if (bytes.isPresent() && bytes.get().length >= 5) {
                    return bytes.get()[bytes.get().length - 1] == 1;
                }
            }
        }
        return null;
    }

    // ==================== R12: Audit Logging & Retention ====================

    private ProbeOutcome evaluateR12(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    try {
                        $sec = Get-WinEvent -ListLog Security -ErrorAction Stop | Select-Object LogName, IsEnabled, MaximumSizeInBytes, LogMode
                        $sec | ConvertTo-Json
                    } catch {
                        if ($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match 'UnauthorizedAccess|AccessDenied') {
                            Write-Error "Access is denied: $($_.Exception.Message)"
                            exit 5
                        }
                        Write-Error $_.Exception.Message
                        exit 1
                    }
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                if (res.status() == ProbeStatus.INSUFFICIENT_PRIVILEGES
                        || (res.status() == ProbeStatus.ERROR && !executor.isElevated())) {
                    CommandProbeResult privProbe = new CommandProbeResult(
                            ProbeStatus.INSUFFICIENT_PRIVILEGES,
                            res.exitCode() == 0 ? 5 : res.exitCode(),
                            res.stdout(),
                            res.stderr(),
                            res.durationMs(),
                            "Insufficient privileges for Security Event Log (elevate to Administrator)");
                    return failClosedFromProbe(privProbe,
                            "Inspecting Security Event Log requires Administrator privileges.",
                            "Re-run as Administrator to verify Security log retention (>= 196 MB).");
                }
                return failClosedFromProbe(res,
                        "Inspecting Security Event Log failed.",
                        "Re-run as Administrator to verify Security log retention (>= 196 MB).");
            }
            try {
                JsonNode n = mapper.readTree(res.stdout());
                boolean enabled = n.path("IsEnabled").asBoolean(false);
                long maxSizeMb = n.path("MaximumSizeInBytes").asLong(0L) / (1024L * 1024L);
                if (enabled && maxSizeMb >= 192) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "Windows Security Event Log enabled with " + maxSizeMb + " MB capacity.", res.stdout().trim()));
                }
                if (enabled) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Security Event Log enabled, but max size (" + maxSizeMb + " MB) is below CIS 192 MB baseline.",
                            res.stdout().trim(),
                            "Run `wevtutil sl Security /ms:201326592` (>= 192 MB)."));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Windows Security Event Log is disabled.",
                        res.stdout().trim(),
                        "Enable Security Event Log immediately."));
            } catch (Exception e) {
                return parseErrorOutcome("R12 EventLog JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            CommandProbeResult auditd = executor.executeCommand(List.of("systemctl", "is-active", "auditd"), Duration.ofSeconds(4));
            boolean auditdActive = "active".equalsIgnoreCase(auditd.stdout().trim());
            String journalEffective = readSystemdConfWithDropIns("/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d");
            Optional<String> storageSetting = lastSystemdValue(journalEffective, "Storage").map(s -> s.toLowerCase(Locale.ROOT));
            boolean persistentJournal = switch (storageSetting.orElse("auto")) {
                case "persistent" -> true;
                case "volatile", "none" -> false;
                default -> executor.fileExists(Path.of("/var/log/journal"));
            };

            String evidence = "auditd=" + auditd.stdout().trim()
                    + ", journaldStorage=" + storageSetting.orElse("auto")
                    + ", persistentJournal=" + persistentJournal;
            if (auditdActive && persistentJournal) {
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "auditd active and persistent systemd-journald storage verified.", evidence));
            }
            if (persistentJournal || auditdActive) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "Partial audit logging: auditdActive=" + auditdActive + ", persistentJournal=" + persistentJournal,
                        evidence,
                        "Enable auditd (`systemctl enable --now auditd`) and set `Storage=persistent` in /etc/systemd/journald.conf."));
            }
            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "Neither auditd nor persistent journald logging is active.",
                    evidence,
                    "Install and enable auditd and configure persistent journald logs (CIS 8.2)."));
        }
        return unsupportedPlatformOutcome();
    }

    // ==================== R13: Password Policy ====================

    private ProbeOutcome evaluateR13(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $tmp = (New-TemporaryFile).FullName
                    $errTmp = (New-TemporaryFile).FullName
                    $seceditExe = Join-Path $env:SystemRoot 'System32\\secedit.exe'
                    try {
                        $p = Start-Process -FilePath $seceditExe -ArgumentList "/export /cfg `"$tmp`" /quiet" -Wait -PassThru -NoNewWindow -RedirectStandardError $errTmp
                        if ($p.ExitCode -ne 0) {
                            $errMsg = Get-Content $errTmp -Raw -ErrorAction SilentlyContinue
                            $who = & "$env:SystemRoot\\System32\\whoami.exe" /groups /fo csv 2>$null | Out-String
                            $isAdmin = ($who -match 'S-1-16-12288') -or ($who -match 'S-1-16-16384')
                            if ($p.ExitCode -eq 5 -or (-not $isAdmin)) {
                                Write-Error "Access is denied: secedit exited with $($p.ExitCode) $errMsg"
                                exit 5
                            }
                            Write-Error "secedit exited with $($p.ExitCode): $errMsg"
                            exit $p.ExitCode
                        }
                        $content = Get-Content $tmp -Raw
                        $minLen = -1; $complexity = -1; $lockout = -1
                        if ($content -match 'MinimumPasswordLength\\s*=\\s*(\\d+)') { $minLen = [int]$Matches[1] }
                        if ($content -match 'PasswordComplexity\\s*=\\s*(\\d+)') { $complexity = [int]$Matches[1] }
                        if ($content -match 'LockoutBadCount\\s*=\\s*(\\d+)') { $lockout = [int]$Matches[1] }
                        [PSCustomObject]@{ MinLength = $minLen; Complexity = $complexity; LockoutThreshold = $lockout } | ConvertTo-Json
                    } finally {
                        Remove-Item $tmp,$errTmp -Force -ErrorAction SilentlyContinue
                    }
                    """, DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                if (res.status() == ProbeStatus.INSUFFICIENT_PRIVILEGES
                        || (res.status() == ProbeStatus.ERROR && !executor.isElevated())) {
                    CommandProbeResult privProbe = new CommandProbeResult(
                            ProbeStatus.INSUFFICIENT_PRIVILEGES,
                            res.exitCode() == 0 ? 5 : res.exitCode(),
                            res.stdout(),
                            res.stderr(),
                            res.durationMs(),
                            "Insufficient privileges for secedit.exe (elevate to Administrator)");
                    return failClosedFromProbe(privProbe, "secedit security policy export requires Administrator privileges.",
                            "Run ORMVAA Cyber Audit as Administrator to audit password & lockout policies.");
                }
                return failClosedFromProbe(res, "secedit security policy export failed.",
                        "Run ORMVAA Cyber Audit as Administrator to audit password & lockout policies.");
            }
            try {
                JsonNode n = mapper.readTree(res.stdout());
                int minLen = n.path("MinLength").asInt(-1);
                int complexity = n.path("Complexity").asInt(-1);
                int lockout = n.path("LockoutThreshold").asInt(-1);
                if (minLen >= 12 && complexity == 1 && lockout > 0 && lockout <= 10) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "Password policy hardened (MinLen=" + minLen + ", Complexity=1, Lockout=" + lockout + ").",
                            res.stdout().trim()));
                }
                if (minLen >= 8 && complexity == 1) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Password complexity enabled, but MinLength=" + minLen + " or LockoutThreshold=" + lockout + " below CIS 12/5 target.",
                            res.stdout().trim(),
                            "Configure MinimumPasswordLength >= 12 and LockoutBadCount <= 5 via GPO/secpol."));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Weak password policy (MinLength=" + minLen + ", Complexity=" + complexity + ", Lockout=" + lockout + ").",
                        res.stdout().trim(),
                        "Enforce password length >= 12, complexity=1, and lockout threshold <= 5."));
            } catch (Exception e) {
                return parseErrorOutcome("R13 secpol JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            Optional<String> pwq = executor.readFileIfReadable(Path.of("/etc/security/pwquality.conf"));
            Optional<String> loginDefs = executor.readFileIfReadable(Path.of("/etc/login.defs"));
            Optional<String> pamCommonPwd = executor.readFileIfReadable(Path.of("/etc/pam.d/common-password"));
            Optional<String> pamSystem = executor.readFileIfReadable(Path.of("/etc/pam.d/system-auth"));
            Optional<String> pamPassword = executor.readFileIfReadable(Path.of("/etc/pam.d/password-auth"));
            Optional<String> pamCommonAuth = executor.readFileIfReadable(Path.of("/etc/pam.d/common-auth"));

            String pamPasswordAll = pamCommonPwd.orElse("") + "\n" + pamSystem.orElse("") + "\n" + pamPassword.orElse("");
            String pamPasswordActive = stripCommentLines(pamPasswordAll, '#');
            boolean pamPwdStackReadable = pamCommonPwd.isPresent() || pamSystem.isPresent() || pamPassword.isPresent();
            boolean pamQualityEnabled = !pamPwdStackReadable
                    || pamPasswordActive.contains("pam_pwquality.so")
                    || pamPasswordActive.contains("pam_cracklib.so")
                    || pamPasswordActive.contains("pam_passwdqc.so");
            int pamInlineMinlen = parseInlinePamMinlen(pamPasswordAll);
            StringBuilder pwqAll = new StringBuilder(pwq.orElse(""));
            for (Path dropIn : executor.listDirectoryFiles(Path.of("/etc/security/pwquality.conf.d"))) {
                if (dropIn.getFileName().toString().endsWith(".conf")) {
                    executor.readFileIfReadable(dropIn).ifPresent(c -> pwqAll.append('\n').append(c));
                }
            }
            int pwqMinlen = parseConfInt(pwqAll.toString(), "minlen", -1);
            // Inline pam_pwquality.so module options override pwquality.conf; do not fall back to obsolete login.defs PASS_MIN_LEN
            int minlen = (pamInlineMinlen >= 0) ? pamInlineMinlen : (pamQualityEnabled ? pwqMinlen : -1);
            int passMaxDays = parseWhitespaceConfInt(loginDefs.orElse(""), "PASS_MAX_DAYS", -1);
            String pamAuthAll = pamCommonAuth.orElse("") + "\n" + pamSystem.orElse("") + "\n" + pamPassword.orElse("");
            String pamAuthActive = stripCommentLines(pamAuthAll, '#');
            Optional<String> faillockConf = executor.readFileIfReadable(Path.of("/etc/security/faillock.conf"));
            int inlineDeny = parseInlinePamFaillockDeny(pamAuthActive);
            int confDeny = parseConfInt(stripCommentLines(faillockConf.orElse(""), '#'), "deny", -1);
            int effectiveDeny = inlineDeny >= 0 ? inlineDeny : confDeny;
            boolean lockoutDisabledOrWeak = (effectiveDeny == 0 || effectiveDeny > 10);
            boolean hasLockout = (pamAuthActive.contains("pam_faillock") || pamAuthActive.contains("pam_tally2"))
                    && !lockoutDisabledOrWeak;

            String evidence = "minlen=" + minlen + " (pamInline=" + pamInlineMinlen + ", pwquality.conf=" + pwqMinlen
                    + ", pamQualityModuleActive=" + pamQualityEnabled
                    + "), PASS_MAX_DAYS=" + (passMaxDays < 0 ? "unset" : passMaxDays)
                    + ", faillock=" + hasLockout + (effectiveDeny >= 0 ? " (deny=" + effectiveDeny + ")" : "");
            if (minlen >= 12 && hasLockout && pamQualityEnabled) {
                if (passMaxDays > 365) {
                    return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                            "Password minlen=" + minlen + " and faillock active, but PASS_MAX_DAYS=" + passMaxDays + " exceeds 365d CIS limit.",
                            evidence,
                            "Set `PASS_MAX_DAYS 365` (or `90`) in /etc/login.defs."));
                }
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "Password policy hardened (minlen=" + minlen + ", faillock configured).", evidence));
            }
            if (!pamQualityEnabled && pwqMinlen >= 8) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "pwquality.conf sets minlen=" + pwqMinlen + ", but pam_pwquality.so is not enabled in /etc/pam.d/*.",
                        evidence,
                        "Enable `pam_pwquality.so` in /etc/pam.d/common-password (or system-auth)."));
            }
            if (minlen >= 8) {
                return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                        "Password minlen=" + minlen + " (< 12) or PAM faillock=" + hasLockout + " needs tightening.",
                        evidence,
                        "Set `minlen = 12` in /etc/security/pwquality.conf or /etc/pam.d/common-password and configure pam_faillock."));
            }
            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "No strong password length (>= 12) policy enforced (minlen=" + minlen + ").",
                    evidence,
                    "Install libpam-pwquality and enforce minlen >= 12 + pam_faillock."));
        }
        return unsupportedPlatformOutcome();
    }

    // ==================== R14: Cleartext & Exposed Ports ====================

    private ProbeOutcome evaluateR14(OsPlatform platform) {
        if (platform == OsPlatform.WINDOWS) {
            CommandProbeResult res = executor.executePowerShell("""
                    $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress, LocalPort)
                    $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in @(69, 161, 514) } | Select-Object LocalAddress, LocalPort)
                    @($tcp + $udp) | ConvertTo-Json
                    """,
                    DEFAULT_TIMEOUT);
            if (!res.isSuccessExit()) {
                return failClosedFromProbe(res, "Failed to query listening TCP sockets.",
                        "Inspect `Get-NetTCPConnection -State Listen`.");
            }
            try {
                String trimmedOut = res.stdout() == null ? "" : res.stdout().trim();
                JsonNode arr = trimmedOut.isEmpty() ? mapper.createArrayNode() : mapper.readTree(trimmedOut);
                List<String> dangerous = new ArrayList<>();
                if (arr != null && arr.isArray()) {
                    for (JsonNode c : arr) {
                        inspectListeningPort(c.path("LocalAddress").asText(""), c.path("LocalPort").asInt(-1), OsPlatform.WINDOWS, dangerous);
                    }
                } else if (arr != null && arr.isObject()) {
                    inspectListeningPort(arr.path("LocalAddress").asText(""), arr.path("LocalPort").asInt(-1), OsPlatform.WINDOWS, dangerous);
                }
                if (dangerous.isEmpty()) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "No cleartext legacy ports (21/23/69/512-514/5900) or wildcard DB ports exposed.",
                            res.stdout().trim()));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Dangerous listening port(s) detected: " + String.join(", ", dangerous),
                        res.stdout().trim(),
                        "Stop legacy cleartext services and bind databases strictly to 127.0.0.1."));
            } catch (Exception e) {
                return parseErrorOutcome("R14 NetTCP JSON", res.stdout(), e);
            }
        }
        if (platform == OsPlatform.LINUX) {
            Optional<String> tcp4 = executor.readFileIfReadable(Path.of("/proc/net/tcp"));
            Optional<String> tcp6 = executor.readFileIfReadable(Path.of("/proc/net/tcp6"));
            if (tcp4.isEmpty() && tcp6.isEmpty()) {
                CommandProbeResult ss = executor.executeCommand(List.of("ss", "-tlpn"), DEFAULT_TIMEOUT);
                if (!ss.isSuccessExit()) {
                    return failClosedFromProbe(ss, "Cannot read /proc/net/tcp or execute ss -tlpn.",
                            "Verify /proc permissions or iproute2 installation.");
                }
                List<String> risky = new ArrayList<>();
                for (String line : ss.stdout().split("\\R")) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty() || trimmed.startsWith("State") || trimmed.startsWith("Netid")) {
                        continue;
                    }
                    String[] cols = trimmed.split("\\s+");
                    if (cols.length < 4) {
                        continue;
                    }
                    String local = cols[3];
                    int lastColon = local.lastIndexOf(':');
                    if (lastColon <= 0) {
                        continue;
                    }
                    String ip = local.substring(0, lastColon).replace("[", "").replace("]", "");
                    int pct = ip.indexOf('%');
                    if (pct >= 0) {
                        ip = ip.substring(0, pct);
                    }
                    try {
                        int port = Integer.parseInt(local.substring(lastColon + 1));
                        inspectListeningPort(ip, port, OsPlatform.LINUX, risky);
                    } catch (NumberFormatException ignored) {
                    }
                }
                if (risky.isEmpty()) {
                    return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                            "No dangerous cleartext ports listening via ss -tlpn.", ss.stdout().trim()));
                }
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "Cleartext listening ports detected: " + risky, ss.stdout().trim(),
                        "Disable legacy cleartext services (FTP/Telnet/rsh/VNC)."));
            }

            Optional<String> udp4 = executor.readFileIfReadable(Path.of("/proc/net/udp"));
            Optional<String> udp6 = executor.readFileIfReadable(Path.of("/proc/net/udp6"));
            List<String> allListeners = new ArrayList<>();
            List<String> dangerous = new ArrayList<>();
            tcp4.ifPresent(content -> parseProcNetTcp(content, false, allListeners, dangerous));
            tcp6.ifPresent(content -> parseProcNetTcp(content, true, allListeners, dangerous));
            udp4.ifPresent(content -> parseProcNetUdp(content, false, allListeners, dangerous));
            udp6.ifPresent(content -> parseProcNetUdp(content, true, allListeners, dangerous));

            String evidence = "Listening sockets (" + allListeners.size() + "): " + allListeners;
            if (dangerous.isEmpty()) {
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "Zero cleartext or network-exposed DB ports across " + allListeners.size() + " listening sockets.",
                        evidence));
            }
            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "Exposed cleartext or non-loopback DB port(s): " + String.join(", ", dangerous),
                    evidence,
                    "Disable cleartext daemons (21/23/69/161/512-514/5900-5909) and bind DB ports strictly to loopback."));
        }
        return unsupportedPlatformOutcome();
    }

    static void parseProcNetTcp(String content, boolean ipv6, List<String> allListeners, List<String> dangerous) {
        if (content == null || content.isBlank()) {
            return;
        }
        String[] lines = content.split("\n");
        for (int i = 1; i < lines.length; i++) {
            String trimmed = lines[i].trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] cols = trimmed.split("\\s+");
            if (cols.length < 4) {
                continue;
            }
            // st == "0A" represents TCP_LISTEN in Linux kernel /proc/net/tcp
            if (!"0A".equalsIgnoreCase(cols[3])) {
                continue;
            }
            int colonIdx = cols[1].lastIndexOf(':');
            if (colonIdx <= 0) {
                continue;
            }
            String hexIp = cols[1].substring(0, colonIdx);
            String hexPort = cols[1].substring(colonIdx + 1);
            try {
                int port = Integer.parseInt(hexPort, 16);
                String decodedIp = decodeProcHexIp(hexIp, ipv6);
                allListeners.add(decodedIp + ":" + port);
                inspectListeningPort(decodedIp, port, OsPlatform.LINUX, dangerous);
            } catch (NumberFormatException ignored) {
            }
        }
    }

    static void parseProcNetUdp(String content, boolean ipv6, List<String> allListeners, List<String> dangerous) {
        if (content == null || content.isBlank()) {
            return;
        }
        Set<Integer> trackedUdpPorts = Set.of(69, 161, 514);
        String[] lines = content.split("\n");
        for (int i = 1; i < lines.length; i++) {
            String trimmed = lines[i].trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] cols = trimmed.split("\\s+");
            if (cols.length < 4) {
                continue;
            }
            // Unconnected bound UDP listeners have remote port 0000 (st == "07" in /proc/net/udp)
            if (!cols[2].endsWith(":0000")) {
                continue;
            }
            int colonIdx = cols[1].lastIndexOf(':');
            if (colonIdx <= 0) {
                continue;
            }
            String hexIp = cols[1].substring(0, colonIdx);
            String hexPort = cols[1].substring(colonIdx + 1);
            try {
                int port = Integer.parseInt(hexPort, 16);
                if (!trackedUdpPorts.contains(port)) {
                    continue;
                }
                String decodedIp = decodeProcHexIp(hexIp, ipv6);
                allListeners.add("udp:" + decodedIp + ":" + port);
                if ((port == 514 || port == 161) && isLoopbackAddress(decodedIp)) {
                    continue;
                }
                dangerous.add("udp/" + decodedIp + ":" + port + " (cleartext UDP)");
            } catch (NumberFormatException ignored) {
            }
        }
    }

    private static boolean isVncPort(int port) {
        return port >= 5900 && port <= 5909;
    }

    private static String decodeProcHexIp(String hexIp, boolean ipv6) {
        if (!ipv6 && hexIp.length() == 8) {
            long val = Long.parseLong(hexIp, 16);
            // Linux /proc/net/tcp stores IPv4 in host/little-endian byte order on x86/arm64 LE
            int b1 = (int) (val & 0xFF);
            int b2 = (int) ((val >> 8) & 0xFF);
            int b3 = (int) ((val >> 16) & 0xFF);
            int b4 = (int) ((val >> 24) & 0xFF);
            return b1 + "." + b2 + "." + b3 + "." + b4;
        }
        if (ipv6 && "00000000000000000000000000000000".equalsIgnoreCase(hexIp)) {
            return "::";
        }
        if (ipv6 && hexIp.length() == 32 && hexIp.regionMatches(true, 0, "0000000000000000FFFF0000", 0, 24)) {
            long val = Long.parseLong(hexIp.substring(24, 32), 16);
            int b1 = (int) (val & 0xFF);
            int b2 = (int) ((val >> 8) & 0xFF);
            int b3 = (int) ((val >> 16) & 0xFF);
            int b4 = (int) ((val >> 24) & 0xFF);
            return "::ffff:" + b1 + "." + b2 + "." + b3 + "." + b4;
        }
        if (ipv6 && "00000000000000000000000001000000".equalsIgnoreCase(hexIp)) {
            return "::1";
        }
        return hexIp;
    }

    private static void inspectListeningPort(String addr, int port, OsPlatform platform, List<String> dangerous) {
        if (port <= 0) {
            return;
        }
        String normalizedAddr = addr == null ? "" : addr.trim();
        int pct = normalizedAddr.indexOf('%');
        if (pct >= 0) {
            normalizedAddr = normalizedAddr.substring(0, pct);
        }
        if (isVncPort(port)) {
            if (!isLoopbackAddress(normalizedAddr)) {
                dangerous.add(normalizedAddr + ":" + port + " (exposed VNC)");
            }
            return;
        }
        Set<Integer> cleartextSet = (platform == OsPlatform.WINDOWS) ? WINDOWS_CLEARTEXT_PORTS : LINUX_CLEARTEXT_PORTS;
        if (cleartextSet.contains(port)) {
            if ((port == 514 || port == 161) && isLoopbackAddress(normalizedAddr)) {
                return;
            }
            dangerous.add(normalizedAddr + ":" + port + " (cleartext/legacy)");
            return;
        }
        if (!normalizedAddr.isEmpty() && !isLoopbackAddress(normalizedAddr) && EXPOSED_DB_PORTS.contains(port)) {
            dangerous.add(normalizedAddr + ":" + port + " (non-loopback DB)");
        }
    }

    static boolean isLoopbackAddress(String addr) {
        if (addr == null || addr.isBlank()) {
            return false;
        }
        String lower = addr.trim().toLowerCase(Locale.ROOT);
        return lower.startsWith("127.")
                || "::1".equals(lower)
                || lower.startsWith("::ffff:127.")
                || "localhost".equals(lower);
    }

    private Optional<Set<Integer>> readLinuxNonLoopbackListeningPorts() {
        Optional<String> tcp4 = executor.readFileIfReadable(Path.of("/proc/net/tcp"));
        Optional<String> tcp6 = executor.readFileIfReadable(Path.of("/proc/net/tcp6"));
        Set<Integer> ports = new LinkedHashSet<>();
        if (tcp4.isEmpty() && tcp6.isEmpty()) {
            CommandProbeResult ss = executor.executeCommand(List.of("ss", "-tlpn"), DEFAULT_TIMEOUT);
            if (ss == null || !ss.isSuccessExit()) {
                return Optional.empty();
            }
            for (String line : ss.stdout().split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("State") || trimmed.startsWith("Netid")) {
                    continue;
                }
                String[] cols = trimmed.split("\\s+");
                if (cols.length < 4) {
                    continue;
                }
                String local = cols[3];
                int lastColon = local.lastIndexOf(':');
                if (lastColon <= 0) {
                    continue;
                }
                String ip = local.substring(0, lastColon).replace("[", "").replace("]", "");
                int pct = ip.indexOf('%');
                if (pct >= 0) {
                    ip = ip.substring(0, pct);
                }
                if (isLoopbackAddress(ip)) {
                    continue;
                }
                try {
                    ports.add(Integer.parseInt(local.substring(lastColon + 1)));
                } catch (NumberFormatException ignored) {
                }
            }
            return Optional.of(ports);
        }

        List<String> listeners = new ArrayList<>();
        List<String> dummy = new ArrayList<>();
        tcp4.ifPresent(c -> parseProcNetTcp(c, false, listeners, dummy));
        tcp6.ifPresent(c -> parseProcNetTcp(c, true, listeners, dummy));
        for (String l : listeners) {
            int idx = l.lastIndexOf(':');
            if (idx > 0) {
                String addr = l.substring(0, idx);
                if (isLoopbackAddress(addr)) {
                    continue;
                }
                try {
                    ports.add(Integer.parseInt(l.substring(idx + 1)));
                } catch (NumberFormatException ignored) {
                }
            }
        }
        return Optional.of(ports);
    }

    // ==================== R15: Browser Extensions ====================

    private ProbeOutcome evaluateR15() {
        BrowserAuditSummary summary = browserAuditService.auditInstalledBrowsers();
        StringBuilder ev = new StringBuilder();
        ev.append("Profiles scanned: ").append(summary.profilesScanned())
                .append(" | Total extensions: ").append(summary.totalExtensions())
                .append(" | High-risk: ").append(summary.highRiskCount())
                .append(" | Sideloaded/unpacked: ").append(summary.sideloadedCount()).append("\n");
        for (BrowserExtensionFinding f : summary.findings()) {
            if (!"LOW".equals(f.riskSeverity())) {
                ev.append(" - [").append(f.riskSeverity()).append("]")
                        .append(f.enabled() ? " " : " [DISABLED] ")
                        .append(f.browser()).append("/").append(f.profile())
                        .append(" :: ").append(f.name()).append(" (").append(f.extensionId()).append(")")
                        .append(" perms=").append(f.highRiskPermissions()).append("\n");
            }
        }
        if (!summary.errors().isEmpty()) {
            ev.append("Parse notes: ").append(String.join("; ", summary.errors()));
        }

        if (summary.sideloadedCount() > 0 || summary.highRiskCount() >= 3) {
            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "High-risk browser attack surface: " + summary.sideloadedCount() + " sideloaded, "
                            + summary.highRiskCount() + " high-risk extension(s).",
                    ev.toString().trim(),
                    "Remove unpacked/sideloaded extensions and enforce an enterprise ExtensionInstallAllowlist."));
        }
        if (summary.highRiskCount() > 0) {
            return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                    summary.highRiskCount() + " high-risk browser extension(s) require permission review.",
                    ev.toString().trim(),
                    "Audit extensions requesting <all_urls>, debugger, cookies, or nativeMessaging."));
        }
        if (summary.profilesScanned() == 0) {
            return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                    "No Chrome/Chromium/Edge/Firefox user profiles found in standard user directories.",
                    ev.toString().trim(),
                    "Verify browser profiles if browsers are installed in custom paths."));
        }
        return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                "Audited " + summary.totalExtensions() + " extension(s) across " + summary.profilesScanned()
                        + " profile(s): no sideloaded or critical-risk extensions found.",
                ev.toString().trim()));
    }

    // ==================== Shared Fail-Closed & Parsing Helpers ====================

    private ProbeOutcome failClosedFromProbe(CommandProbeResult probe, String summary, String remediation) {
        String errCode = switch (probe.status()) {
            case INSUFFICIENT_PRIVILEGES -> "INSUFFICIENT_PRIVILEGES";
            case TOOL_MISSING -> "TOOL_MISSING";
            case TIMEOUT -> "TIMEOUT";
            default -> "PROBE_ERROR_" + probe.exitCode();
        };
        String evidence = "ProbeStatus=" + probe.status()
                + ", exitCode=" + probe.exitCode()
                + (probe.stderr().isBlank() ? "" : "\nstderr: " + probe.stderr().trim())
                + (probe.stdout().isBlank() ? "" : "\nstdout: " + probe.stdout().trim());
        return new ProbeOutcome(probe.status(), new CheckResult.ExecutionError(
                errCode,
                summary + " (" + probe.detailMessage() + ")",
                evidence,
                remediation));
    }

    private ProbeOutcome parseErrorOutcome(String context, String stdout, Exception e) {
        return new ProbeOutcome(ProbeStatus.ERROR, new CheckResult.ExecutionError(
                "PARSE_ERROR",
                "Fail-closed: malformed probe output for " + context,
                e.getMessage() + "\nRaw output: " + stdout,
                "Verify OS tool version and output schema."));
    }

    private ProbeOutcome unsupportedPlatformOutcome() {
        return new ProbeOutcome(ProbeStatus.ERROR, new CheckResult.ExecutionError(
                "UNSUPPORTED_OS",
                "Unsupported operating system: " + executor.currentPlatform(),
                System.getProperty("os.name", "unknown"),
                "Run ORMVAA Cyber Audit on Windows 10/11 or Linux."));
    }

    private static final Pattern SUDOERS_NOPASSWD = Pattern.compile("(?<![A-Za-z0-9_!])NOPASSWD(?![A-Za-z0-9_])");
    private static final Pattern SUDOERS_NOAUTH = Pattern.compile("(?i)(?<![A-Za-z0-9_])!authenticate(?![A-Za-z0-9_])");
    private static final Pattern SUDOERS_USE_PTY_OFF = Pattern.compile("(?i)(?<![A-Za-z0-9_])!use_pty(?![A-Za-z0-9_])");
    private static final Pattern SUDOERS_USE_PTY_ON = Pattern.compile("(?i)(?<![A-Za-z0-9_!])use_pty(?![A-Za-z0-9_])");
    private static final Pattern SUDOERS_DEFAULTS_SCOPE = Pattern.compile("(?i)^Defaults([:@!>]\\S+)?\\b");
    private static final Pattern SUDOERS_TIMESTAMP_TIMEOUT = Pattern.compile("(?i)(?<![A-Za-z0-9_])timestamp_timeout\\s*=\\s*(-?\\d+(?:\\.\\d+)?)");
    private static final Pattern SUDOERS_DIRECT_USER = Pattern.compile(
            "^(#[0-9]{1,10}|[a-zA-Z_][a-zA-Z0-9._@-]{0,63})\\s+[A-Za-z0-9._,!*+-]+\\s*=");
    private static final Pattern SUDOERS_GROUP_GRANT = Pattern.compile(
            "^%([a-zA-Z_][a-zA-Z0-9._@-]{0,63})\\s+[A-Za-z0-9._,!*+-]+\\s*=");
    private static final Pattern SUDOERS_USER_ALIAS = Pattern.compile(
            "(?i)^User_Alias\\s+[A-Z0-9_]+\\s*=\\s*(.+)$");
    private static final Pattern SUDOERS_INCLUDE_DIRECTIVE = Pattern.compile(
            "^\\s*[#@](includedir|include)\\s+(.+?)\\s*$", Pattern.CASE_INSENSITIVE);
    private static final int MAX_SUDOERS_FILES = 128;
    private static final int MAX_SUDOERS_DEPTH = 16;
    private static final Set<String> SUDOERS_KEYWORDS = Set.of(
            "root", "defaults", "user_alias", "runas_alias", "host_alias", "cmnd_alias");
    private static final Pattern APT_SECURITY_POCKET = Pattern.compile("(?i)(?:^|[\\s/:,])(?:[a-z0-9._+-]+-)?security(?:[\\s/,:.)\\]]|$)");

    private static List<String> buildGetentGroupArgs(Set<String> groups) {
        List<String> args = new ArrayList<>(groups.size() + 2);
        args.add("getent");
        args.add("group");
        args.addAll(groups);
        return List.copyOf(args);
    }

    private record SudoersScan(
            List<String> nopasswd,
            List<String> noAuth,
            List<String> usePty,
            List<String> disabledUsePty,
            Boolean effectiveUsePty,
            boolean hasScopedPtyDisable,
            Double effectiveTimestampTimeout,
            Set<String> directUsers,
            Set<String> sudoGroups,
            List<Path> unreadableFiles) {
    }

    /** Per sudoers(5), #includedir /etc/sudoers.d ignores filenames containing '.' or ending with '~' and README. */
    static boolean isActiveSudoersDropIn(Path path) {
        if (path == null || path.getFileName() == null) {
            return false;
        }
        String name = path.getFileName().toString();
        return !name.isEmpty()
                && !"README".equals(name)
                && !name.contains(".")
                && !name.endsWith("~");
    }

    static boolean isAptSecurityUpgradeLine(String line) {
        if (line == null || !line.startsWith("Inst ")) {
            return false;
        }
        int openParen = line.lastIndexOf('(');
        int closeParen = line.lastIndexOf(')');
        if (openParen < 0 || closeParen <= openParen) {
            return false;
        }
        String meta = line.substring(openParen + 1, closeParen);
        return APT_SECURITY_POCKET.matcher(meta).find();
    }

    static boolean isAptListUpgradableLine(String line) {
        return line != null && line.contains("[upgradable from:");
    }

    static boolean isAptListSecurityUpgradeLine(String line) {
        if (!isAptListUpgradableLine(line)) {
            return false;
        }
        return APT_SECURITY_POCKET.matcher(line).find()
                || line.toLowerCase(Locale.ROOT).contains("-security");
    }

    private record AptPendingSnapshot(
            String source,
            long totalInstalls,
            List<String> securityLines,
            boolean truncated,
            ProbeOutcome probeFailure) {
    }

    /**
     * Prefer {@code apt list --upgradable}: on rolling hosts {@code apt-get -s dist-upgrade}
     * can take well over a minute. Fall back to the dist-upgrade simulation, and if that
     * times out with partial {@code Inst} lines, score those instead of failing closed.
     */
    private AptPendingSnapshot probeAptPendingPackages() {
        CommandProbeResult listed = executor.executeCommand(
                List.of("apt", "list", "--upgradable"), PATCH_PROBE_TIMEOUT);
        if (listed != null && listed.isSuccessExit()) {
            List<String> lines = listed.stdout().lines()
                    .filter(AuditEvaluatorService::isAptListUpgradableLine)
                    .toList();
            List<String> security = lines.stream()
                    .filter(AuditEvaluatorService::isAptListSecurityUpgradeLine)
                    .toList();
            return new AptPendingSnapshot("apt list --upgradable", lines.size(), security, false, null);
        }

        CommandProbeResult apt = executor.executeCommand(
                List.of("apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade"), PATCH_PROBE_TIMEOUT);
        boolean truncated = apt != null && apt.status() == ProbeStatus.TIMEOUT
                && apt.stdout() != null
                && apt.stdout().lines().anyMatch(l -> l.startsWith("Inst "));
        if (apt == null || (!apt.isSuccessExit() && !truncated)) {
            ProbeOutcome failure = failClosedFromProbe(
                    apt == null
                            ? CommandProbeResult.error(-1, "", "", "apt probe returned no result")
                            : apt,
                    "apt-get simulation failed.",
                    "Run `sudo apt-get update && sudo apt-get dist-upgrade`.");
            return new AptPendingSnapshot("dist-upgrade", 0, List.of(), false, failure);
        }
        List<String> secInstalls = apt.stdout().lines()
                .filter(AuditEvaluatorService::isAptSecurityUpgradeLine)
                .toList();
        long totalInstalls = apt.stdout().lines().filter(l -> l.startsWith("Inst ")).count();
        return new AptPendingSnapshot("dist-upgrade", totalInstalls, secInstalls, truncated, null);
    }

    static String stripInlineHashComment(String line) {
        if (line == null || line.isEmpty()) {
            return "";
        }
        boolean inSingle = false;
        boolean inDouble = false;
        boolean escaped = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (escaped) {
                escaped = false;
                continue;
            }
            if (c == '\\') {
                escaped = true;
                continue;
            }
            if (c == '\'' && !inDouble) {
                inSingle = !inSingle;
            } else if (c == '"' && !inSingle) {
                inDouble = !inDouble;
            } else if (c == '#' && !inSingle && !inDouble) {
                return line.substring(0, i);
            }
        }
        return line;
    }

    /**
     * Sudoers-aware comment stripper per sudoers(5): preserves numeric UID/GID specs
     * ({@code #1000}, {@code %#1000}, {@code (#0)}) while stripping actual {@code #} comments.
     */
    static String stripSudoersComment(String line) {
        if (line == null || line.isEmpty()) {
            return "";
        }
        boolean inSingle = false;
        boolean inDouble = false;
        boolean escaped = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (escaped) {
                escaped = false;
                continue;
            }
            if (c == '\\') {
                escaped = true;
                continue;
            }
            if (c == '\'' && !inDouble) {
                inSingle = !inSingle;
            } else if (c == '"' && !inSingle) {
                inDouble = !inDouble;
            } else if (c == '#' && !inSingle && !inDouble) {
                if (isSudoersNumericIdAt(line, i)) {
                    continue;
                }
                return line.substring(0, i);
            }
        }
        return line;
    }

    private static boolean isSudoersNumericIdAt(String line, int hashIndex) {
        if (hashIndex > 0) {
            char prev = line.charAt(hashIndex - 1);
            if (!Character.isWhitespace(prev)
                    && prev != '%' && prev != '(' && prev != ',' && prev != ':' && prev != '!' && prev != '=' && prev != '+') {
                return false;
            }
        }
        int pos = hashIndex + 1;
        int digits = 0;
        while (pos < line.length() && line.charAt(pos) >= '0' && line.charAt(pos) <= '9') {
            pos++;
            digits++;
        }
        if (digits == 0) {
            return false;
        }
        if (pos == line.length()) {
            return true;
        }
        char next = line.charAt(pos);
        return Character.isWhitespace(next) || next == ')' || next == ',' || next == ':' || next == '=' || next == '/';
    }

    private static Path resolveSudoersIncludePath(Path currentFile, String rawTarget) {
        if (rawTarget == null || rawTarget.isBlank()) {
            return null;
        }
        String trimmed = rawTarget.trim();
        String pathSpec;
        if (trimmed.startsWith("\"") && trimmed.length() >= 2) {
            int endQuote = trimmed.indexOf('"', 1);
            pathSpec = endQuote > 1 ? trimmed.substring(1, endQuote) : trimmed.substring(1);
        } else {
            int ws = -1;
            for (int i = 0; i < trimmed.length(); i++) {
                if (Character.isWhitespace(trimmed.charAt(i))) {
                    ws = i;
                    break;
                }
            }
            pathSpec = ws > 0 ? trimmed.substring(0, ws) : trimmed;
        }
        if (pathSpec.isBlank()) {
            return null;
        }
        try {
            Path p = Path.of(pathSpec);
            if (!p.isAbsolute() && !pathSpec.startsWith("/")) {
                Path base = (currentFile != null && currentFile.getParent() != null)
                        ? currentFile.getParent()
                        : Path.of("/etc");
                p = base.resolve(p);
            }
            return p.normalize();
        } catch (InvalidPathException e) {
            return null;
        }
    }

    private static final class SudoersAccumulator {
        final List<String> nopasswd = new ArrayList<>();
        final List<String> noAuth = new ArrayList<>();
        final List<String> usePty = new ArrayList<>();
        final List<String> disabledUsePty = new ArrayList<>();
        final Set<String> directUsers = new LinkedHashSet<>();
        final Set<String> sudoGroups = new LinkedHashSet<>();
        final java.util.Map<String, List<String>> userAliases = new java.util.HashMap<>();
        final java.util.Map<String, Boolean> scopedUsePty = new java.util.HashMap<>();
        final Set<Path> unreadable = new LinkedHashSet<>();
        final Set<Path> visitedFiles = new HashSet<>();
        final Set<Path> visitedDirs = new HashSet<>();
        Boolean effectiveUsePty = null;
        Double effectiveTimestampTimeout = null;
    }

    private void visitSudoersDirectory(Path directory, SudoersAccumulator acc, int depth) {
        if (depth > MAX_SUDOERS_DEPTH) {
            return;
        }
        Path normDir = directory.normalize();
        if (!acc.visitedDirs.add(normDir)) {
            return;
        }
        if (executor.isDirectoryUnreadable(normDir)) {
            acc.unreadable.add(normDir);
            return;
        }
        for (Path dropIn : executor.listDirectoryFiles(normDir)) {
            if (isActiveSudoersDropIn(dropIn)) {
                visitSudoersFile(dropIn.normalize(), acc, depth + 1, false, true);
            }
        }
    }

    private void visitSudoersFile(
            Path file,
            SudoersAccumulator acc,
            int depth,
            boolean isMainSudoers,
            boolean fromDirectoryListing) {
        if (depth > MAX_SUDOERS_DEPTH || acc.visitedFiles.size() >= MAX_SUDOERS_FILES || !acc.visitedFiles.add(file)) {
            return;
        }
        if (isMainSudoers && !executor.fileExists(file)) {
            acc.unreadable.add(file);
            return;
        }
        Optional<String> content = executor.readFileIfReadable(file);
        if (content.isEmpty()) {
            // In sudoers(5), an #include of a missing file is non-fatal; only record unreadable when
            // the file is main /etc/sudoers, came from a directory listing, or exists on disk.
            if (isMainSudoers || fromDirectoryListing || executor.fileExists(file)) {
                acc.unreadable.add(file);
            }
            return;
        }
        for (String rawLine : content.get().split("\\R")) {
            Matcher includeMatcher = SUDOERS_INCLUDE_DIRECTIVE.matcher(rawLine);
            if (includeMatcher.matches()) {
                String directive = includeMatcher.group(1).toLowerCase(Locale.ROOT);
                Path incPath = resolveSudoersIncludePath(file, includeMatcher.group(2));
                if (incPath != null) {
                    if ("includedir".equals(directive)) {
                        visitSudoersDirectory(incPath, acc, depth + 1);
                    } else {
                        visitSudoersFile(incPath, acc, depth + 1, false, false);
                    }
                }
                continue;
            }
            String trimmed = stripSudoersComment(rawLine).trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String entry = file.getFileName() + ": " + trimmed;
            if (SUDOERS_NOPASSWD.matcher(trimmed).find()) {
                acc.nopasswd.add(entry);
            }
            if (SUDOERS_NOAUTH.matcher(trimmed).find()) {
                acc.noAuth.add(entry);
            }
            Matcher aliasMatcher = SUDOERS_USER_ALIAS.matcher(trimmed);
            if (aliasMatcher.matches()) {
                for (String aliasDef : trimmed.substring(10).split(":")) {
                    int eq = aliasDef.indexOf('=');
                    if (eq > 0) {
                        String aliasName = aliasDef.substring(0, eq).trim();
                        List<String> members = new ArrayList<>();
                        for (String tok : aliasDef.substring(eq + 1).split(",")) {
                            String m = tok.trim();
                            if (!m.isEmpty() && !m.startsWith("!") && !"root".equals(m)) {
                                members.add(m);
                            }
                        }
                        acc.userAliases.put(aliasName, members);
                    }
                }
            }
            Matcher grpMatcher = SUDOERS_GROUP_GRANT.matcher(trimmed);
            if (grpMatcher.find()) {
                acc.sudoGroups.add(grpMatcher.group(1));
            }
            Matcher userMatcher = SUDOERS_DIRECT_USER.matcher(trimmed);
            if (userMatcher.find()) {
                String candidate = userMatcher.group(1);
                if (!SUDOERS_KEYWORDS.contains(candidate.toLowerCase(Locale.ROOT))) {
                    List<String> expandedAlias = acc.userAliases.get(candidate);
                    if (expandedAlias != null) {
                        for (String m : expandedAlias) {
                            if (m.startsWith("%") && m.length() > 1) {
                                acc.sudoGroups.add(m.substring(1));
                            } else {
                                acc.directUsers.add(m);
                            }
                        }
                    } else {
                        acc.directUsers.add(candidate);
                    }
                }
            }
            Matcher defaultsMatcher = SUDOERS_DEFAULTS_SCOPE.matcher(trimmed);
            String defaultsScope = defaultsMatcher.find() ? defaultsMatcher.group(1) : null;
            Matcher timeoutMatcher = SUDOERS_TIMESTAMP_TIMEOUT.matcher(trimmed);
            while (timeoutMatcher.find()) {
                try {
                    double val = Double.parseDouble(timeoutMatcher.group(1));
                    if (acc.effectiveTimestampTimeout == null
                            || val < 0.0
                            || (acc.effectiveTimestampTimeout >= 0.0 && (defaultsScope == null || val > acc.effectiveTimestampTimeout))) {
                        acc.effectiveTimestampTimeout = val;
                    }
                } catch (NumberFormatException ignored) {
                }
            }
            boolean hasOff = SUDOERS_USE_PTY_OFF.matcher(trimmed).find();
            boolean hasOn = SUDOERS_USE_PTY_ON.matcher(trimmed).find();
            if (hasOff) {
                acc.disabledUsePty.add(entry);
                if (defaultsScope != null && !defaultsScope.isBlank()) {
                    acc.scopedUsePty.put(defaultsScope, Boolean.FALSE);
                } else {
                    acc.effectiveUsePty = Boolean.FALSE;
                }
            } else if (hasOn) {
                acc.usePty.add(entry);
                if (defaultsScope != null && !defaultsScope.isBlank()) {
                    acc.scopedUsePty.put(defaultsScope, Boolean.TRUE);
                } else {
                    acc.effectiveUsePty = Boolean.TRUE;
                }
            }
        }
    }

    private SudoersScan scanSudoers() {
        SudoersAccumulator acc = new SudoersAccumulator();
        Path mainSudoers = Path.of("/etc/sudoers");
        visitSudoersFile(mainSudoers, acc, 0, true, false);
        // Fallback scan of /etc/sudoers.d when /etc/sudoers did not explicitly reference it via @includedir
        visitSudoersDirectory(Path.of("/etc/sudoers.d"), acc, 0);
        boolean scopedDisable = acc.scopedUsePty.values().stream().anyMatch(Boolean.FALSE::equals);
        return new SudoersScan(
                acc.nopasswd,
                acc.noAuth,
                acc.usePty,
                acc.disabledUsePty,
                acc.effectiveUsePty,
                scopedDisable,
                acc.effectiveTimestampTimeout,
                acc.directUsers,
                acc.sudoGroups,
                new ArrayList<>(acc.unreadable));
    }

    private static boolean isTruthyEnabled(JsonNode node) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return false;
        }
        if (node.isBoolean()) {
            return node.asBoolean();
        }
        if (node.isNumber()) {
            return node.asInt() == 1; // NetSecurity GpoBoolean: True=1
        }
        return "true".equalsIgnoreCase(node.asText(""));
    }

    /** NetSecurity.Action: NotConfigured=0, Allow=2, Block=4 (or string names). */
    private static boolean isInboundActionAllow(JsonNode node) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return false;
        }
        if (node.isNumber()) {
            return node.asInt() == 2;
        }
        return "allow".equalsIgnoreCase(node.asText(""));
    }

    /** SecurityCenter2 productState: bits 12-15 are the product state (1 = on / active). */
    static boolean isSecurityCenterProductActive(long productState) {
        return ((productState >> 12) & 0xF) == 1;
    }

    /** SecurityCenter2 productState: bits 4-7 are the signature status (0 = up to date). */
    static boolean isSecurityCenterProductUpToDate(long productState) {
        return ((productState >> 4) & 0xF) == 0;
    }

    /**
     * Parses GSettings values such as {@code uint32 300}. The first digit run in
     * {@code uint32} is the type width, not the idle-delay, so the typed form is
     * matched before any bare integer fallback.
     */
    static int extractUint32(String text) {
        if (text == null || text.isBlank()) {
            return -1;
        }
        String trimmed = text.trim();
        Matcher typed = Pattern.compile("(?i)\\buint32\\s+(\\d+)\\b").matcher(trimmed);
        if (typed.find()) {
            return parseIntSafe(typed.group(1), -1);
        }
        Matcher bare = Pattern.compile("(\\d+)").matcher(trimmed);
        String last = null;
        while (bare.find()) {
            last = bare.group(1);
        }
        return last == null ? -1 : parseIntSafe(last, -1);
    }

    private static int parseIntSafe(String text, int fallback) {
        try {
            return Integer.parseInt(text.trim());
        } catch (Exception e) {
            return fallback;
        }
    }

    /** Last-assignment-wins parser for key = int configs (e.g. pwquality.conf + pwquality.conf.d/*.conf). */
    private static int parseConfInt(String content, String key, int fallback) {
        if (content == null || content.isEmpty()) {
            return fallback;
        }
        Pattern p = Pattern.compile("(?m)^\\s*" + Pattern.quote(key) + "\\s*=\\s*(-?\\d+)");
        Matcher m = p.matcher(content);
        int result = fallback;
        while (m.find()) {
            result = parseIntSafe(m.group(1), result);
        }
        return result;
    }

    private static int parseWhitespaceConfInt(String content, String key, int fallback) {
        if (content == null || content.isEmpty()) {
            return fallback;
        }
        Pattern p = Pattern.compile("(?m)^\\s*" + Pattern.quote(key) + "\\s+(\\d+)");
        Matcher m = p.matcher(content);
        int result = fallback;
        while (m.find()) {
            result = parseIntSafe(m.group(1), result);
        }
        return result;
    }

    static int parseInlinePamFaillockDeny(String activePamContent) {
        if (activePamContent == null || activePamContent.isBlank()) {
            return -1;
        }
        int parsed = -1;
        for (String line : activePamContent.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            if (trimmed.contains("pam_faillock.so") || trimmed.contains("pam_tally2.so")) {
                Matcher m = Pattern.compile("\\bdeny=(\\d+)").matcher(trimmed);
                if (m.find()) {
                    parsed = parseIntSafe(m.group(1), parsed);
                }
            }
        }
        return parsed;
    }

    static int parseInlinePamMinlen(String pamContent) {
        if (pamContent == null || pamContent.isBlank()) {
            return -1;
        }
        int parsed = -1;
        for (String line : pamContent.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            if (trimmed.contains("pam_pwquality.so") || trimmed.contains("pam_cracklib.so")) {
                Matcher m = Pattern.compile("\\bminlen=(\\d+)").matcher(trimmed);
                if (m.find()) {
                    parsed = parseIntSafe(m.group(1), parsed);
                }
            }
        }
        return parsed;
    }

    record NftPolicyCoverage(boolean ipv4Enforced, boolean ipv6Enforced) {
    }

    static boolean hasEnforcingNftInputPolicy(String ruleset) {
        NftPolicyCoverage cov = analyzeNftInputPolicy(ruleset);
        return cov.ipv4Enforced() && cov.ipv6Enforced();
    }

    static NftPolicyCoverage analyzeNftInputPolicy(String ruleset) {
        if (ruleset == null || ruleset.isBlank()) {
            return new NftPolicyCoverage(false, false);
        }
        boolean v4 = false;
        boolean v6 = false;
        String currentFamily = "ip";
        int tableBraceDepth = 0;
        boolean inChain = false;
        int chainBraceDepth = 0;
        StringBuilder chainBody = new StringBuilder();
        Pattern tableHeader = Pattern.compile("^table\\s+(?:(inet|ip6|ip|arp|bridge|netdev)\\s+)?\\S+\\s*\\{",
                Pattern.CASE_INSENSITIVE);

        for (String raw : ruleset.split("\n")) {
            String line = stripInlineHashComment(raw).trim();
            if (line.isEmpty()) {
                continue;
            }
            if (!inChain) {
                Matcher tm = tableHeader.matcher(line);
                if (tm.find()) {
                    currentFamily = tm.group(1) == null ? "ip" : tm.group(1).toLowerCase(Locale.ROOT);
                    tableBraceDepth = countChar(line, '{') - countChar(line, '}');
                    continue;
                }
                if (line.startsWith("chain ") && line.contains("{")) {
                    inChain = true;
                    chainBraceDepth = countChar(line, '{') - countChar(line, '}');
                    tableBraceDepth += chainBraceDepth;
                    chainBody.setLength(0);
                    chainBody.append(line).append("\n");
                    if (chainBraceDepth <= 0) {
                        inChain = false;
                        if (isEnforcingNftInputChain(chainBody.toString())) {
                            if ("inet".equals(currentFamily)) {
                                v4 = true;
                                v6 = true;
                            } else if ("ip".equals(currentFamily)) {
                                v4 = true;
                            } else if ("ip6".equals(currentFamily)) {
                                v6 = true;
                            }
                        }
                    }
                    continue;
                }
                tableBraceDepth += countChar(line, '{') - countChar(line, '}');
                if (tableBraceDepth <= 0) {
                    tableBraceDepth = 0;
                    currentFamily = "ip";
                }
            } else {
                chainBody.append(line).append("\n");
                int delta = countChar(line, '{') - countChar(line, '}');
                chainBraceDepth += delta;
                tableBraceDepth += delta;
                if (chainBraceDepth <= 0) {
                    inChain = false;
                    if (isEnforcingNftInputChain(chainBody.toString())) {
                        if ("inet".equals(currentFamily)) {
                            v4 = true;
                            v6 = true;
                        } else if ("ip".equals(currentFamily)) {
                            v4 = true;
                        } else if ("ip6".equals(currentFamily)) {
                            v6 = true;
                        }
                    }
                }
            }
        }
        return new NftPolicyCoverage(v4, v6);
    }

    private static int countChar(String s, char target) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == target) {
                n++;
            }
        }
        return n;
    }

    static long parseSystemdDurationSeconds(String value, long fallbackSeconds) {
        if (value == null || value.isBlank()) {
            return fallbackSeconds;
        }
        Matcher m = Pattern.compile("^\\s*(\\d+)\\s*([a-zA-Z]*)\\s*$").matcher(value);
        if (!m.matches()) {
            return fallbackSeconds;
        }
        long num;
        try {
            num = Long.parseLong(m.group(1));
        } catch (NumberFormatException e) {
            return fallbackSeconds;
        }
        String unit = m.group(2).toLowerCase(Locale.ROOT);
        return switch (unit) {
            case "", "s", "sec", "second", "seconds" -> num;
            case "m", "min", "minute", "minutes" -> num * 60L;
            case "h", "hr", "hour", "hours" -> num * 3600L;
            case "ms", "msec" -> num / 1000L;
            default -> fallbackSeconds;
        };
    }

    private static boolean isEnforcingNftInputChain(String block) {
        String stripped = stripCommentLines(block, '#')
                .replaceAll("comment\\s+\"[^\"]*\"", "")
                .toLowerCase(Locale.ROOT);
        if (!stripped.contains("hook input")) {
            return false;
        }
        // Reject chains that contain an unconditional or protocol-wide catch-all `accept` statement
        if (Pattern.compile("(?m)^\\s*(?:counter(?:\\s+packets\\s+\\d+\\s+bytes\\s+\\d+)?\\s+)?(?:(?:ip\\s+saddr\\s+0\\.0\\.0\\.0/0|ip6\\s+saddr\\s+::/0|(?:tcp|udp)\\s+dport\\s+1-65535|meta\\s+l4proto\\s*\\{?\\s*tcp(?:\\s*,\\s*udp)?\\s*\\}?)\\s+)?accept\\s*(?:counter\\b[^\\n]*)?;?\\s*$")
                .matcher(stripped).find()) {
            return false;
        }
        if (Pattern.compile("\\bpolicy\\s+(drop|reject)\\b").matcher(stripped).find()) {
            return true;
        }
        boolean hasStateful = stripped.contains("established") && stripped.contains("accept");
        boolean hasTerminalDrop = Pattern.compile("(?m)^\\s*(?:counter(?:\\s+packets\\s+\\d+\\s+bytes\\s+\\d+)?\\s+)?(drop|reject)\\b")
                .matcher(stripped).find();
        return hasStateful && hasTerminalDrop;
    }

    static boolean hasEnforcingIptablesInputPolicy(String rules) {
        if (rules == null || rules.isBlank()) {
            return false;
        }
        boolean policyDropOrReject = false;
        boolean hasInputDropRule = false;
        boolean hasEstablishedAccept = false;
        for (String raw : rules.split("\n")) {
            String line = raw.trim();
            if ("-P INPUT DROP".equals(line) || "-P INPUT REJECT".equals(line)) {
                policyDropOrReject = true;
            }
            // An unconditional or protocol-wide catch-all `-A INPUT [-p tcp|udp] -j ACCEPT` before any drop/reject rule leaves the host wide open
            if (!hasInputDropRule && ("-A INPUT -j ACCEPT".equals(line)
                    || line.startsWith("-A INPUT -j ACCEPT ")
                    || Pattern.compile("^-A\\s+INPUT\\s+(?:-p\\s+(?:tcp|udp|all)|-s\\s+(?:0\\.0\\.0\\.0/0|::/0))\\s+-j\\s+ACCEPT(?:\\s|$)").matcher(line).find())) {
                return false;
            }
            if (line.startsWith("-A INPUT") && (line.contains("ESTABLISHED") || line.contains("RELATED"))
                    && line.endsWith("-j ACCEPT")) {
                hasEstablishedAccept = true;
            }
            if (line.equals("-A INPUT -j DROP") || line.equals("-A INPUT -j REJECT")
                    || line.startsWith("-A INPUT -j DROP ") || line.startsWith("-A INPUT -j REJECT ")) {
                hasInputDropRule = true;
            }
        }
        return policyDropOrReject || (hasEstablishedAccept && hasInputDropRule);
    }

    private Optional<Instant> latestAptIndexModifiedTime() {
        // Only signals written by a successful `apt-get update` count: the periodic stamp and (In)Release files.
        // pkgcache.bin and the lists directory mtime change on local reads and must not mask a stale index.
        Instant latest = null;
        Optional<Instant> stamp = executor.fileLastModified(Path.of("/var/lib/apt/periodic/update-success-stamp"));
        if (stamp.isPresent()) {
            latest = stamp.get();
        }
        for (Path f : executor.listDirectoryFiles(Path.of("/var/lib/apt/lists"))) {
            String name = f.getFileName().toString();
            if (!(name.endsWith("_InRelease") || name.endsWith("_Release"))) {
                continue;
            }
            Optional<Instant> ts = executor.fileLastModified(f);
            if (ts.isPresent() && (latest == null || ts.get().isAfter(latest))) {
                latest = ts.get();
            }
        }
        if (latest == null) {
            // Fallback only when neither update-success-stamp nor InRelease/Release files exist
            latest = executor.fileLastModified(Path.of("/var/cache/apt/pkgcache.bin")).orElse(null);
        }
        return Optional.ofNullable(latest);
    }

    private Optional<Instant> latestZypperCacheModifiedTime() {
        Instant latest = null;
        for (Path p : List.of(Path.of("/var/cache/zypp/solv"), Path.of("/var/cache/zypp/raw"))) {
            Optional<Instant> ts = executor.fileLastModified(p);
            if (ts.isPresent() && (latest == null || ts.get().isAfter(latest))) {
                latest = ts.get();
            }
        }
        return Optional.ofNullable(latest);
    }

    enum LinuxDesktop {
        GNOME("GNOME"),
        KDE("KDE"),
        XFCE("XFCE"),
        MATE("MATE"),
        CINNAMON("Cinnamon"),
        UNKNOWN("unknown");

        final String label;

        LinuxDesktop(String label) {
            this.label = label;
        }
    }

    static LinuxDesktop classifyLinuxDesktop(String xdgCurrentDesktop, String desktopSession) {
        String combined = ((xdgCurrentDesktop == null ? "" : xdgCurrentDesktop) + " "
                + (desktopSession == null ? "" : desktopSession)).toLowerCase(Locale.ROOT);
        if (combined.contains("xfce")) {
            return LinuxDesktop.XFCE;
        }
        if (combined.contains("cinnamon")) {
            return LinuxDesktop.CINNAMON;
        }
        if (combined.contains("mate")) {
            return LinuxDesktop.MATE;
        }
        if (combined.contains("kde") || combined.contains("plasma")) {
            return LinuxDesktop.KDE;
        }
        if (combined.contains("gnome") || combined.contains("unity") || combined.contains("ubuntu")) {
            return LinuxDesktop.GNOME;
        }
        return LinuxDesktop.UNKNOWN;
    }

    private LinuxDesktop detectActiveLinuxDesktop() {
        String override = System.getProperty(LINUX_DESKTOP_PROPERTY);
        if (override != null && !override.isBlank()) {
            try {
                return LinuxDesktop.valueOf(override.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
                LinuxDesktop classified = classifyLinuxDesktop(override, override);
                if (classified != LinuxDesktop.UNKNOWN) {
                    return classified;
                }
            }
        }
        LinuxDesktop fromEnv = classifyLinuxDesktop(
                System.getenv("XDG_CURRENT_DESKTOP"), System.getenv("DESKTOP_SESSION"));
        if (fromEnv != LinuxDesktop.UNKNOWN) {
            return fromEnv;
        }
        CommandProbeResult xdg = executeDesktopSessionCommand(
                List.of("printenv", "XDG_CURRENT_DESKTOP"), Duration.ofSeconds(2));
        CommandProbeResult session = executeDesktopSessionCommand(
                List.of("printenv", "DESKTOP_SESSION"), Duration.ofSeconds(2));
        return classifyLinuxDesktop(
                xdg != null && xdg.exitCode() == 0 ? xdg.stdout() : "",
                session != null && session.exitCode() == 0 ? session.stdout() : "");
    }

    private ProbeOutcome evaluateGnomeLikeScreenLock(
            String desktopLabel, String screensaverSchema, String sessionSchema, boolean idleDelayInMinutes) {
        CommandProbeResult lockEnabled = executeDesktopSessionCommand(
                List.of("gsettings", "get", screensaverSchema, "lock-enabled"), Duration.ofSeconds(4));
        CommandProbeResult idleDelay = executeDesktopSessionCommand(
                List.of("gsettings", "get", sessionSchema, "idle-delay"), Duration.ofSeconds(4));
        if (lockEnabled == null || idleDelay == null || lockEnabled.exitCode() != 0 || idleDelay.exitCode() != 0) {
            return null;
        }
        boolean locked = lockEnabled.stdout().trim().equalsIgnoreCase("true");
        int rawDelay = extractUint32(idleDelay.stdout());
        int delaySecs = idleDelayInMinutes && rawDelay > 0 ? rawDelay * 60 : rawDelay;
        String evidence = desktopLabel + " lock-enabled=" + lockEnabled.stdout().trim()
                + ", idle-delay=" + idleDelay.stdout().trim()
                + (idleDelayInMinutes ? " (interpreted as minutes)" : "");
        if (locked && delaySecs > 0 && delaySecs <= 600) {
            return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                    desktopLabel + " screen lock enabled with idle-delay=" + delaySecs + "s (<= 600s).", evidence));
        }
        return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                desktopLabel + " screen lock disabled or timeout exceeds 600s (" + delaySecs + "s).",
                evidence,
                "Enable " + desktopLabel + " screen lock and set idle delay <= 600 seconds."));
    }

    private ProbeOutcome evaluateXfceScreenLock() {
        CommandProbeResult lockEnabled = executeDesktopSessionCommand(
                List.of("xfconf-query", "-c", "xfce4-screensaver", "-p", "/lock/enabled"), Duration.ofSeconds(3));
        CommandProbeResult idleEnabled = executeDesktopSessionCommand(
                List.of("xfconf-query", "-c", "xfce4-screensaver", "-p", "/saver/idle-activation/enabled"),
                Duration.ofSeconds(3));
        CommandProbeResult idleDelay = executeDesktopSessionCommand(
                List.of("xfconf-query", "-c", "xfce4-screensaver", "-p", "/saver/idle-activation/delay"),
                Duration.ofSeconds(3));
        CommandProbeResult saverEnabled = executeDesktopSessionCommand(
                List.of("xfconf-query", "-c", "xfce4-screensaver", "-p", "/saver/enabled"), Duration.ofSeconds(3));
        CommandProbeResult lockOnActivate = executeDesktopSessionCommand(
                List.of("xfconf-query", "-c", "xfce4-screensaver", "-p", "/lock/saver-activation/enabled"),
                Duration.ofSeconds(3));
        boolean explicitScreensaver = xfconfValuePresent(lockEnabled) && xfconfValuePresent(idleDelay);
        boolean channelPresent = explicitScreensaver || xfceScreensaverChannelPresent();
        if (channelPresent) {
            // xfce4-screensaver leaves compiled defaults unset in xfconf until the user changes them:
            // lock=true, idle-activation=true, delay=5 minutes, saver=true, lock-on-activate=true.
            boolean locked = xfconfBooleanOrDefault(lockEnabled, true);
            boolean idleOn = xfconfBooleanOrDefault(idleEnabled, true);
            boolean saverOn = xfconfBooleanOrDefault(saverEnabled, true);
            boolean lockWhenActive = xfconfBooleanOrDefault(lockOnActivate, true);
            int delayMins = xfconfValuePresent(idleDelay) ? parseIntSafe(idleDelay.stdout().trim(), -1) : 5;
            int delaySecs = delayMins > 0 ? delayMins * 60 : -1;
            Boolean daemonRunning = xfceScreensaverDaemonRunning();
            String evidence = "XFCE screensaver lock-enabled=" + xfconfEvidence(lockEnabled, "true")
                    + ", idle-activation=" + xfconfEvidence(idleEnabled, "true")
                    + ", delay-min=" + (xfconfValuePresent(idleDelay) ? idleDelay.stdout().trim() : "5 (default)")
                    + ", saver-enabled=" + xfconfEvidence(saverEnabled, "true")
                    + ", lock-on-activate=" + xfconfEvidence(lockOnActivate, "true")
                    + ", daemon=" + (daemonRunning == null ? "unverified" : daemonRunning);
            if (Boolean.FALSE.equals(daemonRunning)) {
                return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                        "XFCE screensaver daemon is not running, so idle screen lock is inactive.",
                        evidence,
                        "Start xfce4-screensaver and keep lock enabled with idle delay <= 10 minutes."));
            }
            if (locked && idleOn && saverOn && lockWhenActive && delaySecs > 0 && delaySecs <= 600) {
                return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                        "XFCE screen lock enabled with idle delay=" + delaySecs + "s (<= 600s).", evidence));
            }
            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "XFCE screen lock disabled or idle timeout exceeds 600s.",
                    evidence,
                    "Enable xfce4-screensaver lock and set idle-activation delay <= 10 minutes."));
        }

        CommandProbeResult sessionLock = executeDesktopSessionCommand(
                List.of("xfconf-query", "-c", "xfce4-session", "-p", "/shutdown/LockScreen"), Duration.ofSeconds(3));
        CommandProbeResult powerLock = executeDesktopSessionCommand(
                List.of("xfconf-query", "-c", "xfce4-power-manager", "-p",
                        "/xfce4-power-manager/lock-screen-suspend-hibernate"),
                Duration.ofSeconds(3));
        boolean sessionLocks = sessionLock != null && sessionLock.exitCode() == 0
                && "true".equalsIgnoreCase(sessionLock.stdout().trim());
        boolean powerLocks = powerLock != null && powerLock.exitCode() == 0
                && "true".equalsIgnoreCase(powerLock.stdout().trim());
        String evidence = "XFCE screensaver idle properties unavailable; session LockScreen="
                + (sessionLock == null ? "unavailable" : sessionLock.stdout().trim())
                + ", power-manager lock-screen-suspend-hibernate="
                + (powerLock == null ? "unavailable" : powerLock.stdout().trim());
        if (sessionLocks || powerLocks) {
            return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                    "XFCE session lock-on-suspend is enabled, but idle screen-lock timeout could not be verified.",
                    evidence,
                    "Install/configure xfce4-screensaver with lock enabled and idle delay <= 10 minutes."));
        }
        if ((sessionLock != null && sessionLock.exitCode() == 0)
                || (powerLock != null && powerLock.exitCode() == 0)) {
            return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                    "XFCE screen lock is not enabled for idle or suspend.",
                    evidence,
                    "Enable XFCE lock screen and xfce4-screensaver idle activation <= 10 minutes."));
        }
        return new ProbeOutcome(ProbeStatus.WARNING, new CheckResult.Warning(
                "XFCE desktop detected, but screen-lock settings could not be read.",
                evidence,
                "Configure xfce4-screensaver lock <= 10 minutes."));
    }

    private boolean xfceScreensaverChannelPresent() {
        CommandProbeResult listed = executeDesktopSessionCommand(
                List.of("xfconf-query", "-c", "xfce4-screensaver", "-l"), Duration.ofSeconds(3));
        return listed != null && listed.exitCode() == 0 && listed.stdout() != null && !listed.stdout().isBlank();
    }

    private Boolean xfceScreensaverDaemonRunning() {
        CommandProbeResult query = executeDesktopSessionCommand(
                List.of("xfce4-screensaver-command", "-q"), Duration.ofSeconds(3));
        if (query != null && query.status() != ProbeStatus.TOOL_MISSING) {
            String combined = ((query.stdout() == null ? "" : query.stdout()) + " "
                    + (query.stderr() == null ? "" : query.stderr()) + " "
                    + (query.detailMessage() == null ? "" : query.detailMessage())).toLowerCase(Locale.ROOT);
            if (combined.contains("screensaver is inactive") || combined.contains("screensaver is active")) {
                return true;
            }
            if (combined.contains("not running") || combined.contains("could not connect")
                    || combined.contains("screensaver is not running")) {
                return false;
            }
        }
        // /proc/pid/comm truncates to 15 chars, so pgrep -x xfce4-screensaver misses the daemon.
        CommandProbeResult pidof = executeDesktopSessionCommand(
                List.of("pidof", "xfce4-screensaver"), Duration.ofSeconds(3));
        if (pidof != null && pidof.status() != ProbeStatus.TOOL_MISSING
                && pidof.status() != ProbeStatus.TIMEOUT) {
            if (pidof.exitCode() == 0 && pidof.stdout() != null && !pidof.stdout().isBlank()) {
                return true;
            }
            String detail = ((pidof.detailMessage() == null ? "" : pidof.detailMessage()) + " "
                    + (pidof.stderr() == null ? "" : pidof.stderr())).toLowerCase(Locale.ROOT);
            if (pidof.exitCode() == 1 && !detail.contains("missing")) {
                return false;
            }
        }
        return null;
    }

    private static boolean xfconfValuePresent(CommandProbeResult result) {
        return result != null && result.exitCode() == 0 && result.stdout() != null && !result.stdout().isBlank()
                && !result.stdout().toLowerCase(Locale.ROOT).contains("does not exist");
    }

    private static boolean xfconfBooleanOrDefault(CommandProbeResult result, boolean fallback) {
        if (!xfconfValuePresent(result)) {
            return fallback;
        }
        return "true".equalsIgnoreCase(result.stdout().trim());
    }

    private static String xfconfEvidence(CommandProbeResult result, String fallback) {
        return xfconfValuePresent(result) ? result.stdout().trim() : fallback + " (default)";
    }

    private ProbeOutcome evaluateKdeScreenLock() {
        boolean kdeSessionDetected = isKdeDesktopSessionPresent();
        for (String kread : List.of("kreadconfig6", "kreadconfig5")) {
            CommandProbeResult kdeLock = executeDesktopSessionCommand(
                    List.of(kread, "--file", "kscreenlockerrc", "--group", "Daemon", "--key", "Autolock"),
                    Duration.ofSeconds(3));
            if (kdeLock != null && kdeLock.exitCode() == 0) {
                CommandProbeResult kdeTimeout = executeDesktopSessionCommand(
                        List.of(kread, "--file", "kscreenlockerrc", "--group", "Daemon", "--key", "Timeout"),
                        Duration.ofSeconds(3));
                boolean hasExplicitLock = !kdeLock.stdout().isBlank();
                boolean hasExplicitTimeout = kdeTimeout != null && kdeTimeout.exitCode() == 0
                        && !kdeTimeout.stdout().isBlank();
                if (hasExplicitLock || hasExplicitTimeout || kdeSessionDetected) {
                    boolean autoLock = !hasExplicitLock || !"false".equalsIgnoreCase(kdeLock.stdout().trim());
                    int mins = hasExplicitTimeout ? parseIntSafe(kdeTimeout.stdout().trim(), 5) : 5;
                    String lockLabel = hasExplicitLock ? kdeLock.stdout().trim() : "true (KDE default)";
                    String timeoutLabel = hasExplicitTimeout ? (mins + "m") : (mins + "m (KDE default)");
                    String ev = kread + " Autolock=" + lockLabel + ", Timeout=" + timeoutLabel;
                    if (autoLock && mins > 0 && mins <= 10) {
                        return new ProbeOutcome(ProbeStatus.PASS, new CheckResult.Success(
                                "KDE Plasma screen lock enabled (" + mins + " min).", ev));
                    }
                    return new ProbeOutcome(ProbeStatus.FAIL, new CheckResult.Failure(
                            "KDE screen lock disabled or timeout > 10 min.", ev,
                            "Enable KDE screen locking <= 10 minutes in kscreenlockerrc."));
                }
            }
        }
        return null;
    }

    private boolean isKdeDesktopSessionPresent() {
        if (detectActiveLinuxDesktop() == LinuxDesktop.KDE) {
            return true;
        }
        String xdgDesktop = System.getenv("XDG_CURRENT_DESKTOP");
        String desktopSession = System.getenv("DESKTOP_SESSION");
        if ((xdgDesktop != null && (xdgDesktop.toLowerCase(Locale.ROOT).contains("kde")
                || xdgDesktop.toLowerCase(Locale.ROOT).contains("plasma")))
                || (desktopSession != null && (desktopSession.toLowerCase(Locale.ROOT).contains("kde")
                || desktopSession.toLowerCase(Locale.ROOT).contains("plasma")))) {
            return true;
        }
        Path homeDir = Path.of(System.getProperty("user.home", "/root"));
        if (executor.isElevated()) {
            Optional<String> sudoUser = executor.resolveSudoUser();
            if (sudoUser != null && sudoUser.isPresent()) {
                Optional<LinuxUserContext.DesktopSession> session = LinuxUserContext.resolve(sudoUser.get(), executor);
                if (session.isPresent()) {
                    homeDir = session.get().homeDir();
                }
            }
        }
        return executor.fileExists(homeDir.resolve(".config/kscreenlockerrc"))
                || executor.fileExists(Path.of("/etc/xdg/kscreenlockerrc"));
    }

    private CommandProbeResult executeDesktopSessionCommand(List<String> command, Duration timeout) {
        if (executor.isElevated()) {
            Optional<String> sudoUser = executor.resolveSudoUser();
            if (sudoUser != null && sudoUser.isPresent()) {
                Optional<LinuxUserContext.DesktopSession> session = LinuxUserContext.resolve(sudoUser.get(), executor);
                if (session.isPresent()) {
                    return executor.executeCommand(LinuxUserContext.wrapForDesktopSession(command, session.get()), timeout);
                }
            }
        }
        return executor.executeCommand(command, timeout);
    }

    // ==================== Linux configuration parsing helpers ====================

    /** Removes lines whose first non-blank character is the given comment marker (and, for smb.conf, ';'). */
    static String stripCommentLines(String text, char marker) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (String line : text.split("\\R", -1)) {
            String t = line.stripLeading();
            if (t.isEmpty() || t.charAt(0) == marker) {
                continue;
            }
            sb.append(line).append('\n');
        }
        return sb.toString();
    }

    private String readSystemdConfWithDropIns(String mainFile, String dropInDir) {
        StringBuilder sb = new StringBuilder();
        executor.readFileIfReadable(Path.of(mainFile)).ifPresent(c -> sb.append(c).append('\n'));
        for (Path p : executor.listDirectoryFiles(Path.of(dropInDir))) {
            if (p.getFileName().toString().endsWith(".conf")) {
                executor.readFileIfReadable(p).ifPresent(c -> sb.append(c).append('\n'));
            }
        }
        return sb.toString();
    }

    /** systemd semantics: the last assignment wins; comment lines (# or ;) are ignored. */
    static Optional<String> lastSystemdValue(String content, String key) {
        Pattern p = Pattern.compile("^\\s*" + Pattern.quote(key) + "\\s*=\\s*(\\S*)\\s*$", Pattern.CASE_INSENSITIVE);
        String last = null;
        for (String line : stripCommentLines(stripCommentLines(content, '#'), ';').split("\\n")) {
            Matcher m = p.matcher(line);
            if (m.matches()) {
                last = m.group(1);
            }
        }
        return Optional.ofNullable(last);
    }

    /** OpenSSH semantics: first value wins; only the global section (before any Match block) is considered. */
    static Optional<String> effectiveSshdValue(String config, String key) {
        Pattern kv = Pattern.compile("^\\s*" + Pattern.quote(key) + "(?:\\s+|\\s*=\\s*)(\\S+)\\s*$", Pattern.CASE_INSENSITIVE);
        for (String line : stripCommentLines(config, '#').split("\\n")) {
            if (line.stripLeading().regionMatches(true, 0, "Match", 0, 5)
                    && (line.stripLeading().length() == 5 || Character.isWhitespace(line.stripLeading().charAt(5)))) {
                break;
            }
            Matcher m = kv.matcher(line);
            if (m.matches()) {
                return Optional.of(m.group(1).replace("\"", ""));
            }
        }
        return Optional.empty();
    }

    static boolean hasPermissiveSshdMatchBlock(String config) {
        if (config == null || config.isBlank()) {
            return false;
        }
        boolean inMatch = false;
        Pattern rootAllow = Pattern.compile("^\\s*PermitRootLogin(?:\\s+|\\s*=\\s*)(?!no\\b)(\\S+)", Pattern.CASE_INSENSITIVE);
        Pattern pwdAllow = Pattern.compile("^\\s*(?:PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)(?:\\s+|\\s*=\\s*)yes\\b",
                Pattern.CASE_INSENSITIVE);
        for (String raw : stripCommentLines(config, '#').split("\\n")) {
            String stripped = stripInlineHashComment(raw).trim();
            if (stripped.isEmpty()) {
                continue;
            }
            if (stripped.regionMatches(true, 0, "Match", 0, 5)
                    && (stripped.length() == 5 || Character.isWhitespace(stripped.charAt(5)))) {
                inMatch = true;
                continue;
            }
            if (inMatch && (rootAllow.matcher(stripped).find() || pwdAllow.matcher(stripped).find())) {
                return true;
            }
        }
        return false;
    }

    static boolean hasSshdTValue(String sshdTOutput, String lowerKey, String expected) {
        for (String line : sshdTOutput.split("\\R")) {
            String[] parts = line.trim().split("\\s+", 2);
            if (parts.length == 2 && parts[0].equalsIgnoreCase(lowerKey)) {
                return parts[1].trim().equalsIgnoreCase(expected);
            }
        }
        return false;
    }

    private static final int MAX_SSHD_INCLUDE_FILES = 64;
    private static final int MAX_SSHD_EXPANDED_CHARS = 512 * 1024;

    /** Expands `Include` directives in place (OpenSSH reads sshd_config.d/*.conf through Include, at the position given). */
    private String expandSshdIncludes(String config, String baseDir, int depth, boolean[] truncated) {
        int[] budget = new int[]{MAX_SSHD_INCLUDE_FILES, MAX_SSHD_EXPANDED_CHARS};
        Set<String> visited = new HashSet<>();
        return expandSshdIncludesBounded(config, baseDir, depth, budget, visited, truncated);
    }

    private String expandSshdIncludesBounded(
            String config, String baseDir, int depth, int[] budget, Set<String> visited, boolean[] truncated) {
        if (config == null || config.isEmpty()) {
            return "";
        }
        if (budget[1] <= 0) {
            if (truncated != null && truncated.length > 0) {
                truncated[0] = true;
            }
            return "";
        }
        StringBuilder out = new StringBuilder();
        Pattern include = Pattern.compile("^\\s*Include\\s+(.+?)\\s*$", Pattern.CASE_INSENSITIVE);
        for (String line : config.split("\\R", -1)) {
            if (budget[1] <= 0) {
                if (truncated != null && truncated.length > 0) {
                    truncated[0] = true;
                }
                break;
            }
            Matcher m = include.matcher(line);
            if (m.matches() && !line.stripLeading().startsWith("#")) {
                if (depth > 4 || budget[0] <= 0) {
                    if (truncated != null && truncated.length > 0) {
                        truncated[0] = true;
                    }
                    continue;
                }
                for (String pattern : m.group(1).split("\\s+")) {
                    if (budget[0] <= 0 || budget[1] <= 0) {
                        if (truncated != null && truncated.length > 0) {
                            truncated[0] = true;
                        }
                        break;
                    }
                    // Split the POSIX pattern textually: glob characters such as '*' are illegal in
                    // java.nio Windows paths, so Path.of(pattern) must only be applied to the directory part.
                    String rawPattern = pattern.replace("\"", "").replace('\\', '/');
                    int slash = rawPattern.lastIndexOf('/');
                    String dirPart = slash < 0 ? "" : (slash == 0 ? "/" : rawPattern.substring(0, slash));
                    String globPart = rawPattern.substring(slash + 1);
                    if (globPart.isEmpty()) {
                        continue;
                    }
                    Path dir;
                    try {
                        dir = Path.of(dirPart.isEmpty() ? baseDir : dirPart);
                        if (!rawPattern.startsWith("/") && !dirPart.isEmpty()) {
                            dir = Path.of(baseDir).resolve(dirPart);
                        }
                    } catch (InvalidPathException e) {
                        continue;
                    }
                    PathMatcher matcher;
                    try {
                        matcher = FileSystems.getDefault().getPathMatcher("glob:" + globPart);
                    } catch (IllegalArgumentException e) {
                        continue;
                    }
                    if (executor.isDirectoryUnreadable(dir)) {
                        if (truncated != null && truncated.length > 0) {
                            truncated[0] = true;
                        }
                        continue;
                    }
                    for (Path f : executor.listDirectoryFiles(dir)) {
                        if (budget[0] <= 0 || budget[1] <= 0) {
                            if (truncated != null && truncated.length > 0) {
                                truncated[0] = true;
                            }
                            break;
                        }
                        Path fn = f.getFileName();
                        if (fn != null && matcher.matches(fn)) {
                            String canonicalKey = f.toAbsolutePath().normalize().toString();
                            if (!visited.add(canonicalKey)) {
                                continue;
                            }
                            budget[0]--;
                            Optional<String> bodyOpt = executor.readFileIfReadable(f);
                            if (bodyOpt.isEmpty()) {
                                if (truncated != null && truncated.length > 0) {
                                    truncated[0] = true;
                                }
                                continue;
                            }
                            String expanded = expandSshdIncludesBounded(bodyOpt.get(), baseDir, depth + 1, budget, visited, truncated);
                            int allowed = Math.min(expanded.length(), Math.max(0, budget[1]));
                            if (allowed < expanded.length() && truncated != null && truncated.length > 0) {
                                truncated[0] = true;
                            }
                            out.append(expanded, 0, allowed).append('\n');
                            budget[1] -= allowed;
                        }
                    }
                }
            } else {
                int allowed = Math.min(line.length(), Math.max(0, budget[1]));
                if (allowed < line.length() && truncated != null && truncated.length > 0) {
                    truncated[0] = true;
                }
                out.append(line, 0, allowed).append('\n');
                budget[1] -= allowed;
            }
        }
        return out.toString();
    }

    private static final Pattern LEGACY_SMB_PROTOCOL = Pattern.compile(
            "^\\s*(?:server\\s+|client\\s+)?(?:min|max)\\s+protocol\\s*=\\s*(NT1|LANMAN1|LANMAN2|COREPLUS|CORE)\\s*$",
            Pattern.CASE_INSENSITIVE);

    private static String stripSmbInlineComment(String line) {
        if (line == null || line.isEmpty()) {
            return "";
        }
        boolean inSingle = false;
        boolean inDouble = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\'' && !inDouble) {
                inSingle = !inSingle;
            } else if (c == '"' && !inSingle) {
                inDouble = !inDouble;
            } else if ((c == '#' || c == ';') && !inSingle && !inDouble) {
                return line.substring(0, i);
            }
        }
        return line;
    }

    static List<String> findLegacySmbDirectives(String smbConf) {
        if (smbConf == null || smbConf.isBlank()) {
            return List.of();
        }
        List<String> hits = new ArrayList<>();
        for (String rawLine : stripCommentLines(stripCommentLines(smbConf, '#'), ';').split("\\n")) {
            String cleaned = stripSmbInlineComment(rawLine).trim();
            if (!cleaned.isEmpty() && LEGACY_SMB_PROTOCOL.matcher(cleaned).matches()) {
                hits.add(cleaned);
            }
        }
        return List.copyOf(hits);
    }

    /** True only for an active (non-commented) min/max protocol directive that allows SMB1 or older dialects. */
    static boolean hasLegacySmbProtocol(String smbConf) {
        return !findLegacySmbDirectives(smbConf).isEmpty();
    }

    private static final Pattern USB_INSTALL_BLOCK = Pattern.compile(
            "^\\s*install\\s+usb[-_]storage\\s+\\S*(?:true|false)(?:\\s.*)?$", Pattern.CASE_INSENSITIVE);
    private static final Pattern USB_BLACKLIST = Pattern.compile(
            "^\\s*blacklist\\s+usb[-_]storage\\s*$", Pattern.CASE_INSENSITIVE);

    static boolean hardBlocksUsbStorage(String modprobeConf) {
        for (String line : stripCommentLines(modprobeConf, '#').split("\\n")) {
            if (USB_INSTALL_BLOCK.matcher(line).matches()) {
                return true;
            }
        }
        return false;
    }

    static boolean blacklistsUsbStorage(String modprobeConf) {
        for (String line : stripCommentLines(modprobeConf, '#').split("\\n")) {
            if (USB_BLACKLIST.matcher(line).matches()) {
                return true;
            }
        }
        return false;
    }

    /** True only for active modprobe.d directives that disable the usb-storage module. */
    static boolean blocksUsbStorage(String modprobeConf) {
        return hardBlocksUsbStorage(modprobeConf) || blacklistsUsbStorage(modprobeConf);
    }

    private boolean isRollingAptDistro() {
        String osRelease = executor.readFileIfReadable(Path.of("/etc/os-release")).orElse("").toLowerCase(Locale.ROOT);
        if (osRelease.contains("id=kali") || osRelease.contains("kali-rolling")
                || osRelease.contains("version_codename=sid") || osRelease.contains("version_codename=testing")) {
            return true;
        }
        return executor.readFileIfReadable(Path.of("/etc/debian_version")).orElse("")
                .toLowerCase(Locale.ROOT).contains("sid");
    }
}
