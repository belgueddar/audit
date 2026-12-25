package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.OsCommandCategory;
import ma.ormvaa.cyberaudit.model.OsCommandSpec;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Strict allowlist catalog of 20 curated cross-platform endpoint inspection commands (CMD_01 .. CMD_20).
 * No arbitrary user command execution is permitted.
 */
public final class OsCommandCatalog {

    private static final List<OsCommandSpec> COMMANDS = List.of(
            cmd("CMD_01", OsCommandCategory.IDENTITY_PRIVILEGES, "CIS 5.4", "DGSSI-IAM-01",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "try { Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Format-Table -AutoSize } catch { $g = Get-CimInstance -ClassName Win32_Group -Filter \"SID='S-1-5-32-544' AND LocalAccount=True\"; if ($g) { & \"$env:SystemRoot\\System32\\net.exe\" localgroup $g.Name } }"),
                    List.of("getent", "group", "sudo", "wheel", "admin"),
                    "Get-LocalGroupMember -SID 'S-1-5-32-544' (or Win32_Group SID lookup + net localgroup fallback)",
                    "getent group sudo wheel admin",
                    List.of("Guest", "Everyone", "Anonymous"),
                    "Remove unauthorized accounts from local Administrators / sudo group.",
                    false, false),

            cmd("CMD_02", OsCommandCategory.IDENTITY_PRIVILEGES, "CIS 5.1", "DGSSI-IAM-02",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,LastLogon | Format-Table"),
                    List.of("awk", "-F:", "$3 == 0 || $3 >= 1000 {print $1\":\"$3\":\"$7}", "/etc/passwd"),
                    "Get-LocalUser | Select-Object Name,Enabled,PasswordRequired",
                    "awk -F: '$3 == 0 || $3 >= 1000 {print $1\":\"$3\":\"$7}' /etc/passwd",
                    List.of("PasswordRequired : False"),
                    "Disable unused accounts and require passwords on all local accounts.",
                    false, false),

            cmd("CMD_03", OsCommandCategory.IDENTITY_PRIVILEGES, "CIS 4.7", "DGSSI-IAM-03",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' | Select-Object EnableLUA,ConsentPromptBehaviorAdmin,PromptOnSecureDesktop"),
                    List.of("grep", "-rnE", "NOPASSWD|!authenticate|use_pty|timestamp_timeout", "/etc/sudoers", "/etc/sudoers.d"),
                    "Get-ItemProperty 'HKLM:\\...\\Policies\\System'",
                    "grep -rnE 'NOPASSWD|!authenticate|use_pty' /etc/sudoers /etc/sudoers.d",
                    List.of("NOPASSWD", "!authenticate", "EnableLUA : 0"),
                    "Enforce UAC Secure Desktop on Windows and remove NOPASSWD on Linux.",
                    true, false),

            cmd("CMD_04", OsCommandCategory.ENCRYPTION_STORAGE, "CIS 3.6", "DGSSI-DAT-02",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-CimInstance -Namespace Root\\CIMV2\\Security\\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume | Select-Object DriveLetter,ProtectionStatus,ConversionStatus"),
                    List.of("lsblk", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT"),
                    "Get-CimInstance ... Win32_EncryptableVolume",
                    "lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT",
                    List.of("ProtectionStatus : 0"),
                    "Enable BitLocker (Windows) or LUKS2 (Linux) on OS and data volumes.",
                    true, false),

            cmd("CMD_05", OsCommandCategory.ENCRYPTION_STORAGE, "CIS 3.11", "DGSSI-DAT-03",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "& \"$env:SystemRoot\\System32\\tpmtool.exe\" getdeviceinformation"),
                    List.of("ls", "-la", "/dev/tpm0", "/dev/tpmrm0"),
                    "tpmtool getdeviceinformation",
                    "ls -la /dev/tpm0 /dev/tpmrm0",
                    List.of("No TPM", "No such file"),
                    "Enable TPM 2.0 in UEFI firmware to anchor BitLocker/LUKS keys.",
                    true, false),

            cmd("CMD_06", OsCommandCategory.ENCRYPTION_STORAGE, "CIS 10.3", "DGSSI-DAT-04",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "$u = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR' -Name Start -ErrorAction Stop; \"USBSTOR Start=$($u.Start)\""),
                    List.of("lsmod"),
                    "Get-ItemProperty '...\\Services\\USBSTOR' -Name Start",
                    "lsmod (check usb_storage)",
                    List.of("usb_storage", "USBSTOR Start=3"),
                    "Restrict USB mass storage via GPO or /etc/modprobe.d blacklist.",
                    false, false),

            cmd("CMD_07", OsCommandCategory.NETWORK_FIREWALL, "CIS 4.4", "DGSSI-NET-01",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction"),
                    List.of("ufw", "status", "verbose"),
                    "Get-NetFirewallProfile | Select-Object Name,Enabled",
                    "ufw status verbose",
                    List.of("Enabled : False", "Status: inactive"),
                    "Enable host firewall on all profiles with default-deny inbound policy.",
                    true, false),

            cmd("CMD_08", OsCommandCategory.NETWORK_FIREWALL, "CIS 9.2", "DGSSI-NET-05",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-NetTCPConnection -State Listen | Sort-Object LocalPort | ForEach-Object { \"$($_.LocalAddress):$($_.LocalPort) PID=$($_.OwningProcess)\" }"),
                    List.of("ss", "-tuln"),
                    "Get-NetTCPConnection -State Listen | Sort-Object LocalPort",
                    "ss -tuln",
                    List.of(":21 ", ":23 ", ":69 ", ":513 ", ":5900 "),
                    "Terminate cleartext services (FTP/Telnet/TFTP/rlogin/VNC) and bind DBs to 127.0.0.1.",
                    false, false),

            cmd("CMD_09", OsCommandCategory.NETWORK_FIREWALL, "CIS 4.8", "DGSSI-NET-04",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature,EncryptData"),
                    List.of("testparm", "-s"),
                    "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,RequireSecuritySignature",
                    "testparm -s",
                    List.of("EnableSMB1Protocol : True", "NT1"),
                    "Disable SMBv1 and enforce SMB signing & encryption.",
                    true, false),

            cmd("CMD_10", OsCommandCategory.NETWORK_FIREWALL, "CIS 12.2", "DGSSI-NET-03",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication"),
                    List.of("sshd", "-T"),
                    "Get-ItemProperty '...\\RDP-Tcp' -Name UserAuthentication",
                    "sshd -T",
                    List.of("permitrootlogin yes", "passwordauthentication yes", "UserAuthentication : 0"),
                    "Enforce NLA for RDP or key-only non-root authentication for SSH.",
                    true, false),

            cmd("CMD_11", OsCommandCategory.NETWORK_FIREWALL, "CIS 13.3", "DGSSI-NET-06",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-DnsClientServerAddress -AddressFamily IPv4 | Format-Table -AutoSize"),
                    List.of("cat", "/etc/resolv.conf"),
                    "Get-DnsClientServerAddress -AddressFamily IPv4",
                    "cat /etc/resolv.conf",
                    List.of("0.0.0.0"),
                    "Verify endpoints resolve DNS through approved internal/encrypted resolvers.",
                    false, false),

            cmd("CMD_12", OsCommandCategory.KERNEL_MEMORY, "CIS 10.5", "DGSSI-END-03",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning"),
                    List.of("cat", "/sys/kernel/security/lockdown", "/sys/kernel/security/lsm"),
                    "Get-CimInstance ... Win32_DeviceGuard",
                    "cat /sys/kernel/security/lockdown /sys/kernel/security/lsm",
                    List.of("[none]", "VirtualizationBasedSecurityStatus : 0"),
                    "Enable HVCI/VBS on Windows or kernel lockdown + AppArmor/SELinux on Linux.",
                    false, false),

            cmd("CMD_13", OsCommandCategory.KERNEL_MEMORY, "CIS 10.5", "DGSSI-END-04",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command", "Confirm-SecureBootUEFI"),
                    List.of("mokutil", "--sb-state"),
                    "Confirm-SecureBootUEFI",
                    "mokutil --sb-state",
                    List.of("False", "SecureBoot disabled"),
                    "Enable UEFI Secure Boot in system firmware.",
                    true, false),

            cmd("CMD_14", OsCommandCategory.KERNEL_MEMORY, "CIS 10.1", "DGSSI-END-01",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,AntivirusSignatureAge"),
                    List.of("systemctl", "list-units", "--all", "--no-pager", "apparmor.service", "clamav-daemon.service", "falcon-sensor.service", "sentinelone.service", "mdatp.service"),
                    "Get-MpComputerStatus",
                    "systemctl list-units --all --no-pager apparmor.service clamav-daemon.service falcon-sensor.service sentinelone.service mdatp.service",
                    List.of("RealTimeProtectionEnabled : False", "inactive (dead)", "0 loaded units"),
                    "Activate real-time EDR/AV protection and keep signatures current.",
                    false, false),

            cmd("CMD_15", OsCommandCategory.PATCH_SERVICES, "CIS 7.1", "DGSSI-PAT-01",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID,Description,InstalledOn | Format-Table"),
                    List.of("apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade"),
                    "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10",
                    "apt-get -s -o Debug::NoLocking=true dist-upgrade",
                    List.of("-security"),
                    "Apply pending security patches within DGSSI SLA (<= 14 days critical).",
                    false, false),

            cmd("CMD_16", OsCommandCategory.PATCH_SERVICES, "CIS 4.8", "DGSSI-PAT-02",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name,DisplayName | Format-Table -AutoSize"),
                    List.of("systemctl", "list-units", "--type=service", "--state=running", "--no-pager"),
                    "Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name,DisplayName",
                    "systemctl list-units --type=service --state=running --no-pager",
                    List.of("telnet", "tftp", "rsh", "avahi"),
                    "Disable non-essential background services to minimize attack surface.",
                    false, false),

            cmd("CMD_17", OsCommandCategory.PATCH_SERVICES, "CIS 2.1", "DGSSI-PAT-03",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location | Format-Table"),
                    List.of("systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-pager"),
                    "Get-CimInstance Win32_StartupCommand",
                    "systemctl list-unit-files --type=service --state=enabled --no-pager",
                    List.of("\\Temp\\", "/tmp/"),
                    "Audit startup items and remove unauthorized persistence entries.",
                    false, false),

            cmd("CMD_18", OsCommandCategory.LOGGING_BROWSER, "CIS 8.2", "DGSSI-LOG-01",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-WinEvent -ListLog Security | Select-Object LogName,IsEnabled,MaximumSizeInBytes,RecordCount"),
                    List.of("journalctl", "--disk-usage"),
                    "Get-WinEvent -ListLog Security",
                    "journalctl --disk-usage",
                    List.of("IsEnabled : False", "take up 0B"),
                    "Enable persistent security event logging and ship logs to central SIEM.",
                    true, false),

            cmd("CMD_19", OsCommandCategory.LOGGING_BROWSER, "CIS 8.5", "DGSSI-LOG-02",
                    List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "& \"$env:SystemRoot\\System32\\auditpol.exe\" /get /category:*"),
                    List.of("systemctl", "list-units", "--all", "--no-pager", "auditd.service", "systemd-journald.service", "rsyslog.service"),
                    "auditpol /get /category:*",
                    "systemctl list-units --all --no-pager auditd.service systemd-journald.service rsyslog.service",
                    List.of("No Auditing", "inactive", "0 loaded units"),
                    "Configure fine-grained process creation and authentication auditing.",
                    true, false),

            cmd("CMD_20", OsCommandCategory.LOGGING_BROWSER, "CIS 9.1 / 9.5", "DGSSI-APP-02",
                    List.of(),
                    List.of(),
                    "Internal Java BrowserExtensionAuditService (Chrome/Edge/Chromium/Firefox)",
                    "Internal Java BrowserExtensionAuditService (Chrome/Edge/Chromium/Firefox)",
                    List.of("CRITICAL", "HIGH", "sideloaded", "<all_urls>", "debugger"),
                    "Remove sideloaded/unpacked extensions and enforce extension allowlists.",
                    false, true)
    );

    private static final Map<String, OsCommandSpec> BY_ID = new LinkedHashMap<>();

    static {
        for (OsCommandSpec spec : COMMANDS) {
            BY_ID.put(spec.id(), spec);
        }
    }

    private OsCommandCatalog() {
    }

    public static List<OsCommandSpec> allCommands() {
        return COMMANDS;
    }

    public static Optional<OsCommandSpec> findById(String id) {
        if (id == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(BY_ID.get(id.trim()));
    }

    private static OsCommandSpec cmd(
            String id,
            OsCommandCategory category,
            String cisRef,
            String dgssiRef,
            List<String> windowsArgs,
            List<String> linuxArgs,
            String windowsDisplayCmd,
            String linuxDisplayCmd,
            List<String> criticalIndicators,
            String remediationSnippet,
            boolean requiresElevation,
            boolean usesInternalBrowserService) {
        return new OsCommandSpec(
                id,
                category,
                "cmd." + id + ".title",
                "cmd." + id + ".desc",
                cisRef,
                dgssiRef,
                windowsArgs,
                linuxArgs,
                windowsDisplayCmd,
                linuxDisplayCmd,
                criticalIndicators,
                remediationSnippet,
                requiresElevation,
                usesInternalBrowserService);
    }
}

