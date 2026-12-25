package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.RuleCategory;
import ma.ormvaa.cyberaudit.model.RuleId;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Immutable catalog of the 15 CIS Controls v8 & DGSSI endpoint security audit rules.
 * Total weight = 100 points.
 */
public final class AuditRuleCatalog {

    private static final List<AuditRuleDefinition> RULES = List.of(
            new AuditRuleDefinition(
                    RuleId.R01_LOCAL_ADMIN_PRIVILEGES, 8, RuleCategory.IDENTITY_ACCESS,
                    "CIS 5.4 / 6.8", "DGSSI-DNSSI-IAM-01",
                    "rule.R01.title", "rule.R01.desc", "rule.R01.remediation",
                    "Get-LocalGroupMember -SID 'S-1-5-32-544'",
                    "getent group sudo wheel admin; grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d/",
                    true),
            new AuditRuleDefinition(
                    RuleId.R02_DISK_ENCRYPTION, 10, RuleCategory.DATA_PROTECTION,
                    "CIS 3.6", "DGSSI-DNSSI-DAT-02",
                    "rule.R02.title", "rule.R02.desc", "rule.R02.remediation",
                    "Get-CimInstance -Namespace Root\\CIMV2\\Security\\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume",
                    "lsblk -J -o NAME,TYPE,FSTYPE,MOUNTPOINT; cat /etc/crypttab",
                    true),
            new AuditRuleDefinition(
                    RuleId.R03_HOST_FIREWALL, 8, RuleCategory.NETWORK_PERIMETER,
                    "CIS 4.4", "DGSSI-DNSSI-NET-01",
                    "rule.R03.title", "rule.R03.desc", "rule.R03.remediation",
                    "Get-NetFirewallProfile | Select-Object Name,Enabled",
                    "ufw status verbose || firewall-cmd --state || nft list ruleset || iptables -S",
                    true),
            new AuditRuleDefinition(
                    RuleId.R04_ANTIVIRUS_EDR_MAC, 8, RuleCategory.ENDPOINT_HARDENING,
                    "CIS 10.1", "DGSSI-DNSSI-END-01",
                    "rule.R04.title", "rule.R04.desc", "rule.R04.remediation",
                    "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusEnabled",
                    "systemctl is-active clamav-daemon falcon-sensor mdatp; aa-status / getenforce",
                    false),
            new AuditRuleDefinition(
                    RuleId.R05_SCREEN_LOCK_TIMEOUT, 5, RuleCategory.IDENTITY_ACCESS,
                    "CIS 4.3", "DGSSI-DNSSI-IAM-04",
                    "rule.R05.title", "rule.R05.desc", "rule.R05.remediation",
                    "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name InactivityTimeoutSecs",
                    "gsettings get org.gnome.desktop.session idle-delay; gsettings get org.gnome.desktop.screensaver lock-enabled",
                    false),
            new AuditRuleDefinition(
                    RuleId.R06_OS_PATCH_HYGIENE, 8, RuleCategory.PATCH_APPLICATION,
                    "CIS 7.1 / 7.3", "DGSSI-DNSSI-PAT-01",
                    "rule.R06.title", "rule.R06.desc", "rule.R06.remediation",
                    "(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search(\"IsInstalled=0 and Type='Software'\")",
                    "apt-get -s -o Debug::NoLocking=true dist-upgrade || dnf -q check-update --security",
                    false),
            new AuditRuleDefinition(
                    RuleId.R07_UAC_SUDO_ENFORCEMENT, 6, RuleCategory.IDENTITY_ACCESS,
                    "CIS 4.7", "DGSSI-DNSSI-IAM-03",
                    "rule.R07.title", "rule.R07.desc", "rule.R07.remediation",
                    "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'",
                    "grep -E 'timestamp_timeout|use_pty|NOPASSWD' /etc/sudoers /etc/sudoers.d/*",
                    true),
            new AuditRuleDefinition(
                    RuleId.R08_REMOTE_ACCESS_HARDENING, 7, RuleCategory.NETWORK_PERIMETER,
                    "CIS 4.1 / 12.2", "DGSSI-DNSSI-NET-03",
                    "rule.R08.title", "rule.R08.desc", "rule.R08.remediation",
                    "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication",
                    "sshd -T / grep -E 'PermitRootLogin|PasswordAuthentication' /etc/ssh/sshd_config*",
                    false),
            new AuditRuleDefinition(
                    RuleId.R09_SMB_LEGACY_PROTOCOLS, 6, RuleCategory.NETWORK_PERIMETER,
                    "CIS 4.8", "DGSSI-DNSSI-NET-04",
                    "rule.R09.title", "rule.R09.desc", "rule.R09.remediation",
                    "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,RequireSecuritySignature",
                    "grep -i 'min protocol' /etc/samba/smb.conf; systemctl is-active smbd avahi-daemon",
                    false),
            new AuditRuleDefinition(
                    RuleId.R10_REMOVABLE_MEDIA_CONTROL, 5, RuleCategory.DATA_PROTECTION,
                    "CIS 10.3", "DGSSI-DNSSI-DAT-04",
                    "rule.R10.title", "rule.R10.desc", "rule.R10.remediation",
                    "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Name NoDriveTypeAutoRun",
                    "grep -rn 'usb-storage' /etc/modprobe.d/ /etc/udev/rules.d/",
                    false),
            new AuditRuleDefinition(
                    RuleId.R11_MEMORY_INTEGRITY_VBS, 7, RuleCategory.ENDPOINT_HARDENING,
                    "CIS 10.5", "DGSSI-DNSSI-END-03",
                    "rule.R11.title", "rule.R11.desc", "rule.R11.remediation",
                    "Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard; Confirm-SecureBootUEFI",
                    "cat /sys/kernel/security/lockdown /sys/kernel/security/lsm; mokutil --sb-state",
                    true),
            new AuditRuleDefinition(
                    RuleId.R12_AUDIT_LOGGING_RETENTION, 6, RuleCategory.LOGGING_MONITORING,
                    "CIS 8.2 / 8.5", "DGSSI-DNSSI-LOG-01",
                    "rule.R12.title", "rule.R12.desc", "rule.R12.remediation",
                    "Get-WinEvent -ListLog Security | Select-Object IsEnabled,MaximumSizeInBytes",
                    "systemctl is-active auditd systemd-journald; grep Storage /etc/systemd/journald.conf",
                    true),
            new AuditRuleDefinition(
                    RuleId.R13_PASSWORD_POLICY, 6, RuleCategory.IDENTITY_ACCESS,
                    "CIS 5.2", "DGSSI-DNSSI-IAM-02",
                    "rule.R13.title", "rule.R13.desc", "rule.R13.remediation",
                    "secedit /export /cfg %TEMP%\\secpol.cfg /quiet",
                    "cat /etc/security/pwquality.conf /etc/login.defs",
                    true),
            new AuditRuleDefinition(
                    RuleId.R14_CLEARTEXT_PORTS, 5, RuleCategory.NETWORK_PERIMETER,
                    "CIS 4.8 / 9.2", "DGSSI-DNSSI-NET-05",
                    "rule.R14.title", "rule.R14.desc", "rule.R14.remediation",
                    "Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort",
                    "Parse /proc/net/tcp & /proc/net/tcp6 (or ss -tlpn)",
                    false),
            new AuditRuleDefinition(
                    RuleId.R15_BROWSER_EXTENSIONS, 5, RuleCategory.PATCH_APPLICATION,
                    "CIS 9.1 / 9.5", "DGSSI-DNSSI-APP-02",
                    "rule.R15.title", "rule.R15.desc", "rule.R15.remediation",
                    "Inspect %LOCALAPPDATA% Chrome/Edge/Chromium & %APPDATA% Firefox manifests",
                    "Inspect ~/.config/google-chrome, ~/.config/chromium, ~/.config/microsoft-edge, ~/.mozilla/firefox",
                    false)
    );

    private static final Map<RuleId, AuditRuleDefinition> BY_ID = new EnumMap<>(RuleId.class);

    static {
        for (AuditRuleDefinition def : RULES) {
            BY_ID.put(def.id(), def);
        }
    }

    private AuditRuleCatalog() {
    }

    public static List<AuditRuleDefinition> allRules() {
        return RULES;
    }

    public static AuditRuleDefinition get(RuleId id) {
        return BY_ID.get(id);
    }

    public static int totalWeight() {
        return RULES.stream().mapToInt(AuditRuleDefinition::weight).sum();
    }
}

