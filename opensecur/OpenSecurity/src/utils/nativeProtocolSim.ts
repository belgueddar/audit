/**
 * Pure TypeScript simulation & Chrome Native Messaging 4-byte LE protocol engine
 * mirroring Java 25 `NativeMessagingHost` + v2.1.0 audit rules (R01..R15) & CMD_01..CMD_20.
 */

export type ScenarioId =
  | 'linux-hardened'
  | 'linux-docker-open'
  | 'linux-stale-apt-sudo'
  | 'win11-clm-entra';

export type RuleStatus = 'PASS' | 'WARN' | 'FAIL' | 'ERROR';

export type RuleCategoryId =
  | 'IDENTITY_ACCESS'
  | 'DATA_PROTECTION'
  | 'NETWORK_PERIMETER'
  | 'ENDPOINT_HARDENING'
  | 'PATCH_APPLICATIONS'
  | 'LOGGING_MONITORING';

export interface SimulatedNetworkInterface {
  name: string;
  displayName: string;
  macAddress: string;
  ipv4: string;
  ipv6: string;
  mtu: number;
  speedMbps: number;
  state: 'UP' | 'DOWN';
}

export interface SimulatedRuleEval {
  id: string;
  category?: RuleCategoryId;
  cisRef: string;
  titleEn: string;
  titleFr: string;
  weight: number;
  requiresElevation?: boolean;
  linuxCommandHint?: string;
  windowsCommandHint?: string;
  status: RuleStatus;
  v20Status: RuleStatus;
  blockerFixed?: string;
  probeStatus: string;
  messageEn: string;
  messageFr: string;
  evidence: string;
  remediationEn?: string;
  remediationFr?: string;
  durationMs: number;
  manualOverride?: boolean;
  overrideReason?: string;
}

export interface SimulatedExtensionFinding {
  id: string;
  browser: string;
  profile: string;
  name: string;
  version: string;
  sideloaded: boolean;
  highRiskPermissions: string[];
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
}

export interface SimulatedEndpoint {
  hostname: string;
  osName: string;
  osVersion: string;
  platform: 'LINUX' | 'WINDOWS';
  elevated: boolean;
  sudoUserResolved?: string;
  clmActive?: boolean;
  hardwareFingerprintSha256: string;
  cpuModel: string;
  ramTotalGb: number;
  manufacturer?: string;
  model?: string;
  logicalCores?: number;
  uptimeSeconds?: number;
  networkInterfaces?: SimulatedNetworkInterface[];
}

export interface SimulatedAuditReport {
  scenarioId: ScenarioId;
  hostVersion: '2.1.0';
  javaRuntime: string;
  globalScore: number;
  v20Score: number;
  riskLevel: 'EXCELLENT' | 'MODERATE' | 'HIGH_RISK' | 'CRITICAL';
  endpoint: SimulatedEndpoint;
  evaluations: SimulatedRuleEval[];
  browserSummary: {
    profilesScanned: number;
    totalExtensions: number;
    sideloadedCount: number;
    highRiskCount: number;
    findings: SimulatedExtensionFinding[];
  };
}

export interface AllowlistedCommandMeta {
  id: string;
  cisRef: string;
  requiresElevation: boolean;
  descriptionEn: string;
  descriptionFr: string;
  commandLine: string;
}

export interface NativeFramePacket {
  direction: 'REQUEST' | 'RESPONSE';
  payloadLengthBytes: number;
  headerBytesHex: string;
  hexPreview: string;
  jsonBody: Record<string, unknown>;
}

const MAX_NATIVE_MESSAGE_BYTES = 1024 * 1024;

export function encodeNativeFrame(payload: Record<string, unknown>): Uint8Array {
  const jsonBytes = new TextEncoder().encode(JSON.stringify(payload));
  if (jsonBytes.length > MAX_NATIVE_MESSAGE_BYTES) {
    throw new Error(`Native message exceeds 1 MiB Chrome stdio limit (${jsonBytes.length} bytes).`);
  }
  const frame = new Uint8Array(4 + jsonBytes.length);
  const view = new DataView(frame.buffer);
  view.setUint32(0, jsonBytes.length, true); // 4-byte Little-Endian length prefix
  frame.set(jsonBytes, 4);
  return frame;
}

export function decodeNativeFrame(frame: Uint8Array): { length: number; payload: Record<string, unknown> } {
  if (frame.length < 4) {
    throw new Error('Truncated Native Messaging frame (< 4 byte LE header).');
  }
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const length = view.getUint32(0, true);
  if (length <= 0 || length > MAX_NATIVE_MESSAGE_BYTES) {
    throw new Error(`Invalid Native Messaging payload length: ${length}`);
  }
  if (frame.length < 4 + length) {
    throw new Error(`Incomplete Native Messaging frame: expected ${length} bytes, got ${frame.length - 4}.`);
  }
  const bodySlice = frame.slice(4, 4 + length);
  const decoded = new TextDecoder().decode(bodySlice);
  return { length, payload: JSON.parse(decoded) as Record<string, unknown> };
}

export function formatHexFrame(frame: Uint8Array, maxBytes = 40): { headerHex: string; previewHex: string } {
  const headerHex = Array.from(frame.slice(0, 4))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(' ');
  const bodySlice = frame.slice(4, Math.min(frame.length, 4 + maxBytes));
  const bodyHex = Array.from(bodySlice)
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(' ');
  return {
    headerHex,
    previewHex: `[LE len: ${headerHex}] ${bodyHex}${frame.length > 4 + maxBytes ? ' ...' : ''}`,
  };
}

export const ALLOWLISTED_COMMANDS: AllowlistedCommandMeta[] = [
  { id: 'CMD_01', cisRef: 'CIS 5.4', requiresElevation: false, descriptionEn: 'Inspect local Administrators / sudo / wheel group members', descriptionFr: 'Inspecter les membres Administrateurs locaux / sudo / wheel', commandLine: 'getent group sudo wheel admin' },
  { id: 'CMD_02', cisRef: 'CIS 5.1', requiresElevation: false, descriptionEn: 'Enumerate local user accounts & login shells', descriptionFr: 'Énumérer les comptes utilisateurs locaux et shells de connexion', commandLine: "awk -F: '$3 == 0 || $3 >= 1000 {print $1\":\"$3\":\"$7}' /etc/passwd" },
  { id: 'CMD_03', cisRef: 'CIS 4.7', requiresElevation: true, descriptionEn: 'Audit UAC & sudoers NOPASSWD / use_pty directives', descriptionFr: 'Auditer UAC & directives NOPASSWD / use_pty dans sudoers', commandLine: "grep -rnE 'NOPASSWD|!authenticate|use_pty' /etc/sudoers /etc/sudoers.d" },
  { id: 'CMD_04', cisRef: 'CIS 3.6', requiresElevation: true, descriptionEn: 'Block device & BitLocker / LUKS encryption inventory', descriptionFr: 'Inventaire chiffrement disques BitLocker / LUKS', commandLine: 'lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT' },
  { id: 'CMD_05', cisRef: 'CIS 3.11', requiresElevation: true, descriptionEn: 'Verify TPM 2.0 hardware module presence', descriptionFr: 'Vérifier la présence du module matériel TPM 2.0', commandLine: 'ls -la /dev/tpm0 /dev/tpmrm0' },
  { id: 'CMD_06', cisRef: 'CIS 10.3', requiresElevation: false, descriptionEn: 'Inspect USB mass storage / removable media kernel module', descriptionFr: 'Inspecter le module noyau stockage de masse USB', commandLine: 'lsmod (check usb_storage)' },
  { id: 'CMD_07', cisRef: 'CIS 4.4', requiresElevation: true, descriptionEn: 'Inspect host firewall profile & ingress policy (UFW/nftables)', descriptionFr: 'Inspecter le profil pare-feu hôte & politique entrante (UFW/nftables)', commandLine: 'ufw status verbose' },
  { id: 'CMD_08', cisRef: 'CIS 9.2', requiresElevation: false, descriptionEn: 'List listening TCP ports & detect cleartext services', descriptionFr: 'Lister les ports TCP en écoute & détecter services en clair', commandLine: 'ss -tuln' },
  { id: 'CMD_09', cisRef: 'CIS 4.8', requiresElevation: true, descriptionEn: 'Audit SMBv1 / Samba protocol & signing configuration', descriptionFr: 'Auditer la configuration SMBv1 / Samba & signature', commandLine: 'testparm -s' },
  { id: 'CMD_10', cisRef: 'CIS 12.2', requiresElevation: true, descriptionEn: 'Inspect OpenSSH / RDP NLA remote access hardening', descriptionFr: 'Inspecter le durcissement accès distant OpenSSH / RDP NLA', commandLine: 'sshd -T' },
  { id: 'CMD_11', cisRef: 'CIS 13.3', requiresElevation: false, descriptionEn: 'Verify configured DNS resolver endpoints', descriptionFr: 'Vérifier les résolveurs DNS configurés', commandLine: 'cat /etc/resolv.conf' },
  { id: 'CMD_12', cisRef: 'CIS 10.5', requiresElevation: false, descriptionEn: 'Inspect Linux kernel lockdown, LSM & Windows VBS/HVCI', descriptionFr: 'Inspecter lockdown noyau Linux, LSM & Windows VBS/HVCI', commandLine: 'cat /sys/kernel/security/lockdown /sys/kernel/security/lsm' },
  { id: 'CMD_13', cisRef: 'CIS 10.5', requiresElevation: true, descriptionEn: 'Verify UEFI Secure Boot firmware state', descriptionFr: 'Vérifier l’état UEFI Secure Boot du firmware', commandLine: 'mokutil --sb-state' },
  { id: 'CMD_14', cisRef: 'CIS 10.1', requiresElevation: false, descriptionEn: 'Verify Antivirus / EDR & AppArmor/SELinux protection', descriptionFr: 'Vérifier la protection Antivirus / EDR & AppArmor/SELinux', commandLine: 'systemctl list-units --all --no-pager apparmor.service clamav-daemon.service falcon-sensor.service sentinelone.service mdatp.service' },
  { id: 'CMD_15', cisRef: 'CIS 7.1', requiresElevation: false, descriptionEn: 'Simulate full APT dist-upgrade / OS patch hygiene check', descriptionFr: 'Simuler dist-upgrade APT / vérification hygiène correctifs OS', commandLine: 'apt-get -s -o Debug::NoLocking=true dist-upgrade' },
  { id: 'CMD_16', cisRef: 'CIS 4.8', requiresElevation: false, descriptionEn: 'Enumerate running background system services', descriptionFr: 'Énumérer les services système actifs en arrière-plan', commandLine: 'systemctl list-units --type=service --state=running --no-pager' },
  { id: 'CMD_17', cisRef: 'CIS 2.1', requiresElevation: false, descriptionEn: 'Audit enabled startup units & persistence entries', descriptionFr: 'Auditer les services activés au démarrage & persistance', commandLine: 'systemctl list-unit-files --type=service --state=enabled --no-pager' },
  { id: 'CMD_18', cisRef: 'CIS 8.2', requiresElevation: true, descriptionEn: 'Check Security Event Log / journald retention usage', descriptionFr: 'Vérifier la rétention du journal Security / journald', commandLine: 'journalctl --disk-usage' },
  { id: 'CMD_19', cisRef: 'CIS 8.5', requiresElevation: true, descriptionEn: 'Verify auditd, journald & rsyslog logging daemons', descriptionFr: 'Vérifier les démons de journalisation auditd, journald & rsyslog', commandLine: 'systemctl list-units --all --no-pager auditd.service systemd-journald.service rsyslog.service' },
  { id: 'CMD_20', cisRef: 'CIS 9.1 / 9.5', requiresElevation: false, descriptionEn: 'On-disk browser extension risk & sideload audit (Chrome/Edge/Brave/Firefox)', descriptionFr: 'Audit disque extensions navigateur & chargement latéral (Chrome/Edge/Brave/Firefox)', commandLine: 'Internal Java BrowserExtensionAuditService (Chrome/Edge/Chromium/Firefox)' },
];

export function computeWeightedScore(evals: SimulatedRuleEval[], useLegacyV20 = false): number {
  let maxWeight = 0;
  let earned = 0;
  for (const ev of evals) {
    maxWeight += ev.weight;
    const st = useLegacyV20 ? ev.v20Status : ev.status;
    if (st === 'PASS') earned += ev.weight;
    else if (st === 'WARN') earned += ev.weight * 0.5;
  }
  return maxWeight === 0 ? 0 : Math.round((earned / maxWeight) * 100);
}

export function computeRiskLevelFromScore(score: number): SimulatedAuditReport['riskLevel'] {
  if (score >= 85) return 'EXCELLENT';
  if (score >= 65) return 'MODERATE';
  if (score >= 40) return 'HIGH_RISK';
  return 'CRITICAL';
}

export function buildScenarioReport(scenarioId: ScenarioId): SimulatedAuditReport {
  const baseRules: Array<
    Omit<
      SimulatedRuleEval,
      'status' | 'v20Status' | 'probeStatus' | 'messageEn' | 'messageFr' | 'evidence' | 'durationMs'
    >
  > = [
    {
      id: 'R01',
      category: 'IDENTITY_ACCESS',
      cisRef: 'CIS 5.4 / DGSSI-IAM-01',
      titleEn: 'Local Admins & Sudoers',
      titleFr: 'Admins Locaux & Sudoers',
      weight: 8,
      requiresElevation: true,
      linuxCommandHint: 'getent group sudo wheel && sudo grep -rn "NOPASSWD" /etc/sudoers /etc/sudoers.d/',
      windowsCommandHint: 'Get-CimInstance Win32_GroupUser | Where-Object { $_.GroupComponent.Name -eq "Administrators" }',
      remediationEn: 'Restrict sudo/wheel/Administrators group membership and remove NOPASSWD directives.',
      remediationFr: 'Restreindre les membres sudo/wheel/Administrateurs et supprimer les directives NOPASSWD.',
    },
    {
      id: 'R02',
      category: 'DATA_PROTECTION',
      cisRef: 'CIS 3.6 / DGSSI-DAT-02',
      titleEn: 'Full Disk Encryption',
      titleFr: 'Chiffrement Disque Complet',
      weight: 10,
      requiresElevation: true,
      linuxCommandHint: 'lsblk -f -o NAME,FSTYPE,MOUNTPOINT | grep crypto_LUKS',
      windowsCommandHint: 'manage-bde -status C:',
      remediationEn: 'Enable LUKS2 full-disk encryption on root volume or BitLocker with TPM 2.0 protector.',
      remediationFr: 'Activer le chiffrement complet LUKS2 sur le volume racine ou BitLocker avec TPM 2.0.',
    },
    {
      id: 'R03',
      category: 'NETWORK_PERIMETER',
      cisRef: 'CIS 4.4 / DGSSI-NET-01',
      titleEn: 'Host Firewall Policy',
      titleFr: 'Pare-feu Hôte Actif',
      weight: 8,
      requiresElevation: true,
      linuxCommandHint: 'sudo ufw status verbose || sudo nft list ruleset',
      windowsCommandHint: 'Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction',
      remediationEn: 'Set default INPUT policy to DROP/REJECT via ufw enable or nftables hook input { policy drop; }.',
      remediationFr: 'Configurer INPUT sur DROP/REJECT via ufw enable ou nftables policy drop.',
    },
    {
      id: 'R04',
      category: 'ENDPOINT_HARDENING',
      cisRef: 'CIS 10.1 / DGSSI-MAL-01',
      titleEn: 'Antivirus / EDR & MAC',
      titleFr: 'Antivirus / EDR & MAC',
      weight: 8,
      requiresElevation: false,
      linuxCommandHint: 'systemctl is-active clamav-daemon && cat /sys/module/apparmor/parameters/enabled',
      windowsCommandHint: 'Get-MpComputerStatus | Select-Object AMServiceEnabled,RealTimeProtectionEnabled',
      remediationEn: 'Activate real-time EDR/AV protection and enforce AppArmor or SELinux in enforcing mode.',
      remediationFr: 'Activer la protection EDR/AV temps réel et AppArmor/SELinux en mode Enforcing.',
    },
    {
      id: 'R05',
      category: 'IDENTITY_ACCESS',
      cisRef: 'CIS 4.3 / DGSSI-SES-02',
      titleEn: 'Idle Session Lock',
      titleFr: 'Verrouillage Session Inactif',
      weight: 5,
      requiresElevation: false,
      linuxCommandHint: 'gsettings get org.gnome.desktop.session idle-delay',
      windowsCommandHint: 'Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" -Name InactivityTimeoutSecs',
      remediationEn: 'Configure inactivity screen lock timeout <= 600 seconds via GPO or dconf policy.',
      remediationFr: 'Configurer le délai de verrouillage <= 600 secondes via GPO ou politique dconf.',
    },
    {
      id: 'R06',
      category: 'PATCH_APPLICATIONS',
      cisRef: 'CIS 7.3 / DGSSI-PAT-01',
      titleEn: 'OS Patch Hygiene',
      titleFr: 'Hygiène Correctifs OS',
      weight: 8,
      requiresElevation: false,
      linuxCommandHint: 'apt-get -s -o Debug::NoLocking=true dist-upgrade && stat -c %Y /var/cache/apt/pkgcache.bin',
      windowsCommandHint: 'Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5',
      remediationEn: 'Run sudo apt-get update && sudo apt-get dist-upgrade -y and enable unattended-upgrades.',
      remediationFr: 'Exécuter sudo apt-get update && sudo apt-get dist-upgrade -y.',
    },
    {
      id: 'R07',
      category: 'IDENTITY_ACCESS',
      cisRef: 'CIS 4.7 / DGSSI-IAM-04',
      titleEn: 'UAC / Sudo Hardening',
      titleFr: 'Durcissement UAC / Sudo',
      weight: 6,
      requiresElevation: true,
      linuxCommandHint: 'sudo grep -R "use_pty" /etc/sudoers /etc/sudoers.d/',
      windowsCommandHint: 'Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" -Name EnableLUA,ConsentPromptBehaviorAdmin',
      remediationEn: 'Enforce Defaults use_pty,passwd_timeout=1 in /etc/sudoers or EnableLUA=1 on Windows.',
      remediationFr: 'Imposer Defaults use_pty,passwd_timeout=1 dans /etc/sudoers ou EnableLUA=1 sous Windows.',
    },
    {
      id: 'R08',
      category: 'NETWORK_PERIMETER',
      cisRef: 'CIS 12.2 / DGSSI-NET-03',
      titleEn: 'Remote Access (RDP NLA / SSH)',
      titleFr: 'Accès Distant (RDP NLA / SSH)',
      weight: 7,
      requiresElevation: false,
      linuxCommandHint: 'sudo /usr/sbin/sshd -T | grep -E "permitrootlogin|passwordauthentication"',
      windowsCommandHint: 'Get-ItemProperty "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" -Name UserAuthentication',
      remediationEn: 'Disable PermitRootLogin and PasswordAuthentication in /etc/ssh/sshd_config or require RDP NLA.',
      remediationFr: 'Désactiver PermitRootLogin et PasswordAuthentication dans /etc/ssh/sshd_config ou exiger NLA.',
    },
    {
      id: 'R09',
      category: 'NETWORK_PERIMETER',
      cisRef: 'CIS 4.8 / DGSSI-NET-04',
      titleEn: 'SMBv1 & LLMNR Hardening',
      titleFr: 'Blocage SMBv1 & LLMNR',
      weight: 6,
      requiresElevation: false,
      linuxCommandHint: 'resolvectl status | grep -i llmnr',
      windowsCommandHint: 'Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,RequireSecuritySignature',
      remediationEn: 'Disable SMBv1 protocol, require SMB security signatures, and disable LLMNR.',
      remediationFr: 'Désactiver SMBv1, exiger la signature SMB et désactiver LLMNR.',
    },
    {
      id: 'R10',
      category: 'DATA_PROTECTION',
      cisRef: 'CIS 4.10 / DGSSI-MED-01',
      titleEn: 'USB Automount Control',
      titleFr: 'Contrôle Montage USB',
      weight: 5,
      requiresElevation: false,
      linuxCommandHint: 'gsettings get org.gnome.desktop.media-handling automount',
      windowsCommandHint: 'Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR" -Name Start',
      remediationEn: 'Disable removable media automount via dconf/udev or set USBSTOR Start=4.',
      remediationFr: 'Désactiver le montage automatique USB via dconf/udev ou définir USBSTOR Start=4.',
    },
    {
      id: 'R11',
      category: 'ENDPOINT_HARDENING',
      cisRef: 'CIS 10.5 / DGSSI-SYS-03',
      titleEn: 'Kernel Lockdown / VBS',
      titleFr: 'Lockdown Noyau / VBS',
      weight: 7,
      requiresElevation: true,
      linuxCommandHint: 'cat /sys/kernel/security/lockdown && mokutil --sb-state',
      windowsCommandHint: 'Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard',
      remediationEn: 'Enable UEFI Secure Boot and Linux kernel lockdown=integrity or Windows HVCI.',
      remediationFr: 'Activer UEFI Secure Boot et kernel lockdown=integrity ou Windows HVCI.',
    },
    {
      id: 'R12',
      category: 'LOGGING_MONITORING',
      cisRef: 'CIS 8.2 / DGSSI-LOG-01',
      titleEn: 'Audit Log Retention',
      titleFr: 'Rétention Journaux Audit',
      weight: 6,
      requiresElevation: true,
      linuxCommandHint: 'systemctl is-active auditd systemd-journald',
      windowsCommandHint: 'wevtutil gl Security',
      remediationEn: 'Enable auditd and persistent systemd-journald storage or set Security Event Log >= 192 MB.',
      remediationFr: 'Activer auditd et systemd-journald persistant ou configurer le journal Security >= 192 Mo.',
    },
    {
      id: 'R13',
      category: 'IDENTITY_ACCESS',
      cisRef: 'CIS 5.2 / DGSSI-IAM-02',
      titleEn: 'Password & PAM Policy',
      titleFr: 'Politique Mots de Passe & PAM',
      weight: 6,
      requiresElevation: true,
      linuxCommandHint: 'grep -E "minlen|pam_pwquality" /etc/security/pwquality.conf /etc/pam.d/common-password',
      windowsCommandHint: 'net accounts',
      remediationEn: 'Enforce minimum password length >= 14 via pam_pwquality or domain GPO.',
      remediationFr: 'Imposer une longueur minimale de mot de passe >= 14 via pam_pwquality ou GPO.',
    },
    {
      id: 'R14',
      category: 'NETWORK_PERIMETER',
      cisRef: 'CIS 4.1 / DGSSI-NET-05',
      titleEn: 'Cleartext Listening Ports',
      titleFr: 'Ports En Clair En Écoute',
      weight: 5,
      requiresElevation: false,
      linuxCommandHint: 'ss -tlpn | grep -E ":(21|23|69|512|513|514|6379)\\b"',
      windowsCommandHint: 'Get-NetTCPConnection -State Listen | Where-Object LocalPort -in 21,23,69,6379',
      remediationEn: 'Disable cleartext FTP/Telnet/TFTP listeners and bind local caches to 127.0.0.1.',
      remediationFr: 'Désactiver les services en clair FTP/Telnet/TFTP et lier les caches locaux à 127.0.0.1.',
    },
    {
      id: 'R15',
      category: 'PATCH_APPLICATIONS',
      cisRef: 'CIS 9.5 / DGSSI-BRW-01',
      titleEn: 'Browser Extension Surface',
      titleFr: 'Surface Extensions Navigateur',
      weight: 5,
      requiresElevation: false,
      linuxCommandHint: 'AuditCraft --scan --format json',
      windowsCommandHint: 'auditcraft-cli.exe --scan --format json',
      remediationEn: 'Remove sideloaded/unpacked browser extensions and enforce ExtensionInstallAllowlist policy.',
      remediationFr: 'Supprimer les extensions chargées manuellement et appliquer la liste blanche entreprise.',
    },
  ];

  const defaultPass = (
    r: (typeof baseRules)[number],
    msgEn: string,
    msgFr: string,
    ev: string,
    extra?: Partial<SimulatedRuleEval>
  ): SimulatedRuleEval => ({
    ...r,
    status: 'PASS',
    v20Status: 'PASS',
    probeStatus: 'PASS',
    messageEn: msgEn,
    messageFr: msgFr,
    evidence: ev,
    durationMs: 18 + (r.id.charCodeAt(2) % 19),
    ...extra,
  });

  if (scenarioId === 'linux-docker-open') {
    const evals: SimulatedRuleEval[] = baseRules.map((r) => {
      if (r.id === 'R03') {
        return {
          ...r,
          status: 'FAIL',
          v20Status: 'PASS',
          blockerFixed: 'B1',
          probeStatus: 'FAIL',
          messageEn:
            'Docker chains present, but INPUT chain policy is ACCEPT with zero ingress drop/reject rules.',
          messageFr:
            'Chaînes Docker présentes, mais la politique INPUT est ACCEPT sans règle DROP/REJECT entrante.',
          evidence:
            'iptables -S => -P INPUT ACCEPT | -N DOCKER | -N DOCKER-USER\nnft list ruleset => chain INPUT { type filter hook input priority 0; policy accept; }',
          durationMs: 34,
        };
      }
      if (r.id === 'R13') {
        return defaultPass(
          r,
          'Inline PAM pam_pwquality.so minlen=14 validated inside /etc/pam.d/common-password.',
          'Paramètre PAM inline pam_pwquality.so minlen=14 validé dans /etc/pam.d/common-password.',
          '/etc/pam.d/common-password: password requisite pam_pwquality.so retry=3 minlen=14',
          { v20Status: 'WARN', blockerFixed: 'B3' }
        );
      }
      return defaultPass(
        r,
        `${r.titleEn} verified compliant.`,
        `${r.titleFr} conforme.`,
        `[${r.id}] Linux probe OK`
      );
    });

    const v21Score = computeWeightedScore(evals, false);
    const v20Score = computeWeightedScore(evals, true);
    return {
      scenarioId,
      hostVersion: '2.1.0',
      javaRuntime: 'Java 25.0.4 LTS (FFM)',
      globalScore: v21Score,
      v20Score,
      riskLevel: computeRiskLevelFromScore(v21Score),
      endpoint: {
        hostname: 'ws-dev-docker-04.ormvaa.ma',
        osName: 'Ubuntu 26.04 LTS',
        osVersion: '6.17.0-generic',
        platform: 'LINUX',
        elevated: true,
        hardwareFingerprintSha256:
          '8a49c0d1f3e2b7a911450298c4d7e10293847561029384756abcdef123456789',
        cpuModel: 'AMD Ryzen 7 PRO 8840U',
        ramTotalGb: 32,
        manufacturer: 'Lenovo',
        model: 'ThinkPad P14s Gen 5',
        logicalCores: 16,
        uptimeSeconds: 184320,
        networkInterfaces: [
          {
            name: 'eth0',
            displayName: 'Realtek RTL8111/8168 GbE',
            macAddress: '00:E0:4C:68:12:A4',
            ipv4: '10.42.18.44/24',
            ipv6: 'fe80::2e0:4cff:fe68:12a4',
            mtu: 1500,
            speedMbps: 1000,
            state: 'UP',
          },
          {
            name: 'docker0',
            displayName: 'Docker Bridge Virtual NIC',
            macAddress: '02:42:AC:11:00:01',
            ipv4: '172.17.0.1/16',
            ipv6: 'fe80::42:acff:fe11:1',
            mtu: 1500,
            speedMbps: 10000,
            state: 'UP',
          },
          {
            name: 'wlan0',
            displayName: 'Qualcomm FastConnect 7800 Wi-Fi 7',
            macAddress: 'B4:8C:9D:31:55:09',
            ipv4: '—',
            ipv6: '—',
            mtu: 1500,
            speedMbps: 0,
            state: 'DOWN',
          },
        ],
      },
      evaluations: evals,
      browserSummary: {
        profilesScanned: 2,
        totalExtensions: 3,
        sideloadedCount: 0,
        highRiskCount: 0,
        findings: [
          {
            id: 'opalebcfghijklmnopalebcfghijklmn',
            browser: 'Google Chrome',
            profile: 'Default',
            name: 'AuditCraft Companion (Trusted Allowlist)',
            version: '2.1.0',
            sideloaded: false,
            highRiskPermissions: ['nativeMessaging', 'management'],
            severity: 'LOW',
          },
        ],
      },
    };
  }

  if (scenarioId === 'linux-stale-apt-sudo') {
    const evals: SimulatedRuleEval[] = baseRules.map((r) => {
      if (r.id === 'R06') {
        return {
          ...r,
          status: 'FAIL',
          v20Status: 'PASS',
          blockerFixed: 'B2',
          probeStatus: 'FAIL',
          messageEn:
            'APT index stale by 45 days (/var/cache/apt/pkgcache.bin); dist-upgrade simulation also flags 2 held-back kernel updates.',
          messageFr:
            'Index APT obsolète depuis 45 jours (/var/cache/apt/pkgcache.bin) ; dist-upgrade signale 2 mises à jour noyau.',
          evidence:
            'apt-get -s -o Debug::NoLocking=true dist-upgrade => 2 upgraded (linux-image-generic)\npkgcache.bin age: 45d (> 30d limit)',
          durationMs: 62,
        };
      }
      if (r.id === 'R05' || r.id === 'R10' || r.id === 'R15') {
        return defaultPass(
          r,
          `${r.titleEn} verified via resolved SUDO_USER desktop session (/home/k.benali).`,
          `${r.titleFr} vérifié via session bureau SUDO_USER (/home/k.benali).`,
          `SUDO_USER=k.benali uid=1001 DBUS=unix:path=/run/user/1001/bus`,
          { v20Status: 'ERROR', blockerFixed: 'B5' }
        );
      }
      return defaultPass(
        r,
        `${r.titleEn} verified with /usr/sbin:/sbin in PATH.`,
        `${r.titleFr} vérifié avec /usr/sbin:/sbin dans PATH.`,
        `[${r.id}] PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin`,
        { blockerFixed: 'B4' }
      );
    });

    const v21Score = computeWeightedScore(evals, false);
    return {
      scenarioId,
      hostVersion: '2.1.0',
      javaRuntime: 'Java 25.0.4 LTS (FFM)',
      globalScore: v21Score,
      v20Score: computeWeightedScore(evals, true),
      riskLevel: computeRiskLevelFromScore(v21Score),
      endpoint: {
        hostname: 'station-sig-09.ormvaa.ma',
        osName: 'Debian 13 (Trixie)',
        osVersion: '6.12.14-amd64',
        platform: 'LINUX',
        elevated: true,
        sudoUserResolved: 'k.benali (/home/k.benali)',
        hardwareFingerprintSha256:
          '41e7b29034912083aabbccddeeff00112233445566778899aabbccddeeff9012',
        cpuModel: 'Intel Core Ultra 7 155H',
        ramTotalGb: 16,
        manufacturer: 'Dell Inc.',
        model: 'Latitude 5550',
        logicalCores: 16,
        uptimeSeconds: 412900,
        networkInterfaces: [
          {
            name: 'enp0s31f6',
            displayName: 'Intel Ethernet Connection I219-LM',
            macAddress: '3C:52:82:91:04:7B',
            ipv4: '10.42.22.109/24',
            ipv6: 'fe80::3e52:82ff:fe91:47b',
            mtu: 1500,
            speedMbps: 1000,
            state: 'UP',
          },
          {
            name: 'wlp0s20f3',
            displayName: 'Intel Wi-Fi 6E AX211',
            macAddress: 'A8:93:4A:19:C2:11',
            ipv4: '192.168.10.54/24',
            ipv6: 'fe80::aa93:4aff:fe19:c211',
            mtu: 1500,
            speedMbps: 866,
            state: 'UP',
          },
        ],
      },
      evaluations: evals,
      browserSummary: {
        profilesScanned: 3,
        totalExtensions: 4,
        sideloadedCount: 1,
        highRiskCount: 1,
        findings: [
          {
            id: 'cccccccccccccccccccccccccccccccc',
            browser: 'Chromium',
            profile: 'Default',
            name: 'Broken Unpacked Helper (blank path guarded)',
            version: '0.1.0',
            sideloaded: true,
            highRiskPermissions: ['sideloaded_or_unpacked'],
            severity: 'HIGH',
          },
        ],
      },
    };
  }

  if (scenarioId === 'win11-clm-entra') {
    const evals: SimulatedRuleEval[] = baseRules.map((r) => {
      if (r.id === 'R01') {
        return defaultPass(
          r,
          'Entra ID joined administrators enumerated cleanly via Win32_GroupUser CIM fallback under PowerShell CLM.',
          'Administrateurs joints Entra ID énumérés via Win32_GroupUser CIM sous PowerShell CLM.',
          'SessionState.LanguageMode=ConstrainedLanguage; whoami /groups S-1-16-8192; Get-LocalGroupMember failed -> CIM fallback succeeded (2 admins)',
          { v20Status: 'ERROR', blockerFixed: 'B6' }
        );
      }
      if (r.id === 'R02' || r.id === 'R12' || r.id === 'R13') {
        const probeTool =
          r.id === 'R02'
            ? 'Win32_EncryptableVolume CIM'
            : r.id === 'R12'
              ? 'Get-WinEvent -ListLog Security'
              : 'secedit.exe security policy export';
        return {
          ...r,
          status: 'ERROR',
          v20Status: 'ERROR',
          blockerFixed: 'B6',
          probeStatus: 'INSUFFICIENT_PRIVILEGES',
          messageEn: `INSUFFICIENT_PRIVILEGES: ${probeTool} requires elevated Administrator token.`,
          messageFr: `INSUFFICIENT_PRIVILEGES : ${probeTool} requiert un jeton Administrateur élevé.`,
          evidence:
            `${probeTool} exit=5 (Access is denied) cleanly mapped to INSUFFICIENT_PRIVILEGES (fail-closed 0 pts, never false PASS)`,
          remediationEn:
            'Launch AuditCraft with Administrator privileges to evaluate privileged endpoint controls.',
          remediationFr: 'Lancer AuditCraft en tant qu’Administrateur.',
          durationMs: 41,
        };
      }
      return defaultPass(
        r,
        `${r.titleEn} verified in WDAC Constrained Language Mode without .NET ::new() constructor calls.`,
        `${r.titleFr} vérifié en mode CLM WDAC sans appel constructeur .NET ::new().`,
        `PS_PREAMBLE LanguageMode=ConstrainedLanguage bypass guard active`,
        { v20Status: 'ERROR', blockerFixed: 'B4' }
      );
    });

    const winScore = computeWeightedScore(evals, false);
    return {
      scenarioId,
      hostVersion: '2.1.0',
      javaRuntime: 'Java 25.0.4 LTS (FFM)',
      globalScore: winScore,
      v20Score: computeWeightedScore(evals, true),
      riskLevel: computeRiskLevelFromScore(winScore),
      endpoint: {
        hostname: 'ORMVAA-ENTRA-114',
        osName: 'Windows 11 Enterprise 25H2',
        osVersion: '10.0.26200',
        platform: 'WINDOWS',
        elevated: false,
        clmActive: true,
        hardwareFingerprintSha256:
          'c7018f4490aa12bb34cc56dd78ee90ff11223344556677889900aabbccddeeff',
        cpuModel: 'Intel Core Ultra 5 235U',
        ramTotalGb: 16,
        manufacturer: 'HP',
        model: 'EliteBook 840 14 inch G11',
        logicalCores: 14,
        uptimeSeconds: 68400,
        networkInterfaces: [
          {
            name: 'Ethernet0',
            displayName: 'Intel Ethernet Connection I219-LM',
            macAddress: 'D8:BB:C1:44:02:19',
            ipv4: '10.42.90.114/24',
            ipv6: 'fe80::dabb:c1ff:fe44:219',
            mtu: 1500,
            speedMbps: 1000,
            state: 'UP',
          },
          {
            name: 'vEthernet (WSL)',
            displayName: 'Hyper-V Virtual Ethernet Adapter',
            macAddress: '00:15:5D:8A:41:02',
            ipv4: '172.24.160.1/20',
            ipv6: 'fe80::215:5dff:fe8a:4102',
            mtu: 1500,
            speedMbps: 10000,
            state: 'UP',
          },
        ],
      },
      evaluations: evals,
      browserSummary: {
        profilesScanned: 2,
        totalExtensions: 2,
        sideloadedCount: 0,
        highRiskCount: 0,
        findings: [
          {
            id: 'opalebcfghijklmnopalebcfghijklmn',
            browser: 'Microsoft Edge',
            profile: 'Default',
            name: 'AuditCraft Companion (Trusted Allowlist)',
            version: '2.1.0',
            sideloaded: false,
            highRiskPermissions: ['nativeMessaging', 'management'],
            severity: 'LOW',
          },
        ],
      },
    };
  }

  // Default: linux-hardened
  const evals: SimulatedRuleEval[] = baseRules.map((r) =>
    defaultPass(
      r,
      `${r.titleEn} verified compliant against CIS v8 / DGSSI.`,
      `${r.titleFr} vérifié conforme aux référentiels CIS v8 / DGSSI.`,
      `[${r.id}] Hardened baseline passed`
    )
  );
  return {
    scenarioId: 'linux-hardened',
    hostVersion: '2.1.0',
    javaRuntime: 'Java 25.0.4 LTS (FFM)',
    globalScore: 100,
    v20Score: 100,
    riskLevel: 'EXCELLENT',
    endpoint: {
      hostname: 'sec-bastion-01.ormvaa.ma',
      osName: 'Ubuntu 26.04 LTS',
      osVersion: '6.17.0-hardened',
      platform: 'LINUX',
      elevated: true,
      hardwareFingerprintSha256:
        '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      cpuModel: 'AMD EPYC 4464P',
      ramTotalGb: 64,
      manufacturer: 'Supermicro',
      model: 'SYS-111E-WR',
      logicalCores: 24,
      uptimeSeconds: 1296000,
      networkInterfaces: [
        {
          name: 'eno1',
          displayName: 'Intel I210 Gigabit Network Connection',
          macAddress: 'AC:1F:6B:88:20:01',
          ipv4: '10.42.1.10/24',
          ipv6: 'fe80::ae1f:6bff:fe88:2001',
          mtu: 1500,
          speedMbps: 1000,
          state: 'UP',
        },
        {
          name: 'eno2',
          displayName: 'Intel I210 Management VLAN',
          macAddress: 'AC:1F:6B:88:20:02',
          ipv4: '10.42.250.10/24',
          ipv6: 'fe80::ae1f:6bff:fe88:2002',
          mtu: 9000,
          speedMbps: 1000,
          state: 'UP',
        },
      ],
    },
    evaluations: evals,
    browserSummary: {
      profilesScanned: 2,
      totalExtensions: 2,
      sideloadedCount: 0,
      highRiskCount: 0,
      findings: [
        {
          id: 'opalebcfghijklmnopalebcfghijklmn',
          browser: 'Google Chrome',
          profile: 'Default',
          name: 'AuditCraft Companion (Trusted Allowlist)',
          version: '2.1.0',
          sideloaded: false,
          highRiskPermissions: ['nativeMessaging', 'management'],
          severity: 'LOW',
        },
        {
          id: 'mpalebcfghijklmnopalebcfghijklmp',
          browser: 'Google Chrome',
          profile: 'Default',
          name: 'uBlock Origin Lite',
          version: '2026.10',
          sideloaded: false,
          highRiskPermissions: [],
          severity: 'LOW',
        },
      ],
    },
  };
}

export function dispatchSimulatedNativeRequest(
  scenarioId: ScenarioId,
  request: { action: string; commandId?: string }
): { reqPacket: NativeFramePacket; resPacket: NativeFramePacket; responseBody: Record<string, unknown> } {
  const report = buildScenarioReport(scenarioId);
  let responseBody: Record<string, unknown>;

  const timestamp = new Date().toISOString();

  switch (request.action) {
    case 'PING':
      responseBody = {
        ok: true,
        action: 'PING',
        payload: {
          status: 'PONG',
          host: 'ma.ormvaa.cyberaudit.host',
          appVersion: '2.1.0',
          javaVersion: '25.0.4',
          osName: report.endpoint.osName,
          os: report.endpoint.osName,
          platform: report.endpoint.platform,
          elevated: report.endpoint.elevated,
        },
        error: null,
        timestamp,
      };
      break;
    case 'GET_HARDWARE_FINGERPRINT':
      responseBody = {
        ok: true,
        action: 'GET_HARDWARE_FINGERPRINT',
        payload: report.endpoint,
        error: null,
        timestamp,
      };
      break;
    case 'RUN_AUDIT':
      responseBody = {
        ok: true,
        action: 'RUN_AUDIT',
        payload: {
          reportId: `ORMVAA-${report.scenarioId.toUpperCase().slice(0, 8)}`,
          generatedAt: timestamp,
          globalScore: report.globalScore,
          riskLevel: report.riskLevel,
          passedCount: report.evaluations.filter((e) => e.status === 'PASS').length,
          warningCount: report.evaluations.filter((e) => e.status === 'WARN').length,
          failedCount: report.evaluations.filter((e) => e.status === 'FAIL').length,
          errorCount: report.evaluations.filter((e) => e.status === 'ERROR').length,
          isSimulated: false,
          simulationReason: '',
          sha256Checksum: report.endpoint.hardwareFingerprintSha256,
          endpoint: report.endpoint,
          evaluations: report.evaluations,
        },
        error: null,
        timestamp,
      };
      break;
    case 'RUN_BROWSER_AUDIT':
      responseBody = {
        ok: true,
        action: 'RUN_BROWSER_AUDIT',
        payload: report.browserSummary,
        error: null,
        timestamp,
      };
      break;
    case 'LIST_COMMANDS':
      responseBody = {
        ok: true,
        action: 'LIST_COMMANDS',
        payload: ALLOWLISTED_COMMANDS,
        error: null,
        timestamp,
      };
      break;
    case 'RUN_COMMAND': {
      const cmd = ALLOWLISTED_COMMANDS.find((c) => c.id === request.commandId) ?? ALLOWLISTED_COMMANDS[0];
      responseBody = {
        ok: true,
        action: 'RUN_COMMAND',
        payload: {
          commandId: cmd.id,
          executedCommand: cmd.commandLine,
          exitCode: cmd.requiresElevation && !report.endpoint.elevated ? 5 : 0,
          durationMs: 27,
          detectedAnomalies:
            scenarioId === 'linux-docker-open' && cmd.id === 'CMD_07'
              ? ['OPEN_INPUT_ACCEPT_POLICY']
              : scenarioId === 'linux-stale-apt-sudo' && cmd.id === 'CMD_15'
                ? ['STALE_APT_INDEX_45D', 'HELD_BACK_KERNEL_UPDATES']
                : [],
          stdout:
            cmd.requiresElevation && !report.endpoint.elevated
              ? ''
              : `[${report.endpoint.hostname}] Verified output for ${cmd.id} (${cmd.cisRef}) under v2.1.0`,
          stderr:
            cmd.requiresElevation && !report.endpoint.elevated
              ? 'INSUFFICIENT_PRIVILEGES: Run ormvaa-native-host elevated for this command.'
              : '',
        },
      };
      break;
    }
    default:
      responseBody = {
        ok: false,
        action: request.action,
        error: `Unsupported native action: ${request.action}`,
      };
  }

  const reqBytes = encodeNativeFrame(request);
  const resBytes = encodeNativeFrame(responseBody);
  const reqHex = formatHexFrame(reqBytes);
  const resHex = formatHexFrame(resBytes);

  return {
    reqPacket: {
      direction: 'REQUEST',
      payloadLengthBytes: reqBytes.length - 4,
      headerBytesHex: reqHex.headerHex,
      hexPreview: reqHex.previewHex,
      jsonBody: request,
    },
    resPacket: {
      direction: 'RESPONSE',
      payloadLengthBytes: resBytes.length - 4,
      headerBytesHex: resHex.headerHex,
      hexPreview: resHex.previewHex,
      jsonBody: responseBody,
    },
    responseBody,
  };
}

export function generateSarif21Report(
  report: SimulatedAuditReport,
  lang: 'en' | 'fr' = 'en',
  isSimulatedOverride = false
): string {
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AuditCraft',
            semanticVersion: report.hostVersion,
            informationUri: 'https://auditcraft.dev',
            rules: report.evaluations.map((ev) => ({
              id: ev.id,
              name: ev.titleEn,
              shortDescription: { text: lang === 'fr' ? ev.titleFr : ev.titleEn },
              properties: {
                cisRef: ev.cisRef,
                weight: ev.weight,
                category: ev.category ?? 'ENDPOINT_HARDENING',
              },
            })),
          },
        },
        results: report.evaluations.map((ev) => ({
          ruleId: ev.id,
          kind: ev.status === 'PASS' ? 'pass' : ev.status === 'ERROR' ? 'open' : 'fail',
          level:
            ev.status === 'PASS' || ev.status === 'ERROR'
              ? 'none'
              : ev.status === 'FAIL'
                ? 'error'
                : 'warning',
          message: {
            text: `${lang === 'fr' ? ev.messageFr : ev.messageEn} | Evidence: ${ev.evidence}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: `endpoints/${encodeURIComponent(report.endpoint.hostname)}/${ev.id}`,
                },
              },
              logicalLocations: [
                {
                  name: report.endpoint.hostname,
                  fullyQualifiedName: `${report.endpoint.hostname}/${ev.id}`,
                  kind: 'machine',
                },
              ],
            },
          ],
          properties: {
            statusCode: ev.status,
            manualOverride: Boolean(ev.manualOverride),
            durationMs: ev.durationMs,
          },
        })),
        properties: {
          scenarioId: report.scenarioId,
          globalScore: report.globalScore,
          riskLevel: report.riskLevel,
          isSimulated: isSimulatedOverride,
          hardwareFingerprintSha256: report.endpoint.hardwareFingerprintSha256,
        },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
