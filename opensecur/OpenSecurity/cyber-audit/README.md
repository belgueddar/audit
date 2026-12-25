# AuditCraft (v2.1.0 — Java 25 LTS)

> Website: **[auditcraft.dev](https://auditcraft.dev)**

Cross-platform endpoint cyber-hygiene and attack-surface auditing desktop application & headless CLI for **Windows 10/11** and **Linux (Debian/Ubuntu, RHEL/Fedora, Arch)**, aligned with **CIS Controls v8** and **DGSSI (Morocco)** directives, paired with a **Chrome Extension Manifest V3** companion.

## Architecture & Stack (Late 2026)
- **JDK:** Java 25 LTS (`--release 25`, standard Virtual Threads, Records, Sealed Types, Pattern Matching, FFM — no preview flags)
- **Hardware & OS Telemetry:** `oshi-core-ffm:7.9.0` (JDK 25 Foreign Function & Memory API)
- **Desktop UI:** JavaFX 25 (HiDPI, live `FR | EN` bilingual toggle). Packaged runtimes load OpenJFX from the application classpath.
- **JSON Serialization:** Hardened `Jackson 2.23.1` (`DefaultTyping` disabled, `JavaTimeModule`, patches Dec 2026 CVEs)
- **Logging:** SLF4J `2.0.20` + Logback `1.6.9` routed strictly to `stderr` and `~/.ormvaa-audit/logs/` (preserving Chrome Native Messaging stdout framing)
- **Testing:** JUnit `6.1.3` + Mockito `5.24.0`

## Production Hardening in v2.1.0
1. **R03 Linux Firewall (`nft` / `iptables`)**: Rejects Docker/Podman/libvirt hosts with default-open `INPUT` (`policy accept` / `-P INPUT ACCEPT`); requires explicit drop/reject policy or stateful drop rules.
2. **R06 Linux APT Patch Hygiene**: Uses `apt-get -s -o Debug::NoLocking=true dist-upgrade` (capturing held-back kernel updates) and enforces cache freshness (`pkgcache.bin` / `/var/lib/apt/lists` >14d `WARNING`, >30d `FAIL`).
3. **R13 Linux Inline PAM & Windows `secedit`**: Parses inline `pam_pwquality.so` / `pam_cracklib.so` `minlen=<N>` in `/etc/pam.d/*`, and maps non-elevated Windows `secedit` exits to `INSUFFICIENT_PRIVILEGES`.
4. **Windows Constrained Language Mode (CLM) / WDAC**: Guards PowerShell preamble `[System.Text.UTF8Encoding]::new()` with `FullLanguage` check and switches elevation checks to `whoami /groups` SIDs.
5. **Linux `PATH` & `SUDO_USER` Context**: Appends `/usr/sbin:/sbin` for non-root shells; resolves real desktop user home & DBus/XDG session (`runuser`) under `sudo` for `R05`, `R10`, and `R15`.
6. **Windows R01 Entra ID / Orphaned SID Fallback**: Falls back from `Get-LocalGroupMember` to `Win32_GroupUser` CIM and `net localgroup Administrators`.
7. **R15 Chromium `Preferences` Resilience**: Guards blank `location == 4` paths (preventing CWD fallback) and malformed path strings (`InvalidPathException`).
8. **Packaging, Native Host & CLI**: Adds `win-console=true` `ormvaa-native-host.exe` and `auditcraft-cli.exe` launchers, fixed `--win-upgrade-uuid`, Chrome/Edge/Linux installer scripts, window icons, `refreshingI18n` guard, and `--scan --format json|html|sarif --out <path>` CLI.

## Build & Run
```bash
mvn clean verify
java --enable-native-access=ALL-UNNAMED -XX:+UseZGC -jar target/jpackage-input/ormvaa-cyber-audit-2.1.0.jar
```

### Headless CLI Audit Mode
```bash
java --enable-native-access=ALL-UNNAMED -jar target/jpackage-input/ormvaa-cyber-audit-2.1.0.jar \
  --scan --format json --out /tmp/ormvaa-report.json --locale en
```

On Linux, re-run privileged probes with `--elevate` (relaunches via `sudo`) or start the CLI under `sudo`. Exit `0` means no FAIL/ERROR findings and risk above CRITICAL; exit `3` means the report was written but the host has FAIL, ERROR, or CRITICAL findings.

Verify an exported report seal:
```bash
java --enable-native-access=ALL-UNNAMED -jar target/jpackage-input/ormvaa-cyber-audit-2.1.0.jar \
  --verify /tmp/ormvaa-report.json
```
`--verify` exits `0` when the seal is valid and `4` when the checksum or Ed25519 signature is missing or invalid.

### Chrome Native Messaging Host Installation
- **Linux**: `./scripts/install-native-host.sh <32-char-extension-id> [user|system]`
- **Windows**: `.\scripts\install-native-host.ps1 -ExtensionId <32-char-extension-id>`
- **Enterprise R15 Allowlist (`OPENCYBER_TRUSTED_EXTENSION_IDS`)**: Because the AuditCraft Companion MV3 extension declares `nativeMessaging`, `management`, and optional `<all_urls>` capture permissions, deploy it via the Chrome Web Store or enterprise `ExtensionInstallForcelist` policy and set `OPENCYBER_TRUSTED_EXTENSION_IDS=<32-char-extension-id>` so `R15` / `CMD_20` recognizes the signed companion extension as trusted (`LOW` risk). Unpacked development builds named **AuditCraft Companion** with homepage `https://auditcraft.dev` are also treated as trusted. Firefox `app-builtin-addons` and known Chrome component IDs are excluded from the score.
- **Linux desktop-aware R05/R10**: Screen-lock and autorun probes follow the active desktop (`GNOME`, `KDE`, `XFCE`, `MATE`, `Cinnamon`) and ignore leftover GNOME `gsettings` keys on other sessions. XFCE uses `xfce4-screensaver` compiled defaults when xfconf keys are unset (`lock=true`, idle delay `5` minutes) and fails if the screensaver daemon is not running.
- **GUI elevation**: the unprivileged desktop banner can relaunch AuditCraft with `pkexec` on Linux or UAC `RunAs` on Windows.
- **Linux R04 EDR coverage**: systemd checks include ClamAV, CrowdStrike, SentinelOne, MDE, Wazuh, Elastic Agent, Sophos, Trend Micro, Bitdefender, Carbon Black, and other common agents.
- **Manual overrides**: the JavaFX inspector requires an explicit auditor reason (at least 8 characters) and a confirmation dialog; the report stays Simulated and is re-signed.
- **Scan history**: GUI snapshots persist to owner-only `~/.local/state/opencyber/history.json` (`%LOCALAPPDATA%\OpenCyber\history.json` on Windows). Tampered or unsigned entries are dropped on load.

### Optional Gemini Active-Tab Monitor

The Chrome side panel includes an opt-in visual monitor for the **currently active HTTP(S) tab**. After checking the consent box and starting a session, Chrome requests temporary `tabs` and `<all_urls>` optional permissions (required by Chromium's `captureVisibleTab` API), while AuditCraft locks capture in software strictly to the consented active tab and HTTP(S) origin (auto-expiring after 15 minutes) and sends compressed screenshots to Gemini every five seconds only when the visible frame changes. Navigating to another tab or website pauses capture automatically, and stopping, closing the side panel, or restarting Chrome ends the session and revokes all optional permissions immediately via `chrome.permissions.getAll()`.

Install both native hosts for the extension ID:

```bash
./scripts/install-native-host.sh <32-char-extension-id> user
./scripts/install-decision-native-host.sh <32-char-extension-id> user
```

Configure Gemini credentials using the hardened owner-only config file (preferred over environment variables):

- **Linux (`chmod 600`):** `~/.config/opencyber/decision.json`
  ```json
  {
    "geminiApiKey": "<your Gemini API key>",
    "geminiModel": "gemini-3.5-flash-lite"
  }
  ```
- **Windows (DPAPI encrypted):** run `.\scripts\install-decision-native-host.ps1 -ExtensionId <32-char-extension-id> -ConfigureApiKey` (prompts securely and writes DPAPI-encrypted `%LOCALAPPDATA%\OpenCyber\Decision\config.json`). When the host is installed machine-wide (`-MachineWide`), each standard user should enroll their own CurrentUser DPAPI key with `.\scripts\install-decision-native-host.ps1 -ConfigureKeyOnly` so `HKCU` never shadows the `HKLM` native host registration.
- **Environment fallback:** `OPENCYBER_GEMINI_API_KEY` and optional `OPENCYBER_GEMINI_MODEL` (defaults to `gemini-3.5-flash-lite`).
- **Enterprise kill switches & managed policy templates:** set Chrome/Edge managed policy `disableAiMonitor = true` using the ready-to-deploy templates in `scripts/policies/linux-chrome-managed-policy.json` and `scripts/policies/windows-chrome-managed-policy.reg`, set `OPENCYBER_AI_MONITOR_DISABLED=1`, or set `"disabled": true` in the decision config file.

The Python host uses Python 3 standard library only (no Gemini SDK) and sends the key to Google's Gemini REST API in an HTTP header; the Chrome extension and Java endpoint host never receive it. Screenshots are compressed in memory, limited to 500 KiB, deduplicated via SHA-256, sent only during a user-started session, and never saved to disk. Results are advisory only—verify findings independently.

### Linux Non-Root Hardware Fingerprint Note
On Linux, `/sys/class/dmi/id/product_uuid` is readable only by `root` (`0400`). When running AuditCraft as a standard user, `hardwareFingerprintSha256` falls back to non-privileged OSHI identifiers and may therefore differ from the value computed under `sudo`. For consistent fleet asset correlation, standardize on running scheduled CLI audits under the same privilege level.

## Native Installers (`jlink` + `jpackage`)
- **Linux (`app-image`, `deb`, `rpm`):** `./scripts/build-jpackage.sh [app-image|deb|rpm|all]`
- **Windows (`exe`, `msi` + `ormvaa-native-host.exe` console launcher):** `scripts\build-jpackage.bat`

