# AuditCraft v2.1.0 — Production Release Checklist

Everything in the repository is pre-configured for automated multi-platform CI, signed native installers, Chrome Web Store packaging, and `auditcraft.dev` deployment. Complete the 4 external operational steps below to publish a signed production release.

## 1. Configure GitHub Repository Secrets (Code Signing)
In GitHub → **Settings → Secrets and variables → Actions**, add:
- **Windows Authenticode (OV/EV certificate):**
  - `SIGNTOOL_PFX_B64`: Base64-encoded `.pfx` signing certificate (`[Convert]::ToBase64String([IO.File]::ReadAllBytes("cert.pfx"))`)
  - `SIGNTOOL_PASS`: Certificate password
- **Linux / Checksum GPG Signing (optional):**
  - `GPG_PRIVATE_KEY`: Armored GPG signing private key (`gpg --armor --export-secret-keys <KEY_ID>`)
  - `GPG_PASSPHRASE`: GPG key passphrase

## 2. Trigger CI & Signed Release Workflow
1. Push your branch to `main` and verify `.github/workflows/ci.yml` is green on both `ubuntu-latest` and `windows-latest` (Java 25 JUnit 6 suite, CycloneDX SBOM + OSV CVE scan, `jpackage` smoke tests including headless GUI class-load, Python Decision Host tests + DPAPI check, PowerShell parser check, `npm ci` workbench install, and extension packaging).
2. Tag and push the release:
   ```bash
   git tag -a v2.1.0 -m "AuditCraft v2.1.0"
   git push origin v2.1.0
   ```
   `.github/workflows/release.yml` will automatically build and attach:
   - Signed Windows `.exe` & `.msi` installers
   - Linux `.deb`, `.rpm`, and `app-image` `.tar.gz`
   - Chrome Web Store–ready `auditcraft-chrome-mv3-extension-2.1.0.zip`
   - `auditcraft-cyclonedx-sbom.json`
   - `SHA256SUMS.txt` (+ optional `.asc` GPG signature) and GitHub SLSA Build Provenance Attestations.

## 3. Publish Chrome MV3 Extension & Lock Extension ID
1. Upload `auditcraft-chrome-mv3-extension-2.1.0.zip` from the GitHub Release (or run `npm run package:extension` locally) to the Chrome Web Store Developer Dashboard (or your internal CRX server).
2. Record the published 32-character Extension ID (`[a-p]{32}`).
3. Deploy the Native Messaging host & enterprise allowlist on pilot Windows 11 and Linux endpoints:
   - **Windows:** `.\scripts\install-native-host.ps1 -ExtensionId <EXT_ID> -MachineWide`
   - **Linux:** `sudo ./scripts/install-native-host.sh <EXT_ID> system`
   - Set `OPENCYBER_TRUSTED_EXTENSION_IDS=<EXT_ID>` so rule `R15` marks the signed companion as trusted (`LOW`).
   - Optionally deploy `scripts/policies/windows-chrome-managed-policy.reg` or `scripts/policies/linux-chrome-managed-policy.json` if your organization enforces the `disableAiMonitor` kill switch.

## 4. Activate `auditcraft.dev` & Security Contact
1. Point `auditcraft.dev` DNS to your static web deployment (`opensecur/OpenSecurity/dist/` includes `CNAME` and `.well-known/security.txt`).
2. Configure email routing/inbox for **`security@auditcraft.dev`** (referenced in `SECURITY.md` and `/.well-known/security.txt`) with SPF, DKIM, and DMARC records.
