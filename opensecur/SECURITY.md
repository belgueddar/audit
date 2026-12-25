# Security Policy

## Supported Versions
| Version | Supported |
| ------- | --------- |
| 2.1.x   | Yes       |
| < 2.1   | No        |

## Reporting a Vulnerability
Do **not** open a public GitHub issue for security vulnerabilities.
Report findings privately to **security@auditcraft.dev** (or via GitHub Security Advisories for AuditCraft) with:
- Affected component (Java Audit Engine, Chrome MV3 Extension, Python Decision Host, or Installer scripts)
- Operating system, privilege level (Standard User vs Admin/root), and reproduction steps
- Potential impact (e.g., false-negative rule bypass, privilege escalation, or credential disclosure)

## Security Guarantees
- All 15 endpoint audit rules evaluate **fail-closed** (`ExecutionError` / `Failure` = 0 points).
- Command Hub executes strictly allowlisted `CMD_01`–`CMD_20` argument arrays without shell interpolation.
- Exported reports carry a SHA-256 content hash and an Ed25519 signature from a local owner-only key. A rewritten report cannot be resealed without that private key. Verify a saved report with `--verify <file>`.
- Headless CLI scans exit `3` when the report contains FAIL, ERROR, or CRITICAL findings. Unprivileged Linux scans can be relaunched with `--elevate`.
- JavaFX manual overrides require an explicit auditor reason and confirmation; overridden reports remain Simulated and are re-signed.
- GUI scan history is stored owner-only and re-verified with SHA-256 plus Ed25519 on load.
- Optional Gemini tab monitoring is disabled unless explicitly consented per session, enforces origin locking + 15-minute auto-expiry, revokes optional `tabs` and `<all_urls>` permissions immediately on stop/close, and supports enterprise managed policy kill switch `disableAiMonitor = true`.
