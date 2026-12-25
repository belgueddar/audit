# AuditCraft v2.1.0 — Endpoint Cyber-Hygiene Auditor & Chrome MV3 Workbench

> Website: **[auditcraft.dev](https://auditcraft.dev)**

Cross-platform endpoint cyber-hygiene and attack-surface auditing suite aligned with **CIS Controls v8** and **DGSSI (Morocco)** directives:

- **`OpenSecurity/cyber-audit/`**: Java 25 LTS desktop & headless CLI audit engine (15 CIS/DGSSI rules, 20 allowlisted OS diagnostic commands, OSHI FFM telemetry, JavaFX 25 GUI, and Chrome Native Messaging host).
- **`OpenSecurity/cyber-audit/scripts/python/`**: Zero-dependency Python 3 Gemini visual decision Native Messaging host (`ma.ormvaa.cyberaudit.decision`).
- **`OpenSecurity/extension/`**: Chrome Manifest V3 companion extension (Side Panel, Popup, Extension Surface Auditor, and opt-in Active-Tab Monitor).
- **`OpenSecurity/src/`**: React 19 + TypeScript release workbench, 4-byte little-endian Native Messaging simulator, and PKZIP release bundler.

## Quick Start

### 1. Web Release Workbench (Node.js 22+)
```bash
npm ci
npm run dev
```

Run tests, typechecks, and release bundle parity checks:
```bash
npm test
npm run lint
npm run sync:release:check
```

### 2. Java 25 Endpoint Audit Engine (JDK 25 + Maven 3.9+)
```bash
cd OpenSecurity/cyber-audit
mvn clean verify
java --enable-native-access=ALL-UNNAMED -XX:+UseZGC -jar target/jpackage-input/ormvaa-cyber-audit-2.1.0.jar
```

### 3. Python Decision Host Unit Tests (Python 3.12+)
```bash
cd OpenSecurity/cyber-audit/scripts/python
python3 -m unittest discover -v
```
