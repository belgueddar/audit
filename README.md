# AuditCraft v2.1.0 — Suite Multiplateforme d’Audit de Cyber-Hygiène et Surface d’Attaque

> **Site officiel :** **[auditcraft.dev](https://auditcraft.dev)**  
> **Cadre académique :** Université Chouaib Doukkali — **Faculté des Sciences (El Jadida)** — **Département d’Informatique — Cybersécurité — Filière INFO — S5**  
> **Préparé par :** **BELGUEDDAR Monim** & **NGUEMA MANGUE Cecilio Nguema**  
> **Encadré par :** **Pr. Hassan SAADAOUI**  
> **Date :** 25 Décembre 2026

---

## Présentation Générale

**AuditCraft v2.1.0** est une suite logicielle multiplateforme (**Windows 10/11** et **GNU/Linux : Debian/Ubuntu, RHEL/Fedora, Arch**) dédiée à l’audit de cyber-hygiène, au contrôle de conformité système et à l’analyse de la surface d’attaque des postes clients (*endpoints*).

Le projet aligne ses contrôles techniques sur deux référentiels complémentaires :
- **CIS Critical Security Controls v8** (groupes d’implémentation IG1 / IG2) ;
- **Directives Nationales de la DGSSI (Maroc)** — Directive Nationale de la Sécurité des Systèmes d’Information (**DNSSI**) et **Loi n° 05-20** relative à la cybersécurité.

### Chiffres Clés du Projet

| Indicateur | Valeur | Détail |
| :--- | :--- | :--- |
| **Matrice de conformité** | **15 règles (100 pts)** | Contrôles pondérés multi-OS (`R01` à `R15`), évaluation *Fail-Closed* |
| **Hub diagnostic sécurisé** | **20 sondes OS** | Commandes sur liste blanche immuable (`CMD_01`–`CMD_20`), zéro CWE-78 |
| **Performance d’audit** | **scan live parallèle** | Virtual Threads Java 25 ; la durée dépend des sondes OS (R06 utilise `apt list --upgradable`) |
| **Volumétrie du code** | **moteur Java 25 + Python 3 + MV3 + React 19** | Sources sous `opensecur/OpenSecurity/` |
| **Couverture automatisée** | **JUnit 6 · Python `unittest` · tests Node** | Suite Java, hôte décisionnel Python, extension/workbench + SBOM CycloneDX 1.6 |
| **Formats d’export signés** | **HTML5 · JSON · SARIF** | Hash **SHA-256** du contenu + signature **Ed25519** locale + empreinte matérielle FFM |

---

## Livrables Académiques Inclus

Les documents académiques officiels du projet sont disponibles directement à la racine du dépôt (ainsi que leurs sources génératrices dans [`rapport/`](rapport/)) :

- **Rapport de Projet S5 (22 pages, PDF) :** [`Rapport_Projet_S5_AuditCraft_UCD.pdf`](Rapport_Projet_S5_AuditCraft_UCD.pdf)
- **Poster Académique Grand Format ISO A2 (PDF) :** [`Poster_A2_AuditCraft_S5_UCD_25Dec2026.pdf`](Poster_A2_AuditCraft_S5_UCD_25Dec2026.pdf)
- **Poster Académique ISO A2 (PNG 200 DPI) :** [`Poster_A2_AuditCraft_S5_UCD_25Dec2026.png`](Poster_A2_AuditCraft_S5_UCD_25Dec2026.png)

---

## Les 4 Invariants de Sécurité

1. **Évaluation *Fail-Closed* (fermeture sécurisée) :** toute sonde en erreur, hors délai ou exécutée avec des privilèges insuffisants rapporte **0 point** — aucun faux positif de conformité n’est toléré.
2. **Zéro interpolation shell (éradication CWE-78) :** toutes les commandes système sont invoquées via des tableaux d’arguments fixes `ProcessBuilder` sur liste blanche immuable (`CMD_01`–`CMD_20`), sans jamais passer par `cmd /c` ou `sh -c` avec entrée utilisateur.
3. **Isolation binaire stricte de `stdout` :** redirection immédiate `System.setOut(System.err)` dès le démarrage (`main()`) afin de préserver intégralement le cadrage binaire 4 octets Little-Endian du protocole *Chrome Native Messaging* (logs SLF4J/Logback routés exclusivement sur `stderr` et `~/.ormvaa-audit/logs/`).
4. **Confidentialité par conception & architecture *Zero-Trust* :** clés API IA stockées chiffrées via **Windows DPAPI** (`CryptProtectData`) ou fichier propriétaire `chmod 0600` sous Linux, captures d’écran traitées uniquement en mémoire vive (≤ 500 Kio, déduplication SHA-256, zéro écriture disque) et censure regex automatique des secrets/PII (`AIza`, `sk-`, `ghp_`, `AKIA`, JWT, cartes bancaires, adresses e-mail).

---

## Architecture Modulaire 4-Tiers

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  1. ATELIER WEB REACT 19 + TYPESCRIPT (opensecur/OpenSecurity/src/)        │
│     • Simulateur GUI & calibration v2.1  • Inspecteur binaire 4 octets LE  │
│     • Empaqueteur PKZIP CRC-32 client (107 fichiers certifiés)             │
└────────────────────────────────────┬───────────────────────────────────────┘
                                     │ Distribution / Simulation
                                     ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  2. EXTENSION COMPAGNON CHROME MANIFEST V3 (opensecur/OpenSecurity/ext.)   │
│     • Popup & Panneau Latéral FR/EN     • Audit chrome.management          │
│     • Verrou d’origine HTTP(S)          • Politiques GPO & expiration 15m  │
└───────────────┬─────────────────────────────────────────┬──────────────────┘
                │ IPC Native Messaging (uint32 LE + UTF-8 JSON <= 1 Mio)
                ▼                                         ▼
┌────────────────────────────────────┐   ┌───────────────────────────────────┐
│ 3. MOTEUR JAVA 25 LTS (Endpoint)   │   │ 4. HÔTE IA PYTHON 3 ZERO-DEP      │
│    ma.ormvaa.cyberaudit.host       │   │    ma.ormvaa.cyberaudit.decision  │
│  • Project Loom (Win:4 / Lin:8)    │   │  • Stdlib Python 3 pure (0 SDK)   │
│  • API FFM (oshi-core-ffm 7.9.0)   │   │  • Clé DPAPI / chmod 0600         │
│  • 15 règles CIS/DGSSI + 20 sondes │   │  • NoRedirectHandler + anti-PI    │
│  • JavaFX 25 + CLI SARIF           │   │  • API REST Gemini 3.5 Flash-Lite │
└────────────────────────────────────┘   └───────────────────────────────────┘
```

### Arborescence du Dépôt

```text
.
├── README.md                                     # Documentation principale en français
├── RELEASE_CHECKLIST.md                          # Liste de contrôle de publication v2.1.0
├── package.json                                  # Scripts npm du workspace racine
├── Poster_A2_AuditCraft_S5_UCD_25Dec2026.png     # Poster académique A2 (PNG 200 DPI)
├── Poster_A2_AuditCraft_S5_UCD_25Dec2026.pdf     # Poster académique A2 (PDF vectoriel)
├── Rapport_Projet_S5_AuditCraft_UCD.pdf          # Rapport académique complet (22 pages)
└── opensecur/
    ├── README.md                                 # Guide rapide technique de la suite
    └── OpenSecurity/
        ├── src/                                  # Atelier Web React 19 + TypeScript 5 + Vite
        ├── extension/                            # Extension Chrome Manifest V3 (ESM)
        └── cyber-audit/                          # Moteur Java 25 LTS + Hôte Python 3 + Scripts
            ├── pom.xml                           # Build Maven, JUnit 6, CycloneDX SBOM
            ├── src/                              # Code source et tests Java 25
            └── scripts/
                ├── python/                       # Hôte IA Python 3 sans dépendance & 16 tests
                ├── policies/                     # Modèles GPO Chrome/Edge (Linux JSON & Windows REG)
                ├── install-native-host.{sh,ps1}
                ├── install-decision-native-host.{sh,ps1}
                └── build-jpackage.{sh,bat}
```

---

## Modèle Mathématique de Scoring & Matrice des 15 Règles

Le score global de cyber-hygiène $S \in [0, 100]$ est calculé selon la formule pondérée *Fail-Closed* :

$$S = \operatorname{round}\!\left(\sum_{i=1}^{15} w_i \cdot c(r_i)\right)$$

avec $c(\text{PASS}) = 1{,}0$, $c(\text{WARN}) = 0{,}5$, et $c(\text{FAIL}) = c(\text{ERROR}) = 0$.

- **EXCELLENT :** `85 – 100`
- **MODÉRÉ :** `65 – 84`
- **RISQUE ÉLEVÉ :** `40 – 64`
- **CRITIQUE :** `0 – 39`

### Matrice Complète CIS Controls v8 / DGSSI (100 points)

| ID | Contrôle de Sécurité Poste Client | Référentiels | Poids | Cible Technique (Windows / Linux) |
| :-: | :--- | :--- | :-: | :--- |
| **R01** | Moindre Privilège Administrateur Local | CIS 5.4 · `DGSSI-IAM-01` | **8 %** | SID `S-1-5-32-544`, fallback Entra ID / CIM · `sudoers` sans `NOPASSWD` |
| **R02** | Chiffrement Intégral du Disque | CIS 3.6 · `DGSSI-DAT-02` | **10 %** | BitLocker CIM / LUKS2 & `/etc/crypttab` |
| **R03** | Politique Pare-feu Hôte | CIS 4.4 · `DGSSI-NET-01` | **8 %** | NetFirewall / `ufw`, `nftables` & `iptables` (`INPUT DROP`, détection Docker) |
| **R04** | Antivirus / EDR & Contrôle MAC | CIS 10.1 · `DGSSI-END-01` | **8 %** | Windows Defender Temps Réel / EDR · AppArmor / SELinux |
| **R05** | Verrouillage de Session Inactive | CIS 4.3 · `DGSSI-IAM-04` | **5 %** | GPO ≤ 600 s · DBus / GNOME `idle-delay` via `SUDO_USER` |
| **R06** | Hygiène des Correctifs & Cache OS | CIS 7.3 · `DGSSI-PAT-01` | **8 %** | Windows Update · `apt-get -s -o Debug::NoLocking=true dist-upgrade` (< 14 j) |
| **R07** | Durcissement UAC & Sudo PTY | CIS 4.7 · `DGSSI-IAM-03` | **6 %** | SecureDesktop UAC · `sudoers` `use_pty` |
| **R08** | Accès Distant Sécurisé (RDP / SSH) | CIS 12.2 · `DGSSI-NET-03` | **7 %** | RDP `NLA=1` · `sshd -T` (sans root ni mot de passe) |
| **R09** | Blocage SMBv1 & Multicast | CIS 4.8 · `DGSSI-NET-04` | **6 %** | SMBv1 désactivé + signature · Samba & LLMNR/mDNS |
| **R10** | Contrôle Supports USB & Autorun | CIS 10.3 · `DGSSI-DAT-04` | **5 %** | `USBSTOR` & Autorun · liste noire `usb-storage` |
| **R11** | Intégrité Noyau, VBS & SecureBoot | CIS 10.5 · `DGSSI-END-03` | **7 %** | HVCI / DeviceGuard · Kernel Lockdown, LSM, Secure Boot EFI |
| **R12** | Journalisation & Rétention Audit | CIS 8.2 · `DGSSI-LOG-01` | **6 %** | `Security.evtx` ≥ 192 Mo · `auditd` persistant |
| **R13** | Politique Mots de Passe & PAM | CIS 5.2 · `DGSSI-IAM-02` | **6 %** | `secedit` (≥ 12 car.) · `pam_pwquality.so` / `minlen` & verrouillage |
| **R14** | Ports en Clair & Écoutes Réseau | CIS 9.2 · `DGSSI-NET-05` | **5 %** | Sockets TCP / `/proc/net/tcp` (Telnet, FTP, BD non chiffrées) |
| **R15** | Surface d’Attaque Extensions Navigateur | CIS 9.5 · `DGSSI-APP-02` | **5 %** | Audit forensique disque Chrome, Edge, Chromium, Firefox (17 permissions) |

---

## Durcissements de Production Introduits en v2.1.0

1. **R03 Pare-feu Linux (`nft` / `iptables`) :** rejette explicitement les hôtes Docker/Podman/libvirt conservant une politique par défaut `INPUT ACCEPT` ; exige une politique `DROP`/`REJECT` explicite ou des règles filtrantes avec suivi d’état.
2. **R06 Hygiène APT sans verrou :** exécute `apt-get -s -o Debug::NoLocking=true dist-upgrade` (détectant les mises à jour noyau retenues) et vérifie la fraîcheur du cache (`> 14 j` = `WARN`, `> 30 j` = `FAIL`).
3. **R13 PAM en ligne & `secedit` :** analyse les paramètres inline `pam_pwquality.so` / `pam_cracklib.so` (`minlen=<N>`) dans `/etc/pam.d/*` et remonte proprement `INSUFFICIENT_PRIVILEGES` sous Windows non élevé.
4. **Compatibilité Windows CLM / WDAC :** sécurise le préambule PowerShell `[System.Text.UTF8Encoding]::new()` par vérification `FullLanguage` et s’appuie sur les SID `whoami /groups`.
5. **Contexte Linux `PATH` & `SUDO_USER` :** étend `PATH` avec `/usr/sbin:/sbin` en mode non-root et résout la session graphique réelle (`runuser`, DBus/XDG) sous `sudo` pour `R05`, `R10` et `R15`.
6. **Résilience R01 Entra ID / SID orphelins & R15 Chromium :** repli automatique vers `Win32_GroupUser` (CIM) et `net localgroup Administrators` ; protection contre les chemins `Preferences` invalides (`InvalidPathException`).
7. **Troncature IPC adaptative ≤ 1 Mio :** réduction multi-paliers (`8192 → 0` car.) avec **recalcul du hash SHA-256 et nouvelle signature Ed25519** pour le canal binaire Chrome Native Messaging.

---

## Stack Technique

- **Moteur Poste Client :** Java 25 LTS (`--release 25`, Threads Virtuels, *Records*, *Sealed Types*, *Pattern Matching*, API FFM sans flag preview), `oshi-core-ffm 7.9.0`, `Jackson 2.23.1` durci (`DefaultTyping` désactivé), SLF4J `2.0.20` + Logback `1.6.9`.
- **Interface Bureau :** JavaFX 25 HiDPI (bascule bilingue temps réel `FR | EN`). Le JAR CLI charge OpenJFX depuis le classpath ; le runtime `jpackage` lie les modules OpenJFX via `jlink`.
- **Hôte IA Décisionnel :** Python 3.12+ (bibliothèque standard uniquement, zéro SDK tiers), API REST *Gemini 3.5 Flash-Lite*, `NoRedirectHandler`.
- **Extension Navigateur :** Chrome Manifest V3 (Service Worker ESM, Popup, Side Panel, `managed_schema.json`).
- **Atelier Web :** React 19, TypeScript 5, Vite, Tailwind CSS, empaqueteur PKZIP CRC-32 pur client.
- **Qualité & DevSecOps :** JUnit `6.1.3` + Mockito `5.24.0`, Python `unittest`, Vitest, CycloneDX 1.6 SBOM, scan OSV.dev, `jlink` + `jpackage`, signatures Authenticode/GPG et provenance SLSA.

---

## Installation & Démarrage Rapide

### 1. Atelier Web React 19 (Node.js 22+)

Depuis la racine du dépôt :

```bash
npm --prefix opensecur/OpenSecurity ci
npm run dev
```

L’application web démarre sur `http://localhost:3000`.

Tests, vérification de types et contrôle d’intégrité des archives de release :

```bash
npm test
npm run lint
npm run sync:release:check
npm run build
```

### 2. Moteur d’Audit Java 25 LTS (JDK 25 + Maven 3.9+)

```bash
cd opensecur/OpenSecurity/cyber-audit
mvn clean verify
java --enable-native-access=ALL-UNNAMED -XX:+UseZGC \
  -jar target/jpackage-input/ormvaa-cyber-audit-2.1.0.jar
```

#### Mode CLI Headless (Exports JSON, HTML5 anti-XSS et OASIS SARIF 2.1.0)

```bash
java --enable-native-access=ALL-UNNAMED \
  -jar target/jpackage-input/ormvaa-cyber-audit-2.1.0.jar \
  --scan --format sarif --out /tmp/auditcraft-report.sarif --locale fr
```

Sous Linux, `--elevate` relance le scan CLI via `sudo`. Le tableau de bord JavaFX propose aussi **Relancer en mode élevé** (`pkexec` sous Linux, UAC sous Windows). Un scan avec FAIL, ERROR ou risque CRITICAL écrit quand même le rapport puis quitte avec le code `3`.

Formats supportés : `json`, `html`, `sarif`. Langues supportées : `fr`, `en`.

### 3. Installation des Hôtes Chrome Native Messaging

Après avoir chargé l’extension (`opensecur/OpenSecurity/extension/`) ou déployé son package signé (`npm run package:extension`), enregistrez les hôtes natifs avec son identifiant sur 32 caractères :

- **Linux :**
  ```bash
  cd opensecur/OpenSecurity/cyber-audit
  ./scripts/install-native-host.sh <ID_EXTENSION_32_CAR> user
  ./scripts/install-decision-native-host.sh <ID_EXTENSION_32_CAR> user
  ```
- **Windows (PowerShell) :**
  ```powershell
  cd opensecur\OpenSecurity\cyber-audit
  .\scripts\install-native-host.ps1 -ExtensionId <ID_EXTENSION_32_CAR>
  .\scripts\install-decision-native-host.ps1 -ExtensionId <ID_EXTENSION_32_CAR> -ConfigureApiKey
  ```

**Liste blanche entreprise R15 :** définissez `OPENCYBER_TRUSTED_EXTENSION_IDS=<ID_EXTENSION_32_CAR>` afin que `R15` / `CMD_20` reconnaisse l’extension compagnon signée AuditCraft comme fiable. Les modules Firefox `app-builtin-addons` et les composants Chrome connus (ex. Google Docs Offline) sont exclus du score. L’extension compagnon décompressée nommée **AuditCraft Companion** avec `homepage_url` `https://auditcraft.dev` est également traitée comme fiable en développement.

### 4. Configuration Optionnelle du Moniteur Visuel IA (Opt-in Zero-Trust)

Le panneau latéral Chrome propose un moniteur visuel optionnel strictement verrouillé sur l’onglet HTTP(S) actif consenti (expiration automatique après **15 minutes** et révocation immédiate de `<all_urls>` à l’arrêt ou à la fermeture du panneau).

- **Linux (`chmod 600` obligatoire) :** `~/.config/opencyber/decision.json`
  ```json
  {
    "geminiApiKey": "<VOTRE_CLE_API_GEMINI>",
    "geminiModel": "gemini-3.5-flash-lite"
  }
  ```
- **Windows (chiffré DPAPI) :** généré automatiquement via `-ConfigureApiKey` dans `%LOCALAPPDATA%\OpenCyber\Decision\config.json` (ou `-ConfigureKeyOnly` en déploiement multi-utilisateurs `-MachineWide`).
- **Coupe-circuits entreprise (GPO / Politiques gérées) :** modèles prêts à déployer dans `scripts/policies/linux-chrome-managed-policy.json` et `scripts/policies/windows-chrome-managed-policy.reg` (`disableAiMonitor = true`), ou variable `OPENCYBER_AI_MONITOR_DISABLED=1`.

### 5. Tests de l’Hôte Décisionnel Python 3 (Python 3.12+)

```bash
cd opensecur/OpenSecurity/cyber-audit/scripts/python
python3 -m unittest discover -v
```

### 6. Empaquetage Natif Autonome (`jlink` + `jpackage`)

Les installateurs embarquent un runtime Java 25 minimaliste sans dépendance JVM externe :

- **Linux (`app-image`, `.deb`, `.rpm`) :**
  ```bash
  cd opensecur/OpenSecurity/cyber-audit
  ./scripts/build-jpackage.sh all
  ```
- **Windows (`.exe`, `.msi` + lanceurs console `ormvaa-native-host.exe` et `auditcraft-cli.exe`) :**
  ```cmd
  cd opensecur\OpenSecurity\cyber-audit
  scripts\build-jpackage.bat
  ```

---

## Remarque Technique — Empreinte Matérielle sous Linux

Sous GNU/Linux, `/sys/class/dmi/id/product_uuid` est lisible uniquement par `root` (`0400`). En exécution non privilégiée, `hardwareFingerprintSha256` bascule sur les identifiants OSHI accessibles à l’utilisateur courant. Pour garantir une corrélation cohérente d’inventaire de flotte (SIEM / SOC), il est recommandé d’exécuter les audits CLI planifiés avec un niveau de privilèges uniforme.

---

## Références Normatives & Documentation Complémentaire

- **DGSSI (Maroc) :** Directive Nationale de la Sécurité des Systèmes d’Information (DNSSI) & Loi n° 05-20.
- **CIS :** *Center for Internet Security — Critical Security Controls v8*.
- **Standards techniques :** OpenJDK 25 (JEP 444 Virtual Threads, JEP 454 FFM API), OASIS SARIF 2.1.0, CycloneDX 1.6 SBOM, Chrome Extension Manifest V3.
- **Documentations internes :** [`opensecur/README.md`](opensecur/README.md), [`opensecur/OpenSecurity/cyber-audit/README.md`](opensecur/OpenSecurity/cyber-audit/README.md), [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md).
