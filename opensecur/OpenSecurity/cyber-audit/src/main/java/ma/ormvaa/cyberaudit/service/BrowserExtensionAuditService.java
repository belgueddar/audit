package ma.ormvaa.cyberaudit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import ma.ormvaa.cyberaudit.model.BrowserAuditSummary;
import ma.ormvaa.cyberaudit.model.BrowserExtensionFinding;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.probe.CommandProbeResult;
import ma.ormvaa.cyberaudit.probe.DefaultOsProbeExecutor;
import ma.ormvaa.cyberaudit.probe.LinuxUserContext;
import ma.ormvaa.cyberaudit.probe.OsProbeExecutor;
import ma.ormvaa.cyberaudit.probe.ProbeStatus;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Cross-platform on-disk browser extension auditor for Chrome, Chromium, Edge, and Firefox.
 * Resolves real desktop user home under Linux sudo and guards against malformed Preferences paths.
 */
public class BrowserExtensionAuditService {

    private static final Logger LOG = LoggerFactory.getLogger(BrowserExtensionAuditService.class);

    public static final Set<String> HIGH_RISK_PERMISSIONS = Set.of(
            "<all_urls>",
            "*://*/*",
            "http://*/*",
            "https://*/*",
            "file:///*",
            "ws://*/*",
            "wss://*/*",
            "webRequestBlocking",
            "declarativeNetRequestWithHostAccess",
            "debugger",
            "cookies",
            "nativeMessaging",
            "clipboardRead",
            "management",
            "proxy",
            "privacy",
            "browsingData");

    private static final Set<String> OFFICIAL_WEBSTORE_HOSTS = Set.of(
            "clients2.google.com",
            "edge.microsoft.com",
            "addons.mozilla.org");

    // Known Chromium/Google component IDs. Chrome materializes some of these under
    // <Profile>/Extensions/ with location=6 (ExternalPrefDownload) or location=10.
    private static final Set<String> KNOWN_EXTERNAL_COMPONENT_IDS = Set.of(
            "ghbmnnjooekpmoecnnnilnnbdlolhkhi", // Google Docs Offline
            "aohghmighlieiainnegkcijnfilokake", // Google Docs
            "aapocclcgogkmnckokdopfmhonfmgoek", // Google Slides
            "felcaaldnbdncclmgdcncolpebgiejap", // Google Sheets
            "nmmhkkegccagdldgiimedpiccmgmieda", // Chrome Web Store Payments
            "pkedcjkdefgpdelpbcmbmeomcjbeemfm"  // Chrome Media Router / Cast
    );

    static final String AUDITCRAFT_COMPANION_NAME = "AuditCraft Companion";
    static final String AUDITCRAFT_COMPANION_HOMEPAGE_HOST = "auditcraft.dev";

    private static final long MAX_PREFS_BYTES = 16L * 1024L * 1024L;    // 16 MiB
    private static final long MAX_MANIFEST_BYTES = 2L * 1024L * 1024L;  // 2 MiB
    private static final Pattern CHROME_EXT_ID = Pattern.compile("^[a-p]{32}$");
    public static final String TRUSTED_EXT_IDS_ENV = "OPENCYBER_TRUSTED_EXTENSION_IDS";

    private final ObjectMapper mapper = JsonSupport.compactMapper();
    private final OsProbeExecutor probeExecutor;
    private final List<BrowserRoot> explicitBrowserRoots;
    private volatile List<BrowserRoot> cachedDefaultRoots;
    private final Set<String> trustedExtensionIds;

    public record BrowserRoot(String browserName, Path baseDir, boolean firefoxFormat) {
    }

    public BrowserExtensionAuditService() {
        this(new DefaultOsProbeExecutor(), parseTrustedExtensionIds(System.getenv(TRUSTED_EXT_IDS_ENV)));
    }

    public BrowserExtensionAuditService(OsProbeExecutor probeExecutor) {
        this(probeExecutor, parseTrustedExtensionIds(System.getenv(TRUSTED_EXT_IDS_ENV)));
    }

    public BrowserExtensionAuditService(OsProbeExecutor probeExecutor, Set<String> trustedExtensionIds) {
        this.probeExecutor = probeExecutor == null ? new DefaultOsProbeExecutor() : probeExecutor;
        this.explicitBrowserRoots = null;
        this.trustedExtensionIds = trustedExtensionIds == null ? Set.of() : Set.copyOf(trustedExtensionIds);
    }

    public BrowserExtensionAuditService(List<BrowserRoot> browserRoots) {
        this(browserRoots, parseTrustedExtensionIds(System.getenv(TRUSTED_EXT_IDS_ENV)));
    }

    public BrowserExtensionAuditService(List<BrowserRoot> browserRoots, Set<String> trustedExtensionIds) {
        this.probeExecutor = null;
        this.explicitBrowserRoots = List.copyOf(browserRoots);
        this.trustedExtensionIds = trustedExtensionIds == null ? Set.of() : Set.copyOf(trustedExtensionIds);
    }

    private List<BrowserRoot> resolveBrowserRoots() {
        if (explicitBrowserRoots != null) {
            return explicitBrowserRoots;
        }
        List<BrowserRoot> cached = cachedDefaultRoots;
        if (cached != null) {
            return cached;
        }
        synchronized (this) {
            if (cachedDefaultRoots == null) {
                OsProbeExecutor exec = probeExecutor != null ? probeExecutor : new DefaultOsProbeExecutor();
                cachedDefaultRoots = List.copyOf(defaultRootsForPlatform(exec.currentPlatform(), exec));
            }
            return cachedDefaultRoots;
        }
    }

    static Set<String> parseTrustedExtensionIds(String csv) {
        if (csv == null || csv.isBlank()) {
            return Set.of();
        }
        Set<String> ids = new LinkedHashSet<>();
        for (String token : csv.split(",")) {
            String trimmed = token.trim().toLowerCase(Locale.ROOT);
            if (CHROME_EXT_ID.matcher(trimmed).matches()) {
                ids.add(trimmed);
            }
        }
        return Set.copyOf(ids);
    }

    public static Path resolveEffectiveLinuxHome(String systemUserHome, String sudoUser, String etcPasswdContent) {
        if (sudoUser != null && !sudoUser.isBlank() && !"root".equals(sudoUser.trim())) {
            var session = LinuxUserContext.resolveFromPasswd(sudoUser, etcPasswdContent);
            if (session.isPresent()) {
                return session.get().homeDir();
            }
        }
        return Path.of(systemUserHome == null || systemUserHome.isBlank() ? "/root" : systemUserHome);
    }

    public static List<BrowserRoot> defaultRootsForPlatform(OsPlatform platform) {
        return defaultRootsForPlatform(platform, new DefaultOsProbeExecutor());
    }

    public static List<BrowserRoot> defaultRootsForPlatform(OsPlatform platform, OsProbeExecutor probeExecutor) {
        List<BrowserRoot> roots = new ArrayList<>();
        String userHome = System.getProperty("user.home", "");

        if (platform == OsPlatform.WINDOWS) {
            String localAppData = System.getenv("LOCALAPPDATA");
            if (localAppData == null || localAppData.isBlank()) {
                localAppData = Path.of(userHome, "AppData", "Local").toString();
            }
            String appData = System.getenv("APPDATA");
            if (appData == null || appData.isBlank()) {
                appData = Path.of(userHome, "AppData", "Roaming").toString();
            }
            Path primaryLocal = Path.of(localAppData);
            Path primaryRoaming = Path.of(appData);
            addWindowsBrowserRoots(roots, "", primaryLocal, primaryRoaming);

            // Under Over-the-Shoulder Windows UAC elevation, also discover the interactive console user's browser profiles
            if (OsPlatform.current() == OsPlatform.WINDOWS) {
                resolveWindowsInteractiveUserProfile(userHome, probeExecutor).ifPresent(profileDir -> {
                    Path interactiveLocal = profileDir.resolve("AppData").resolve("Local");
                    Path interactiveRoaming = profileDir.resolve("AppData").resolve("Roaming");
                    if (!sameWindowsPath(interactiveLocal, primaryLocal)) {
                        addWindowsBrowserRoots(roots, " (Desktop User)", interactiveLocal, interactiveRoaming);
                    }
                });
            }
        } else {
            Optional<LinuxUserContext.DesktopSession> desktopSession = probeExecutor != null && probeExecutor.isElevated()
                    ? LinuxUserContext.resolveElevatedDesktopSession(probeExecutor)
                    : Optional.empty();
            String sudoUser = desktopSession.map(LinuxUserContext.DesktopSession::username).orElse(null);
            Path home = desktopSession.map(LinuxUserContext.DesktopSession::homeDir).orElse(null);
            if (home == null) {
                String passwd = null;
                try {
                    Path passwdPath = Path.of("/etc/passwd");
                    if (Files.isReadable(passwdPath)) {
                        passwd = Files.readString(passwdPath, StandardCharsets.UTF_8);
                    }
                } catch (IOException | SecurityException ignored) {
                }
                home = resolveEffectiveLinuxHome(userHome, sudoUser, passwd);
            }
            roots.add(new BrowserRoot("Google Chrome", home.resolve(".config/google-chrome"), false));
            roots.add(new BrowserRoot("Google Chrome (Flatpak)",
                    home.resolve(".var/app/com.google.Chrome/config/google-chrome"), false));
            roots.add(new BrowserRoot("Chromium", home.resolve(".config/chromium"), false));
            roots.add(new BrowserRoot("Chromium (Snap)", home.resolve("snap/chromium/common/chromium"), false));
            roots.add(new BrowserRoot("Microsoft Edge", home.resolve(".config/microsoft-edge"), false));
            roots.add(new BrowserRoot("Brave", home.resolve(".config/BraveSoftware/Brave-Browser"), false));
            roots.add(new BrowserRoot("Brave (Flatpak)",
                    home.resolve(".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"), false));
            roots.add(new BrowserRoot("Brave (Snap)",
                    home.resolve("snap/brave/current/.config/BraveSoftware/Brave-Browser"), false));
            roots.add(new BrowserRoot("Mozilla Firefox", home.resolve(".mozilla/firefox"), true));
            roots.add(new BrowserRoot("Mozilla Firefox (Snap)", home.resolve("snap/firefox/common/.mozilla/firefox"), true));
        }
        return roots;
    }

    private static void addWindowsBrowserRoots(List<BrowserRoot> roots, String suffix, Path localAppData, Path roamingAppData) {
        roots.add(new BrowserRoot("Google Chrome" + suffix, localAppData.resolve(Path.of("Google", "Chrome", "User Data")), false));
        roots.add(new BrowserRoot("Chromium" + suffix, localAppData.resolve(Path.of("Chromium", "User Data")), false));
        roots.add(new BrowserRoot("Microsoft Edge" + suffix, localAppData.resolve(Path.of("Microsoft", "Edge", "User Data")), false));
        roots.add(new BrowserRoot("Brave" + suffix, localAppData.resolve(Path.of("BraveSoftware", "Brave-Browser", "User Data")), false));
        roots.add(new BrowserRoot("Mozilla Firefox" + suffix, roamingAppData.resolve(Path.of("Mozilla", "Firefox", "Profiles")), true));
    }

    private static boolean sameWindowsPath(Path a, Path b) {
        if (a == null || b == null) return false;
        return a.toAbsolutePath().normalize().toString()
                .equalsIgnoreCase(b.toAbsolutePath().normalize().toString());
    }

    static Optional<Path> resolveWindowsInteractiveUserProfile(String currentUserHome) {
        return resolveWindowsInteractiveUserProfile(currentUserHome, new DefaultOsProbeExecutor());
    }

    static Optional<Path> resolveWindowsInteractiveUserProfile(String currentUserHome, OsProbeExecutor executor) {
        try {
            OsProbeExecutor probe = executor != null ? executor : new DefaultOsProbeExecutor();
            CommandProbeResult res = probe.executePowerShell("""
                    $prof = $null
                    if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {
                        $u = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName
                        if ($u) {
                            try {
                                $sid = ([System.Security.Principal.NTAccount]$u).Translate([System.Security.Principal.SecurityIdentifier]).Value
                                $prof = (Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\$sid" -ErrorAction SilentlyContinue).ProfileImagePath
                            } catch {}
                        }
                    }
                    if (-not $prof) {
                        $cur = $env:USERPROFILE
                        $profiles = @(Get-CimInstance -ClassName Win32_UserProfile -Filter "Special=False AND Loaded=True" -ErrorAction SilentlyContinue | Where-Object { $_.LocalPath -and (-not $cur -or $_.LocalPath -ine $cur) })
                        if ($profiles.Count -ge 1) { $prof = $profiles[0].LocalPath }
                    }
                    if ($prof) { Write-Output $prof }
                    """, Duration.ofSeconds(5));
            if (res.status() == ProbeStatus.PASS && !res.stdout().isBlank()) {
                Path candidate = Path.of(res.stdout().trim()).normalize();
                if (candidate.isAbsolute()
                        && Files.isDirectory(candidate, LinkOption.NOFOLLOW_LINKS)
                        && !Files.isSymbolicLink(candidate)) {
                    if (currentUserHome == null || currentUserHome.isBlank()
                            || !sameWindowsPath(candidate, Path.of(currentUserHome))) {
                        return Optional.of(candidate);
                    }
                }
            }
        } catch (Exception e) {
            LOG.debug("Interactive Windows user profile lookup skipped: {}", e.getMessage());
        }
        return Optional.empty();
    }

    public BrowserAuditSummary auditInstalledBrowsers() {
        int profilesScanned = 0;
        List<BrowserExtensionFinding> findings = new ArrayList<>();
        List<String> errors = new ArrayList<>();

        for (BrowserRoot root : resolveBrowserRoots()) {
            if (!Files.isDirectory(root.baseDir())) {
                continue;
            }
            Path resolvedRoot;
            try {
                resolvedRoot = root.baseDir().toRealPath();
            } catch (IOException | SecurityException e) {
                errors.add(root.browserName() + ": cannot resolve root directory: " + e.getMessage());
                continue;
            }
            if (root.firefoxFormat()) {
                profilesScanned += scanFirefoxRoot(root.browserName(), resolvedRoot, findings, errors);
            } else {
                profilesScanned += scanChromiumRoot(root.browserName(), resolvedRoot, findings, errors);
            }
        }

        int highRiskCount = (int) findings.stream()
                .filter(BrowserExtensionFinding::enabled)
                .filter(f -> "HIGH".equals(f.riskSeverity()) || "CRITICAL".equals(f.riskSeverity()))
                .count();
        int sideloadedCount = (int) findings.stream()
                .filter(BrowserExtensionFinding::enabled)
                .filter(BrowserExtensionFinding::sideloadedOrUnpacked)
                .count();

        return new BrowserAuditSummary(
                profilesScanned,
                findings.size(),
                highRiskCount,
                sideloadedCount,
                List.copyOf(findings),
                List.copyOf(errors));
    }

    private int scanChromiumRoot(String browserName, Path baseDir,
            List<BrowserExtensionFinding> findings, List<String> errors) {
        int profiles = 0;
        List<Path> profileDirs = discoverChromiumProfileDirs(baseDir);

        for (Path profileDir : profileDirs) {
            if (!isSafeDirectoryWithin(profileDir, baseDir)) {
                errors.add("Refused symlinked profile directory (" + profileDir.getFileName() + ")");
                continue;
            }
            Path extensionsDir = profileDir.resolve("Extensions");
            Path preferencesFile = profileDir.resolve("Preferences");
            Path securePreferencesFile = profileDir.resolve("Secure Preferences");
            boolean hasExtDir = isSafeDirectoryWithin(extensionsDir, profileDir);
            boolean hasPrefs = isSafeRegularFile(preferencesFile) || isSafeRegularFile(securePreferencesFile);
            if (!hasExtDir && !hasPrefs) {
                if (Files.isSymbolicLink(extensionsDir)) {
                    errors.add("Refused symlink Extensions directory (" + profileDir.getFileName() + ")");
                }
                if (Files.isSymbolicLink(preferencesFile)) {
                    errors.add("Refused symlink Preferences file (" + profileDir.getFileName() + ")");
                }
                if (Files.isSymbolicLink(securePreferencesFile)) {
                    errors.add("Refused symlink Secure Preferences file (" + profileDir.getFileName() + ")");
                }
                continue;
            }
            profiles++;
            String profileName = profileDir.getFileName().toString();
            Map<String, JsonNode> prefSettings = new HashMap<>(loadChromiumPreferencesExtensions(preferencesFile, errors));
            // Overlay HMAC-protected Secure Preferences (authoritative for unpacked/sideloaded settings on Windows/Chrome)
            prefSettings.putAll(loadChromiumPreferencesExtensions(securePreferencesFile, errors));
            Set<String> seenExtIds = new LinkedHashSet<>();

            if (hasExtDir) {
                try (Stream<Path> extDirs = Files.list(extensionsDir)) {
                    for (Path extDir : extDirs.filter(d -> isSafeDirectoryWithin(d, extensionsDir)).sorted().toList()) {
                        String extId = extDir.getFileName().toString();
                        if ("Temp".equalsIgnoreCase(extId)) {
                            continue;
                        }
                        seenExtIds.add(extId);
                        inspectChromiumExtensionDir(browserName, profileName, extId, extDir,
                                prefSettings.get(extId), hasPrefs, findings, errors);
                    }
                } catch (IOException | SecurityException e) {
                    errors.add(browserName + "/" + profileName + ": " + e.getMessage());
                }
            }

            // Inspect unpacked/sideloaded extensions declared in Preferences safely
            for (Map.Entry<String, JsonNode> entry : prefSettings.entrySet()) {
                String extId = entry.getKey();
                if (seenExtIds.contains(extId) || isKnownChromiumComponentId(extId)) {
                    continue;
                }
                JsonNode setting = entry.getValue();
                int location = setting.path("location").asInt(-1);
                // Skip Chromium built-in component extensions (5=kComponent, 10=kExternalComponent).
                // Only inspect external/unpacked/command-line locations (2, 3, 4, 6, 8) outside Extensions/;
                // Web Store (1) and Enterprise Policy (7, 9) entries live under Extensions/ and may retain
                // relative subpaths in Preferences while pending sync or after removal.
                if (location == 5 || location == 10) {
                    continue;
                }
                boolean unpackedLocation = location == 4 || location == 8;
                boolean externalSideloadLocation = location == 2 || location == 3 || location == 6;
                if (!unpackedLocation && !externalSideloadLocation) {
                    continue;
                }
                String extPathStr = setting.path("path").asText("");
                if (!unpackedLocation && extPathStr.isBlank()) {
                    continue;
                }

                if (extPathStr.isBlank()) {
                    // Never pass "" to Path.of(""); record sideloaded finding without resolving CWD
                    findings.add(new BrowserExtensionFinding(
                            browserName, profileName, extId,
                            setting.path("manifest").path("name").asText(extId),
                            setting.path("manifest").path("version").asText("unknown"),
                            true,
                            setting.path("state").asInt(1) == 1,
                            List.of("sideloaded_unpacked"),
                            "HIGH",
                            "<missing_path>"));
                    continue;
                }

                Path unpackedDir;
                try {
                    unpackedDir = Path.of(extPathStr).normalize();
                } catch (InvalidPathException e) {
                    errors.add(browserName + "/" + profileName + " invalid extension path for " + extId);
                    findings.add(new BrowserExtensionFinding(
                            browserName, profileName, extId,
                            setting.path("manifest").path("name").asText(extId),
                            setting.path("manifest").path("version").asText("unknown"),
                            true,
                            setting.path("state").asInt(1) == 1,
                            List.of("sideloaded_invalid_path"),
                            "HIGH",
                            extPathStr));
                    continue;
                }

                if (!unpackedDir.isAbsolute() || Files.isSymbolicLink(unpackedDir)) {
                    findings.add(new BrowserExtensionFinding(
                            browserName, profileName, extId,
                            setting.path("manifest").path("name").asText(extId),
                            setting.path("manifest").path("version").asText("unknown"),
                            true,
                            setting.path("state").asInt(1) == 1,
                            List.of("sideloaded_untrusted_path"),
                            "HIGH",
                            extPathStr));
                    continue;
                }

                if (unpackedLocation || Files.isDirectory(unpackedDir, LinkOption.NOFOLLOW_LINKS)) {
                    Path manifestPath = unpackedDir.resolve("manifest.json");
                    if (isSafeRegularFile(manifestPath)) {
                        parseChromiumManifest(browserName, profileName, extId, manifestPath, setting, true, false,
                                findings, errors);
                    } else {
                        findings.add(new BrowserExtensionFinding(
                                browserName, profileName, extId,
                                setting.path("manifest").path("name").asText(extId),
                                setting.path("manifest").path("version").asText("unknown"),
                                true,
                                setting.path("state").asInt(1) == 1,
                                List.of("sideloaded_unpacked"),
                                "HIGH",
                                extPathStr));
                    }
                }
            }
        }
        return profiles;
    }

    private List<Path> discoverChromiumProfileDirs(Path baseDir) {
        List<Path> candidates = new ArrayList<>();
        try (Stream<Path> children = Files.list(baseDir)) {
            for (Path child : children.filter(d -> isSafeDirectoryWithin(d, baseDir)).sorted().toList()) {
                String name = child.getFileName().toString();
                if ("Default".equals(name) || name.startsWith("Profile ")
                        || isSafeRegularFile(child.resolve("Preferences"))
                        || isSafeRegularFile(child.resolve("Secure Preferences"))) {
                    candidates.add(child);
                }
            }
        } catch (IOException | SecurityException e) {
            LOG.debug("Unable to enumerate profiles in {}: {}", baseDir, e.getMessage());
        }
        return candidates;
    }

    private Map<String, JsonNode> loadChromiumPreferencesExtensions(Path preferencesFile, List<String> errors) {
        Map<String, JsonNode> map = new HashMap<>();
        if (!isSafeRegularFile(preferencesFile)) {
            if (Files.isSymbolicLink(preferencesFile)) {
                errors.add("Refused symlink Preferences file (" + preferencesFile.getFileName() + ")");
            }
            return map;
        }
        try {
            JsonNode root = mapper.readTree(readBoundedUtf8(preferencesFile, MAX_PREFS_BYTES));
            JsonNode settings = root.path("extensions").path("settings");
            if (settings.isObject()) {
                for (var entry : settings.properties()) {
                    map.put(entry.getKey(), entry.getValue());
                }
            }
        } catch (Exception e) {
            errors.add("Preferences parse error (" + preferencesFile.getFileName() + "): " + e.getClass().getSimpleName());
        }
        return map;
    }

    private void inspectChromiumExtensionDir(String browserName, String profileName, String extId, Path extDir,
            JsonNode prefSetting, boolean profileHasPreferences,
            List<BrowserExtensionFinding> findings, List<String> errors) {
        if (isKnownChromiumComponentId(extId) || isTrustedInProfileComponentExtension(extId, prefSetting)) {
            return;
        }
        try (Stream<Path> versions = Files.list(extDir)) {
            Path latestVersionDir = versions.filter(d -> isSafeDirectoryWithin(d, extDir))
                    .max((a, b) -> compareExtensionVersions(
                            a.getFileName().toString(), b.getFileName().toString()))
                    .orElse(null);
            if (latestVersionDir == null) {
                return;
            }
            Path manifestPath = latestVersionDir.resolve("manifest.json");
            if (!isSafeRegularFile(manifestPath)) {
                return;
            }
            boolean orphanInExtensionsDir = profileHasPreferences
                    && (prefSetting == null || prefSetting.isMissingNode());
            boolean spoofedComponentLocation = isChromiumComponentExtension(prefSetting)
                    && !isTrustedInProfileComponentExtension(extId, prefSetting);
            boolean sideloaded = orphanInExtensionsDir
                    || spoofedComponentLocation
                    || isChromiumSideloaded(prefSetting);
            parseChromiumManifest(browserName, profileName, extId, manifestPath, prefSetting, sideloaded, true,
                    findings, errors);
        } catch (IOException | SecurityException e) {
            errors.add("Extension inspect error (" + extDir + "): " + e.getMessage());
        }
    }

    /**
     * Compares Chromium extension version directory names numerically segment-by-segment
     * (e.g. "1.10.0_0" > "1.9.0_0", "2.0" > "1.9.9").
     */
    static int compareExtensionVersions(String a, String b) {
        if (a == null && b == null) return 0;
        if (a == null) return -1;
        if (b == null) return 1;
        String[] partsA = a.split("[._-]");
        String[] partsB = b.split("[._-]");
        int len = Math.max(partsA.length, partsB.length);
        for (int i = 0; i < len; i++) {
            String sa = i < partsA.length ? partsA[i] : "0";
            String sb = i < partsB.length ? partsB[i] : "0";
            boolean numA = isAsciiDigits(sa);
            boolean numB = isAsciiDigits(sb);
            int cmp;
            if (numA && numB) {
                cmp = compareUnsignedNumericStrings(sa, sb);
            } else {
                cmp = sa.compareToIgnoreCase(sb);
            }
            if (cmp != 0) {
                return cmp;
            }
        }
        return 0;
    }

    private static boolean isAsciiDigits(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    private static int compareUnsignedNumericStrings(String a, String b) {
        String na = a.replaceFirst("^0+(?!$)", "");
        String nb = b.replaceFirst("^0+(?!$)", "");
        if (na.length() != nb.length()) {
            return Integer.compare(na.length(), nb.length());
        }
        return na.compareTo(nb);
    }

    private static boolean isChromiumComponentExtension(JsonNode prefSetting) {
        if (prefSetting == null || prefSetting.isMissingNode()) {
            return false;
        }
        int location = prefSetting.path("location").asInt(-1);
        // Chromium ManifestLocation: 5=kComponent, 10=kExternalComponent (built-in browser components)
        return location == 5 || location == 10;
    }

    /**
     * Inside user-writable <Profile>/Extensions/, kComponent (5) never legitimately appears, and
     * kExternalComponent (10) is valid only for known built-in Chromium component IDs.
     * Prevents user-level Preferences tampering (`"location": 5` or `10`) from hiding rogue extensions.
     */
    private static boolean isTrustedInProfileComponentExtension(String extId, JsonNode prefSetting) {
        if (extId == null || prefSetting == null || prefSetting.isMissingNode()) {
            return false;
        }
        int location = prefSetting.path("location").asInt(-1);
        return location == 10 && isKnownChromiumComponentId(extId);
    }

    static boolean isKnownChromiumComponentId(String extId) {
        return extId != null && KNOWN_EXTERNAL_COMPONENT_IDS.contains(extId.trim().toLowerCase(Locale.ROOT));
    }

    static boolean isFirefoxBuiltinLocation(String location) {
        if (location == null || location.isBlank()) {
            return false;
        }
        String normalized = location.trim().toLowerCase(Locale.ROOT);
        return "app-builtin".equals(normalized)
                || "app-builtin-addons".equals(normalized)
                || "app-system-defaults".equals(normalized)
                || "app-system-addons".equals(normalized)
                || "app-system-share".equals(normalized)
                || normalized.startsWith("app-builtin")
                || normalized.startsWith("app-system-");
    }

    static boolean isAuditCraftCompanion(String resolvedName, JsonNode manifest) {
        if (resolvedName == null || manifest == null || manifest.isMissingNode()) {
            return false;
        }
        if (!AUDITCRAFT_COMPANION_NAME.equalsIgnoreCase(resolvedName.trim())) {
            return false;
        }
        String homepage = manifest.path("homepage_url").asText("");
        if (homepage.isBlank()) {
            return false;
        }
        try {
            URI uri = URI.create(homepage.trim());
            String host = uri.getHost();
            return host != null && AUDITCRAFT_COMPANION_HOMEPAGE_HOST.equalsIgnoreCase(host);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean isEdgeChromeWebStoreInstall(
            String browserName, JsonNode prefSetting, String updateUrl) {
        if (browserName == null || !browserName.startsWith("Microsoft Edge")
                || prefSetting == null || prefSetting.isMissingNode()) {
            return false;
        }
        if (prefSetting.path("location").asInt(-1) != 1 || updateUrl == null || updateUrl.isBlank()) {
            return false;
        }
        try {
            URI uri = URI.create(updateUrl.trim());
            return "https".equalsIgnoreCase(uri.getScheme())
                    && "clients2.google.com".equalsIgnoreCase(uri.getHost());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean isChromiumSideloaded(JsonNode prefSetting) {
        if (prefSetting == null || prefSetting.isMissingNode()) {
            return false;
        }
        int location = prefSetting.path("location").asInt(1);
        // 2=ExternalPref, 3=ExternalRegistry, 4=Unpacked, 6=ExternalPrefDownload, 8=CommandLine (--load-extension)
        if (location == 4 || location == 2 || location == 3 || location == 6 || location == 8) {
            return true;
        }
        if (prefSetting.path("from_webstore").isBoolean() && !prefSetting.path("from_webstore").asBoolean()) {
            return true;
        }
        return false;
    }

    private static boolean isEnterprisePolicyInstalled(JsonNode prefSetting) {
        if (prefSetting == null || prefSetting.isMissingNode()) {
            return false;
        }
        int location = prefSetting.path("location").asInt(-1);
        // Chromium ManifestLocation: 7=ExternalPolicyDownload, 9=ExternalPolicy (ExtensionInstallForcelist)
        return location == 7 || location == 9;
    }

    static boolean isHttpsUpdateUrl(String updateUrl) {
        if (updateUrl == null || updateUrl.isBlank()) {
            return false;
        }
        try {
            URI uri = URI.create(updateUrl.trim());
            return "https".equalsIgnoreCase(uri.getScheme())
                    && uri.getHost() != null
                    && !uri.getHost().isBlank();
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private void parseChromiumManifest(String browserName, String profileName, String extId, Path manifestPath,
            JsonNode prefSetting, boolean sideloadedHint, boolean allowEnterprisePolicyTrust,
            List<BrowserExtensionFinding> findings, List<String> errors) {
        try {
            JsonNode manifest = mapper.readTree(readBoundedUtf8(manifestPath, MAX_MANIFEST_BYTES));
            String name = resolveExtensionName(manifest, extId, manifestPath.getParent());
            String version = manifest.path("version").asText("0.0");
            boolean enabled = prefSetting == null || prefSetting.isMissingNode() || prefSetting.path("state").asInt(1) == 1;

            Set<String> risky = new LinkedHashSet<>();
            collectHighRiskFromArray(manifest.path("permissions"), risky);
            collectHighRiskFromArray(manifest.path("host_permissions"), risky);
            collectHighRiskFromArray(manifest.path("optional_permissions"), risky);
            collectHighRiskFromArray(manifest.path("optional_host_permissions"), risky);

            JsonNode contentScripts = manifest.path("content_scripts");
            if (contentScripts.isArray()) {
                for (JsonNode cs : contentScripts) {
                    collectHighRiskFromArray(cs.path("matches"), risky);
                }
            }

            String updateUrl = manifest.path("update_url").asText("");
            boolean nonOfficialUpdateUrl = !updateUrl.isBlank() && !isOfficialWebstoreUpdateUrl(updateUrl);
            boolean allowlistedId = trustedExtensionIds.contains(extId.toLowerCase(Locale.ROOT));
            boolean companionManifest = isAuditCraftCompanion(name, manifest);
            boolean verifiedWebstoreInstall = allowEnterprisePolicyTrust
                    && prefSetting != null
                    && !prefSetting.isMissingNode()
                    && prefSetting.path("location").asInt(-1) == 1
                    && prefSetting.path("from_webstore").asBoolean(false)
                    && isOfficialWebstoreUpdateUrl(updateUrl);
            boolean officialEnterprisePolicyInstall = allowEnterprisePolicyTrust
                    && isEnterprisePolicyInstalled(prefSetting)
                    && isOfficialWebstoreUpdateUrl(updateUrl);
            boolean trustedEnterprisePolicyInstall = allowEnterprisePolicyTrust
                    && allowlistedId
                    && isEnterprisePolicyInstalled(prefSetting)
                    && (updateUrl.isBlank() || isHttpsUpdateUrl(updateUrl));
            boolean edgeCwsStoreInstall = allowEnterprisePolicyTrust
                    && isEdgeChromeWebStoreInstall(browserName, prefSetting, updateUrl);
            boolean sideloaded = !companionManifest
                    && !trustedEnterprisePolicyInstall
                    && !officialEnterprisePolicyInstall
                    && !edgeCwsStoreInstall
                    && (sideloadedHint || nonOfficialUpdateUrl);
            boolean hasVerifiedAllowlistProvenance = verifiedWebstoreInstall
                    || officialEnterprisePolicyInstall
                    || trustedEnterprisePolicyInstall
                    || edgeCwsStoreInstall;
            boolean isTrustedAllowlisted = companionManifest
                    || (allowlistedId && !sideloaded && hasVerifiedAllowlistProvenance);
            if (sideloaded && !risky.contains("sideloaded_or_unpacked")) {
                risky.add("sideloaded_or_unpacked");
            }

            String severity = isTrustedAllowlisted ? "LOW" : classifySeverity(risky, sideloaded);
            findings.add(new BrowserExtensionFinding(
                    browserName,
                    profileName,
                    extId,
                    name,
                    version,
                    sideloaded,
                    enabled,
                    List.copyOf(risky),
                    severity,
                    manifestPath.toString()));
        } catch (Exception e) {
            errors.add("Manifest parse error (" + extId + "): " + e.getClass().getSimpleName());
        }
    }

    private int scanFirefoxRoot(String browserName, Path baseDir,
            List<BrowserExtensionFinding> findings, List<String> errors) {
        int profiles = 0;
        try (Stream<Path> dirs = Files.list(baseDir)) {
            for (Path profileDir : dirs.filter(d -> isSafeDirectoryWithin(d, baseDir)).sorted().toList()) {
                Path extJson = profileDir.resolve("extensions.json");
                if (!isSafeRegularFile(extJson)) {
                    if (Files.isSymbolicLink(extJson)) {
                        errors.add("Refused symlink Firefox extensions.json (" + profileDir.getFileName() + ")");
                    }
                    continue;
                }
                profiles++;
                String profileName = profileDir.getFileName().toString();
                try {
                    JsonNode root = mapper.readTree(readBoundedUtf8(extJson, MAX_PREFS_BYTES));
                    JsonNode addons = root.path("addons");
                    if (!addons.isArray()) {
                        continue;
                    }
                    for (JsonNode addon : addons) {
                        String type = addon.path("type").asText("extension");
                        if (!"extension".equalsIgnoreCase(type)) {
                            continue;
                        }
                        String location = addon.path("location").asText("");
                        if (isFirefoxBuiltinLocation(location)) {
                            continue;
                        }
                        String id = addon.path("id").asText("unknown");
                        String name = addon.path("defaultLocale").path("name").asText(id);
                        String version = addon.path("version").asText("0.0");
                        boolean active = addon.path("active").asBoolean(true);
                        OsPlatform activePlatform = probeExecutor != null
                                ? probeExecutor.currentPlatform()
                                : OsPlatform.current();
                        boolean sideloaded = "app-temporary".equals(location)
                                || "app-system-local".equals(location)
                                || (activePlatform == OsPlatform.WINDOWS && "app-global".equals(location))
                                || (!addon.path("signedState").isMissingNode()
                                        && addon.path("signedState").asInt(2) <= 0);

                        Set<String> risky = new LinkedHashSet<>();
                        collectHighRiskFromArray(addon.path("userPermissions").path("permissions"), risky);
                        collectHighRiskFromArray(addon.path("userPermissions").path("origins"), risky);
                        collectHighRiskFromArray(addon.path("permissions"), risky);

                        if (sideloaded) {
                            risky.add("sideloaded_or_unsigned");
                        }

                        String severity = classifySeverity(risky, sideloaded);
                        findings.add(new BrowserExtensionFinding(
                                browserName,
                                profileName,
                                id,
                                name,
                                version,
                                sideloaded,
                                active,
                                List.copyOf(risky),
                                severity,
                                addon.path("path").asText(extJson.toString())));
                    }
                } catch (Exception e) {
                    errors.add("Firefox extensions.json error (" + profileName + "): " + e.getClass().getSimpleName());
                }
            }
        } catch (IOException | SecurityException e) {
            errors.add("Firefox root scan error (" + baseDir + "): " + e.getMessage());
        }
        return profiles;
    }

    private void collectHighRiskFromArray(JsonNode arrayNode, Set<String> risky) {
        if (!arrayNode.isArray()) {
            return;
        }
        for (JsonNode item : arrayNode) {
            if (!item.isTextual()) {
                continue;
            }
            String perm = item.asText().trim();
            if (HIGH_RISK_PERMISSIONS.contains(perm) || isBroadHostPermission(perm)) {
                risky.add(perm);
            }
        }
    }

    public static boolean isBroadHostPermission(String perm) {
        if (perm == null) {
            return false;
        }
        String lower = perm.trim().toLowerCase(Locale.ROOT);
        return lower.equals("<all_urls>")
                || lower.startsWith("*://*")
                || lower.startsWith("http://*/")
                || lower.startsWith("https://*/")
                || lower.startsWith("ws://*/*")
                || lower.startsWith("wss://*/*")
                || lower.startsWith("file://");
    }

    private String resolveExtensionName(JsonNode manifest, String fallbackId, Path extRoot) {
        String rawName = manifest.path("name").asText(fallbackId);
        if (rawName.startsWith("__MSG_") && rawName.endsWith("__") && extRoot != null) {
            String key = rawName.substring(6, rawName.length() - 2);
            Path localesDir = extRoot.resolve("_locales");
            if (isSafeDirectoryWithin(localesDir, extRoot)) {
                Set<String> candidateLocales = new LinkedHashSet<>();
                String defaultLocale = manifest.path("default_locale").asText("").trim();
                if (!defaultLocale.isEmpty()) {
                    candidateLocales.add(defaultLocale);
                }
                candidateLocales.addAll(List.of("en", "en_US", "fr"));
                for (String locale : candidateLocales) {
                    Path localeDir = localesDir.resolve(locale);
                    if (!isSafeDirectoryWithin(localeDir, localesDir)) {
                        continue;
                    }
                    Path msgFile = localeDir.resolve("messages.json");
                    if (isSafeRegularFile(msgFile)) {
                        try {
                            JsonNode msgs = mapper.readTree(readBoundedUtf8(msgFile, MAX_MANIFEST_BYTES));
                            String resolved = msgs.path(key).path("message").asText("");
                            if (resolved.isBlank() && msgs.isObject()) {
                                for (var entry : msgs.properties()) {
                                    if (entry.getKey().equalsIgnoreCase(key)) {
                                        resolved = entry.getValue().path("message").asText("");
                                        break;
                                    }
                                }
                            }
                            if (!resolved.isBlank()) {
                                return resolved;
                            }
                        } catch (Exception ignored) {
                        }
                    }
                }
            }
        }
        return rawName;
    }

    static boolean isOfficialWebstoreUpdateUrl(String updateUrl) {
        if (updateUrl == null || updateUrl.isBlank()) {
            return false;
        }
        try {
            URI uri = URI.create(updateUrl.trim());
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme == null || !"https".equalsIgnoreCase(scheme) || host == null || host.isBlank()) {
                return false;
            }
            return OFFICIAL_WEBSTORE_HOSTS.contains(host.toLowerCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    static String classifySeverity(Set<String> risky, boolean sideloaded) {
        boolean hasRealRiskyPermission = risky.stream()
                .anyMatch(p -> !"sideloaded_or_unpacked".equals(p) && !"sideloaded_or_unsigned".equals(p));
        if (sideloaded && hasRealRiskyPermission) {
            return "CRITICAL";
        }
        boolean hasBroadHost = risky.stream().anyMatch(BrowserExtensionAuditService::isBroadHostPermission);
        if (sideloaded || risky.contains("debugger") || risky.contains("nativeMessaging")
                || (hasBroadHost && (risky.contains("cookies") || risky.contains("webRequestBlocking")))) {
            return "HIGH";
        }
        if (hasRealRiskyPermission) {
            return "MEDIUM";
        }
        return "LOW";
    }

    private static boolean isSafeDirectoryWithin(Path candidate, Path parentRoot) {
        if (candidate == null || parentRoot == null) {
            return false;
        }
        try {
            BasicFileAttributes attrs = Files.readAttributes(candidate, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!attrs.isDirectory() || attrs.isSymbolicLink()) {
                return false;
            }
            Path realParent = parentRoot.toRealPath();
            Path realCandidate = candidate.toRealPath();
            return realCandidate.startsWith(realParent);
        } catch (IOException | SecurityException e) {
            return false;
        }
    }

    private static boolean isSafeRegularFile(Path path) {
        if (path == null) {
            return false;
        }
        try {
            BasicFileAttributes attrs = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return attrs.isRegularFile() && !attrs.isSymbolicLink();
        } catch (IOException | SecurityException e) {
            return false;
        }
    }

    static String readBoundedUtf8(Path path, long maxBytes) throws IOException {
        BasicFileAttributes attrs = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (attrs.isSymbolicLink() || !attrs.isRegularFile()) {
            throw new IOException("Refusing to read non-regular or symlinked file: " + path.getFileName());
        }
        if (attrs.size() > maxBytes) {
            throw new IOException("File exceeds safety limit (" + attrs.size() + " > " + maxBytes + " bytes)");
        }
        try (InputStream in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream((int) Math.min(Math.max(attrs.size(), 1024L), maxBytes));
            byte[] buf = new byte[8192];
            long total = 0L;
            int read;
            while ((read = in.read(buf)) != -1) {
                total += read;
                if (total > maxBytes) {
                    throw new IOException("File stream exceeded safety limit (" + maxBytes + " bytes)");
                }
                out.write(buf, 0, read);
            }
            return out.toString(StandardCharsets.UTF_8);
        }
    }
}
