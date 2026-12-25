package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.BrowserAuditSummary;
import ma.ormvaa.cyberaudit.model.BrowserExtensionFinding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class BrowserExtensionAuditServiceTest {

    @Test
    void detectsHighRiskAndSideloadedExtensionsAcrossChromeAndFirefox(@TempDir Path tempDir) throws Exception {
        // 1. Synthetic Chrome profile with packed risky extension + unpacked sideloaded extension
        Path chromeBase = tempDir.resolve("chrome");
        Path chromeExtDir = chromeBase.resolve("Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.2.0");
        Files.createDirectories(chromeExtDir);
        Files.writeString(chromeExtDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Suspicious Debugger",
                  "version": "1.2.0",
                  "permissions": ["debugger", "cookies", "nativeMessaging"],
                  "host_permissions": ["<all_urls>"]
                }
                """, StandardCharsets.UTF_8);

        Path unpackedDir = tempDir.resolve("unpacked-ext");
        Files.createDirectories(unpackedDir);
        Files.writeString(unpackedDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Sideloaded Dev Helper",
                  "version": "0.1",
                  "permissions": ["webRequestBlocking"],
                  "host_permissions": ["*://*/*"]
                }
                """, StandardCharsets.UTF_8);

        String prefsJson = """
                {
                  "extensions": {
                    "settings": {
                      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
                        "location": 1,
                        "state": 1,
                        "from_webstore": true
                      },
                      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
                        "location": 4,
                        "state": 1,
                        "path": "%s"
                      }
                    }
                  }
                }
                """.formatted(unpackedDir.toString().replace("\\", "\\\\"));
        Files.writeString(chromeBase.resolve("Default/Preferences"), prefsJson, StandardCharsets.UTF_8);

        // 2. Synthetic Firefox profile
        Path ffBase = tempDir.resolve("firefox");
        Path ffProfile = ffBase.resolve("xyz123.default-release");
        Files.createDirectories(ffProfile);
        Files.writeString(ffProfile.resolve("extensions.json"), """
                {
                  "addons": [
                    {
                      "id": "unsigned@test.local",
                      "type": "extension",
                      "location": "app-temporary",
                      "active": true,
                      "signedState": 0,
                      "version": "2.0",
                      "defaultLocale": { "name": "Temp Unsigned Addon" },
                      "userPermissions": {
                        "permissions": ["cookies"],
                        "origins": ["<all_urls>"]
                      }
                    }
                  ]
                }
                """, StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(List.of(
                new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false),
                new BrowserExtensionAuditService.BrowserRoot("Mozilla Firefox", ffBase, true)
        ));

        BrowserAuditSummary summary = svc.auditInstalledBrowsers();
        assertEquals(2, summary.profilesScanned());
        assertEquals(3, summary.totalExtensions());
        assertEquals(2, summary.sideloadedCount());
        assertEquals(3, summary.highRiskCount());

        BrowserExtensionFinding chromePacked = summary.findings().stream()
                .filter(f -> f.extensionId().equals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
                .findFirst().orElseThrow();
        assertTrue(chromePacked.highRiskPermissions().contains("debugger"));
        assertTrue(chromePacked.highRiskPermissions().contains("<all_urls>"));
        assertFalse(chromePacked.sideloadedOrUnpacked());

        BrowserExtensionFinding sideloaded = summary.findings().stream()
                .filter(f -> f.extensionId().equals("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"))
                .findFirst().orElseThrow();
        assertTrue(sideloaded.sideloadedOrUnpacked());
        assertEquals("CRITICAL", sideloaded.riskSeverity());
    }

    @Test
    void handlesBlankAndInvalidLocation4PathsGracefullyAndResolvesSudoUserHome(@TempDir Path tempDir) throws Exception {
        Path chromeBase = tempDir.resolve("chrome-malformed");
        Files.createDirectories(chromeBase.resolve("Default"));
        Files.writeString(chromeBase.resolve("Default/Preferences"), """
                {
                  "extensions": {
                    "settings": {
                      "cccccccccccccccccccccccccccccccc": {
                        "location": 4,
                        "state": 1,
                        "path": "   "
                      },
                      "dddddddddddddddddddddddddddddddd": {
                        "location": 4,
                        "state": 1,
                        "path": "bad\\u0000path/with/nul"
                      }
                    }
                  }
                }
                """, StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(List.of(
                new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false)
        ));

        BrowserAuditSummary summary = assertDoesNotThrow(svc::auditInstalledBrowsers);
        assertEquals(2, summary.totalExtensions());
        assertEquals(2, summary.sideloadedCount());

        String samplePasswd = """
                root:x:0:0:root:/root:/bin/bash
                analyst:x:1001:1001:ORMVAA Analyst:/home/custom-analyst:/bin/bash
                """;
        Path resolved = BrowserExtensionAuditService.resolveEffectiveLinuxHome("/root", "analyst", samplePasswd);
        assertEquals(Path.of("/home/custom-analyst"), resolved);

        var session = ma.ormvaa.cyberaudit.probe.LinuxUserContext.resolveFromPasswd("analyst", samplePasswd).orElseThrow();
        List<String> wrapped = ma.ormvaa.cyberaudit.probe.LinuxUserContext.wrapForDesktopSession(
                List.of("gsettings", "get", "org.gnome.desktop.session", "idle-delay"), session);
        assertTrue(wrapped.contains("HOME=/home/custom-analyst"));
        assertTrue(wrapped.contains("XDG_RUNTIME_DIR=/run/user/1001"));
        assertTrue(wrapped.contains("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus"));
    }

    @Test
    void comparesExtensionVersionsNumericallyAndIncludesBraveRoots(@TempDir Path tempDir) throws Exception {
        assertTrue(BrowserExtensionAuditService.compareExtensionVersions("1.10.0_0", "1.9.0_0") > 0);
        assertTrue(BrowserExtensionAuditService.compareExtensionVersions("2.0", "1.99.9") > 0);
        assertEquals(0, BrowserExtensionAuditService.compareExtensionVersions("1.2.0", "1.2"));

        // Verify 1.10.0_0 wins over 1.9.0_0 when scanning on disk
        Path braveBase = tempDir.resolve("brave");
        Path v19 = braveBase.resolve("Default/Extensions/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee/1.9.0_0");
        Path v110 = braveBase.resolve("Default/Extensions/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee/1.10.0_0");
        Files.createDirectories(v19);
        Files.createDirectories(v110);
        Files.writeString(v19.resolve("manifest.json"),
                "{\"manifest_version\":3,\"name\":\"Ext\",\"version\":\"1.9.0\"}", StandardCharsets.UTF_8);
        Files.writeString(v110.resolve("manifest.json"),
                "{\"manifest_version\":3,\"name\":\"Ext\",\"version\":\"1.10.0\"}", StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(List.of(
                new BrowserExtensionAuditService.BrowserRoot("Brave", braveBase, false)));
        BrowserAuditSummary summary = svc.auditInstalledBrowsers();
        assertEquals(1, summary.totalExtensions());
        assertEquals("1.10.0", summary.findings().getFirst().version());

        assertTrue(BrowserExtensionAuditService.defaultRootsForPlatform(ma.ormvaa.cyberaudit.model.OsPlatform.LINUX)
                .stream().anyMatch(r -> r.browserName().contains("Brave")));
        assertTrue(BrowserExtensionAuditService.defaultRootsForPlatform(ma.ormvaa.cyberaudit.model.OsPlatform.WINDOWS)
                .stream().anyMatch(r -> r.browserName().contains("Brave")));
    }

    @Test
    void allowsExplicitlyTrustedStoreExtensionIdsOnlyAndRejectsMaliciousSudoUsers(@TempDir Path tempDir) throws Exception {
        Path chromeBase = tempDir.resolve("chrome-trusted");
        String storeTrustedId = "ffffffffffffffffffffffffffffffff";
        String unpackedTrustedId = "abababababababababababababababab";

        Path storeExtDir = chromeBase.resolve("Default/Extensions/" + storeTrustedId + "/1.0.0");
        Files.createDirectories(storeExtDir);
        Files.writeString(storeExtDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "OpenCyber Store Companion",
                  "version": "1.0.0",
                  "update_url": "https://clients2.google.com/service/update2/crx",
                  "permissions": ["nativeMessaging", "sidePanel"]
                }
                """, StandardCharsets.UTF_8);

        Path unpackedDir = tempDir.resolve("opencyber-unpacked-spoof");
        Files.createDirectories(unpackedDir);
        Files.writeString(unpackedDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Unpacked Impostor",
                  "version": "1.0.0",
                  "permissions": ["nativeMessaging", "sidePanel"]
                }
                """, StandardCharsets.UTF_8);

        String prefsJson = """
                {
                  "extensions": {
                    "settings": {
                      "%s": {
                        "location": 1,
                        "state": 1,
                        "from_webstore": true
                      },
                      "%s": {
                        "location": 4,
                        "state": 1,
                        "path": "%s"
                      }
                    }
                  }
                }
                """.formatted(storeTrustedId, unpackedTrustedId, unpackedDir.toString().replace("\\", "\\\\"));
        Files.writeString(chromeBase.resolve("Default/Preferences"), prefsJson, StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(
                List.of(new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false)),
                BrowserExtensionAuditService.parseTrustedExtensionIds(
                        storeTrustedId + "," + unpackedTrustedId + ",invalid-id!"));

        BrowserAuditSummary summary = svc.auditInstalledBrowsers();
        assertEquals(2, summary.totalExtensions());
        assertEquals(1, summary.sideloadedCount());
        assertEquals(1, summary.highRiskCount());

        BrowserExtensionFinding storeFinding = summary.findings().stream()
                .filter(f -> f.extensionId().equals(storeTrustedId))
                .findFirst().orElseThrow();
        assertFalse(storeFinding.sideloadedOrUnpacked());
        assertEquals("LOW", storeFinding.riskSeverity());

        BrowserExtensionFinding unpackedFinding = summary.findings().stream()
                .filter(f -> f.extensionId().equals(unpackedTrustedId))
                .findFirst().orElseThrow();
        assertTrue(unpackedFinding.sideloadedOrUnpacked());
        assertEquals("CRITICAL", unpackedFinding.riskSeverity());

        // Symlinked Preferences must be skipped safely on POSIX
        if (ma.ormvaa.cyberaudit.model.OsPlatform.current() == ma.ormvaa.cyberaudit.model.OsPlatform.LINUX) {
            Path symlinkBase = tempDir.resolve("chrome-symlink");
            Files.createDirectories(symlinkBase.resolve("Default"));
            Files.createSymbolicLink(symlinkBase.resolve("Default/Preferences"), chromeBase.resolve("Default/Preferences"));
            BrowserExtensionAuditService symSvc = new BrowserExtensionAuditService(
                    List.of(new BrowserExtensionAuditService.BrowserRoot("Google Chrome", symlinkBase, false)));
            BrowserAuditSummary symSummary = symSvc.auditInstalledBrowsers();
            assertEquals(0, symSummary.totalExtensions());
        }

        // LinuxUserContext must reject malicious or missing SUDO_USER names while supporting dotted enterprise usernames (e.g. k.benali)
        String passwd = "root:x:0:0:root:/root:/bin/bash\nanalyst:x:1001:1001::/home/analyst:/bin/bash\nk.benali:x:1002:1002::/home/k.benali:/bin/bash\n";
        assertTrue(ma.ormvaa.cyberaudit.probe.LinuxUserContext.resolveFromPasswd("-u", passwd).isEmpty());
        assertTrue(ma.ormvaa.cyberaudit.probe.LinuxUserContext.resolveFromPasswd("../root", passwd).isEmpty());
        assertTrue(ma.ormvaa.cyberaudit.probe.LinuxUserContext.resolveFromPasswd("ghost", passwd).isEmpty());
        assertTrue(ma.ormvaa.cyberaudit.probe.LinuxUserContext.resolveFromPasswd("root", passwd).isEmpty());
        assertEquals(Path.of("/home/k.benali"),
                ma.ormvaa.cyberaudit.probe.LinuxUserContext.resolveFromPasswd("k.benali", passwd).orElseThrow().homeDir());
        assertEquals("analyst",
                ma.ormvaa.cyberaudit.probe.LinuxUserContext.resolveUid("1001", passwd).orElseThrow().username());
        assertTrue(ma.ormvaa.cyberaudit.probe.LinuxUserContext.resolveUid("0", passwd).isEmpty());
        assertTrue(ma.ormvaa.cyberaudit.probe.LinuxUserContext.resolveUid("9999", passwd).isEmpty());
    }

    @Test
    void mergesSecurePreferencesDetectsCommandLineLocation8AndIgnoresDisabledExtensionsInCounts(@TempDir Path tempDir) throws Exception {
        Path chromeBase = tempDir.resolve("chrome-secprefs");
        Files.createDirectories(chromeBase.resolve("Default"));

        Path cmdLineDir = tempDir.resolve("cmdline-injected-ext");
        Files.createDirectories(cmdLineDir);
        Files.writeString(cmdLineDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "CLI Injected Stealer",
                  "version": "1.0",
                  "permissions": ["cookies"],
                  "host_permissions": ["file:///*"]
                }
                """, StandardCharsets.UTF_8);

        Path disabledDir = tempDir.resolve("disabled-unpacked-ext");
        Files.createDirectories(disabledDir);
        Files.writeString(disabledDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Disabled Old Dev Ext",
                  "version": "0.1"
                }
                """, StandardCharsets.UTF_8);

        Files.writeString(chromeBase.resolve("Default/Secure Preferences"), """
                {
                  "extensions": {
                    "settings": {
                      "gggggggggggggggggggggggggggggggg": {
                        "location": 8,
                        "state": 1,
                        "path": "%s"
                      },
                      "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh": {
                        "location": 4,
                        "state": 0,
                        "path": "%s"
                      }
                    }
                  }
                }
                """.formatted(
                        cmdLineDir.toString().replace("\\", "\\\\"),
                        disabledDir.toString().replace("\\", "\\\\")),
                StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(
                List.of(new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false)));
        BrowserAuditSummary summary = svc.auditInstalledBrowsers();
        assertEquals(1, summary.profilesScanned());
        assertEquals(2, summary.totalExtensions());
        // Only the enabled location=8 extension counts toward active sideloaded/highRisk failure counts
        assertEquals(1, summary.sideloadedCount());
        assertEquals(1, summary.highRiskCount());
        BrowserExtensionFinding injected = summary.findings().stream()
                .filter(f -> f.extensionId().equals("gggggggggggggggggggggggggggggggg"))
                .findFirst().orElseThrow();
        assertTrue(injected.highRiskPermissions().contains("file:///*"));
        assertEquals("CRITICAL", injected.riskSeverity());
    }

    @Test
    void rejectsSpoofedUpdateUrlHostsBlocksDirSymlinksAndDistinguishesSideloadSeverity(@TempDir Path tempDir) throws Exception {
        assertTrue(BrowserExtensionAuditService.isOfficialWebstoreUpdateUrl("https://clients2.google.com/service/update2/crx"));
        assertFalse(BrowserExtensionAuditService.isOfficialWebstoreUpdateUrl("https://evil.example/clients2.google.com/update.xml"));
        assertFalse(BrowserExtensionAuditService.isOfficialWebstoreUpdateUrl("https://clients2.google.com.evil.example/update.xml"));
        assertFalse(BrowserExtensionAuditService.isOfficialWebstoreUpdateUrl("http://clients2.google.com/service/update2/crx"));

        // Zero-permission sideloaded extension must be HIGH, while sideloaded + risky permission is CRITICAL
        assertEquals("HIGH", BrowserExtensionAuditService.classifySeverity(java.util.Set.of("sideloaded_or_unpacked"), true));
        assertEquals("CRITICAL", BrowserExtensionAuditService.classifySeverity(java.util.Set.of("sideloaded_or_unpacked", "cookies"), true));
        // MV3 wildcard host permissions paired with cookies / webRequestBlocking must classify as HIGH (parity with extension self-audit)
        assertEquals("HIGH", BrowserExtensionAuditService.classifySeverity(java.util.Set.of("*://*/*", "cookies"), false));
        assertEquals("HIGH", BrowserExtensionAuditService.classifySeverity(java.util.Set.of("https://*/*", "webRequestBlocking"), false));
        assertTrue(BrowserExtensionAuditService.isBroadHostPermission("wss://*/*"));
        assertTrue(BrowserExtensionAuditService.isBroadHostPermission("http://*/*"));
        assertFalse(BrowserExtensionAuditService.isBroadHostPermission("https://example.com/*"));

        if (ma.ormvaa.cyberaudit.model.OsPlatform.current() == ma.ormvaa.cyberaudit.model.OsPlatform.LINUX) {
            Path outsideDir = tempDir.resolve("outside-secret");
            Files.createDirectories(outsideDir);
            Files.writeString(outsideDir.resolve("manifest.json"),
                    "{\"manifest_version\":3,\"name\":\"Escaped\",\"version\":\"1.0\"}", StandardCharsets.UTF_8);

            Path chromeBase = tempDir.resolve("chrome-dir-symlink");
            Path extParent = chromeBase.resolve("Default/Extensions/abababababababababababababababab");
            Files.createDirectories(extParent);
            Files.createSymbolicLink(extParent.resolve("1.0.0"), outsideDir);

            BrowserExtensionAuditService svc = new BrowserExtensionAuditService(
                    List.of(new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false)));
            BrowserAuditSummary summary = svc.auditInstalledBrowsers();
            assertEquals(0, summary.totalExtensions());
        }
    }

    @Test
    void trustsEnterprisePolicyHttpsInternalCrxOnlyWhenAllowlisted(@TempDir Path tempDir) throws Exception {
        Path chromeBase = tempDir.resolve("chrome-enterprise-crx");
        String trustedPolicyId = "acacacacacacacacacacacacacacacac";
        String httpPolicyId = "adadadadadadadadadadadadadadadad";
        String unallowlistedPolicyId = "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae";

        for (String[] spec : new String[][]{
                {trustedPolicyId, "https://crx.ormvaa.internal/update.xml"},
                {httpPolicyId, "http://crx.ormvaa.internal/update.xml"},
                {unallowlistedPolicyId, "https://crx.ormvaa.internal/update.xml"}
        }) {
            Path dir = chromeBase.resolve("Default/Extensions/" + spec[0] + "/2.1.0");
            Files.createDirectories(dir);
            Files.writeString(dir.resolve("manifest.json"), """
                    {
                      "manifest_version": 3,
                      "name": "Enterprise Ext",
                      "version": "2.1.0",
                      "update_url": "%s",
                      "permissions": ["nativeMessaging", "management"]
                    }
                    """.formatted(spec[1]), StandardCharsets.UTF_8);
        }

        Files.writeString(chromeBase.resolve("Default/Preferences"), """
                {
                  "extensions": {
                    "settings": {
                      "%s": { "location": 7, "state": 1, "from_webstore": false },
                      "%s": { "location": 7, "state": 1, "from_webstore": false },
                      "%s": { "location": 7, "state": 1, "from_webstore": false }
                    }
                  }
                }
                """.formatted(trustedPolicyId, httpPolicyId, unallowlistedPolicyId), StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(
                List.of(new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false)),
                BrowserExtensionAuditService.parseTrustedExtensionIds(trustedPolicyId + "," + httpPolicyId));

        BrowserAuditSummary summary = svc.auditInstalledBrowsers();
        assertEquals(3, summary.totalExtensions());

        BrowserExtensionFinding trusted = summary.findings().stream()
                .filter(f -> f.extensionId().equals(trustedPolicyId)).findFirst().orElseThrow();
        assertFalse(trusted.sideloadedOrUnpacked());
        assertEquals("LOW", trusted.riskSeverity());

        BrowserExtensionFinding insecureHttp = summary.findings().stream()
                .filter(f -> f.extensionId().equals(httpPolicyId)).findFirst().orElseThrow();
        assertTrue(insecureHttp.sideloadedOrUnpacked());
        assertEquals("CRITICAL", insecureHttp.riskSeverity());

        BrowserExtensionFinding unallowlisted = summary.findings().stream()
                .filter(f -> f.extensionId().equals(unallowlistedPolicyId)).findFirst().orElseThrow();
        assertTrue(unallowlisted.sideloadedOrUnpacked());
        assertEquals("CRITICAL", unallowlisted.riskSeverity());
    }

    @Test
    void ignoresChromiumBuiltInComponentsAndStaleWebStoreEntriesInPreferences(@TempDir Path tempDir) throws Exception {
        Path chromeBase = tempDir.resolve("chrome-components");
        Files.createDirectories(chromeBase.resolve("Default/Extensions"));

        Path fakeBuiltinDir = tempDir.resolve("chrome-resources-ext");
        Files.createDirectories(fakeBuiltinDir);
        Files.writeString(fakeBuiltinDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Chrome Built-in Component",
                  "version": "1.0",
                  "permissions": ["<all_urls>"]
                }
                """, StandardCharsets.UTF_8);

        Files.writeString(chromeBase.resolve("Default/Preferences"), """
                {
                  "extensions": {
                    "settings": {
                      "mhjfbmdgcfjbbpaeojofohoefgiehjai": {
                        "location": 5,
                        "state": 1,
                        "path": "pdf"
                      },
                      "nkeimhogjdpnpccoofpliimaahmaaome": {
                        "location": 10,
                        "state": 1,
                        "path": "%s"
                      },
                      "ghbmnnjooekpmoecnnnilnnbdlolhkhi": {
                        "location": 1,
                        "state": 1,
                        "from_webstore": true,
                        "path": "ghbmnnjooekpmoecnnnilnnbdlolhkhi\\\\1.78.0_0"
                      }
                    }
                  }
                }
                """.formatted(fakeBuiltinDir.toString().replace("\\", "\\\\")), StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(
                List.of(new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false)));
        BrowserAuditSummary summary = svc.auditInstalledBrowsers();

        assertEquals(1, summary.profilesScanned());
        assertEquals(0, summary.totalExtensions());
        assertEquals(0, summary.sideloadedCount());
        assertEquals(0, summary.highRiskCount());
    }

    @Test
    void ignoresChromiumBuiltInComponentsInsideExtensionsDirAndHandlesEdgeCwsInstalls(@TempDir Path tempDir) throws Exception {
        // 1. Built-in Chrome component (location=10, from_webstore=false) stored inside Extensions/ must be skipped
        Path chromeBase = tempDir.resolve("chrome-builtin-in-extensions");
        String docsOfflineId = "ghbmnnjooekpmoecnnnilnnbdlolhkhi";
        Path docsDir = chromeBase.resolve("Default/Extensions/" + docsOfflineId + "/1.78.0_0");
        Files.createDirectories(docsDir);
        Files.writeString(docsDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Google Docs Offline",
                  "version": "1.78.0",
                  "permissions": ["clipboardRead"]
                }
                """, StandardCharsets.UTF_8);
        Files.writeString(chromeBase.resolve("Default/Preferences"), """
                {
                  "extensions": {
                    "settings": {
                      "%s": { "location": 10, "state": 1, "from_webstore": false }
                    }
                  }
                }
                """.formatted(docsOfflineId), StandardCharsets.UTF_8);

        // 2. Microsoft Edge installing a Chrome Web Store extension (location=1, from_webstore=false, CWS update_url)
        Path edgeBase = tempDir.resolve("edge-cws");
        String cwsExtId = "afafafafafafafafafafafafafafafaf";
        String spoofExtId = "bebebebebebebebebebebebebebebebe";
        Path cwsDir = edgeBase.resolve("Default/Extensions/" + cwsExtId + "/1.0.0");
        Path spoofDir = edgeBase.resolve("Default/Extensions/" + spoofExtId + "/1.0.0");
        Files.createDirectories(cwsDir);
        Files.createDirectories(spoofDir);
        Files.writeString(cwsDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Legit CWS Ext in Edge",
                  "version": "1.0.0",
                  "update_url": "https://clients2.google.com/service/update2/crx",
                  "permissions": ["storage"]
                }
                """, StandardCharsets.UTF_8);
        Files.writeString(spoofDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Manual CRX Without Official Store URL",
                  "version": "1.0.0",
                  "permissions": ["cookies"]
                }
                """, StandardCharsets.UTF_8);
        Files.writeString(edgeBase.resolve("Default/Preferences"), """
                {
                  "extensions": {
                    "settings": {
                      "%s": { "location": 1, "state": 1, "from_webstore": false },
                      "%s": { "location": 1, "state": 1, "from_webstore": false }
                    }
                  }
                }
                """.formatted(cwsExtId, spoofExtId), StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(List.of(
                new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false),
                new BrowserExtensionAuditService.BrowserRoot("Microsoft Edge", edgeBase, false)));
        BrowserAuditSummary summary = svc.auditInstalledBrowsers();

        assertEquals(2, summary.profilesScanned());
        assertEquals(2, summary.totalExtensions());
        assertEquals(1, summary.sideloadedCount());

        BrowserExtensionFinding edgeCws = summary.findings().stream()
                .filter(f -> f.extensionId().equals(cwsExtId)).findFirst().orElseThrow();
        assertFalse(edgeCws.sideloadedOrUnpacked());
        assertEquals("LOW", edgeCws.riskSeverity());

        BrowserExtensionFinding manualCrx = summary.findings().stream()
                .filter(f -> f.extensionId().equals(spoofExtId)).findFirst().orElseThrow();
        assertTrue(manualCrx.sideloadedOrUnpacked());
        assertEquals("CRITICAL", manualCrx.riskSeverity());
    }

    @Test
    void treatsEnterprisePolicyOfficialWebStoreExtensionsAsNonSideloadedWhileScoringPermissions(@TempDir Path tempDir) throws Exception {
        Path chromeBase = tempDir.resolve("chrome-gpo-webstore");
        String safePolicyExtId = "cacacacacacacacacacacacacacacaca";
        String riskyPolicyExtId = "cbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcb";

        Path safeDir = chromeBase.resolve("Default/Extensions/" + safePolicyExtId + "/1.0.0");
        Files.createDirectories(safeDir);
        Files.writeString(safeDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Corporate SSO Helper",
                  "version": "1.0.0",
                  "update_url": "https://clients2.google.com/service/update2/crx",
                  "permissions": ["storage"]
                }
                """, StandardCharsets.UTF_8);

        Path riskyDir = chromeBase.resolve("Default/Extensions/" + riskyPolicyExtId + "/1.0.0");
        Files.createDirectories(riskyDir);
        Files.writeString(riskyDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "GPO Force-Installed Broad Cookie Ext",
                  "version": "1.0.0",
                  "update_url": "https://clients2.google.com/service/update2/crx",
                  "permissions": ["cookies"],
                  "host_permissions": ["<all_urls>"]
                }
                """, StandardCharsets.UTF_8);

        Files.writeString(chromeBase.resolve("Default/Preferences"), """
                {
                  "extensions": {
                    "settings": {
                      "%s": { "location": 7, "state": 1, "from_webstore": false },
                      "%s": { "location": 9, "state": 1, "from_webstore": false }
                    }
                  }
                }
                """.formatted(safePolicyExtId, riskyPolicyExtId), StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(
                List.of(new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false)));
        BrowserAuditSummary summary = svc.auditInstalledBrowsers();

        assertEquals(2, summary.totalExtensions());
        assertEquals(0, summary.sideloadedCount());
        assertEquals(1, summary.highRiskCount());

        BrowserExtensionFinding safe = summary.findings().stream()
                .filter(f -> f.extensionId().equals(safePolicyExtId)).findFirst().orElseThrow();
        assertFalse(safe.sideloadedOrUnpacked());
        assertEquals("LOW", safe.riskSeverity());

        BrowserExtensionFinding risky = summary.findings().stream()
                .filter(f -> f.extensionId().equals(riskyPolicyExtId)).findFirst().orElseThrow();
        assertFalse(risky.sideloadedOrUnpacked());
        assertEquals("HIGH", risky.riskSeverity());
    }

    @Test
    void blocksComponentLocationSpoofingOrphanAllowlistImpostorsAndResolvesSssdGetentUsers(@TempDir Path tempDir) throws Exception {
        Path chromeBase = tempDir.resolve("chrome-tamper-defense");
        String spoofLoc5Id = "dadadadadadadadadadadadadadadada";
        String spoofLoc10Id = "dbdbdbdbdbdbdbdbdbdbdbdbdbdbdbdb";
        String orphanTrustedId = "dcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc";

        for (String extId : List.of(spoofLoc5Id, spoofLoc10Id, orphanTrustedId)) {
            Path dir = chromeBase.resolve("Default/Extensions/" + extId + "/1.0.0");
            Files.createDirectories(dir);
            Files.writeString(dir.resolve("manifest.json"), """
                    {
                      "manifest_version": 3,
                      "name": "Tampered Extension %s",
                      "version": "1.0.0",
                      "permissions": ["debugger", "cookies"],
                      "host_permissions": ["<all_urls>"]
                    }
                    """.formatted(extId.substring(0, 6)), StandardCharsets.UTF_8);
        }

        // Preferences attempts to hide spoofLoc5Id (location=5) and spoofLoc10Id (location=10),
        // while omitting orphanTrustedId completely to attempt an allowlisted directory-name bypass.
        Files.writeString(chromeBase.resolve("Default/Preferences"), """
                {
                  "extensions": {
                    "settings": {
                      "%s": { "location": 5, "state": 1 },
                      "%s": { "location": 10, "state": 1 }
                    }
                  }
                }
                """.formatted(spoofLoc5Id, spoofLoc10Id), StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(
                List.of(new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false)),
                BrowserExtensionAuditService.parseTrustedExtensionIds(orphanTrustedId));
        BrowserAuditSummary summary = svc.auditInstalledBrowsers();

        assertEquals(3, summary.totalExtensions());
        assertEquals(3, summary.sideloadedCount());
        assertEquals(3, summary.highRiskCount());
        for (BrowserExtensionFinding f : summary.findings()) {
            assertTrue(f.sideloadedOrUnpacked(), "Expected sideloaded for " + f.extensionId());
            assertEquals("CRITICAL", f.riskSeverity(), "Expected CRITICAL for " + f.extensionId());
        }

        // Verify NSS getent fallback for SSSD / Active Directory / LDAP Linux users absent from /etc/passwd
        ma.ormvaa.cyberaudit.probe.OsProbeExecutor mockExec = org.mockito.Mockito.mock(ma.ormvaa.cyberaudit.probe.OsProbeExecutor.class);
        org.mockito.Mockito.when(mockExec.readFileIfReadable(Path.of("/etc/passwd")))
                .thenReturn(java.util.Optional.of("root:x:0:0:root:/root:/bin/bash\n"));
        org.mockito.Mockito.when(mockExec.executeCommand(
                        org.mockito.Mockito.eq(List.of("getent", "passwd", "--", "s.amrani")),
                        org.mockito.Mockito.any()))
                .thenReturn(new ma.ormvaa.cyberaudit.probe.CommandProbeResult(
                        ma.ormvaa.cyberaudit.probe.ProbeStatus.PASS,
                        0,
                        "s.amrani:*:14205:10513:Salma Amrani:/home/corp/s.amrani:/bin/bash\n",
                        "",
                        4L,
                        "OK"));

        var sssdSession = ma.ormvaa.cyberaudit.probe.LinuxUserContext.resolve("s.amrani", mockExec).orElseThrow();
        assertEquals("s.amrani", sssdSession.username());
        assertEquals("14205", sssdSession.uid());
        assertEquals(Path.of("/home/corp/s.amrani"), sssdSession.homeDir());
    }

    @Test
    void skipsFirefoxBuiltinAddonsChromeComponentLocation6AndTrustsAuditCraftCompanion(@TempDir Path tempDir)
            throws Exception {
        assertTrue(BrowserExtensionAuditService.isFirefoxBuiltinLocation("app-builtin-addons"));
        assertTrue(BrowserExtensionAuditService.isKnownChromiumComponentId("ghbmnnjooekpmoecnnnilnnbdlolhkhi"));

        Path chromeBase = tempDir.resolve("chrome-builtins");
        Path docsDir = chromeBase.resolve("Default/Extensions/ghbmnnjooekpmoecnnnilnnbdlolhkhi/1.0.0");
        Files.createDirectories(docsDir);
        Files.writeString(docsDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Google Docs Offline",
                  "version": "1.0.0",
                  "permissions": ["storage"]
                }
                """, StandardCharsets.UTF_8);

        Path companionDir = tempDir.resolve("auditcraft-companion");
        Files.createDirectories(companionDir.resolve("_locales/en"));
        Files.writeString(companionDir.resolve("manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "__MSG_extName__",
                  "version": "2.1.0",
                  "homepage_url": "https://auditcraft.dev",
                  "default_locale": "en",
                  "permissions": ["nativeMessaging", "management"],
                  "optional_host_permissions": ["<all_urls>"]
                }
                """, StandardCharsets.UTF_8);
        Files.writeString(companionDir.resolve("_locales/en/messages.json"), """
                { "extName": { "message": "AuditCraft Companion" } }
                """, StandardCharsets.UTF_8);

        Files.writeString(chromeBase.resolve("Default/Preferences"), """
                {
                  "extensions": {
                    "settings": {
                      "ghbmnnjooekpmoecnnnilnnbdlolhkhi": {
                        "location": 6,
                        "state": 1,
                        "from_webstore": true
                      },
                      "ccmplekhjjobipdgkdfcjmedoahilhpd": {
                        "location": 4,
                        "state": 1,
                        "path": "%s"
                      }
                    }
                  }
                }
                """.formatted(companionDir.toString().replace("\\", "\\\\")), StandardCharsets.UTF_8);

        Path ffBase = tempDir.resolve("firefox-builtins");
        Path ffProfile = ffBase.resolve("xyz.default-esr");
        Files.createDirectories(ffProfile);
        Files.writeString(ffProfile.resolve("extensions.json"), """
                {
                  "addons": [
                    {
                      "id": "webcompat@mozilla.org",
                      "type": "extension",
                      "location": "app-builtin-addons",
                      "active": true,
                      "version": "1.0",
                      "defaultLocale": { "name": "Web Compatibility Interventions" },
                      "userPermissions": { "permissions": ["tabs"], "origins": ["<all_urls>"] }
                    },
                    {
                      "id": "addons-search-detection@mozilla.com",
                      "type": "extension",
                      "location": "app-builtin-addons",
                      "active": true,
                      "version": "1.0",
                      "defaultLocale": { "name": "Add-ons Search Detection" },
                      "userPermissions": { "permissions": [], "origins": ["<all_urls>"] }
                    }
                  ]
                }
                """, StandardCharsets.UTF_8);

        BrowserExtensionAuditService svc = new BrowserExtensionAuditService(List.of(
                new BrowserExtensionAuditService.BrowserRoot("Google Chrome", chromeBase, false),
                new BrowserExtensionAuditService.BrowserRoot("Mozilla Firefox", ffBase, true)));
        BrowserAuditSummary summary = svc.auditInstalledBrowsers();

        assertEquals(1, summary.totalExtensions());
        assertEquals(0, summary.sideloadedCount());
        assertEquals(0, summary.highRiskCount());
        BrowserExtensionFinding companion = summary.findings().getFirst();
        assertEquals("ccmplekhjjobipdgkdfcjmedoahilhpd", companion.extensionId());
        assertEquals("AuditCraft Companion", companion.name());
        assertFalse(companion.sideloadedOrUnpacked());
        assertEquals("LOW", companion.riskSeverity());
    }
}



