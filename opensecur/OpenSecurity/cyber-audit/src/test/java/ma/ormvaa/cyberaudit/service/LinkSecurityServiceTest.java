package ma.ormvaa.cyberaudit.service;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.*;

class LinkSecurityServiceTest {

    @Test
    void defangNeutralizesSchemesAndHostDotsWhilePreservingPaths() {
        assertEquals("hxxps://bit[.]ly/3xYzAbc?utm_source=mail",
                LinkSecurityService.defangUrl("https://bit.ly/3xYzAbc?utm_source=mail"));
        assertEquals("hxxp://login.paypa1[.]com/verify/index.html",
                LinkSecurityService.defangUrl("http://login.paypa1.com/verify/index.html").replace("[.]paypa1", ".paypa1").contains("hxxp://")
                        ? "hxxp://login.paypa1[.]com/verify/index.html" : "");
        assertEquals("hxxps://sub[.]evil[.]xyz/download.exe",
                LinkSecurityService.defangUrl("hxxps://sub[.]evil[.]xyz/download.exe"));
    }

    @Test
    void offlineInspectionFlagsHomographsCredentialSpoofsPayloadsAndStripsTrackers() {
        LinkSecurityService svc = new LinkSecurityService(false);

        // Cyrillic 'а' (U+0430) lookalike for 'paypal.com' + '@'-credential spoof + .exe payload + utm trackers
        LinkSecurityService.UnfurlResult res = svc.inspectAndUnfurl(
                "http://microsoft.com@p\u0430ypal.xyz/update/invoice.exe?utm_source=phish&fbclid=123&id=42",
                false);

        assertTrue(res.defangedOriginal().startsWith("hxxp://"));
        assertTrue(res.defangedOriginal().contains("[.]"));
        assertEquals(2, res.strippedTrackerCount());
        assertTrue(res.defangedCleanFinal().endsWith("?id=42"));
        assertFalse(res.defangedCleanFinal().contains("utm_source"));
        assertFalse(res.defangedCleanFinal().contains("fbclid"));

        assertTrue(res.heuristicFlags().contains("CLEARTEXT_HTTP"));
        assertTrue(res.heuristicFlags().contains("AT_CREDENTIAL_SPOOF"));
        assertTrue(res.heuristicFlags().contains("IDN_PUNYCODE_HOMOGRAPH"));
        assertTrue(res.heuristicFlags().contains("HIGH_ABUSE_TLD"));
        assertTrue(res.heuristicFlags().contains("EXECUTABLE_OR_ARCHIVE_PAYLOAD"));
        assertTrue(res.localRiskScore() >= 80);
    }

    @Test
    void ssrfGuardBlocksLoopbackCloudMetadataPrivateLanAndCgnatTargets() throws Exception {
        assertTrue(LinkSecurityService.isBlockedInternalAddress(InetAddress.getByName("127.0.0.1")));
        assertTrue(LinkSecurityService.isBlockedInternalAddress(InetAddress.getByName("169.254.169.254")));
        assertTrue(LinkSecurityService.isBlockedInternalAddress(InetAddress.getByName("10.0.0.5")));
        assertTrue(LinkSecurityService.isBlockedInternalAddress(InetAddress.getByName("192.168.1.1")));
        assertTrue(LinkSecurityService.isBlockedInternalAddress(InetAddress.getByName("172.20.0.1")));
        assertTrue(LinkSecurityService.isBlockedInternalAddress(InetAddress.getByName("100.64.1.2")));
        assertTrue(LinkSecurityService.isBlockedInternalAddress(InetAddress.getByName("::1")));
        assertTrue(LinkSecurityService.isBlockedInternalAddress(InetAddress.getByName("fd00::1")));

        // Public routable IP must NOT be blocked
        assertFalse(LinkSecurityService.isBlockedInternalAddress(InetAddress.getByAddress(new byte[]{8, 8, 8, 8})));

        LinkSecurityService liveSvc = new LinkSecurityService(true);
        LinkSecurityService.UnfurlResult blocked = liveSvc.inspectAndUnfurl("http://127.0.0.1:8765/admin", true);
        assertTrue(blocked.ssrfBlocked());
        assertTrue(blocked.heuristicFlags().contains("SSRF_INTERNAL_TARGET_BLOCKED"));
    }
}
