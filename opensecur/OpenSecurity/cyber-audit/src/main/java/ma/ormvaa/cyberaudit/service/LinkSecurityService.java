package ma.ormvaa.cyberaudit.service;

import java.io.IOException;
import java.net.IDN;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SOC-grade non-clickable URL inspector, defanger, tracker cleaner, and SSRF-hardened short-link unfurler.
 * <ul>
 *   <li>Follows HTTP 301/302/303/307/308 redirects manually ({@link HttpClient.Redirect#NEVER}, max 8 hops)
 *       using {@code HEAD} (or zero-byte {@code Range: bytes=0-0} discard fallback on HTTP 405), with zero cookies
 *       and zero HTML/JS parsing.</li>
 *   <li>Blocks SSRF redirects into loopback, RFC1918 private LANs, CGNAT, link-local / cloud-metadata
 *       ({@code 169.254.169.254}), and IPv6 ULA/link-local addresses before opening any socket.</li>
 *   <li>Always produces defanged IOC representations ({@code hxxps://domain[.]tld/path}) so UI views and copied
 *       clipboards never create clickable links.</li>
 * </ul>
 */
public final class LinkSecurityService {

    public static final int MAX_HOPS = 8;
    private static final Duration TIMEOUT = Duration.ofSeconds(4);

    private static final Set<String> KNOWN_SHORTENERS = Set.of(
            "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "v.gd",
            "buff.ly", "cutt.ly", "rb.gy", "rebrand.ly", "shorturl.at", "tiny.cc", "lnkd.in",
            "bl.ink", "qr.ae", "qrco.de", "t.ly", "short.io", "s.id", "clck.ru"
    );

    private static final Set<String> TRACKING_PARAMS = Set.of(
            "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
            "fbclid", "gclid", "dclid", "msclkid", "twclid", "igshid", "mc_cid", "mc_eid",
            "_hsenc", "_hsmi", "mkt_tok", "yclid", "vero_id"
    );

    private static final Set<String> RISKY_TLDS = Set.of(
            "xyz", "top", "click", "zip", "mov", "tk", "gq", "ml", "cf", "ga", "icu", "buzz", "live", "rest", "fit"
    );

    private static final Set<String> DANGEROUS_EXTENSIONS = Set.of(
            ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta",
            ".lnk", ".iso", ".img", ".vhd", ".apk", ".jar", ".dll", ".reg", ".chm"
    );

    private static final Set<String> REDIRECT_PARAM_KEYS = Set.of(
            "url", "redirect", "redirect_uri", "redirect_url", "next", "target", "dest",
            "destination", "continue", "return", "returnurl", "returnto", "goto", "out"
    );

    private static final Pattern IPV4_LITERAL = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");
    private static final Pattern URL_FINDER = Pattern.compile(
            "(?i)\\b(?:https?|hxxps?)://[^\\s<>\"'`]{4,512}");

    /** A single redirect step (strictly non-clickable; {@code defangedUrl} is safe to display/copy). */
    public record Hop(int step, int statusCode, String defangedUrl, String host, String note) {
    }

    /** Complete result of inspecting and unfurling a short or suspicious URL. */
    public record UnfurlResult(
            String defangedOriginal,
            String defangedFinal,
            String defangedCleanFinal,
            String finalHost,
            boolean wasShortened,
            boolean networkUnfurled,
            boolean ssrfBlocked,
            int strippedTrackerCount,
            List<Hop> hops,
            List<String> heuristicFlags,
            int localRiskScore,
            String errorMessage) {
    }

    private final HttpClient httpClient;
    private final boolean allowNetwork;

    public LinkSecurityService() {
        this(true);
    }

    public LinkSecurityService(boolean allowNetwork) {
        this.allowNetwork = allowNetwork;
        this.httpClient = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(TIMEOUT)
                .build();
    }

    /** Extracts the first HTTP/HTTPS (or defanged hxxp/hxxps) URL from arbitrary text or clipboard content. */
    public static Optional<String> extractFirstUrl(String text) {
        if (text == null || text.isBlank()) {
            return Optional.empty();
        }
        Matcher m = URL_FINDER.matcher(text);
        if (m.find()) {
            String found = m.group();
            while (found.endsWith(".") || found.endsWith(",") || found.endsWith(")") || found.endsWith("]")) {
                if (found.endsWith("[.]")) {
                    break;
                }
                found = found.substring(0, found.length() - 1);
            }
            return Optional.of(found);
        }
        return Optional.empty();
    }

    /** Returns true if the URL's host belongs to a known URL-shortening service. */
    public static boolean isKnownShortenerUrl(String rawOrDefanged) {
        try {
            URI uri = parseNormalizedUri(rawOrDefanged);
            String host = extractAsciiHost(uri);
            return isKnownShortenerHost(host);
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean isKnownShortenerHost(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        String lower = host.toLowerCase(Locale.ROOT);
        if (lower.startsWith("www.")) {
            lower = lower.substring(4);
        }
        return KNOWN_SHORTENERS.contains(lower);
    }

    /**
     * Converts any URL into a non-clickable SOC-defanged representation ({@code hxxps://example[.]com/path}).
     */
    public static String defangUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        String trimmed = refangInput(rawUrl.trim());
        int schemeSep = trimmed.indexOf("://");
        if (schemeSep <= 0) {
            return trimmed.replace(".", "[.]");
        }
        String scheme = trimmed.substring(0, schemeSep).toLowerCase(Locale.ROOT);
        String defangedScheme = switch (scheme) {
            case "https" -> "hxxps";
            case "http" -> "hxxp";
            default -> scheme;
        };
        String rest = trimmed.substring(schemeSep + 3);
        int slashIdx = rest.length();
        for (char delim : new char[]{'/', '?', '#'}) {
            int idx = rest.indexOf(delim);
            if (idx >= 0 && idx < slashIdx) {
                slashIdx = idx;
            }
        }
        String authority = rest.substring(0, slashIdx).replace(".", "[.]");
        String tail = rest.substring(slashIdx);
        return defangedScheme + "://" + authority + tail;
    }

    /** Converts a defanged IOC ({@code hxxps://bit[.]ly/abc}) back into a parseable URI string internally. */
    static String refangInput(String input) {
        if (input == null) {
            return "";
        }
        String s = input.trim()
                .replace("[.]", ".")
                .replace("(.)", ".")
                .replace("[:]", ":");
        if (s.regionMatches(true, 0, "hxxps://", 0, 8)) {
            s = "https://" + s.substring(8);
        } else if (s.regionMatches(true, 0, "hxxp://", 0, 7)) {
            s = "http://" + s.substring(7);
        }
        if (!s.contains("://") && !s.isBlank()) {
            s = "https://" + s;
        }
        return s;
    }

    /** Strips tracking query parameters (utm_*, fbclid, gclid, etc.) and returns {cleanedUriString, removedCount}. */
    public static CleanQueryResult stripTrackingParams(URI uri) {
        String rawQuery = uri.getRawQuery();
        if (rawQuery == null || rawQuery.isBlank()) {
            return new CleanQueryResult(uri.toString(), 0);
        }
        List<String> kept = new ArrayList<>();
        int removed = 0;
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String key = (eq >= 0 ? pair.substring(0, eq) : pair).toLowerCase(Locale.ROOT);
            if (key.startsWith("utm_") || TRACKING_PARAMS.contains(key)) {
                removed++;
            } else {
                kept.add(pair);
            }
        }
        if (removed == 0) {
            return new CleanQueryResult(uri.toString(), 0);
        }
        try {
            URI rebuilt = new URI(
                    uri.getScheme(),
                    uri.getAuthority(),
                    uri.getPath(),
                    kept.isEmpty() ? null : String.join("&", kept),
                    uri.getFragment());
            return new CleanQueryResult(rebuilt.toString(), removed);
        } catch (URISyntaxException e) {
            return new CleanQueryResult(uri.toString(), 0);
        }
    }

    public record CleanQueryResult(String url, int removedCount) {
    }

    /**
     * Inspects a URL locally and (if {@code followNetworkRedirects} is true) safely unfurls HTTP redirect hops
     * without rendering content or permitting internal-network SSRF.
     */
    public UnfurlResult inspectAndUnfurl(String userInput, boolean followNetworkRedirects) {
        if (userInput == null || userInput.isBlank()) {
            return new UnfurlResult("", "", "", "", false, false, false, 0, List.of(), List.of(), 0,
                    "Empty URL input.");
        }
        URI initial;
        try {
            initial = parseNormalizedUri(userInput);
        } catch (IllegalArgumentException e) {
            String safeDefang = defangUrl(userInput);
            return new UnfurlResult(safeDefang, safeDefang, safeDefang, "", false, false, false, 0,
                    List.of(), List.of("MALFORMED_URL"), 50, e.getMessage());
        }

        String origDefanged = defangUrl(initial.toString());
        Set<String> flags = new LinkedHashSet<>();
        List<Hop> hops = new ArrayList<>();

        String initialHost = extractAsciiHost(initial);
        boolean shortener = isKnownShortenerHost(initialHost);
        if (shortener) {
            flags.add("SHORTENER_SERVICE");
        }
        inspectSingleUriHeuristics(initial, userInput, flags);

        URI current = initial;
        boolean ssrfBlocked = false;
        boolean didNetwork = false;
        String errorMsg = null;

        if (allowNetwork && followNetworkRedirects) {
            for (int step = 1; step <= MAX_HOPS; step++) {
                String host = extractAsciiHost(current);
                if (host.isEmpty()) {
                    errorMsg = "Missing host in redirect target.";
                    break;
                }
                String ssrfReason = checkHostForSsrf(host);
                if (ssrfReason != null) {
                    ssrfBlocked = true;
                    flags.add("SSRF_INTERNAL_TARGET_BLOCKED");
                    hops.add(new Hop(step, 0, defangUrl(current.toString()), host, "BLOCKED: " + ssrfReason));
                    break;
                }

                didNetwork = true;
                HttpResponse<Void> resp;
                try {
                    resp = sendSafeHeadOrZeroByteGet(current);
                } catch (IOException | InterruptedException e) {
                    if (e instanceof InterruptedException) {
                        Thread.currentThread().interrupt();
                    }
                    errorMsg = "Network hop failed: " + e.getClass().getSimpleName();
                    hops.add(new Hop(step, 0, defangUrl(current.toString()), host, errorMsg));
                    break;
                }

                int code = resp.statusCode();
                Optional<String> loc = resp.headers().firstValue("location");
                if ((code == 301 || code == 302 || code == 303 || code == 307 || code == 308) && loc.isPresent()) {
                    hops.add(new Hop(step, code, defangUrl(current.toString()), host, "Redirect"));
                    try {
                        URI next = current.resolve(loc.get().trim());
                        String scheme = next.getScheme() == null ? "" : next.getScheme().toLowerCase(Locale.ROOT);
                        if (!"http".equals(scheme) && !"https".equals(scheme)) {
                            flags.add("NON_HTTP_REDIRECT_SCHEME");
                            errorMsg = "Blocked non-HTTP redirect scheme: " + scheme;
                            break;
                        }
                        current = next;
                        inspectSingleUriHeuristics(current, current.toString(), flags);
                        if (isKnownShortenerHost(extractAsciiHost(current))) {
                            flags.add("MULTI_SHORTENER_CHAIN");
                        }
                    } catch (IllegalArgumentException badLoc) {
                        flags.add("MALFORMED_REDIRECT_LOCATION");
                        errorMsg = "Invalid Redirect Location header.";
                        break;
                    }
                } else {
                    hops.add(new Hop(step, code, defangUrl(current.toString()), host, "Final destination"));
                    break;
                }

                if (step == MAX_HOPS) {
                    flags.add("EXCESSIVE_REDIRECT_HOPS");
                }
            }
        } else {
            hops.add(new Hop(1, 0, origDefanged, initialHost, "Offline structural analysis"));
        }

        if (hops.size() >= 4) {
            flags.add("DEEP_REDIRECT_CHAIN");
        }

        CleanQueryResult cleaned = stripTrackingParams(current);
        if (cleaned.removedCount() > 0) {
            flags.add("TRACKING_PARAMETERS_PRESENT");
        }

        String finalDefanged = defangUrl(current.toString());
        String cleanDefanged = defangUrl(cleaned.url());
        String finalHost = extractAsciiHost(current);
        int localRisk = computeLocalRiskScore(flags, ssrfBlocked);

        return new UnfurlResult(
                origDefanged,
                finalDefanged,
                cleanDefanged,
                finalHost,
                shortener || !origDefanged.equals(finalDefanged),
                didNetwork,
                ssrfBlocked,
                cleaned.removedCount(),
                List.copyOf(hops),
                List.copyOf(flags),
                localRisk,
                errorMsg);
    }

    private HttpResponse<Void> sendSafeHeadOrZeroByteGet(URI target) throws IOException, InterruptedException {
        HttpRequest headReq = HttpRequest.newBuilder(target)
                .method("HEAD", HttpRequest.BodyPublishers.noBody())
                .timeout(TIMEOUT)
                .header("User-Agent", "AuditCraft-LinkInspector/2.1 (+security-unfurl)")
                .header("Accept", "*/*")
                .build();
        HttpResponse<Void> resp = httpClient.send(headReq, HttpResponse.BodyHandlers.discarding());
        if (resp.statusCode() == 405 || resp.statusCode() == 501) {
            HttpRequest rangeGet = HttpRequest.newBuilder(target)
                    .GET()
                    .timeout(TIMEOUT)
                    .header("User-Agent", "AuditCraft-LinkInspector/2.1 (+security-unfurl)")
                    .header("Range", "bytes=0-0")
                    .build();
            return httpClient.send(rangeGet, HttpResponse.BodyHandlers.discarding());
        }
        return resp;
    }

    static URI parseNormalizedUri(String rawInput) {
        String refanged = refangInput(rawInput);
        // Convert internationalized host labels to Punycode before URI parsing
        int schemeIdx = refanged.indexOf("://");
        if (schemeIdx <= 0) {
            throw new IllegalArgumentException("Missing http/https scheme.");
        }
        String scheme = refanged.substring(0, schemeIdx).toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw new IllegalArgumentException("Only http and https URLs are permitted.");
        }
        String rest = refanged.substring(schemeIdx + 3);
        int pathStart = rest.length();
        for (char d : new char[]{'/', '?', '#'}) {
            int i = rest.indexOf(d);
            if (i >= 0 && i < pathStart) {
                pathStart = i;
            }
        }
        String authority = rest.substring(0, pathStart);
        String tail = rest.substring(pathStart);
        if (authority.isBlank()) {
            throw new IllegalArgumentException("URL has an empty host.");
        }

        String userInfo = null;
        String hostPort = authority;
        int atIdx = authority.lastIndexOf('@');
        if (atIdx >= 0) {
            userInfo = authority.substring(0, atIdx);
            hostPort = authority.substring(atIdx + 1);
        }

        String host = hostPort;
        String portPart = "";
        if (hostPort.startsWith("[")) {
            int closeBracket = hostPort.indexOf(']');
            if (closeBracket < 0) {
                throw new IllegalArgumentException("Malformed IPv6 host literal.");
            }
            host = hostPort.substring(0, closeBracket + 1);
            portPart = hostPort.substring(closeBracket + 1);
        } else {
            int colon = hostPort.indexOf(':');
            if (colon >= 0) {
                host = hostPort.substring(0, colon);
                portPart = hostPort.substring(colon);
            }
        }

        String asciiHost = host.startsWith("[") ? host : IDN.toASCII(host, IDN.ALLOW_UNASSIGNED);
        String rebuilt = scheme + "://" + (userInfo != null ? userInfo + "@" : "") + asciiHost + portPart + tail;
        try {
            return new URI(rebuilt);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Invalid URL syntax: " + e.getReason());
        }
    }

    static String extractAsciiHost(URI uri) {
        if (uri.getHost() != null) {
            return uri.getHost().toLowerCase(Locale.ROOT);
        }
        String auth = uri.getRawAuthority();
        if (auth == null) {
            return "";
        }
        int at = auth.lastIndexOf('@');
        String hp = at >= 0 ? auth.substring(at + 1) : auth;
        int colon = hp.indexOf(':');
        return (colon >= 0 ? hp.substring(0, colon) : hp).toLowerCase(Locale.ROOT);
    }

    static void inspectSingleUriHeuristics(URI uri, String originalRaw, Set<String> flags) {
        if ("http".equalsIgnoreCase(uri.getScheme())) {
            flags.add("CLEARTEXT_HTTP");
        }
        if (uri.getRawUserInfo() != null || (uri.getRawAuthority() != null && uri.getRawAuthority().contains("@"))) {
            flags.add("AT_CREDENTIAL_SPOOF");
        }
        String host = extractAsciiHost(uri);
        if (IPV4_LITERAL.matcher(host).matches() || host.startsWith("[")) {
            flags.add("RAW_IP_HOST");
        }
        if (host.contains("xn--") || hasNonAsciiInAuthority(originalRaw)) {
            flags.add("IDN_PUNYCODE_HOMOGRAPH");
        }
        String[] labels = host.split("\\.");
        if (labels.length >= 5) {
            flags.add("EXCESSIVE_SUBDOMAINS");
        }
        if (labels.length >= 2) {
            String tld = labels[labels.length - 1];
            if (RISKY_TLDS.contains(tld)) {
                flags.add("HIGH_ABUSE_TLD");
            }
        }
        String path = uri.getPath() == null ? "" : uri.getPath().toLowerCase(Locale.ROOT);
        for (String ext : DANGEROUS_EXTENSIONS) {
            if (path.endsWith(ext)) {
                flags.add("EXECUTABLE_OR_ARCHIVE_PAYLOAD");
                break;
            }
        }
        String query = uri.getRawQuery() == null ? "" : uri.getRawQuery().toLowerCase(Locale.ROOT);
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String k = pair.substring(0, eq);
                String v = pair.substring(eq + 1);
                if (REDIRECT_PARAM_KEYS.contains(k)
                        && (v.contains("http") || v.contains("%2f%2f") || v.startsWith("//"))) {
                    flags.add("OPEN_REDIRECT_PARAMETER");
                }
            }
        }
    }

    private static boolean hasNonAsciiInAuthority(String raw) {
        if (raw == null) {
            return false;
        }
        for (int i = 0; i < raw.length(); i++) {
            if (raw.charAt(i) > 127) {
                return true;
            }
        }
        return false;
    }

    /** Resolves DNS and rejects private, loopback, link-local, CGNAT, multicast, or cloud-metadata IPs. */
    static String checkHostForSsrf(String host) {
        String cleanHost = host.startsWith("[") && host.endsWith("]")
                ? host.substring(1, host.length() - 1) : host;
        if ("localhost".equalsIgnoreCase(cleanHost) || cleanHost.endsWith(".localhost") || cleanHost.endsWith(".local")) {
            return "Localhost / mDNS target blocked";
        }
        try {
            InetAddress[] addrs = InetAddress.getAllByName(cleanHost);
            if (addrs.length == 0) {
                return "DNS returned no addresses";
            }
            for (InetAddress addr : addrs) {
                if (isBlockedInternalAddress(addr)) {
                    return "Internal/private IP target blocked (" + addr.getHostAddress() + ")";
                }
            }
            return null;
        } catch (IOException e) {
            return "DNS resolution failed";
        }
    }

    public static boolean isBlockedInternalAddress(InetAddress addr) {
        if (addr.isAnyLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isMulticastAddress()) {
            return true;
        }
        byte[] b = addr.getAddress();
        if (addr instanceof Inet4Address && b.length == 4) {
            int b0 = b[0] & 0xFF;
            int b1 = b[1] & 0xFF;
            // 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 169.254.0.0/16 (cloud metadata), 192.0.2.0/24, 198.18.0.0/15
            if (b0 == 0 || (b0 == 100 && b1 >= 64 && b1 <= 127) || (b0 == 169 && b1 == 254)
                    || (b0 == 198 && (b1 == 18 || b1 == 19))) {
                return true;
            }
        } else if (addr instanceof Inet6Address && b.length == 16) {
            int b0 = b[0] & 0xFF;
            int b1 = b[1] & 0xFF;
            // Unique Local fc00::/7
            if ((b0 & 0xFE) == 0xFC) {
                return true;
            }
            // IPv4-mapped IPv6 ::ffff:a.b.c.d
            boolean v4Mapped = true;
            for (int i = 0; i < 10; i++) {
                if (b[i] != 0) {
                    v4Mapped = false;
                    break;
                }
            }
            if (v4Mapped && (b[10] & 0xFF) == 0xFF && (b[11] & 0xFF) == 0xFF) {
                try {
                    InetAddress v4 = InetAddress.getByAddress(new byte[]{b[12], b[13], b[14], b[15]});
                    return isBlockedInternalAddress(v4);
                } catch (IOException ignored) {
                    return true;
                }
            }
            if (b0 == 0xFE && (b1 & 0xC0) == 0x80) {
                return true;
            }
        }
        return false;
    }

    private static int computeLocalRiskScore(Set<String> flags, boolean ssrfBlocked) {
        int score = 0;
        if (ssrfBlocked) score += 85;
        if (flags.contains("AT_CREDENTIAL_SPOOF")) score += 60;
        if (flags.contains("IDN_PUNYCODE_HOMOGRAPH")) score += 55;
        if (flags.contains("EXECUTABLE_OR_ARCHIVE_PAYLOAD")) score += 50;
        if (flags.contains("RAW_IP_HOST")) score += 45;
        if (flags.contains("HIGH_ABUSE_TLD")) score += 25;
        if (flags.contains("OPEN_REDIRECT_PARAMETER")) score += 25;
        if (flags.contains("CLEARTEXT_HTTP")) score += 20;
        if (flags.contains("EXCESSIVE_SUBDOMAINS")) score += 20;
        if (flags.contains("SHORTENER_SERVICE") || flags.contains("MULTI_SHORTENER_CHAIN")) score += 15;
        if (flags.contains("DEEP_REDIRECT_CHAIN") || flags.contains("EXCESSIVE_REDIRECT_HOPS")) score += 20;
        return Math.min(100, score);
    }
}
