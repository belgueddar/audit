package ma.ormvaa.cyberaudit.service;

import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import java.awt.AWTException;
import java.awt.Graphics2D;
import java.awt.GraphicsEnvironment;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.Robot;
import java.awt.Toolkit;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Fast (<1 ms) local cybersecurity heuristics pairing with Gemini Decision 2:
 * <ul>
 *   <li>Secret regex + Luhn-validated payment-card detection for clipboard/text (never echoing raw secrets).</li>
 *   <li>File magic-byte vs extension spoof &amp; RLO/double-extension inspection + SHA-256 hashing.</li>
 *   <li>Cross-platform {@link ProcessHandle} detection for active screen-sharing tools &amp; excluded password vaults.</li>
 *   <li>In-memory downscaled 1280x720 JPEG screen capture with 64-bit difference hash (dHash) frame diffing.</li>
 * </ul>
 */
public final class ThreatHeuristicsService {

    private static final Pattern AWS_KEY = Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b");
    private static final Pattern GOOGLE_API_KEY = Pattern.compile("\\bAIza[0-9A-Za-z_-]{32,}\\b");
    private static final Pattern OPENAI_OR_STRIPE_KEY = Pattern.compile("\\bsk_(?:live|test)_[0-9A-Za-z]{16,}\\b|\\bsk-(?:proj-)?[0-9A-Za-z_-]{20,}\\b");
    private static final Pattern GITHUB_TOKEN = Pattern.compile("\\bgh[pousr]_[0-9A-Za-z]{24,}\\b");
    private static final Pattern SLACK_TOKEN = Pattern.compile("\\bxox[baprs]-[0-9A-Za-z-]{16,}\\b");
    private static final Pattern PEM_PRIVATE_KEY = Pattern.compile("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----");
    private static final Pattern ENV_ASSIGNMENT = Pattern.compile(
            "(?im)^\\s*(?:export\\s+)?[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|ACCESS_TOKEN)[A-Z0-9_]*\\s*=\\s*['\"]?[^\\s'\"]{8,}");
    private static final Pattern CARD_CANDIDATE = Pattern.compile("(?<!\\d)(?:\\d[ -]?){12,18}\\d(?!\\d)");

    private static final Set<String> SCREEN_SHARE_PROCESSES = Set.of(
            "obs", "obs64", "zoom", "teams", "ms-teams", "discord", "webex",
            "skype", "kazam", "simplescreenrecorder", "peek"
    );

    private static final Set<String> DEFAULT_EXCLUDED_VAULTS = Set.of(
            "keepassxc", "keepass", "keepass2", "1password", "bitwarden", "kleopatra"
    );

    private static final Set<String> DANGEROUS_INNER_DOC_EXTS = Set.of(
            "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "jpg", "jpeg", "png", "mp3", "wav"
    );

    private static final Set<String> EXECUTABLE_FINAL_EXTS = Set.of(
            "exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "hta", "lnk", "msi", "com", "pif", "jar"
    );

    public record TextThreatScan(boolean hasSecretsOrCards, boolean hasShortLink, List<String> findings) {
    }

    public record FileInspection(
            String fileName,
            long sizeBytes,
            String sha256,
            String claimedExtension,
            String detectedFormat,
            String supportedAiMimeType,
            boolean spoofDetected,
            List<String> warnings) {
    }

    public record ProcessContext(
            boolean screenShareActive,
            List<String> activeScreenShareApps,
            boolean excludedVaultRunning,
            List<String> activeVaultApps) {
    }

    public record ScreenFrame(byte[] jpegBytes, long dHash64, String sha256) {
    }

    private ThreatHeuristicsService() {
    }

    // ---------------------------------------------------------------- clipboard / text

    /** Inspects text/clipboard locally without storing or echoing raw sensitive tokens. */
    public static TextThreatScan scanText(String text) {
        if (text == null || text.isBlank()) {
            return new TextThreatScan(false, false, List.of());
        }
        String bounded = text.length() > 65_536 ? text.substring(0, 65_536) : text;
        Set<String> findings = new LinkedHashSet<>();

        if (AWS_KEY.matcher(bounded).find()) findings.add("AWS_ACCESS_KEY_ID");
        if (GOOGLE_API_KEY.matcher(bounded).find()) findings.add("GOOGLE_API_KEY");
        if (OPENAI_OR_STRIPE_KEY.matcher(bounded).find()) findings.add("SECRET_API_KEY (sk-...)");
        if (GITHUB_TOKEN.matcher(bounded).find()) findings.add("GITHUB_PERSONAL_TOKEN");
        if (SLACK_TOKEN.matcher(bounded).find()) findings.add("SLACK_API_TOKEN");
        if (PEM_PRIVATE_KEY.matcher(bounded).find()) findings.add("PEM_PRIVATE_KEY_BLOCK");
        if (ENV_ASSIGNMENT.matcher(bounded).find()) findings.add("ENV_CREDENTIAL_ASSIGNMENT");

        Matcher cm = CARD_CANDIDATE.matcher(bounded);
        while (cm.find()) {
            String digits = cm.group().replaceAll("[^0-9]", "");
            if (isValidLuhn(digits)) {
                findings.add("PAYMENT_CARD_LUHN_VALID (" + digits.length() + " digits)");
                break;
            }
        }

        boolean hasSecret = !findings.isEmpty();
        boolean shortLink = LinkSecurityService.extractFirstUrl(bounded)
                .map(LinkSecurityService::isKnownShortenerUrl)
                .orElse(false);
        if (shortLink) {
            findings.add("SHORTENED_URL_IN_CLIPBOARD");
        }
        return new TextThreatScan(hasSecret, shortLink, List.copyOf(findings));
    }

    /** Standard Luhn mod-10 checksum verification rejecting all-zero strings. */
    public static boolean isValidLuhn(String digits) {
        if (digits == null || digits.length() < 13 || digits.length() > 19) {
            return false;
        }
        int sum = 0;
        boolean allZero = true;
        boolean alternate = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            char ch = digits.charAt(i);
            if (ch < '0' || ch > '9') {
                return false;
            }
            int n = ch - '0';
            if (n != 0) {
                allZero = false;
            }
            if (alternate) {
                n *= 2;
                if (n > 9) {
                    n -= 9;
                }
            }
            sum += n;
            alternate = !alternate;
        }
        return !allZero && (sum % 10 == 0);
    }

    // ---------------------------------------------------------------- file magic / spoof

    public static FileInspection inspectFile(Path file) throws IOException {
        String name = file.getFileName() == null ? "unknown" : file.getFileName().toString();
        long size = Files.size(file);
        List<String> warnings = new ArrayList<>();
        boolean spoof = false;

        // 1. Unicode Right-to-Left Override (RLO U+202E) filename spoofing check
        if (name.indexOf('\u202E') >= 0 || name.indexOf('\u202D') >= 0) {
            spoof = true;
            warnings.add("UNICODE_RLO_FILENAME_SPOOF");
        }

        // 2. Extension & double-extension check (e.g. Invoice.pdf.exe)
        String cleanName = name.replace("\u202E", "").replace("\u202D", "");
        String[] parts = cleanName.toLowerCase(Locale.ROOT).split("\\.");
        String ext = parts.length >= 2 ? parts[parts.length - 1] : "";
        if (parts.length >= 3) {
            String prevExt = parts[parts.length - 2];
            if (DANGEROUS_INNER_DOC_EXTS.contains(prevExt) && EXECUTABLE_FINAL_EXTS.contains(ext)) {
                spoof = true;
                warnings.add("DECEPTIVE_DOUBLE_EXTENSION (." + prevExt + "." + ext + ")");
            }
        }

        // 3. Read magic header + streaming SHA-256 (capped at 32 MiB hashing for responsiveness)
        byte[] magic = new byte[16];
        int magicLen = 0;
        String sha256;
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[16_384];
            long totalRead = 0;
            int n;
            while ((n = in.read(buf)) > 0) {
                if (magicLen < magic.length) {
                    int copy = Math.min(magic.length - magicLen, n);
                    System.arraycopy(buf, 0, magic, magicLen, copy);
                    magicLen += copy;
                }
                md.update(buf, 0, n);
                totalRead += n;
                if (totalRead >= 32L * 1024 * 1024) {
                    break;
                }
            }
            sha256 = HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }

        String detected = detectMagicFormat(magic, magicLen);

        // 4. Compare magic bytes against claimed extension
        if (("WINDOWS_PE_EXECUTABLE".equals(detected) || "LINUX_ELF_BINARY".equals(detected))
                && !EXECUTABLE_FINAL_EXTS.contains(ext) && !"bin".equals(ext) && !"so".equals(ext) && !"dll".equals(ext) && !ext.isEmpty()) {
            spoof = true;
            warnings.add("CRITICAL_MAGIC_SPOOF: " + detected + " disguised as ." + ext);
        } else if ("pdf".equals(ext) && !"PDF_DOCUMENT".equals(detected)) {
            spoof = true;
            warnings.add("MAGIC_MISMATCH: .pdf header missing (found " + detected + ")");
        } else if (("png".equals(ext) && !"PNG_IMAGE".equals(detected))
                || (("jpg".equals(ext) || "jpeg".equals(ext)) && !"JPEG_IMAGE".equals(detected))) {
            spoof = true;
            warnings.add("MAGIC_MISMATCH: image extension ." + ext + " vs " + detected);
        } else if ("WINDOWS_PE_EXECUTABLE".equals(detected) || "LINUX_ELF_BINARY".equals(detected)) {
            warnings.add("NATIVE_EXECUTABLE_BINARY (" + detected + ")");
        }

        String aiMime = switch (detected) {
            case "PDF_DOCUMENT" -> "application/pdf";
            case "PNG_IMAGE" -> "image/png";
            case "JPEG_IMAGE" -> "image/jpeg";
            case "WEBP_IMAGE" -> "image/webp";
            case "WAV_AUDIO" -> "audio/wav";
            case "MP3_AUDIO" -> "audio/mp3";
            case "OGG_AUDIO" -> "audio/ogg";
            default -> switch (ext) {
                case "mp3" -> spoof ? null : "audio/mp3";
                case "wav" -> spoof ? null : "audio/wav";
                case "ogg" -> spoof ? null : "audio/ogg";
                default -> null;
            };
        };

        return new FileInspection(name, size, sha256, ext, detected, aiMime, spoof, List.copyOf(warnings));
    }

    static String detectMagicFormat(byte[] b, int len) {
        if (len >= 2 && (b[0] & 0xFF) == 0x4D && (b[1] & 0xFF) == 0x5A) {
            return "WINDOWS_PE_EXECUTABLE";
        }
        if (len >= 4 && (b[0] & 0xFF) == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') {
            return "LINUX_ELF_BINARY";
        }
        if (len >= 4 && b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F') {
            return "PDF_DOCUMENT";
        }
        if (len >= 4 && (b[0] & 0xFF) == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G') {
            return "PNG_IMAGE";
        }
        if (len >= 3 && (b[0] & 0xFF) == 0xFF && (b[1] & 0xFF) == 0xD8 && (b[2] & 0xFF) == 0xFF) {
            return "JPEG_IMAGE";
        }
        if (len >= 12 && b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F') {
            String sub = new String(b, 8, 4, StandardCharsets.US_ASCII);
            if ("WAVE".equals(sub)) return "WAV_AUDIO";
            if ("WEBP".equals(sub)) return "WEBP_IMAGE";
        }
        if (len >= 4 && b[0] == 'O' && b[1] == 'g' && b[2] == 'g' && b[3] == 'S') {
            return "OGG_AUDIO";
        }
        if ((len >= 3 && b[0] == 'I' && b[1] == 'D' && b[2] == '3')
                || (len >= 2 && (b[0] & 0xFF) == 0xFF && ((b[1] & 0xE0) == 0xE0))) {
            return "MP3_AUDIO";
        }
        if (len >= 4 && b[0] == 'P' && b[1] == 'K' && (b[2] == 3 || b[2] == 5) && (b[3] == 4 || b[3] == 6)) {
            return "ZIP_OR_OFFICE_ARCHIVE";
        }
        return "UNKNOWN_OR_TEXT";
    }

    // ---------------------------------------------------------------- process context

    public static ProcessContext detectProcessContext(Set<String> customExcludedApps) {
        Set<String> excluded = (customExcludedApps == null || customExcludedApps.isEmpty())
                ? DEFAULT_EXCLUDED_VAULTS : customExcludedApps;
        Set<String> shares = new LinkedHashSet<>();
        Set<String> vaults = new LinkedHashSet<>();

        ProcessHandle.allProcesses().forEach(ph -> {
            try {
                ph.info().command().ifPresent(cmd -> {
                    int slash = Math.max(cmd.lastIndexOf('/'), cmd.lastIndexOf('\\'));
                    String base = (slash >= 0 ? cmd.substring(slash + 1) : cmd).toLowerCase(Locale.ROOT);
                    if (base.endsWith(".exe")) {
                        base = base.substring(0, base.length() - 4);
                    }
                    if (SCREEN_SHARE_PROCESSES.contains(base)) {
                        shares.add(base);
                    }
                    for (String ex : excluded) {
                        if (!ex.isBlank() && base.contains(ex.toLowerCase(Locale.ROOT).trim())) {
                            vaults.add(base);
                        }
                    }
                });
            } catch (SecurityException ignored) {
                // ignore inaccessible processes owned by other users
            }
        });

        return new ProcessContext(!shares.isEmpty(), List.copyOf(shares), !vaults.isEmpty(), List.copyOf(vaults));
    }

    // ---------------------------------------------------------------- screen capture & dHash diffing

    public static ScreenFrame capturePrimaryScreenJpeg() throws IOException, AWTException {
        if (GraphicsEnvironment.isHeadless()) {
            throw new AWTException("Headless display environment.");
        }
        Rectangle screenBounds = new Rectangle(Toolkit.getDefaultToolkit().getScreenSize());
        BufferedImage raw = new Robot().createScreenCapture(screenBounds);

        int maxW = 1280;
        int maxH = 720;
        double scale = Math.min(1.0, Math.min((double) maxW / raw.getWidth(), (double) maxH / raw.getHeight()));
        int targetW = Math.max(1, (int) Math.round(raw.getWidth() * scale));
        int targetH = Math.max(1, (int) Math.round(raw.getHeight() * scale));

        BufferedImage scaled = new BufferedImage(targetW, targetH, BufferedImage.TYPE_INT_RGB);
        Graphics2D g2 = scaled.createGraphics();
        try {
            g2.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
            g2.drawImage(raw, 0, 0, targetW, targetH, null);
        } finally {
            g2.dispose();
        }

        long dHash = computeDifferenceHash64(scaled);
        byte[] jpeg = encodeJpeg(scaled, 0.76f);
        String sha;
        try {
            sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(jpeg));
        } catch (NoSuchAlgorithmException e) {
            sha = Long.toHexString(dHash);
        }
        return new ScreenFrame(jpeg, dHash, sha);
    }

    /** Computes a 9x8 -> 64-bit horizontal gradient perceptual difference hash (dHash). */
    public static long computeDifferenceHash64(BufferedImage img) {
        BufferedImage tiny = new BufferedImage(9, 8, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = tiny.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
            g.drawImage(img, 0, 0, 9, 8, null);
        } finally {
            g.dispose();
        }
        long hash = 0L;
        int bit = 0;
        for (int y = 0; y < 8; y++) {
            for (int x = 0; x < 8; x++) {
                int left = luma(tiny.getRGB(x, y));
                int right = luma(tiny.getRGB(x + 1, y));
                if (left > right) {
                    hash |= (1L << bit);
                }
                bit++;
            }
        }
        return hash;
    }

    /** Hamming distance (0..64) between two 64-bit dHashes; <= 2 means practically identical screen frame. */
    public static int hammingDistance(long hashA, long hashB) {
        return Long.bitCount(hashA ^ hashB);
    }

    private static int luma(int rgb) {
        int r = (rgb >> 16) & 0xFF;
        int g = (rgb >> 8) & 0xFF;
        int b = rgb & 0xFF;
        return (r * 77 + g * 150 + b * 29) >> 8;
    }

    private static byte[] encodeJpeg(BufferedImage image, float quality) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(96_000);
        Iterator<ImageWriter> writers = ImageIO.getImageWritersByFormatName("jpeg");
        if (!writers.hasNext()) {
            ImageIO.write(image, "png", baos);
            return baos.toByteArray();
        }
        ImageWriter writer = writers.next();
        try (MemoryCacheImageOutputStream ios = new MemoryCacheImageOutputStream(baos)) {
            writer.setOutput(ios);
            ImageWriteParam param = writer.getDefaultWriteParam();
            if (param.canWriteCompressed()) {
                param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
                param.setCompressionQuality(quality);
            }
            writer.write(null, new IIOImage(image, null, null), param);
        } finally {
            writer.dispose();
        }
        return baos.toByteArray();
    }
}
