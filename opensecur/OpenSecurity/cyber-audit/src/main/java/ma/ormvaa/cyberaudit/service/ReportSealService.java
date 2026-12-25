package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.OsPlatform;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Ed25519 report signing. The SHA-256 digest remains the canonical content hash;
 * the signature binds that digest to a local owner-only key so a rewritten report
 * cannot be resealed without the private key.
 */
public final class ReportSealService {

    public static final String ALGORITHM = "Ed25519";
    public static final String SEAL_DIR_PROPERTY = "opencyber.seal.dir";

    private ReportSealService() {
    }

    public record SignedSeal(String signatureHex, String publicKeyBase64) {
    }

    public static SignedSeal signChecksum(String sha256Checksum) {
        if (sha256Checksum == null || sha256Checksum.isBlank()) {
            throw new IllegalArgumentException("Cannot sign an empty report checksum");
        }
        try {
            KeyPair keyPair = loadOrCreateKeyPair();
            Signature signer = Signature.getInstance(ALGORITHM);
            signer.initSign(keyPair.getPrivate());
            signer.update(sha256Checksum.getBytes(StandardCharsets.US_ASCII));
            return new SignedSeal(
                    HexFormat.of().formatHex(signer.sign()),
                    Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()));
        } catch (Exception e) {
            throw new IllegalStateException("Unable to sign audit report: " + e.getMessage(), e);
        }
    }

    public static boolean verify(String sha256Checksum, String signatureHex, String publicKeyBase64) {
        if (sha256Checksum == null || signatureHex == null || publicKeyBase64 == null
                || sha256Checksum.isBlank() || signatureHex.isBlank() || publicKeyBase64.isBlank()) {
            return false;
        }
        try {
            byte[] publicBytes = Base64.getDecoder().decode(publicKeyBase64);
            PublicKey publicKey = KeyFactory.getInstance(ALGORITHM)
                    .generatePublic(new X509EncodedKeySpec(publicBytes));
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(publicKey);
            verifier.update(sha256Checksum.getBytes(StandardCharsets.US_ASCII));
            return verifier.verify(HexFormat.of().parseHex(signatureHex));
        } catch (Exception e) {
            return false;
        }
    }

    static Path sealDirectory() {
        String override = System.getProperty(SEAL_DIR_PROPERTY);
        if (override != null && !override.isBlank()) {
            return Path.of(override.trim());
        }
        if (OsPlatform.current() == OsPlatform.WINDOWS) {
            String localAppData = System.getenv("LOCALAPPDATA");
            if (localAppData != null && !localAppData.isBlank()) {
                return Path.of(localAppData, "OpenCyber", "seal");
            }
        }
        String xdgConfig = System.getenv("XDG_CONFIG_HOME");
        if (xdgConfig != null && !xdgConfig.isBlank()) {
            return Path.of(xdgConfig, "opencyber");
        }
        return Path.of(System.getProperty("user.home", "."), ".config", "opencyber");
    }

    private static synchronized KeyPair loadOrCreateKeyPair() throws Exception {
        Path dir = sealDirectory();
        Files.createDirectories(dir);
        restrictOwnerOnly(dir, true);
        Path privatePath = dir.resolve("report-ed25519.pkcs8");
        Path publicPath = dir.resolve("report-ed25519.x509");
        KeyFactory factory = KeyFactory.getInstance(ALGORITHM);
        if (Files.isRegularFile(privatePath) && Files.isRegularFile(publicPath)) {
            PrivateKey privateKey = factory.generatePrivate(
                    new PKCS8EncodedKeySpec(Files.readAllBytes(privatePath)));
            PublicKey publicKey = factory.generatePublic(
                    new X509EncodedKeySpec(Files.readAllBytes(publicPath)));
            return new KeyPair(publicKey, privateKey);
        }
        KeyPair generated = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        writeOwnerOnly(privatePath, generated.getPrivate().getEncoded());
        writeOwnerOnly(publicPath, generated.getPublic().getEncoded());
        return generated;
    }

    private static void writeOwnerOnly(Path path, byte[] bytes) throws IOException {
        Files.write(path, bytes);
        restrictOwnerOnly(path, false);
    }

    private static void restrictOwnerOnly(Path path, boolean directory) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(directory ? "rwx------" : "rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows or non-POSIX filesystems rely on the user profile ACL.
        }
    }
}
