package ma.ormvaa.cyberaudit.service;

import com.fasterxml.jackson.core.type.TypeReference;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.ScanHistoryEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;

/**
 * Owner-only on-disk scan history. Entries whose SHA-256 or Ed25519 seal no longer
 * matches the stored snapshot are dropped on load.
 */
public final class ScanHistoryStore {

    private static final Logger LOG = LoggerFactory.getLogger(ScanHistoryStore.class);
    public static final String HISTORY_DIR_PROPERTY = "opencyber.history.dir";
    public static final int MAX_ENTRIES = 50;
    private static final long MAX_FILE_BYTES = 16L * 1024L * 1024L;
    private static final TypeReference<List<ScanHistoryEntry>> HISTORY_TYPE = new TypeReference<>() {
    };

    private ScanHistoryStore() {
    }

    public static Path historyFile() {
        return historyDirectory().resolve("history.json");
    }

    static Path historyDirectory() {
        String override = System.getProperty(HISTORY_DIR_PROPERTY);
        if (override != null && !override.isBlank()) {
            return Path.of(override.trim());
        }
        if (OsPlatform.current() == OsPlatform.WINDOWS) {
            String localAppData = System.getenv("LOCALAPPDATA");
            if (localAppData != null && !localAppData.isBlank()) {
                return Path.of(localAppData, "OpenCyber");
            }
        }
        String xdgState = System.getenv("XDG_STATE_HOME");
        if (xdgState != null && !xdgState.isBlank()) {
            return Path.of(xdgState, "opencyber");
        }
        return Path.of(System.getProperty("user.home", "."), ".local", "state", "opencyber");
    }

    public static List<ScanHistoryEntry> load() {
        Path file = historyFile();
        if (!Files.isRegularFile(file)) {
            return List.of();
        }
        try {
            if (Files.size(file) > MAX_FILE_BYTES) {
                LOG.warn("Scan history file exceeds {} bytes; ignoring {}", MAX_FILE_BYTES, file);
                return List.of();
            }
            String json = Files.readString(file, StandardCharsets.UTF_8);
            List<ScanHistoryEntry> parsed = JsonSupport.prettyMapper().readValue(json, HISTORY_TYPE);
            if (parsed == null || parsed.isEmpty()) {
                return List.of();
            }
            List<ScanHistoryEntry> verified = new ArrayList<>();
            for (ScanHistoryEntry entry : parsed) {
                if (entry != null && isIntact(entry)) {
                    verified.add(entry);
                }
                if (verified.size() >= MAX_ENTRIES) {
                    break;
                }
            }
            return List.copyOf(verified);
        } catch (Exception e) {
            LOG.warn("Unable to load scan history from {}: {}", file, e.getMessage());
            return List.of();
        }
    }

    public static void save(List<ScanHistoryEntry> entries) {
        Path dir = historyDirectory();
        Path file = historyFile();
        try {
            Files.createDirectories(dir);
            restrictOwnerOnly(dir, true);
            List<ScanHistoryEntry> bounded = entries == null ? List.of() : entries.stream()
                    .limit(MAX_ENTRIES)
                    .toList();
            byte[] json = JsonSupport.prettyMapper().writeValueAsBytes(bounded);
            Files.write(file, json);
            restrictOwnerOnly(file, false);
        } catch (IOException e) {
            LOG.warn("Unable to persist scan history to {}: {}", file, e.getMessage());
        }
    }

    public static void clear() {
        Path file = historyFile();
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            LOG.warn("Unable to delete scan history {}: {}", file, e.getMessage());
        }
    }

    static boolean isIntact(ScanHistoryEntry entry) {
        AuditReport snapshot = entry.snapshot();
        if (snapshot == null || snapshot.sha256Checksum() == null || snapshot.sha256Checksum().isBlank()) {
            return false;
        }
        String recomputed = AuditReportGeneratorService.computeSha256Checksum(
                snapshot.reportId(),
                snapshot.generatedAt(),
                snapshot.endpoint(),
                snapshot.evaluations(),
                snapshot.globalScore(),
                snapshot.riskLevel(),
                snapshot.isSimulated(),
                snapshot.simulationReason());
        if (!snapshot.sha256Checksum().equalsIgnoreCase(recomputed)) {
            return false;
        }
        if (snapshot.signature() == null || snapshot.signature().isBlank()
                || snapshot.signerPublicKey() == null || snapshot.signerPublicKey().isBlank()) {
            return false;
        }
        return ReportSealService.verify(snapshot.sha256Checksum(), snapshot.signature(), snapshot.signerPublicKey());
    }

    private static void restrictOwnerOnly(Path path, boolean directory) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(directory ? "rwx------" : "rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows or non-POSIX filesystems rely on the user profile ACL.
        }
    }
}
