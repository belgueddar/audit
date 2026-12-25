package ma.ormvaa.cyberaudit.model;

import java.time.Instant;
import java.util.List;

/**
 * Immutable endpoint security audit report with explicit simulation integrity flag,
 * SHA-256 content hash, and Ed25519 signature over that hash.
 */
public record AuditReport(
        String reportId,
        Instant generatedAt,
        EndpointProfile endpoint,
        List<AuditRuleEvaluation> evaluations,
        int globalScore,
        RiskLevel riskLevel,
        long scanDurationMs,
        int passedCount,
        int warningCount,
        int failedCount,
        int errorCount,
        boolean isSimulated,
        String simulationReason,
        String sha256Checksum,
        String signature,
        String signerPublicKey) {
}

