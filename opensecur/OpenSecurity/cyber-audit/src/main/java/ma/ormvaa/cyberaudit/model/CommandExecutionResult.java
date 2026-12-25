package ma.ormvaa.cyberaudit.model;

import java.time.Instant;
import java.util.List;

/**
 * Authentic execution output for a Command Hub command (no synthetic simulation fallback).
 */
public record CommandExecutionResult(
        String commandId,
        String executedCommand,
        int exitCode,
        String stdout,
        String stderr,
        long durationMs,
        boolean timedOut,
        List<String> detectedAnomalies,
        Instant executedAt) {
}

