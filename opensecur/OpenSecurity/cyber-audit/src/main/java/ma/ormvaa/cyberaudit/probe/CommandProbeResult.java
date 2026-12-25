package ma.ormvaa.cyberaudit.probe;

/**
 * Structured output from an OS command or filesystem probe.
 */
public record CommandProbeResult(
        ProbeStatus status,
        int exitCode,
        String stdout,
        String stderr,
        long durationMs,
        String detailMessage) {

    public static CommandProbeResult pass(String stdout, String detailMessage) {
        return new CommandProbeResult(ProbeStatus.PASS, 0, safe(stdout), "", 0L, safe(detailMessage));
    }

    public static CommandProbeResult fail(String stdout, String detailMessage) {
        return new CommandProbeResult(ProbeStatus.FAIL, 1, safe(stdout), "", 0L, safe(detailMessage));
    }

    public static CommandProbeResult warning(String stdout, String detailMessage) {
        return new CommandProbeResult(ProbeStatus.WARNING, 0, safe(stdout), "", 0L, safe(detailMessage));
    }

    public static CommandProbeResult insufficientPrivileges(String stderr, String detailMessage) {
        return new CommandProbeResult(ProbeStatus.INSUFFICIENT_PRIVILEGES, 5, "", safe(stderr), 0L, safe(detailMessage));
    }

    public static CommandProbeResult toolMissing(String toolName, String stderr) {
        return new CommandProbeResult(ProbeStatus.TOOL_MISSING, 127, "", safe(stderr), 0L,
                "Required system tool unavailable: " + toolName);
    }

    public static CommandProbeResult timeout(long durationMs, String detailMessage) {
        return timeout(durationMs, "", "", detailMessage);
    }

    public static CommandProbeResult timeout(long durationMs, String stdout, String stderr, String detailMessage) {
        return new CommandProbeResult(ProbeStatus.TIMEOUT, -1, safe(stdout), safe(stderr), durationMs, safe(detailMessage));
    }

    public static CommandProbeResult error(int exitCode, String stdout, String stderr, String detailMessage) {
        return new CommandProbeResult(ProbeStatus.ERROR, exitCode, safe(stdout), safe(stderr), 0L, safe(detailMessage));
    }

    public boolean isSuccessExit() {
        return (status == ProbeStatus.PASS || status == ProbeStatus.WARNING) && exitCode == 0;
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }
}

