package ma.ormvaa.cyberaudit.probe;

/**
 * Structured outcome status for an OS probe command.
 * Designed for strict fail-closed rule evaluation.
 */
public enum ProbeStatus {
    PASS,
    FAIL,
    WARNING,
    INSUFFICIENT_PRIVILEGES,
    TOOL_MISSING,
    TIMEOUT,
    ERROR
}

