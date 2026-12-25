package ma.ormvaa.cyberaudit.model;

import com.fasterxml.jackson.annotation.JsonSubTypes;
import com.fasterxml.jackson.annotation.JsonTypeInfo;

/**
 * Sealed result hierarchy enforcing fail-closed evaluation.
 * Only {@link Success} and {@link Warning} grant partial/full compliance credit;
 * {@link Failure} and {@link ExecutionError} always contribute zero points.
 */
@JsonTypeInfo(use = JsonTypeInfo.Id.NAME, property = "type")
@JsonSubTypes({
        @JsonSubTypes.Type(value = CheckResult.Success.class, name = "SUCCESS"),
        @JsonSubTypes.Type(value = CheckResult.Warning.class, name = "WARNING"),
        @JsonSubTypes.Type(value = CheckResult.Failure.class, name = "FAILURE"),
        @JsonSubTypes.Type(value = CheckResult.ExecutionError.class, name = "EXECUTION_ERROR")
})
public sealed interface CheckResult
        permits CheckResult.Success, CheckResult.Warning, CheckResult.Failure, CheckResult.ExecutionError {

    String message();

    String technicalEvidence();

    default String statusKey() {
        return switch (this) {
            case Success _ -> "status.success";
            case Warning _ -> "status.warning";
            case Failure _ -> "status.failure";
            case ExecutionError _ -> "status.error";
        };
    }

    default String statusCode() {
        return switch (this) {
            case Success _ -> "PASS";
            case Warning _ -> "WARN";
            case Failure _ -> "FAIL";
            case ExecutionError _ -> "ERROR";
        };
    }

    default boolean isCompliant() {
        return this instanceof Success;
    }

    default double scoreContribution(int weight) {
        return switch (this) {
            case Success _ -> weight;
            case Warning _ -> weight * 0.5;
            case Failure _, ExecutionError _ -> 0.0;
        };
    }

    default String remediationText() {
        return switch (this) {
            case Success _ -> "";
            case Warning w -> w.remediationHint();
            case Failure f -> f.remediation();
            case ExecutionError e -> e.remediation();
        };
    }

    record Success(String message, String technicalEvidence) implements CheckResult {
    }

    record Warning(String message, String technicalEvidence, String remediationHint) implements CheckResult {
    }

    record Failure(String message, String technicalEvidence, String remediation) implements CheckResult {
    }

    record ExecutionError(String errorCode, String message, String technicalEvidence, String remediation)
            implements CheckResult {
    }
}

