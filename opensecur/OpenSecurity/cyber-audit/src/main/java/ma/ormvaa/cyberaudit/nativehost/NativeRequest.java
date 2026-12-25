package ma.ormvaa.cyberaudit.nativehost;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * Strongly typed Chrome Native Messaging request record (never deserialized as untyped Map).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record NativeRequest(
        String action,
        String commandId,
        String locale) {
}

