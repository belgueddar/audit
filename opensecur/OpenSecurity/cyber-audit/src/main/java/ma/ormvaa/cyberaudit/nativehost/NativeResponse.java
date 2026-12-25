package ma.ormvaa.cyberaudit.nativehost;

import java.time.Instant;

/**
 * Strongly typed Chrome Native Messaging response record.
 */
public record NativeResponse(
        boolean ok,
        String action,
        Object payload,
        String error,
        Instant timestamp) {

    public static NativeResponse success(String action, Object payload) {
        return new NativeResponse(true, action, payload, null, Instant.now());
    }

    public static NativeResponse failure(String action, String error) {
        return new NativeResponse(false, action, null, error, Instant.now());
    }
}

