package ma.ormvaa.cyberaudit.model;

import java.util.List;

/**
 * Endpoint hardware, OS, privilege, and network identity profile.
 */
public record EndpointProfile(
        String hostname,
        String osName,
        String osVersion,
        String osBuild,
        OsPlatform platform,
        String architecture,
        String currentUser,
        boolean elevated,
        String manufacturer,
        String model,
        String cpuName,
        int logicalCores,
        long totalMemoryBytes,
        long uptimeSeconds,
        String hardwareFingerprintSha256,
        List<NetworkInterfaceInfo> networkInterfaces) {
}

