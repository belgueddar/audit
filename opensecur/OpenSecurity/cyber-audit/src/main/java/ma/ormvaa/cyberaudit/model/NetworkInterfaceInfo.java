package ma.ormvaa.cyberaudit.model;

import java.util.List;

/**
 * Network interface telemetry gathered via OSHI FFM.
 */
public record NetworkInterfaceInfo(
        String name,
        String displayName,
        String macAddress,
        List<String> ipv4Addresses,
        List<String> ipv6Addresses,
        long mtu,
        boolean up,
        long speedMbps) {
}

