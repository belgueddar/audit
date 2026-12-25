package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.NetworkInterfaceInfo;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.probe.DefaultOsProbeExecutor;
import ma.ormvaa.cyberaudit.probe.OsProbeExecutor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import oshi.hardware.CentralProcessor;
import oshi.hardware.ComputerSystem;
import oshi.hardware.GlobalMemory;
import oshi.hardware.HardwareAbstractionLayer;
import oshi.hardware.NetworkIF;
import oshi.software.os.OperatingSystem;
import oshi.spi.SystemInfoFactory;
import oshi.spi.SystemInfoProvider;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/**
 * Collects endpoint hardware, OS, privilege, and network adapter telemetry via OSHI FFM (JDK 25).
 */
public class EndpointTelemetryService {

    private static final Logger LOG = LoggerFactory.getLogger(EndpointTelemetryService.class);

    private final OsProbeExecutor probeExecutor;

    public EndpointTelemetryService() {
        this(new DefaultOsProbeExecutor());
    }

    public EndpointTelemetryService(OsProbeExecutor probeExecutor) {
        this.probeExecutor = probeExecutor;
    }

    public EndpointProfile collectProfile() {
        OsPlatform platform = probeExecutor.currentPlatform();
        boolean elevated = false;
        try {
            elevated = probeExecutor.isElevated();
        } catch (Exception e) {
            LOG.warn("Privilege check failed: {}", e.getMessage());
        }

        String hostname = resolveHostname();
        String osName = System.getProperty("os.name", "Unknown");
        String osVersion = System.getProperty("os.version", "");
        String osBuild = "";
        String arch = System.getProperty("os.arch", "unknown");
        String currentUser = System.getProperty("user.name", "unknown");
        if (platform == OsPlatform.LINUX && elevated) {
            var sudoUser = probeExecutor.resolveSudoUser();
            if (sudoUser.isPresent() && !sudoUser.get().equals(currentUser)) {
                currentUser = currentUser + " (sudo: " + sudoUser.get() + ")";
            }
        }
        String manufacturer = "Unknown";
        String model = "Unknown";
        String cpuName = "Unknown";
        int logicalCores = Runtime.getRuntime().availableProcessors();
        long totalMemoryBytes = 0L;
        long uptimeSeconds = 0L;
        String hardwareUuid = "";
        List<NetworkInterfaceInfo> networkInterfaces = new ArrayList<>();

        try {
            SystemInfoProvider si = SystemInfoFactory.create();
            OperatingSystem os = si.getOperatingSystem();
            HardwareAbstractionLayer hal = si.getHardware();
            ComputerSystem cs = hal.getComputerSystem();
            CentralProcessor cpu = hal.getProcessor();
            GlobalMemory memory = hal.getMemory();

            String fqdn = os.getNetworkParams().getHostName();
            if (fqdn != null && !fqdn.isBlank()) {
                hostname = fqdn;
            }
            osName = os.getFamily() + " " + os.getVersionInfo().getVersion();
            osVersion = safe(os.getVersionInfo().getCodeName(), System.getProperty("os.version", ""));
            osBuild = safe(os.getVersionInfo().getBuildNumber(), "");
            manufacturer = safe(cs.getManufacturer(), "Unknown");
            model = safe(cs.getModel(), "Unknown");
            hardwareUuid = safe(cs.getHardwareUUID(), "");
            cpuName = safe(cpu.getProcessorIdentifier().getName(), "Unknown");
            logicalCores = Math.max(1, cpu.getLogicalProcessorCount());
            totalMemoryBytes = memory.getTotal();
            uptimeSeconds = os.getSystemUptime();

            for (NetworkIF nif : hal.getNetworkIFs(true)) {
                try {
                    nif.updateAttributes();
                    String mac = nif.getMacaddr();
                    String[] ipv4Arr = nif.getIPv4addr();
                    String[] ipv6Arr = nif.getIPv6addr();
                    List<String> ipv4 = ipv4Arr == null ? List.of() : Arrays.asList(ipv4Arr);
                    List<String> ipv6 = ipv6Arr == null ? List.of() : Arrays.asList(ipv6Arr);
                    long mtu = nif.getMTU();
                    long speedMbps = nif.getSpeed() > 0 ? nif.getSpeed() / 1_000_000L : 0L;
                    boolean isUp = !ipv4.isEmpty() || !ipv6.isEmpty()
                            || (nif.getIfOperStatus() != null && "UP".equalsIgnoreCase(nif.getIfOperStatus().name()));
                    networkInterfaces.add(new NetworkInterfaceInfo(
                            safe(nif.getName(), "eth"),
                            safe(nif.getDisplayName(), safe(nif.getName(), "Interface")),
                            safe(mac, "00:00:00:00:00:00"),
                            ipv4,
                            ipv6,
                            mtu,
                            isUp,
                            speedMbps));
                } catch (Exception ex) {
                    LOG.debug("Skipping network interface {}: {}", nif.getName(), ex.getMessage());
                }
            }
        } catch (Throwable t) {
            LOG.warn("OSHI FFM telemetry partial fallback: {}", t.getMessage());
        }

        String fingerprintSource = String.join("|",
                hostname, osName, arch, manufacturer, model, hardwareUuid, cpuName,
                String.valueOf(logicalCores), String.valueOf(totalMemoryBytes));
        String fingerprintSha256 = sha256Hex(fingerprintSource);

        return new EndpointProfile(
                hostname,
                osName,
                osVersion,
                osBuild,
                platform,
                arch,
                currentUser,
                elevated,
                manufacturer,
                model,
                cpuName,
                logicalCores,
                totalMemoryBytes,
                uptimeSeconds,
                fingerprintSha256,
                List.copyOf(networkInterfaces));
    }

    private static String resolveHostname() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            String envHost = System.getenv("COMPUTERNAME");
            if (envHost != null && !envHost.isBlank()) {
                return envHost;
            }
            String hostname = System.getenv("HOSTNAME");
            return (hostname != null && !hostname.isBlank()) ? hostname : "localhost";
        }
    }

    static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String safe(String val, String fallback) {
        return (val == null || val.isBlank()) ? fallback : val.trim();
    }
}

