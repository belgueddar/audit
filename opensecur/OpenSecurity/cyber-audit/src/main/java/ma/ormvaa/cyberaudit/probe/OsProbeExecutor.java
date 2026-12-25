package ma.ormvaa.cyberaudit.probe;

import ma.ormvaa.cyberaudit.model.OsPlatform;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Injectable OS command and filesystem probe abstraction enabling deterministic unit testing
 * without spawning live OS processes.
 */
public interface OsProbeExecutor {

    OsPlatform currentPlatform();

    boolean isElevated();

    CommandProbeResult executePowerShell(String script, Duration timeout);

    CommandProbeResult executeCommand(List<String> args, Duration timeout);

    Optional<String> readFileIfReadable(Path path);

    List<Path> listDirectoryFiles(Path directory);

    boolean fileExists(Path path);

    Optional<byte[]> readFileBytes(Path path);

    default Optional<Instant> fileLastModified(Path path) {
        return Optional.empty();
    }

    default Optional<String> resolveSudoUser() {
        return Optional.empty();
    }

    default boolean isDirectoryUnreadable(Path directory) {
        return false;
    }
}
