package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;

/** Local persistence only: same-directory staging so an interrupted write cannot truncate an old file. */
final class KeystoreFiles {
    private KeystoreFiles() {}

    static void write(ObjectMapper mapper, Object data, Path destination) throws IOException {
        Path folder = destination.toAbsolutePath().getParent();
        if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)
                && !Files.isRegularFile(destination, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Keystore destination is not a regular file");
        }
        Path temporary = Files.getFileStore(folder).supportsFileAttributeView("posix")
                ? Files.createTempFile(folder, ".keystore-", ".tmp",
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                : Files.createTempFile(folder, ".keystore-", ".tmp");
        try {
            mapper.writeValue(temporary.toFile(), data);
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            Files.move(temporary, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
}
