package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Collections;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class KeystoreFilesTest {
    @TempDir
    Path directory;

    @Test
    void replacesExistingFileWithoutLeavingTemporaryCopies() throws Exception {
        Path target = directory.resolve("wallet.json");
        ObjectMapper mapper = new ObjectMapper();

        KeystoreFiles.write(mapper, Collections.singletonMap("version", 1), target);
        KeystoreFiles.write(mapper, Collections.singletonMap("version", 3), target);

        assertEquals(3, mapper.readTree(target.toFile()).path("version").intValue());
        if (Files.getFileStore(directory).supportsFileAttributeView("posix")) {
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(target));
        }
        try (Stream<Path> files = Files.list(directory)) {
            assertEquals(1L, files.count());
        }
    }

    @Test
    void keepsExistingFileOnSerializationError() throws Exception {
        Path target = directory.resolve("wallet.json");
        byte[] original = "{\"version\":3}".getBytes(StandardCharsets.UTF_8);
        Files.write(target, original);

        Object invalid = new Object() {
            public String getValue() {
                throw new IllegalStateException("synthetic serializer failure");
            }
        };
        assertThrows(IOException.class, () -> KeystoreFiles.write(new ObjectMapper(), invalid, target));

        assertEquals(new String(original, StandardCharsets.UTF_8),
                new String(Files.readAllBytes(target), StandardCharsets.UTF_8));
        try (Stream<Path> files = Files.list(directory)) {
            assertEquals(1L, files.count());
        }
    }
}
