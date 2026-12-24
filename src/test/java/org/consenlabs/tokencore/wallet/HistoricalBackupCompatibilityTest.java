package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.nio.file.Path;
import static org.junit.jupiter.api.Assertions.*;

class HistoricalBackupCompatibilityTest {
    @TempDir Path dir;
    private KeystoreStorage previous;

    @BeforeEach void saveStorage() { previous=WalletManager.storage; }
    @AfterEach void restoreStorage() { WalletManager.clearKeystoreMap(); WalletManager.storage=previous; }

    private static JsonNode fixtures() throws Exception {
        try (InputStream in=HistoricalBackupCompatibilityTest.class.getResourceAsStream("/legacy-hd/independent-vectors.json")) {
            assertNotNull(in);
            return new ObjectMapper().readTree(in);
        }
    }

    @Test void persistedMnemonicWalletsRoundtripThroughScanWithoutChangingIdentity() throws Exception {
        JsonNode data=fixtures();
        HistoricalBackupDriver.create(data,dir.resolve("roundtrip"));
        HistoricalBackupDriver.verify(data,dir.resolve("roundtrip"));
    }

    @Test void rotatingOneOfTwoSameAddressBackupIdsCannotModifyTheOtherFile() throws Exception {
        JsonNode data=fixtures();
        for(boolean hd:new boolean[]{true,false}){
            JsonNode result=HistoricalBackupDriver.duplicate(data,dir.resolve(hd?"hd":"v3"),hd);
            assertTrue(result.path("targetFileChanged").asBoolean());
            assertFalse(result.path("otherFileChanged").asBoolean(true));
            assertTrue(result.path("targetNewPassword").asBoolean());
            assertFalse(result.path("targetOldPassword").asBoolean(true));
            assertTrue(result.path("otherOldPassword").asBoolean());
            assertFalse(result.path("otherNewPassword").asBoolean(true));
        }
    }

    @Test void misnamedHistoricalFilesMustBeRejectedWithoutRenamingOrOverwriting() throws Exception {
        JsonNode data=fixtures();
        for(boolean hd:new boolean[]{true,false}){
            JsonNode result=HistoricalBackupDriver.misnamed(data,dir.resolve(hd?"hd":"v3"),hd);
            assertFalse(result.path("accepted").asBoolean(true));
            assertEquals("TokenException",result.path("exception").asText());
            assertFalse(result.path("firstFileChanged").asBoolean(true));
            assertFalse(result.path("secondFileChanged").asBoolean(true));
            assertEquals(2,result.path("recordCount").asInt());
            assertTrue(result.path("originalPasswordsValid").asBoolean());
        }
    }
}
