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

class HdBoundaryCompatibilityTest {
    @TempDir Path tempDir;
    private KeystoreStorage previous;
    @BeforeEach void saveStorage() { previous=WalletManager.storage; }
    @AfterEach void restoreStorage() { WalletManager.clearKeystoreMap(); WalletManager.storage=previous; }

    @Test void preservesNormalIndependentDerivationAndRejectsInconsistentBackupMetadata() throws Exception {
        JsonNode vectors;
        try (InputStream in = getClass().getResourceAsStream("/legacy-hd/independent-vectors.json")) {
            assertNotNull(in);
            vectors = new ObjectMapper().readTree(in);
        }
        JsonNode result = HdBoundaryDriver.audit(vectors,tempDir);
        assertEquals(4,result.path("normalHdCases").asInt());
        assertEquals(3,result.path("normalV3Cases").asInt());
        assertEquals(3,result.path("normalEosCases").asInt());
        assertEquals(2,result.path("normalIdentityCases").asInt());
        assertEquals(2,result.path("normalPersistedRotations").asInt());

        for(String name:new String[]{"hdPathMismatch","v3PathMismatch"}) {
            JsonNode mismatch=result.path(name);
            assertFalse(mismatch.path("accepted").asBoolean(true),name);
            assertEquals("TokenException",mismatch.path("exception").asText(),name);
            assertFalse(mismatch.path("addressChanged").asBoolean(true),name);
            assertFalse(mismatch.path("keyChanged").asBoolean(true),name);
            assertFalse(mismatch.path("fileChanged").asBoolean(true),name);
            assertTrue(mismatch.path("oldPasswordStillValid").asBoolean(),name);
            assertTrue(mismatch.path("newPasswordRejected").asBoolean(),name);
        }
        for(String name:new String[]{"receiveXpubMismatch","rotationXpubMismatch"}) {
            JsonNode mismatch=result.path(name);
            assertFalse(mismatch.path("accepted").asBoolean(true),name);
            assertEquals("TokenException",mismatch.path("exception").asText(),name);
        }
    }
}
