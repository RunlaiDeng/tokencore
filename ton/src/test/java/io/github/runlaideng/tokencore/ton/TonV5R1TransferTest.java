package io.github.runlaideng.tokencore.ton;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class TonV5R1TransferTest {
    private static final TonV4R2Transfer.Network MAIN = TonV4R2Transfer.Network.MAINNET;
    private static final TonV4R2Transfer.Network TEST = TonV4R2Transfer.Network.TESTNET;
    private static final int SUBWALLET = 42;
    private static final long SEQNO = 7;
    private static final long VALID_UNTIL = 1_912_345_678L;
    private static final String RECIPIENT = "0:" + "22".repeat(32);
    private static final String TOKEN_WALLET = "0:" + "33".repeat(32);
    private static final String TOKEN_MASTER = "0:" + "44".repeat(32);
    private static final BigInteger MAX_QUERY_ID = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private static final BigInteger ATTACHED = BigInteger.valueOf(30_000_000);
    private static final BigInteger JETTON_AMOUNT = BigInteger.valueOf(1_234_567);

    @Test
    void derivesDifferentOfficialMainAndTestWalletIdsAndAddresses() throws Exception {
        assertEquals(2_147_483_409L, TonV5R1Transfer.walletId(MAIN, 0));
        assertEquals(2_147_483_645L, TonV5R1Transfer.walletId(TEST, 0));
        for (TonV4R2Transfer.Network network : new TonV4R2Transfer.Network[]{MAIN, TEST}) {
            JsonObject v = fixture(network == MAIN ? "mainNative" : "testJetton");
            assertEquals(val(v, "address"), TonV5R1Transfer.deriveAddress(network, SUBWALLET, seed()));
            assertEquals(val(v, "friendly"), TonV5R1Transfer.deriveFriendlyAddress(network, SUBWALLET, seed(), true));
        }
        assertNotEquals(TonV5R1Transfer.deriveAddress(MAIN, SUBWALLET, seed()),
                TonV5R1Transfer.deriveAddress(TEST, SUBWALLET, seed()));
        assertThrows(IllegalArgumentException.class, () -> TonV5R1Transfer.walletId(MAIN, 32768));
    }

    @Test
    void matchesOfficialWalletV5R1NativeExternalMessage() throws Exception {
        JsonObject fixture = fixture("mainNative");
        TonV5R1Transfer tx = TonV5R1Transfer.nativePayment(MAIN, SUBWALLET, val(fixture, "friendly"),
                RECIPIENT, BigInteger.valueOf(123_456_789), SEQNO, VALID_UNTIL, true);
        TonV5R1Transfer.Signed signed = tx.sign(seed());
        assertEquals(val(fixture, "boc"), signed.getBocBase64());
        assertEquals(val(fixture, "normalized"), signed.getNormalizedMessageHashBase64());
    }

    @Test
    void matchesOfficialWalletV5R1JettonExternalMessage() throws Exception {
        JsonObject fixture = fixture("testJetton");
        String sender = val(fixture, "address");
        TonV5R1Transfer.Signed signed = TonV5R1Transfer.jettonPayment(TEST, SUBWALLET, sender,
                review(TEST, sender), TOKEN_MASTER, RECIPIENT, JETTON_AMOUNT,
                ATTACHED, BigInteger.ONE, MAX_QUERY_ID, SEQNO, VALID_UNTIL).sign(seed());
        assertEquals(val(fixture, "boc"), signed.getBocBase64());
        assertEquals(val(fixture, "normalized"), signed.getNormalizedMessageHashBase64());
    }

    @Test
    void rejectsUndeployedWalletWrongSignerAndWrongDisplayNetwork() throws Exception {
        byte[] badKey = seed();
        badKey[0] ^= 1;
        String sender = val(fixture("mainNative"), "address");
        String testOnlySender = val(fixture("testJetton"), "friendly");
        assertThrows(IllegalArgumentException.class, () ->
                TonV5R1Transfer.nativePayment(MAIN, SUBWALLET, sender, RECIPIENT,
                        BigInteger.ONE, SEQNO, VALID_UNTIL, true).sign(badKey));
        assertThrows(IllegalArgumentException.class, () ->
                TonV5R1Transfer.nativePayment(MAIN, 0, sender, RECIPIENT,
                        BigInteger.ONE, SEQNO, VALID_UNTIL, true).sign(seed()));
        assertThrows(IllegalArgumentException.class, () ->
                TonV5R1Transfer.nativePayment(MAIN, SUBWALLET, sender, RECIPIENT,
                        BigInteger.ONE, 0, VALID_UNTIL, true));
        assertThrows(IllegalArgumentException.class, () ->
                TonV5R1Transfer.nativePayment(MAIN, SUBWALLET, testOnlySender, RECIPIENT,
                        BigInteger.ONE, SEQNO, VALID_UNTIL, true));
    }

    @Test
    void rejectsWrongJettonMasterWalletOwnerAndAmbiguousFeeFields() throws Exception {
        String sender = val(fixture("testJetton"), "address");
        TonV5R1Transfer.ReviewedJettonWallet reviewed = review(TEST, sender);
        assertThrows(IllegalArgumentException.class, () ->
                TonV5R1Transfer.jettonPayment(TEST, SUBWALLET, sender, reviewed, RECIPIENT, RECIPIENT,
                        JETTON_AMOUNT, ATTACHED, BigInteger.ONE, MAX_QUERY_ID, SEQNO, VALID_UNTIL));
        assertThrows(IllegalArgumentException.class, () ->
                TonV5R1Transfer.jettonPayment(MAIN, SUBWALLET, sender, reviewed, TOKEN_MASTER, RECIPIENT,
                        JETTON_AMOUNT, ATTACHED, BigInteger.ONE, MAX_QUERY_ID, SEQNO, VALID_UNTIL));
        assertThrows(IllegalArgumentException.class, () ->
                TonV5R1Transfer.jettonPayment(TEST, SUBWALLET, RECIPIENT, reviewed, TOKEN_MASTER, sender,
                        JETTON_AMOUNT, ATTACHED, BigInteger.ONE, MAX_QUERY_ID, SEQNO, VALID_UNTIL));
        assertThrows(IllegalArgumentException.class, () ->
                TonV5R1Transfer.jettonPayment(TEST, SUBWALLET, sender, reviewed, TOKEN_MASTER, RECIPIENT,
                        JETTON_AMOUNT, ATTACHED, ATTACHED, MAX_QUERY_ID, SEQNO, VALID_UNTIL));
        assertThrows(IllegalArgumentException.class, () ->
                TonV5R1Transfer.jettonPayment(TEST, SUBWALLET, sender, reviewed, TOKEN_MASTER, RECIPIENT,
                        JETTON_AMOUNT, ATTACHED, BigInteger.ONE, MAX_QUERY_ID.add(BigInteger.ONE), SEQNO, VALID_UNTIL));
    }

    private static TonV5R1Transfer.ReviewedJettonWallet review(TonV4R2Transfer.Network network, String owner) {
        return new TonV5R1Transfer.ReviewedJettonWallet(network, TOKEN_WALLET, owner, TOKEN_MASTER);
    }

    private static JsonObject fixture(String path) throws Exception {
        try (var input = TonV5R1TransferTest.class.getResourceAsStream("/ton-wallet-v5r1-sdk-vectors.json");
                var reader = new InputStreamReader(input, StandardCharsets.UTF_8)) {
            return JsonParser.parseReader(reader).getAsJsonObject().getAsJsonObject(path);
        }
    }

    private static String val(JsonObject data, String key) {
        return data.get(key).getAsString();
    }

    private static byte[] seed() {
        byte[] out = new byte[32];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) i;
        }
        return out;
    }
}
