package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.SuiAddressCreator;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Base64;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SuiTransferTest {
    // @mysten/sui 3.2.0: gas coin and all seed bytes are synthetic; no RPC or broadcast.
    private static final String ED_SENDER = "0x29dfbf688abce7ab43bb8e70cae158ae961196e721440f515482f8ba1684390f";
    private static final String RECIPIENT = "0x7799ea80594c35644321148485238c7a7a1c6549809e1795e6747c6d4da2504c";
    private static final String GAS_DIGEST = "US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx";
    private static final BigInteger AMOUNT = BigInteger.valueOf(2_500_000_000L);

    @Test
    void matchesOfficialSuiEd25519TransactionAndSignature() {
        byte[] seed = fixtureSeed(1);
        assertEquals(ED_SENDER, new SuiAddressCreator().fromPrivateKey(seed));
        SuiTransfer.Signed signed = nativeTransfer(ED_SENDER, AMOUNT).signEd25519(seed);
        assertEquals("AAACAAgA+QKVAAAAAAAgd5nqgFlMNWRDIRSEhSOMenocZUmAnheV5nR8bU2iUEwCAgABAQAAAQEDAAAAAAEB"
                + "ACnfv2iKvOerQ7uOcMrhWK6WEZbnIUQPUVSC+LoWhDkPAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJh2BwAAAAAAAA"
                + "AgBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcp379oirznq0O7jnDK4ViulhGW5yFED1FUgvi6FoQ5D+gDAAAAAAAAgPD6AgAAAAABTQAAAAAAAAA=",
                signed.getTransactionBase64());
        assertEquals("AJRqTf6PAHNZmBuab3FxCDBxxNj3ucv9vBMMpVoRqUrpxuX0Oh/Td4/uXR8+kdzKntWhOg4rrVLspIxfyMQeMg2KiOPddAnxlf1S2y08ul1yymcJvx2UEhvzdIgBtA9vXA==",
                signed.getSignatureBase64());
        assertEquals("HhdkAVSosJCeJMWhAT6A1wVp2ttALDMESpbpUhdX5Pgo", signed.getDigest());
    }

    @Test
    void verifiesOfficialSdkMldsa65FixtureAndRejectsTampering() throws IOException {
        Properties fixture = loadFixture();
        byte[] seed = fixtureSeed(3);
        String sender = fixture.getProperty("sender");
        assertEquals(sender, new SuiAddressCreator().fromMldsa65Seed(seed));
        assertArrayEquals(fixtureSeed(3), seed);
        SuiTransfer transfer = nativeTransfer(sender, AMOUNT);
        assertTrue(transfer.verifyMldsa65(fixture.getProperty("signature")));

        SuiTransfer.Signed signed = transfer.signMldsa65(seed);
        assertArrayEquals(fixtureSeed(3), seed);
        assertEquals(fixture.getProperty("transaction"), signed.getTransactionBase64());
        assertEquals(fixture.getProperty("digest"), signed.getDigest());
        assertTrue(transfer.verifyMldsa65(signed.getSignatureBase64()));
        byte[] r = Base64.getDecoder().decode(signed.getSignatureBase64());
        assertEquals(7, r[0]);
        assertEquals(fixture.getProperty("publicKeySha256"),
                NumericUtil.bytesToHex(Hash.sha256(Arrays.copyOfRange(r, 1 + 3309, r.length))));
        r[50] ^= 1;
        assertFalse(transfer.verifyMldsa65(Base64.getEncoder().encodeToString(r)));
        assertFalse(nativeTransfer(sender, AMOUNT.add(BigInteger.ONE)).verifyMldsa65(fixture.getProperty("signature")));
        assertFalse(nativeTransfer(ED_SENDER, AMOUNT).verifyMldsa65(fixture.getProperty("signature")));
        assertThrows(IllegalArgumentException.class, () -> transfer.signEd25519(seed));
        assertThrows(IllegalArgumentException.class, () -> transfer.signMldsa65(fixtureSeed(4)));
    }

    @Test
    void rejectsMalformedObjectDigestAndWrongSigner() {
        assertThrows(IllegalArgumentException.class, () -> nativeTransfer(ED_SENDER, AMOUNT)
                .signEd25519(fixtureSeed(2)));
        assertThrows(IllegalArgumentException.class, () -> new SuiTransfer(ED_SENDER, RECIPIENT, AMOUNT,
                "0x9876", BigInteger.valueOf(7), "bad", BigInteger.valueOf(1000), AMOUNT, BigInteger.valueOf(77)));
    }

    private static SuiTransfer nativeTransfer(String sender, BigInteger amount) {
        return new SuiTransfer(sender, RECIPIENT, amount, "0x9876", BigInteger.valueOf(7), GAS_DIGEST,
                BigInteger.valueOf(1000), BigInteger.valueOf(50_000_000), BigInteger.valueOf(77));
    }

    private static byte[] fixtureSeed(int b) {
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) b);
        return seed;
    }

    private static Properties loadFixture() throws IOException {
        try (InputStream file = SuiTransferTest.class.getResourceAsStream("/sui-mldsa65-reference.properties")) {
            Properties p = new Properties();
            p.load(file);
            return p;
        }
    }
}
