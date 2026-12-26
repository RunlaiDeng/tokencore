package org.consenlabs.tokencore.wallet.address;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

class Ss58AccountId32Test {
    // Polkadot-JS common 9281daa14c2c2a41708c3489de8770a064525577,
    // util-crypto/address/encode.spec.ts and decode.spec.ts (public vectors).
    private static final String ALICE_KUSAMA = "HNZata7iMYWmk5RvZRTiAsSDhV8366zq2YGb3tLH5Upf74F";
    private static final String ALICE_POLKADOT = "15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5";
    private static final byte[] ALICE_ID = NumericUtil.hexToBytes("d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d");

    @ParameterizedTest
    @CsvSource({
        "42,3050f8456519829fe03302da802d22d3233a5f4037b9a3e2bcc403ccfcb2d735,5DA4D4GL5iakrn22h5uKoevgvo18Pqj5BcdEUv8etEDPdijA",
        "65,08e8969768fc14399930d4b8d693f68a2ff6c6a597325d6946095e5e9d9d1b0e,cLtA6nCDyvwKcEHH4QkZDSHMhS9s78BvUJUsKUbUAn1Jc2SCF",
        "66,04a047d52fe542484c69bc528990cfeaf3a663dded0638ee1b51cf78bacd1072,cTGShekJ1L1UKFZR9xmv9UTJod7vqjFAPo4sDhXih2c3y1yLS",
        "69,ae640d53cfa815f4a6a50ae70235cd7d9d134d0f1c3a4ccd118e321dfb6ab51f,cnVRwXfAnz3RSVQyBUC8f8McrK3YBX2QYd4WoctpeSC6VTJYm",
        "252,5c64f1151f0ce4358c27238fb20c88e7c899825436f565410724c8c2c5add869,xw5g1Eec8LT99pZLZMaTWwrwvNtfM6vrSuZeVbtEszCDUwByg",
        "255,66cd6cf085627d6c85af1aaf2bd10cf843033e929b4e3b1c2ba8e4aa46fe111b,yGF4JP7q5AK46d1FPCEm9sYQ4KooSjHMpyVAjLnsCSWVafPnf",
        "255,242fd5a078ac6b7c3c2531e9bcf1314343782aeb58e7bc6880794589e701db55,yGDYxQatQwuxqT39Zs4LtcTnpzE12vXb7ZJ6xpdiHv6gTu1hF",
        "4242,44d5a3ac156335ea99d33a83c57c7146c40c8e2260a8a4adf4e7a86256454651,mHm8k9Emsvyfp3piCauSH684iA6NakctF8dySQcX94GDdrJrE",
        "14269,88f01441682a17b52d6ae12d1a5670cf675fd254897efabaa5069eb3a701ab73,r6Gr4gaMP8TsjhFbqvZhv3YvnasugLiRJpzpRHifsqqG18UXa",
        "42,d172a74cda4c865912c32ba0a80a57ae69abae410e5ccb59dee84e2f4432db4f,5GoKvZWG5ZPYL1WUovuHW3zJBWBP5eT8CbqjdRY4Q6iMaQua",
        "255,d172a74cda4c865912c32ba0a80a57ae69abae410e5ccb59dee84e2f4432db4f,yGHU8YKprxHbHdEv7oUK4rzMZXtsdhcXVG2CAMyC9WhzhjH2k",
        "42,d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d,5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        "2,d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d,HNZata7iMYWmk5RvZRTiAsSDhV8366zq2YGb3tLH5Upf74F",
        "0,d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d,15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5"
    })
    void publishedAddressesMatchBothDirections(int prefix, String hex, String address) {
        byte[] id = NumericUtil.hexToBytes(hex);
        assertEquals(address, Ss58AccountId32.encode(prefix, id));
        assertArrayEquals(id, Ss58AccountId32.decode(prefix, address));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 2, 42, 63, 64, 255, 256, 4242, 16383})
    void roundTripsBothPayloadExtremesAtPrefixBoundaries(int prefix) {
        for (byte first : new byte[] {0, (byte) 0xff}) {
            byte[] id = new byte[32];
            java.util.Arrays.fill(id, first);
            String encoded = Ss58AccountId32.encode(prefix, id);
            byte[] decoded = Ss58AccountId32.decode(prefix, encoded);
            assertArrayEquals(id, decoded);
            decoded[0] ^= 1;
            assertArrayEquals(id, Ss58AccountId32.decode(prefix, encoded));
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {-1, 46, 47, 16384, 29972})
    void rejectsReservedAndOutOfRangePrefixes(int invalid) {
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.encode(invalid, ALICE_ID));
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.decode(invalid, ALICE_KUSAMA));
    }

    @ParameterizedTest
    @CsvSource({
        "42,y9EMHt34JJo4rWLSaxoLGdYXvjgSXEd4zHUnQgfNzwES8b",
        "42,5GoKvZWG5ZPYL1WUovuHW3zJBWBP5eT8CbqjdRY4Q6iMa9cj",
        "42,5GoKvZWG5ZPYL1WUovuHW3zJBWBP5eT8CbqjdRY4Q6iMaDwU",
        "2,F3opIRbN5ZbjJNU511Kj2TLuzFcDq9BGduA9TgiECafpg29",
        "42,F7NZ", "2,g4b", "2,3xygo", "2,zswfoZa", "2,848Gh2GcGaZia",
        "42,KWCv1L3QX9LDPwY4VzvLmarEmXjVJidUzZcinvVnmxAJJCBou",
        "200,4pbsSkWcBaYoFHrKJZp5fDVUKbqSYD9dhZZGvpp3vQ5ysVs5ybV"
    })
    void rejectsMalformedAndNonAccountId32PublicVectors(int prefix, String address) {
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.decode(prefix, address));
    }

    @Test
    void rejectsWrongPrefixAndNoncanonicalTextWithoutChangingLegacyEntry() {
        assertArrayEquals(ALICE_ID, PolkadotSs58AddressCreator.decode(ALICE_POLKADOT));
        assertEquals(ALICE_POLKADOT, PolkadotSs58AddressCreator.fromAccountId(ALICE_ID));
        assertThrows(IllegalArgumentException.class, () -> PolkadotSs58AddressCreator.decode(ALICE_KUSAMA));
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.decode(0, ALICE_KUSAMA));
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.decode(2, ALICE_POLKADOT));
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.decode(2, "1" + ALICE_KUSAMA));
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.decode(2, ALICE_KUSAMA + " "));
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.decode(2, null));
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.encode(2, null));
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.encode(2, new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> Ss58AccountId32.encode(2, new byte[33]));
    }
}
