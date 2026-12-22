package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.address.AddressCreatorManager;
import org.consenlabs.tokencore.wallet.keystore.V3Keystore;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.Network;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SolanaTransferTest {
    // @solana/web3.js 1.98.4 SystemProgram.transfer + legacy/v0 offline fixture.
    // Seeds and blockhash are synthetic and must never appear in a live transaction.
    private static final String KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private static final String PAYER = "FAe4sisG95oZ42w7buUn5qEE4TAnfTTFPiguZUHmhiF";
    private static final String RECIPIENT = "2iXtA8oeZqUU5pofxK971TCEvFGfems2AcDRaZHKD2pQ";
    private static final String BLOCKHASH = "US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx";
    private static final String LEGACY = "AfskVoUlmqHGHKySPBb4tJSTBBWv/80r0W1dnAT399jJwN0QtYuAfFBuez93+yK3hlQPuKKHiHSStMNVOeoh8AsBAAEDA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbgZf2sj4WyFMsaryDj6zV6nib4MdrKSAzQDm/qLPTaNYQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcBAgIAAQwCAAAAFc1bBwAAAAA=";
    private static final String VERSION0 = "AcCfnw7pFy4iNspCdu9JDEsD+cXnY659dsaP91Px3XACwpO+UffxI6eAc9raArWLX5kRaE88vPVa874VKwyMhwKAAQABAwOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4GX9rI+FshTLGq8g4+s1ep4m+DHaykgM0A5v6iz02jWEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHAQICAAEMAgAAABXNWwcAAAAAAA==";

    @Test
    void derivesAddressAndMatchesLegacyTransferBytes() {
        assertEquals(PAYER, AddressCreatorManager.getInstance(ChainType.SOLANA, false, Metadata.NONE)
                .fromPrivateKey(KEY));
        TxSignResult signed = transfer(SolanaTransfer.Format.LEGACY).sign(NumericUtil.hexToBytes(KEY));
        assertEquals(LEGACY, signed.getSignedTx());
        assertEquals("62E65rKfC6oKg6874g7GR9jsDtYCfgCeXMvFNMMFypnwndXnCkBAnV7e533ghccmqpu3d2gzqJVPZVAe7cciMAin",
                signed.getTxHash());
    }

    @Test
    void matchesVersionZeroTransferBytes() {
        TxSignResult signed = transfer(SolanaTransfer.Format.V0_STATIC_ACCOUNTS).sign(NumericUtil.hexToBytes(KEY));
        assertEquals(VERSION0, signed.getSignedTx());
        assertEquals("4rNJkhTh5UqbsKD5R6xsMZU4RYZHNMJVQrY9hfZ7R1Q248HQ6Wus1ZVw6DqbHky44hFUTV9NH9QMDrgrhw2NA7L5",
                signed.getTxHash());
    }

    @Test
    void signsFromTheLocalEncryptedSeedKeystore() {
        Metadata metadata = new Metadata();
        metadata.setChainType(ChainType.SOLANA);
        metadata.setSource(Metadata.FROM_PRIVATE);
        metadata.setNetwork(Network.TESTNET);
        String password = "offline-fixture-not-a-real-password";
        Wallet wallet = new Wallet(V3Keystore.create(metadata, password, KEY));
        assertEquals(PAYER, wallet.getAddress());
        assertEquals(LEGACY, transfer(SolanaTransfer.Format.LEGACY)
                .signTransaction("SOLANA", password, wallet).getSignedTx());
    }

    @Test
    void rejectsWrongSignerMalformedAddressAndOverflow() {
        assertThrows(IllegalArgumentException.class,
                () -> transfer(SolanaTransfer.Format.LEGACY).sign(new byte[32]));
        assertThrows(IllegalArgumentException.class,
                () -> new SolanaTransfer(PAYER, RECIPIENT, BigInteger.ONE, "!!!!!!!!", SolanaTransfer.Format.LEGACY));
        assertThrows(IllegalArgumentException.class,
                () -> new SolanaTransfer(PAYER, RECIPIENT, BigInteger.ONE.shiftLeft(64),
                        BLOCKHASH, SolanaTransfer.Format.LEGACY));
    }

    private static SolanaTransfer transfer(SolanaTransfer.Format format) {
        return new SolanaTransfer(PAYER, RECIPIENT, BigInteger.valueOf(123456789), BLOCKHASH, format);
    }
}
