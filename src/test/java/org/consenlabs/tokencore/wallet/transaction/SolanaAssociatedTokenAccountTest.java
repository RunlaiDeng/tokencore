package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SolanaAssociatedTokenAccountTest {
    // Public synthetic seeds and blockhash; Rust Solana SDK through solders 0.29.0.
    private static final String KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private static final String PAYER = "FAe4sisG95oZ42w7buUn5qEE4TAnfTTFPiguZUHmhiF";
    private static final String OWNER = "3ogUn1GNXoASaRbxPNeVJnVv5rG4EPBtmQmX61jVorUe";
    private static final String MINT = "3WTypo2uYrwMHJ5yFFwUPX6T25n39PwNwke7pz22P4Ut";
    private static final String BLOCKHASH = "US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx";
    private static final String CLASSIC_ATA = "9iCSX6hY2DDTAU4kx4fFMxTrK2xBuhY8hxE9sXgrgMCp";
    private static final String TOKEN_2022_ATA = "FuXHzP35zXr4T9bv5w4vc3fGjZmV2gqSkJ8tSRfu2e5H";
    private static final String SYSTEM = "11111111111111111111111111111111";
    private static final SolanaTokenTransfer.Program CLASSIC = SolanaTokenTransfer.Program.TOKEN_PROGRAM;
    private static final SolanaTokenTransfer.Program TOKEN_2022 = SolanaTokenTransfer.Program.TOKEN_2022_NO_EXTRA_ACCOUNTS;
    private static final String LEGACY_SIGNED = "AZ2X0VFSA0u8gOHfRskernrk9aQ8UbXbnQ641cijOOf3+sBqsT2CVz7e3TN5DJeV5bTAW5ty1k5hRwab2V/kNgwBAAUHA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbiBaz5qbDLb1k0lZ+hokOeIc4YYNUzsDH8FoTmdR9K/hYyXJY9OJInxuz0QKRSODYMLWhOZ2v8QhASOe9jb6fhZKay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdclQ7kv8QlVEUdq3INp223ckzZloRl43aFATuEGbKlVnQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABt324ddloZPZy+FGzut5rBy0he1fWzeROoz1hX7/AKkHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwECBgABAwQFBgEB";
    private static final String V0_SIGNED = "AZ2R5802rpIMcUJ+oR6LObKHz+SRtW2vB+/C22ZlyqOoKVX6t3XdvrxX1eUjvMUYHJIZrcNHBKp3wy+GnJ6ikAyAAQAEBgOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG43XgSRDw0gs2HDzjJXB97KUwBECKNHPTo2lUUEvnuD9SMlyWPTiSJ8bs9ECkUjg2DC1oTmdr/EIQEjnvY2+n4WSVDuS/xCVURR2rcg2nbbdyTNmWhGXjdoUBO4QZsqVWdAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAG3fbh7nWP3hhCXbzkbM3athr8TYO5DSf+vfko2KGL/AcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHAQIGAAEAAwQFAQEA";

    @Test
    void matchesSdkSponsoredLegacyCreateIdempotent() {
        SolanaAssociatedTokenAccount ix = new SolanaAssociatedTokenAccount(PAYER, OWNER, MINT,
                BLOCKHASH, CLASSIC, SolanaTransfer.Format.LEGACY, false);
        assertEquals(CLASSIC_ATA, ix.associatedAddress());
        assertEquals(CLASSIC_ATA, SolanaAssociatedTokenAccount.deriveAddress(OWNER, MINT, CLASSIC));
        TxSignResult tx = ix.sign(NumericUtil.hexToBytes(KEY));
        assertEquals(LEGACY_SIGNED, tx.getSignedTx());
        assertEquals("49kFrm288M1cd4VyJG52fs3n1sWe56dJrhdPCpsR3w1EpNsPibtMLPPwrS3pxjiuv972fsLr4YuYbwn2YRX26A43",
                tx.getTxHash());
    }

    @Test
    void matchesSdkToken2022StaticV0AtasWithPayerEqualToOwner() {
        SolanaAssociatedTokenAccount ix = new SolanaAssociatedTokenAccount(PAYER, PAYER, MINT,
                BLOCKHASH, TOKEN_2022, SolanaTransfer.Format.V0_STATIC_ACCOUNTS, false);
        assertEquals(TOKEN_2022_ATA, ix.associatedAddress());
        assertNotEquals(TOKEN_2022_ATA, SolanaAssociatedTokenAccount.deriveAddress(PAYER, MINT, CLASSIC));
        TxSignResult tx = ix.sign(NumericUtil.hexToBytes(KEY));
        assertEquals(V0_SIGNED, tx.getSignedTx());
        assertEquals("49ihmaSsnyoHb8UWvEhXURZ8UoPToZFYuHh5Cyco1efWpx5gw3Ac7w1CMqZRHQhAQGp9q5L39my5U2wmVm719b6b",
                tx.getTxHash());
    }

    @Test
    void verifiesRuntimeCurveRulesRatherThanSignaturePublicKeyRules() throws Exception {
        assertTrue(SolanaProgramAddresses.isOnCurve(new byte[32]));
        assertTrue(onCurve("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"));
        assertTrue(onCurve("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"));
        assertTrue(onCurve("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"));
        assertFalse(onCurve("efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"));
        assertTrue(onCurve("0100000000000000000000000000000000000000000000000000000000000080"));
        assertThrows(IllegalArgumentException.class, () -> SolanaProgramAddresses.isOnCurve(new byte[31]));
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] bitset = new byte[512];
        for (int i = 0; i < bitset.length; i++) {
            byte[] publicInput = sha256.digest(("Tokencore Solana public PDA curve check " + i).getBytes(StandardCharsets.UTF_8));
            bitset[i] = (byte) (SolanaProgramAddresses.isOnCurve(publicInput) ? 1 : 0);
        }
        assertEquals("73e1938041cef194a47906a276ff1ad852a61ebdab5322db20467882e3152320",
                NumericUtil.bytesToHex(sha256.digest(bitset)));
    }

    @Test
    void requiresExplicitProgramOwnerAndRejectsBadRoleOrSigner() {
        assertThrows(IllegalArgumentException.class,
                () -> SolanaAssociatedTokenAccount.deriveAddress(CLASSIC_ATA, MINT, CLASSIC));
        // SDK fixture requires skipping two on-curve bumps before bump 253 succeeds.
        assertEquals("AFBcK8kGQdZ5dpbM6jTLTnVCrHv9G4GW6uoXjtvA3ueJ",
                SolanaAssociatedTokenAccount.deriveAddress(CLASSIC_ATA, MINT, CLASSIC, true));
        assertThrows(IllegalArgumentException.class,
                () -> new SolanaAssociatedTokenAccount(CLASSIC_ATA, OWNER, MINT, BLOCKHASH,
                        CLASSIC, SolanaTransfer.Format.LEGACY, true));
        assertThrows(IllegalArgumentException.class,
                () -> new SolanaAssociatedTokenAccount(PAYER, OWNER, MINT, SYSTEM,
                        CLASSIC, SolanaTransfer.Format.LEGACY, false));
        assertThrows(IllegalArgumentException.class,
                () -> SolanaAssociatedTokenAccount.deriveAddress(OWNER, OWNER, CLASSIC));
        assertThrows(IllegalArgumentException.class,
                () -> SolanaAssociatedTokenAccount.deriveAddress(OWNER, SYSTEM, CLASSIC));
        assertThrows(IllegalArgumentException.class,
                () -> new SolanaAssociatedTokenAccount(PAYER, OWNER, MINT, BLOCKHASH,
                        CLASSIC, SolanaTransfer.Format.LEGACY, false).sign(new byte[32]));
    }

    @Test
    void existingAccountTransferConvenienceBuildsExactlyTheStandardCheckedInstruction() {
        SolanaTokenTransfer convenience = SolanaTokenTransfer.betweenExistingAssociatedAccounts(
                PAYER, OWNER, MINT, BigInteger.TEN, 6, BLOCKHASH, CLASSIC, SolanaTransfer.Format.LEGACY);
        SolanaTokenTransfer explicit = new SolanaTokenTransfer(PAYER,
                SolanaAssociatedTokenAccount.deriveAddress(PAYER, MINT, CLASSIC), CLASSIC_ATA,
                MINT, BigInteger.TEN, 6, BLOCKHASH, CLASSIC, SolanaTransfer.Format.LEGACY);
        assertArrayEquals(explicit.encodeUnsigned(), convenience.encodeUnsigned());
        assertThrows(IllegalArgumentException.class, () -> SolanaTokenTransfer.betweenExistingAssociatedAccounts(
                PAYER, PAYER, MINT, BigInteger.ONE, 6, BLOCKHASH, CLASSIC, SolanaTransfer.Format.LEGACY));
    }

    private static boolean onCurve(String hex) {
        return SolanaProgramAddresses.isOnCurve(NumericUtil.hexToBytes(hex));
    }
}
