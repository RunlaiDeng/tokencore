package org.consenlabs.tokencore.wallet.transaction;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Properties;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.keystore.V3Keystore;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.Network;
import org.junit.jupiter.api.Test;

import static org.consenlabs.tokencore.wallet.transaction.SolanaTokenTransfer.Program.TOKEN_2022_NO_EXTRA_ACCOUNTS;
import static org.consenlabs.tokencore.wallet.transaction.SolanaTokenTransfer.Program.TOKEN_PROGRAM;
import static org.consenlabs.tokencore.wallet.transaction.SolanaTransfer.Format.LEGACY;
import static org.consenlabs.tokencore.wallet.transaction.SolanaTransfer.Format.V0_STATIC_ACCOUNTS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SolanaTokenTransferTest {
    private static final BigInteger AMOUNT = new BigInteger("18446744073709551610");

    @Test
    void matchesOfficialSplTokenAmountDecimalAndEnvelopeForBothPrograms() throws IOException {
        Properties p = fixture();
        compare(p, TOKEN_PROGRAM, LEGACY, "classic_legacy");
        compare(p, TOKEN_PROGRAM, V0_STATIC_ACCOUNTS, "classic_v0");
        compare(p, TOKEN_2022_NO_EXTRA_ACCOUNTS, LEGACY, "token22_legacy");
        compare(p, TOKEN_2022_NO_EXTRA_ACCOUNTS, V0_STATIC_ACCOUNTS, "token22_v0");
    }

    @Test
    void signsFromExistingLocalSeedWallet() throws IOException {
        Properties p = fixture();
        Metadata metadata = new Metadata();
        metadata.setChainType(ChainType.SOLANA);
        metadata.setSource(Metadata.FROM_PRIVATE);
        metadata.setNetwork(Network.TESTNET);
        String password = "offline-test-fixture-only";
        Wallet wallet = new Wallet(V3Keystore.create(metadata, password, NumericUtil.bytesToHex(seed())));
        assertEquals(p.getProperty("classic_legacy"), transfer(p, TOKEN_PROGRAM, LEGACY)
                .signTransaction("SOLANA", password, wallet).getSignedTx());
    }

    @Test
    void rejectsWrongAuthorityAmbiguousAccountsAndInvalidAmounts() throws IOException {
        Properties p = fixture();
        assertThrows(IllegalArgumentException.class, () -> transfer(p, TOKEN_PROGRAM, LEGACY).sign(new byte[32]));
        assertThrows(IllegalArgumentException.class, () -> new SolanaTokenTransfer(
                p.getProperty("payer"), p.getProperty("source"), p.getProperty("source"),
                p.getProperty("mint"), AMOUNT, 6, p.getProperty("blockhash"), TOKEN_PROGRAM, LEGACY));
        assertThrows(IllegalArgumentException.class, () -> new SolanaTokenTransfer(
                p.getProperty("payer"), p.getProperty("source"), p.getProperty("destination"),
                p.getProperty("mint"), AMOUNT, 256, p.getProperty("blockhash"), TOKEN_PROGRAM, LEGACY));
        assertThrows(IllegalArgumentException.class, () -> new SolanaTokenTransfer(
                p.getProperty("payer"), p.getProperty("source"), p.getProperty("destination"),
                p.getProperty("mint"), BigInteger.ONE.shiftLeft(64), 6, p.getProperty("blockhash"), TOKEN_PROGRAM, LEGACY));
    }

    private static void compare(Properties p, SolanaTokenTransfer.Program program, SolanaTransfer.Format format,
            String property) {
        TxSignResult signed = transfer(p, program, format).sign(seed());
        assertEquals(p.getProperty(property), signed.getSignedTx());
        assertEquals(p.getProperty(property + "_signature"), signed.getTxHash());
    }

    private static SolanaTokenTransfer transfer(Properties p, SolanaTokenTransfer.Program program,
            SolanaTransfer.Format format) {
        return new SolanaTokenTransfer(p.getProperty("payer"), p.getProperty("source"), p.getProperty("destination"),
                p.getProperty("mint"), AMOUNT, 6, p.getProperty("blockhash"), program, format);
    }

    private static byte[] seed() {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte)42);
        return key;
    }

    private static Properties fixture() throws IOException {
        // Source: @solana/spl-token 0.4.15 + @solana/web3.js 1.98.4, synthetic seed and state.
        Properties p = new Properties();
        try (InputStream in = SolanaTokenTransferTest.class.getResourceAsStream("/solana-token-reference.properties")) {
            p.load(in);
        }
        return p;
    }
}
