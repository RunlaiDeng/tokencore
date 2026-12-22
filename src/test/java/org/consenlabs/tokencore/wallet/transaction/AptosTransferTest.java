package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.AptosAddressCreator;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AptosTransferTest {
    // @aptos-labs/ts-sdk 8.0.2, offline chain ID 42 and public synthetic seed.
    private static final String KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private static final String FROM = "0xdeb6bc1848ba9de44f8ebd4009dd666fe46ac921246500c18476dd1b96f1cb3a";
    private static final String RAW = "3ra8GEi6neRPjr1ACd1mb+RqySEkZQDBhHbdG5bxyzoJAAAAAAAAAAIAAAAAAAAA"
            + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ1hcHRvc19hY2NvdW50CHRyYW5zZmVyAAIgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            + "AAAAAAAA/u0IFc1bBwAAAADQBwAAAAAAAGQAAAAAAAAAe/FTZQAAAAAq";

    @Test
    void matchesOfficialAptosSdkRawSignedAndTransactionHash() {
        byte[] seed = NumericUtil.hexToBytes(KEY);
        assertEquals(FROM, new AptosAddressCreator().fromPrivateKey(seed));
        AptosTransfer tx = tx(BigInteger.valueOf(123456789));
        assertEquals(RAW, Base64.getEncoder().encodeToString(tx.encodeUnsigned()));
        TxSignResult signed = tx.sign(42, seed);
        assertEquals(RAW + "ACADoQe/884Qvh1w3RjnS8CZZ+TWMJulDV8d3IZkElUxuEAJR4RsvgA/IJOXU25BGO1GDU7SHCKytEeXrg9CGRpL4Y7zqj5BNSgHhlNiua1J2JQZ616VbgK0T8Xr9aaBw/4P",
                signed.getSignedTx());
        assertEquals("0x4d4bdc97d446fbf3fcd3c668efba647c16f6802677442e94ccf4208dedb768bc", signed.getTxHash());
    }

    @Test
    void rejectsImplicitChainAndWrongSignerOrOverflow() {
        byte[] seed = NumericUtil.hexToBytes(KEY);
        assertThrows(IllegalArgumentException.class, () -> tx(BigInteger.ONE).sign(41, seed));
        assertThrows(IllegalArgumentException.class, () -> tx(BigInteger.ONE).sign(42, new byte[32]));
        assertThrows(IllegalArgumentException.class, () -> tx(BigInteger.ONE.shiftLeft(64)));
    }

    private static AptosTransfer tx(BigInteger amount) {
        return new AptosTransfer(FROM, "0xfeed", amount, BigInteger.valueOf(9), BigInteger.valueOf(2000),
                BigInteger.valueOf(100), BigInteger.valueOf(1700000123), 42);
    }
}
