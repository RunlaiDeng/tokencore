package org.consenlabs.tokencore.wallet.transaction;

import com.google.protobuf.ByteString;
import com.google.protobuf.TextFormat;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.tron.trident.core.ApiWrapper;
import org.tron.trident.core.transaction.BlockId;
import org.tron.trident.proto.Chain;
import org.tron.trident.proto.Contract;

import java.math.BigInteger;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

public class TronAmountTest {
    // Public demonstration scalar, used in local-create mode only; never broadcast.
    private static final String KEY = "0000000000000000000000000000000000000000000000000000000000000001";
    private static final String OWNER = "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC";
    private static final String RECIPIENT = "4100000000000000000000000000000000000000ab";
    private static final String TOKEN = "4100000000000000000000000000000000000000cd";
    private static final long FEE_LIMIT_SUN = 9_000_000L;
    private static final BigInteger UINT256_MAX = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE);

    @ParameterizedTest
    @ValueSource(strings = {"0", "9223372036854775807", "10000000000000000000",
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"})
    void publicApiEncodesFullExactAmountInARealLocallyBuiltTransaction(String decimal) throws Exception {
        BigInteger expected = new BigInteger(decimal);
        TronTransaction transfer = new TronTransaction(OWNER, RECIPIENT, TOKEN, expected);
        byte[] data = signedCalldata(transfer).toByteArray();
        assertEquals(68, data.length);
        assertEquals("a9059cbb", NumericUtil.bytesToHex(Arrays.copyOfRange(data, 0, 4)));
        assertEquals(RECIPIENT.substring(2), NumericUtil.bytesToHex(Arrays.copyOfRange(data, 16, 36)));
        assertEquals(expected, new BigInteger(1, Arrays.copyOfRange(data, 36, 68)));
    }

    @Test
    void longConstructorStillEncodesTheSameAmountAndRejectsNegative() throws Exception {
        TronTransaction original = new TronTransaction(OWNER, RECIPIENT, TOKEN, 42L);
        TronTransaction exact = new TronTransaction(OWNER, RECIPIENT, TOKEN, BigInteger.valueOf(42));
        assertEquals(signedCalldata(original), signedCalldata(exact));
        assertThrows(TokenException.class, () -> new TronTransaction(OWNER, RECIPIENT, TOKEN, -1L));
    }

    @Test
    void rejectsNullNegativeAndBeyondUint256AtConstruction() {
        for (BigInteger invalid : Arrays.asList(null, BigInteger.valueOf(-1), UINT256_MAX.add(BigInteger.ONE))) {
            assertThrows(IllegalArgumentException.class, () -> new TronTransaction(OWNER, RECIPIENT, TOKEN, invalid));
        }
    }

    @Test
    void mismatchedConstructorAndSignerRejectBeforeUnlock() {
        Wallet unopened = new Wallet(null) {
            @Override public Metadata getMetadata() { throw new AssertionError("Wrong transfer entered wallet"); }
        };
        TronTransaction nativePayment = new TronTransaction(OWNER, RECIPIENT, 1L);
        TronTransaction trc10 = new TronTransaction(OWNER, RECIPIENT, 1_000_001, 1);
        TronTransaction trc20 = new TronTransaction(OWNER, RECIPIENT, TOKEN, UINT256_MAX);
        assertThrows(IllegalArgumentException.class, () -> nativePayment.signTrc10Transaction("local", "", unopened));
        assertThrows(IllegalArgumentException.class,
                () -> nativePayment.signTrc20Transaction("local", "", unopened, FEE_LIMIT_SUN));
        assertThrows(IllegalArgumentException.class, () -> trc10.signTransaction("local", "", unopened));
        assertThrows(IllegalArgumentException.class, () -> trc10.signTrc20Transaction("local", "", unopened));
        assertThrows(IllegalArgumentException.class, () -> trc20.signTransaction("local", "", unopened));
        assertThrows(IllegalArgumentException.class, () -> trc20.signTrc10Transaction("local", "", unopened));
    }

    static ByteString signedCalldata(TronTransaction transfer) throws Exception {
        ApiWrapper sdk = new ApiWrapper("127.0.0.1:1", "127.0.0.1:1", KEY);
        try {
            byte[] blockHash = new byte[32];
            blockHash[14] = 52;
            sdk.enableLocalCreate(new BlockId(blockHash, 1234), System.currentTimeMillis() + 60_000);
            TxSignResult signed = transfer.setClient(sdk).signTrc20Transaction("local", "", wallet(), FEE_LIMIT_SUN);
            Chain.Transaction.Builder decoded = Chain.Transaction.newBuilder();
            TextFormat.getParser().merge(signed.getSignedTx(), decoded);
            assertEquals(1, decoded.getSignatureCount());
            assertEquals(FEE_LIMIT_SUN, decoded.getRawData().getFeeLimit());
            Contract.TriggerSmartContract intent = decoded.getRawData().getContract(0).getParameter()
                    .unpack(Contract.TriggerSmartContract.class);
            assertEquals(ApiWrapper.parseAddress(OWNER), intent.getOwnerAddress());
            assertEquals(ApiWrapper.parseAddress(TOKEN), intent.getContractAddress());
            return intent.getData();
        } finally {
            sdk.close();
        }
    }

    /** Standalone driver for the independent Ethers ABI check, with public test fixtures only. */
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Expected one decimal fixture amount");
        TronTransaction transfer = new TronTransaction(OWNER, RECIPIENT, TOKEN, new BigInteger(args[0]));
        System.out.println(NumericUtil.bytesToHex(signedCalldata(transfer).toByteArray()));
    }

    private static Wallet wallet() {
        return new Wallet(null) {
            @Override public Metadata getMetadata() {
                Metadata metadata = new Metadata();
                metadata.setChainType(ChainType.TRON);
                return metadata;
            }
            @Override public String getAddress() { return OWNER; }
            @Override public byte[] decryptMainKey(String password) { return NumericUtil.hexToBytes(KEY); }
        };
    }
}
