package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.bitcoinj.params.TestNet3Params;
import org.consenlabs.tokencore.foundation.crypto.Secp256k1PrivateKey;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.*;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.consenlabs.tokencore.wallet.transaction.*;
import org.consenlabs.tokencore.wallet.validators.PrivateKeyValidator;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;

import static org.junit.jupiter.api.Assertions.*;

class Secp256k1PrivateKeyTest {
    private static final String ONE = "0000000000000000000000000000000000000000000000000000000000000001";
    private static final String N = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    private static final String LAST = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140";
    private static final String ZERO = "0000000000000000000000000000000000000000000000000000000000000000";

    @Test
    void roundTripsSec1EndpointsAndPreservesLegacyValidatorContract() {
        EthereumAddressCreator evm = new EthereumAddressCreator();
        for (String hex : new String[]{ONE, LAST}) {
            String prefixed = "0X" + hex;
            assertEquals(prefixed, new PrivateKeyValidator(prefixed).validate());
            assertArrayEquals(NumericUtil.hexToBytes(hex), PrivateKeyValidator.validatedBytes(prefixed));
            assertEquals(evm.fromPrivateKey(prefixed), evm.fromPrivateKey(NumericUtil.hexToBytes(hex)));
        }
        assertEquals("7e5f4552091a69125d5dfcb7b8c2659029395bdf", evm.fromPrivateKey(ONE));
        assertEquals("80c0dbf239224071c59dd8970ab9d542e3414ab2", evm.fromPrivateKey(LAST));
    }

    @Test
    void rejectsZeroOrderOutOfRangeAndAmbiguousHexWithoutModularReduction() {
        String aboveN = new BigInteger(N, 16).add(BigInteger.ONE).toString(16);
        for (String hex : new String[]{ZERO,N,aboveN,null,"-1","-" + ONE,"+" + ONE,ONE.substring(1),ONE+"0",
                " " + ONE,ONE + "\n",ONE.substring(0,63) + "１","0x" + N}) {
            assertEquals(Messages.PRIVATE_KEY_INVALID,
                    assertThrows(TokenException.class, () -> new PrivateKeyValidator(hex).validate()).getMessage());
        }
        for (byte[] key : new byte[][]{null,new byte[0],new byte[31],new byte[33],
                NumericUtil.hexToBytes(ZERO),NumericUtil.hexToBytes(N),NumericUtil.hexToBytes(aboveN)}) {
            assertThrows(IllegalArgumentException.class, () -> Secp256k1PrivateKey.validate(key));
            assertThrows(IllegalArgumentException.class, () -> new EthereumAddressCreator().fromPrivateKey(key));
            assertThrows(IllegalArgumentException.class, () -> new TronAddressCreator().fromPrivateKey(key));
            assertThrows(IllegalArgumentException.class, () -> new FilecoinAddressCreator().fromPrivateKey(key));
            assertThrows(IllegalArgumentException.class, () -> new CosmosAddressCreator("cosmos").fromPrivateKey(key));
            assertThrows(IllegalArgumentException.class, () -> EthereumSign.signDigest(new byte[32], key));
        }
    }

    @Test
    void rejectsInvalidScalarsAtTransactionAndTypedDataEntryPoints() throws Exception {
        BigInteger chain = BigInteger.valueOf(50);
        byte[] zero = NumericUtil.hexToBytes(ZERO);
        byte[] order = NumericUtil.hexToBytes(N);
        EthereumTransaction legacy = new EthereumTransaction(BigInteger.ZERO, BigInteger.ONE, BigInteger.valueOf(21000),
                Secp256k1InteropDriver.TO, BigInteger.ONE, "0x");
        Eip1559Transaction modern = new Eip1559Transaction(chain, BigInteger.ZERO, BigInteger.ONE, BigInteger.TEN,
                BigInteger.valueOf(21000), Secp256k1InteropDriver.TO, BigInteger.ONE, "0x");
        assertThrows(IllegalArgumentException.class, () -> legacy.sign(chain, order));
        assertThrows(IllegalArgumentException.class, () -> modern.sign(chain, zero));
        ObjectMapper mapper = new ObjectMapper();
        com.fasterxml.jackson.databind.JsonNode typed = mapper.readTree(
                "{\"types\":{\"EIP712Domain\":[],\"Fixture\":[]},\"primaryType\":\"Fixture\",\"domain\":{},\"message\":{}}");
        assertThrows(IllegalArgumentException.class, () -> TypedDataSigner.signTypedDataV4(typed, order));
        org.tron.trident.proto.Chain.Transaction tron = Secp256k1InteropDriver.tronUnsigned(new TronAddressCreator().fromPrivateKey(ONE));
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signPreparedTransaction(tron, order));
    }

    @Test
    void legacyBitcoinAddressEntryNowUsesTheFullValidatedProviderBoundary() {
        BitcoinAddressCreator legacy = new BitcoinAddressCreator(TestNet3Params.get());
        assertEquals("mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r", legacy.fromPrivateKey(ONE));
        assertThrows(IllegalArgumentException.class, () -> legacy.fromPrivateKey(N));
        assertDoesNotThrow(() -> legacy.fromPrivateKey(LAST));
    }
}
