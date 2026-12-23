package org.consenlabs.tokencore.wallet.transaction;

import com.google.protobuf.Any;
import com.google.protobuf.ByteString;
import com.google.protobuf.TextFormat;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.junit.jupiter.api.Test;
import org.tron.trident.core.ApiWrapper;
import org.tron.trident.core.key.KeyPair;
import org.tron.trident.core.transaction.BlockId;
import org.tron.trident.proto.Chain;
import org.tron.trident.proto.Contract;
import org.tron.trident.proto.Response;

import static org.junit.jupiter.api.Assertions.*;

class TronIntentTest {
    // Public demonstration scalar, strictly offline and never broadcast.
    private static final String KEY = "0000000000000000000000000000000000000000000000000000000000000001";
    private static final String OWNER = "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC";
    private static final String RECIPIENT = "4100000000000000000000000000000000000000ab";
    private static final String TOKEN = "4100000000000000000000000000000000000000cd";
    private static final long FEE = 17_000_000L;
    private static final String ABI = "a9059cbb"
            + "00000000000000000000000000000000000000000000000000000000000000ab"
            + "000000000000000000000000000000000000000000000000000000000000002a";

    @Test
    void publicExplicitFeeApiBuildsAndSignsUsingRealSdkInLocalCreateMode() throws Exception {
        ApiWrapper sdk = new ApiWrapper("127.0.0.1:1", "127.0.0.1:1", KEY);
        try {
            byte[] blockHash = new byte[32];
            blockHash[14] = 52;
            sdk.enableLocalCreate(new BlockId(blockHash, 1200), System.currentTimeMillis() + 60_000);
            TronTransaction transfer = new TronTransaction(OWNER, "0X" + RECIPIENT, TOKEN, 42).setClient(sdk);
            TxSignResult signed = transfer.signTrc20Transaction("legacy-unused", "local-demo", wallet(), FEE);
            Chain.Transaction.Builder decoded = Chain.Transaction.newBuilder();
            TextFormat.getParser().merge(signed.getSignedTx(), decoded);
            assertEquals(FEE, decoded.getRawData().getFeeLimit());
            assertEquals(intent(), decoded.getRawData().getContract(0).getParameter()
                    .unpack(Contract.TriggerSmartContract.class));
            assertEquals(1, decoded.getSignatureCount());
            assertEquals(65, decoded.getSignature(0).size());
            assertEquals(NumericUtil.bytesToHex(ApiWrapper.calculateTransactionHash(decoded.build())), signed.getTxHash());
            assertThrows(IllegalArgumentException.class,
                    () -> transfer.signTrc20Transaction("legacy-unused", "local-demo", null, 0));
        } finally {
            sdk.close();
        }
    }

    @Test
    void validatedResponseUsesTheRawHashAndPreservesCompatibilityOutput() throws Exception {
        KeyPair signer = new KeyPair(KEY);
        Contract.TriggerSmartContract intent = intent();
        Response.TransactionExtention response = response(0, intent);
        TxSignResult result = TronTransaction.signMatchingTrc20(response, intent, 0, signer);
        Chain.Transaction.Builder decoded = Chain.Transaction.newBuilder();
        TextFormat.getParser().merge(result.getSignedTx(), decoded);
        assertEquals(response.getTransaction().getRawData(), decoded.getRawData());
        assertEquals(1, decoded.getSignatureCount());
        assertEquals(65, decoded.getSignature(0).size());
        assertEquals(NumericUtil.bytesToHex(ApiWrapper.calculateTransactionHash(decoded.build())), result.getTxHash());
    }

    @Test
    void missingUnsuccessfulInconsistentOrOutOfScopeDataFailsClosed() {
        KeyPair signer = new KeyPair(KEY);
        Contract.TriggerSmartContract intent = intent();
        Response.TransactionExtention valid = response(FEE, intent);
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signMatchingTrc20(
                Response.TransactionExtention.getDefaultInstance(), intent, FEE, signer));
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signMatchingTrc20(
                valid.toBuilder().setResult(Response.TransactionReturn.getDefaultInstance()).build(), intent, FEE, signer));
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signMatchingTrc20(
                valid.toBuilder().clearTxid().build(), intent, FEE, signer));
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signMatchingTrc20(
                valid, intent, FEE - 1, signer));
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signMatchingTrc20(
                valid, intent, 0, signer));
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signMatchingTrc20(
                valid, intent.toBuilder().clearData().build(), FEE, signer));
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signMatchingTrc20(
                valid, intent.toBuilder().clearContractAddress().build(), FEE, signer));
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signMatchingTrc20(
                valid, intent.toBuilder().clearOwnerAddress().build(), FEE, signer));
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signMatchingTrc20(
                valid, intent.toBuilder().setCallValue(1).build(), FEE, signer));
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signMatchingTrc20(
                valid, intent.toBuilder().setCallTokenValue(1).build(), FEE, signer));
    }

    private static Contract.TriggerSmartContract intent() {
        return Contract.TriggerSmartContract.newBuilder()
                .setOwnerAddress(ApiWrapper.parseAddress(OWNER))
                .setContractAddress(ApiWrapper.parseAddress(TOKEN))
                .setData(ByteString.copyFrom(NumericUtil.hexToBytes(ABI)))
                .build();
    }

    private static Response.TransactionExtention response(long fee, Contract.TriggerSmartContract intent) {
        Chain.Transaction raw = Chain.Transaction.newBuilder().setRawData(Chain.Transaction.raw.newBuilder()
                .setFeeLimit(fee)
                .addContract(Chain.Transaction.Contract.newBuilder()
                        .setType(Chain.Transaction.Contract.ContractType.TriggerSmartContract)
                        .setParameter(Any.pack(intent)))).build();
        return Response.TransactionExtention.newBuilder().setTransaction(raw)
                .setResult(Response.TransactionReturn.newBuilder().setResult(true))
                .setTxid(ByteString.copyFrom(ApiWrapper.calculateTransactionHash(raw))).build();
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
