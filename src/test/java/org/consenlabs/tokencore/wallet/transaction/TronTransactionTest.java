package org.consenlabs.tokencore.wallet.transaction;

import com.google.protobuf.Any;
import com.google.protobuf.ByteString;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.junit.jupiter.api.Test;
import org.tron.trident.proto.Chain;
import org.tron.trident.proto.Contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TronTransactionTest {
    @Test
    void signsPreparedTransferWithoutNodeAndPreservesRawBytes() throws Exception {
        // Public scalar-1 fixture and synthetic block reference/timestamps; never broadcast.
        byte[] key = NumericUtil.hexToBytes("0000000000000000000000000000000000000000000000000000000000000001");
        Contract.TransferContract transfer = Contract.TransferContract.newBuilder()
                .setOwnerAddress(ByteString.copyFrom(NumericUtil.hexToBytes("417e5f4552091a69125d5dfcb7b8c2659029395bdf")))
                .setToAddress(ByteString.copyFrom(NumericUtil.hexToBytes("411212121212121212121212121212121212121212")))
                .setAmount(1000L)
                .build();
        Chain.Transaction.raw raw = Chain.Transaction.raw.newBuilder()
                .setRefBlockBytes(ByteString.copyFrom(new byte[] {0, 42}))
                .setRefBlockHash(ByteString.copyFrom(new byte[8]))
                .setTimestamp(1_700_000_000_000L)
                .setExpiration(1_700_000_060_000L)
                .addContract(Chain.Transaction.Contract.newBuilder()
                        .setType(Chain.Transaction.Contract.ContractType.TransferContract)
                        .setParameter(Any.pack(transfer)))
                .build();
        Chain.Transaction unsigned = Chain.Transaction.newBuilder().setRawData(raw).build();
        TxSignResult result = TronTransaction.signPreparedTransaction(unsigned, key);
        Chain.Transaction signed = Chain.Transaction.parseFrom(NumericUtil.hexToBytes(result.getSignedTx()));

        assertEquals(raw, signed.getRawData());
        assertEquals(0, unsigned.getSignatureCount());
        assertEquals(1, signed.getSignatureCount());
        assertEquals(65, signed.getSignature(0).size());
        assertEquals(NumericUtil.bytesToHex(Hash.sha256(raw.toByteArray())), result.getTxHash());
        assertThrows(IllegalArgumentException.class, () -> TronTransaction.signPreparedTransaction(signed, key));
    }
}
