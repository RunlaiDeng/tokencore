package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigInteger;
import org.consenlabs.tokencore.wallet.address.CosmosAddressCreator;

/** Offline Cosmos SDK bank MsgSend using a single standard secp256k1 signer and SIGN_MODE_DIRECT. */
public final class CosmosBankSend {
    private final CosmosDirectSigner signer;
    private final String sender;
    private final String recipient;
    private final String denom;
    private final BigInteger amount;

    public CosmosBankSend(String prefix, String chainId, String sender, String recipient,
                          String denom, BigInteger amount, String feeDenom, BigInteger fee,
                          BigInteger accountNumber, BigInteger sequence, BigInteger gas,
                          String memo, BigInteger timeoutHeight) {
        new CosmosAddressCreator(prefix).decodeAddress(recipient);
        this.sender = sender;
        this.recipient = recipient;
        this.denom = CosmosDirectSigner.validateDenom(denom);
        this.amount = CosmosDirectSigner.validateAmount("amount", amount, true);
        this.signer = new CosmosDirectSigner(prefix, chainId, sender, feeDenom, fee,
                accountNumber, sequence, gas, memo, timeoutHeight);
    }

    /** Returns the base64 TxRaw and its uppercase SHA-256 transaction hash. */
    public TxSignResult sign(String expectedChainId, byte[] privateKey) {
        byte[] send = CosmosDirectSigner.proto(output -> {
            output.writeString(1, sender);
            output.writeString(2, recipient);
            output.writeByteArray(3, CosmosDirectSigner.coin(denom, amount));
        });
        return signer.sign("/cosmos.bank.v1beta1.MsgSend", send, expectedChainId, privateKey);
    }
}
