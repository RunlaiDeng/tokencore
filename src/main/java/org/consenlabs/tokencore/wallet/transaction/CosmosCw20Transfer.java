package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import org.consenlabs.tokencore.wallet.address.CosmosAddressCreator;

/**
 * Bounded offline CosmWasm CW20 Transfer using a single standard secp256k1
 * Cosmos SDK SIGN_MODE_DIRECT signer. No arbitrary execution or native funds.
 */
public final class CosmosCw20Transfer {
    public static final String TYPE_URL = "/cosmwasm.wasm.v1.MsgExecuteContract";

    private final CosmosDirectSigner signer;
    private final String sender, tokenContract, recipient;
    private final BigInteger tokenAmount;

    /**
     * Caller must independently establish that the reviewed contract implements compatible CW20
     * Transfer, and that recipient is the intended ordinary 20-byte account on that consensus
     * chain. Syntax cannot prove an actual contract or account exists. Amount is positive raw
     * Uint128 units: no decimals, price conversion, token discovery or attached bank coins.
     * Native fee, account sequence, gas and timeout are explicit caller-reviewed terms.
     */
    public CosmosCw20Transfer(String prefix, String chainId, String sender, String tokenContract,
            String recipient, BigInteger tokenAmount, String feeDenom, BigInteger fee,
            BigInteger accountNumber, BigInteger sequence, BigInteger gas, String memo, BigInteger timeoutHeight) {
        CosmosAddressCreator addresses = new CosmosAddressCreator(prefix);
        addresses.decodeAddress(sender);
        addresses.decodeAddress(recipient);
        addresses.decodeContractAddress(tokenContract);
        if (tokenContract.equals(sender) || tokenContract.equals(recipient)) {
            throw new IllegalArgumentException("CW20 token contract is not a recipient or signing account");
        }
        if (tokenAmount == null || tokenAmount.signum() <= 0 || tokenAmount.bitLength() > 128) {
            throw new IllegalArgumentException("CW20 amount must be positive Uint128 raw token units");
        }
        this.sender = sender;
        this.tokenContract = tokenContract;
        this.recipient = recipient;
        this.tokenAmount = tokenAmount;
        this.signer = new CosmosDirectSigner(prefix, chainId, sender, feeDenom, fee,
                accountNumber, sequence, gas, memo, timeoutHeight);
    }

    public String getTokenContract() { return tokenContract; }
    public String getRecipient() { return recipient; }
    public BigInteger getTokenAmount() { return tokenAmount; }

    /** Fixed transfer JSON. Recipient syntax and integer amount were validated before construction. */
    public byte[] encodeExecuteJson() {
        return ("{\"transfer\":{\"recipient\":\"" + recipient + "\",\"amount\":\"" + tokenAmount + "\"}}")
                .getBytes(StandardCharsets.UTF_8);
    }

    /** Encodes MsgExecuteContract's protobuf value, without its enclosing Any or native funds. */
    public byte[] encodeMessage() {
        return CosmosDirectSigner.proto(output -> {
            output.writeString(1, sender);
            output.writeString(2, tokenContract);
            output.writeByteArray(3, encodeExecuteJson());
            // Reserved field 4 and repeated bank coins (funds field 5) are not emitted.
        });
    }

    /** Returns base64 TxRaw and uppercase SHA-256 Tx hash for the explicitly expected chain ID. */
    public TxSignResult sign(String expectedChainId, byte[] privateKey) {
        return signer.sign(TYPE_URL, encodeMessage(), expectedChainId, privateKey);
    }
}
