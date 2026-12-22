package org.consenlabs.tokencore.wallet.transaction;


import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.spongycastle.util.encoders.Hex;
import org.tron.trident.abi.FunctionEncoder;
import org.tron.trident.abi.TypeReference;
import org.tron.trident.abi.datatypes.Address;
import org.tron.trident.abi.datatypes.Bool;
import org.tron.trident.abi.datatypes.Function;
import org.tron.trident.abi.datatypes.generated.Uint256;
import org.tron.trident.core.ApiWrapper;
import org.tron.trident.core.exceptions.IllegalException;
import org.tron.trident.core.key.KeyPair;
import com.google.protobuf.ByteString;
import org.tron.trident.proto.Chain;
import org.tron.trident.proto.Contract;
import org.tron.trident.proto.Response;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import java.util.Objects;


/**
 * Legacy node-assisted transaction creation and local signing. For an air-gapped signer use
 * {@link #signPreparedTransaction(Chain.Transaction, byte[])} instead.
 */
public class TronTransaction implements TransactionSigner {

    private final static long DUST_THRESHOLD = 0;

    public TronTransaction(String from, String to, long amount) {
        this.from = from;
        this.to = to;
        this.amount = amount;
        if (amount < DUST_THRESHOLD) {
            throw new TokenException(Messages.AMOUNT_LESS_THAN_MINIMUM);
        }
    }

    public TronTransaction(String from, String to, int tokenId, long amount) {
        this.from = from;
        this.to = to;
        this.tokenId = tokenId;
        this.amount = amount;
        if (amount < DUST_THRESHOLD) {
            throw new TokenException(Messages.AMOUNT_LESS_THAN_MINIMUM);
        }
    }

    public TronTransaction(String from, String to, String contractAddress, long amount) {
        this.from = from;
        this.to = to;
        this.contractAddress = contractAddress;
        this.amount = amount;
        if (amount < DUST_THRESHOLD) {
            throw new TokenException(Messages.AMOUNT_LESS_THAN_MINIMUM);
        }
    }

    private String from;

    private String to;

    private long amount;

    private int tokenId;

    private String contractAddress;

    private volatile ApiWrapper client;

    public TronTransaction setClient(ApiWrapper client) {
        this.client = client;
        return this;
    }

    private ApiWrapper getClient() {
        if (client == null) {
            synchronized (this) {
                if (client == null) {
                    client = ApiWrapper.ofMainnet("");
                }
            }
        }
        return client;
    }

    @Override
    public TxSignResult signTransaction(String chainId, String password, Wallet wallet) {
        String hexPrivateKey = wallet.exportPrivateKey(password);
        KeyPair keyPair = new KeyPair(hexPrivateKey);
        try {
            ApiWrapper api = getClient();
            Response.TransactionExtention txnExt = api.transfer(from, to, amount);
            Chain.Transaction signedTransaction = api.signTransaction(txnExt, keyPair);
            String txid = Hex.toHexString(txnExt.getTxid().toByteArray());
            return new TxSignResult(signedTransaction.toString(), txid);
        } catch (IllegalException e) {
            throw new TokenException("Tron sign failed", e);
        }
    }

    public TxSignResult signTrc10Transaction(String chainId, String password, Wallet wallet) {
        String hexPrivateKey = wallet.exportPrivateKey(password);
        KeyPair keyPair = new KeyPair(hexPrivateKey);
        try {
            ApiWrapper api = getClient();
            Response.TransactionExtention txnExt = api.transferTrc10(from, to, tokenId, amount);
            Chain.Transaction signedTransaction = api.signTransaction(txnExt, keyPair);
            String txid = Hex.toHexString(txnExt.getTxid().toByteArray());
            return new TxSignResult(signedTransaction.toString(), txid);
        } catch (IllegalException e) {
            throw new TokenException("Tron TRC10 sign failed", e);
        }
    }

    public TxSignResult signTrc20Transaction(String chainId, String password, Wallet wallet) {
        String hexPrivateKey = wallet.exportPrivateKey(password);
        KeyPair keyPair = new KeyPair(hexPrivateKey);

        Function trc20Transfer = new Function("transfer",
                Arrays.asList(new Address(to),
                        new Uint256(BigInteger.valueOf(amount))),
                Collections.singletonList(new TypeReference<Bool>() {
                }));

        String encodedHex = FunctionEncoder.encode(trc20Transfer);

        Contract.TriggerSmartContract trigger =
                Contract.TriggerSmartContract.newBuilder()
                        .setOwnerAddress(ApiWrapper.parseAddress(from))
                        .setContractAddress(ApiWrapper.parseAddress(contractAddress))
                        .setData(ApiWrapper.parseHex(encodedHex))
                        .build();

        ApiWrapper api = getClient();
        Response.TransactionExtention txnExt = api.blockingStub.triggerContract(trigger);
        String txid = Hex.toHexString(txnExt.getTxid().toByteArray());
        Chain.Transaction signedTxn = api.signTransaction(txnExt, keyPair);

        return new TxSignResult(signedTxn.toString(), txid);
    }


    /**
     * Signs a reviewed, prepared single-contract transaction with the official SDK, without a
     * node connection or a broadcast. The caller must verify the contract, amounts, fee and
     * reference block against its approved intent before calling. Returns serialized protobuf
     * hex and the hash of the raw transaction data, both without a 0x prefix.
     */
    public static TxSignResult signPreparedTransaction(Chain.Transaction unsigned, byte[] privateKey) {
        Objects.requireNonNull(unsigned, "unsigned");
        if (!unsigned.hasRawData() || unsigned.getRawData().getContractCount() != 1
                || unsigned.getSignatureCount() != 0) {
            throw new IllegalArgumentException("Expected an unsigned, single-contract TRON transaction");
        }
        if (privateKey == null || privateKey.length != 32) {
            throw new IllegalArgumentException("TRON private key must be 32 bytes");
        }
        byte[] hash = ApiWrapper.calculateTransactionHash(unsigned);
        KeyPair keyPair = new KeyPair(Hex.toHexString(privateKey));
        byte[] signature = KeyPair.signTransaction(hash, keyPair);
        Chain.Transaction signed = unsigned.toBuilder().addSignature(ByteString.copyFrom(signature)).build();
        return new TxSignResult(Hex.toHexString(signed.toByteArray()), Hex.toHexString(hash));
    }
}
