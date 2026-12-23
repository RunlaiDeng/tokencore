package org.consenlabs.tokencore.wallet.transaction;


import org.consenlabs.tokencore.foundation.crypto.Secp256k1PrivateKey;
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
import com.google.protobuf.Any;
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
 * {@link #signPreparedTransaction(Chain.Transaction, byte[])} instead. The legacy {@code chainId}
 * parameter does not bind a TRON transaction to an EVM-style chain ID; the caller must select
 * the correct trusted TRON RPC endpoint.
 */
public class TronTransaction implements TransactionSigner {

    private enum TransferType { TRX, TRC10, TRC20 }

    private final TransferType type;
    private final String from;
    private final String to;
    private final BigInteger amount;
    private final int tokenId;
    private final String contractAddress;

    public TronTransaction(String from, String to, long amount) {
        this(TransferType.TRX, from, to, checkedLegacyAmount(amount), 0, null);
    }

    public TronTransaction(String from, String to, int tokenId, long amount) {
        this(TransferType.TRC10, from, to, checkedLegacyAmount(amount), tokenId, null);
    }

    public TronTransaction(String from, String to, String contractAddress, long amount) {
        this(TransferType.TRC20, from, to, checkedLegacyAmount(amount), 0, contractAddress);
    }

    /**
     * A TRC-20 transfer with an exact unsigned 256-bit amount in the token's
     * smallest units. This does not apply a decimals conversion.
     */
    public TronTransaction(String from, String to, String contractAddress, BigInteger amount) {
        this(TransferType.TRC20, from, to, checkedTrc20Amount(amount), 0, contractAddress);
    }

    private TronTransaction(TransferType type, String from, String to, BigInteger amount,
                            int tokenId, String contractAddress) {
        this.type = type;
        this.from = from;
        this.to = to;
        this.amount = amount;
        this.tokenId = tokenId;
        this.contractAddress = contractAddress;
    }

    private static BigInteger checkedLegacyAmount(long amount) {
        if (amount < 0) {
            throw new TokenException(Messages.AMOUNT_LESS_THAN_MINIMUM);
        }
        return BigInteger.valueOf(amount);
    }

    private static BigInteger checkedTrc20Amount(BigInteger amount) {
        if (amount == null || amount.signum() < 0 || amount.bitLength() > 256) {
            throw new IllegalArgumentException("TRC-20 amount must fit uint256 in token base units");
        }
        return amount;
    }

    private void requireType(TransferType expected) {
        if (type != expected) {
            throw new IllegalArgumentException("TRON signing method does not match the requested transfer type");
        }
    }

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
        requireType(TransferType.TRX);
        KeyPair keyPair = WalletSigningIdentity.requireTronKey(wallet, password, from);
        try {
            ApiWrapper api = getClient();
            Response.TransactionExtention txnExt = api.transfer(keyPair.toBase58CheckAddress(), to, amount.longValueExact());
            Chain.Transaction signedTransaction = api.signTransaction(txnExt, keyPair);
            String txid = Hex.toHexString(txnExt.getTxid().toByteArray());
            return new TxSignResult(signedTransaction.toString(), txid);
        } catch (IllegalException e) {
            throw new TokenException("Tron sign failed", e);
        }
    }

    public TxSignResult signTrc10Transaction(String chainId, String password, Wallet wallet) {
        requireType(TransferType.TRC10);
        KeyPair keyPair = WalletSigningIdentity.requireTronKey(wallet, password, from);
        try {
            ApiWrapper api = getClient();
            Response.TransactionExtention txnExt = api.transferTrc10(keyPair.toBase58CheckAddress(), to, tokenId, amount.longValueExact());
            Chain.Transaction signedTransaction = api.signTransaction(txnExt, keyPair);
            String txid = Hex.toHexString(txnExt.getTxid().toByteArray());
            return new TxSignResult(signedTransaction.toString(), txid);
        } catch (IllegalException e) {
            throw new TokenException("Tron TRC10 sign failed", e);
        }
    }

    /**
     * Legacy node-assisted transfer without an explicit Energy fee limit. The response must
     * preserve the requested TRC-20 transfer and leave its fee limit at zero. For an explicit
     * Energy budget use the overload accepting a fee limit in sun.
     */
    @Deprecated
    public TxSignResult signTrc20Transaction(String chainId, String password, Wallet wallet) {
        requireType(TransferType.TRC20);
        KeyPair keyPair = WalletSigningIdentity.requireTronKey(wallet, password, from);
        Contract.TriggerSmartContract intent = trc20Intent(keyPair);
        Response.TransactionExtention response = getClient().blockingStub.triggerContract(intent);
        return signMatchingTrc20(response, intent, 0, keyPair);
    }

    /**
     * Builds the exact transfer through Trident, with the caller's fee limit in sun. The RPC
     * still supplies network context unless Trident is configured for local creation. The return
     * format matches the legacy method; this signs locally and does not broadcast.
     */
    public TxSignResult signTrc20Transaction(String chainId, String password, Wallet wallet, long feeLimitSun) {
        requireType(TransferType.TRC20);
        if (feeLimitSun <= 0) {
            throw new IllegalArgumentException("TRC-20 fee limit in sun must be positive");
        }
        KeyPair keyPair = WalletSigningIdentity.requireTronKey(wallet, password, from);
        Contract.TriggerSmartContract intent = trc20Intent(keyPair);
        final Response.TransactionExtention response;
        try {
            response = getClient().triggerContract(
                    keyPair.toBase58CheckAddress(), Hex.toHexString(intent.getContractAddress().toByteArray()),
                    Hex.toHexString(intent.getData().toByteArray()), 0, 0, null, feeLimitSun);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new TokenException("Tron TRC20 transaction creation failed", e);
        }
        return signMatchingTrc20(response, intent, feeLimitSun, keyPair);
    }

    private Contract.TriggerSmartContract trc20Intent(KeyPair keyPair) {
        // Solidity ABI takes the 20-byte address, without TRON's network prefix.
        ByteString recipient = WalletSigningIdentity.tronAddress(to).substring(1);
        Function transfer = new Function("transfer",
                Arrays.asList(new Address(new BigInteger(1, recipient.toByteArray())),
                        new Uint256(amount)),
                Collections.singletonList(new TypeReference<Bool>() {}));
        return Contract.TriggerSmartContract.newBuilder()
                .setOwnerAddress(WalletSigningIdentity.tronAddress(keyPair.toBase58CheckAddress()))
                .setContractAddress(WalletSigningIdentity.tronAddress(contractAddress))
                .setData(ApiWrapper.parseHex(FunctionEncoder.encode(transfer)))
                .build();
    }

    static TxSignResult signMatchingTrc20(Response.TransactionExtention response,
            Contract.TriggerSmartContract intent, long exactFeeLimitSun, KeyPair keyPair) {
        if (response == null || !response.hasTransaction() || !response.getResult().getResult()) {
            throw new IllegalArgumentException("Expected a successful TRC-20 construction response");
        }
        Chain.Transaction tx = response.getTransaction();
        Chain.Transaction.raw raw = tx.getRawData();
        if (!tx.hasRawData() || raw.getContractCount() != 1 || tx.getSignatureCount() != 0
                || tx.getRetCount() != 0 || raw.getFeeLimit() != exactFeeLimitSun
                || raw.getAuthsCount() != 0 || !raw.getData().isEmpty() || !raw.getScripts().isEmpty()
                || !tx.getUnknownFields().asMap().isEmpty() || !raw.getUnknownFields().asMap().isEmpty()) {
            throw new IllegalArgumentException("TRC-20 transaction envelope differs from the requested transfer");
        }
        Chain.Transaction.Contract expected = Chain.Transaction.Contract.newBuilder()
                .setType(Chain.Transaction.Contract.ContractType.TriggerSmartContract)
                .setParameter(Any.pack(intent))
                .build();
        if (!expected.equals(raw.getContract(0))) {
            throw new IllegalArgumentException("TRC-20 transaction contract differs from the requested transfer");
        }
        byte[] hash = ApiWrapper.calculateTransactionHash(tx);
        if (!response.getTxid().equals(ByteString.copyFrom(hash))) {
            throw new IllegalArgumentException("TRC-20 transaction ID does not match its raw data");
        }
        // Sign the exact checked data, not a detached node-supplied digest.
        byte[] signature = KeyPair.signTransaction(hash, keyPair);
        Chain.Transaction signed = tx.toBuilder().addSignature(ByteString.copyFrom(signature)).build();
        return new TxSignResult(signed.toString(), Hex.toHexString(hash));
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
        Secp256k1PrivateKey.validate(privateKey);
        byte[] hash = ApiWrapper.calculateTransactionHash(unsigned);
        KeyPair keyPair = new KeyPair(Hex.toHexString(privateKey));
        byte[] signature = KeyPair.signTransaction(hash, keyPair);
        Chain.Transaction signed = unsigned.toBuilder().addSignature(ByteString.copyFrom(signature)).build();
        return new TxSignResult(Hex.toHexString(signed.toByteArray()), Hex.toHexString(hash));
    }
}
