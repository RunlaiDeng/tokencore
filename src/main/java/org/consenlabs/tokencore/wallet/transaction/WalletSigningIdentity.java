package org.consenlabs.tokencore.wallet.transaction;

import com.google.protobuf.ByteString;
import org.consenlabs.tokencore.foundation.crypto.Secp256k1PrivateKey;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.address.EthereumAddressCreator;
import org.consenlabs.tokencore.wallet.chain.ChainRegistry;
import org.consenlabs.tokencore.wallet.chain.EvmChainRegistration;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.spongycastle.util.encoders.Hex;
import org.tron.trident.core.ApiWrapper;
import org.tron.trident.core.key.KeyPair;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Pattern;

/** Checks that a wallet-backed signer uses the explicitly selected chain and recorded owner. */
final class WalletSigningIdentity {
    private static final Pattern EVM_ADDRESS = Pattern.compile("(?:0[xX])?[0-9a-fA-F]{40}");
    private static final Pattern TRON_HEX = Pattern.compile("(?:0[xX])?41[0-9a-fA-F]{40}");
    private static final Pattern TRON_BASE58 = Pattern.compile("T[1-9A-HJ-NP-Za-km-z]{33}");

    private WalletSigningIdentity() {}

    static String requireEvmWallet(Wallet wallet, BigInteger chainId) {
        EvmChainRegistration chain = ChainRegistry.getInstance().getEvmRegistration(chainType(wallet));
        if (chain == null) {
            throw new IllegalArgumentException("Expected an EVM wallet");
        }
        // Ethereum is also the historical generic EVM keystore. Named registrations are
        // network-specific, even when they deliberately share an Ethereum-format address.
        if (!ChainType.ETHEREUM.equals(chain.getChainType())
                && !BigInteger.valueOf(chain.getChainId()).equals(chainId)) {
            throw new IllegalArgumentException("Wallet's registered chain ID must match the transaction chain ID");
        }
        String address = wallet.getAddress();
        if (address == null || !EVM_ADDRESS.matcher(address).matches()) {
            throw new IllegalArgumentException("Expected a 20-byte EVM wallet address");
        }
        return (address.length() == 42 ? address.substring(2) : address).toLowerCase(Locale.ROOT);
    }

    static void confirmEvmKey(String expectedAddress, byte[] key) {
        if (!expectedAddress.equals(new EthereumAddressCreator().fromPrivateKey(key))) {
            throw new IllegalArgumentException("Wallet's signing key does not match its recorded EVM address");
        }
    }

    static KeyPair requireTronKey(Wallet wallet, String password, String from) {
        if (!ChainType.TRON.equalsIgnoreCase(chainType(wallet))) {
            throw new IllegalArgumentException("Expected a TRON wallet");
        }
        ByteString expectedOwner = tronAddress(wallet.getAddress());
        if (!expectedOwner.equals(tronAddress(from))) {
            throw new IllegalArgumentException("TRON transaction owner must match the wallet's recorded address");
        }
        byte[] privateKey = wallet.decryptMainKey(password);
        try {
            Secp256k1PrivateKey.validate(privateKey);
            KeyPair keyPair = new KeyPair(Hex.toHexString(privateKey));
            if (!expectedOwner.equals(tronAddress(keyPair.toBase58CheckAddress()))) {
                throw new IllegalArgumentException("Wallet's signing key does not match its recorded TRON address");
            }
            return keyPair;
        } finally {
            if (privateKey != null) Arrays.fill(privateKey, (byte) 0);
        }
    }

    static ByteString tronAddress(String address) {
        if (address != null && TRON_HEX.matcher(address).matches()) {
            // Give the SDK canonical bare hex so both 0x and 0X are accepted consistently.
            return ApiWrapper.parseAddress(address.length() == 44 ? address.substring(2) : address);
        }
        if (address != null && TRON_BASE58.matcher(address).matches()) {
            return ApiWrapper.parseAddress(address); // The SDK validates the Base58Check checksum.
        }
        throw new IllegalArgumentException("Expected a TRON Base58Check or 21-byte 41-prefixed address");
    }

    private static String chainType(Wallet wallet) {
        Metadata metadata = wallet == null ? null : wallet.getMetadata();
        String chain = metadata == null ? null : metadata.getChainType();
        if (chain == null || chain.trim().isEmpty()) {
            throw new IllegalArgumentException("Expected a wallet with a chain type");
        }
        return chain.trim();
    }
}
