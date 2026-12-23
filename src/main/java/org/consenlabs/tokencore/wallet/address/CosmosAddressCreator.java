package org.consenlabs.tokencore.wallet.address;

import org.bitcoinj.core.Utils;
import org.consenlabs.tokencore.foundation.crypto.Secp256k1PrivateKey;

/** Standard Cosmos SDK 20-byte secp256k1 account addresses (not Ethermint addresses). */
public final class CosmosAddressCreator implements AddressCreator {
    private final String prefix;

    public CosmosAddressCreator(String prefix) {
        if (prefix == null || !prefix.matches("[a-z][a-z0-9]{0,50}")) {
            throw new IllegalArgumentException("Invalid lowercase Cosmos Bech32 account prefix");
        }
        this.prefix = prefix;
    }

    @Override
    public String fromPrivateKey(String hex) {
        return fromPublicKey(Secp256k1PrivateKey.fromHex(hex).publicKey(true));
    }

    @Override
    public String fromPrivateKey(byte[] key) {
        return fromPublicKey(new Secp256k1PrivateKey(key).publicKey(true));
    }

    public String fromPublicKey(byte[] compressed) {
        if (compressed == null || compressed.length != 33 || (compressed[0] != 2 && compressed[0] != 3)) {
            throw new IllegalArgumentException("Expected a compressed Cosmos secp256k1 public key");
        }
        return Bech32Hash160.encode(prefix, false, Utils.sha256hash160(compressed));
    }

    /** Validates canonical Bech32 and returns the 20-byte account identifier. */
    public byte[] decodeAddress(String address) {
        return Bech32Hash160.decode(prefix, false, address);
    }
    /**
     * Decodes a separately reviewed ordinary CosmWasm contract address. Accepts
     * canonical 20-byte legacy or 32-byte ADR-028 payloads with the same configured prefix.
     * A valid address is not evidence that it is a deployed contract or implements CW20.
     */
    public byte[] decodeContractAddress(String address) {
        if (address == null) throw new IllegalArgumentException("Cosmos contract address is required");
        int words = address.length() - prefix.length() - 1 - 6;
        if (words == 32) return Bech32Hash160.decode(prefix, false, address, 20);
        if (words == 52) return Bech32Hash160.decode(prefix, false, address, 32);
        throw new IllegalArgumentException("Cosmos contract address must contain a canonical 20- or 32-byte payload");
    }

}
