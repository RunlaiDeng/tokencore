package org.consenlabs.tokencore.wallet.address;

import com.google.common.io.BaseEncoding;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.crypto.Secp256k1PrivateKey;

import java.security.MessageDigest;
import java.util.Arrays;

/** Protocol-1 key derivation and native account recipient address decoding. */
public class FilecoinAddressCreator implements AddressCreator {
    private static final byte PROTOCOL = 1;
    private static final int PAYLOAD_LENGTH = 20;
    private static final BaseEncoding PADDED_BASE32 = BaseEncoding.base32().lowerCase();
    private static final BaseEncoding CANONICAL_BASE32 = PADDED_BASE32.omitPadding();

    private String publicKeyToAddress(byte[] pubKeyBytes, boolean canonical, boolean mainnet) {
        byte[] payload = Hash.blake2b(pubKeyBytes, 160);
        byte[] address = ByteUtil.concat(new byte[] {PROTOCOL}, payload);
        byte[] checksum = Hash.blake2b(address, 32);
        BaseEncoding encoding = canonical ? CANONICAL_BASE32 : PADDED_BASE32;
        return (mainnet ? "f1" : "t1") + encoding.encode(ByteUtil.concat(payload, checksum));
    }

    @Override
    public String fromPrivateKey(String prvKeyHex) {
        return publicKeyToAddress(Secp256k1PrivateKey.fromHex(prvKeyHex).publicKey(false), false, true);
    }

    @Override
    public String fromPrivateKey(byte[] prvKeyBytes) {
        // Preserve the historically padded spelling used for existing wallet lookup/storage.
        return publicKeyToAddress(new Secp256k1PrivateKey(prvKeyBytes).publicKey(false), false, true);
    }

    /** Unpadded Filecoin protocol-1 address for external consumers; existing wallet IDs are unchanged. */
    public String canonicalFromPrivateKey(byte[] prvKeyBytes, boolean mainnet) {
        return publicKeyToAddress(new Secp256k1PrivateKey(prvKeyBytes).publicKey(false), true, mainnet);
    }

    /** Parses the canonical or historical padded display spelling into on-chain address bytes. */
    public static byte[] decodeProtocolOne(String address) {
        if (address == null || (address.length() != 41 && address.length() != 42)
                || !(address.startsWith("f1") || address.startsWith("t1"))) {
            throw new IllegalArgumentException("Expected a Filecoin f1 or t1 address");
        }
        String display = address.substring(2);
        byte[] decoded = PADDED_BASE32.decode(display);
        if (decoded.length != PAYLOAD_LENGTH + 4
                || !(CANONICAL_BASE32.encode(decoded).equals(display) || PADDED_BASE32.encode(decoded).equals(display))) {
            throw new IllegalArgumentException("Invalid Filecoin address encoding");
        }
        byte[] payload = Arrays.copyOf(decoded, PAYLOAD_LENGTH);
        byte[] protocolAddress = ByteUtil.concat(new byte[] {PROTOCOL}, payload);
        byte[] expected = Hash.blake2b(protocolAddress, 32);
        if (!MessageDigest.isEqual(expected, Arrays.copyOfRange(decoded, PAYLOAD_LENGTH, decoded.length))) {
            throw new IllegalArgumentException("Invalid Filecoin address checksum");
        }
        return protocolAddress;
    }
    /** Decodes a canonical f3/t3 recipient; validates syntax and checksum, not BLS key ownership. */
    public static byte[] decodeProtocolThree(String address) {
        if (address == null || !address.matches("[ft]3[a-z2-7]{84}")) {
            throw new IllegalArgumentException("Expected a canonical Filecoin f3 or t3 address");
        }
        String display = address.substring(2);
        byte[] decoded = CANONICAL_BASE32.decode(display);
        final int payloadLength = 48;
        if (decoded.length != payloadLength + 4 || !CANONICAL_BASE32.encode(decoded).equals(display)) {
            throw new IllegalArgumentException("Invalid Filecoin BLS address encoding");
        }
        byte[] binary = ByteUtil.concat(new byte[] {3}, Arrays.copyOf(decoded, payloadLength));
        if (!MessageDigest.isEqual(Hash.blake2b(binary, 32), Arrays.copyOfRange(decoded, payloadLength, decoded.length))) {
            throw new IllegalArgumentException("Invalid Filecoin BLS address checksum");
        }
        return binary;
    }

}
