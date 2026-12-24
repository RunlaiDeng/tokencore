package org.consenlabs.tokencore.foundation.crypto;

import org.bitcoinj.core.AddressFormatException;
import org.bitcoinj.core.Base58;
import org.bitcoinj.core.NetworkParameters;
import org.bitcoinj.core.WrongNetworkException;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.math.BigInteger;
import java.util.Arrays;

/** Internal bridge for the historic Bitcoin-family scalar and WIF input APIs. */
public final class LegacyUtxoKey {
    private LegacyUtxoKey() {}

    public static Secp256k1PrivateKey fromScalar(BigInteger scalar) {
        if (scalar == null || scalar.signum() <= 0 || scalar.bitLength() > 256)
            throw new IllegalArgumentException("Invalid secp256k1 scalar");
        byte[] raw=NumericUtil.bigIntegerToBytesWithZeroPadded(scalar,32);
        try { return new Secp256k1PrivateKey(raw); }
        finally { Arrays.fill(raw,(byte)0); }
    }

    // The old byte[] and short hexadecimal address overloads accepted unsigned
    // shorter scalars. Preserve that domain by padding; reject overlong
    // encodings and never reduce an out-of-range scalar modulo the group order.
    public static Secp256k1PrivateKey fromRaw(byte[] input) {
        if (input == null || input.length == 0 || input.length > 32)
            throw new IllegalArgumentException("Expected a 1–32 byte unsigned secp256k1 scalar");
        byte[] raw=new byte[32];
        System.arraycopy(input,0,raw,32-input.length,input.length);
        try { return new Secp256k1PrivateKey(raw); }
        finally { Arrays.fill(raw,(byte)0); }
    }

    public static Secp256k1PrivateKey fromHex(String input) {
        if (input == null || !input.matches("(?:0[xX])?[0-9a-fA-F]{1,64}"))
            throw new IllegalArgumentException("Invalid hexadecimal secp256k1 scalar");
        String hex=input.startsWith("0x") || input.startsWith("0X") ? input.substring(2) : input;
        byte[] raw=NumericUtil.hexToBytes(hex);
        try { return fromRaw(raw); }
        finally { Arrays.fill(raw,(byte)0); }
    }

    /** WIF retains network version, checksum and compression; no legacy ECKey derives the public point. */
    public static Wif decodeWif(NetworkParameters network, String text) {
        if (text == null || text.length() < 45 || text.length() > 54)
            throw new AddressFormatException("Invalid WIF length");
        byte[] payload=Base58.decodeChecked(text);
        byte[] raw=null;
        try {
            if (payload.length != 33 && payload.length != 34)
                throw new AddressFormatException("Invalid WIF payload length");
            int version=payload[0]&255;
            if (network != null && version != network.getDumpedPrivateKeyHeader())
                throw new WrongNetworkException(version,new int[]{network.getDumpedPrivateKeyHeader()});
            boolean compressed=payload.length==34;
            if (compressed && payload[33]!=1) throw new AddressFormatException("Invalid WIF compression flag");
            raw=Arrays.copyOfRange(payload,1,33);
            try { Secp256k1PrivateKey.validate(raw); }
            catch(IllegalArgumentException e) { throw new AddressFormatException("Invalid WIF scalar"); }
            return new Wif(raw,compressed);
        } catch(RuntimeException e) {
            if (raw != null) Arrays.fill(raw,(byte)0);
            throw e;
        } finally { Arrays.fill(payload,(byte)0); }
    }

    public static final class Wif implements AutoCloseable {
        private final byte[] raw;
        private final boolean compressed;
        private Wif(byte[] raw,boolean compressed) { this.raw=raw; this.compressed=compressed; }
        public boolean compressed() { return compressed; }
        public BigInteger scalar() { return new BigInteger(1,raw); }
        public byte[] publicKey() { return new Secp256k1PrivateKey(raw).publicKey(compressed); }
        @Override public void close() { Arrays.fill(raw,(byte)0); }
    }
}
