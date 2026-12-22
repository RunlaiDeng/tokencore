package org.consenlabs.tokencore.foundation.crypto;

import java.io.IOException;
import java.math.BigInteger;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;

/** Bouncy Castle's supported secp256k1 primitives for the offline native Bitcoin signer. */
public final class BitcoinSecp256k1Key {
    private final Secp256k1PrivateKey key;

    public BitcoinSecp256k1Key(byte[] secret) {
        key = new Secp256k1PrivateKey(secret);
    }

    public byte[] compressedPublicKey() {
        return key.publicKey(true);
    }

    public static void requireCompressedPublicKey(byte[] key) {
        Secp256k1PrivateKey.requireCompressedPublicKey(key);
    }

    public byte[] signBitcoinDigest(byte[] digest) {
        if (digest == null || digest.length != 32) {
            throw new IllegalArgumentException("Expected 32-byte Bitcoin transaction digest");
        }
        BigInteger[] signature = key.signDigest(digest);
        DERSequence der = new DERSequence(new ASN1Encodable[] {
                new ASN1Integer(signature[0]), new ASN1Integer(signature[1])
        });
        try {
            return der.getEncoded(ASN1Encoding.DER);
        } catch (IOException e) {
            throw new IllegalStateException("Bitcoin DER signature encoding failed", e);
        }
    }
}
