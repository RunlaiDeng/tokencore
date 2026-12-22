package org.consenlabs.tokencore.foundation.crypto;

import java.io.IOException;
import java.math.BigInteger;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;

/** Bouncy Castle's supported secp256k1 primitives for the offline native Bitcoin signer. */
public final class BitcoinSecp256k1Key {
    private static final X9ECParameters CURVE = CustomNamedCurves.getByName("secp256k1");
    private static final ECDomainParameters DOMAIN =
            new ECDomainParameters(CURVE.getCurve(), CURVE.getG(), CURVE.getN(), CURVE.getH());
    private final ECPrivateKeyParameters key;

    public BitcoinSecp256k1Key(byte[] secret) {
        if (secret == null || secret.length != 32) {
            throw new IllegalArgumentException("Expected 32-byte Bitcoin private key");
        }
        key = new ECPrivateKeyParameters(new BigInteger(1, secret), DOMAIN);
    }

    public byte[] compressedPublicKey() {
        return new FixedPointCombMultiplier().multiply(DOMAIN.getG(), key.getD()).normalize().getEncoded(true);
    }

    public static void requireCompressedPublicKey(byte[] key) {
        if (key == null || key.length != 33 || (key[0] != 2 && key[0] != 3)) {
            throw new IllegalArgumentException("Expected a compressed secp256k1 public key");
        }
        DOMAIN.validatePublicPoint(DOMAIN.getCurve().decodePoint(key));
    }

    public byte[] signBitcoinDigest(byte[] digest) {
        if (digest == null || digest.length != 32) {
            throw new IllegalArgumentException("Expected 32-byte Bitcoin transaction digest");
        }
        ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
        signer.init(true, key);
        BigInteger[] signature = signer.generateSignature(digest);
        BigInteger order = DOMAIN.getN();
        BigInteger s = signature[1].min(order.subtract(signature[1]));
        DERSequence der = new DERSequence(new ASN1Encodable[] {
                new ASN1Integer(signature[0]), new ASN1Integer(s)
        });
        try {
            return der.getEncoded(ASN1Encoding.DER);
        } catch (IOException e) {
            throw new IllegalStateException("Bitcoin DER signature encoding failed", e);
        }
    }
}
