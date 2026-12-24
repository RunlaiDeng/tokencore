package org.consenlabs.tokencore.foundation.crypto;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.regex.Pattern;

/** Exact raw SEC 1 secp256k1 private keys using the locked Bouncy Castle provider. */
public final class Secp256k1PrivateKey {
    private static final int KEY_BYTES = 32;
    private static final Pattern HEX_KEY = Pattern.compile("(?:0[xX])?[0-9a-fA-F]{64}");
    private static final X9ECParameters CURVE = CustomNamedCurves.getByName("secp256k1");
    private static final ECDomainParameters DOMAIN =
            new ECDomainParameters(CURVE.getCurve(), CURVE.getG(), CURVE.getN(), CURVE.getH());

    private final ECPrivateKeyParameters key;

    public Secp256k1PrivateKey(byte[] secret) {
        key = new ECPrivateKeyParameters(scalar(secret), DOMAIN);
    }

    /** Reject anything other than a 32-byte unsigned scalar in the SEC 1 interval. */
    public static void validate(byte[] secret) {
        DOMAIN.validatePrivateScalar(scalar(secret));
    }

    /** Decode the exactly sized input. The calling code owns and should clear the returned bytes. */
    public static byte[] decodeHex(String text) {
        if (text == null || (text.length() != 64 && text.length() != 66) || !HEX_KEY.matcher(text).matches()) {
            throw new IllegalArgumentException("Expected 32 hexadecimal secp256k1 key bytes");
        }
        byte[] bytes = NumericUtil.hexToBytes(text.length() == 66 ? text.substring(2) : text);
        try {
            validate(bytes);
            return bytes;
        } catch (IllegalArgumentException invalid) {
            Arrays.fill(bytes, (byte) 0);
            throw invalid;
        }
    }

    public static Secp256k1PrivateKey fromHex(String text) {
        byte[] bytes = decodeHex(text);
        try {
            return new Secp256k1PrivateKey(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public byte[] publicKey(boolean compressed) {
        return new FixedPointCombMultiplier().multiply(DOMAIN.getG(), key.getD()).normalize().getEncoded(compressed);
    }

    /** Deterministic ECDSA r and canonical low-s, for an already hashed 32-byte payload. */
    public BigInteger[] signDigest(byte[] digest) {
        if (digest == null || digest.length != KEY_BYTES) {
            throw new IllegalArgumentException("Expected a 32-byte ECDSA digest");
        }
        ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
        signer.init(true, key);
        BigInteger[] signature = signer.generateSignature(digest);
        signature[1] = signature[1].min(DOMAIN.getN().subtract(signature[1]));
        return signature;
    }

    /**
     * Antelope K1 compact-canonical deterministic signature.
     * Uses the maintained signer's nonce-personalization hooks, like the
     * Antelope SDK's one-byte retry personalization. No custom ECC math.
     */
    public BigInteger[] signAntelopeK1Digest(byte[] digest) {
        if (digest == null || digest.length != KEY_BYTES) {
            throw new IllegalArgumentException("Expected a 32-byte Antelope K1 digest");
        }
        for (int attempt = 1; attempt <= 256; attempt++) {
            final byte personalization = (byte) attempt;
            HMacDSAKCalculator nonce = new HMacDSAKCalculator(new SHA256Digest()) {
                @Override protected void initAdditionalInput0(HMac mac) {
                    mac.update(personalization);
                }
                @Override protected void initAdditionalInput1(HMac mac) {
                    mac.update(personalization);
                }
            };
            ECDSASigner signer = new ECDSASigner(nonce);
            signer.init(true, key);
            BigInteger[] rs = signer.generateSignature(digest);
            rs[1] = rs[1].min(DOMAIN.getN().subtract(rs[1]));
            if (isAntelopeCanonicalComponent(rs[0]) && isAntelopeCanonicalComponent(rs[1])) {
                return rs;
            }
        }
        // A byte-sized personalization has only 256 unique choices.
        // Never wrap and repeat the same rejected candidates forever.
        throw new IllegalStateException("Unable to construct a canonical Antelope K1 signature");
    }

    private static boolean isAntelopeCanonicalComponent(BigInteger value) {
        byte[] component = NumericUtil.bigIntegerToBytesWithZeroPadded(value, KEY_BYTES);
        return (component[0] & 0x80) == 0
                && (component[0] != 0 || (component[1] & 0x80) != 0);
    }

    static void requireCompressedPublicKey(byte[] compressed) {
        if (compressed == null || compressed.length != 33 || (compressed[0] != 2 && compressed[0] != 3)) {
            throw new IllegalArgumentException("Expected a compressed secp256k1 public key");
        }
        DOMAIN.validatePublicPoint(DOMAIN.getCurve().decodePoint(compressed));
    }

    private static BigInteger scalar(byte[] secret) {
        if (secret == null || secret.length != KEY_BYTES) {
            throw new IllegalArgumentException("Expected a 32-byte secp256k1 private key");
        }
        return new BigInteger(1, secret);
    }
}
