package org.consenlabs.tokencore.wallet.address;

import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;
import org.consenlabs.tokencore.foundation.utils.MnemonicUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.List;

/** Package-private ML-DSA-65 BIP-39 derivation shared by chain-specific paths. */
final class Mldsa65MnemonicDerivation {
    private static final String HMAC_SHA512 = "HmacSHA512";
    private static final byte[] MASTER_KEY = "ML-DSA-65 seed".getBytes(StandardCharsets.US_ASCII);
    private static final int SEED_BYTES = 32;
    private static final int HARDENED = 0x8000_0000;

    private Mldsa65MnemonicDerivation() {}

    /**
     * Recovers the 32-byte FIPS 204 seed for a validated chain-specific ML-DSA-65 path and BIP-39.
     * The phrase must be a checksummed English 12/15/18/21/24-word mnemonic. Use a
     * 24-word phrase for new ML-DSA-65 wallet backups; a shorter phrase can limit
     * security regardless of the signature algorithm. Passphrase whitespace is meaningful.
     * Nothing is persisted. The caller should verify the address independently before use,
     * clear the returned seed and supplied passphrase, and never use them for other protocols.
     */
    static byte[] deriveSeed(String mnemonic, char[] passphrase, int[] indices) {
        if (mnemonic == null || mnemonic.length() > 512 || passphrase == null || passphrase.length > 4096) {
            throw new IllegalArgumentException("Missing or oversized BIP-39 input");
        }
        requireWellFormedUtf16(passphrase);
        List<String> words = MnemonicUtil.toMnemonicCodes(Normalizer.normalize(mnemonic, Normalizer.Form.NFKD));
        int count = words.size();
        if (count < 12 || count > 24 || count % 3 != 0) {
            throw new IllegalArgumentException("Expected a standard BIP-39 word count");
        }
        MnemonicUtil.validateMnemonics(words);
        byte[] phrase = String.join(" ", words).getBytes(StandardCharsets.UTF_8);
        byte[] salt = ("mnemonic" + Normalizer.normalize(CharBuffer.wrap(passphrase), Normalizer.Form.NFKD))
                .getBytes(StandardCharsets.UTF_8);
        byte[] root = null;
        try {
            PKCS5S2ParametersGenerator kdf = new PKCS5S2ParametersGenerator(new SHA512Digest());
            kdf.init(phrase, salt, 2048);
            root = ((KeyParameter) kdf.generateDerivedParameters(512)).getKey();
            return hardenedSeed(root, indices);
        } finally {
            Arrays.fill(phrase, (byte) 0);
            Arrays.fill(salt, (byte) 0);
            if (root != null) {
                Arrays.fill(root, (byte) 0);
            }
        }
    }

    private static void requireWellFormedUtf16(char[] value) {
        for (int i = 0; i < value.length; i++) {
            if (Character.isHighSurrogate(value[i])) {
                if (++i >= value.length || !Character.isLowSurrogate(value[i])) {
                    throw new IllegalArgumentException("Invalid Unicode in BIP-39 passphrase");
                }
            } else if (Character.isLowSurrogate(value[i])) {
                throw new IllegalArgumentException("Invalid Unicode in BIP-39 passphrase");
            }
        }
    }

    // ML-DSA-65 SLIP-0010 extension: private derivation only, no public child derivation.
    private static byte[] hardenedSeed(byte[] root, int[] indices) {
        byte[] node = null;
        byte[] input = new byte[1 + SEED_BYTES + Integer.BYTES];
        try {
            Mac hmac = Mac.getInstance(HMAC_SHA512);
            hmac.init(new SecretKeySpec(MASTER_KEY, HMAC_SHA512));
            node = hmac.doFinal(root);
            for (int index : indices) {
                int encoded = index | HARDENED;
                System.arraycopy(node, 0, input, 1, SEED_BYTES);
                input[33] = (byte) (encoded >>> 24);
                input[34] = (byte) (encoded >>> 16);
                input[35] = (byte) (encoded >>> 8);
                input[36] = (byte) encoded;
                hmac.init(new SecretKeySpec(node, SEED_BYTES, SEED_BYTES, HMAC_SHA512));
                Arrays.fill(node, (byte) 0);
                node = hmac.doFinal(input);
            }
            return Arrays.copyOf(node, SEED_BYTES);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Required HMAC-SHA512 provider is unavailable", ex);
        } finally {
            Arrays.fill(input, (byte) 0);
            if (node != null) {
                Arrays.fill(node, (byte) 0);
            }
        }
    }
}
