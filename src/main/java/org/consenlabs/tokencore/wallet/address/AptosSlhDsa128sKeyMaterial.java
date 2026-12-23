package org.consenlabs.tokencore.wallet.address;

import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;
import org.consenlabs.tokencore.foundation.utils.MnemonicUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Opt-in AIP-137 account recovery using the Aptos SDK's SLH-DSA-SHA2-128s derivation. */
public final class AptosSlhDsa128sKeyMaterial {
    private static final Pattern PATH =
            Pattern.compile("m/44'/637'/(0|[1-9][0-9]{0,9})'/(0|[1-9][0-9]{0,9})'/(0|[1-9][0-9]{0,9})'");
    private static final String HMAC_SHA512 = "HmacSHA512";
    private static final byte[] MASTER_KEY = "SLH-DSA-SHA2-128s seed".getBytes(StandardCharsets.US_ASCII);

    private AptosSlhDsa128sKeyMaterial() {}

    public static String accountPath(int account, int change, int index) {
        if (account < 0 || change < 0 || index < 0) {
            throw new IllegalArgumentException("Aptos path indices must be nonnegative 31-bit integers");
        }
        return "m/44'/637'/" + account + "'/" + change + "'/" + index + "'";
    }

    /**
     * Recovers the 48-byte three-seed material of the Aptos SDK, not an Ed25519
     * or ML-DSA key. Accepts checksummed English BIP-39 words and the explicit
     * fully hardened Aptos path. The passphrase is empty, matching the SDK.
     * Verify the recovered address and derivation independently before use.
     * The caller owns and should clear the returned array; nothing is saved.
     */
    public static byte[] deriveSeed(String mnemonic, String path) {
        int[] indices = parsePath(path);
        if (mnemonic == null || mnemonic.length() > 512) {
            throw new IllegalArgumentException("Missing or oversized BIP-39 mnemonic");
        }
        List<String> words = MnemonicUtil.toMnemonicCodes(Normalizer.normalize(mnemonic, Normalizer.Form.NFKD));
        int count = words.size();
        if (count < 12 || count > 24 || count % 3 != 0) {
            throw new IllegalArgumentException("Expected a standard BIP-39 word count");
        }
        MnemonicUtil.validateMnemonics(words);
        byte[] phrase = String.join(" ", words).getBytes(StandardCharsets.UTF_8);
        byte[] root = null;
        try {
            PKCS5S2ParametersGenerator kdf = new PKCS5S2ParametersGenerator(new SHA512Digest());
            kdf.init(phrase, "mnemonic".getBytes(StandardCharsets.US_ASCII), 2048);
            root = ((KeyParameter) kdf.generateDerivedParameters(512)).getKey();
            return hardenedSeed(root, indices);
        } finally {
            Arrays.fill(phrase, (byte) 0);
            if (root != null) {
                Arrays.fill(root, (byte) 0);
            }
        }
    }

    private static int[] parsePath(String path) {
        if (path == null || path.length() > 64) {
            throw new IllegalArgumentException("Expected the explicit Aptos SLH-DSA hardened path");
        }
        Matcher parts = PATH.matcher(path);
        if (!parts.matches()) {
            throw new IllegalArgumentException("Expected the explicit Aptos SLH-DSA hardened path");
        }
        try {
            return new int[]{44, 637, Integer.parseInt(parts.group(1)),
                    Integer.parseInt(parts.group(2)), Integer.parseInt(parts.group(3))};
        } catch (NumberFormatException ignored) {
            throw new IllegalArgumentException("Aptos path index exceeds 2147483647");
        }
    }

    private static byte[] hardenedSeed(byte[] root, int[] indices) {
        byte[] node = null;
        byte[] input = new byte[37];
        try {
            Mac hmac = Mac.getInstance(HMAC_SHA512);
            hmac.init(new SecretKeySpec(MASTER_KEY, HMAC_SHA512));
            node = hmac.doFinal(root);
            for (int index : indices) {
                int encoded = index | 0x8000_0000;
                System.arraycopy(node, 0, input, 1, 32);
                input[33] = (byte) (encoded >>> 24);
                input[34] = (byte) (encoded >>> 16);
                input[35] = (byte) (encoded >>> 8);
                input[36] = (byte) encoded;
                hmac.init(new SecretKeySpec(node, 32, 32, HMAC_SHA512));
                Arrays.fill(node, (byte) 0);
                node = hmac.doFinal(input);
            }
            // The SDK uses private node material plus the first half of the final chain code.
            return Arrays.copyOf(node, 48);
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
