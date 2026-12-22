package org.consenlabs.tokencore.wallet.address;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.consenlabs.tokencore.foundation.utils.MnemonicUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Explicit Solana key conversion. Nothing is stored, logged, exported, or discovered over RPC. */
public final class SolanaKeyMaterial {
    private static final int SEED_BYTES = 32;
    private static final int MAX_MNEMONIC_LENGTH = 512;
    private static final int MAX_PASSPHRASE_LENGTH = 4096;
    private static final int MAX_CLI_JSON_LENGTH = 1024;
    private static final int HARDENED = 0x8000_0000;
    private static final String HMAC_SHA512 = "HmacSHA512";
    private static final byte[] ED25519_LABEL = "ed25519 seed".getBytes(StandardCharsets.US_ASCII);
    private static final String INVALID_CLI_KEYPAIR = "Expected a Solana CLI keypair with exactly 64 unsigned bytes";
    private static final Pattern PATH = Pattern.compile("m/44'/501'(?:/(0|[1-9][0-9]{0,9})'(?:/(0|[1-9][0-9]{0,9})')?)?");
    private static final JsonFactory JSON = new JsonFactory();

    private SolanaKeyMaterial() {}

    /**
     * Restores an English BIP-39 phrase at the explicitly selected Solana
     * hardened path, with an empty passphrase. The caller owns the returned seed.
     */
    public static byte[] deriveSeed(String mnemonic, String path) {
        return deriveSeed(mnemonic, new char[0], path);
    }

    /**
     * Restores an English BIP-39 phrase with its exact passphrase (NFKD) and
     * explicit path (m/44'/501', optionally with one or two hardened indices).
     * The passphrase is not the local keystore password. Callers must clear
     * their passphrase and the returned mutable seed; do not use real material in examples.
     */
    public static byte[] deriveSeed(String mnemonic, char[] passphrase, String path) {
        int[] children = parsePath(path);
        Objects.requireNonNull(passphrase, "Passphrase must be explicit, including an empty passphrase");
        if (mnemonic == null || mnemonic.length() > MAX_MNEMONIC_LENGTH || passphrase.length > MAX_PASSPHRASE_LENGTH) {
            throw new IllegalArgumentException("Missing or oversized BIP-39 input");
        }
        List<String> words = MnemonicUtil.toMnemonicCodes(Normalizer.normalize(mnemonic, Normalizer.Form.NFKD));
        MnemonicUtil.validateMnemonics(words);
        byte[] phrase = String.join(" ", words).getBytes(StandardCharsets.UTF_8);
        byte[] salt = ("mnemonic" + Normalizer.normalize(CharBuffer.wrap(passphrase), Normalizer.Form.NFKD))
                .getBytes(StandardCharsets.UTF_8);
        byte[] bip39Seed = null;
        try {
            PKCS5S2ParametersGenerator kdf = new PKCS5S2ParametersGenerator(new SHA512Digest());
            kdf.init(phrase, salt, 2048);
            bip39Seed = ((KeyParameter) kdf.generateDerivedParameters(512)).getKey();
            return deriveSlip10Seed(bip39Seed, children);
        } finally {
            Arrays.fill(phrase, (byte) 0);
            Arrays.fill(salt, (byte) 0);
            if (bip39Seed != null) {
                Arrays.fill(bip39Seed, (byte) 0);
            }
        }
    }

    /** Solana Cookbook account path; use the original exact path when restoring another wallet. */
    public static String accountPath(int accountIndex) {
        if (accountIndex < 0) {
            throw new IllegalArgumentException("Solana account index must be between 0 and 2147483647");
        }
        return "m/44'/501'/" + accountIndex + "'/0'";
    }

    /**
     * Decodes the CLI's JSON array with exactly 64 integers in [0,255].
     * The trailing public key must match the seed. Prefer the mutable byte-array
     * overload if the keypair has already been parsed.
     */
    public static byte[] decodeCliKeypairJson(String json) {
        if (json == null || json.length() > MAX_CLI_JSON_LENGTH) {
            throw new IllegalArgumentException(INVALID_CLI_KEYPAIR);
        }
        byte[] pair = new byte[2 * SEED_BYTES];
        try (JsonParser parser = JSON.createParser(json)) {
            if (parser.nextToken() != JsonToken.START_ARRAY) {
                throw new IllegalArgumentException(INVALID_CLI_KEYPAIR);
            }
            for (int i = 0; i < pair.length; i++) {
                if (parser.nextToken() != JsonToken.VALUE_NUMBER_INT) {
                    throw new IllegalArgumentException(INVALID_CLI_KEYPAIR);
                }
                int value = parser.getIntValue();
                if (value < 0 || value > 255) {
                    throw new IllegalArgumentException(INVALID_CLI_KEYPAIR);
                }
                pair[i] = (byte) value;
            }
            if (parser.nextToken() != JsonToken.END_ARRAY || parser.nextToken() != null) {
                throw new IllegalArgumentException(INVALID_CLI_KEYPAIR);
            }
            return decodeCliKeypair(pair);
        } catch (IOException ex) {
            // Do not propagate parser details that can include the secret input.
            throw new IllegalArgumentException(INVALID_CLI_KEYPAIR);
        } finally {
            Arrays.fill(pair, (byte) 0);
        }
    }

    /**
     * Accepts exactly 32 seed bytes followed by their 32-byte public key.
     * Inputs are never changed. The caller owns the returned seed.
     */
    public static byte[] decodeCliKeypair(byte[] pair) {
        if (pair == null || pair.length != 2 * SEED_BYTES) {
            throw new IllegalArgumentException(INVALID_CLI_KEYPAIR);
        }
        byte[] seed = Arrays.copyOf(pair, SEED_BYTES);
        boolean accepted = false;
        try {
            byte[] expected = new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded();
            if (!MessageDigest.isEqual(expected, Arrays.copyOfRange(pair, SEED_BYTES, pair.length))) {
                throw new IllegalArgumentException("Solana CLI keypair public key does not match its seed");
            }
            accepted = true;
            return seed;
        } finally {
            if (!accepted) {
                Arrays.fill(seed, (byte) 0);
            }
        }
    }

    private static int[] parsePath(String path) {
        if (path == null || path.length() > 48) {
            throw new IllegalArgumentException("An explicit hardened Solana derivation path is required");
        }
        Matcher parts = PATH.matcher(path);
        if (!parts.matches()) {
            throw new IllegalArgumentException("An explicit hardened Solana derivation path is required");
        }
        try {
            if (parts.group(1) == null) {
                return new int[]{44, 501};
            }
            int account = Integer.parseInt(parts.group(1));
            return parts.group(2) == null
                    ? new int[]{44, 501, account}
                    : new int[]{44, 501, account, Integer.parseInt(parts.group(2))};
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("Solana path index exceeds 2147483647");
        }
    }

    // SLIP-0010 Ed25519 CKDpriv exclusively; HMAC comes from the JCA provider.
    static byte[] deriveSlip10Seed(byte[] bip39Seed, int... children) {
        if (bip39Seed == null || bip39Seed.length < 16 || bip39Seed.length > 64
                || children == null || children.length > 10) {
            throw new IllegalArgumentException("Invalid SLIP-0010 seed or depth");
        }
        byte[] node = null;
        byte[] childInput = new byte[1 + SEED_BYTES + Integer.BYTES];
        try {
            Mac hmac = Mac.getInstance(HMAC_SHA512);
            hmac.init(new SecretKeySpec(ED25519_LABEL, HMAC_SHA512));
            node = hmac.doFinal(bip39Seed);
            for (int index : children) {
                if (index < 0) {
                    throw new IllegalArgumentException("Expected a 31-bit index; Ed25519 children are always hardened");
                }
                int encoded = index | HARDENED;
                System.arraycopy(node, 0, childInput, 1, SEED_BYTES);
                childInput[33] = (byte) (encoded >>> 24);
                childInput[34] = (byte) (encoded >>> 16);
                childInput[35] = (byte) (encoded >>> 8);
                childInput[36] = (byte) encoded;
                hmac.init(new SecretKeySpec(node, SEED_BYTES, SEED_BYTES, HMAC_SHA512));
                Arrays.fill(node, (byte) 0);
                node = hmac.doFinal(childInput);
            }
            return Arrays.copyOf(node, SEED_BYTES);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Required HMAC-SHA512 provider is unavailable", ex);
        } finally {
            Arrays.fill(childInput, (byte) 0);
            if (node != null) {
                Arrays.fill(node, (byte) 0);
            }
        }
    }
}
