package org.consenlabs.tokencore.wallet.address;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Offline ML-DSA-65 access-key recovery with the two NEP-649 hardened derivation paths. */
public final class NearMldsa65KeyMaterial {
    private static final Pattern PATH = Pattern.compile(
            "m/44'/397'/(0|[1-9][0-9]{0,9})'(?:/(0|[1-9][0-9]{0,9})'/(0|[1-9][0-9]{0,9})')?");

    private NearMldsa65KeyMaterial() {}

    /** Short NEP-649 path; the conventional account zero path is m/44'/397'/0'. */
    public static String accountPath(int account) {
        requireIndex(account);
        return "m/44'/397'/" + account + "'";
    }

    /** Full NEP-649 path, whose conventional default is m/44'/397'/0'/0'/1'. */
    public static String accountPath(int account, int change, int index) {
        requireIndex(change);
        requireIndex(index);
        return accountPath(account) + "/" + change + "'/" + index + "'";
    }

    /** Recovers the NEAR-only seed at an explicit path with an empty BIP-39 passphrase. */
    public static byte[] deriveSeed(String mnemonic, String path) {
        return deriveSeed(mnemonic, new char[0], path);
    }

    /**
     * Restores the NEAR-only FIPS 204 seed using the exact original BIP-39 mnemonic,
     * passphrase and path. Accepts checksummed English BIP-39 mnemonics of 12/15/18/21/24 words;
     * prefer 24 words for new backups. The two NEP-649 default paths give different keys.
     * This method does not discover accounts, check authorization, or register a key.
     * The caller must verify the intended network and existing authorized public key,
     * clear the returned seed and mutable passphrase, and not reuse the seed cross-protocol.
     */
    public static byte[] deriveSeed(String mnemonic, char[] passphrase, String path) {
        return Mldsa65MnemonicDerivation.deriveSeed(mnemonic, passphrase, parsePath(path));
    }

    private static int[] parsePath(String path) {
        if (path == null || path.length() > 64) {
            throw new IllegalArgumentException("Expected an explicit NEP-649 hardened path");
        }
        Matcher parts = PATH.matcher(path);
        if (!parts.matches()) {
            throw new IllegalArgumentException("Expected an explicit NEP-649 hardened path");
        }
        try {
            int account = Integer.parseInt(parts.group(1));
            return parts.group(2) == null
                    ? new int[]{44, 397, account}
                    : new int[]{44, 397, account, Integer.parseInt(parts.group(2)), Integer.parseInt(parts.group(3))};
        } catch (NumberFormatException ignored) {
            throw new IllegalArgumentException("NEAR path index exceeds 2147483647");
        }
    }

    private static void requireIndex(int value) {
        if (value < 0) {
            throw new IllegalArgumentException("NEAR path indices must be nonnegative 31-bit integers");
        }
    }
}
