package org.consenlabs.tokencore.wallet.address;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Offline BIP-39 recovery for Sui's explicit ML-DSA-65 account scheme, not Ed25519. */
public final class SuiMldsa65KeyMaterial {
    private static final Pattern PATH = Pattern.compile("m/94'/784'/(0|[1-9][0-9]{0,9})'/(0|[1-9][0-9]{0,9})'/(0|[1-9][0-9]{0,9})'");

    private SuiMldsa65KeyMaterial() {}

    /** Constructs an explicit Sui account path; each index must be a nonnegative 31-bit integer. */
    public static String accountPath(int account, int change, int address) {
        if (account < 0 || change < 0 || address < 0) {
            throw new IllegalArgumentException("Sui path indices must be nonnegative 31-bit integers");
        }
        return "m/94'/784'/" + account + "'/" + change + "'/" + address + "'";
    }

    /** Recovers a Sui-only ML-DSA-65 seed with an empty BIP-39 passphrase. */
    public static byte[] deriveSeed(String mnemonic, String path) {
        return deriveSeed(mnemonic, new char[0], path);
    }

    /**
     * Derives the Sui-only 32-byte seed for this exact hardened path and BIP-39 passphrase.
     * Accepts a checksummed English BIP-39 mnemonic (12/15/18/21/24 words).
     * Preserve original path and passphrase, and prefer 24 words for new backups.
     * Nothing is stored. Verify the recovered address independently, clear the returned
     * seed and mutable passphrase after use, and never use the seed for another protocol.
     */
    public static byte[] deriveSeed(String mnemonic, char[] passphrase, String path) {
        return Mldsa65MnemonicDerivation.deriveSeed(mnemonic, passphrase, parsePath(path));
    }

    private static int[] parsePath(String path) {
        if (path == null || path.length() > 64) {
            throw new IllegalArgumentException("Expected an explicit Sui ML-DSA-65 hardened path");
        }
        Matcher parts = PATH.matcher(path);
        if (!parts.matches()) {
            throw new IllegalArgumentException("Expected an explicit Sui ML-DSA-65 hardened path");
        }
        try {
            return new int[]{94, 784, Integer.parseInt(parts.group(1)),
                    Integer.parseInt(parts.group(2)), Integer.parseInt(parts.group(3))};
        } catch (NumberFormatException ignored) {
            throw new IllegalArgumentException("Sui path index exceeds 2147483647");
        }
    }

}
