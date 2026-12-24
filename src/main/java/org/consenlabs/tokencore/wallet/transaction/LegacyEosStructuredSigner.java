package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.eblock.eos4j.api.vo.SignParam;
import io.eblock.eos4j.api.vo.transaction.push.Tx;
import io.eblock.eos4j.api.vo.transaction.push.TxAction;
import io.eblock.eos4j.api.vo.transaction.push.TxRequest;
import org.bitcoinj.core.Base58;
import org.bouncycastle.crypto.digests.RIPEMD160Digest;
import org.consenlabs.tokencore.foundation.crypto.BitcoinSecp256k1Key;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.crypto.Secp256k1PrivateKey;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Restricted legacy structured request encoder. Retains EOS4J's public DTO contract, not its signer. */
final class LegacyEosStructuredSigner {
    private static final long UINT32 = 0xffff_ffffL;
    private static final long MAX_ASSET = (1L << 62) - 1;
    private static final String NAME_ALPHABET = ".12345abcdefghijklmnopqrstuvwxyz";
    private static final Pattern ASSET = Pattern.compile("([0-9]{1,19})(?:\\.([0-9]{1,18}))? ([A-Z]{1,7})");

    private LegacyEosStructuredSigner() {}

    static Prepared transfer(SignParam params, String contract, String from, String to,
                             String quantity, String memo) {
        long source = name(from), destination = name(to);
        name(contract);
        if (source == destination) throw new IllegalArgumentException("Transfer requires distinct accounts");
        Writer data = new Writer();
        data.le(source, 8);
        data.le(destination, 8);
        writeAsset(data, quantity);
        // Legacy codec encoded supplementary characters as CESU-8; reject that
        // unsupported domain instead of emitting bytes that differ from UTF-8.
        if (memo == null || memo.length() > 256) throw new IllegalArgumentException("Invalid legacy transfer memo");
        for (int i = 0; i < memo.length(); i++) {
            if (Character.isSurrogate(memo.charAt(i)))
                throw new IllegalArgumentException("Legacy transfer memo requires BMP Unicode");
        }
        byte[] memoBytes = memo.getBytes(StandardCharsets.UTF_8);
        if (memoBytes.length > 256) throw new IllegalArgumentException("Transfer memo exceeds 256 bytes");
        data.vector(memoBytes);
        return prepare(params, Arrays.asList(new TxAction(from, contract, "transfer", data.hex())));
    }

    static Prepared create(SignParam params, String creator, String account, String publicKey, Long buyRam) {
        long from = name(creator), to = name(account);
        if (from == to) throw new IllegalArgumentException("New account must differ from creator");
        byte[] key = legacyPublicKey(publicKey);
        long bytes = unsigned32(buyRam, "RAM bytes");
        if (bytes == 0) throw new IllegalArgumentException("RAM bytes must be positive");
        Writer creation = new Writer();
        creation.le(from, 8);
        creation.le(to, 8);
        writeAuthority(creation, key);
        writeAuthority(creation, key);
        Writer ram = new Writer();
        ram.le(from, 8);
        ram.le(to, 8);
        ram.le(bytes, 4);
        return prepare(params, Arrays.asList(new TxAction(creator, "eosio", "newaccount", creation.hex()),
                new TxAction(creator, "eosio", "buyrambytes", ram.hex())));
    }

    private static Prepared prepare(SignParam params, List<TxAction> actions) {
        if (params == null) throw new IllegalArgumentException("Missing EOS SignParam");
        String chainId = params.getChainId();
        Date headTime = params.getHeadBlockTime();
        Long expiryOffset = params.getExp();
        long headMillis = headTime == null ? -1 : headTime.getTime();
        long previousBlock = unsigned32(params.getLastIrreversibleBlockNum(), "last irreversible block");
        long prefix = unsigned32(params.getRefBlockPrefix(), "reference block prefix");
        if (chainId == null || !chainId.matches("[0-9a-fA-F]{64}") || headTime == null
                || headMillis < 0 || expiryOffset == null || expiryOffset < 0)
            throw new IllegalArgumentException("Invalid EOS transaction reference or expiration");
        long head = headMillis / 1000;
        if (head > UINT32 || expiryOffset > UINT32 - head)
            throw new IllegalArgumentException("EOS expiration exceeds uint32");
        long expiry = head + expiryOffset;
        long ref = previousBlock & 0xffffL;

        Writer packed = new Writer();
        packed.bytes(NumericUtil.hexToBytes(chainId));
        packed.le(expiry, 4);
        packed.le(ref, 2);
        packed.le(prefix, 4);
        packed.varuint(0); // max_net_usage_words
        packed.le(0, 1);  // max_cpu_usage_ms
        packed.varuint(0); // delay_sec
        packed.varuint(0); // context_free_actions
        packed.varuint(actions.size());
        for (TxAction action : actions) {
            packed.le(name(action.getAccount()), 8);
            packed.le(name(action.getName()), 8);
            packed.varuint(action.getAuthorization().size());
            action.getAuthorization().forEach(auth -> {
                packed.le(name(auth.getActor()), 8);
                packed.le(name(auth.getPermission()), 8);
            });
            packed.vector(NumericUtil.hexToBytes((String) action.getData()));
        }
        packed.varuint(0); // transaction_extensions
        packed.bytes(new byte[32]); // no context-free data

        Tx tx = new Tx();
        SimpleDateFormat formatter = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.ROOT);
        formatter.setTimeZone(TimeZone.getTimeZone("UTC"));
        tx.setExpiration(formatter.format(new Date(expiry * 1000)));
        // RPC callers may supply the full uint32 LIB; JSON must describe the
        // same lower 16 bits that the signed transaction contains.
        tx.setRef_block_num(ref);
        tx.setRef_block_prefix(prefix);
        tx.setNet_usage_words(0L);
        tx.setMax_cpu_usage_ms(0L);
        tx.setDelay_sec(0L);
        tx.setActions(actions);
        return new Prepared(tx, packed.out.toByteArray());
    }

    static final class Prepared {
        private final Tx tx;
        private final byte[] signingData;
        Prepared(Tx tx, byte[] signingData) {
            this.tx = tx;
            this.signingData = signingData;
        }
        byte[] signingData() { return signingData.clone(); }
        TxSignResult sign(String password, Wallet wallet) {
            String pub = wallet.getKeyPathPrivates().get(0).getPublicKey();
            byte[] expectedKey = legacyPublicKey(pub);
            byte[] secret = wallet.decryptPrvKeyFor(pub, password);
            try {
                if (!Arrays.equals(expectedKey, new Secp256k1PrivateKey(secret).publicKey(true)))
                    throw new TokenException("EOS wallet key does not match its public label");
                String signature = EOSSign.sign(Hash.sha256(signingData), secret);
                String content = new ObjectMapper().writeValueAsString(new TxRequest("none", tx,
                        new String[]{signature}));
                return new TxSignResult(content, "");
            } catch (Exception failure) {
                throw new TokenException("EOS structured signing failed");
            } finally {
                if (secret != null) Arrays.fill(secret, (byte) 0);
            }
        }
    }

    private static long name(String value) {
        if (value == null || value.isEmpty() || value.length() > 13)
            throw new IllegalArgumentException("Invalid Antelope name length");
        long result = 0;
        for (int i = 0; i < value.length(); i++) {
            int n = NAME_ALPHABET.indexOf(value.charAt(i));
            if (n < 0 || (i == 12 && n > 15))
                throw new IllegalArgumentException("Invalid Antelope name character");
            result |= ((long)n) << (i == 12 ? 0 : 59 - 5 * i);
        }
        if (result == 0) throw new IllegalArgumentException("Empty Antelope name");
        return result;
    }

    private static void writeAsset(Writer out, String quantity) {
        if (quantity == null || quantity.length() > 46) throw new IllegalArgumentException("Invalid transfer quantity");
        Matcher m = ASSET.matcher(quantity);
        if (!m.matches()) throw new IllegalArgumentException("Invalid transfer asset format");
        String fractional = m.group(2) == null ? "" : m.group(2);
        BigInteger amount = new BigInteger(m.group(1) + fractional);
        if (amount.signum() <= 0 || amount.compareTo(BigInteger.valueOf(MAX_ASSET)) > 0)
            throw new IllegalArgumentException("Transfer asset exceeds positive int62 range");
        byte[] symbol = m.group(3).getBytes(StandardCharsets.US_ASCII);
        out.le(amount.longValue(), 8);
        out.le(fractional.length(), 1);
        out.bytes(Arrays.copyOf(symbol, 7));
    }

    private static long unsigned32(Long value, String field) {
        if (value == null || value < 0 || value > UINT32)
            throw new IllegalArgumentException("Invalid unsigned EOS " + field);
        return value;
    }

    private static byte[] legacyPublicKey(String value) {
        if (value == null || !value.matches("EOS[1-9A-HJ-NP-Za-km-z]{50}"))
            throw new IllegalArgumentException("Expected legacy EOS K1 public key");
        byte[] decoded = Base58.decode(value.substring(3));
        if (decoded.length != 37) throw new IllegalArgumentException("Invalid legacy EOS K1 key length");
        byte[] key = Arrays.copyOf(decoded, 33);
        RIPEMD160Digest ripemd = new RIPEMD160Digest();
        ripemd.update(key, 0, key.length);
        byte[] checksum = new byte[20];
        ripemd.doFinal(checksum, 0);
        if (!Arrays.equals(Arrays.copyOf(checksum, 4), Arrays.copyOfRange(decoded, 33, 37)))
            throw new IllegalArgumentException("Invalid legacy EOS K1 key checksum");
        BitcoinSecp256k1Key.requireCompressedPublicKey(key);
        return key;
    }

    private static void writeAuthority(Writer out, byte[] key) {
        out.le(1, 4); // threshold
        out.varuint(1); // keys
        out.varuint(0); // K1 public key variant
        out.bytes(key);
        out.le(1, 2); // weight
        out.varuint(0); // accounts
        out.varuint(0); // waits
    }

    private static final class Writer {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        void le(long value, int length) {
            for (int i = 0; i < length; i++) out.write((int)(value >>> (8 * i)) & 255);
        }
        void varuint(int value) {
            while (value >= 128) {
                out.write((value & 127) | 128);
                value >>>= 7;
            }
            out.write(value);
        }
        void bytes(byte[] value) { out.write(value, 0, value.length); }
        void vector(byte[] value) { varuint(value.length); bytes(value); }
        String hex() { return NumericUtil.bytesToHex(out.toByteArray()); }
    }
}
