package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Locale;
import java.util.Set;

/** A conservative password rotation contract for recognized built-in wallet formats. */
final class WalletRotationRecord {
    private WalletRotationRecord() {}

    static void requireIdentity(JsonNode record, String id, String address) {
        JsonNode storedId = property(record, "id");
        JsonNode storedAddress = property(record, "address");
        if (storedId == null || !storedId.isTextual() || !id.equals(storedId.textValue())
                || storedAddress == null || !storedAddress.isTextual() || !address.equals(storedAddress.textValue())) {
            throw invalid();
        }
    }

    static void requireSupportedFormat(JsonNode record, boolean hd, boolean mnemonic) {
        String common = "id version address crypto imtokenmeta";
        fields(record, common + (hd ? " encmnemonic mnemonicpath xpub info"
                : mnemonic ? " encmnemonic mnemonicpath" : ""));
        JsonNode meta = property(record, "imtokenmeta");
        fields(meta, "name passwordhint chaintype timestamp network backup source mode wallettype segwit");
        JsonNode crypto = property(record, "crypto");
        fields(crypto, "cipher ciphertext cipherparams kdf kdfparams mac");
        fields(property(crypto,"cipherparams"), "iv");
        JsonNode kdf = property(crypto, "kdf");
        if (kdf == null || !kdf.isTextual()) throw invalid();
        if ("scrypt".equals(kdf.textValue())) fields(property(crypto,"kdfparams"), "dklen salt n r p");
        else if ("pbkdf2".equals(kdf.textValue())) fields(property(crypto,"kdfparams"), "dklen salt c prf");
        else throw invalid();
        if (mnemonic) fields(property(record, "encmnemonic"), "encstr nonce");
        if (hd) {
            JsonNode info = property(record, "info");
            if (info != null && !info.isNull()) {
                fields(info, "curve purpose purpuse");
                JsonNode purpose = property(info, "purpose");
                JsonNode historical = property(info, "purpuse");
                if (purpose != null && historical != null && !purpose.equals(historical)) throw invalid();
            }
        }
    }

    static ObjectNode reencrypted(JsonNode original, JsonNode replacement, boolean mnemonic) {
        ObjectNode result = ((ObjectNode) original).deepCopy();
        replace(result, replacement, "crypto");
        if (mnemonic) replace(result, replacement, "encMnemonic");
        return result;
    }

    private static void replace(ObjectNode result, JsonNode replacement, String property) {
        String name = fieldName(result, property);
        JsonNode value = replacement.get(property);
        if (name == null || value == null || !value.isObject()) throw invalid();
        result.set(name, value);
    }

    private static JsonNode property(JsonNode node, String property) {
        String name = fieldName(node, property);
        return name == null ? null : node.get(name);
    }

    private static String fieldName(JsonNode node, String property) {
        if (node == null || !node.isObject()) throw invalid();
        Iterator<String> names = node.fieldNames();
        String found = null;
        while (names.hasNext()) {
            String name = names.next();
            if (name.equalsIgnoreCase(property)) {
                if (found != null) throw invalid();
                found = name;
            }
        }
        return found;
    }

    private static void fields(JsonNode node, String permitted) {
        if (node == null || !node.isObject()) throw invalid();
        Set<String> allowed = new HashSet<>(Arrays.asList(permitted.split(" ")));
        Set<String> seen = new HashSet<>();
        Iterator<String> names = node.fieldNames();
        while (names.hasNext()) {
            String name = names.next().toLowerCase(Locale.ROOT);
            if (!allowed.contains(name) || !seen.add(name)) throw invalid();
        }
    }

    private static TokenException invalid() {
        return new TokenException(Messages.WALLET_INVALID_KEYSTORE);
    }
}
