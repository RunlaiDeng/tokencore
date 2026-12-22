package org.consenlabs.tokencore.wallet.address;

import com.filecoinj.crypto.ECKey;
import com.google.common.io.BaseEncoding;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import ove.crypto.digest.Blake2b;

/** Existing protocol-1 address derivation plus an explicit canonical display format. */
public class FilecoinAddressCreator implements AddressCreator {
    private static final BaseEncoding LOWER_BASE32 = BaseEncoding.base32().lowerCase();

    private String publicKeyToAddress(byte[] pubKeyBytes, boolean canonical, boolean mainnet) {
        byte[] payload = Blake2b.Digest.newInstance(20).digest(pubKeyBytes);
        byte[] checksum = Blake2b.Digest.newInstance(4).digest(ByteUtil.concat(new byte[] {1}, payload));
        BaseEncoding encoding = canonical ? LOWER_BASE32.omitPadding() : LOWER_BASE32;
        return (mainnet ? "f1" : "t1") + encoding.encode(ByteUtil.concat(payload, checksum));
    }

    @Override
    public String fromPrivateKey(String prvKeyHex) {
        return fromPrivateKey(NumericUtil.hexToBytes(prvKeyHex));
    }

    @Override
    public String fromPrivateKey(byte[] prvKeyBytes) {
        // Preserve the historically padded spelling used for existing wallet lookup/storage.
        return publicKeyToAddress(ECKey.fromPrivate(prvKeyBytes).getPubKey(), false, true);
    }

    /** Unpadded Filecoin protocol-1 address for external consumers; existing wallet IDs are unchanged. */
    public String canonicalFromPrivateKey(byte[] prvKeyBytes, boolean mainnet) {
        return publicKeyToAddress(ECKey.fromPrivate(prvKeyBytes).getPubKey(), true, mainnet);
    }
}
