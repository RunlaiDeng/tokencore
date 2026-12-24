package org.consenlabs.tokencore.wallet.keystore;

import org.bitcoinj.core.Base58;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.FilecoinAddressCreator;
import org.consenlabs.tokencore.wallet.chain.ChainRegistry;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.Network;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.consenlabs.tokencore.wallet.validators.ETHAddressValidator;

import java.security.MessageDigest;

/** Only allow documented address spellings, not a change of account. */
final class RotationIdentity {
    private RotationIdentity() {}

    static void requireLegacyMetadata(Metadata metadata, String walletType) {
        if (metadata == null || metadata.getChainType() == null || metadata.getBackup() == null
                || (metadata.getWalletType() != null && !walletType.equals(metadata.getWalletType()))) {
            throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
        }
        String chain = metadata.getChainType();
        // These built-in legacy network parameter classes support mainnet
        // only. A contradictory explicit TESTNET label is not a migration.
        if (Network.TESTNET.equalsIgnoreCase(metadata.getNetwork())
                && (ChainType.LITECOIN.equals(chain) || ChainType.DASH.equals(chain)
                || ChainType.DOGECOIN.equals(chain) || ChainType.BITCOINCASH.equals(chain)
                || ChainType.BITCOINSV.equals(chain))) {
            throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
        }
    }

    static void requireSameAddress(Metadata metadata, String stored, String derived) {
        if (metadata == null || metadata.getChainType() == null
                || stored == null || derived == null || stored.isEmpty()) {
            throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
        }
        String chain = metadata.getChainType();
        boolean same;
        try {
            if (ChainRegistry.getInstance().isRegisteredEvm(chain)) {
                new ETHAddressValidator(stored).validate();
                new ETHAddressValidator(derived).validate();
                same = stripHexPrefix(stored).equalsIgnoreCase(stripHexPrefix(derived));
            } else if (ChainType.TRON.equals(chain)) {
                same = MessageDigest.isEqual(tronBytes(stored), tronBytes(derived));
            } else if (ChainType.FILECOIN.equals(chain)) {
                // Historical constructors stored the padded f1 spelling even
                // on explicitly configured testnet wallets. Retain it. A t1
                // spelling is accepted only for explicitly testnet metadata.
                boolean network = stored.startsWith("f1")
                        || (stored.startsWith("t1") && Network.TESTNET.equalsIgnoreCase(metadata.getNetwork()));
                same = network && MessageDigest.isEqual(FilecoinAddressCreator.decodeProtocolOne(stored),
                        FilecoinAddressCreator.decodeProtocolOne(derived));
            } else {
                // Base58 keys/addresses and all other existing formats are
                // case-sensitive; do not guess a new or alternate representation.
                same = stored.equals(derived);
            }
        } catch (RuntimeException e) {
            throw new TokenException(Messages.WALLET_INVALID_KEYSTORE, e);
        }
        if (!same) throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
    }

    private static String stripHexPrefix(String value) {
        return value.startsWith("0x") || value.startsWith("0X") ? value.substring(2) : value;
    }

    private static byte[] tronBytes(String value) {
        String hex = stripHexPrefix(value);
        byte[] address;
        if (hex.matches("41[0-9a-fA-F]{40}")) address = NumericUtil.hexToBytes(hex);
        else if (value.matches("T[1-9A-HJ-NP-Za-km-z]{33}")) address = Base58.decodeChecked(value);
        else throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
        if (address.length != 21 || address[0] != 0x41) {
            throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
        }
        return address;
    }
}
