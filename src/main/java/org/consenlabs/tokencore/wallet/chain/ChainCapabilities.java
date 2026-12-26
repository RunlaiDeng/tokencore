package org.consenlabs.tokencore.wallet.chain;

import org.consenlabs.tokencore.wallet.model.ChainType;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

/** Conservative wallet-core capability inventory. It describes local APIs, not chain/network health. */
public final class ChainCapabilities {
    public enum Feature {
        ADDRESS, ENCRYPTED_KEY_IMPORT, MNEMONIC_DERIVATION, NATIVE_TRANSFER,
        TOKEN_TRANSFER, TYPED_DATA, SIGN_PREPARED_TRANSACTION, RPC_BROADCAST, RPC_BALANCE_OR_SCAN,
        POST_QUANTUM_SIGNATURE, NATIVE_SEGWIT_TRANSFER, TOKEN_ACCOUNT_PROVISIONING, IBC_CLASSIC_TRANSFER,
        XCM_PEOPLE_DOT_TELEPORT_SIGNING, ATOMIC_TOKEN_ACCOUNT_PAYMENT, ATOMIC_TOKEN_2022_FEE_PAYMENT,
        POST_QUANTUM_MNEMONIC_DERIVATION, TRUSTLINE_SETUP, XRP_X_ADDRESS, FILECOIN_BLS_RECIPIENT, FILECOIN_FEVM_RECIPIENT, BCH_CASHADDR, BCH_P2PKH_UTXOS, COSMOS_CW20_TRANSFER,
        STELLAR_MUXED_RECIPIENT, XRP_NETWORK_ID_PAYMENT, STELLAR_ACCOUNT_CREATION
    }

    public enum Level {
        /** Supported local API with a regression or interoperability fixture. */
        LOCAL_TESTED,
        /** An adapter exists but is not certified against a current live network. */
        LEGACY_ADAPTER,
        /** This flow relies on RPC transaction preparation by the caller or provider. */
        NODE_ASSISTED,
        NOT_IMPLEMENTED
    }

    private ChainCapabilities() {}

    public static Map<Feature, Level> describe(String chainType) {
        String canonical = ChainRegistry.normalize(chainType);
        ChainFamily family = ChainRegistry.getInstance().resolveFamily(canonical);
        EnumMap<Feature, Level> result = new EnumMap<>(Feature.class);
        for (Feature feature : Feature.values()) {
            result.put(feature, Level.NOT_IMPLEMENTED);
        }
        switch (family) {
            case EVM:
                mark(result, Level.LOCAL_TESTED,
                        Feature.ADDRESS, Feature.MNEMONIC_DERIVATION, Feature.NATIVE_TRANSFER, Feature.TOKEN_TRANSFER, Feature.TYPED_DATA);
                if (ChainType.ETHEREUM.equals(canonical)) {
                    mark(result, Level.LOCAL_TESTED, Feature.ENCRYPTED_KEY_IMPORT);
                }
                break;
            case BITCOIN_STYLE_UTXO:
                mark(result, Level.LOCAL_TESTED, Feature.ADDRESS, Feature.MNEMONIC_DERIVATION);
                mark(result, Level.LEGACY_ADAPTER, Feature.NATIVE_TRANSFER, Feature.ENCRYPTED_KEY_IMPORT);
                if (ChainType.BITCOIN.equals(canonical)) {
                    mark(result, Level.LOCAL_TESTED, Feature.NATIVE_SEGWIT_TRANSFER);
                } else if (ChainType.BITCOINCASH.equals(canonical)) {
                    mark(result, Level.LOCAL_TESTED, Feature.NATIVE_TRANSFER, Feature.BCH_CASHADDR, Feature.BCH_P2PKH_UTXOS);
                }
                break;
            case TRON:
                mark(result, Level.LOCAL_TESTED, Feature.ADDRESS, Feature.SIGN_PREPARED_TRANSACTION);
                mark(result, Level.NODE_ASSISTED, Feature.NATIVE_TRANSFER, Feature.TOKEN_TRANSFER);
                mark(result, Level.LEGACY_ADAPTER, Feature.ENCRYPTED_KEY_IMPORT, Feature.MNEMONIC_DERIVATION);
                break;
            case FILECOIN:
                mark(result, Level.LOCAL_TESTED, Feature.ADDRESS, Feature.ENCRYPTED_KEY_IMPORT, Feature.NATIVE_TRANSFER,
                        Feature.FILECOIN_BLS_RECIPIENT, Feature.FILECOIN_FEVM_RECIPIENT);
                mark(result, Level.LEGACY_ADAPTER, Feature.MNEMONIC_DERIVATION);
                break;
            case EOS:
                mark(result, Level.LEGACY_ADAPTER,
                        Feature.ADDRESS, Feature.ENCRYPTED_KEY_IMPORT, Feature.MNEMONIC_DERIVATION, Feature.NATIVE_TRANSFER);
                break;
            case SOLANA:
                mark(result, Level.LOCAL_TESTED, Feature.ADDRESS, Feature.ENCRYPTED_KEY_IMPORT, Feature.NATIVE_TRANSFER,
                        Feature.MNEMONIC_DERIVATION, Feature.TOKEN_TRANSFER, Feature.TOKEN_ACCOUNT_PROVISIONING,
                        Feature.ATOMIC_TOKEN_ACCOUNT_PAYMENT, Feature.ATOMIC_TOKEN_2022_FEE_PAYMENT);
                break;
            case COSMOS:
                mark(result, Level.LOCAL_TESTED, Feature.ADDRESS, Feature.NATIVE_TRANSFER, Feature.IBC_CLASSIC_TRANSFER,
                        Feature.TOKEN_TRANSFER, Feature.COSMOS_CW20_TRANSFER);
                break;
            case XRP:
                mark(result, Level.LOCAL_TESTED, Feature.ADDRESS, Feature.NATIVE_TRANSFER,
                        Feature.XRP_X_ADDRESS, Feature.XRP_NETWORK_ID_PAYMENT);
                break;
            case APTOS:
                mark(result, Level.LOCAL_TESTED, Feature.ADDRESS, Feature.NATIVE_TRANSFER,
                        Feature.POST_QUANTUM_SIGNATURE, Feature.POST_QUANTUM_MNEMONIC_DERIVATION);
                break;
            case STELLAR:
                mark(result, Level.LOCAL_TESTED, Feature.ADDRESS, Feature.NATIVE_TRANSFER,
                        Feature.TOKEN_TRANSFER, Feature.TRUSTLINE_SETUP, Feature.STELLAR_MUXED_RECIPIENT,
                        Feature.STELLAR_ACCOUNT_CREATION);
                break;
            case POLKADOT_ASSET_HUB:
                mark(result, Level.LOCAL_TESTED, Feature.ADDRESS, Feature.NATIVE_TRANSFER,
                        Feature.XCM_PEOPLE_DOT_TELEPORT_SIGNING);
                break;
            case SUI:
            case NEAR:
                mark(result, Level.LOCAL_TESTED, Feature.ADDRESS, Feature.NATIVE_TRANSFER, Feature.POST_QUANTUM_SIGNATURE,
                        Feature.POST_QUANTUM_MNEMONIC_DERIVATION);
                break;
            default:
                throw new IllegalStateException("Unclassified chain family");
        }
        return Collections.unmodifiableMap(result);
    }

    private static void mark(Map<Feature, Level> map, Level level, Feature... features) {
        for (Feature feature : features) {
            map.put(feature, level);
        }
    }
}
