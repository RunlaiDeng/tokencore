package org.consenlabs.tokencore.wallet.model;

import org.consenlabs.tokencore.wallet.chain.ChainRegistry;

public class ChainType {
    public final static String ETHEREUM = "ETHEREUM";
    public final static String BITCOIN = "BITCOIN";
    public final static String EOS = "EOS";
    public final static String LITECOIN = "LITECOIN";
    public final static String DASH = "DASH";
    public final static String BITCOINCASH = "BITCOINCASH";
    public final static String BITCOINSV = "BITCOINSV";
    public final static String DOGECOIN = "DOGECOIN";
    public final static String TRON = "TRON";
    public final static String FILECOIN = "FILECOIN";
    public final static String SOLANA = "SOLANA";
    public final static String COSMOS = "COSMOS";
    public final static String XRP = "XRP";
    public final static String APTOS = "APTOS";
    public final static String SUI = "SUI";
    public final static String STELLAR = "STELLAR";
    public final static String NEAR = "NEAR";
    public final static String POLKADOT_ASSET_HUB = "POLKADOT_ASSET_HUB";


    public static void validate(String type) {
        if (!ChainRegistry.getInstance().isSupportedChainType(type)) {
            throw new TokenException(Messages.WALLET_INVALID_TYPE);
        }
    }
}
