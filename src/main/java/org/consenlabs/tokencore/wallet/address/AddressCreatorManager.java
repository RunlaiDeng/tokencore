package org.consenlabs.tokencore.wallet.address;

import org.bitcoinj.core.NetworkParameters;
import org.bitcoinj.params.MainNetParams;
import org.bitcoinj.params.TestNet3Params;
import org.consenlabs.tokencore.wallet.chain.ChainRegistry;
import org.consenlabs.tokencore.wallet.chain.UtxoChainRegistration;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.consenlabs.tokencore.wallet.network.*;

public class AddressCreatorManager {

    public static AddressCreator getInstance(String type, boolean isMainnet, String segWit) {
        if (ChainType.ETHEREUM.equals(type) || ChainRegistry.getInstance().isRegisteredEvm(type)) {
            return new EthereumAddressCreator();
        }else if (ChainType.FILECOIN.equals(type)) {
            return new FilecoinAddressCreator();
        } else if (ChainType.COSMOS.equalsIgnoreCase(type)) {
            return new CosmosAddressCreator("cosmos");
        } else if (ChainType.APTOS.equalsIgnoreCase(type)) {
            return new AptosAddressCreator();
        } else if (ChainType.STELLAR.equalsIgnoreCase(type)) {
            return new StellarAddressCreator();
        } else if (ChainType.POLKADOT_ASSET_HUB.equalsIgnoreCase(type)) {
            return new PolkadotSs58AddressCreator();
        } else if (ChainType.NEAR.equalsIgnoreCase(type)) {
            return new NearAddressCreator();
        } else if (ChainType.SUI.equalsIgnoreCase(type)) {
            return new SuiAddressCreator();
        } else if (ChainType.XRP.equalsIgnoreCase(type)) {
            return new XrpAddressCreator();
        } else if (ChainType.SOLANA.equalsIgnoreCase(type)) {
            return new SolanaAddressCreator();
        } else if (ChainType.TRON.equals(type)) {
            return new TronAddressCreator();
        } else if (ChainType.LITECOIN.equals(type)) {
            NetworkParameters network = LitecoinMainNetParams.get();
            return new BitcoinAddressCreator(network);
        } else if (ChainType.DASH.equals(type)) {
            NetworkParameters network = DashMainNetParams.get();
            return new BitcoinAddressCreator(network);
        } else if (ChainType.DOGECOIN.equals(type)) {
            NetworkParameters network = DogecoinMainNetParams.get();
            return new BitcoinAddressCreator(network);
        } else if (ChainType.BITCOINSV.equals(type)) {
            NetworkParameters network = BitcoinSvMainNetParams.get();
            return new BitcoinAddressCreator(network);
        } else if (ChainType.BITCOINCASH.equals(type)) {
            NetworkParameters network = BitcoinCashMainNetParams.get();
            return new BitcoinAddressCreator(network);
        } else if (ChainType.BITCOIN.equals(type)) {
            NetworkParameters network = isMainnet ? MainNetParams.get() : TestNet3Params.get();
            if (Metadata.P2WPKH.equals(segWit)) {
                return new SegWitBitcoinAddressCreator(network);
            }
            return new BitcoinAddressCreator(network);
        } else {
            UtxoChainRegistration reg = ChainRegistry.getInstance().getUtxoRegistration(type);
            if (reg != null) {
                return new BitcoinAddressCreator(reg.getNetworkParameters());
            }
            throw new TokenException(Messages.WALLET_INVALID_TYPE);
        }
    }

}
