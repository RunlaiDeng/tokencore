package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.FilecoinAddressCreator;
import org.consenlabs.tokencore.wallet.address.FilecoinEvmAddress;
import org.consenlabs.tokencore.wallet.address.FilecoinEvmAddress.Network;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.math.BigInteger;
import java.util.Locale;
import java.util.Properties;

import static org.consenlabs.tokencore.wallet.address.FilecoinEvmAddress.Network.MAINNET;
import static org.consenlabs.tokencore.wallet.address.FilecoinEvmAddress.Network.TEST_NETWORK;
import static org.junit.jupiter.api.Assertions.*;

class FilecoinRecipientTest {
    private static final Properties DATA = fixture();
    private static final BigInteger AMOUNT = new BigInteger("10000000000000000000");
    private static final BigInteger CAP = BigInteger.valueOf(65537), PREMIUM = BigInteger.valueOf(128);
    private static final byte[] PUBLIC_FIXTURE_KEY = new byte[32];

    static { PUBLIC_FIXTURE_KEY[31] = 2; }

    @Test
    void nativeBlsRecipientsMatchCanonicalMessageAndSignatureOnBothNetworkPrefixes() {
        for (String net : new String[] {"mainnet","testnet"}) {
            String label=net+".bls";
            String from=field(label,"from"), to=field(label,"to");
            assertEquals(field(label,"recipientBytes"),NumericUtil.bytesToHex(FilecoinAddressCreator.decodeProtocolThree(to)));
            FileTransaction tx=new FileTransaction(from,to,AMOUNT,7,54321,CAP,PREMIUM);
            assertVector(label,tx);
            // Preserve compatibility with previous padded sender lookup on an independently selected prefix.
            assertVector(label,new FileTransaction(from+"=",to,AMOUNT,7,54321,CAP,PREMIUM));
        }
    }

    @Test
    void fevmExplicitInvokePreservesExactDestinationAndMethodWithNoCalldata() {
        for (Network network : Network.values()) {
            String label=(network==MAINNET?"mainnet":"testnet")+".evm";
            String from=field(label,"from"), to=field(label,"to"), eth=field(label,"ethAddress");
            FilecoinEvmAddress target=FilecoinEvmAddress.fromEthereumAddress(network,eth);
            assertEquals(to,target.toFilecoinAddress());
            assertEquals(eth,target.toEthereumAddress());
            assertEquals(field(label,"recipientBytes"),NumericUtil.bytesToHex(target.toBytes()));
            assertEquals(eth,FilecoinEvmAddress.fromFilecoinAddress(network,to).toEthereumAddress());
            assertEquals(to,FilecoinEvmAddress.fromEthereumAddress(network,eth.toLowerCase(Locale.ROOT)).toFilecoinAddress());
            assertEquals(to,FilecoinEvmAddress.fromEthereumAddress(network,"0x"+eth.substring(2).toUpperCase(Locale.ROOT)).toFilecoinAddress());
            target.toBytes()[2]^=0x01; // returned bytes cannot alter the reviewed target
            FileTransaction tx=FileTransaction.toEvmRecipient(from,target,AMOUNT,7,54321,CAP,PREMIUM);
            assertEquals(FileTransaction.INVOKE_EVM,tx.getMethod());
            assertEquals(to,tx.getRecipient());
            assertVector(label,tx);
            assertVector(label,tx.withGas(7,54321,CAP,PREMIUM));
        }
    }

    @Test
    void rejectsMalformedOrCrossNetworkAccountAddressesAndNativeEvmBareSend() {
        String from=field("mainnet.bls","from"), bls=field("mainnet.bls","to");
        String evm=field("mainnet.evm","to"), eth=field("mainnet.evm","ethAddress");
        assertThrows(IllegalArgumentException.class,()->new FileTransaction(from,mutate(bls),AMOUNT,7,54321,CAP,PREMIUM));
        assertThrows(IllegalArgumentException.class,()->new FileTransaction(from,bls+"=",AMOUNT,7,54321,CAP,PREMIUM));
        assertThrows(IllegalArgumentException.class,()->new FileTransaction(from,bls.toUpperCase(Locale.ROOT),AMOUNT,7,54321,CAP,PREMIUM));
        assertThrows(IllegalArgumentException.class,()->new FileTransaction(from,field("testnet.bls","to"),AMOUNT,7,54321,CAP,PREMIUM));
        assertThrows(IllegalArgumentException.class,()->new FileTransaction(bls,from,AMOUNT,7,54321,CAP,PREMIUM));
        // An EVM destination must NEVER be serialized through the native bare-send constructor.
        assertThrows(IllegalArgumentException.class,()->new FileTransaction(from,evm,AMOUNT,7,54321,CAP,PREMIUM));
        assertThrows(IllegalArgumentException.class,()->new FileTransaction(from,eth,AMOUNT,7,54321,CAP,PREMIUM));
        assertThrows(IllegalArgumentException.class,()->new FileTransaction(from,"f01234",AMOUNT,7,54321,CAP,PREMIUM));
        assertThrows(IllegalArgumentException.class,()->new FileTransaction(from,"f2"+from.substring(2),AMOUNT,7,54321,CAP,PREMIUM));
        assertThrows(IllegalArgumentException.class,()->FileTransaction.toEvmRecipient(from,
                FilecoinEvmAddress.fromEthereumAddress(TEST_NETWORK,eth),AMOUNT,7,54321,CAP,PREMIUM));
        assertThrows(IllegalArgumentException.class,()->FilecoinEvmAddress.fromFilecoinAddress(TEST_NETWORK,evm));
        assertThrows(IllegalArgumentException.class,()->FilecoinEvmAddress.fromFilecoinAddress(MAINNET,evm+"="));
        assertThrows(IllegalArgumentException.class,()->FilecoinEvmAddress.fromFilecoinAddress(MAINNET,mutate(evm)));
        assertThrows(IllegalArgumentException.class,()->FilecoinEvmAddress.fromFilecoinAddress(MAINNET,evm.replaceFirst("410f","4010f")));
        assertThrows(IllegalArgumentException.class,()->FilecoinEvmAddress.fromEthereumAddress(MAINNET,
                eth.replace("Eb","eb"))); // invalid mixed checksum
    }

    @Test
    void rejectsReservedMaskedIdShortPayloadZeroPaymentAndIncorrectSigner() {
        String from=field("mainnet.evm","from"), eth=field("mainnet.evm","ethAddress");
        for (int i=0;i<4;i++) {
            final int index=i;
            assertThrows(IllegalArgumentException.class,()->FilecoinEvmAddress.fromFilecoinAddress(MAINNET,DATA.getProperty("reserved."+index)));
        }
        assertThrows(IllegalArgumentException.class,()->FilecoinEvmAddress.fromFilecoinAddress(MAINNET,DATA.getProperty("short")));
        for (String special : new String[]{"0xff0000000000000000000000000000000000002a",
                "0x0000000000000000000000000000000000000000",
                "0x0000000000000000000000000000000000000001",
                "0xfe00000000000000000000000000000000000003"}) {
            assertThrows(IllegalArgumentException.class,()->FilecoinEvmAddress.fromEthereumAddress(MAINNET,special));
        }
        FilecoinEvmAddress target=FilecoinEvmAddress.fromEthereumAddress(MAINNET,eth);
        assertThrows(IllegalArgumentException.class,()->FileTransaction.toEvmRecipient(from,target,BigInteger.ZERO,7,54321,CAP,PREMIUM));
        assertThrows(IllegalArgumentException.class,()->FileTransaction.toEvmRecipient(from,target,AMOUNT,7,54321,PREMIUM,CAP));
        FileTransaction tx=FileTransaction.toEvmRecipient(from,target,AMOUNT,7,54321,CAP,PREMIUM);
        byte[] wrong=PUBLIC_FIXTURE_KEY.clone();wrong[31]=3;
        assertThrows(IllegalArgumentException.class,()->tx.sign(wrong));
        assertThrows(IllegalArgumentException.class,()->tx.sign(new byte[31]));
    }

    @Test
    void capabilityIsRecipientOnlyNotNewSenderOrNetworkSettlement() {
        ChainCapabilities.Feature bls=ChainCapabilities.Feature.FILECOIN_BLS_RECIPIENT;
        ChainCapabilities.Feature fevm=ChainCapabilities.Feature.FILECOIN_FEVM_RECIPIENT;
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED,ChainCapabilities.describe(ChainType.FILECOIN).get(bls));
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED,ChainCapabilities.describe(ChainType.FILECOIN).get(fevm));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,ChainCapabilities.describe(ChainType.FILECOIN)
                .get(ChainCapabilities.Feature.RPC_BROADCAST));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,ChainCapabilities.describe(ChainType.ETHEREUM).get(fevm));
    }

    private static String mutate(String value) {
        // Alter a high-order base32 character to ensure that checksum comparison is exercised.
        int at=value.startsWith("f410f")?5:2;
        char c=value.charAt(at);
        return value.substring(0,at)+(c=='a'?'b':'a')+value.substring(at+1);
    }
    private static void assertVector(String label,FileTransaction tx) {
        assertEquals(Long.parseLong(field(label,"method")),tx.getMethod());
        assertEquals(field(label,"unsigned"),NumericUtil.bytesToHex(tx.encodeUnsigned()));
        assertEquals(field(label,"cid"),tx.unsignedMessageCid());
        TxSignResult result=tx.sign(PUBLIC_FIXTURE_KEY);
        assertEquals(field(label,"digest"),result.getTxHash());
        assertEquals(field(label,"rsv"),result.getSignedTx());
    }
    private static String field(String label,String key) { return DATA.getProperty(label+"."+key); }
    private static Properties fixture() {
        try(InputStream in=FilecoinRecipientTest.class.getResourceAsStream("/filecoin/recipient-vectors.properties")) {
            Properties p=new Properties();p.load(in);return p;
        } catch(Exception e){throw new IllegalStateException("Missing independent Filecoin fixtures",e);}
    }
}
