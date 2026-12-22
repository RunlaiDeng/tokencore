package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.protobuf.Any;
import com.google.protobuf.ByteString;
import org.bitcoinj.core.Base58;
import org.consenlabs.tokencore.foundation.crypto.BitcoinSecp256k1Key;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.*;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.Network;
import org.consenlabs.tokencore.wallet.transaction.*;
import org.consenlabs.tokencore.wallet.validators.PrivateKeyValidator;
import org.tron.trident.proto.Chain;
import org.tron.trident.proto.Contract;

import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.stream.Stream;

/** Test-only interoperability using public SEC 1 endpoints and synthetic offline payloads. */
public final class Secp256k1InteropDriver {
    static final String MESSAGE = "offline SEC 1 boundary fixture";
    static final String PASSWORD = "public example only";
    static final String TO = "0x0000000000000000000000000000000000000021";
    static final String COSMOS_CHAIN = "cosmos-offline-1";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private Secp256k1InteropDriver() {
    }

    public static void main(String[] args) throws Exception {
        if (!EthereumSign.class.getProtectionDomain().getCodeSource().getLocation().getPath().endsWith(".jar")) {
            throw new IllegalStateException("Interop must exercise the packaged SDK JAR");
        }
        JsonNode input = MAPPER.readTree(System.in);
        Path dir = Files.createTempDirectory("tokencore-public-secpfixtures-");
        try {
            WalletManager.storage = () -> dir.toFile();
            System.out.println(render(input.get("key").textValue(), input.get("typed")));
        } finally {
            WalletManager.clearKeystoreMap();
            Identity.currentIdentity = null;
            try (Stream<Path> walk = Files.walk(dir)) {
                walk.sorted(Comparator.reverseOrder()).map(Path::toFile).forEach(File::delete);
            }
        }
    }

    private static ObjectNode render(String input, JsonNode typed) throws Exception {
        byte[] key = PrivateKeyValidator.validatedBytes(input);
        try {
            ObjectNode output = MAPPER.createObjectNode();
            EthereumAddressCreator evm = new EthereumAddressCreator();
            output.put("ethereum", evm.fromPrivateKey(key)).put("ethereumText", evm.fromPrivateKey(input));
            output.put("messageSignature", EthereumSign.sign(MESSAGE, key));
            output.put("messageRecovery", EthereumSign.recoverAddress(MESSAGE, output.get("messageSignature").asText()));
            output.put("personalSignature", EthereumSign.personalSign(MESSAGE, key));
            output.put("typedSignature", TypedDataSigner.signTypedDataV4Hex(typed, key));

            BigInteger chain = BigInteger.valueOf(50);
            EthereumTransaction legacy = new EthereumTransaction(BigInteger.valueOf(3), BigInteger.valueOf(4_000_000_000L),
                    BigInteger.valueOf(21_000), TO, BigInteger.valueOf(12), "0x");
            Eip1559Transaction feeMarket = new Eip1559Transaction(chain, BigInteger.valueOf(3), BigInteger.valueOf(100_000_000L),
                    BigInteger.valueOf(4_000_000_000L), BigInteger.valueOf(21_000), TO, BigInteger.valueOf(12), "0x");
            writeTx(output, "legacy", legacy.sign(chain, key));
            writeTx(output, "modern", feeMarket.sign(chain, key));

            Identity.createIdentity("fixture", PASSWORD, "", Network.TESTNET, Metadata.NONE);
            Wallet imported = WalletManager.importWalletFromPrivateKey(metadata(ChainType.ETHEREUM), input, PASSWORD, false);
            ObjectNode exported = (ObjectNode) MAPPER.readTree(WalletManager.exportKeystore(imported.getId(), PASSWORD));
            output.set("exported", exported.deepCopy());
            exported.remove("address");
            Wallet restored = WalletManager.importWalletFromKeystore(metadata(ChainType.ETHEREUM), exported.toString(), PASSWORD, true);
            output.put("restored", restored.getAddress());
            output.put("legacyVaultRaw", legacy.signTransaction("50", PASSWORD, restored).getSignedTx());
            output.put("modernVaultRaw", feeMarket.signTransaction("50", PASSWORD, restored).getSignedTx());

            FilecoinAddressCreator file = new FilecoinAddressCreator();
            String source = file.canonicalFromPrivateKey(key, false);
            output.put("filePayload", hex(FilecoinAddressCreator.decodeProtocolOne(source)));
            output.put("fileVaultAddress", v3Address(ChainType.FILECOIN, input));
            FileTransaction fileTx = new FileTransaction(source, "t17uoq6tp427uzv7fztkbsnn64iwotfrristwpryy",
                    BigInteger.ONE, 1, 10000, BigInteger.ONE, BigInteger.ONE);
            output.put("fileUnsigned", hex(fileTx.encodeUnsigned()));
            TxSignResult fileSigned = fileTx.sign(key);
            output.put("fileSig", hex(java.util.Base64.getDecoder().decode(fileSigned.getSignedTx())));
            output.put("fileDigest", fileSigned.getTxHash());

            CosmosAddressCreator cosmos = new CosmosAddressCreator("cosmos");
            String cosmosFrom = cosmos.fromPrivateKey(key);
            output.put("cosmosPayload", hex(cosmos.decodeAddress(cosmosFrom)));
            TxSignResult cosmosTx = new CosmosBankSend("cosmos", COSMOS_CHAIN, cosmosFrom,
                    "cosmos10ht9tyks4vh7p5p904t340cr9nvahy7u8e84x9", "uatom", BigInteger.ONE, "uatom",
                    BigInteger.valueOf(650), BigInteger.valueOf(11), BigInteger.valueOf(19),
                    BigInteger.valueOf(120_000), "offline vector", BigInteger.ZERO).sign(COSMOS_CHAIN, key);
            output.put("cosmosRaw", cosmosTx.getSignedTx()).put("cosmosHash", cosmosTx.getTxHash());

            TronAddressCreator tron = new TronAddressCreator();
            output.put("tronAddress", tron.fromPrivateKey(key)).put("tronVaultAddress", v3Address(ChainType.TRON, input));
            Chain.Transaction unsigned = tronUnsigned(tron.fromPrivateKey(key));
            TxSignResult tronTx = TronTransaction.signPreparedTransaction(unsigned, key);
            Chain.Transaction signed = Chain.Transaction.parseFrom(NumericUtil.hexToBytes(tronTx.getSignedTx()));
            if (!unsigned.getRawData().equals(signed.getRawData())) {
                throw new IllegalStateException("TRON signer changed the reviewed raw data");
            }
            output.put("tronUnsigned", hex(unsigned.getRawData().toByteArray()));
            output.put("tronSig", hex(signed.getSignature(0).toByteArray())).put("tronHash", tronTx.getTxHash());

            BitcoinSecp256k1Key bitcoin = new BitcoinSecp256k1Key(key);
            BitcoinNativeSegwitAddressCreator nativeAddress =
                    new BitcoinNativeSegwitAddressCreator(BitcoinNativeSegwitAddressCreator.Network.REGTEST);
            output.put("bitcoinPublic", hex(bitcoin.compressedPublicKey()));
            output.put("bitcoinPayload", hex(nativeAddress.decodeAddress(nativeAddress.fromPrivateKey(key))));
            byte[] bitcoinDigest = Hash.sha256(MESSAGE.getBytes(StandardCharsets.UTF_8));
            output.put("bitcoinDer", hex(bitcoin.signBitcoinDigest(bitcoinDigest)));
            return output;
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static String v3Address(String chain, String key) {
        return org.consenlabs.tokencore.wallet.keystore.V3Keystore.create(metadata(chain), PASSWORD, key).getAddress();
    }

    private static Metadata metadata(String chain) {
        return new Metadata(chain, Network.TESTNET, "public interoperability fixture", "", Metadata.NONE);
    }

    static Chain.Transaction tronUnsigned(String from) {
        Contract.TransferContract transfer = Contract.TransferContract.newBuilder()
                .setOwnerAddress(ByteString.copyFrom(Base58.decodeChecked(from)))
                .setToAddress(ByteString.copyFrom(NumericUtil.hexToBytes("411212121212121212121212121212121212121212")))
                .setAmount(1).build();
        Chain.Transaction.raw raw = Chain.Transaction.raw.newBuilder()
                .setRefBlockBytes(ByteString.copyFrom(new byte[] {0, 42}))
                .setRefBlockHash(ByteString.copyFrom(new byte[8]))
                .setTimestamp(1_700_000_000_000L).setExpiration(1_700_000_060_000L)
                .addContract(Chain.Transaction.Contract.newBuilder().setType(
                        Chain.Transaction.Contract.ContractType.TransferContract).setParameter(Any.pack(transfer)))
                .build();
        return Chain.Transaction.newBuilder().setRawData(raw).build();
    }

    private static void writeTx(ObjectNode output, String label, TxSignResult tx) {
        output.put(label + "Raw", tx.getSignedTx()).put(label + "Hash", tx.getTxHash());
    }

    private static String hex(byte[] bytes) {
        return NumericUtil.bytesToHex(bytes);
    }
}
