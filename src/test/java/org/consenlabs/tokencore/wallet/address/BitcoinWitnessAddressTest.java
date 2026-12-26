package org.consenlabs.tokencore.wallet.address;

import java.util.Arrays;
import java.util.Locale;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.consenlabs.tokencore.wallet.address.BitcoinWitnessAddress.Prefix.*;
import static org.junit.jupiter.api.Assertions.*;

class BitcoinWitnessAddressTest {
    // Complete public witness vectors from BIP350, plus public Bitcoin Core v30.2
    // fixtures for its regtest, testnet4 and signet profiles. Expected programs
    // are taken from the published output scripts, not produced by this codec.
    @ParameterizedTest
    @CsvSource({
        "MAINNET,BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4,0014751e76e8199196d454941c45d1b3a323f1433bd6",
        "TESTNET_OR_SIGNET,tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7,00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
        "MAINNET,bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y,5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
        "MAINNET,BC1SW50QGDZ25J,6002751e",
        "MAINNET,bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs,5210751e76e8199196d454941c45d1b3a323",
        "TESTNET_OR_SIGNET,tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy,0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
        "TESTNET_OR_SIGNET,tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c,5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
        "MAINNET,bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0,512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "REGTEST,bcrt1qan8gntac7z7me2ejt4hpru42ad2f759fmy0m3ejvs98656znv7eqga4uhv,0020ecce89afb8f0bdbcab325d6e11f2aaeb549f50a9d91fb8e64c814faa685367b2",
        "REGTEST,bcrt1pfwxjqvtt4tcxrtdluukfmy2dv7xd2qzdfy6kajv5nwn4yam3wxkq3553uh,51204b8d20316baaf061adbfe72c9d914d678cd5004d49356ec9949ba752777171ac",
        "TESTNET_OR_SIGNET,tb1pae5um27ahn8n73pgexe3kcwlp8dhswpn684h2k2w6t9a7w3eq65qephd5y,5120ee69cdabddbccf3f4428c9b31b61df09db783833d1eb75594ed2cbdf3a3906a8",
        "TESTNET_OR_SIGNET,tb1p35n52jy6xkm4wd905tdy8qtagrn73kqdz73xe4zxpvq9t3fp50aqk3s6gz,51208d2745489a35b75734afa2da43817d40e7e8d80d17a26cd4460b0055c521a3fa"
    })
    void publishedAddressesMatchExactVersionAndProgram(BitcoinWitnessAddress.Prefix prefix, String address, String output) {
        byte[] bytes = NumericUtil.hexToBytes(output);
        int version = bytes[0] == 0 ? 0 : bytes[0] - 0x50;
        byte[] program = Arrays.copyOfRange(bytes, 2, bytes.length);
        assertEquals(bytes[1], program.length);
        BitcoinWitnessAddress decoded = BitcoinWitnessAddress.decode(prefix, address);
        assertSame(prefix, decoded.getPrefix());
        assertEquals(version, decoded.getVersion());
        assertArrayEquals(program, decoded.getProgram());
        assertEquals(address.toLowerCase(Locale.ROOT), decoded.encode());
        assertEquals(decoded.encode(), BitcoinWitnessAddress.fromProgram(prefix, version, program).encode());
        assertArrayEquals(program, BitcoinWitnessAddress.decode(prefix, address.toUpperCase(Locale.ROOT)).getProgram());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
        "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",
        "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
        "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",
        "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
        "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
        "bc1pw5dgrnzv",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
        "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
        "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
        "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",
        "bc1gmk9yu"
    })
    void rejectsEveryInvalidBip350WitnessVector(String address) {
        for (BitcoinWitnessAddress.Prefix prefix : BitcoinWitnessAddress.Prefix.values()) {
            assertThrows(IllegalArgumentException.class, () -> BitcoinWitnessAddress.decode(prefix, address));
        }
    }

    @Test
    void rejectsWrongPrefixAndDoesNotTrimOrFoldUnicode() {
        String valid = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        assertThrows(IllegalArgumentException.class, () -> BitcoinWitnessAddress.decode(TESTNET_OR_SIGNET, valid));
        assertThrows(IllegalArgumentException.class, () -> BitcoinWitnessAddress.decode(REGTEST, valid));
        assertThrows(IllegalArgumentException.class, () -> BitcoinWitnessAddress.decode(MAINNET, valid + " "));
        assertThrows(IllegalArgumentException.class, () -> BitcoinWitnessAddress.decode(MAINNET,
                valid.toUpperCase(Locale.ROOT).replace('K', '\u212a')));
        assertThrows(IllegalArgumentException.class, () -> BitcoinWitnessAddress.decode(MAINNET, null));
    }

    @Test
    void verifiesAllWitnessFormatLengthsAndDefensivelyCopiesPrograms() {
        for (int version = 0; version <= 16; version++) {
            for (int len = 1; len <= 41; len++) {
                final int v = version;
                byte[] input = new byte[len];
                Arrays.fill(input, (byte) 0xff);
                if (len == 1 || len == 41 || (v == 0 && len != 20 && len != 32)) {
                    assertThrows(IllegalArgumentException.class, () -> BitcoinWitnessAddress.fromProgram(REGTEST, v, input));
                } else {
                    BitcoinWitnessAddress value = BitcoinWitnessAddress.fromProgram(REGTEST, v, input);
                    String original = value.encode();
                    assertArrayEquals(input, BitcoinWitnessAddress.decode(REGTEST, original).getProgram());
                    byte[] copy = value.getProgram();
                    input[0] = 0;
                    copy[0] = 1;
                    assertEquals(original, value.encode());
                }
            }
        }
        assertThrows(IllegalArgumentException.class, () -> BitcoinWitnessAddress.fromProgram(MAINNET, -1, new byte[20]));
        assertThrows(IllegalArgumentException.class, () -> BitcoinWitnessAddress.fromProgram(MAINNET, 17, new byte[20]));
        assertThrows(IllegalArgumentException.class, () -> BitcoinWitnessAddress.fromProgram(MAINNET, 0, null));
    }

    @Test
    void historicalP2wpkhDecoderRetainsItsNarrowScope() {
        BitcoinNativeSegwitAddressCreator old = new BitcoinNativeSegwitAddressCreator(
                BitcoinNativeSegwitAddressCreator.Network.MAINNET);
        assertArrayEquals(NumericUtil.hexToBytes("751e76e8199196d454941c45d1b3a323f1433bd6"),
                old.decodeAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        assertThrows(IllegalArgumentException.class, () -> old.decodeAddress(
                "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"));
        assertThrows(IllegalArgumentException.class, () -> old.decodeAddress(
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"));
    }
}
