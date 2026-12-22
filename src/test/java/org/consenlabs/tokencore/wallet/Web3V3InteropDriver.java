package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.Network;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.stream.Stream;

/** Test-only driver. The interoperability oracle feeds only public and synthetic fixtures. */
public final class Web3V3InteropDriver {
  private Web3V3InteropDriver() {
  }

  public static void main(String[] args) throws IOException {
    if (!WalletManager.class.getProtectionDomain().getCodeSource().getLocation().getPath().endsWith(".jar")) {
      throw new IllegalStateException("Interop must exercise a packed SDK JAR");
    }
    ObjectMapper mapper = new ObjectMapper();
    JsonNode input = mapper.readTree(System.in);
    Path dir = Files.createTempDirectory("tokencore-web3-fixtures-");
    try {
      WalletManager.storage = () -> dir.toFile();
      Identity.createIdentity("interop fixture", "only for offline interoperability checks", "",
          Network.MAINNET, Metadata.NONE);
      Metadata metadata = new Metadata(ChainType.ETHEREUM, Network.MAINNET, "interop", "", Metadata.NONE);
      String password = input.get("password").textValue();
      Wallet imported = WalletManager.importWalletFromKeystore(metadata, input.get("keystore").toString(),
          password, false);
      System.out.println(mapper.createObjectNode().put("address", imported.getAddress())
          .set("exported", mapper.readTree(WalletManager.exportKeystore(imported.getId(), password))));
    } finally {
      WalletManager.clearKeystoreMap();
      Identity.currentIdentity = null;
      try (Stream<Path> walk = Files.walk(dir)) {
        walk.sorted(Comparator.reverseOrder()).map(Path::toFile).forEach(File::delete);
      }
    }
  }
}
