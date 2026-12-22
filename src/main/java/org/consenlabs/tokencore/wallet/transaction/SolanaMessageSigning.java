package org.consenlabs.tokencore.wallet.transaction;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.util.Base64;
import org.bitcoinj.core.Base58;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.consenlabs.tokencore.wallet.address.SolanaAddressCreator;

final class SolanaMessageSigning {
    private SolanaMessageSigning() {}

    static TxSignResult sign(byte[] payer, byte[] message, byte[] signerSeed) {
        SolanaAddressCreator.requireSeed(signerSeed);
        Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(signerSeed, 0);
        if (!MessageDigest.isEqual(payer, key.generatePublicKey().getEncoded())) {
            throw new IllegalArgumentException("Solana signing key does not match the fee payer");
        }
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, key);
        signer.update(message, 0, message.length);
        byte[] signature = signer.generateSignature();
        ByteArrayOutputStream transaction = new ByteArrayOutputStream(1 + signature.length + message.length);
        transaction.write(1);
        write(transaction, signature);
        write(transaction, message);
        return new TxSignResult(Base64.getEncoder().encodeToString(transaction.toByteArray()), Base58.encode(signature));
    }

    static void write(ByteArrayOutputStream out, byte[] value) {
        out.write(value, 0, value.length);
    }
}
