package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigInteger;
import java.util.Base64;

/** Test-only driver: quotes an unsigned one-lamport message with public example addresses. */
public final class SolanaDevnetFeeDriver {
    private SolanaDevnetFeeDriver() {}

    public static void main(String[] args) {
        if (args.length != 2) {
            throw new IllegalArgumentException("expected format and recent blockhash");
        }
        SolanaTransfer message = new SolanaTransfer(
            "4kg8oh3jdNtn7j2wcS7TrUua31AgbLzDVkBZgTAe44aF",
            "devFqxUpdo1sYETcWTXT12JE8V53MG2hRsXNMx2bYhA",
            BigInteger.ONE, args[1], SolanaTransfer.Format.valueOf(args[0]));
        System.out.println(Base64.getEncoder().encodeToString(message.encodeUnsigned()));
    }
}
