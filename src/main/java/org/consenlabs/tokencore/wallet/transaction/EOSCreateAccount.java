package org.consenlabs.tokencore.wallet.transaction;

import io.eblock.eos4j.api.vo.SignParam;
import org.consenlabs.tokencore.wallet.Wallet;

/**
 * Created by pie on 2019-03-05 23: 22.
 */
public class EOSCreateAccount implements TransactionSigner {

    private Long buyRam;
    private String newAccount;
    private String creator;
    private SignParam signParam;
    private String newAccountPubKey;


    public EOSCreateAccount(SignParam signParam, String creator, String newAccount, String newAccountPubKey,Long buyRam) {
        this.signParam = signParam;
        this.creator=creator;
        this.newAccount=newAccount;
        this.buyRam=buyRam;
        this.newAccountPubKey=newAccountPubKey;
    }

    @Override
    public TxSignResult signTransaction(String chainId, String password, Wallet wallet) {
        // Preserve the legacy method contract: SignParam contains the effective chain ID.
        return LegacyEosStructuredSigner.create(signParam, creator, newAccount,
                newAccountPubKey, buyRam).sign(password, wallet);
    }
}
