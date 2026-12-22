"""Independent Anza Rust SDK wire and official-program LiteSVM proof, with synthetic keys only."""
import argparse
import base64
import json
import shlex
import struct
import subprocess
from pathlib import Path

from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.litesvm import LiteSVM
from solders.message import Message, MessageV0, to_bytes_versioned
from solders.pubkey import Pubkey
from solders.system_program import CreateAccountParams, create_account
from solders.transaction import VersionedTransaction
from solders.transaction_metadata import FailedTransactionMetadata

SYS = Pubkey.default()
ATA = Pubkey.from_string("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
PROGRAMS = [
    ("TOKEN_PROGRAM", Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"), "LEGACY"),
    ("TOKEN_2022_NO_EXTRA_ACCOUNTS", Pubkey.from_string("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"), "V0_STATIC_ACCOUNTS"),
    ("TOKEN_PROGRAM", Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"), "V0_STATIC_ACCOUNTS"),
    ("TOKEN_2022_NO_EXTRA_ACCOUNTS", Pubkey.from_string("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"), "LEGACY"),
]
PAYER = Keypair.from_seed(bytes(range(32)))
OWNER = Keypair.from_seed(bytes(range(32,64))).pubkey()
FRESH_OWNER = Keypair.from_seed(bytes(range(64,96))).pubkey()
MINT = Keypair.from_seed(bytes(range(96,128)))
DECIMALS = 6

def ata(owner, mint, token):
    return Pubkey.find_program_address([bytes(owner), bytes(token), bytes(mint)], ATA)[0]

def ix_create(owner, mint, token):
    return Instruction(ATA, bytes([1]), [
        AccountMeta(PAYER.pubkey(), True, True),
        AccountMeta(ata(owner,mint,token), False, True),
        AccountMeta(owner, False, False), AccountMeta(mint, False, False),
        AccountMeta(SYS, False, False), AccountMeta(token, False, False)])

def ix_transfer(owner, mint, token, amount):
    return Instruction(token, struct.pack("<BQB", 12, amount, DECIMALS), [
        AccountMeta(ata(PAYER.pubkey(),mint,token), False, True),
        AccountMeta(mint, False, False), AccountMeta(ata(owner,mint,token), False, True),
        AccountMeta(PAYER.pubkey(), True, False)])

def make_transaction(instructions, blockhash, format_, signers=None):
    signers = [PAYER] if signers is None else signers
    payer = PAYER.pubkey()
    if format_ == "LEGACY":
        message = Message.new_with_blockhash(instructions,payer,blockhash)
    else:
        message = MessageV0.try_compile(payer,instructions,[],blockhash)
    return VersionedTransaction(message,signers)

def send_ok(svm, transaction):
    result = svm.send_transaction(transaction)
    if isinstance(result, FailedTransactionMetadata):
        raise AssertionError(str(result))
    return result

def init_svm(token, format_):
    svm = LiteSVM()
    assert svm.get_sigverify(), "Signature verification must stay enabled"
    for program in (SYS,ATA,token):
        assert svm.get_account(program).executable, str(program)
    mint = MINT.pubkey()
    payer = PAYER.pubkey()
    assert not isinstance(svm.airdrop(payer,2_000_000_000),FailedTransactionMetadata)
    allocate = create_account(CreateAccountParams(from_pubkey=payer,to_pubkey=mint,
        lamports=svm.minimum_balance_for_rent_exemption(82),space=82,owner=token))
    init_mint = Instruction(token,bytes([20,DECIMALS])+bytes(payer)+bytes([0]),[AccountMeta(mint,False,True)])
    send_ok(svm,make_transaction([allocate,init_mint],svm.latest_blockhash(),format_,[PAYER,MINT]))
    mint_to = Instruction(token,struct.pack("<BQB",14,1000,DECIMALS),[
        AccountMeta(mint,False,True),AccountMeta(ata(payer,mint,token),False,True),
        AccountMeta(payer,True,False)])
    send_ok(svm,make_transaction([ix_create(payer,mint,token),mint_to],svm.latest_blockhash(),format_))
    assert amount_at(svm, ata(payer,mint,token)) == 1000
    return svm

def amount_at(svm, address):
    data = svm.get_account(address).data
    return int.from_bytes(data[64:72],"little")

def snapshot(svm, address):
    observed = svm.get_account(address)
    return None if not observed else {
        "address":str(address),"owner":str(observed.owner),"executable":observed.executable,
        "data":base64.b64encode(observed.data).decode()}

def input_intent(svm, name, token, format_, owner, amount, blockhash=None):
    mint = MINT.pubkey()
    return {"program":name,"format":format_,"payer":str(PAYER.pubkey()),"recipient":str(owner),
        "mint":str(mint),"amount":str(amount),"decimals":DECIMALS,"seed":bytes(range(32)).hex(),
        "blockhash":str(blockhash or svm.latest_blockhash()),"mintSnapshot":snapshot(svm,mint),
        "sourceSnapshot":snapshot(svm,ata(PAYER.pubkey(),mint,token)),
        "destinationSnapshot":snapshot(svm,ata(owner,mint,token))}

def sdk_expected(intent, token, owner):
    mint = MINT.pubkey()
    tx = make_transaction([ix_create(owner,mint,token),ix_transfer(owner,mint,token,int(intent["amount"]))],
        Hash.from_string(intent["blockhash"]),intent["format"])
    return {"recipientAta":str(ata(owner,mint,token)),
        "unsigned":base64.b64encode(to_bytes_versioned(tx.message)).decode(),
        "signed":base64.b64encode(bytes(tx)).decode(),"txid":str(tx.signatures[0])}

def java_transaction(cmd, intent, token, owner):
    if cmd is None: return VersionedTransaction.from_bytes(base64.b64decode(sdk_expected(intent,token,owner)["signed"]))
    child = subprocess.run(cmd,input=json.dumps(intent),text=True,capture_output=True,check=True)
    result = json.loads(child.stdout)
    assert result == sdk_expected(intent,token,owner), (result,sdk_expected(intent,token,owner))
    tx = VersionedTransaction.from_bytes(base64.b64decode(result["signed"]))
    assert tx.verify_with_results() == [True]
    return tx

def prove(svm, name, token, format_, sign_cmd):
    mint = MINT.pubkey()
    payer = PAYER.pubkey()
    source = ata(payer,mint,token)
    recipient = ata(OWNER,mint,token)
    fresh = ata(FRESH_OWNER,mint,token)
    assert svm.get_account(recipient) is None
    payer_start = svm.get_balance(payer)
    first = input_intent(svm,name,token,format_,OWNER,250)
    send_ok(svm,java_transaction(sign_cmd,first,token,OWNER))
    assert amount_at(svm,source) == 750 and amount_at(svm,recipient) == 250
    account = svm.get_account(recipient)
    assert account.owner == token and not account.executable
    assert bytes(account.data[:32]) == bytes(mint) and bytes(account.data[32:64]) == bytes(OWNER)
    if name == "TOKEN_PROGRAM": assert len(account.data) == 165
    else: assert account.data[165:] == bytes([2,7,0,0,0]), account.data[165:].hex()
    payer_after_first = svm.get_balance(payer)
    second = input_intent(svm,name,token,format_,OWNER,50)
    send_ok(svm,java_transaction(sign_cmd,second,token,OWNER))
    assert amount_at(svm,source) == 700 and amount_at(svm,recipient) == 300
    assert payer_start-payer_after_first > payer_after_first-svm.get_balance(payer) > 0
    assert svm.get_account(recipient).lamports == account.lamports
    assert svm.get_account(fresh) is None

    # A fresh, valid review can go stale before the transaction lands.
    stale = input_intent(svm,name,token,format_,FRESH_OWNER,10)
    candidate = java_transaction(sign_cmd,stale,token,FRESH_OWNER)
    send_ok(svm,make_transaction([ix_transfer(OWNER,mint,token,699)],svm.latest_blockhash(),format_))
    assert amount_at(svm,source) == 1
    before = svm.get_balance(payer)
    result = svm.send_transaction(candidate)
    assert isinstance(result,FailedTransactionMetadata),str(result)
    assert result.err().index == 1,str(result.err())
    logs = result.meta().logs()
    assert any(str(ATA)+" success" in line for line in logs),logs
    assert svm.get_account(fresh) is None,"ATA persisted despite failed transfer"
    assert amount_at(svm,source) == 1 and amount_at(svm,recipient) == 999
    fee = before-svm.get_balance(payer)
    assert 0 < fee < account.lamports, fee
    print(name,format_,"creation success; idempotent reuse; second-instruction failure rolled back ATA; fee",fee)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fixtures",type=Path)
    signer = p.add_mutually_exclusive_group()
    signer.add_argument("--sign-command",help="Java candidate artifact input/output over stdin/stdout")
    signer.add_argument("--candidate-classpath",type=Path,help="Gradle-generated JAR-based classpath file")
    p.add_argument("--java",default="java",help="JDK executable when using --candidate-classpath")
    args = p.parse_args()
    command = shlex.split(args.sign_command) if args.sign_command else None
    if args.candidate_classpath:
        command = [args.java, "-cp", args.candidate_classpath.read_text().strip(),
                   "org.consenlabs.tokencore.wallet.transaction.SolanaAtomicSvmDriver"]
    vectors = []
    for name,token,format_ in PROGRAMS:
        svm = init_svm(token,format_)
        fixed = input_intent(svm,name,token,format_,OWNER,251,Hash.from_bytes(bytes([7])*32))
        vectors.append({"input":fixed,"expected":sdk_expected(fixed,token,OWNER)})
        prove(svm,name,token,format_,command)
    if args.fixtures:
        args.fixtures.write_text(json.dumps({"vectors":vectors},indent=2)+"\n")

if __name__ == "__main__": main()
