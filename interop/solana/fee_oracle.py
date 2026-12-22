"""Official-program LiteSVM checks for quote-locked Token-2022 payments; no network."""
import argparse
import base64
import json
import shlex
import struct
import subprocess
from pathlib import Path

from solders.clock import Clock
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.litesvm import LiteSVM
from solders.message import to_bytes_versioned
from solders.pubkey import Pubkey
from solders.system_program import CreateAccountParams, create_account
from solders.transaction import VersionedTransaction
from solders.transaction_metadata import FailedTransactionMetadata

from oracle import (ATA, DECIMALS, FRESH_OWNER, MINT, OWNER, PAYER, SYS, amount_at,
                    ata, input_intent, ix_create, make_transaction, send_ok)

TOKEN = Pubkey.from_string("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")
NEXT_OWNER = Keypair.from_seed(bytes(range(128, 160))).pubkey()
OLD_BPS, OLD_CAP = 25, 100
NEW_BPS, NEW_CAP = 750, 7

def transfer_ix(owner, amount, fee):
    return Instruction(TOKEN, struct.pack("<BBQBQ", 26, 1, amount, DECIMALS, fee), [
        AccountMeta(ata(PAYER.pubkey(), MINT.pubkey(), TOKEN), False, True),
        AccountMeta(MINT.pubkey(), False, False),
        AccountMeta(ata(owner, MINT.pubkey(), TOKEN), False, True),
        AccountMeta(PAYER.pubkey(), True, False)])

def setup(format_):
    svm = LiteSVM()
    assert svm.get_sigverify()
    for program in (SYS, ATA, TOKEN): assert svm.get_account(program).executable
    payer, mint = PAYER.pubkey(), MINT.pubkey()
    assert not isinstance(svm.airdrop(payer, 2_000_000_000), FailedTransactionMetadata)
    allocate = create_account(CreateAccountParams(from_pubkey=payer, to_pubkey=mint,
        lamports=svm.minimum_balance_for_rent_exemption(278), space=278, owner=TOKEN))
    config = Instruction(TOKEN, bytes([26, 0, 1]) + bytes(payer) + bytes([0]) + struct.pack("<HQ", OLD_BPS, OLD_CAP),
        [AccountMeta(mint, False, True)])
    init = Instruction(TOKEN, bytes([20, DECIMALS]) + bytes(payer) + bytes([0]), [AccountMeta(mint, False, True)])
    send_ok(svm, make_transaction([allocate, config, init], svm.latest_blockhash(), format_, [PAYER, MINT]))
    source = ata(payer, mint, TOKEN)
    mint_to = Instruction(TOKEN, struct.pack("<BQB", 14, 1000, DECIMALS), [
        AccountMeta(mint, False, True), AccountMeta(source, False, True), AccountMeta(payer, True, False)])
    send_ok(svm, make_transaction([ix_create(payer, mint, TOKEN), mint_to], svm.latest_blockhash(), format_))
    slot_epoch = svm.get_clock().epoch
    set_fee = Instruction(TOKEN, bytes([26, 5]) + struct.pack("<HQ", NEW_BPS, NEW_CAP),
        [AccountMeta(mint, False, True), AccountMeta(payer, True, False)])
    send_ok(svm, make_transaction([set_fee], svm.latest_blockhash(), format_))
    data = svm.get_account(mint).data
    assert len(data) == 278 and data[165:170] == bytes([1, 1, 0, 108, 0])
    assert struct.unpack_from("<QQH", data, 242) == (slot_epoch, OLD_CAP, OLD_BPS)
    assert struct.unpack_from("<QQH", data, 260) == (slot_epoch + 2, NEW_CAP, NEW_BPS)
    assert amount_at(svm, source) == 1000
    return svm, slot_epoch

def fee_intent(svm, format_, owner, amount, fee, start, bps, cap, hash_=None):
    intent = input_intent(svm, "TOKEN_2022_NO_EXTRA_ACCOUNTS", TOKEN, format_, owner, amount, hash_)
    intent["observedEpoch"] = str(svm.get_clock().epoch)
    quote = {"mintAddress": intent["mint"], "decimals": DECIMALS, "observedEpoch": intent["observedEpoch"],
             "grossAmount": str(amount), "expectedFee": str(fee), "netAmount": str(amount-fee),
             "feeScheduleStartEpoch": str(start), "feeBasisPoints": bps, "maximumFee": str(cap)}
    return intent, quote

def oracle(intent, quote, owner):
    mint = MINT.pubkey()
    instructions = [ix_create(owner, mint, TOKEN),
                    transfer_ix(owner, int(quote["grossAmount"]), int(quote["expectedFee"]))]
    tx = make_transaction(instructions, Hash.from_string(intent["blockhash"]), intent["format"])
    return {"recipientAta": str(ata(owner, mint, TOKEN)),
            "unsigned": base64.b64encode(to_bytes_versioned(tx.message)).decode(),
            "signed": base64.b64encode(bytes(tx)).decode(),
            "txid": str(tx.signatures[0]), "feeQuote": quote}

def generate_tx(cmd, intent, quote, owner):
    expected = oracle(intent, quote, owner)
    if cmd:
        child = subprocess.run(cmd, input=json.dumps(intent), text=True, capture_output=True, check=True)
        expected_from_rust_compiler = json.loads(child.stdout)
        assert expected_from_rust_compiler == expected, (expected_from_rust_compiler, expected)
    tx = VersionedTransaction.from_bytes(base64.b64decode(expected["signed"]))
    assert tx.verify_with_results() == [True]
    return tx

def held_fee(svm, address):
    data = svm.get_account(address).data
    assert len(data) == 182 and data[165] == 2
    entries = {}
    offset = 166
    while offset < len(data):
        type_, size = struct.unpack_from("<HH", data, offset)
        assert type_ not in entries
        offset += 4
        entries[type_] = data[offset:offset+size]
        offset += size
    assert set(entries) == {7, 2} and not entries[7] and len(entries[2]) == 8
    return int.from_bytes(entries[2], "little")

def assert_rollback(svm, tx, receiver, source, program_error):
    assert svm.get_account(receiver) is None
    balance_before = amount_at(svm, source)
    sol_before = svm.get_balance(PAYER.pubkey())
    result = svm.send_transaction(tx)
    assert isinstance(result, FailedTransactionMetadata), str(result)
    assert result.err().index == 1, str(result.err())
    logs = result.meta().logs()
    assert any(str(ATA)+" success" in line for line in logs), logs
    assert any(program_error in ln.lower().replace(" ", "") for ln in logs), logs
    assert svm.get_account(receiver) is None and amount_at(svm, source) == balance_before
    assert sol_before - svm.get_balance(PAYER.pubkey()) == 5000

def prove(format_, cmd):
    svm, start = setup(format_)
    mint = MINT.pubkey()
    source, recipient, fresh = (ata(owner, mint, TOKEN) for owner in (PAYER.pubkey(), OWNER, FRESH_OWNER))
    fixedhash = Hash.from_bytes(bytes([9])*32)
    vectors = []
    old_intent, old_quote = fee_intent(svm, format_, OWNER, 251, 1, start, OLD_BPS, OLD_CAP, fixedhash)
    vectors.append({"input": old_intent, "expected": oracle(old_intent, old_quote, OWNER)})

    intent, quote = fee_intent(svm, format_, OWNER, 251, 1, start, OLD_BPS, OLD_CAP)
    send_ok(svm, generate_tx(cmd, intent, quote, OWNER))
    assert amount_at(svm, source) == 749 and amount_at(svm, recipient) == 250
    assert held_fee(svm, recipient) == 1
    stale_intent, stale_quote = fee_intent(svm, format_, FRESH_OWNER, 251, 1, start, OLD_BPS, OLD_CAP)
    stale = generate_tx(cmd, stale_intent, stale_quote, FRESH_OWNER)

    clock = svm.get_clock()
    svm.set_clock(Clock(clock.slot, clock.epoch_start_timestamp, start+2, start+2, clock.unix_timestamp))
    assert_rollback(svm, stale, fresh, source, "doesnotmatchexpectedfee")
    new_intent, new_quote = fee_intent(svm, format_, FRESH_OWNER, 251, 7, start+2, NEW_BPS, NEW_CAP, fixedhash)
    vectors.append({"input": new_intent, "expected": oracle(new_intent, new_quote, FRESH_OWNER)})

    intent, quote = fee_intent(svm, format_, FRESH_OWNER, 251, 7, start+2, NEW_BPS, NEW_CAP)
    send_ok(svm, generate_tx(cmd, intent, quote, FRESH_OWNER))
    assert amount_at(svm, source) == 498 and amount_at(svm, fresh) == 244 and held_fee(svm, fresh) == 7

    intent, quote = fee_intent(svm, format_, FRESH_OWNER, 101, 7, start+2, NEW_BPS, NEW_CAP)
    send_ok(svm, generate_tx(cmd, intent, quote, FRESH_OWNER))
    assert amount_at(svm, fresh) == 338 and held_fee(svm, fresh) == 14
    assert amount_at(svm, source) == 397

    intent, quote = fee_intent(svm, format_, NEXT_OWNER, 20, 2, start+2, NEW_BPS, NEW_CAP)
    stale_balance = generate_tx(cmd, intent, quote, NEXT_OWNER)
    send_ok(svm, make_transaction([transfer_ix(OWNER, 396, 7)], svm.latest_blockhash(), format_))
    assert amount_at(svm, source) == 1
    assert_rollback(svm, stale_balance, ata(NEXT_OWNER, mint, TOKEN), source, "insufficientfunds")
    assert amount_at(svm, recipient) == 639 and held_fee(svm, recipient) == 8
    print(format_, "fee 1 (ceiling) / 7 (cap), net and withheld verified; fee-epoch and stale-balance rollback")
    return vectors

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fixtures", type=Path)
    signer = p.add_mutually_exclusive_group()
    signer.add_argument("--sign-command")
    signer.add_argument("--candidate-classpath", type=Path)
    p.add_argument("--java", default="java")
    args = p.parse_args()
    cmd = shlex.split(args.sign_command) if args.sign_command else None
    if args.candidate_classpath:
        cmd = [args.java, "-cp", args.candidate_classpath.read_text().strip(),
               "org.consenlabs.tokencore.wallet.transaction.SolanaAtomicSvmDriver"]
    vectors = prove("LEGACY", cmd) + prove("V0_STATIC_ACCOUNTS", cmd)
    if args.fixtures:
        args.fixtures.write_text(json.dumps({"vectors": vectors}, indent=2)+"\n")

if __name__ == "__main__": main()
