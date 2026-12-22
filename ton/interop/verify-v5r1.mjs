// Synthetic in-memory integration only; never use these fixture keys with funds.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Address, Cell, beginCell, contractAddress, toNano } from "@ton/core";
import { keyPairFromSeed } from "@ton/crypto";
import { Blockchain, createShardAccount } from "@ton/sandbox";

const fixtureUrl = new URL("../src/test/resources/ton-wallet-v5r1-sdk-vectors.json", import.meta.url);
const vectors = JSON.parse(readFileSync(fixtureUrl, "utf8"));
const key = keyPairFromSeed(Buffer.from([...Array(32).keys()]));
const code = Cell.fromBase64(vectors.walletCode);
assert.equal(code.hash().toString("hex"), "20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f");
const cases = [
    ["mainNative", -239, "22", 123_456_789n],
    ["testJetton", -3, "33", 30_000_000n],
];

for (const [name, globalId, target, value] of cases) {
    const chain = await Blockchain.create();
    chain.now = 1_912_345_600;
    // OFFICIAL SDK-generated addresses and BOCs remain fixed fixtures. The
    // VM proof uses only the base serialization/crypto primitives, not the TON RPC SDK.
    const walletId = (globalId ^ (0x80000000 | 42)) >>> 0;
    const initialData = beginCell().storeBit(true).storeUint(0, 32).storeUint(walletId, 32)
        .storeBuffer(key.publicKey).storeBit(false).endCell();
    const wallet = contractAddress(0, { code, data: initialData });
    assert.equal(wallet.toRawString(), vectors[name].address);
    const activeData = beginCell().storeBit(true).storeUint(7, 32)
        .storeSlice(initialData.beginParse().skip(33)).endCell();
    await chain.setShardAccount(wallet, createShardAccount({
        address: wallet, code, data: activeData, balance: toNano("10"),
    }));

    // The Java unit test requires byte-for-byte equality with this fixture.
    const ran = await chain.sendMessage(Cell.fromBase64(vectors[name].boc));
    const first = ran.transactions.find(tx => tx.inMessage?.info.type === "external-in");
    assert(first);
    assert.equal(first.description.type, "generic");
    assert.equal(first.description.computePhase.type, "vm");
    assert.equal(first.description.computePhase.exitCode, 0);
    assert.equal(first.description.actionPhase.success, true);
    const outgoing = first.outMessages.values().find(message => message.info.type === "internal");
    assert(outgoing);
    assert.equal(outgoing.info.dest.toRawString(), "0:" + target.repeat(32));
    assert.equal(outgoing.info.value.coins, value);
    const state = await chain.runGetMethod(wallet, "seqno");
    assert.equal(state.stackReader.readNumber(), 8);
    if (name === "testJetton") {
        const packet = outgoing.body.beginParse();
        assert.equal(packet.loadUint(32), 0x0f8a7ea5);
        assert.equal(packet.loadUintBig(64), 0xffffffffffffffffn);
        assert.equal(packet.loadCoins(), 1234567n);
        assert(packet.loadAddress().equals(Address.parseRaw("0:" + "22".repeat(32))));
        assert(packet.loadAddress().equals(wallet));
        assert.equal(packet.loadBit(), false);
        assert.equal(packet.loadCoins(), 1n);
        assert.equal(packet.loadBit(), false);
        packet.endParse();
    }
    console.log(name + ": local V5R1 wallet accepted the request, incremented seqno and emitted the expected message");
}
