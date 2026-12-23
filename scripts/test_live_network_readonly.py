"""Offline response-contract tests. Do not call real public endpoints here."""
import base64
import unittest

from live_network_readonly import NEAR_GENESIS_HEIGHT, SOLANA_GENESIS, SUI, aptos, near, solana, sui


def reply(payload, result):
    return {"jsonrpc": "2.0", "id": payload["method"], "result": result}


def sui_response(flag=True, chain=SUI["testnet"]):
    return {"data": {"chainIdentifier": chain, "epoch": {"epochId": 1, "protocolConfigs": {
        "protocolVersion": 143, "featureFlag": {"key": "mldsa65_auth", "value": flag}
    }}}}


class ReadOnlyNetworkTests(unittest.TestCase):
    def test_sui_requires_exact_chain_and_true_account_auth_flag(self):
        self.assertTrue(sui("testnet", lambda *_: sui_response())["mldsa65_auth"])
        for response in (sui_response(1), sui_response(False), sui_response(chain=SUI["mainnet"])):
            with self.subTest(response=response), self.assertRaises(ValueError):
                sui("testnet", lambda *_: response)

    def test_near_checks_finality_chain_and_activation_version(self):
        def observe(ver, chain="testnet"):
            def transport(url, payload):
                self.assertEqual(url, "https://rpc.testnet.near.org")
                self.assertEqual(payload["params"], {"finality": "final"})
                return reply(payload, {"chain_id": chain, "protocol_version": ver,
                                       "genesis_height": NEAR_GENESIS_HEIGHT[chain]})
            return near("testnet", transport)
        self.assertEqual(observe(85)["protocol_version"], 85)
        for ver, chain in ((84, "testnet"), ("89", "testnet"), (89, "mainnet")):
            with self.subTest(ver=ver, chain=chain), self.assertRaises(ValueError):
                observe(ver, chain)

    def test_aptos_confirms_only_exact_chain_and_true_flag_with_ledger_metadata(self):
        def observe(result, **changes):
            def transport(url, payload):
                self.assertEqual(url, "https://api.testnet.aptoslabs.com/v1/view")
                self.assertEqual(payload, {"function": "0x1::features::is_enabled",
                                           "type_arguments": [], "arguments": ["107"]})
                headers = {"x-aptos-chain-id": "2", "x-aptos-ledger-version": "12345",
                           "x-aptos-epoch": "700"}
                headers.update(changes)
                return result, headers
            return aptos("testnet", transport)
        self.assertEqual(observe([True])["ledger_version"], 12345)
        self.assertTrue(observe([True])["slh_dsa_sha2_128s_auth"])
        for bad in ([False], [1], [], [True, True], {"result": [True]}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                observe(bad)
        for bad in ({"x-aptos-chain-id": "1"}, {"x-aptos-ledger-version": None},
                    {"x-aptos-epoch": "-1"}, {"x-aptos-ledger-version": "18446744073709551616"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                observe([True], **bad)

    def quote(self, quote_slot=7, fee=5000, genesis=SOLANA_GENESIS, alter_id=False):
        methods = []

        def message_for(classpath, name, blockhash):
            self.assertEqual((classpath, blockhash), ("public-sdk-classpath", "dummyBlockHash"))
            return base64.b64encode(b"\x01" if name == "LEGACY" else b"\x80").decode("ascii")

        def transport(_, payload):
            method = payload["method"]
            methods.append(method)
            if method == "getGenesisHash":
                return reply(payload, genesis)
            if method == "getLatestBlockhash":
                return reply(payload, {"context": {"slot": 7}, "value": {
                    "blockhash": "dummyBlockHash", "lastValidBlockHeight": 9}})
            self.assertEqual(method, "getFeeForMessage")
            self.assertEqual(payload["params"][1], {"commitment": "finalized", "minContextSlot": 7})
            result = reply(payload, {"context": {"slot": quote_slot}, "value": fee})
            if alter_id:
                result["id"] = "unrelated"
            return result

        return solana("public-sdk-classpath", transport, message_for), methods

    def test_solana_uses_only_genesis_recent_blockhash_and_two_unsigned_quotes(self):
        result, methods = self.quote()
        self.assertEqual(methods, ["getGenesisHash", "getLatestBlockhash", "getFeeForMessage",
                                   "getFeeForMessage"])
        self.assertEqual(result["quotes"]["LEGACY"]["fee_lamports"], 5000)
        self.assertNotEqual(result["quotes"]["LEGACY"]["unsigned_message_sha256"],
                            result["quotes"]["V0_STATIC_ACCOUNTS"]["unsigned_message_sha256"])

    def test_solana_rejects_stale_missing_wrong_cluster_and_mismatched_response(self):
        for kwargs in ({"quote_slot": 6}, {"fee": None}, {"fee": True}, {"genesis": "different"},
                       {"alter_id": True}):
            with self.subTest(params=kwargs), self.assertRaises(ValueError):
                self.quote(**kwargs)


if __name__ == "__main__":
    unittest.main()
