"""Opt-in live read-only evidence; standard library only, no credentials or signing."""
import argparse
from base64 import b64decode
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from urllib.request import Request, urlopen

SUI = {
    "mainnet": "4btiuiMPvEENsttpZC7CZ53DruC3MAgfznDbASZ7DR6S",
    "testnet": "69WiPg3DAQiwdxfncX6wYQ2siKwAe6L9BZthQea3JNMD",
}
NEAR_GENESIS_HEIGHT = {"mainnet": 9820210, "testnet": 42376888}
NEAR_PQ_PROTOCOL = 85  # NEP-645 and nearcore stabilization PR #15878.
APTOS = {"mainnet": 1, "testnet": 2}
APTOS_SLH_FEATURE = 107
SOLANA_URL = "https://api.devnet.solana.com"
SOLANA_GENESIS = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"
SOLANA_FORMATS = {"LEGACY": 1, "V0_STATIC_ACCOUNTS": 0x80}
SOLANA_DRIVER = "org.consenlabs.tokencore.wallet.transaction.SolanaDevnetFeeDriver"
SUI_QUERY = """{
  chainIdentifier
  epoch {
    epochId
    protocolConfigs { protocolVersion featureFlag(key: "mldsa65_auth") { key value } }
  }
}"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, minimum):
    return type(value) is int and minimum <= value < 2**64


def post(url, payload):
    request = Request(url, json.dumps(payload).encode("utf-8"),
                      {"Content-Type": "application/json", "Accept": "application/json"})
    with urlopen(request, timeout=20) as response:
        require(response.geturl().rstrip("/") == url, "unexpected RPC redirect")
        data = response.read(1024 * 1024 + 1)
    require(len(data) <= 1024 * 1024, "RPC response too large")
    result = json.loads(data)
    require(isinstance(result, dict), "expected RPC object")
    return result


def rpc(transport, url, method, params):
    result = transport(url, {"jsonrpc": "2.0", "id": method, "method": method, "params": params})
    require(result.get("jsonrpc") == "2.0" and result.get("id") == method,
            "invalid JSON-RPC version or response ID")
    require("error" not in result and "result" in result, "RPC did not return a result")
    return result["result"]


def sui(network, transport=post):
    response = transport(f"https://graphql.{network}.sui.io/graphql", {"query": SUI_QUERY})
    require("errors" not in response, "GraphQL rejected the protocol-config query")
    data = response["data"]
    require(data["chainIdentifier"] == SUI[network], "Sui chain mismatch")
    epoch = data["epoch"]
    config = epoch["protocolConfigs"]
    flag = config["featureFlag"]
    require(integer(epoch["epochId"], 0) and integer(config["protocolVersion"], 1),
            "invalid Sui epoch or protocol version")
    require(isinstance(flag, dict) and flag.get("key") == "mldsa65_auth"
            and flag.get("value") is True, "Sui ML-DSA-65 account signatures not confirmed")
    return {"check": "account_signature_protocol_flag", "network": network,
            "chain_identifier": data["chainIdentifier"], "epoch": epoch["epochId"],
            "protocol_version": config["protocolVersion"], "mldsa65_auth": True}


def near(network, transport=post):
    result = rpc(transport, f"https://rpc.{network}.near.org", "EXPERIMENTAL_protocol_config",
                 {"finality": "final"})
    require(result["chain_id"] == network and result["genesis_height"] == NEAR_GENESIS_HEIGHT[network],
            "NEAR chain mismatch")
    version = result["protocol_version"]
    require(integer(version, NEAR_PQ_PROTOCOL), "NEAR has not reached the NEP-645 protocol version")
    return {"check": "finalized_protocol_version", "network": network, "chain_id": result["chain_id"],
            "genesis_height": result["genesis_height"], "protocol_version": version,
            "nep_645_activation_version": NEAR_PQ_PROTOCOL}


def aptos_view(url, payload):
    request = Request(url, json.dumps(payload).encode("utf-8"),
                      {"Content-Type": "application/json", "Accept": "application/json"})
    with urlopen(request, timeout=20) as response:
        require(response.geturl().rstrip("/") == url, "unexpected Aptos REST redirect")
        data = response.read(1024 * 1024 + 1)
        headers = {key.lower(): value for key, value in response.headers.items()}
    require(len(data) <= 1024 * 1024, "Aptos response too large")
    return json.loads(data), headers


def decimal_header(headers, key, minimum):
    value = headers.get(key)
    require(isinstance(value, str) and 0 < len(value) <= 20
            and value.isascii() and value.isdecimal(), f"invalid Aptos {key}")
    value = int(value)
    require(integer(value, minimum), f"invalid Aptos {key}")
    return value


def aptos(network, transport=aptos_view):
    url = f"https://api.{network}.aptoslabs.com/v1/view"
    result, headers = transport(url, {"function": "0x1::features::is_enabled",
                                      "type_arguments": [], "arguments": [str(APTOS_SLH_FEATURE)]})
    chain_id = decimal_header(headers, "x-aptos-chain-id", 1)
    require(chain_id == APTOS[network], "Aptos chain mismatch")
    ledger_version = decimal_header(headers, "x-aptos-ledger-version", 0)
    epoch = decimal_header(headers, "x-aptos-epoch", 0)
    require(isinstance(result, list) and len(result) == 1 and result[0] is True,
            "Aptos AIP-137 account signature flag not confirmed")
    return {"check": "account_signature_protocol_flag", "network": network,
            "chain_id": chain_id, "epoch": epoch, "ledger_version": ledger_version,
            "feature_id": APTOS_SLH_FEATURE, "slh_dsa_sha2_128s_auth": True}


def java_message(classpath, format_name, blockhash):
    return subprocess.run(["java", "-cp", classpath, SOLANA_DRIVER, format_name, blockhash],
                          text=True, capture_output=True, timeout=15, check=True).stdout.strip()


def solana(classpath, transport=post, message_for=java_message):
    genesis = rpc(transport, SOLANA_URL, "getGenesisHash", [])
    require(genesis == SOLANA_GENESIS, "Solana Devnet genesis mismatch")
    block = rpc(transport, SOLANA_URL, "getLatestBlockhash", [{"commitment": "finalized"}])
    slot = block["context"]["slot"]
    blockhash = block["value"]["blockhash"]
    valid_height = block["value"]["lastValidBlockHeight"]
    require(integer(slot, 1) and integer(valid_height, 1) and isinstance(blockhash, str),
            "invalid Solana blockhash context")
    quotes = {}
    for name, first_byte in SOLANA_FORMATS.items():
        message = message_for(classpath, name, blockhash)
        decoded = b64decode(message, validate=True)
        require(bool(decoded) and decoded[0] == first_byte, "unexpected SDK message format")
        quote = rpc(transport, SOLANA_URL, "getFeeForMessage",
                    [message, {"commitment": "finalized", "minContextSlot": slot}])
        fee_slot, lamports = quote["context"]["slot"], quote["value"]
        require(integer(fee_slot, slot) and integer(lamports, 1), "missing or stale Solana fee quote")
        quotes[name] = {"slot": fee_slot, "fee_lamports": lamports,
                        "unsigned_message_sha256": sha256(decoded).hexdigest()}
    require(quotes["LEGACY"]["fee_lamports"] == quotes["V0_STATIC_ACCOUNTS"]["fee_lamports"],
            "single-signer message fees differ")
    return {"check": "unsigned_sdk_message_fee_quotes", "network": "devnet",
            "genesis_hash": genesis, "blockhash": blockhash, "blockhash_slot": slot,
            "last_valid_block_height": valid_height, "quotes": quotes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="append", choices=("sui", "near", "aptos", "solana"),
                        help="run only the chosen family/families (default: all)")
    parser.add_argument("--candidate-classpath", type=Path,
                        default=Path("build/interop/solana-classpath.txt"))
    args = parser.parse_args()
    chosen = set(args.check or ("sui", "near", "aptos", "solana"))
    report = {"observed_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "scope": "read-only; no transaction signing, simulation, broadcast or settlement",
              "results": {}}
    targets = [
        (f"{probe.__name__}_{network}", lambda probe=probe, network=network: probe(network))
        for probe in (sui, near, aptos) if probe.__name__ in chosen for network in ("testnet", "mainnet")
    ]
    if "solana" in chosen:
        targets.append(("solana_devnet", lambda: solana(args.candidate_classpath.read_text().strip())))
    status = 0
    for label, callback in targets:
        try:
            report["results"][label] = {"status": "observed", **callback()}
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            report["results"][label] = {"status": "not_verified", "error": str(exc)}
            status = 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return status


if __name__ == "__main__":
    sys.exit(main())
