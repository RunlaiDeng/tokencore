"""Check the pinned Maven publication, then stage only public release assets."""
import argparse
import gzip
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
import zipfile

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--source-commit")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?", args.version):
        parser.error("Expected X.Y.Z or X.Y.Z-rc.N")
    root = pathlib.Path(__file__).resolve().parents[1]
    artifact = f"tokencore-{args.version}"
    zip_path = root / "build" / "distributions" / f"{artifact}-maven.zip"
    output = root / "build" / "release-assets"
    output.mkdir(parents=True, exist_ok=True)
    assets = []
    suffixes = (".jar", ".pom", ".module", "-sources.jar", "-javadoc.jar")
    forbidden = (b"jitpack.io", b"com.github.galaxyscitech", b"com.github.paipaipaipai",
                 b"com.github.alphazero", b"com.github.lailaibtc")
    modules = {"tokencore": root / "gradle.lockfile",
               "tokencore-ton": root / "ton" / "gradle.lockfile",
               "tokencore-cardano": root / "cardano" / "gradle.lockfile",
               "tokencore-bitcoin": root / "bitcoin" / "gradle.lockfile"}
    with zipfile.ZipFile(zip_path) as archive:
        entries = archive.namelist()
        names = set(entries)
        if len(entries) != len(names) or "LICENSE" not in names or any(
            name.startswith("/") or ".." in pathlib.PurePosixPath(name).parts or chr(92) in name
            for name in names
        ):
            raise SystemExit("Unexpected Maven release archive path")
        for artifact_id, lock_path in modules.items():
            prefix = f"io/github/runlaideng/{artifact_id}/{args.version}/{artifact_id}-{args.version}"
            if any(prefix + suffix not in names for suffix in suffixes):
                raise SystemExit(f"Incomplete Maven release archive for {artifact_id}")
            data = {suffix: archive.read(prefix + suffix) for suffix in suffixes}
            fields = ET.fromstring(data[".pom"])
            ns = {"m": "http://maven.apache.org/POM/4.0.0"}
            for key, expected in (
                ("groupId", "io.github.runlaideng"), ("artifactId", artifact_id), ("version", args.version)
            ):
                if fields.findtext(f"m:{key}", namespaces=ns) != expected:
                    raise SystemExit(f"Unexpected Maven {key} for {artifact_id}")
            module = json.loads(data[".module"])
            jvm = 8 if artifact_id == "tokencore" else 11
            variants = {v["name"]: v.get("attributes", {}) for v in module["variants"]}
            for variant in ("apiElements", "runtimeElements"):
                if variants.get(variant, {}).get("org.gradle.jvm.version") != jvm:
                    raise SystemExit(f"Unexpected JVM minimum for {artifact_id}")
            lock = lock_path.read_bytes().lower()
            if artifact_id == "tokencore":
                if b"com.squareup.okhttp:okhttp:" in lock:
                    raise SystemExit("Obsolete OkHttp 2 transport in core dependencies")
                matches = re.findall(rb"^com\.squareup\.okhttp3:okhttp:([0-9]+)\.([0-9]+)\.([0-9]+)=", lock, re.M)
                if len(matches) != 1 or tuple(map(int, matches[0])) < (4, 9, 2):
                    raise SystemExit("Tokencore must ship an OkHttp release patched for GHSA-3cqm-mf7h-prrj")
            if artifact_id == "tokencore-ton" and any(
                blocked in lock for blocked in (b"net.java.dev.jna:", b"org.ton.ton4j:tonlib:",
                                                b"org.ton.ton4j:adnl:", b"org.ton.ton4j:smartcontract:")
            ):
                raise SystemExit("Unexpected native/RPC dependency in offline TON module")
            if artifact_id == "tokencore-cardano" and any(
                blocked in lock for blocked in (b"cardano-client-backend", b"cardano-client-api:")
            ):
                raise SystemExit("Unexpected node dependency in offline Cardano module")
            if artifact_id == "tokencore" and any(
                blocked in lock for blocked in (b"org.ton.ton4j:", b"com.bloxbean.cardano:", b"fr.acinq.bitcoin:",
                                                b"fr.acinq.secp256k1:")
            ):
                raise SystemExit("Optional chain dependencies should not affect the core artifact")
            if any(needle in payload for payload in (lock, data[".pom"].lower(), data[".module"].lower())
                   for needle in forbidden):
                raise SystemExit(f"Legacy dependency present in {artifact_id} metadata")
            for suffix, binary in data.items():
                file = output / f"{artifact_id}-{args.version}{suffix}"
                file.write_bytes(binary)
                assets.append(file)
    shutil.copyfile(zip_path, output / zip_path.name)
    assets.append(output / zip_path.name)
    if args.source_commit is not None:
        source_commit = args.source_commit
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
        if not re.fullmatch(r"[0-9a-f]{40}", source_commit) or source_commit != head:
            raise SystemExit("Source commit does not match the clean checkout")
        subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=root, check=True)
        source = output / f"{artifact}-source.tar.gz"
        with source.open("wb") as stream:
            with gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0) as zipped:
                with subprocess.Popen(
                    ["git", "archive", "--format=tar", f"--prefix={artifact}/", source_commit],
                    cwd=root, stdout=subprocess.PIPE,
                ) as archive:
                    shutil.copyfileobj(archive.stdout, zipped)
                    if archive.wait() != 0:
                        raise SystemExit("Git source archive failed")
        provenance = output / "SOURCE_COMMIT"
        provenance.write_text(source_commit + "\n", encoding="ascii")
        assets.extend([source, provenance])
    with (output / "SHA256SUMS").open("w", encoding="ascii", newline="\n") as checks:
        for file in sorted(assets):
            checks.write(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n")
    print((output / "SHA256SUMS").read_text(encoding="ascii"), end="")

if __name__ == "__main__":
    main()
