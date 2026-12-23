"""Check the pinned Maven publication, then stage only public release assets."""
import argparse
import gzip
import hashlib
import io
import json
import pathlib
import re
import shutil
import subprocess
import stat
import tempfile
import xml.etree.ElementTree as ET
import zipfile

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--source-commit")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?", args.version):
        parser.error("Expected X.Y.Z or X.Y.Z-rc.N")
    stage(pathlib.Path(__file__).resolve().parents[1], args.version, args.source_commit)


SUFFIXES = (".jar", ".pom", ".module", "-sources.jar", "-javadoc.jar")
HASHES = ("md5", "sha1", "sha256", "sha512")
GROUP = "io.github.runlaideng"


def digest(payload, algorithm):
    return hashlib.new(algorithm, payload).hexdigest()


def stage(root, version, source_commit=None):
    artifact = f"tokencore-{version}"
    zip_path = root / "build" / "distributions" / f"{artifact}-maven.zip"
    output = root / "build" / "release-assets"
    assets = {}
    forbidden = (b"jitpack.io", b"com.github.galaxyscitech", b"com.github.paipaipaipai",
                 b"com.github.alphazero", b"com.github.lailaibtc")
    modules = {"tokencore": root / "gradle.lockfile",
               "tokencore-ton": root / "ton" / "gradle.lockfile",
               "tokencore-cardano": root / "cardano" / "gradle.lockfile",
               "tokencore-bitcoin": root / "bitcoin" / "gradle.lockfile"}
    # The repository layout is deliberately closed: only the five artifacts
    # and their four Gradle checksum sidecars per module, plus the license.
    expected = {"LICENSE"}
    for artifact_id in modules:
        prefix = f"io/github/runlaideng/{artifact_id}/{version}/{artifact_id}-{version}"
        for suffix in SUFFIXES:
            expected.add(prefix + suffix)
            expected.update(prefix + suffix + "." + h for h in HASHES)
    directories = {str(parent) + "/" for name in expected
                   for parent in pathlib.PurePosixPath(name).parents if str(parent) != "."}
    # Read once so the validated bytes are also the bytes staged.
    bundle = zip_path.read_bytes()
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        entries = archive.infolist()
        names = {entry.filename for entry in entries}
        if (len(entries) != len(names) or not expected.issubset(names)
                or not names.issubset(expected | directories)):
            raise SystemExit("Unexpected or incomplete Maven release archive layout")
        for entry in entries:
            kind = stat.S_IFMT(entry.external_attr >> 16)
            if kind not in (0, stat.S_IFDIR if entry.is_dir() else stat.S_IFREG):
                raise SystemExit("Unexpected special file in Maven archive")
        if archive.read("LICENSE") != (root / "LICENSE").read_bytes():
            raise SystemExit("Maven archive license differs from corresponding source")
        for artifact_id, lock_path in modules.items():
            name = f"{artifact_id}-{version}"
            prefix = f"io/github/runlaideng/{artifact_id}/{version}/{name}"
            data = {suffix: archive.read(prefix + suffix) for suffix in SUFFIXES}
            for suffix, payload in data.items():
                for algorithm in HASHES:
                    sidecar = archive.read(prefix + suffix + "." + algorithm)
                    if sidecar.strip() != digest(payload, algorithm).encode("ascii"):
                        raise SystemExit(f"Invalid {algorithm} sidecar for {name}{suffix}")
                if suffix.endswith(".jar"):
                    with zipfile.ZipFile(io.BytesIO(payload)) as jar:
                        ext = {".jar": ".class", "-sources.jar": ".java", "-javadoc.jar": ".html"}[suffix]
                        if jar.testzip() is not None or not any(n.endswith(ext) for n in jar.namelist()):
                            raise SystemExit(f"Invalid {name}{suffix} archive")
            fields = ET.fromstring(data[".pom"])
            ns = {"m": "http://maven.apache.org/POM/4.0.0"}
            for key, expected in (
                ("groupId", GROUP), ("artifactId", artifact_id), ("version", version)
            ):
                if fields.findtext(f"m:{key}", namespaces=ns) != expected:
                    raise SystemExit(f"Unexpected Maven {key} for {artifact_id}")
            module = json.loads(data[".module"])
            jvm = 8 if artifact_id == "tokencore" else 11
            component = module["component"]
            if any(component.get(k) != v for k, v in (
                ("group", GROUP), ("module", artifact_id), ("version", version)
            )):
                raise SystemExit(f"Unexpected Gradle module coordinates for {artifact_id}")
            variants = {v["name"]: v for v in module["variants"]}
            variant_artifacts = {"apiElements": ".jar", "runtimeElements": ".jar",
                                 "sourcesElements": "-sources.jar", "javadocElements": "-javadoc.jar"}
            if len(module["variants"]) != len(variant_artifacts) or set(variants) != set(variant_artifacts):
                raise SystemExit(f"Unexpected Gradle variants for {artifact_id}")
            for variant, suffix in variant_artifacts.items():
                metadata = variants[variant]
                if variant in ("apiElements", "runtimeElements"):
                    if metadata.get("attributes", {}).get("org.gradle.jvm.version") != jvm:
                        raise SystemExit(f"Unexpected JVM minimum for {artifact_id}")
                payload = data[suffix]
                reference = {"name": name + suffix, "url": name + suffix, "size": len(payload),
                             **{h: digest(payload, h) for h in HASHES}}
                if metadata.get("files") != [reference]:
                    raise SystemExit(f"Gradle module file mismatch for {name}{suffix} ({variant})")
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
            assets.update({name + suffix: payload for suffix, payload in data.items()})
    assets[zip_path.name] = bundle
    if source_commit is not None:
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
        if not re.fullmatch(r"[0-9a-f]{40}", source_commit) or source_commit != head:
            raise SystemExit("Source commit does not match the clean checkout")
        if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal"], cwd=root):
            raise SystemExit("Corresponding source checkout has tracked or untracked changes")
    # Validate before writing; a partial or different old release asset set
    # must not silently leak into a later upload.
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".release-stage-", dir=output.parent) as temporary:
        staged = pathlib.Path(temporary) / "assets"
        staged.mkdir()
        for name, payload in assets.items():
            (staged / name).write_bytes(payload)
        if source_commit is not None:
            source = staged / f"{artifact}-source.tar.gz"
            with source.open("wb") as stream:
                with gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0) as zipped:
                    with subprocess.Popen(
                        ["git", "archive", "--format=tar", f"--prefix={artifact}/", source_commit],
                        cwd=root, stdout=subprocess.PIPE,
                    ) as archive:
                        shutil.copyfileobj(archive.stdout, zipped)
                        if archive.wait() != 0:
                            raise SystemExit("Git source archive failed")
            (staged / "SOURCE_COMMIT").write_text(source_commit + "\n", encoding="ascii")
        checks = "".join(f"{digest(file.read_bytes(), 'sha256')}  {file.name}\n"
                         for file in sorted(staged.iterdir()))
        (staged / "SHA256SUMS").write_text(checks, encoding="ascii", newline="\n")
        if output.exists() or output.is_symlink():
            if (output.is_symlink() or not output.is_dir()
                    or {f.name for f in output.iterdir()} != {f.name for f in staged.iterdir()}
                    or any(f.is_symlink() or not f.is_file()
                           or f.read_bytes() != (staged / f.name).read_bytes() for f in output.iterdir())):
                raise SystemExit("Existing release assets differ; use a clean build output")
        else:
            staged.rename(output)
    print(checks, end="")

if __name__ == "__main__":
    main()
