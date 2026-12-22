"""Check the pinned Maven publication, then stage only public release assets."""
import argparse
import gzip
import hashlib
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
    version_path = f"io/github/runlaideng/tokencore/{args.version}"
    output = root / "build" / "release-assets"
    output.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(zip_path) as archive:
        names = set(archive.namelist())
        required = [f"{artifact}{suffix}" for suffix in (".jar", ".pom", ".module", "-sources.jar", "-javadoc.jar")]
        if "LICENSE" not in names or any(f"{version_path}/{name}" not in names for name in required):
            raise SystemExit("Incomplete Maven release archive")
        if any(name.startswith("/") or ".." in pathlib.PurePosixPath(name).parts for name in names):
            raise SystemExit("Unexpected Maven release archive path")

        pom = archive.read(f"{version_path}/{artifact}.pom")
        fields = ET.fromstring(pom)
        ns = {"m": "http://maven.apache.org/POM/4.0.0"}
        for key, expected in (
            ("groupId", "io.github.runlaideng"), ("artifactId", "tokencore"), ("version", args.version)
        ):
            if fields.findtext(f"m:{key}", namespaces=ns) != expected:
                raise SystemExit(f"Unexpected Maven {key}")
        lock = (root / "gradle.lockfile").read_bytes().lower()
        module = archive.read(f"{version_path}/{artifact}.module").lower()
        forbidden = (b"jitpack.io", b"com.github.galaxyscitech", b"com.github.paipaipaipai",
                     b"com.github.alphazero", b"com.github.lailaibtc")
        if any(needle in payload for payload in (lock, pom.lower(), module) for needle in forbidden):
            raise SystemExit("Legacy dependency present in resolved or published metadata")
        for name in required:
            (output / name).write_bytes(archive.read(f"{version_path}/{name}"))
    shutil.copyfile(zip_path, output / zip_path.name)
    assets = [output / name for name in [*required, zip_path.name]]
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
