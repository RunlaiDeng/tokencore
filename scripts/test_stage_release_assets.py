"""Exercise the release gate against the actual Maven-layout candidate.

Usage: python3 scripts/test_stage_release_assets.py --version 3.0.0-rc.N
All mutations and output directories are isolated; no artifact is published.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("stage_release_assets", ROOT / "scripts/stage-release-assets.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class ReleaseGateTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = pathlib.Path(self.scratch.name)
        self.output = self.root / "build/release-assets"
        self.bundle = self.root / "build/distributions" / BUNDLE.name
        self.bundle.parent.mkdir(parents=True)
        shutil.copyfile(BUNDLE, self.bundle)
        for name in ("LICENSE", "gradle.lockfile", "ton/gradle.lockfile",
                     "bitcoin/gradle.lockfile", "cardano/gradle.lockfile"):
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, destination)
        self.prefix = f"io/github/runlaideng/tokencore/{VERSION}/tokencore-{VERSION}"

    def stage(self, commit=None):
        with contextlib.redirect_stdout(io.StringIO()):
            gate.stage(self.root, VERSION, commit)

    def synthetic_commit(self):
        # Isolated source-provenance test; no real repository or identity.
        (self.root / ".gitignore").write_text("build/\n")
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()
        git("init", "--quiet")
        git("add", ".")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Synthetic corresponding source")
        return git("rev-parse", "HEAD")

    def mutate(self, replacement=None, extra=None):
        replacement = replacement or {}
        with zipfile.ZipFile(self.bundle) as original:
            target = io.BytesIO()
            with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as changed:
                for entry in original.infolist():
                    changed.writestr(entry, replacement.get(entry.filename, original.read(entry)))
                if extra:
                    changed.writestr(extra, b"unexpected")
        self.bundle.write_bytes(target.getvalue())

    def assert_rejected(self, message):
        with self.assertRaisesRegex(SystemExit, message):
            self.stage()
        self.assertFalse(self.output.exists())

    def test_valid_and_idempotent(self):
        self.stage()
        checks = (self.output / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(checks), 21)
        for check in checks:
            sha, name = check.split("  ")
            self.assertEqual(sha, hashlib.sha256((self.output / name).read_bytes()).hexdigest())
        self.stage()

    def test_corrupted_jar_with_original_checksums(self):
        name = self.prefix + ".jar"
        with zipfile.ZipFile(self.bundle) as archive:
            payload = archive.read(name)
        self.mutate({name: bytes([payload[0] ^ 1]) + payload[1:]})
        self.assert_rejected("sidecar")

    def test_unexpected_file(self):
        self.mutate(extra="unexpected-file.txt")
        self.assert_rejected("archive layout")

    def test_module_reference_mismatch_even_with_updated_sidecars(self):
        name = self.prefix + ".module"
        with zipfile.ZipFile(self.bundle) as archive:
            module = json.loads(archive.read(name))
        module["variants"][0]["files"][0]["sha256"] = "0" * 64
        payload = json.dumps(module).encode("utf-8")
        self.mutate({name: payload, **{
            name + "." + h: gate.digest(payload, h).encode("ascii") for h in gate.HASHES
        }})
        self.assert_rejected("Gradle module file mismatch")

    def test_source_commit_and_clean_checkout(self):
        commit = self.synthetic_commit()
        with self.assertRaisesRegex(SystemExit, "Source commit"):
            self.stage("0" * 40)
        self.assertFalse(self.output.exists())
        extra = self.root / "untracked.txt"
        extra.write_text("unexpected source")
        with self.assertRaisesRegex(SystemExit, "tracked or untracked changes"):
            self.stage(commit)
        self.assertFalse(self.output.exists())
        extra.unlink()
        self.stage(commit)
        self.assertEqual((self.output / "SOURCE_COMMIT").read_text().strip(), commit)
        self.assertEqual(len((self.output / "SHA256SUMS").read_text().splitlines()), 23)
        with tarfile.open(self.output / f"tokencore-{VERSION}-source.tar.gz") as source:
            self.assertIn(f"tokencore-{VERSION}/gradle.lockfile", source.getnames())
            self.assertNotIn(f"tokencore-{VERSION}/build", source.getnames())
        self.stage(commit)

    def test_stale_output_is_not_overwritten_or_uploaded(self):
        self.stage()
        before = (self.output / "SHA256SUMS").read_bytes()
        extra = self.output / "stale.txt"
        extra.write_bytes(b"previous output")
        with self.assertRaisesRegex(SystemExit, "Existing release assets differ"):
            self.stage()
        self.assertEqual(extra.read_bytes(), b"previous output")
        self.assertEqual((self.output / "SHA256SUMS").read_bytes(), before)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    VERSION = args.version
    BUNDLE = ROOT / "build/distributions" / f"tokencore-{VERSION}-maven.zip"
    unittest.main(argv=[__file__], verbosity=2)
