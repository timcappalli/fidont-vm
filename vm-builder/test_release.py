"""Offline regression tests for package-all.py using disposable builder outputs."""
import lzma
import importlib.util
import json
from pathlib import Path
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("packager", ROOT / "vm-builder/package-all.py")
pkg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pkg)
from release_provenance import source_digest, source_files, verify_algorithms, PROFILE, bundle_inventory, file_record


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dist = Path(temp.name)
        runner = ROOT / "pi-runner"
        cargo = tomllib.loads((runner / "Cargo.toml").read_text())
        tool = tomllib.loads((runner / "rust-toolchain.toml").read_text())
        self.source = {
            "source_sha256": source_digest(ROOT), "source_dirty": False,
            "fidont_vm_version": cargo["package"]["version"],
            "fidont_vm_commit": "a" * 40,
            "opensk_commit": cargo["dependencies"]["opensk"]["rev"],
            "rust_toolchain": tool["toolchain"]["channel"],
            "cargo_lock_sha256": pkg.sha256_file(runner / "Cargo.lock"),
        }
        self.app = {"version": self.source["fidont_vm_version"], "build": {
            "source_sha256": self.source["source_sha256"],
            "fidont_commit": self.source["fidont_vm_commit"],
            "opensk_commit": self.source["opensk_commit"],
            "rust_toolchain": self.source["rust_toolchain"],
            "target": pkg.TARGETS["arm64"], **PROFILE,
        }}
        self.exe = self.dist / "fidont-pi-arm64"
        self.exe.write_bytes(b"FIDONT_BUILD_IDENTITY=" + json.dumps(self.app).encode() + b"\0")
        self.disk = self.dist / "fidont-ctap23-arm64.qcow2"
        self.compressed = self.dist / "FIDOnt-CTAP23-arm64.qcow2.xz"
        self.ova = self.dist / "FIDOnt-CTAP23-arm64.ova"
        self.vmdk = self.dist / "fidont-ctap23-arm64.vmdk"
        for p in (self.disk, self.compressed, self.vmdk, self.dist / "fidont-ctap23-arm64-stream.vmdk",
                  self.dist / "fidont-provision-store-linux-arm64"):
            p.write_bytes(p.name.encode())
        self.compressed.write_bytes(lzma.compress(self.disk.read_bytes()))
        self.records = {p.name: file_record(p) for p in self.dist.iterdir()}
        self.builder = {
            **self.source, "artifacts": self.records, "applications": {"arm64": self.app},
            "source_archive_sha256": "c"*64,
            "base_images": {"arm64": {"verified": True, "base_image_sha256": "e"*64}},
        }
        self.ova.write_bytes(b"converted")
        self.receipts = {}
        self.bind(self.ova, self.vmdk)

    def bind(self, output, disk):
        self.receipts[output.name] = {**file_record(output), "source_image": {"name": disk.name, **file_record(disk)}}
        (self.dist / pkg.RECEIPT).write_text(json.dumps(self.receipts))

    def run_manifest(self, *files, **kwargs):
        (self.dist / "BUILD_PROVENANCE.json").write_text(json.dumps(self.builder))
        with (patch.object(pkg, "run_capture", return_value=self.source["fidont_vm_commit"]),
              patch.object(pkg, "dirty_tree", return_value=kwargs.pop("dirty", False)),
              patch.object(pkg, "run_cargo_audit", return_value={"status": "passed"})):
            path, _ = pkg.write_release_manifest(ROOT, self.dist, list(files), **kwargs)
        return json.loads(path.read_text())

    def test_release_policy(self):
        with self.assertRaisesRegex(RuntimeError, "clean checkout"):
            self.run_manifest(self.exe, dirty=True)
        self.assertFalse(self.run_manifest(self.exe, skip_audit=True)["provenance_verified"])
        with self.assertRaisesRegex(RuntimeError, "Cannot sign"):
            self.run_manifest(self.exe, skip_audit=True, sign_key=self.disk)

    def test_ordered_algorithm_identity(self):
        status = {"algorithms": {"credential": [{"alg": n, "enabled": True} for n in [-7, -9]]}}
        def check(ids):
            verify_algorithms(status, {"algorithms": [{"alg": n, "type": "public-key"} for n in ids]})
        check([-7, -9])
        for ids in ([-9, -7], [-7, -7], [-7, -8]):
            with self.assertRaises(RuntimeError):
                check(ids)

    def test_valid_inventory_and_statement(self):
        utm = pkg.build_utm_bundle(self.dist, "arm64")
        self.bind(utm, self.disk)
        manifest = self.run_manifest(self.compressed, self.ova, utm, self.exe)
        self.assertTrue(manifest["provenance_verified"])
        self.assertEqual(manifest["artifacts"][1]["source_image"]["sha256"], pkg.sha256_file(self.vmdk))
        self.assertEqual(manifest["artifacts"][0]["application"], self.app)
        statement = json.loads((self.dist / "PROVENANCE.intoto.jsonl").read_text())
        self.assertEqual(statement["predicate"]["buildDefinition"]["externalParameters"]["artifact_provenance"],
                         manifest["artifacts"])

    def test_missing_empty_and_partial_inventory(self):
        for records in (None, {}, {self.exe.name: self.records[self.exe.name]}):
            self.builder["artifacts"] = records
            with self.assertRaises(RuntimeError):
                self.run_manifest(self.compressed, self.ova)
        with self.assertRaises(RuntimeError):
            self.run_manifest()

    def test_missing_file_or_digest(self):
        for field in ("size_bytes", "sha256"):
            value = self.records[self.exe.name].pop(field)
            with self.assertRaises(RuntimeError):
                self.run_manifest(self.exe)
            self.records[self.exe.name][field] = value
        self.disk.unlink()
        with self.assertRaises(RuntimeError):
            self.run_manifest(self.compressed)

    def test_changed_source_and_conversion(self):
        for p in (self.disk, self.ova, self.vmdk, self.compressed):
            old = p.read_bytes()
            p.write_bytes(b"x"*len(old))
            with self.assertRaises(RuntimeError):
                self.run_manifest(self.ova, self.compressed)
            p.write_bytes(old)
        self.bind(self.ova, self.disk)
        with self.assertRaises(RuntimeError):
            self.run_manifest(self.ova)
        (self.dist / pkg.RECEIPT).unlink()
        with self.assertRaises(RuntimeError):
            self.run_manifest(self.ova)

    def test_compressed_disk_must_match_raw_source(self):
        self.compressed.write_bytes(lzma.compress(b"unrelated"))
        self.records[self.compressed.name] = file_record(self.compressed)
        with self.assertRaisesRegex(RuntimeError, "SHA-256"):
            self.run_manifest(self.compressed)

    def test_wrong_embedded_disk_even_with_matching_receipt(self):
        utm = self.dist / "FIDOnt-CTAP23-arm64.utm.zip"
        with zipfile.ZipFile(utm, "w") as z:
            z.writestr("FIDOnt-CTAP23-arm64.utm/Data/" + self.disk.name, b"other disk")
        self.bind(utm, self.disk)
        with self.assertRaisesRegex(RuntimeError, "SHA-256"):
            self.run_manifest(utm)

    def test_wrong_profile_even_if_builder_digest_matches(self):
        self.app["build"]["fndsa_self_check"] = False
        self.exe.write_bytes(b"FIDONT_BUILD_IDENTITY=" + json.dumps(self.app).encode() + b"\0")
        self.records[self.exe.name] = file_record(self.exe)
        with self.assertRaisesRegex(RuntimeError, "fndsa_self_check"):
            self.run_manifest(self.compressed)

    def test_development_manifest_cannot_claim_verification_or_sign(self):
        self.builder["artifacts"] = {}
        m = self.run_manifest(self.ova, allow_missing_provenance=True)
        self.assertFalse(m["provenance_verified"])
        self.assertFalse(m["artifacts"][0]["provenance_verified"])
        with self.assertRaises(RuntimeError):
            self.run_manifest(self.ova, allow_missing_provenance=True, sign_key=self.disk)

    def test_embedded_binary_digest_and_required_inputs(self):
        root = self.dist / "fidont-pi-bundle"
        (root / "pi-runner").mkdir(parents=True)
        (root / "bin").mkdir()
        for name in source_files(ROOT):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes((ROOT / name).read_bytes())
        (root / "bin/fidont-pi").write_bytes(self.exe.read_bytes())
        for arch in pkg.TARGETS:
            (root / f"bin/fidont-provision-store-linux-{arch}").write_bytes(b"helper")
        prov = {**self.source, "target_arch": "aarch64", "bundle_kind": "release",
                "prebuilt_binaries_verified": True, "application": self.app}
        archive = self.dist / "fidont-pi-bundle.tar.gz"

        def pack():
            prov["artifacts"] = bundle_inventory(root)
            (root / "BUILD_PROVENANCE.json").write_text(json.dumps(prov))
            with tarfile.open(archive, "w:gz") as tf:
                tf.add(root, arcname=root.name)
            return self.run_manifest(archive)

        with self.assertRaisesRegex(RuntimeError, "identity/digest"):
            pack()
        prov["fidont_pi_arm64_sha256"] = pkg.sha256_file(self.exe)
        self.assertTrue(pack()["provenance_verified"])
        (root / "pi-runner/src/main.rs").write_text("fn main() {}")
        with self.assertRaisesRegex(RuntimeError, "differ"):
            pack()
        (root / "pi-runner/Cargo.lock").unlink()
        with self.assertRaisesRegex(RuntimeError, "Incomplete"):
            pack()


if __name__ == "__main__":
    unittest.main()
