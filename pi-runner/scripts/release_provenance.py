"""Shared checks for Touchly2 outputs, offline bundles and release packaging."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

TARGETS = {"arm64": "aarch64-unknown-linux-gnu", "amd64": "x86_64-unknown-linux-gnu"}
PROFILE = {
    "fndsa_backend": "binary64-hardened",
    "fndsa_float_profile": "hardened",
    "fndsa_keygen_version": 1,
    "fndsa_self_check": True,
}


def management_files(root, rev, pi):
    """Read tools from Git objects at the Cargo pin, ignoring worktree edits."""
    import os
    import subprocess
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    repos = [Path(os.environ.get("OPENSK_ROOT", root.parent / "OpenSK")),
             *cargo.glob("git/checkouts/opensk-*/" + rev[:7])]
    names = ["tools/configure.py", "tools/authenticator_config.py", "tools/gen_key_materials.sh",
             "tools/openssl/fidont.conf", "tools/openssl/root-ca.conf", "tools/openssl/signing-ca.conf"]
    for repo in repos:
        if not repo.is_dir():
            continue
        try:
            files = {n: subprocess.check_output(["git", "-C", repo, "show", f"{rev}:{n}"],
                                                stderr=subprocess.DEVNULL) for n in names}
            break
        except subprocess.CalledProcessError:
            continue
    else:
        raise RuntimeError(f"Missing OpenSK management tools at {rev}")
    files["tools/requirements.txt"] = b"colorama\ncryptography\nfido2\nhid\ntqdm\n"
    for name in ["README.md", "bin/fidont-vm", *[p.relative_to(root).as_posix()
                 for p in (root / "metadata").rglob("*") if p.is_file() and p.name != ".DS_Store"]]:
        files[name] = (root / name).read_bytes()
    if pi:
        for unit in ("fidont-pi", "fidont-usb-gadget", "virtualhere-fidont"):
            name = f"pi-runner/systemd/{unit}.service"
            files[name] = (root / name).read_bytes()
        files["install-pi5.sh"] = (root / "pi-runner/install-pi5.sh").read_bytes()
    return files


def file_record(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"Missing or non-regular artifact: {path}")
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        return {"size_bytes": path.stat().st_size, "sha256": digest.hexdigest()}


def check_record(name, recorded, actual):
    if (not isinstance(recorded, dict)
            or type(recorded.get("size_bytes")) is not int
            or recorded["size_bytes"] != actual["size_bytes"]
            or recorded.get("sha256") != actual["sha256"]):
        raise RuntimeError(f"Missing or mismatched size/SHA-256 for {name}")


def extract_binary_build_identity(data: bytes, prefix=b"FIDONT_BUILD_IDENTITY=") -> dict | None:
    index = data.find(prefix + b"{")
    if index < 0:
        return None
    start = index + len(prefix)
    end = data.find(b"\0", start)
    if end < 0 or data.find(prefix + b"{", start) >= 0:
        raise RuntimeError("Missing terminator or ambiguous compiled build identity")
    return json.loads(data[start:end])


def verify_identity(name, identity, expected, arch):
    if not isinstance(identity, dict) or identity.get("version") != expected["fidont_vm_version"]:
        raise RuntimeError(f"{name}: missing compiled identity or version mismatch")
    required = {
        "fidont_commit": expected["fidont_vm_commit"],
        "opensk_commit": expected["opensk_commit"],
        "rust_toolchain": expected["rust_toolchain"],
        "target": TARGETS[arch],
        "source_sha256": expected["source_sha256"],
        "vendor_sha256": expected["vendor_sha256"],
        **PROFILE,
    }
    for key, value in required.items():
        actual = identity["build"].get(key)
        if not value or type(actual) is not type(value) or actual != value:
            raise RuntimeError(f"{name}: compiled {key}={actual!r}, expected {value!r}")
    return identity


def verify_binary(path, expected, arch):
    return verify_identity(path.name, extract_binary_build_identity(path.read_bytes()), expected, arch)


def check_sources(actual, expected):
    for key, value in expected.items():
        if value in (None, "") or type(actual.get(key)) is not type(value) or actual.get(key) != value:
            raise RuntimeError(f"Source mismatch on {key}: {actual.get(key)!r} != {value!r}")
    for key in ("fidont_vm_commit", "opensk_commit"):
        if not re.fullmatch("[0-9a-f]{40}", actual[key]):
            raise RuntimeError(f"Invalid {key}")


def bundle_inventory(root):
    return {p.relative_to(root).as_posix(): file_record(p)
            for p in sorted(root.rglob("*")) if p.is_file() and p != root / "BUILD_PROVENANCE.json"}


def source_files(root):
    root = Path(root)
    for pattern in ("pi-runner/Cargo.toml", "pi-runner/Cargo.lock", "pi-runner/build.rs",
                    "pi-runner/rust-toolchain.toml", "pi-runner/*.sh", "pi-runner/src/**/*",
                    "pi-runner/systemd/**/*", "pi-runner/tests/**/*", "pi-runner/scripts/**/*", "metadata/*.json"):
        for p in root.glob(pattern):
            if p.is_file() and "__pycache__" not in p.parts and p.name != ".DS_Store":
                yield p.relative_to(root).as_posix()


def inventory_digest(records):
    selected = {k: v["sha256"] for k, v in records.items()
                if k.startswith(("pi-runner/src/", "pi-runner/systemd/", "pi-runner/tests/", "pi-runner/scripts/"))
                or re.fullmatch(r"pi-runner/(Cargo.toml|Cargo.lock|build.rs|rust-toolchain.toml|[^/]+\.sh)|metadata/[^/]+\.json", k)}
    if not {"pi-runner/src/main.rs", "pi-runner/src/lib.rs", "pi-runner/build.rs"} <= selected.keys():
        raise RuntimeError("Incomplete runner sources")
    return hashlib.sha256(json.dumps(selected, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def source_digest(root):
    return inventory_digest({k: file_record(Path(root) / k) for k in source_files(root)})


def dirty_tree(root):
    import subprocess
    return bool(subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=root))


def verify_algorithms(status, info):
    expected = [entry["alg"] for entry in status["algorithms"]["credential"] if entry["enabled"] is True]
    actual = [entry["alg"] for entry in info["algorithms"]]
    if (not expected or any(type(x) is not int for x in expected + actual)
            or expected != actual or len(set(actual)) != len(actual)
            or any(entry.get("type") != "public-key" for entry in info["algorithms"])):
        raise RuntimeError(f"Ordered GetInfo algorithms mismatch: {expected} vs {actual}")


def vendor_digest(records):
    config = "pi-runner/.cargo/config.toml"
    inputs = {k: v["sha256"] for k, v in records.items()
              if k == config or k.startswith("pi-runner/vendor/")}
    if config not in inputs or len(inputs) < 2:
        raise RuntimeError("Missing offline vendor tree or Cargo configuration")
    return hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def vendor_tree(runner):
    vendor = runner / "vendor"
    records = {"pi-runner/vendor/" + k: v for k, v in bundle_inventory(vendor).items()}
    records["pi-runner/.cargo/config.toml"] = file_record(runner / ".cargo/config.toml")
    return vendor_digest(records)


def locked_vendor_digest(runner):
    import tempfile
    import subprocess
    import shutil
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
            shutil.copyfile(runner / name, stage / name)
        (stage / "src").mkdir()
        (stage / "src/main.rs").touch()
        (stage / ".cargo").mkdir()
        with (stage / ".cargo/config.toml").open("wb") as config:
            subprocess.run(["cargo", "vendor", "--locked", "--offline", "vendor"],
                           cwd=stage, stdout=config, stderr=subprocess.PIPE, check=True)
        return vendor_tree(stage)


def verify_helper(data, expected, arch):
    identity = extract_binary_build_identity(data, b"FIDONT_PROVISION_IDENTITY=")
    required = {k: expected[k] for k in ("fidont_vm_commit", "source_sha256", "vendor_sha256", "rust_toolchain")}
    required["target"] = TARGETS[arch]
    if identity != required:
        raise RuntimeError(f"Missing or incorrect {arch} provisioning identity")
    return identity


if __name__ == "__main__":
    import sys
    if "--vendor" in sys.argv:
        runner = Path(__file__).resolve().parents[1]
        print(vendor_tree(runner) if (runner / "vendor").is_dir() else "unvendored")
        sys.exit(0)
    print(source_digest(Path(__file__).resolve().parents[2]))
