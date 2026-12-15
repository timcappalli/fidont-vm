"""Quiesced Touchly2 deployment journal. Run with the service stopped."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

STORE = "var/lib/fidont/store.bin"
SCP = "var/lib/fidont/scp_keys.bin"
STATE = (STORE, SCP, "var/lib/fidont/packed_attestation.json",
         "etc/default/fidont-pi", "etc/systemd/system/fidont-pi.service")
BIN = ("fidont-pi", "fidont-provision-store", "fidont-usb-gadget.sh")
FILES = STATE + tuple("usr/local/bin/" + name for name in BIN)


def digest(path):
    if path.is_symlink():
        raise ValueError(f"unexpected link {path}")
    if not path.exists():
        return None
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace(src, dst, mode, expected):
    with tempfile.NamedTemporaryFile(dir=dst.parent, delete=False) as tmp:
        with src.open("rb") as stream:
            shutil.copyfileobj(stream, tmp)
        tmp.flush()
        os.fchmod(tmp.fileno(), mode)
        os.fsync(tmp.fileno())
    temp = Path(tmp.name)
    try:
        if digest(temp) != expected:
            raise ValueError(f"copy verification failed for {dst}")
        os.replace(temp, dst)
        sync_dir(dst.parent)
    finally:
        temp.unlink(missing_ok=True)


def snapshot(root, backup, previous, candidate):
    backup.mkdir(mode=0o700, exist_ok=True)
    if any(backup.iterdir()):
        raise ValueError("backup directory must be empty")
    os.chmod(backup, 0o700)
    records = {}
    for name in FILES:
        path = root / name
        sha = digest(path)
        records[name] = {"sha256": sha}
        if sha:
            records[name]["mode"] = stat.S_IMODE(path.stat().st_mode)
            target = backup / name
            directory = backup
            for part in Path(name).parent.parts:
                directory /= part
                directory.mkdir(mode=0o700, exist_ok=True)
                sync_dir(directory.parent)
            replace(path, target, 0o600, sha)
    for name in FILES:
        if digest(backup / name) != records[name]["sha256"]:
            raise ValueError(f"snapshot verification failed for {name}")
    plan = {"format": 3, "previous": previous, "candidate": candidate, "files": records}
    return plan


def prepare(root, backup, previous, candidate, tool, runner, gadget):
    plan = snapshot(root, backup, previous, candidate)
    staged = backup / "executables"
    staged.mkdir(mode=0o700)
    plan["executables"] = {}
    for name, source in zip(BIN, (runner, tool, gadget), strict=True):
        sha = digest(Path(source))
        if not sha:
            raise ValueError(f"missing candidate executable {name}")
        replace(Path(source), staged / name, 0o700, sha)
        plan["executables"]["usr/local/bin/" + name] = sha
    helper = staged / BIN[1]
    source = backup / STORE
    if not plan["files"][STORE]["sha256"]:
        source = backup / "blank.bin"
        source.write_bytes(bytes([255]) * (64 * 4096))
    subprocess.run([helper, "--store", source, "--prepare-deployment",
                    "--out", backup / "candidate.bin"], check=True)
    plan["migration"] = digest(backup / "candidate.bin")
    if not plan["migration"]:
        raise ValueError("missing initialized store")
    if not plan["files"][SCP]["sha256"]:
        subprocess.run([helper, "--initialize-scp", backup / "candidate.scp"], check=True)
        plan["initial_scp"] = digest(backup / "candidate.scp")
        if not plan["initial_scp"]:
            raise ValueError("missing staged identity")
    with (backup / "plan.json").open("x") as f:
        json.dump(plan, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    sync_dir(backup)
    sync_dir(backup.parent)


def apply(root, backup, rollback):
    plan = json.loads((backup / "plan.json").read_text())
    records = plan["files"]
    if (plan["format"] != 3 or set(records) != set(FILES)
            or set(plan["executables"]) != set(FILES) - set(STATE)):
        raise ValueError("unsupported recovery journal")
    candidates = dict(plan["executables"])
    if plan.get("migration"):
        candidates[STORE] = plan["migration"]
    if plan.get("initial_scp"):
        if records[SCP]["sha256"] is not None:
            raise ValueError("cannot replace an existing SCP identity")
        candidates[SCP] = plan["initial_scp"]
    for name in FILES:
        original = records[name]["sha256"]
        if digest(backup / name) != original:
            raise ValueError(f"damaged backup for {name}")
        current = digest(root / name)
        expected = candidates.get(name)
        if current != original and not (rollback and expected and current == expected):
            raise ValueError(f"{name} changed independently. Preserve current state and reconcile manually")
        if rollback and original is None and current is not None and name in STATE:
            staged = backup / ("candidate.scp" if name == SCP else "candidate.bin")
            if digest(staged) != current:
                raise ValueError(f"Cannot remove {name}: restore {staged} from the live file before retrying rollback")
        if not rollback and name not in STATE:
            if not expected or digest(backup / "executables" / Path(name).name) != expected:
                raise ValueError(f"damaged staged executable {name}")
    if not rollback:
        for name, artifact in ((STORE, "candidate.bin"), (SCP, "candidate.scp")):
            if name in candidates and digest(backup / artifact) != candidates[name]:
                raise ValueError(f"damaged staged state for {name}")
        (root / STORE).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if SCP in candidates:
            replace(backup / "candidate.scp", root / SCP, 0o600, candidates[SCP])
        if plan.get("migration"):
            replace(backup / "candidate.bin", root / STORE, 0o600, plan["migration"])
        for name, sha in plan["executables"].items():
            replace(backup / "executables" / Path(name).name, root / name, 0o755, sha)
        return
    for name in FILES:
        dst, rec = root / name, records[name]
        if digest(dst) == rec["sha256"]:
            continue
        if rec["sha256"] is None:
            dst.unlink()
            sync_dir(dst.parent)
        else:
            replace(backup / name, dst, rec["mode"] if name not in STATE else 0o600, rec["sha256"])
    print("Restored", plan["previous"], "from", backup)


if __name__ == "__main__":
    os.umask(0o077)
    action, directory, *args = sys.argv[1:]
    if subprocess.run(["systemctl", "is-active", "--quiet", "fidont-pi"]).returncode != 3:
        raise SystemExit("Stop fidont-pi before updating or recovering state")
    if action == "prepare":
        prepare(Path("/"), Path(directory), *args)
    elif action in ("migrate", "recover"):
        apply(Path("/"), Path(directory), action == "recover")
    else:
        raise SystemExit("expected prepare, migrate or recover")
