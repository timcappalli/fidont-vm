#!/usr/bin/env bash
set -eEuo pipefail
export PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

# Run as the build user. Only image mounting and optional deployment use sudo.
root="$HOME/fidont-builds"
deploy=false
images=true
native_only=false
allow_unverified_base=false
base_verified=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --deploy) deploy=true ;;
    --native-only) native_only=true; images=false ;;
    --binaries-only) images=false ;;
    --allow-unverified-base) allow_unverified_base=true ;;
    -*) echo "Unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
if [[ $# != 1 || ! -f "$1" || $EUID == 0 ]]; then
  echo "Usage: $0 [--deploy] [--native-only|--binaries-only] [--allow-unverified-base] SOURCE.tar.gz (as build user)" >&2
  exit 2
fi
mkdir -p "$root"/{runs,cache,inputs}
exec 9>"$root/build.lock"
flock 9
run=$(mktemp -d "$root/runs/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
echo "Build directory: $run"
if $images; then
  # Freeze all inputs before compiling. The converter reads only these copies.
  mkdir "$run/base"
  if [[ -f "$root/inputs/BASE_IMAGES.sha256" ]]; then
    cp "$root/inputs/BASE_IMAGES.sha256" "$run/base/"
    base_verified=true
  elif ! $allow_unverified_base; then
    echo "ERROR: Missing $root/inputs/BASE_IMAGES.sha256" >&2
    exit 1
  fi
  for arch in arm64 amd64; do
    image="fidont-ctap23-$arch.qcow2"
    cp --reflink=auto "$root/inputs/$image" "$run/base/$image"
    chmod 0400 "$run/base/$image"
    if $base_verified; then
      (cd "$run/base" && grep -E "^[0-9a-fA-F]{64} [ *](\./)?fidont-ctap23-${arch}\.qcow2$" BASE_IMAGES.sha256 | sha256sum -c -)
    fi
    (cd "$run/base" && sha256sum "$image" > "$arch.sha256")
  done
fi

out="$run/out"
mkdir "$run/source" "$out"
cp "$1" "$run/source.tar.gz"
tar -C "$run/source" -xzf "$run/source.tar.gz"
cd "$run/source/fidont-pi-bundle/pi-runner"
export PYTHONDONTWRITEBYTECODE=1
export CARGO_TARGET_DIR="$root/cache"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
rustup show

# Validate incoming BUILD_PROVENANCE.json against extracted Cargo.toml / Cargo.lock / rust-toolchain.toml BEFORE compiling
python3 - "$run/source/fidont-pi-bundle/BUILD_PROVENANCE.json" "$PWD" <<'PY'
import hashlib, json, pathlib, sys, tomllib
prov_path = pathlib.Path(sys.argv[1])
pi_runner = pathlib.Path(sys.argv[2])
ct = tomllib.loads((pi_runner / "Cargo.toml").read_text(encoding="utf-8"))
tc_path = pi_runner / "rust-toolchain.toml"
tc = tomllib.loads(tc_path.read_text(encoding="utf-8")) if tc_path.is_file() else {}
expected = {
    "fidont_vm_version": ct.get("package", {}).get("version", ""),
    "opensk_commit": ct.get("dependencies", {}).get("opensk", {}).get("rev", ""),
    "rust_toolchain": tc.get("toolchain", {}).get("channel", ""),
    "cargo_lock_sha256": hashlib.sha256((pi_runner / "Cargo.lock").read_bytes()).hexdigest(),
}
if not prov_path.is_file():
    raise SystemExit("Missing source BUILD_PROVENANCE.json")
prov = json.loads(prov_path.read_text(encoding="utf-8"))
for k, exp in expected.items():
    if not exp or prov.get(k) != exp:
        raise SystemExit(f"ERROR: Incoming BUILD_PROVENANCE.json mismatch on {k}")
if not prov.get("fidont_vm_commit"):
    raise SystemExit("ERROR: Incoming BUILD_PROVENANCE.json missing fidont_vm_commit")
inventory = {}
for f in prov_path.parent.rglob("*"):
    if f.is_symlink():
        raise SystemExit(f"Unexpected link in source bundle: {f}")
    if f.is_file() and f != prov_path:
        with f.open("rb") as stream:
            inventory[f.relative_to(prov_path.parent).as_posix()] = {
                "size_bytes": f.stat().st_size, "sha256": hashlib.file_digest(stream, "sha256").hexdigest()
            }
sys.path.insert(0, str(pi_runner / "scripts"))
from release_provenance import inventory_digest, vendor_digest
if vendor_digest(inventory) != prov.get("vendor_sha256"):
    raise SystemExit("Offline dependency inventory mismatch")
if inventory_digest(inventory) != prov.get("source_sha256") or type(prov.get("source_dirty")) is not bool:
    raise SystemExit("Missing or inconsistent source identity")
if inventory != prov.get("artifacts"):
    raise SystemExit("Source bundle inventory does not match BUILD_PROVENANCE.json")
PY

EXPECTED_VERSION=$(python3 -c 'import tomllib, pathlib; print(tomllib.loads(pathlib.Path("Cargo.toml").read_text())["package"]["version"])')
EXPECTED_OPENSK_COMMIT=$(python3 -c 'import tomllib, pathlib; print(tomllib.loads(pathlib.Path("Cargo.toml").read_text()).get("dependencies", {}).get("opensk", {}).get("rev", ""))')
EXPECTED_RUST_TOOLCHAIN=$(python3 -c 'import tomllib, pathlib; p = pathlib.Path("rust-toolchain.toml"); print(tomllib.loads(p.read_text()).get("toolchain", {}).get("channel", "") if p.is_file() else "")')
EXPECTED_FIDONT_COMMIT=$(python3 - "$run/source/fidont-pi-bundle/BUILD_PROVENANCE.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
print(json.loads(p.read_text(encoding="utf-8")).get("fidont_vm_commit", "") if p.is_file() else "")
PY
)
echo "==> Building fidont-pi v${EXPECTED_VERSION} (fidont=${EXPECTED_FIDONT_COMMIT:0:12}, opensk=${EXPECTED_OPENSK_COMMIT:0:12})..."

build_target() {
  local arch=$1 target=$2 stripper=$3
  cargo build --release --locked --offline --bin fidont-pi --bin fidont-provision-store --target "$target"
  "$stripper" --strip-unneeded -o "$out/fidont-pi-$arch" "$CARGO_TARGET_DIR/$target/release/fidont-pi"
  "$stripper" --strip-unneeded -o "$out/fidont-provision-store-linux-$arch" "$CARGO_TARGET_DIR/$target/release/fidont-provision-store"
}
build_target arm64 aarch64-unknown-linux-gnu strip
if ! $native_only; then
  build_target amd64 x86_64-unknown-linux-gnu x86_64-linux-gnu-strip
fi

# Verify compiled build identity in every built fidont-pi binary before deploying or packaging
python3 - "$out" "$EXPECTED_VERSION" "$EXPECTED_FIDONT_COMMIT" "$EXPECTED_OPENSK_COMMIT" "$EXPECTED_RUST_TOOLCHAIN" <<'PY'
import json, pathlib, subprocess, sys
out_dir, exp_ver, exp_fc, exp_oc, exp_tc = sys.argv[1:6]
out_path = pathlib.Path(out_dir)

sys.path.insert(0, str(pathlib.Path.cwd() / "scripts"))
from release_provenance import verify_binary, source_digest, vendor_tree, verify_helper
expected = dict(vendor_sha256=vendor_tree(pathlib.Path.cwd()), source_sha256=source_digest(pathlib.Path.cwd().parent), fidont_vm_version=exp_ver, fidont_vm_commit=exp_fc,
                opensk_commit=exp_oc, rust_toolchain=exp_tc)
arm64_bin = out_path / "fidont-pi-arm64"
identity = verify_binary(arm64_bin, expected, "arm64")
cli = subprocess.check_output([str(arm64_bin), "--build-info"], text=True)
if json.loads(cli) != identity:
    raise SystemExit("ARM64 --build-info differs from compiled marker")
amd64_bin = out_path / "fidont-pi-amd64"
if amd64_bin.is_file():
    verify_binary(amd64_bin, expected, "amd64")
for arch in ("arm64", "amd64"):
    helper = out_path / f"fidont-provision-store-linux-{arch}"
    if helper.exists():
        verify_helper(helper.read_bytes(), expected, arch)
print("==> Verified compiled build identity for built fidont-pi binaries.")
PY

GADGET_SH="$PWD/scripts/fidont-usb-gadget.sh"

resolve_http_base() {
  local addr="127.0.0.1:8080"
  if [[ -f /etc/default/fidont-pi ]]; then
    local raw
    raw=$(python3 - <<'PY'
import pathlib, shlex
p = pathlib.Path("/etc/default/fidont-pi")
for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
    s = line.strip()
    if s.startswith("FIDONT_HTTP_ADDR="):
        val = s.split("=", 1)[1].strip()
        try:
            parts = shlex.split(val)
            val = parts[0] if parts else val
        except ValueError:
            val = val.strip('"').strip("'")
        print(val)
        break
PY
)
    [[ -n "$raw" ]] && addr="$raw"
  fi
  addr="${addr/#0.0.0.0:/127.0.0.1:}"
  addr="${addr/#\[::\]:/127.0.0.1:}"
  echo "http://${addr}"
}

verify_service_health() {
  local expected_ver="$1"
  local base_url="$2"
  local expected_fc="${3:-}"
  local expected_oc="${4:-}"
  local expected_tc="${5:-}"
  for _ in $(seq 1 15); do
    if systemctl is-active --quiet fidont-pi && python3 - "$expected_ver" "$base_url" "$expected_fc" "$expected_oc" "$expected_tc" <<'PY'
import json, sys, urllib.request
expected_ver, base_url, expected_fc, expected_oc, expected_tc = sys.argv[1:6]
with urllib.request.urlopen(f"{base_url}/api/status", timeout=2) as r:
    st = json.loads(r.read().decode("utf-8"))
if expected_ver:
    if not (st.get("version") == expected_ver): raise SystemExit(f"version mismatch: {st.get('version')} != {expected_ver}")
b = st.get("build", {})
if expected_fc:
    if not (b.get("fidont_commit") == expected_fc): raise SystemExit(f"fidont_commit mismatch: {b.get('fidont_commit')} != {expected_fc}")
if expected_oc:
    if not (b.get("opensk_commit") == expected_oc): raise SystemExit(f"opensk_commit mismatch: {b.get('opensk_commit')} != {expected_oc}")
if expected_tc:
    if not (b.get("rust_toolchain") == expected_tc): raise SystemExit(f"rust_toolchain mismatch: {b.get('rust_toolchain')} != {expected_tc}")
sys.path.insert(0, "scripts")
from release_provenance import PROFILE, verify_algorithms, source_digest, vendor_tree
from pathlib import Path
if expected_tc and b.get("vendor_sha256") != vendor_tree(Path.cwd()):
    raise SystemExit("Installed dependency fingerprint mismatch")
if expected_tc and b.get("source_sha256") != source_digest(Path.cwd().parent):
    raise SystemExit("Installed source fingerprint mismatch")
if expected_tc and any(b.get(k) != v or st.get(k) != v for k, v in PROFILE.items()):
    raise SystemExit("FN-DSA profile mismatch")
profile = st.get("usb_profile", "composite")
if profile not in ("composite", "hid", "ccid"):
    raise SystemExit("Invalid USB profile")
if expected_tc:
    import subprocess
    mode = st.get("usb_mode")
    if mode not in ("gadget", "usbip", "virtualhere"):
        raise SystemExit("USB transport inactive")
    subprocess.run(["sudo", "-n", "/usr/local/bin/fidont-usb-gadget.sh", "verify-mode",
                    mode, profile], timeout=5, check=True)
if profile in ("composite", "hid"):
    if not (st.get("hid_connected") is True): raise SystemExit("HID not connected")
if profile in ("composite", "ccid"):
    if not (st.get("ccid_connected") is True): raise SystemExit("CCID not connected")
with urllib.request.urlopen(f"{base_url}/api/metadata", timeout=2) as r:
    md = json.loads(r.read().decode("utf-8"))
gi = md.get("authenticatorGetInfo", {})
if not (len(gi.get("aaguid", "")) == 32): raise SystemExit("invalid GetInfo aaguid")
if not (gi.get("versions")): raise SystemExit("missing GetInfo versions")
if not (gi.get("algorithms")): raise SystemExit("missing GetInfo algorithms")

# Cross-check status snapshot consistency against GetInfo metadata
auth = st.get("authenticator", {})
status_aaguid = auth.get("aaguid", "").replace("-", "").lower()
if not (status_aaguid == gi["aaguid"].lower()): raise SystemExit(f"aaguid mismatch: status={status_aaguid} metadata={gi['aaguid']}")
if not (auth.get("firmware_version") == gi.get("firmwareVersion")): raise SystemExit("firmwareVersion mismatch")
if not (auth.get("min_pin_length") == gi.get("minPINLength")): raise SystemExit("minPINLength mismatch")
if not (auth.get("pin_set") == gi.get("options", {}).get("clientPin")): raise SystemExit("clientPin mismatch")
verify_algorithms(st, gi)
PY
    then
      local dir_mode store_mode
      if dir_mode=$(sudo stat -c '%a' /var/lib/fidont 2>/dev/null) \
        && store_mode=$(sudo stat -c '%a' /var/lib/fidont/store.bin 2>/dev/null) \
        && [[ "$dir_mode" == "700" && "$store_mode" == "600" ]]; then
        return 0
      fi
    fi
    sleep 1
  done
  return 1
}

BASE_META_JSON="$run/base_images.json"
echo "{}" > "$BASE_META_JSON"

if $images; then
cleanup_mount() {
  if [[ -n ${LOOP:-} ]]; then
    if mountpoint -q "$MNT"; then sudo umount "$MNT" || return; fi
    sudo losetup -d "$LOOP"
  fi
}
LOOP=""
trap cleanup_mount EXIT
for ARCH in arm64 amd64; do
  echo "==> [3/3] Verifying and updating ${ARCH} systemd-boot VM image..."
  BASE_IMG="$run/base/fidont-ctap23-${ARCH}.qcow2"
  (cd "$run/base" && sha256sum -c "$ARCH.sha256")
  BASE_SHA=$(cut -d ' ' -f1 "$run/base/$ARCH.sha256")
  RAW="$run/disk-${ARCH}.raw"
  MNT="$run/mnt-${ARCH}"
  qemu-img convert -f qcow2 -O raw "$BASE_IMG" "$RAW"
  (cd "$run/base" && sha256sum -c "$ARCH.sha256")
  LOOP=$(sudo losetup -fP --show "$RAW")
  mkdir "$MNT"
  sudo mount "${LOOP}p2" "$MNT"

  if sudo test -f "$MNT/root/.ssh/authorized_keys"; then
    echo "ERROR: Unexpected /root/.ssh/authorized_keys in ${ARCH} base image!" >&2
    exit 1
  fi
  sudo rm -f "$MNT/root/.bash_history" "$MNT/var/lib/fidont/"*.tmp
  sudo chmod 0700 "$MNT/var/lib/fidont"
  if sudo test -f "$MNT/var/lib/fidont/store.bin"; then
    sudo chmod 0600 "$MNT/var/lib/fidont/store.bin"
  fi
  # Bind the issuer inside the disposable guest only. Reopen without any
  # override, using the same profile lookup as the running authenticator.
  helper="$out/fidont-provision-store-linux-arm64"
  guest_store="$MNT/var/lib/fidont/store.bin"
  sudo "$helper" --store "$guest_store" --root-pem ../crypto_data_enterprise/enterprise_root_ca_rsa4096.pem
  sudo "$helper" --vm-mtc "$guest_store" > "$run/$ARCH.mtc"
  sudo "$helper" --vm-metadata "$guest_store" | python3 -B scripts/vm_metadata.py --mtc-evidence "$run/$ARCH.mtc"
  GUEST_KVER=$(ls -1 "$MNT/lib/modules" 2>/dev/null | head -n 1 || echo "unknown")

  sudo install -m 0755 "$out/fidont-pi-${ARCH}" "$MNT/usr/local/bin/fidont-pi"
  sudo install -m 0755 "$out/fidont-provision-store-linux-${ARCH}" "$MNT/usr/local/bin/fidont-provision-store"
  sudo install -m 0755 "$GADGET_SH" "$MNT/usr/local/bin/fidont-usb-gadget.sh"

  sudo python3 -I scripts/deploy_state.py guest-units "$MNT"
  sudo sync
  sudo umount "$MNT"
  sudo losetup -d "$LOOP"
  LOOP=""
  rmdir "$MNT"

  qemu-img convert -c -f raw -O qcow2 "$RAW" "$out/fidont-ctap23-${ARCH}.qcow2"
  qemu-img convert -f raw -O vmdk "$RAW" "$out/fidont-ctap23-${ARCH}.vmdk"
  qemu-img convert -f raw -O vmdk -o subformat=streamOptimized "$RAW" "$out/fidont-ctap23-${ARCH}-stream.vmdk"
  xz -T0 -k -f "$out/fidont-ctap23-${ARCH}.qcow2"
  mv "$out/fidont-ctap23-${ARCH}.qcow2.xz" "$out/FIDOnt-CTAP23-${ARCH}.qcow2.xz"
  qemu-img check "$out/fidont-ctap23-${ARCH}.qcow2"
  xz -t "$out/FIDOnt-CTAP23-${ARCH}.qcow2.xz"
  rm -f "$RAW"

  python3 - "$BASE_META_JSON" "$ARCH" "$BASE_SHA" "$GUEST_KVER" "$base_verified" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
data = json.loads(p.read_text())
data[sys.argv[2]] = {"base_image_sha256": sys.argv[3], "guest_kernel": sys.argv[4], "verified": sys.argv[5] == "true"}
p.write_text(json.dumps(data, indent=2) + "\n")
PY
done
fi

# Generate artifact-specific BUILD_PROVENANCE.json using extracted Cargo config as authoritative
python3 - "$run/source/fidont-pi-bundle/BUILD_PROVENANCE.json" "$PWD" "$out" "$BASE_META_JSON" <<'PY'
import datetime, hashlib, json, pathlib, sys, tomllib
src_prov_path = pathlib.Path(sys.argv[1])
pi_runner = pathlib.Path(sys.argv[2])
out_dir = pathlib.Path(sys.argv[3])
base_meta = json.loads(pathlib.Path(sys.argv[4]).read_text())

prov = json.loads(src_prov_path.read_text()) if src_prov_path.is_file() else {}
ct = tomllib.loads((pi_runner / "Cargo.toml").read_text())
tc_path = pi_runner / "rust-toolchain.toml"
tc = tomllib.loads(tc_path.read_text()) if tc_path.is_file() else {}
lock_sha = hashlib.sha256((pi_runner / "Cargo.lock").read_bytes()).hexdigest()

artifacts = {}
for f in sorted(out_dir.iterdir()):
    if f.is_file() and f.name != "BUILD_PROVENANCE.json":
        h = hashlib.sha256()
        with f.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        artifacts[f.name] = {"sha256": h.hexdigest(), "size_bytes": f.stat().st_size}

with (out_dir.parent / "source.tar.gz").open("rb") as stream:
    source_sha = hashlib.file_digest(stream, "sha256").hexdigest()
out_prov = {
    "schema_version": 2,
    "vendor_sha256": prov["vendor_sha256"],
    "source_archive_sha256": source_sha,
    "fidont_vm_version": ct.get("package", {}).get("version", ""),
    "source_sha256": prov["source_sha256"], "source_dirty": prov["source_dirty"],
    "fidont_vm_commit": prov.get("fidont_vm_commit", ""),
    "opensk_commit": ct.get("dependencies", {}).get("opensk", {}).get("rev", ""),
    "rust_toolchain": tc.get("toolchain", {}).get("channel", ""),
    "cargo_lock_sha256": lock_sha,
    "built_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "base_images": base_meta,
    "artifacts": artifacts,
}
sys.path.insert(0, str(pi_runner / "scripts"))
from release_provenance import verify_binary, TARGETS, verify_helper
out_prov["helpers"] = {
    arch: verify_helper((out_dir / f"fidont-provision-store-linux-{arch}").read_bytes(), out_prov, arch)
    for arch in TARGETS if f"fidont-provision-store-linux-{arch}" in artifacts
}
out_prov["applications"] = {
    arch: verify_binary(out_dir / f"fidont-pi-{arch}", out_prov, arch)
    for arch in TARGETS if f"fidont-pi-{arch}" in artifacts
}
(out_dir / "BUILD_PROVENANCE.json").write_text(json.dumps(out_prov, indent=2) + "\n")
PY

sync -f "$run"
python3 - "$out" "$native_only" "$images" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, "scripts")
import json
from release_provenance import verify_outputs, source_digest, vendor_tree
source = json.loads(Path("../BUILD_PROVENANCE.json").read_text())
source.update(source_sha256=source_digest(Path.cwd().parent), vendor_sha256=vendor_tree(Path.cwd()))
verify_outputs(Path(sys.argv[1]), sys.argv[2] == "true", sys.argv[3] == "true", source)
PY
echo "All requested outputs verified: $out"

if $deploy; then
  # 1. Validate candidate binaries before touching the live system
  test -x "$out/fidont-pi-arm64" && "$out/fidont-pi-arm64" --help >/dev/null
  test -x "$out/fidont-provision-store-linux-arm64"
  bash -n "$GADGET_SH"

  sudo python3 -I scripts/deploy_state.py preflight /
  if sudo test -e /var/lib/fidont/scp_keys.bin; then
    sudo "$out/fidont-provision-store-linux-arm64" --validate-scp /var/lib/fidont/scp_keys.bin
  fi
  HTTP_BASE="$(resolve_http_base)"
  BACKUP_DIR="/var/backups/fidont-deploy/$(date -u +%Y%m%dT%H%M%SZ)-$$"
  PREV_STATUS=$(curl -fsS --max-time 2 "${HTTP_BASE}/api/status" 2>/dev/null || true)
  PREV_VERSION=$(printf '%s' "$PREV_STATUS" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); print(d.get("version",""))' 2>/dev/null || true)
  PREV_FIDONT_COMMIT=$(printf '%s' "$PREV_STATUS" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); print(d.get("build",{}).get("fidont_commit",""))' 2>/dev/null || true)
  PREV_OPENSK_COMMIT=$(printf '%s' "$PREV_STATUS" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); print(d.get("build",{}).get("opensk_commit",""))' 2>/dev/null || true)

  echo "==> Creating versioned backup in ${BACKUP_DIR} (previous version: ${PREV_VERSION:-unknown})..."
  sudo install -d -m 0700 "$BACKUP_DIR"
  STATE_TOOL="$PWD/scripts/deploy_state.py"
  trap 'sudo systemctl start fidont-pi; exit 1' INT TERM HUP
  sudo systemctl stop fidont-pi
  if ! sudo python3 -I "$STATE_TOOL" prepare "$BACKUP_DIR" "$PREV_FIDONT_COMMIT" "$EXPECTED_FIDONT_COMMIT" "$out/fidont-provision-store-linux-arm64" "$out/fidont-pi-arm64" "$GADGET_SH"; then
    sudo systemctl start fidont-pi
    exit 1
  fi
  rollback_deploy() {
    trap - INT TERM HUP
    sudo systemctl stop fidont-pi || exit 1
    if ! sudo python3 -I "$STATE_TOOL" recover "$BACKUP_DIR"; then
      echo "Recovery stopped to preserve changed state. Service stopped, snapshot at $BACKUP_DIR" >&2
      exit 1
    fi
    if ! sudo systemctl restart fidont-pi; then
      echo "CRITICAL: Rollback restart of fidont-pi FAILED!" >&2
      exit 1
    fi
    if verify_service_health "$PREV_VERSION" "$HTTP_BASE" "$PREV_FIDONT_COMMIT" "$PREV_OPENSK_COMMIT"; then
      echo "ROLLBACK VERIFIED: restored previous fidont-pi (${PREV_VERSION:-unknown}) and verified original SHA-256 digests." >&2
    else
      echo "CRITICAL: Rollback binaries verified, but service health check FAILED!" >&2
    fi
    exit 1
  }

  # Run each deployment phase with explicit failure handling (independent of ERR trap inheritance)
  trap 'rollback_deploy interrupted' INT TERM HUP
  deploy_install_and_verify() {
    sudo python3 -I "$STATE_TOOL" migrate "$BACKUP_DIR" || return 1
    sudo chmod 0700 /var/lib/fidont || return 1
    for secret_file in /var/lib/fidont/store.bin /var/lib/fidont/scp_keys.bin /var/lib/fidont/packed_attestation.json; do
      if sudo test -f "$secret_file"; then
        sudo chmod 0600 "$secret_file" || return 1
      fi
    done
    sudo systemctl restart fidont-pi || return 1
    echo "==> Running post-deploy health & metadata consistency checks against ${HTTP_BASE}..."
    verify_service_health "$EXPECTED_VERSION" "$HTTP_BASE" "$EXPECTED_FIDONT_COMMIT" "$EXPECTED_OPENSK_COMMIT" "$EXPECTED_RUST_TOOLCHAIN" || return 1
    return 0
  }

  if ! deploy_install_and_verify; then
    rollback_deploy "install, restart, or health check failure"
  fi
  trap - INT TERM HUP
  echo "==> Deployment SUCCEEDED for v${EXPECTED_VERSION} (backup retained at ${BACKUP_DIR})"
fi

echo "Build complete: $out"
