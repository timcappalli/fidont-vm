#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

# Run as the build user. Only image mounting and optional deployment use sudo.
root="$HOME/fidont-builds"
deploy=false
images=true
native_only=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --deploy) deploy=true ;;
    --native-only) native_only=true; images=false ;;
    --binaries-only) images=false ;;
    -*) echo "Unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
if [[ $# != 1 || ! -f "$1" || $EUID == 0 ]]; then
  echo "Usage: $0 [--deploy] [--native-only|--binaries-only] SOURCE.tar.gz (as build user)" >&2
  exit 2
fi
mkdir -p "$root"/{runs,cache,inputs}
if $images; then
  for arch in arm64 amd64; do
    test -s "$root/inputs/fidont-ctap23-$arch.qcow2" || { echo "Missing $arch base image" >&2; exit 1; }
  done
  if [[ -f "$root/inputs/BASE_IMAGES.sha256" ]]; then
    echo "==> Verifying base VM image checksums against $root/inputs/BASE_IMAGES.sha256..."
    (cd "$root/inputs" && sha256sum -c BASE_IMAGES.sha256)
  fi
fi

run=$(mktemp -d "$root/runs/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
echo "Build directory: $run"
out="$run/out"
mkdir "$run/source" "$out"
cp "$1" "$run/source.tar.gz"
tar -C "$run/source" -xzf "$run/source.tar.gz"
cd "$run/source/fidont-pi-bundle/pi-runner"
export CARGO_TARGET_DIR="$root/cache"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
exec 9>"$root/build.lock"
flock 9
rustup show

EXPECTED_VERSION=$(python3 -c 'import tomllib, pathlib; print(tomllib.loads(pathlib.Path("Cargo.toml").read_text())["package"]["version"])')
echo "==> Building fidont-pi v${EXPECTED_VERSION}..."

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

GADGET_SH="$PWD/scripts/fidont-usb-gadget.sh"

if $deploy; then
  echo "==> Backing up previous binaries before deploying v${EXPECTED_VERSION}..."
  for bin in /usr/local/bin/fidont-pi /usr/local/bin/fidont-provision-store /usr/local/bin/fidont-usb-gadget.sh; do
    if [[ -f "$bin" ]]; then
      sudo cp -p "$bin" "${bin}.prev"
    fi
  done

  rollback_deploy() {
    echo "ERROR: Post-deploy health check failed; rolling back to .prev binaries..." >&2
    for bin in /usr/local/bin/fidont-pi /usr/local/bin/fidont-provision-store /usr/local/bin/fidont-usb-gadget.sh; do
      if [[ -f "${bin}.prev" ]]; then
        sudo install -m 0755 "${bin}.prev" "$bin"
      fi
    done
    sudo systemctl restart fidont-pi || true
    exit 1
  }

  sudo install -m 0755 "$out/fidont-pi-arm64" /usr/local/bin/fidont-pi
  sudo install -m 0755 "$out/fidont-provision-store-linux-arm64" /usr/local/bin/fidont-provision-store
  sudo install -m 0755 "$GADGET_SH" /usr/local/bin/fidont-usb-gadget.sh
  sudo chmod 0700 /var/lib/fidont
  for secret_file in /var/lib/fidont/store.bin /var/lib/fidont/scp_keys.bin /var/lib/fidont/packed_attestation.json; do
    if sudo test -f "$secret_file"; then
      sudo chmod 0600 "$secret_file"
    fi
  done
  sudo systemctl restart fidont-pi

  echo "==> Running post-deploy health checks (systemd, version, HID/CCID, GetInfo/MDS3, permissions)..."
  health_ok=false
  for _ in $(seq 1 15); do
    if systemctl is-active --quiet fidont-pi && python3 - "$EXPECTED_VERSION" <<'PY'
import json, sys, urllib.request
expected_ver = sys.argv[1]
with urllib.request.urlopen("http://127.0.0.1:8080/api/status", timeout=2) as r:
    st = json.loads(r.read().decode("utf-8"))
assert st.get("version") == expected_ver, f"version mismatch: {st.get('version')} != {expected_ver}"
profile = st.get("usb_profile", "composite")
if profile in ("composite", "hid"):
    assert st.get("hid_connected") is True, "HID not connected"
if profile in ("composite", "ccid"):
    assert st.get("ccid_connected") is True, "CCID not connected"
with urllib.request.urlopen("http://127.0.0.1:8080/api/metadata", timeout=2) as r:
    md = json.loads(r.read().decode("utf-8"))
gi = md.get("authenticatorGetInfo", {})
assert len(gi.get("aaguid", "")) == 32, "invalid GetInfo aaguid"
assert gi.get("versions"), "missing GetInfo versions"
assert gi.get("algorithms"), "missing GetInfo algorithms"
PY
    then
      # Verify persisted state directory and store permissions
      dir_mode=$(sudo stat -c '%a' /var/lib/fidont)
      store_mode=$(sudo stat -c '%a' /var/lib/fidont/store.bin)
      if [[ "$dir_mode" == "700" && "$store_mode" == "600" ]]; then
        health_ok=true
        break
      fi
    fi
    sleep 1
  done

  if ! $health_ok; then
    rollback_deploy
  fi
  echo "==> Post-deploy health checks PASSED for v${EXPECTED_VERSION}"
fi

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
  BASE_IMG="$root/inputs/fidont-ctap23-${ARCH}.qcow2"
  BASE_SHA=$(sha256sum "$BASE_IMG" | awk '{print $1}')
  RAW="$run/disk-${ARCH}.raw"
  MNT="$run/mnt-${ARCH}"
  qemu-img convert -f qcow2 -O raw "$BASE_IMG" "$RAW"
  LOOP=$(sudo losetup -fP --show "$RAW")
  mkdir "$MNT"
  sudo mount "${LOOP}p2" "$MNT"

  # Verify clean base image state & enforce hardened permissions
  if sudo test -f "$MNT/root/.ssh/authorized_keys"; then
    echo "ERROR: Unexpected /root/.ssh/authorized_keys in ${ARCH} base image!" >&2
    exit 1
  fi
  sudo rm -f "$MNT/root/.bash_history" "$MNT/var/lib/fidont/"*.tmp
  sudo chmod 0700 "$MNT/var/lib/fidont"
  if sudo test -f "$MNT/var/lib/fidont/store.bin"; then
    sudo chmod 0600 "$MNT/var/lib/fidont/store.bin"
  fi
  GUEST_KVER=$(ls -1 "$MNT/lib/modules" 2>/dev/null | head -n 1 || echo "unknown")

  sudo install -m 0755 "$out/fidont-pi-${ARCH}" "$MNT/usr/local/bin/fidont-pi"
  sudo install -m 0755 "$out/fidont-provision-store-linux-${ARCH}" "$MNT/usr/local/bin/fidont-provision-store"
  sudo install -m 0755 "$GADGET_SH" "$MNT/usr/local/bin/fidont-usb-gadget.sh"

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
  rm -f "$RAW"

  python3 - "$BASE_META_JSON" "$ARCH" "$BASE_SHA" "$GUEST_KVER" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
data = json.loads(p.read_text())
data[sys.argv[2]] = {"base_image_sha256": sys.argv[3], "guest_kernel": sys.argv[4]}
p.write_text(json.dumps(data, indent=2) + "\n")
PY
done
fi

# Generate artifact-specific BUILD_PROVENANCE.json for downstream release manifest verification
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

out_prov = {
    "schema_version": 1,
    "fidont_vm_version": prov.get("fidont_vm_version") or ct.get("package", {}).get("version", ""),
    "fidont_vm_commit": prov.get("fidont_vm_commit", ""),
    "opensk_commit": prov.get("opensk_commit") or ct.get("dependencies", {}).get("opensk", {}).get("rev", ""),
    "rust_toolchain": prov.get("rust_toolchain") or tc.get("toolchain", {}).get("channel", ""),
    "cargo_lock_sha256": lock_sha,
    "built_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "base_images": base_meta,
    "artifacts": artifacts,
}
(out_dir / "BUILD_PROVENANCE.json").write_text(json.dumps(out_prov, indent=2) + "\n")
PY

sync -f "$run"
echo "Build complete: $out"
