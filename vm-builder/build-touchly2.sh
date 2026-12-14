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
if $deploy; then
  sudo install -m 0755 "$out/fidont-pi-arm64" /usr/local/bin/fidont-pi
  sudo install -m 0755 "$out/fidont-provision-store-linux-arm64" /usr/local/bin/fidont-provision-store
  sudo systemctl restart fidont-pi
  systemctl is-active fidont-pi
fi
if $images; then
GADGET_SH="$PWD/scripts/fidont-usb-gadget.sh"
cleanup_mount() {
  if [[ -n ${LOOP:-} ]]; then
    if mountpoint -q "$MNT"; then sudo umount "$MNT" || return; fi
    sudo losetup -d "$LOOP"
  fi
}
LOOP=""
trap cleanup_mount EXIT
for ARCH in arm64 amd64; do
  echo "==> [3/3] Updating ${ARCH} systemd-boot VM image with built binaries..."
  RAW="$run/disk-${ARCH}.raw"
  MNT="$run/mnt-${ARCH}"
  qemu-img convert -f qcow2 -O raw "$root/inputs/fidont-ctap23-${ARCH}.qcow2" "$RAW"
  LOOP=$(sudo losetup -fP --show "$RAW")
  mkdir "$MNT"
  sudo mount "${LOOP}p2" "$MNT"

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
done

fi
sync -f "$run"
echo "Build complete: $out"
