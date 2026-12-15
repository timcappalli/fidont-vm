#!/usr/bin/env bash
set -euo pipefail
script="$(dirname "$0")/../pi-runner/scripts/fidont-usb-gadget.sh"
bash -n "$script"
# Load function definitions only. Never load host configuration or run the CLI.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
sed -n '/^loopback_port() {/,/^ensure_vh_config() {/p' "$script" | sed '$d' > "$tmp/functions"
source "$tmp/functions"
LOOPBACK_RECORD="$tmp/loopback"
TARGET_UDC_FILE="$tmp/target"
USBIP_PID="$tmp/pid"
echo usbip-vudc.0 > "$TARGET_UDC_FILE"
usbip() {
  case "$1" in
    port) cat "$tmp/ports" ;;
    attach) [[ "$*" == "attach -r 127.0.0.1 -d usbip-vudc.0" ]] ;;
    detach) echo "$*" >> "$tmp/log" ;;
    *) exit 1 ;;
  esac
}
kill() { echo "unexpected kill" >&2; exit 1; }
echo 99999999 > "$USBIP_PID"
stop_owned_usbipd
cat > "$tmp/ports" <<'PORTS'
Port 00: <Port in Use>
    1-1 -> usbip://192.0.2.1:3240/usbip-vudc.0
Port 01: <Port in Use>
    1-2 -> usbip://127.0.0.1:3240/usbip-vudc.0
Port 02: <Port in Use>
    1-3 -> usbip://127.0.0.1:3240/usbip-vudc.1
PORTS
detach_vhci_loopback
echo '00 usbip-vudc.0' > "$LOOPBACK_RECORD"
detach_vhci_loopback
[[ ! -e "$tmp/log" ]]
attach_loopback usbip-vudc.0
detach_vhci_loopback
detach_vhci_loopback
[[ "$(cat "$tmp/log")" == 'detach -p 01' ]]
echo "USB/IP ownership checks passed"

GADGET_DIR="$tmp/gadget"
find_hardware_udc() { echo dwc2; }
[[ "$(recover_mode)" == stopped ]]
mkdir "$GADGET_DIR"
if recover_mode 2>/dev/null; then exit 1; fi
: > "$GADGET_DIR/UDC"
[[ "$(recover_mode)" == stopped ]]
echo dwc2 > "$GADGET_DIR/UDC"
[[ "$(recover_mode)" == gadget ]]
echo dummy_udc.0 > "$GADGET_DIR/UDC"
[[ "$(recover_mode)" == virtualhere ]]
echo usbip-vudc.0 > "$GADGET_DIR/UDC"
NEED_EXPORT_FILE="$tmp/export"
NEED_LOOPBACK_FILE="$tmp/loop"
if recover_mode 2>/dev/null; then exit 1; fi
echo true > "$NEED_EXPORT_FILE"
echo false > "$NEED_LOOPBACK_FILE"
usbipd_is_running() { return 0; }
[[ "$(recover_mode)" == usbip ]]
attach_loopback usbip-vudc.0
[[ "$(recover_mode)" == virtualhere ]]
echo "USB recovery checks passed"

unbind_udc
[[ "$(recover_mode)" == stopped ]]
unbind_udc
echo "USB unbind checks passed"
