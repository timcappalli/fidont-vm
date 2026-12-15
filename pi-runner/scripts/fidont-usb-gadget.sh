#!/usr/bin/env bash
# Manage the Linux configfs USB Composite (CTAPHID + CCID FunctionFS) gadget + VirtualHere & USB/IP daemons for FIDOn't.
#
# Modes:
#   virtualhere    Export gadget over VirtualHere (:7575) via dummy_hcd or usbip-vudc -> vhci-hcd loopback.
#   usbip          Export gadget directly over raw USB/IP (:3240) via usbip-vudc + usbipd --device.
#   gadget         Bind gadget to hardware USB-C UDC (dwc2 on Pi 4/5/Zero/3A+) for direct cable to host.
#   bind-udc       Bind pending UDC after fidont-pi writes FunctionFS CCID descriptors to /dev/ffs-ccid/ep0.
#   set-profile    Switch active USB interface profile: composite (HID+CCID) | ccid | hid.
#   stop           Tear down loopback, usbipd, FunctionFS mount, and configfs gadget.
#   power-cycle    Unbind and rebind the currently active UDC.
#   status         Print active mode, profile, UDC, /dev/hidg0, /dev/ffs-ccid, VirtualHere, and USB/IP state.
#
# Daemon Controls:
#   vh-start | vh-stop | vh-restart
#   usbip-start | usbip-stop | usbip-restart

set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

# Load /etc/default/fidont-pi if present and variables aren't already set in env
if [[ -f /etc/default/fidont-pi ]]; then
  # shellcheck disable=SC1091
  set -a
  . /etc/default/fidont-pi
  set +a
fi

GADGET_NAME="${FIDONT_GADGET_NAME:-fidont}"
GADGET_DIR="/sys/kernel/config/usb_gadget/${GADGET_NAME}"
STATE_FILE="/run/fidont-usb-mode"
PROFILE_FILE="/run/fidont-usb-profile"
TARGET_UDC_FILE="/run/fidont-target-udc"
NEED_LOOPBACK_FILE="/run/fidont-need-loopback"
NEED_EXPORT_FILE="/run/fidont-need-export"
FFS_DIR="${FIDONT_CCID_FFS_DIR:-/dev/ffs-ccid}"

USB_VID="${FIDONT_USB_VID:-0x18d1}"
USB_PID="${FIDONT_USB_PID:-0x0239}"
USB_BCD_DEVICE="${FIDONT_USB_BCD_DEVICE:-0x0100}"
HOST_SHORT="$(hostname -s 2>/dev/null || echo 'utm')"
USB_SERIAL="${FIDONT_USB_SERIAL:-FIDONT-${HOST_SHORT^^}-0001}"
USB_MANUFACTURER="${FIDONT_USB_MANUFACTURER:-FIDOnt OpenSK}"
USB_PRODUCT="${FIDONT_USB_PRODUCT:-Wasefire FIDOnt (${HOST_SHORT})}"

get_active_profile() {
  if [[ -f "$PROFILE_FILE" ]]; then
    cat "$PROFILE_FILE"
  else
    echo "${FIDONT_USB_PROFILE:-composite}"
  fi
}

profile_has_hid() {
  local p="$1"
  [[ "$p" == "composite" || "$p" == "hid" ]]
}

profile_has_ccid() {
  local p="$1"
  [[ "$p" == "composite" || "$p" == "ccid" ]]
}

if [[ -n "${FIDONT_VH_BIN:-}" ]]; then
  VH_BIN="$FIDONT_VH_BIN"
elif [[ -x /usr/local/sbin/vhusbd ]]; then
  VH_BIN="/usr/local/sbin/vhusbd"
elif [[ "$(uname -m)" == "x86_64" && -x /usr/local/sbin/vhusbdx86_64 ]]; then
  VH_BIN="/usr/local/sbin/vhusbdx86_64"
else
  VH_BIN="/usr/local/sbin/vhusbdarm64"
fi
VH_CFG="${FIDONT_VH_CFG:-/usr/local/etc/virtualhere/config.ini}"
if [[ ! -f "$VH_CFG" && -f /usr/local/etc/virtualhere/fidont-config.ini ]]; then
  VH_CFG="/usr/local/etc/virtualhere/fidont-config.ini"
fi

# Standard 34-byte FIDO2 / CTAPHID report descriptor (Usage Page 0xF1D0, 64-byte IN/OUT)
write_report_desc() {
  printf '\x06\xd0\xf1\x09\x01\xa1\x01\x09\x20\x15\x00\x26\xff\x00\x75\x08\x95\x40\x81\x02\x09\x21\x15\x00\x26\xff\x00\x75\x08\x95\x40\x91\x02\xc0' > "$1"
}

require_root() {
  if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "Error: $0 must be run as root (try sudo $0 $*)" >&2
    exit 1
  fi
}

ensure_configfs() {
  local profile="$1"
  modprobe libcomposite 2>/dev/null || true
  if profile_has_hid "$profile"; then
    modprobe usb_f_hid 2>/dev/null || true
  fi
  if profile_has_ccid "$profile"; then
    modprobe usb_f_fs 2>/dev/null || true
  fi
  if ! grep -qs " /sys/kernel/config configfs " /proc/mounts; then
    mount -t configfs none /sys/kernel/config 2>/dev/null || true
  fi
}

find_hardware_udc() {
  for udc_path in /sys/class/udc/*; do
    [[ -e "$udc_path" ]] || continue
    local name
    name="$(basename "$udc_path")"
    if [[ "$name" != dummy_udc* && "$name" != usbip-vudc* ]]; then
      echo "$name"
      return 0
    fi
  done
  return 1
}

find_virtual_udc() {
  for udc_path in /sys/class/udc/dummy_udc* /sys/class/udc/usbip-vudc*; do
    [[ -e "$udc_path" ]] || continue
    basename "$udc_path"
    return 0
  done
}

find_usbip_vudc() {
  for udc_path in /sys/class/udc/usbip-vudc*; do
    [[ -e "$udc_path" ]] || continue
    basename "$udc_path"
    return 0
  done
  return 1
}

LOOPBACK_RECORD=/run/fidont-usbip-loopback
USBIP_PID=/run/fidont-usbipd.pid

# Match the complete endpoint, including the virtual controller name.
loopback_port() {
  usbip port | awk -v endpoint="usbip://127.0.0.1:3240/$1" '
    /^Port [0-9]+:/ { port=$2; sub(/:$/, "", port) }
    $NF == endpoint && port != "" { print port }
  '
}

owned_loopback() {
  local port controller
  [[ -f "$LOOPBACK_RECORD" ]] || return 1
  read -r port controller < "$LOOPBACK_RECORD" || return 1
  [[ "$port" =~ ^[0-9]+$ && "$controller" == usbip-vudc* ]] || return 1
  [[ "$controller" == "$1" ]] || return 1
  local current
  current="$(loopback_port "$controller")" || return 1
  [[ "$current" == "$port" ]] || return 1
  echo "$port"
}

detach_vhci_loopback() {
  local port controller
  [[ -f "$LOOPBACK_RECORD" && -f "$TARGET_UDC_FILE" ]] || return 0
  controller="$(cat "$TARGET_UDC_FILE")"
  if port="$(owned_loopback "$controller")"; then
    usbip detach -p "$port" || return 1
    rm -f "$LOOPBACK_RECORD"
  fi
}

attach_loopback() {
  local port
  usbip attach -r 127.0.0.1 -d "$1" || return 1
  port="$(loopback_port "$1")" || return 1
  [[ "$port" =~ ^[0-9]+$ ]] || return 1
  printf '%s %s\n' "$port" "$1" > "$LOOPBACK_RECORD"
}

stop_owned_usbipd() {
  local pid
  [[ -s "$USBIP_PID" ]] || return 0
  pid="$(cat "$USBIP_PID")"
  if [[ "$pid" =~ ^[1-9][0-9]+$ && -r "/proc/$pid/cmdline" ]] &&
     [[ "$(readlink "/proc/$pid/exe")" == "$(readlink -f "$(command -v usbipd)")" ]] &&
     tr '\0' '\n' < "/proc/$pid/cmdline" | grep -Fx -- "--pid=$USBIP_PID" >/dev/null; then
    kill "$pid"
  fi
  rm -f "$USBIP_PID"
}

unbind_udc() {
  local bound
  [[ -e "$GADGET_DIR/UDC" ]] || return 0
  bound="$(cat "$GADGET_DIR/UDC")" || return 1
  if [[ -n "$bound" ]]; then
    detach_vhci_loopback || return 1
    echo "" > "$GADGET_DIR/UDC"
  fi
}

recover_mode() {
  local bound
  if [[ ! -e "$GADGET_DIR" ]]; then
    [[ -x "${GADGET_DIR%/*}" ]] || return 1
    echo stopped
    return
  fi
  bound="$(cat "$GADGET_DIR/UDC")" || return 1
  case "$bound" in
    "") echo stopped ;;
    dummy_udc*) echo virtualhere ;;
    usbip-vudc*)
      if owned_loopback "$bound" >/dev/null; then
        echo virtualhere
      elif [[ "$(cat "$TARGET_UDC_FILE")" == "$bound" &&
              "$(cat "$NEED_EXPORT_FILE")" == true &&
              "$(cat "$NEED_LOOPBACK_FILE")" == false ]] && usbipd_is_running; then
        echo usbip
      else
        echo "Cannot establish active USB/IP mode" >&2
        return 1
      fi ;;
    *) [[ "$bound" == "$(find_hardware_udc)" ]] || return 1
       echo gadget ;;
  esac
}

ensure_vh_config() {
  if [[ ! -f "$VH_CFG" ]]; then
    mkdir -p "$(dirname "$VH_CFG")"
    cat > "$VH_CFG" <<EOF
ServerName=FIDOnt (${HOST_SHORT})
AllowedDevices=18d1
UseAVAHI=1
EOF
  fi
}

vh_is_running() {
  pgrep -f "vhusbd" >/dev/null 2>&1
}

usbipd_is_running() {
  pgrep -x usbipd >/dev/null 2>&1
}

vh_start() {
  if vh_is_running; then
    echo "VirtualHere server already running."
    return 0
  fi
  ensure_vh_config
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q '^virtualhere\.service'; then
    systemctl start virtualhere.service
  elif command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q '^virtualhere-fidont\.service'; then
    systemctl start virtualhere-fidont.service
  elif command -v rc-service >/dev/null 2>&1 && [[ -x /etc/init.d/virtualhere ]]; then
    rc-service virtualhere start
  elif [[ -x "$VH_BIN" ]]; then
    "$VH_BIN" -b -c "$VH_CFG"
  else
    echo "Error: VirtualHere binary not found at $VH_BIN" >&2
    return 1
  fi
  sleep 0.6
  echo "VirtualHere server started on TCP :7575."
}

vh_stop() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop virtualhere.service 2>/dev/null || true
    systemctl stop virtualhere-fidont.service 2>/dev/null || true
  fi
  if command -v rc-service >/dev/null 2>&1 && [[ -x /etc/init.d/virtualhere ]]; then
    rc-service virtualhere stop 2>/dev/null || true
  fi
  # Only stop a standalone server using the configured binary and config.
  local pid
  for pid in $(pgrep -x "$(basename "$VH_BIN")" || true); do
    if [[ "$(readlink "/proc/$pid/exe")" == "$(readlink -f "$VH_BIN")" ]] &&
       tr '\0' '\n' < "/proc/$pid/cmdline" | grep -Fx -- "$VH_CFG" >/dev/null; then
      kill "$pid"
    fi
  done
  sleep 0.3
  echo "VirtualHere server stopped."
}

vh_restart() {
  vh_stop
  vh_start
  local cur_mode="" cur_udc="" profile=""
  [[ -f "$STATE_FILE" ]] && cur_mode="$(cat "$STATE_FILE")"
  [[ -f "$GADGET_DIR/UDC" ]] && cur_udc="$(cat "$GADGET_DIR/UDC")"
  profile="$(get_active_profile)"
  if [[ "$cur_mode" == "virtualhere" && "$cur_udc" == usbip-vudc* ]]; then
    detach_vhci_loopback
    usbip_start >/dev/null
    sleep 0.3
    attach_loopback "$cur_udc"
  elif [[ "$cur_mode" == "virtualhere" && "$cur_udc" == dummy_udc* ]]; then
    echo "" > "$GADGET_DIR/UDC" 2>/dev/null || true
    sleep 0.3
    echo "$cur_udc" > "$GADGET_DIR/UDC"
    profile_has_hid "$profile" && wait_for_hidg0 || true
  fi
  echo "VirtualHere server restarted."
}

usbip_start() {
  if ! command -v usbipd >/dev/null 2>&1; then
    echo "Error: 'usbipd' not found." >&2
    return 1
  fi
  modprobe usbip-core 2>/dev/null || true
  modprobe usbip-vudc 2>/dev/null || true
  if ! usbipd_is_running; then
    usbipd -D --device --pid="$USBIP_PID"
    sleep 0.3
  fi
  echo "usbipd (--device) listening on TCP :3240."
}

usbip_stop() {
  detach_vhci_loopback
  stop_owned_usbipd
  sleep 0.2
  echo "usbipd stopped."
}

usbip_restart() {
  local cur_mode="" cur_udc=""
  [[ -f "$STATE_FILE" ]] && cur_mode="$(cat "$STATE_FILE")"
  [[ -f "$GADGET_DIR/UDC" ]] && cur_udc="$(cat "$GADGET_DIR/UDC")"
  usbip_stop
  usbip_start
  if [[ "$cur_mode" == "virtualhere" && "$cur_udc" == usbip-vudc* ]]; then
    modprobe vhci-hcd 2>/dev/null || true
    sleep 0.3
    attach_loopback "$cur_udc"
  fi
  echo "usbipd restarted."
}

teardown_gadget() {
  detach_vhci_loopback
  stop_owned_usbipd

  if [[ -f "$GADGET_DIR/UDC" ]]; then
    echo "" > "$GADGET_DIR/UDC" 2>/dev/null || true
  fi

  if grep -qs " ${FFS_DIR} functionfs " /proc/mounts; then
    umount "$FFS_DIR" 2>/dev/null || umount -l "$FFS_DIR" 2>/dev/null || true
  fi

  if [[ ! -d "$GADGET_DIR" ]]; then
    return 0
  fi
  rm -f "$GADGET_DIR/configs/c.1/hid.usb0" 2>/dev/null || true
  rm -f "$GADGET_DIR/configs/c.1/ffs.ccid0" 2>/dev/null || true
  rmdir "$GADGET_DIR/configs/c.1/strings/0x409" 2>/dev/null || true
  rmdir "$GADGET_DIR/configs/c.1" 2>/dev/null || true
  rmdir "$GADGET_DIR/functions/hid.usb0" 2>/dev/null || true
  rmdir "$GADGET_DIR/functions/ffs.ccid0" 2>/dev/null || true
  rmdir "$GADGET_DIR/strings/0x409" 2>/dev/null || true
  rmdir "$GADGET_DIR" 2>/dev/null || true
}

create_gadget() {
  local profile="$1"
  mkdir -p "$GADGET_DIR"
  echo "$USB_VID" > "$GADGET_DIR/idVendor"
  echo "$USB_PID" > "$GADGET_DIR/idProduct"
  echo "$USB_BCD_DEVICE" > "$GADGET_DIR/bcdDevice"
  echo "0x0200" > "$GADGET_DIR/bcdUSB"
  # Interface-defined classes (0x00/0x00/0x00) for standard composite HID + CCID compatibility
  echo "0x00" > "$GADGET_DIR/bDeviceClass"
  echo "0x00" > "$GADGET_DIR/bDeviceSubClass"
  echo "0x00" > "$GADGET_DIR/bDeviceProtocol"

  mkdir -p "$GADGET_DIR/strings/0x409"
  echo "$USB_SERIAL" > "$GADGET_DIR/strings/0x409/serialnumber"
  echo "$USB_MANUFACTURER" > "$GADGET_DIR/strings/0x409/manufacturer"
  echo "$USB_PRODUCT" > "$GADGET_DIR/strings/0x409/product"

  mkdir -p "$GADGET_DIR/configs/c.1/strings/0x409"
  case "$profile" in
    composite) echo "FIDO2 CTAPHID + CCID" > "$GADGET_DIR/configs/c.1/strings/0x409/configuration" ;;
    ccid)      echo "FIDO2 CCID Smart Card" > "$GADGET_DIR/configs/c.1/strings/0x409/configuration" ;;
    hid)       echo "FIDO2 CTAPHID" > "$GADGET_DIR/configs/c.1/strings/0x409/configuration" ;;
  esac
  echo 120 > "$GADGET_DIR/configs/c.1/MaxPower"

  if profile_has_hid "$profile"; then
    mkdir -p "$GADGET_DIR/functions/hid.usb0"
    echo 0 > "$GADGET_DIR/functions/hid.usb0/protocol"
    echo 0 > "$GADGET_DIR/functions/hid.usb0/subclass"
    echo 64 > "$GADGET_DIR/functions/hid.usb0/report_length"
    write_report_desc "$GADGET_DIR/functions/hid.usb0/report_desc"
    ln -sf "$GADGET_DIR/functions/hid.usb0" "$GADGET_DIR/configs/c.1/hid.usb0"
  fi

  if profile_has_ccid "$profile"; then
    mkdir -p "$GADGET_DIR/functions/ffs.ccid0"
    ln -sf "$GADGET_DIR/functions/ffs.ccid0" "$GADGET_DIR/configs/c.1/ffs.ccid0"
    mkdir -p "$FFS_DIR"
    if ! grep -qs " ${FFS_DIR} functionfs " /proc/mounts; then
      mount -t functionfs ccid0 "$FFS_DIR"
    fi
    chmod 0777 "$FFS_DIR" || true
    [[ -e "${FFS_DIR}/ep0" ]] && chmod 0666 "${FFS_DIR}/ep0" || true
  fi
}

wait_for_hidg0() {
  for _ in $(seq 1 25); do
    if [[ -c /dev/hidg0 ]]; then
      chmod 0666 /dev/hidg0 || true
      return 0
    fi
    sleep 0.1
  done
}

bind_udc_now() {
  local profile udc need_loopback="false" need_export="false" cur_bound=""
  profile="$(get_active_profile)"
  if [[ ! -f "$TARGET_UDC_FILE" ]]; then
    echo "Error: No target UDC recorded in $TARGET_UDC_FILE." >&2
    return 1
  fi
  udc="$(cat "$TARGET_UDC_FILE")"
  [[ -f "$NEED_LOOPBACK_FILE" ]] && need_loopback="$(cat "$NEED_LOOPBACK_FILE")"
  [[ -f "$NEED_EXPORT_FILE" ]] && need_export="$(cat "$NEED_EXPORT_FILE")"
  [[ -f "$GADGET_DIR/UDC" ]] && cur_bound="$(cat "$GADGET_DIR/UDC" | tr -d '[:space:]')"

  if profile_has_ccid "$profile"; then
    for ep in "${FFS_DIR}/ep1" "${FFS_DIR}/ep2" "${FFS_DIR}/ep3"; do
      [[ -e "$ep" ]] && chmod 0666 "$ep" 2>/dev/null || true
    done
  fi

  if [[ "$cur_bound" != "$udc" ]]; then
    echo "$udc" > "$GADGET_DIR/UDC"
  fi

  if [[ "$need_loopback" == "true" ]]; then
    if ! command -v usbipd >/dev/null 2>&1 || ! command -v usbip >/dev/null 2>&1; then
      echo "Error: 'usbip' tools are required for usbip-vudc loopback." >&2
      return 1
    fi
    usbipd_is_running || usbipd -D --device --pid="$USBIP_PID"
    sleep 0.4
    detach_vhci_loopback
    attach_loopback "$udc"
  elif [[ "$need_export" == "true" ]]; then
    if ! command -v usbipd >/dev/null 2>&1; then
      echo "Error: 'usbipd' is required for direct USB/IP mode." >&2
      return 1
    fi
    usbipd_is_running || usbipd -D --device --pid="$USBIP_PID"
  fi

  if profile_has_hid "$profile"; then
    wait_for_hidg0
  fi

  local mode="virtualhere"
  [[ -f "$STATE_FILE" ]] && mode="$(cat "$STATE_FILE")"
  echo "FIDOn't USB bound: mode=${mode} profile=${profile} udc=${udc} vid:pid=${USB_VID}:${USB_PID}"
}

start_mode() {
  local mode="$1"
  local profile
  profile="$(get_active_profile)"
  case "$profile" in
    composite|ccid|hid) ;;
    *)
      echo "Invalid FIDONT_USB_PROFILE '${profile}' (expected 'composite', 'ccid', or 'hid')" >&2
      exit 2
      ;;
  esac
  echo "$profile" > "$PROFILE_FILE"

  if [[ "$mode" == "gadget" ]]; then
    if [[ -f /proc/device-tree/model ]] && tr -d '\0' < /proc/device-tree/model 2>/dev/null | grep -qiE "Pi [123] Model B"; then
      echo "Error: Hardware USB gadget mode is not supported on $(tr -d '\0' < /proc/device-tree/model) (use 'virtualhere' or 'usbip' mode)." >&2
      exit 1
    fi
    modprobe dwc2 2>/dev/null || true
    if [[ -z "$(find_hardware_udc || true)" ]]; then
      echo "Error: No hardware USB Device Controller (UDC) present on this machine/VM (use 'virtualhere' or 'usbip' mode)." >&2
      exit 1
    fi
  fi

  ensure_configfs "$profile"
  teardown_gadget

  local udc=""
  local need_usbip_loopback="false"
  local need_usbip_export="false"

  case "$mode" in
    gadget)
      udc="$(find_hardware_udc)"
      ;;
    virtualhere)
      if [[ -x "$VH_BIN" ]] || command -v vhusbd >/dev/null 2>&1 || command -v vhusbdarm64 >/dev/null 2>&1 || command -v vhusbdx86_64 >/dev/null 2>&1; then
        vh_start >/dev/null 2>&1 || true
      fi
      if modprobe dummy_hcd 2>/dev/null && [[ -n "$(find_virtual_udc || true)" ]]; then
        udc="$(find_virtual_udc)"
      elif modprobe usbip-vudc 2>/dev/null; then
        modprobe vhci-hcd 2>/dev/null || true
        udc="$(find_usbip_vudc || true)"
        need_usbip_loopback="true"
      else
        echo "Error: Neither 'dummy_hcd' nor 'usbip-vudc' kernel module is available on $(uname -r)." >&2
        exit 1
      fi
      ;;
    usbip)
      if ! modprobe usbip-vudc 2>/dev/null; then
        echo "Error: 'usbip-vudc' kernel module is not available on $(uname -r)." >&2
        exit 1
      fi
      udc="$(find_usbip_vudc || true)"
      need_usbip_export="true"
      ;;
    *)
      echo "Unknown mode: $mode (expected 'virtualhere', 'usbip', or 'gadget')" >&2
      exit 2
      ;;
  esac

  if [[ -z "$udc" ]]; then
    echo "Error: No UDC found in /sys/class/udc for mode '${mode}'." >&2
    exit 1
  fi

  create_gadget "$profile"
  echo "$mode" > "$STATE_FILE"
  echo "$udc" > "$TARGET_UDC_FILE"
  echo "$need_usbip_loopback" > "$NEED_LOOPBACK_FILE"
  echo "$need_usbip_export" > "$NEED_EXPORT_FILE"

  if profile_has_ccid "$profile" && [[ ! -e "${FFS_DIR}/ep1" ]]; then
    echo "FIDOn't USB staged: mode=${mode} profile=${profile} udc=${udc} ffs=${FFS_DIR} (awaiting fidont-pi ep0 descriptors to bind UDC)"
  else
    bind_udc_now
  fi
}

set_profile() {
  local new_profile="${1:-}"
  case "$new_profile" in
    composite|ccid|hid) ;;
    *)
      echo "Usage: $0 set-profile {composite|ccid|hid}" >&2
      exit 2
      ;;
  esac
  echo "$new_profile" > "$PROFILE_FILE"
  local cur_mode="virtualhere"
  if [[ -f "$STATE_FILE" ]]; then
    cur_mode="$(cat "$STATE_FILE")"
  fi
  if [[ "$cur_mode" == "stopped" || -z "$cur_mode" ]]; then
    echo "Profile set to '${new_profile}' (gadget currently stopped)."
    return 0
  fi
  start_mode "$cur_mode"
}

power_cycle() {
  if [[ ! -f "$GADGET_DIR/UDC" ]]; then
    echo "Error: Gadget is not currently active." >&2
    exit 1
  fi
  local udc mode="virtualhere" profile
  udc="$(cat "$GADGET_DIR/UDC" | tr -d '[:space:]')"
  [[ -z "$udc" && -f "$TARGET_UDC_FILE" ]] && udc="$(cat "$TARGET_UDC_FILE")"
  [[ -f "$STATE_FILE" ]] && mode="$(cat "$STATE_FILE")"
  profile="$(get_active_profile)"
  if [[ -z "$udc" ]]; then
    echo "Error: Gadget UDC is empty." >&2
    exit 1
  fi
  if [[ "$udc" == usbip-vudc* ]]; then
    detach_vhci_loopback
  fi
  echo "" > "$GADGET_DIR/UDC" 2>/dev/null || true
  sleep 1.2
  if profile_has_ccid "$profile" && [[ ! -e "${FFS_DIR}/ep1" ]]; then
    echo "Gadget unbound on UDC=${udc}; awaiting fidont-pi CCID ep0 descriptors to rebind."
    return 0
  fi
  echo "$udc" > "$GADGET_DIR/UDC"
  if [[ "$udc" == usbip-vudc* ]]; then
    usbipd_is_running || usbipd -D --device --pid="$USBIP_PID"
    if [[ "$mode" == "virtualhere" ]]; then
      sleep 0.3
      attach_loopback "$udc"
    fi
  fi
  profile_has_hid "$profile" && wait_for_hidg0 || true
  echo "Power-cycled USB gadget on UDC=${udc} (mode=${mode}, profile=${profile})"
}

print_status() {
  local mode="stopped" udc="none" profile
  [[ -f "$STATE_FILE" ]] && mode="$(cat "$STATE_FILE")"
  [[ -f "$GADGET_DIR/UDC" ]] && udc="$(cat "$GADGET_DIR/UDC" | tr -d '[:space:]')"
  profile="$(get_active_profile)"
  local ccid_state="not mounted"
  if grep -qs " ${FFS_DIR} functionfs " /proc/mounts; then
    if [[ -e "${FFS_DIR}/ep1" ]]; then
      ccid_state="ready (${FFS_DIR}/ep1..ep3)"
    else
      ccid_state="mounted (${FFS_DIR}/ep0 awaiting descriptors)"
    fi
  fi
  echo "mode:        ${mode}"
  echo "profile:     ${profile}"
  echo "udc:         ${udc:-none}"
  echo "hidg0:       $(ls -l /dev/hidg0 2>/dev/null || echo 'not present')"
  echo "ccid_ffs:    ${ccid_state}"
  echo "virtualhere: $(vh_is_running && echo 'running (:7575)' || echo 'stopped')"
  echo "usbipd:      $(usbipd_is_running && echo 'running (:3240)' || echo 'stopped')"
  echo "avail_udc:   $(ls /sys/class/udc 2>/dev/null | tr '\n' ' ')"
}

CMD="${1:-status}"
case "$CMD" in
  gadget|virtualhere|usbip)
    require_root "$@"
    start_mode "$CMD"
    ;;
  unbind-udc)
    require_root "$@"
    unbind_udc
    ;;
  bind-udc)
    require_root "$@"
    bind_udc_now
    ;;
  recover-mode)
    require_root "$@"
    ensure_configfs "$(get_active_profile)"
    grep -qs " /sys/kernel/config configfs " /proc/mounts || exit 1
    recover_mode
    ;;
  verify-mode)
    expected="${2:-}"
    current="$(cat "$STATE_FILE")"
    if [[ "$expected" == stop ]]; then
      [[ "$current" == stopped && ! -e "$GADGET_DIR/UDC" ]] || exit 1
      exit 0
    fi
    [[ "$current" == "$expected" ]] || exit 1
    bound="$(cat "$GADGET_DIR/UDC")"
    [[ -n "$bound" && "$bound" == "$(cat "$TARGET_UDC_FILE")" ]] || exit 1
    case "$expected" in
      gadget) [[ "$bound" == "$(find_hardware_udc)" ]] || exit 1 ;;
      usbip)
        [[ "$(cat "$NEED_EXPORT_FILE")" == true ]] && usbipd_is_running || exit 1
        ;;
      virtualhere)
        vh_is_running || exit 1
        if [[ "$(cat "$NEED_LOOPBACK_FILE")" == true ]]; then
          usbipd_is_running && owned_loopback "$bound" >/dev/null || exit 1
        fi
        ;;
      *) exit 1 ;;
    esac
    bash "$0" verify-profile "$(get_active_profile)"
    ;;
  verify-profile)
    expected="${2:-}"
    [[ "$expected" =~ ^(hid|ccid|composite)$ && "$(get_active_profile)" == "$expected" ]] || exit 1
    [[ -s "$STATE_FILE" && "$(cat "$STATE_FILE")" != stopped ]] || exit 1
    [[ -s "$GADGET_DIR/UDC" && -n "$(cat "$GADGET_DIR/UDC")" ]] || exit 1
    config="$GADGET_DIR/configs/c.1"
    if profile_has_hid "$expected"; then
      [[ -L "$config/hid.usb0" && -c /dev/hidg0 ]] || exit 1
    else
      [[ ! -L "$config/hid.usb0" ]] || exit 1
    fi
    if profile_has_ccid "$expected"; then
      [[ -L "$config/ffs.ccid0" && -e "$FFS_DIR/ep1" && -e "$FFS_DIR/ep2" && -e "$FFS_DIR/ep3" ]] || exit 1
    else
      [[ ! -L "$config/ffs.ccid0" ]] || exit 1
    fi
    ;;
  set-profile)
    require_root "$@"
    set_profile "${2:-}"
    ;;
  power-cycle)
    require_root "$@"
    power_cycle
    ;;
  stop)
    require_root "$@"
    teardown_gadget
    echo "stopped" > "$STATE_FILE"
    echo "FIDOn't USB gadget stopped."
    ;;
  vh-start)
    require_root "$@"
    vh_start
    ;;
  vh-stop)
    require_root "$@"
    vh_stop
    ;;
  vh-restart)
    require_root "$@"
    vh_restart
    ;;
  usbip-start)
    require_root "$@"
    usbip_start
    ;;
  usbip-stop)
    require_root "$@"
    usbip_stop
    ;;
  usbip-restart)
    require_root "$@"
    usbip_restart
    ;;
  status)
    print_status
    ;;
  *)
    echo "Usage: $0 {virtualhere|usbip|gadget|bind-udc|set-profile|power-cycle|stop|status|vh-start|vh-stop|vh-restart|usbip-start|usbip-stop|usbip-restart}" >&2
    exit 2
    ;;
esac
