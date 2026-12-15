# FIDOn't Standalone Authenticator for Raspberry Pi 5

Runs the **FIDOn't** (OpenSK CTAP 2.3) authenticator as a standalone native Linux application on a Raspberry Pi 5, supporting **all 16 algorithms** (P-256, Ed25519, Ed448, ES384, ES512, ES256K, experimental Brainpool ESB384/ESB512, RS256, ML-DSA-44/65/87, FN-DSA-512/1024, PQ/T composites `ML-DSA-65-ES384` `-56` & `ML-DSA-87-ES384` `-57`), MTC, `previewSign7` & `previewSign` (`ARKG-P256`/`ARKG-P384`/`ARKG-P521` and split ECDSA `-300`/`-301`/`-302`), persistent flash storage, `tools/configure.py` provisioning (`0x40`), and **both USB transports**:

1. **VirtualHere / Network Mode (`dummy_hcd` + `configfs`)**: Exposes `/dev/hidg0` on a virtual Linux USB bus (`dummy_udc.0`) so **VirtualHere USB Server** (`vhusbdarm64`) shares it over Ethernet/Wi-Fi to macOS, Windows, or Linux hosts.
2. **Direct USB-C Gadget Mode (`dwc2` + `configfs`)**: Exposes `/dev/hidg0` directly over the Pi 5's USB-C port so any host sees a standard hardware FIDO2 security key with zero host software.

---

## Quick Install on Raspberry Pi 5

Copy `fidont-pi-bundle.tar.gz` to your Pi 5, extract, and run `install-pi5.sh`:

```bash
tar -xzf fidont-pi-bundle.tar.gz
cd fidont-pi-bundle

# Network mode (VirtualHere) with Web UI + GPIO 17 button:
sudo ./install-pi5.sh --mode virtualhere --up-mode interactive --gpio-pin 17 --with-virtualhere

# Or Direct USB-C Gadget mode:
sudo ./install-pi5.sh --mode gadget --up-mode interactive --gpio-pin 17
```

---

## Wiring a Physical Touch Button (and Optional LED) on Pi 5

`fidont-pi` uses the Linux GPIO v2 character-device ABI and **auto-detects the Pi 5 RP1 controller (`pinctrl-rp1`)** across all kernels (`/dev/gpiochip4` or `/dev/gpiochip0`).

- **Touch Button (default `--gpio-pin 17`)**:
  - Wire a standard momentary pushbutton between **Pin 11 (GPIO 17)** and **Pin 9 (GND)**.
  - Internal pull-up + 20 ms kernel debounce + 250 ms cooldown are enabled automatically (no external resistor needed).
- **Optional Status / Wink LED (`--led-pin 27`)**:
  - Wire an LED + 330 Ω resistor between **Pin 13 (GPIO 27)** and **Pin 14 (GND)**.
  - Blinks when waiting for User Presence or on `CTAPHID_WINK`.

---

## Web UI & HTTP Control API

Open `http://<pi5-ip>:8080/` in any browser on your LAN to:
- See live HID connection & touch prompt status
- Click **Touch (Approve UP)** or **Deny** (works alongside the physical GPIO button!)
- Live-toggle between **Interactive** (button/web) and **Auto** (unattended conformance testing)
- Trigger a **USB Power-Cycle** (unbinds/rebinds the UDC cleanly)

Touch and Deny apply only to the current prompt. Wait for `waiting_for_up` in
`/api/status` before sending a decision. Idle touches are discarded. A queued
CCID operation reports processing while HID owns the prompt. Cancelling that
operation or resetting the card leaves the HID prompt active. After approval,
an operation may already be completing. Poll until the actual result arrives.

Scriptable REST endpoints:
- `GET /api/status`
- `GET /api/metadata` returns MDS3 JSON from the same committed snapshot as the
  dashboard. Add `?download=1` to download it. Pending configuration changes
  stay private until applied. If OpenSK cannot produce GetInfo, metadata
  returns HTTP 503 until the next successful snapshot. Encrypted GetInfo
  fields can differ between CTAP calls because OpenSK generates fresh IVs.
- `POST /api/touch`
- `POST /api/deny`
- `POST /api/mode?up=auto` or `POST /api/mode?up=interactive`
- `POST /api/power-cycle`

---

## Switching USB Modes Anytime

```bash
# Switch to VirtualHere over LAN (dummy_hcd):
sudo sed -i 's/^FIDONT_USB_MODE=.*/FIDONT_USB_MODE=virtualhere/' /etc/default/fidont-pi
sudo systemctl restart fidont-usb-gadget fidont-pi

# Switch to Direct USB-C Gadget (dwc2):
sudo sed -i 's/^FIDONT_USB_MODE=.*/FIDONT_USB_MODE=gadget/' /etc/default/fidont-pi
sudo systemctl restart fidont-usb-gadget fidont-pi

# Check status:
/usr/local/bin/fidont-usb-gadget.sh status
```

---

## Provisioning Certificates & AAGUID (`configure.py`)

Once attached to your host (either via VirtualHere or USB-C cable), run OpenSK's `tools/configure.py` exactly as you do with the nRF52840 board—the `0x40` vendor command is built into `fidont-pi` and persisted to `/var/lib/fidont/store.bin`.

## FN-DSA binary64 signing

The default build uses software division and square root with native binary64
addition and multiplication on ARM64 and AMD64. It verifies each FN-DSA
signature before returning it. The dashboard and `/api/status` report
`fndsa_float_profile` and `fndsa_self_check`. These are implementation details
and do not change COSE identifiers, GetInfo, or MDS metadata.

Run the two FN-DSA integration tests from this directory with any profile.

```sh
cargo test --locked --tests fndsa
cargo test --locked --tests --no-default-features --features fndsa-self-check fndsa
cargo test --locked --tests --features fndsa-float-emulated fndsa
```

The second command uses the native backend on ARM64 and AMD64. The third
selects full binary64 emulation, which takes precedence over hardened mode.
All modes use fresh OS randomness for signing. These profiles are experimental
and make no claim of FIPS 206 validation or constant-time execution.

The host-only PC/SC reader tool is opt-in. Build it on a host with PC/SC
development libraries using `cargo build --locked --features pcsc-client --bin fidont-ccid-client`.
The Pi authenticator and simulated CCID tests do not require these libraries.

### Provisioning, store migration and recovery

The dashboard reports self-attestation for an empty batch, and unknown for
a batch whose issuer cannot be established. Neither mode publishes a default
packed root. GetInfo remains available. Generated profiles are bound to the
stored certificate. For an externally provisioned Pi store, stop the runner
and use the offline utility with `--store store.bin --root-pem issuer.pem
--out updated.bin`. This optional operation requires OpenSSL and verifies the
leaf against the supplied single PEM issuer before binding it to the image.
Keep the original file until the updated image is tested.

Pi stores use persistent keys 37 (profile) and 38 (FIDONT01 geometry and
SHA-256 of logical records). This detects accidental damage to active records.
It does not authenticate the file. Legacy 16, 32 and 64 page images migrate
on first write or with `fidont-provision-store --store old.bin --migrate-store
--out updated.bin`. Use a separate output file. Six-page Nordic stores keep
their original format. Avoid using older writers on migrated images.

HTTP 202 responses for algorithm and attestation updates include a kind and
revision. Poll `GET /api/revision?kind=algorithms&revision=1` with the returned
values. Each kind retains 64 outcomes in memory. Queued edits may be merged
into a successor revision. Terminal states are committed, failed or superseded.
Restart clears the history.

Touchly2 deployment stops the service and saves a protected recovery directory
under `/var/backups/fidont-deploy`. It includes secrets. Restrict access to root.
After an interrupted upgrade, keep the service stopped and run
`sudo python3 -I scripts/deploy_state.py recover BACKUP_DIRECTORY` from the
matching runner tree. Verify the restored version and start the service.
If state has changed since migration, preserve both copies and reconcile
manually. Automated recovery will refuse to overwrite later changes.

Deployment journal format 3 stages all three executables and verifies the
candidate store across two offline startups before migration. Recovery refuses
unrecognized executables. Use the matching recovery script for older journals.
Invalid stored algorithm lists require restoring a known good store.

The Pi and VM dynamic metadata describe software key and matcher protection.
Protocol versions follow GetInfo. The optional overall cryptographic strength
is omitted because the experimental profiles have no established common value.

USB profile switching requires an active gadget and the matching gadget script.
It verifies the bound USB interfaces before saving settings. Failure triggers
an attempt to restore the previous runtime profile.

For a provisioned VM store, check the distributed statements from pi-runner with
`fidont-provision-store --metadata STORE --root-pem ../crypto_data_enterprise/enterprise_root_ca_rsa4096.pem | python3 -B scripts/vm_metadata.py`.
The helper initializes a copy in memory. Add `--write` to the Python command
to refresh stable fields from a representative VM. The helper checks the packed leaf against the supplied issuer. The checker
compares both root fingerprints and the separate MTC anchor files. Runtime
metadata retains the current credential capacity. Distributed statements omit
that count and per-request encrypted fields.

A first deployment stages a missing store or SCP identity in the protected
backup directory before startup. Recovery removes a newly created live file
only if its bytes still match the staged version. Keep that backup private.
USB mode changes verify the bound controller and requested services before
saving settings. Stopping USB preserves the startup mode.
