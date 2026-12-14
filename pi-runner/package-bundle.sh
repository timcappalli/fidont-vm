#!/usr/bin/env bash
# Package self-contained FIDOn't Raspberry Pi 5 / Pi 3B+ bundle (fidont-pi-bundle.tar.gz)
# and lightweight cross-platform attestation & management tools archive (fidont-tools.tar.gz).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OPENSK_ROOT="${OPENSK_ROOT:-/Users/jbradley/AntiGravity project/OpenSK}"
PREBUILT_DIR="${PREBUILT_DIR:-}"
POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prebuilt-dir) PREBUILT_DIR="$2"; shift 2 ;;
    *) POSITIONAL+=("$1"); shift ;;
  esac
done
OUT_FILE="${POSITIONAL[0]:-/Users/jbradley/AntiGravity project/fidont-pi-bundle.tar.gz}"
TOOLS_OUT_FILE="${POSITIONAL[1]:-$(dirname "$OUT_FILE")/fidont-tools.tar.gz}"

PYTHON_BIN="${OPENSK_ROOT}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="python3"
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

populate_tools_and_certs() {
  local dest="$1"
  mkdir -p "${dest}/tools" "${dest}/bin"

  if [[ -d "${OPENSK_ROOT}/tools" ]]; then
    for tf in configure.py authenticator_config.py gen_key_materials.sh; do
      if [[ -f "${OPENSK_ROOT}/tools/${tf}" ]]; then
        cp "${OPENSK_ROOT}/tools/${tf}" "${dest}/tools/"
      fi
    done
    chmod +x "${dest}/tools/gen_key_materials.sh" 2>/dev/null || true
    if [[ -d "${OPENSK_ROOT}/tools/openssl" ]]; then
      rsync -a --exclude '.DS_Store' "${OPENSK_ROOT}/tools/openssl/" "${dest}/tools/openssl/"
    fi
  fi

  cat > "${dest}/tools/requirements.txt" <<'REQ'
colorama
cryptography
fido2
hid
tqdm
REQ

  for cdir in crypto_data_mldsa44_p256 crypto_data_p521 crypto_data_mldsa44 crypto_data_mldsa65 crypto_data_mldsa87; do
    if [[ -d "${OPENSK_ROOT}/${cdir}" ]]; then
      rsync -a --exclude '.DS_Store' "${OPENSK_ROOT}/${cdir}/" "${dest}/${cdir}/"
    fi
  done

  # Pre-encode ckey.cbor + fidont_cert.der for classical P-256 and P-521 directories
  # so fidont-provision-store works offline inside minimal VMs without Python or OpenSSL.
  "${PYTHON_BIN}" - "${dest}" <<'PY'
import pathlib, sys
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor

root = pathlib.Path(sys.argv[1])
for subdir in ("crypto_data_mldsa44_p256", "crypto_data_p521"):
    d = root / subdir
    key_path = d / "fidont.key"
    cert_path = d / "fidont_cert.pem"
    if not (key_path.is_file() and cert_path.is_file()):
        continue
    priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    (d / "fidont_cert.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    if isinstance(priv, ec.EllipticCurvePrivateKey):
        if isinstance(priv.curve, ec.SECP256R1):
            raw_scalar = priv.private_numbers().private_value.to_bytes(32, "big")
            (d / "ckey.cbor").write_bytes(raw_scalar)
        elif isinstance(priv.curve, ec.SECP384R1):
            raw_scalar = priv.private_numbers().private_value.to_bytes(48, "big")
            (d / "ckey.cbor").write_bytes(cbor.encode([-35, raw_scalar]))
        elif isinstance(priv.curve, ec.SECP521R1):
            raw_scalar = priv.private_numbers().private_value.to_bytes(66, "big")
            (d / "ckey.cbor").write_bytes(cbor.encode([-36, raw_scalar]))
PY

  if [[ -d "${OPENSK_ROOT}/crypto_data_enterprise" ]]; then
    mkdir -p "${dest}/crypto_data_enterprise"
    cp "${OPENSK_ROOT}/crypto_data_enterprise/"enterprise_root_ca*.pem "${dest}/crypto_data_enterprise/" 2>/dev/null || true
    cp "${OPENSK_ROOT}/crypto_data_enterprise/gen_enterprise_key.py" "${dest}/crypto_data_enterprise/" 2>/dev/null || true
    cp "${OPENSK_ROOT}/crypto_data_enterprise/fidont_ext.cnf" "${dest}/crypto_data_enterprise/" 2>/dev/null || true
  fi

  if [[ -d "${REPO_ROOT}/metadata" ]]; then
    rsync -a --exclude '.DS_Store' "${REPO_ROOT}/metadata/" "${dest}/metadata/"
  fi

  if [[ -f "${REPO_ROOT}/bin/fidont-vm" ]]; then
    cp "${REPO_ROOT}/bin/fidont-vm" "${dest}/bin/fidont-vm"
    chmod +x "${dest}/bin/fidont-vm"
  fi
}

# 1. Full Raspberry Pi & offline build bundle (fidont-pi-bundle.tar.gz)
if [[ "${SKIP_AUDIT:-0}" != "1" ]]; then
  if command -v cargo-audit >/dev/null 2>&1; then
    echo "==> Auditing locked dependencies (cargo audit)..."
    cargo audit --file "${SCRIPT_DIR}/Cargo.lock"
  else
    echo "ERROR: cargo-audit is required for release packaging (install via 'cargo install cargo-audit', or set SKIP_AUDIT=1 for local dev)." >&2
    exit 1
  fi
fi

BUNDLE_DIR="${STAGE_DIR}/fidont-pi-bundle"
mkdir -p "${BUNDLE_DIR}/pi-runner"

rsync -a \
  --exclude 'target/' \
  --exclude 'vendor/' \
  --exclude '.cargo/' \
  --exclude '.DS_Store' \
  "${SCRIPT_DIR}/" "${BUNDLE_DIR}/pi-runner/"

# Preserve Cargo.toml and Cargo.lock intact and vendor all crates.io + pinned git dependencies
# so offline builds succeed deterministically via `cargo build --locked --offline`.
echo "==> Vendoring locked dependencies for offline builds..."
mkdir -p "${BUNDLE_DIR}/pi-runner/.cargo"
(
  cd "${BUNDLE_DIR}/pi-runner"
  cargo vendor --locked --offline vendor > .cargo/config.toml 2>/dev/null \
    || cargo vendor --locked vendor > .cargo/config.toml
)

populate_tools_and_certs "${BUNDLE_DIR}"

# Never implicitly reuse stale binaries from pi-runner/bin/.
# Only include prebuilt Linux binaries when an explicit, provenance-verified --prebuilt-dir is supplied.
PREBUILT_VERIFIED="false"
if [[ -n "$PREBUILT_DIR" ]]; then
  echo "==> Verifying prebuilt binaries from ${PREBUILT_DIR}..."
  "${PYTHON_BIN}" - "${REPO_ROOT}" "${SCRIPT_DIR}" "${PREBUILT_DIR}" <<'PY'
import hashlib, json, pathlib, subprocess, sys, tomllib
repo_root = pathlib.Path(sys.argv[1])
pi_runner = pathlib.Path(sys.argv[2])
prebuilt = pathlib.Path(sys.argv[3])
prov_path = prebuilt / "BUILD_PROVENANCE.json"
if not prov_path.is_file():
    raise SystemExit(f"ERROR: Missing {prov_path} in --prebuilt-dir")
prov = json.loads(prov_path.read_text(encoding="utf-8"))
ct = tomllib.loads((pi_runner / "Cargo.toml").read_text(encoding="utf-8"))
tc_path = pi_runner / "rust-toolchain.toml"
tc = tomllib.loads(tc_path.read_text(encoding="utf-8")) if tc_path.is_file() else {}
expected = {
    "fidont_vm_version": ct.get("package", {}).get("version", ""),
    "fidont_vm_commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_root, capture_output=True, text=True).stdout.strip(),
    "opensk_commit": ct.get("dependencies", {}).get("opensk", {}).get("rev", ""),
    "rust_toolchain": tc.get("toolchain", {}).get("channel", ""),
    "cargo_lock_sha256": hashlib.sha256((pi_runner / "Cargo.lock").read_bytes()).hexdigest(),
}
for k, exp in expected.items():
    act = prov.get(k, "")
    if not act or act != exp:
        raise SystemExit(f"ERROR: --prebuilt-dir provenance mismatch on {k}: {act!r} != {exp!r}")
arts = prov.get("artifacts", {})
for fname in ("fidont-pi-arm64", "fidont-provision-store-linux-arm64", "fidont-provision-store-linux-amd64"):
    fp = prebuilt / fname
    if not fp.is_file():
        raise SystemExit(f"ERROR: Missing {fp} in --prebuilt-dir")
    if fname in arts:
        rec = arts[fname]
        actual_sha = hashlib.sha256(fp.read_bytes()).hexdigest()
        actual_sz = fp.stat().st_size
        if rec.get("sha256") != actual_sha or rec.get("size_bytes") != actual_sz:
            raise SystemExit(f"ERROR: Prebuilt binary hash/size mismatch for {fname}")
# Verify compiled fidont-pi-arm64 embeds the exact compiled build identity
bin_bytes = (prebuilt / "fidont-pi-arm64").read_bytes()
prefix = b"FIDONT_BUILD_IDENTITY={"
idx = bin_bytes.find(prefix)
if idx < 0:
    raise SystemExit(f"ERROR: {prebuilt / 'fidont-pi-arm64'} missing compiled FIDONT_BUILD_IDENTITY marker")
start = idx + len(b"FIDONT_BUILD_IDENTITY=")
end = bin_bytes.find(b"\x00", start)
ident = json.loads(bin_bytes[start:end if end > 0 else start + 512].decode("utf-8"))
binfo = ident.get("build", {})
for label, act, exp in (
    ("version", ident.get("version", ""), expected["fidont_vm_version"]),
    ("build.fidont_commit", binfo.get("fidont_commit", ""), expected["fidont_vm_commit"]),
    ("build.opensk_commit", binfo.get("opensk_commit", ""), expected["opensk_commit"]),
    ("build.rust_toolchain", binfo.get("rust_toolchain", ""), expected["rust_toolchain"]),
    ("build.target", binfo.get("target", ""), "aarch64-unknown-linux-gnu"),
):
    if exp and act != exp:
        raise SystemExit(f"ERROR: {prebuilt / 'fidont-pi-arm64'} compiled identity mismatch on {label}: {act!r} != {exp!r}")
PY
  install -m 0755 "${PREBUILT_DIR}/fidont-pi-arm64" "${BUNDLE_DIR}/bin/fidont-pi"
  install -m 0755 "${PREBUILT_DIR}/fidont-provision-store-linux-arm64" "${BUNDLE_DIR}/bin/fidont-provision-store-linux-arm64"
  install -m 0755 "${PREBUILT_DIR}/fidont-provision-store-linux-amd64" "${BUNDLE_DIR}/bin/fidont-provision-store-linux-amd64"
  for helper in fidont-provision-store fidont-provision-store-darwin-arm64 fidont-provision-store-darwin-x64; do
    if [[ -f "${SCRIPT_DIR}/bin/${helper}" ]]; then
      install -m 0755 "${SCRIPT_DIR}/bin/${helper}" "${BUNDLE_DIR}/bin/${helper}"
    fi
  done
  PREBUILT_VERIFIED="true"
fi
cp "${SCRIPT_DIR}/install-pi5.sh" "${BUNDLE_DIR}/install-pi5.sh"
chmod +x "${BUNDLE_DIR}/install-pi5.sh" "${BUNDLE_DIR}/pi-runner/install-pi5.sh" "${BUNDLE_DIR}/pi-runner/scripts/fidont-usb-gadget.sh"
cp "${REPO_ROOT}/README.md" "${BUNDLE_DIR}/README.md"

# Embed machine-readable build provenance so release packaging can verify exact source/lockfile/binary match
"${PYTHON_BIN}" - "${REPO_ROOT}" "${SCRIPT_DIR}" "${BUNDLE_DIR}/BUILD_PROVENANCE.json" "aarch64" "${PREBUILT_VERIFIED}" "${BUNDLE_DIR}/bin/fidont-pi" <<'PY'
import datetime, hashlib, json, pathlib, subprocess, sys, tomllib
repo_root = pathlib.Path(sys.argv[1])
pi_runner = pathlib.Path(sys.argv[2])
out_path = pathlib.Path(sys.argv[3])
target_arch = sys.argv[4]
prebuilt_verified = sys.argv[5] == "true"
prebuilt_bin = pathlib.Path(sys.argv[6])
cargo_toml = tomllib.loads((pi_runner / "Cargo.toml").read_text(encoding="utf-8"))
tc_path = pi_runner / "rust-toolchain.toml"
tc_toml = tomllib.loads(tc_path.read_text(encoding="utf-8")) if tc_path.is_file() else {}
lock_sha = hashlib.sha256((pi_runner / "Cargo.lock").read_bytes()).hexdigest()
commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_root, capture_output=True, text=True).stdout.strip()
prov = {
    "schema_version": 1,
    "bundle_kind": "release" if prebuilt_verified else "source",
    "prebuilt_binaries_verified": prebuilt_verified,
    "fidont_pi_arm64_sha256": hashlib.sha256(prebuilt_bin.read_bytes()).hexdigest() if prebuilt_bin.is_file() else "",
    "fidont_vm_version": cargo_toml.get("package", {}).get("version", ""),
    "fidont_vm_commit": commit,
    "opensk_commit": cargo_toml.get("dependencies", {}).get("opensk", {}).get("rev", ""),
    "rust_toolchain": tc_toml.get("toolchain", {}).get("channel", ""),
    "cargo_lock_sha256": lock_sha,
    "target_arch": target_arch,
    "built_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
out_path.write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
PY

mkdir -p "$(dirname "$OUT_FILE")"
COPYFILE_DISABLE=1 tar -C "$STAGE_DIR" -czf "$OUT_FILE" fidont-pi-bundle
ls -lh "$OUT_FILE"
echo "Created bundle: $OUT_FILE"

# 2. Lightweight cross-platform attestation & management tools archive (fidont-tools.tar.gz)
TOOLS_DIR="${STAGE_DIR}/fidont-tools"
mkdir -p "${TOOLS_DIR}"
populate_tools_and_certs "${TOOLS_DIR}"

if [[ -n "$PREBUILT_DIR" ]]; then
  for bf in fidont-provision-store-linux-arm64 fidont-provision-store-linux-amd64; do
    if [[ -f "${PREBUILT_DIR}/${bf}" ]]; then
      install -m 0755 "${PREBUILT_DIR}/${bf}" "${TOOLS_DIR}/bin/${bf}"
    fi
  done
fi
if [[ -d "${SCRIPT_DIR}/bin" ]]; then
  for bf in fidont-provision-store fidont-provision-store-darwin-arm64 fidont-provision-store-darwin-x64; do
    if [[ -f "${SCRIPT_DIR}/bin/${bf}" ]]; then
      install -m 0755 "${SCRIPT_DIR}/bin/${bf}" "${TOOLS_DIR}/bin/${bf}"
    fi
  done
fi
cp "${REPO_ROOT}/README.md" "${TOOLS_DIR}/README.md"
cp "${BUNDLE_DIR}/BUILD_PROVENANCE.json" "${TOOLS_DIR}/BUILD_PROVENANCE.json"

mkdir -p "$(dirname "$TOOLS_OUT_FILE")"
COPYFILE_DISABLE=1 tar -C "$STAGE_DIR" -czf "$TOOLS_OUT_FILE" fidont-tools
ls -lh "$TOOLS_OUT_FILE"
echo "Created tools archive: $TOOLS_OUT_FILE"
