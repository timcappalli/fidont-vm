#!/usr/bin/env python3
"""Package FIDOn't CTAP 2.3 disk images into UTM, VMware (.vmwarevm), OVA, and SHA256SUMS."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import plistlib
import shutil
import subprocess
import tarfile
import tomllib
import uuid
import zipfile
from pathlib import Path

UTM_QEMU_RES = Path("/Applications/UTM.app/Contents/Resources/qemu")
VMWARE_TEMPLATE = Path("/Applications/VMware Fusion.app/Contents/Resources/template.vmx")
OVFTOOL = Path("/Applications/VMware Fusion.app/Contents/Library/VMware OVF Tool/ovftool")


def zip_directory(src_dir: Path, out_zip: Path) -> None:
    if out_zip.exists():
        out_zip.unlink()
    parent = src_dir.parent
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for item in sorted(src_dir.rglob("*")):
            rel = item.relative_to(parent)
            if item.is_dir():
                zf.writestr(f"{rel}/", "")
            else:
                zf.write(item, str(rel))


def build_utm_bundle(dist_dir: Path, arch: str) -> Path:
    qcow2 = dist_dir / f"fidont-ctap23-{arch}.qcow2"
    utm_dir = dist_dir / f"FIDOnt-CTAP23-{arch}.utm"
    if utm_dir.exists():
        shutil.rmtree(utm_dir)
    data_dir = utm_dir / "Data"
    data_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(qcow2, data_dir / qcow2.name)
    vars_src = UTM_QEMU_RES / ("edk2-arm-vars.fd" if arch == "arm64" else "edk2-i386-vars.fd")
    if vars_src.is_file():
        shutil.copy2(vars_src, data_dir / "efi_vars.fd")

    qemu_arch = "aarch64" if arch == "arm64" else "x86_64"
    qemu_target = "virt" if arch == "arm64" else "q35"
    vm_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"fidont-ctap23-utm-{arch}")).upper()
    disk_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"fidont-ctap23-disk-{arch}")).upper()

    cfg = {
        "Backend": "QEMU",
        "ConfigurationVersion": 4,
        "Display": [
            {
                "DownscalingFilter": "Linear",
                "DynamicResolution": True,
                "Hardware": "virtio-gpu-pci",
                "NativeResolution": False,
                "UpscalingFilter": "Nearest",
            }
        ],
        "Drive": [
            {
                "Identifier": disk_uuid,
                "ImageName": qcow2.name,
                "ImageType": "Disk",
                "Interface": "VirtIO",
                "InterfaceVersion": 1,
                "ReadOnly": False,
            }
        ],
        "Information": {
            "Icon": "linux",
            "IconCustom": False,
            "Name": f"FIDOnt CTAP 2.3 ({arch})",
            "Notes": (
                f"FIDOn't (OpenSK CTAP 2.3) Appliance [{arch}]\n"
                "- Web UI:      http://127.0.0.1:18080/\n"
                "- VirtualHere: 127.0.0.1:7575 (Must add manually in VirtualHere Client: Right-click USB Servers -> Specify USB Server... -> Add -> 127.0.0.1:7575)\n"
                "- USB/IP:      127.0.0.1:3240\n"
                "- Login:       root / fidont"
            ),
            "UUID": vm_uuid,
        },
        "Input": {
            "MaximumUsbShare": 3,
            "UsbBusSupport": "3.0",
            "UsbSharing": False,
        },
        "Network": [
            {
                "Hardware": "virtio-net-pci",
                "IsolateFromHost": False,
                "MacAddress": "52:54:00:F1:D0:23" if arch == "arm64" else "52:54:00:F1:D0:64",
                "Mode": "Emulated",
                "PortForward": [
                    {"Protocol": "TCP", "HostAddress": "127.0.0.1", "HostPort": 18080, "GuestAddress": "", "GuestPort": 8080},
                    {"Protocol": "TCP", "HostAddress": "", "HostPort": 7575, "GuestAddress": "", "GuestPort": 7575},
                    {"Protocol": "TCP", "HostAddress": "", "HostPort": 3240, "GuestAddress": "", "GuestPort": 3240},
                ],
            }
        ],
        "QEMU": {
            "AdditionalArguments": [],
            "BalloonDevice": False,
            "DebugLog": False,
            "Hypervisor": arch == "arm64",
            "PS2Controller": arch != "arm64",
            "RNGDevice": True,
            "RTCLocalTime": False,
            "TPMDevice": False,
            "TSO": False,
            "UEFIBoot": True,
        },
        "Serial": [{"Mode": "Ptty", "Target": "Auto"}],
        "Sharing": {"ClipboardSharing": True, "DirectoryShareMode": "WebDAV", "DirectoryShareReadOnly": False},
        "Sound": [],
        "System": {
            "Architecture": qemu_arch,
            "CPU": "default",
            "CPUCount": 2,
            "CPUFlagsAdd": [],
            "CPUFlagsRemove": [],
            "ForceMulticore": False,
            "JITCacheSize": 0,
            "MemorySize": 512,
            "Target": qemu_target,
        },
    }
    with (utm_dir / "config.plist").open("wb") as f:
        plistlib.dump(cfg, f)

    out_zip = dist_dir / f"FIDOnt-CTAP23-{arch}.utm.zip"
    zip_directory(utm_dir, out_zip)
    return out_zip


def build_vmware_and_ova(dist_dir: Path, arch: str) -> tuple[Path, Path]:
    vmdk = dist_dir / f"fidont-ctap23-{arch}.vmdk"
    vm_dir = dist_dir / f"FIDOnt-CTAP23-{arch}.vmwarevm"
    if vm_dir.exists():
        shutil.rmtree(vm_dir)
    vm_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(vmdk, vm_dir / vmdk.name)

    kv: dict[str, str] = {}
    if VMWARE_TEMPLATE.is_file():
        for raw in VMWARE_TEMPLATE.read_text(encoding="utf-8").splitlines():
            if "=" in raw:
                k, v = raw.split("=", 1)
                kv[k.strip()] = v.strip().strip('"')

    kv.pop("scsi0.present", None)
    if arch == "arm64":
        kv.pop("hpet0.present", None)

    kv.update(
        {
            "virtualHW.version": "20",
            "guestOS": "arm-debian12-64" if arch == "arm64" else "debian12-64",
            "displayName": f"FIDOnt CTAP 2.3 ({arch})",
            "firmware": "efi",
            "memsize": "512",
            "numvcpus": "2",
            "nvme0.present": "TRUE",
            "nvme0:0.present": "TRUE",
            "nvme0:0.fileName": vmdk.name,
            "ethernet0.present": "TRUE",
            "ethernet0.connectionType": "nat",
            "ethernet0.virtualDev": "vmxnet3",
            "ethernet0.addressType": "generated",
            "usb.present": "TRUE",
            "usb_xhci.present": "TRUE",
            "mks.enable3d": "FALSE",
        }
    )

    vmx_path = vm_dir / f"FIDOnt-CTAP23-{arch}.vmx"
    lines = [f'{k} = "{v}"' for k, v in kv.items()]
    vmx_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    vmx_path.chmod(0o755)

    out_vm_zip = dist_dir / f"FIDOnt-CTAP23-{arch}.vmwarevm.zip"
    zip_directory(vm_dir, out_vm_zip)

    out_ova = dist_dir / f"FIDOnt-CTAP23-{arch}.ova"
    if out_ova.exists():
        out_ova.unlink()
    if OVFTOOL.is_file():
        subprocess.run([str(OVFTOOL), "--overwrite", "--quiet", str(vmx_path), str(out_ova)], check=True)
    return out_vm_zip, out_ova


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def run_capture(cmd: list[str], cwd: Path) -> str:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        return ""
    return res.stdout.strip()


def run_cargo_audit(lockfile: Path, skip_audit: bool) -> dict:
    if skip_audit:
        return {"status": "skipped", "vulnerabilities": []}
    if not shutil.which("cargo-audit"):
        raise RuntimeError(
            "cargo-audit is required for release packaging (install via 'cargo install cargo-audit', or pass --skip-audit)."
        )
    res = subprocess.run(
        ["cargo", "audit", "--file", str(lockfile), "--json"],
        capture_output=True,
        text=True,
    )
    payload = {}
    if res.stdout.strip():
        try:
            payload = json.loads(res.stdout)
        except json.JSONDecodeError:
            payload = {"raw_stdout": res.stdout.strip()}
    vulns = payload.get("vulnerabilities", {}).get("list", []) if isinstance(payload, dict) else []
    if res.returncode != 0 or vulns:
        ids = [v.get("advisory", {}).get("id", "unknown") for v in vulns]
        raise RuntimeError(f"cargo audit rejected build with vulnerabilities: {ids or res.stderr.strip()}")
    return {
        "status": "passed",
        "database_commit": payload.get("database", {}).get("commit", ""),
        "advisory_count": payload.get("database", {}).get("advisory-count", 0),
        "vulnerabilities": [],
    }


def infer_target_arch(filename: str) -> str:
    lower = filename.lower()
    if "arm64" in lower or "aarch64" in lower or "fidont-pi-bundle" in lower:
        return "arm64"
    if "amd64" in lower or "x86_64" in lower:
        return "amd64"
    return "multi"


def extract_binary_build_identity(bin_bytes: bytes) -> dict | None:
    prefix = b"FIDONT_BUILD_IDENTITY={"
    idx = bin_bytes.find(prefix)
    if idx < 0:
        return None
    start = idx + len(b"FIDONT_BUILD_IDENTITY=")
    end = bin_bytes.find(b"\x00", start)
    raw = bin_bytes[start:end if end > 0 else start + 512]
    return json.loads(raw.decode("utf-8"))


def verify_binary_build_identity(
    label: str,
    bin_bytes: bytes,
    expected_version: str,
    expected_commit: str,
    expected_opensk_rev: str,
    expected_toolchain: str,
    expected_target: str | None = None,
) -> list[str]:
    errors: list[str] = []
    ident = extract_binary_build_identity(bin_bytes)
    if ident is None:
        errors.append(f"{label} missing compiled FIDONT_BUILD_IDENTITY marker")
        return errors
    binfo = ident.get("build", {})
    checks = [
        ("version", ident.get("version", ""), expected_version),
        ("build.fidont_commit", binfo.get("fidont_commit", ""), expected_commit),
        ("build.opensk_commit", binfo.get("opensk_commit", ""), expected_opensk_rev),
        ("build.rust_toolchain", binfo.get("rust_toolchain", ""), expected_toolchain),
    ]
    if expected_target:
        checks.append(("build.target", binfo.get("target", ""), expected_target))
    for field, act, exp in checks:
        if exp and act != exp:
            errors.append(f"{label} compiled {field}={act!r} != expected {exp!r}")
    return errors


def verify_tarball_provenance(
    tar_path: Path,
    expected_version: str,
    expected_commit: str,
    expected_opensk_rev: str,
    expected_toolchain: str,
    expected_lock_sha256: str,
    allow_missing_provenance: bool = False,
) -> dict:
    """Verify embedded Cargo.toml, Cargo.lock, rust-toolchain.toml, and BUILD_PROVENANCE.json
    inside fidont-pi-bundle.tar.gz / fidont-tools.tar.gz, rejecting any mismatch or missing provenance."""
    mismatches: list[str] = []
    embedded_prov: dict = {}
    with tarfile.open(tar_path, "r:gz") as tf:
        members = {m.name.lstrip("./"): m for m in tf.getmembers() if m.isfile()}

        prov_key = next((k for k in members if k.endswith("/BUILD_PROVENANCE.json") or k == "BUILD_PROVENANCE.json"), None)
        if prov_key is None:
            if not allow_missing_provenance:
                mismatches.append("missing BUILD_PROVENANCE.json")
        else:
            raw = tf.extractfile(members[prov_key]).read().decode("utf-8")
            embedded_prov = json.loads(raw)
            for field, exp in (
                ("fidont_vm_version", expected_version),
                ("fidont_vm_commit", expected_commit),
                ("opensk_commit", expected_opensk_rev),
                ("rust_toolchain", expected_toolchain),
                ("cargo_lock_sha256", expected_lock_sha256),
            ):
                act = embedded_prov.get(field, "")
                if not act or act != exp:
                    mismatches.append(f"BUILD_PROVENANCE.json {field}={act!r} != expected {exp!r}")

        cargo_key = next((k for k in members if k.endswith("/pi-runner/Cargo.toml")), None)
        if cargo_key is not None:
            ct = tomllib.loads(tf.extractfile(members[cargo_key]).read().decode("utf-8"))
            b_ver = ct.get("package", {}).get("version", "")
            b_osk = ct.get("dependencies", {}).get("opensk", {}).get("rev", "")
            if b_ver != expected_version:
                mismatches.append(f"embedded Cargo.toml version={b_ver!r} != expected {expected_version!r}")
            if b_osk != expected_opensk_rev:
                mismatches.append(f"embedded Cargo.toml opensk.rev={b_osk!r} != expected {expected_opensk_rev!r}")

        lock_key = next((k for k in members if k.endswith("/pi-runner/Cargo.lock")), None)
        if lock_key is not None:
            b_lock_sha = hashlib.sha256(tf.extractfile(members[lock_key]).read()).hexdigest()
            if b_lock_sha != expected_lock_sha256:
                mismatches.append(f"embedded Cargo.lock sha256={b_lock_sha} != expected {expected_lock_sha256}")

        tc_key = next((k for k in members if k.endswith("/pi-runner/rust-toolchain.toml")), None)
        if tc_key is not None and expected_toolchain:
            tc = tomllib.loads(tf.extractfile(members[tc_key]).read().decode("utf-8"))
            b_tc = tc.get("toolchain", {}).get("channel", "")
            if b_tc != expected_toolchain:
                mismatches.append(f"embedded rust-toolchain.toml channel={b_tc!r} != expected {expected_toolchain!r}")

        bin_key = next((k for k in members if k.endswith("/bin/fidont-pi")), None)
        if bin_key is not None:
            bin_bytes = tf.extractfile(members[bin_key]).read()
            mismatches.extend(
                verify_binary_build_identity(
                    "embedded bin/fidont-pi",
                    bin_bytes,
                    expected_version=expected_version,
                    expected_commit=expected_commit,
                    expected_opensk_rev=expected_opensk_rev,
                    expected_toolchain=expected_toolchain,
                    expected_target="aarch64-unknown-linux-gnu",
                )
            )
            rec_sha = embedded_prov.get("fidont_pi_arm64_sha256", "")
            if rec_sha:
                act_sha = hashlib.sha256(bin_bytes).hexdigest()
                if act_sha != rec_sha:
                    mismatches.append(f"embedded bin/fidont-pi sha256={act_sha} != BUILD_PROVENANCE {rec_sha}")

    if mismatches:
        raise RuntimeError(
            f"Artifact provenance mismatch in {tar_path.name}: " + "; ".join(mismatches)
        )
    return embedded_prov


def write_cyclonedx_sbom(
    dist_dir: Path,
    release_version: str,
    fidont_commit: str,
    deps: list[dict],
    generated_at: str,
) -> Path:
    components = []
    for d in deps:
        name = d["name"]
        ver = d["version"]
        src = d["source"]
        purl = f"pkg:cargo/{name}@{ver}"
        comp: dict = {
            "type": "library",
            "name": name,
            "version": ver,
            "purl": purl,
        }
        if src and src != "local":
            comp["externalReferences"] = [{"type": "distribution", "url": src}]
        components.append(comp)

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_DNS, f'fidont-sbom-{release_version}-{fidont_commit}')}",
        "version": 1,
        "metadata": {
            "timestamp": generated_at,
            "component": {
                "type": "application",
                "name": "fidont-pi",
                "version": release_version,
                "purl": f"pkg:cargo/fidont-pi@{release_version}",
            },
        },
        "components": components,
    }
    sbom_path = dist_dir / "SBOM.cdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    return sbom_path


def write_intoto_provenance(
    dist_dir: Path,
    manifest: dict,
    artifacts: list[dict],
    sign_key: Path | None = None,
) -> tuple[Path, Path | None]:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": a["name"], "digest": {"sha256": a["sha256"]}}
            for a in artifacts
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/ve7jtb/fidont-vm/build/v1",
                "externalParameters": {
                    "release_version": manifest["release_version"],
                    "fidont_vm_commit": manifest["sources"]["fidont_vm"]["commit"],
                    "opensk_commit": manifest["sources"]["opensk"]["rev"],
                    "rust_toolchain": manifest["toolchain"]["rust_toolchain_channel"],
                    "cargo_lock_sha256": manifest["cargo_lock_sha256"],
                },
            },
            "runDetails": {
                "metadata": {
                    "finishedOn": manifest["generated_at_utc"],
                },
            },
        },
    }
    prov_path = dist_dir / "PROVENANCE.intoto.jsonl"
    prov_path.write_text(json.dumps(statement, separators=(",", ":")) + "\n", encoding="utf-8")

    sig_path: Path | None = None
    if sign_key is not None:
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(sign_key), "-n", "fidont-release", str(prov_path)],
            check=True,
        )
        candidate = prov_path.with_suffix(prov_path.suffix + ".sig")
        if candidate.is_file():
            sig_path = candidate
    return prov_path, sig_path


def write_release_manifest(
    repo_root: Path,
    dist_dir: Path,
    files: list[Path],
    skip_audit: bool = False,
    sign_key: Path | None = None,
    allow_missing_provenance: bool = False,
) -> tuple[Path, list[Path]]:
    pi_runner = repo_root / "pi-runner"
    cargo_toml = tomllib.loads((pi_runner / "Cargo.toml").read_text(encoding="utf-8"))
    cargo_lock_bytes = (pi_runner / "Cargo.lock").read_bytes()
    cargo_lock = tomllib.loads(cargo_lock_bytes.decode("utf-8"))
    cargo_lock_sha256 = hashlib.sha256(cargo_lock_bytes).hexdigest()
    toolchain_path = pi_runner / "rust-toolchain.toml"
    toolchain_toml = tomllib.loads(toolchain_path.read_text(encoding="utf-8")) if toolchain_path.is_file() else {}

    release_version = cargo_toml.get("package", {}).get("version", "")
    fidont_commit = run_capture(["git", "rev-parse", "HEAD"], repo_root)
    opensk_dep = cargo_toml.get("dependencies", {}).get("opensk", {})
    opensk_rev = opensk_dep.get("rev", "")
    rust_toolchain = toolchain_toml.get("toolchain", {}).get("channel", "")
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Verify dist-dir BUILD_PROVENANCE.json sidecar (required whenever VM/binary artifacts are present)
    dist_prov_path = dist_dir / "BUILD_PROVENANCE.json"
    dist_prov: dict = {}
    has_vm_artifacts = any(
        f.name.endswith((".qcow2.xz", ".utm.zip", ".vmwarevm.zip", ".ova"))
        for f in files
        if f.is_file()
    )
    if dist_prov_path.is_file():
        dist_prov = json.loads(dist_prov_path.read_text(encoding="utf-8"))
        for field, expected in (
            ("fidont_vm_version", release_version),
            ("fidont_vm_commit", fidont_commit),
            ("opensk_commit", opensk_rev),
            ("rust_toolchain", rust_toolchain),
            ("cargo_lock_sha256", cargo_lock_sha256),
        ):
            actual = dist_prov.get(field, "")
            if not actual or actual != expected:
                raise RuntimeError(
                    f"dist-dir BUILD_PROVENANCE.json mismatch on {field}: {actual!r} != expected {expected!r}"
                )
        # Verify EVERY builder-recorded artifact hash & size in dist_dir against actual files on disk
        builder_artifacts = dist_prov.get("artifacts", {})
        for art_name, rec in builder_artifacts.items():
            art_path = dist_dir / art_name
            if not art_path.is_file():
                continue
            actual_size = art_path.stat().st_size
            actual_sha = sha256_file(art_path)
            if rec.get("size_bytes") != actual_size or rec.get("sha256") != actual_sha:
                raise RuntimeError(
                    f"Builder provenance mismatch for {art_name}: "
                    f"expected sha256={rec.get('sha256')} size={rec.get('size_bytes')}, "
                    f"got sha256={actual_sha} size={actual_size}"
                )
    elif has_vm_artifacts and not allow_missing_provenance:
        raise RuntimeError(
            f"Missing {dist_prov_path}: release builds with VM artifacts require builder BUILD_PROVENANCE.json "
            "(pass --allow-missing-provenance for local dev only)"
        )

    audit_info = run_cargo_audit(pi_runner / "Cargo.lock", skip_audit=skip_audit)

    deps = sorted(
        (
            {
                "name": pkg.get("name", ""),
                "version": pkg.get("version", ""),
                "source": pkg.get("source", "local"),
            }
            for pkg in cargo_lock.get("package", [])
        ),
        key=lambda d: (d["name"], d["version"]),
    )

    builder_artifacts = dist_prov.get("artifacts", {}) if isinstance(dist_prov, dict) else {}
    artifacts = []
    for f in files:
        if not f.is_file():
            continue
        actual_size = f.stat().st_size
        actual_sha = sha256_file(f)
        embedded_prov: dict = {}
        if f.name.endswith(".tar.gz"):
            embedded_prov = verify_tarball_provenance(
                f,
                expected_version=release_version,
                expected_commit=fidont_commit,
                expected_opensk_rev=opensk_rev,
                expected_toolchain=rust_toolchain,
                expected_lock_sha256=cargo_lock_sha256,
                allow_missing_provenance=allow_missing_provenance,
            )
        if f.name in ("fidont-pi-arm64", "fidont-pi-amd64"):
            exp_target = "aarch64-unknown-linux-gnu" if f.name.endswith("arm64") else "x86_64-unknown-linux-gnu"
            bin_errs = verify_binary_build_identity(
                f.name,
                f.read_bytes(),
                expected_version=release_version,
                expected_commit=fidont_commit,
                expected_opensk_rev=opensk_rev,
                expected_toolchain=rust_toolchain,
                expected_target=exp_target,
            )
            if bin_errs:
                raise RuntimeError(f"Compiled binary identity mismatch: {'; '.join(bin_errs)}")
        if f.name in builder_artifacts:
            rec = builder_artifacts[f.name]
            if rec.get("size_bytes") != actual_size or rec.get("sha256") != actual_sha:
                raise RuntimeError(
                    f"Packaged artifact mismatch for {f.name}: "
                    f"builder recorded sha256={rec.get('sha256')} size={rec.get('size_bytes')}, "
                    f"found sha256={actual_sha} size={actual_size}"
                )
        elif f.name.endswith(".qcow2.xz") and builder_artifacts and not allow_missing_provenance:
            raise RuntimeError(
                f"VM artifact {f.name} is not listed in builder BUILD_PROVENANCE.json artifacts"
            )
        built_at = (
            embedded_prov.get("built_at_utc")
            or dist_prov.get("built_at_utc")
            or datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        artifacts.append(
            {
                "name": f.name,
                "size_bytes": actual_size,
                "sha256": actual_sha,
                "target_arch": embedded_prov.get("target_arch") or infer_target_arch(f.name),
                "fidont_vm_version": release_version,
                "fidont_vm_commit": fidont_commit,
                "opensk_commit": opensk_rev,
                "rust_toolchain": rust_toolchain,
                "cargo_lock_sha256": cargo_lock_sha256,
                "built_at_utc": built_at,
                "provenance_verified": True,
            }
        )

    sbom_path = write_cyclonedx_sbom(dist_dir, release_version, fidont_commit, deps, generated_at)
    extra_outputs = [sbom_path]

    manifest = {
        "schema_version": 2,
        "release_version": release_version,
        "generated_at_utc": generated_at,
        "cargo_lock_sha256": cargo_lock_sha256,
        "sources": {
            "fidont_vm": {
                "commit": fidont_commit,
                "tag": run_capture(["git", "describe", "--tags", "--exact-match"], repo_root),
                "branch": run_capture(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo_root),
                "dirty": bool(run_capture(["git", "status", "--porcelain"], repo_root)),
            },
            "opensk": {
                "git": opensk_dep.get("git", ""),
                "rev": opensk_rev,
                "branch": opensk_dep.get("branch", ""),
            },
        },
        "toolchain": {
            "rust_toolchain_channel": rust_toolchain,
            "rust_toolchain_targets": toolchain_toml.get("toolchain", {}).get("targets", []),
            "rustc_version": run_capture(["rustc", "--version", "--verbose"], pi_runner),
            "cargo_version": run_capture(["cargo", "--version"], pi_runner),
        },
        "security_audit": audit_info,
        "sbom": {
            "format": "CycloneDX-1.5",
            "file": sbom_path.name,
            "sha256": sha256_file(sbom_path),
        },
        "dependencies_count": len(deps),
        "dependencies": deps,
        "artifacts": artifacts,
    }

    prov_path, sig_path = write_intoto_provenance(dist_dir, manifest, artifacts, sign_key=sign_key)
    extra_outputs.append(prov_path)
    if sig_path is not None:
        extra_outputs.append(sig_path)
    manifest["provenance"] = {
        "format": "in-toto/SLSA-v1",
        "file": prov_path.name,
        "sha256": sha256_file(prov_path),
        "signed": sig_path is not None,
        "signature_file": sig_path.name if sig_path is not None else "",
    }

    manifest_path = dist_dir / "RELEASE_MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest_path, extra_outputs


def write_checksums(dist_dir: Path, files: list[Path]) -> Path:
    sums_path = dist_dir / "SHA256SUMS.txt"
    rows = []
    for f in files:
        if not f.is_file():
            continue
        rows.append(f"{sha256_file(f)}  {f.name}")
    sums_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return sums_path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist-dir", required=True)
    ap.add_argument("--skip-audit", action="store_true", help="Skip cargo audit check (not for production releases)")
    ap.add_argument("--manifest-only", action="store_true", help="Only generate RELEASE_MANIFEST.json and SHA256SUMS.txt for existing dist artifacts")
    ap.add_argument("--sign-key", type=Path, default=None, help="Optional SSH private key to sign PROVENANCE.intoto.jsonl via ssh-keygen -Y sign")
    ap.add_argument("--allow-missing-provenance", action="store_true", help="Allow missing BUILD_PROVENANCE.json (for local dev only)")
    args = ap.parse_args()
    dist_dir = Path(args.dist_dir).expanduser().resolve()
    repo_root = Path(__file__).resolve().parent.parent

    release_files: list[Path] = []
    if args.manifest_only:
        for name in (
            "FIDOnt-CTAP23-arm64.utm.zip",
            "FIDOnt-CTAP23-arm64.vmwarevm.zip",
            "FIDOnt-CTAP23-arm64.ova",
            "FIDOnt-CTAP23-arm64.qcow2.xz",
            "FIDOnt-CTAP23-amd64.utm.zip",
            "FIDOnt-CTAP23-amd64.vmwarevm.zip",
            "FIDOnt-CTAP23-amd64.ova",
            "FIDOnt-CTAP23-amd64.qcow2.xz",
            "fidont-pi-bundle.tar.gz",
            "fidont-tools.tar.gz",
            "fidont_mds3_metadata.json",
        ):
            p = dist_dir / name
            if p.is_file():
                release_files.append(p)
    else:
        for arch in ("arm64", "amd64"):
            print(f"==> Packaging {arch} UTM bundle...")
            utm_zip = build_utm_bundle(dist_dir, arch)
            print(f"==> Packaging {arch} VMware (.vmwarevm.zip) + OVA...")
            vmw_zip, ova = build_vmware_and_ova(dist_dir, arch)
            qcow2_xz = dist_dir / f"FIDOnt-CTAP23-{arch}.qcow2.xz"
            release_files.extend([utm_zip, vmw_zip, ova, qcow2_xz])

        for extra_name in ("fidont-pi-bundle.tar.gz", "fidont-tools.tar.gz"):
            extra_src = Path("/Users/jbradley/AntiGravity project") / extra_name
            if extra_src.is_file():
                dst_extra = dist_dir / extra_src.name
                shutil.copy2(extra_src, dst_extra)
                release_files.append(dst_extra)
            elif (dist_dir / extra_name).is_file():
                release_files.append(dist_dir / extra_name)

        mds_file = repo_root / "metadata" / "fidont_mds3_metadata.json"
        if mds_file.is_file():
            dst_mds = dist_dir / mds_file.name
            shutil.copy2(mds_file, dst_mds)
            release_files.append(dst_mds)

    manifest, extra_outputs = write_release_manifest(
        repo_root,
        dist_dir,
        release_files,
        skip_audit=args.skip_audit,
        sign_key=args.sign_key,
        allow_missing_provenance=args.allow_missing_provenance,
    )
    print(f"==> Wrote {manifest}")
    sums = write_checksums(dist_dir, release_files + extra_outputs + [manifest])
    print(sums.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
