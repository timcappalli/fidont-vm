"""Refresh or verify VM statements using the runner's in-memory GetInfo."""
import argparse
import json
from pathlib import Path
import sys


def project(template, live):
    result = dict(template)
    for key in ("aaguid", "authenticatorVersion", "upv", "keyProtection", "matcherProtection",
                "attachmentHint", "authenticationAlgorithms", "attestationFormats", "attestationTypes",
                "userVerificationDetails", "publicKeyAlgAndEncodings"):
        result[key] = live[key]
    result.pop("cryptoStrength", None)
    info = dict(live["authenticatorGetInfo"])
    for key in ("encIdentifier", "encCredStoreState"):
        info.pop(key, None)
    result["authenticatorGetInfo"] = info
    return result


def check(folder, live, write=False):
    names = ["fidont_mds3_metadata.json", "metadata_mldsa_all_mtc.json",
             *[f"metadata_mldsa{level}_mtc.json" for level in (44, 65, 87)]]
    for name in names:
        path = folder / name
        original = json.loads(path.read_text())
        expected = project(original, live)
        if write:
            path.write_text(json.dumps(expected, indent=2, ensure_ascii=False) + "\n")
        elif original != expected:
            raise ValueError(f"{name} differs from provisioned VM GetInfo")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    check(Path(__file__).resolve().parents[2] / "metadata", json.load(sys.stdin), args.write)
