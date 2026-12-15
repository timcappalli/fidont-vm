"""Refresh or verify VM statements using the runner's in-memory GetInfo."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys


# SHA-256 of DER certificates for this VM profile in MTC, packed order.
ROOTS = ["5f468ea04120261ba2707989b83b8eaf40ce690a51f2a2ac13e28a988497c1f2",
         "8e0e85e2993df8e825419037eb35a6238ec049fa8a9464b23fe0a64c609a86ab"]


def validate_trust(statement, anchors, name):
    roots = statement.get("attestationRootCertificates")
    if not isinstance(roots, list) or not all(isinstance(r, str) for r in roots) or [
        hashlib.sha256(base64.b64decode(r, validate=True)).hexdigest() for r in roots
    ] != ROOTS:
        raise ValueError(f"{name}: missing or unexpected VM attestation roots")
    if statement.get("mtcTrustAnchors") != anchors:
        raise ValueError(f"{name}: missing or unexpected VM MTC anchors")


def project(template, live):
    result = dict(template)
    for key in ("aaguid", "authenticatorVersion", "upv", "keyProtection", "matcherProtection",
                "attachmentHint", "authenticationAlgorithms", "attestationFormats", "attestationTypes",
                "userVerificationDetails", "publicKeyAlgAndEncodings"):
        result[key] = live[key]
    result.pop("cryptoStrength", None)
    info = dict(live["authenticatorGetInfo"])
    for key in ("encIdentifier", "encCredStoreState", "remainingDiscoverableCredentials"):
        info.pop(key, None)
    result["authenticatorGetInfo"] = info
    return result


def check(folder, live, write=False):
    anchors = [json.loads((folder / n).read_text())
               for n in ("mtc_batch_trust_anchor.json", "enterprise_mtc_trust_anchor.json")]
    if [hashlib.sha256(json.dumps(a, sort_keys=True).encode()).hexdigest() for a in anchors] != [
        "3f0cb95ab9e4f61ca07e6a8036811300f65c34b8fc00f6a52857cbf59c1d6909",
        "e1fbd9ee57d945885b9032b620d9b7e9100773a311d178942acc9f1eccdfd61b",
    ]:
        raise ValueError("Invalid VM anchor inventory")
    validate_trust(live, anchors, "provisioned VM")
    names = ["fidont_mds3_metadata.json", "metadata_mldsa_all_mtc.json",
             *[f"metadata_mldsa{level}_mtc.json" for level in (44, 65, 87)]]
    for name in names:
        path = folder / name
        original = json.loads(path.read_text())
        validate_trust(original, anchors, name)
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
