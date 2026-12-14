//! Dynamic FIDO MDS3 MetadataStatement generator & algorithm profile presets.
//!
//! Generates a live MDS3 JSON matching:
//! - Currently enabled credential & `previewSign`/`previewSign7` algorithms
//! - Live AAGUID and firmware version from `AuthenticatorSnapshot`
//! - Matching `attestationRootCertificates` (PQ MTC Root CA + active non-PQ Packed Root CA)

use crate::attestation::{PackedAttestationConfig, root_ca_cert_and_subject};
use crate::control::AuthenticatorSnapshot;

const BASE_MDS3_JSON: &str = include_str!("../../metadata/fidont_mds3_metadata.json");

/// All 16 supported credential COSE algorithms with their FIDO MDS3 `authenticationAlgorithms` name.
pub const ALL_CRED_ALGS: &[(i64, &str)] = &[
    (-7, "secp256r1_ecdsa_sha256_raw"),
    (-35, "secp384r1_ecdsa_sha384_raw"),
    (-36, "secp521r1_ecdsa_sha512_raw"),
    (-47, "secp256k1_ecdsa_sha256_raw"),
    (-267, "brainpoolp384r1_ecdsa_sha384_raw"),
    (-268, "brainpoolp512r1_ecdsa_sha512_raw"),
    (-8, "ed25519_eddsa_sha512_raw"),
    (-53, "ed448_eddsa_shake256_raw"),
    (-48, "mldsa44_mldsa_raw"),
    (-49, "mldsa65_mldsa_raw"),
    (-50, "mldsa87_mldsa_raw"),
    (-56, "mldsa65_es384_raw"),
    (-57, "mldsa87_es384_raw"),
    (-59, "fndsa512_fndsa_raw"),
    (-60, "fndsa1024_fndsa_raw"),
    (-257, "rsassa_pkcsv15_sha256_raw"),
];

pub const ALL_PREVIEW_SIGN_ALGS: &[i64] = &[
    -9, -7, -51, -35, -52, -36, -8, -300, -301, -302, -65539, -65540, -65541,
];

/// Returns `(disabled_credential_algorithms, disabled_preview_sign_algorithms)` for a named preset.
pub fn preset_disabled_algorithms(preset: &str) -> Option<(Vec<i64>, Vec<i64>)> {
    let enabled_creds: &[i64] = match preset.trim().to_ascii_lowercase().as_str() {
        "all" => return Some((Vec::new(), Vec::new())),
        "classical" => &[-7, -35, -36, -47, -8, -53, -257],
        "pq" | "mldsa" => &[-48, -49, -50],
        "fido" | "fido_supported" => &[-7, -35, -36, -47, -8, -53, -257, -48, -49, -50],
        "composite" => &[-56, -57],
        "experimental" => &[-267, -268, -59, -60, -56, -57],
        _ => return None,
    };
    let disabled_creds: Vec<i64> = ALL_CRED_ALGS
        .iter()
        .map(|(alg, _)| *alg)
        .filter(|alg| !enabled_creds.contains(alg))
        .collect();
    Some((disabled_creds, Vec::new()))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Extracts the first base64 entry of `"attestationRootCertificates"` (the ML-DSA-87 MTC Root CA)
/// and the verbatim `"mtcTrustAnchors": [...]` JSON block from the embedded base MDS3 statement.
fn extract_base_mtc_parts() -> (Option<String>, Option<String>) {
    let mtc_root = BASE_MDS3_JSON
        .find("\"attestationRootCertificates\"")
        .and_then(|pos| {
            let rest = &BASE_MDS3_JSON[pos..];
            let open = rest.find('[')?;
            let after = &rest[open + 1..];
            let q1 = after.find('"')?;
            let body = &after[q1 + 1..];
            let q2 = body.find('"')?;
            Some(body[..q2].to_string())
        });

    let mtc_anchors = BASE_MDS3_JSON.find("\"mtcTrustAnchors\"").and_then(|pos| {
        let rest = &BASE_MDS3_JSON[pos..];
        let open = rest.find('[')?;
        let bytes = rest.as_bytes();
        let mut depth = 0i32;
        let mut in_str = false;
        let mut escape = false;
        for i in open..bytes.len() {
            let b = bytes[i];
            if in_str {
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(rest[open..=i].to_string());
                    }
                }
                _ => {}
            }
        }
        None
    });

    (mtc_root, mtc_anchors)
}

fn format_aaguid_uuid(hex_or_uuid: &str) -> (String, String) {
    let clean: String = hex_or_uuid
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let hex32 = if clean.len() == 32 {
        clean
    } else {
        "deadbeef000000000000deadbeef0000".to_string()
    };
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &hex32[0..8],
        &hex32[8..12],
        &hex32[12..16],
        &hex32[16..20],
        &hex32[20..32]
    );
    (uuid, hex32)
}

/// Generates a complete FIDO MDS3 MetadataStatement JSON string reflecting live authenticator state.
pub fn generate_mds3_metadata_json(
    snapshot: &AuthenticatorSnapshot,
    disabled_cred_algs: &[i64],
    disabled_ps_algs: &[i64],
    packed_cfg: PackedAttestationConfig,
) -> String {
    let (aaguid_uuid, aaguid_hex) = format_aaguid_uuid(&snapshot.aaguid);
    let fw_version = snapshot.firmware_version;

    let enabled_creds: Vec<(i64, &str)> = ALL_CRED_ALGS
        .iter()
        .copied()
        .filter(|(alg, _)| !disabled_cred_algs.contains(alg))
        .collect();

    let auth_algs_json = enabled_creds
        .iter()
        .map(|(_, name)| format!("    \"{name}\""))
        .collect::<Vec<_>>()
        .join(",\n");

    let getinfo_algs_json = enabled_creds
        .iter()
        .map(|(alg, _)| {
            format!("      {{\n        \"type\": \"public-key\",\n        \"alg\": {alg}\n      }}")
        })
        .collect::<Vec<_>>()
        .join(",\n");

    let any_ps_enabled = ALL_PREVIEW_SIGN_ALGS
        .iter()
        .any(|a| !disabled_ps_algs.contains(a));

    let mut extensions = vec![
        "hmac-secret",
        "hmac-secret-mc",
        "credProtect",
        "minPinLength",
        "credBlob",
        "largeBlobKey",
        "thirdPartyPayment",
    ];
    if any_ps_enabled {
        extensions.push("previewSign");
        extensions.push("previewSign7");
    }
    extensions.push("mtc-debug");
    let extensions_json = extensions
        .iter()
        .map(|e| format!("      \"{e}\""))
        .collect::<Vec<_>>()
        .join(",\n");

    // Attestation Root Certificates: [ML-DSA-87 MTC Root CA, active Classical Packed Root CA]
    let (mtc_root_opt, mtc_anchors_opt) = extract_base_mtc_parts();
    let (packed_root_der, _) = root_ca_cert_and_subject(packed_cfg.cert_sig);
    let packed_root_b64 = base64_encode(&packed_root_der);
    let mut roots: Vec<String> = Vec::new();
    if let Some(mtc_root) = mtc_root_opt {
        roots.push(mtc_root);
    }
    if !roots.contains(&packed_root_b64) {
        roots.push(packed_root_b64);
    }
    let roots_json = roots
        .iter()
        .map(|r| format!("    \"{r}\""))
        .collect::<Vec<_>>()
        .join(",\n");

    let mtc_anchors_section = match mtc_anchors_opt {
        Some(anchors) => format!("  \"mtcTrustAnchors\": {anchors},\n"),
        None => String::new(),
    };

    let remaining_rk = snapshot
        .max_resident_keys
        .saturating_sub(snapshot.resident_keys);
    let min_pin = snapshot.min_pin_length.max(4);
    let desc = format!(
        "Fidont Post-Quantum Authenticator (Packed Batch: {} / Root+Leaf: {}, {} algorithms enabled)",
        packed_cfg.batch_key.label(),
        packed_cfg.cert_sig.label(),
        enabled_creds.len()
    );

    format!(
        r#"{{
  "legalHeader": "Submission of this statement and retrieval and use of this statement indicates acceptance of the appropriate agreement located at https://fidoalliance.org/metadata/metadata-legal-terms/.",
  "aaguid": "{aaguid_uuid}",
  "description": "{desc}",
  "authenticatorVersion": {fw_version},
  "protocolFamily": "fido2",
  "schema": 3,
  "upv": [
    {{ "major": 1, "minor": 0 }},
    {{ "major": 1, "minor": 1 }},
    {{ "major": 1, "minor": 2 }},
    {{ "major": 1, "minor": 3 }}
  ],
  "authenticationAlgorithms": [
{auth_algs_json}
  ],
  "publicKeyAlgAndEncodings": [
    "ecc_x962_raw",
    "cose"
  ],
  "attestationTypes": [
    "basic_full",
    "basic_surrogate"
  ],
  "attestationFormats": [
    "mtc",
    "packed"
  ],
  "userVerificationDetails": [
    [
      {{ "userVerificationMethod": "presence_internal" }},
      {{
        "userVerificationMethod": "passcode_external",
        "caDesc": {{ "base": 10, "minLength": {min_pin}, "maxRetries": 8, "blockSlowdown": 0 }}
      }}
    ],
    [ {{ "userVerificationMethod": "presence_internal" }} ],
    [ {{ "userVerificationMethod": "none" }} ],
    [
      {{
        "userVerificationMethod": "passcode_external",
        "caDesc": {{ "base": 10, "minLength": {min_pin}, "maxRetries": 8, "blockSlowdown": 0 }}
      }}
    ]
  ],
  "keyProtection": [ "hardware" ],
  "matcherProtection": [ "on_chip" ],
  "cryptoStrength": 128,
  "attachmentHint": [ "external", "wired" ],
  "tcDisplay": [],
  "attestationRootCertificates": [
{roots_json}
  ],
{mtc_anchors_section}  "authenticatorGetInfo": {{
    "versions": [ "U2F_V2", "FIDO_2_0", "FIDO_2_1", "FIDO_2_3" ],
    "extensions": [
{extensions_json}
    ],
    "aaguid": "{aaguid_hex}",
    "options": {{
      "rk": true,
      "up": true,
      "uvAcfg": true,
      "alwaysUv": false,
      "credMgmt": true,
      "authnrCfg": true,
      "clientPin": {client_pin},
      "largeBlobs": true,
      "pinUvAuthToken": true,
      "setMinPINLength": true,
      "makeCredUvNotRqd": true,
      "ep": {ep},
      "perCredMgmtRO": true
    }},
    "maxMsgSize": 16384,
    "pinUvAuthProtocols": [ 2, 1 ],
    "maxCredentialIdLength": 241,
    "transports": [ "usb" ],
    "algorithms": [
{getinfo_algs_json}
    ],
    "maxSerializedLargeBlobArray": 2048,
    "forcePINChange": false,
    "minPINLength": {min_pin},
    "maxCredBlobLength": 32,
    "maxRPIDsForSetMinPINLength": 8,
    "remainingDiscoverableCredentials": {remaining_rk},
    "attestationFormats": [ "mtc", "packed" ],
    "authenticatorConfigCommands": [ 1, 2, 3 ],
    "encIdentifier": "",
    "encCredStoreState": "",
    "firmwareVersion": {fw_version}
  }}
}}
"#,
        client_pin = snapshot.pin_set,
        ep = snapshot.enterprise_enabled,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::{BatchKeyAlg, CertSigAlg};

    #[test]
    fn test_dynamic_mds3_metadata_filters_algorithms_and_updates_roots() {
        let mut snap = AuthenticatorSnapshot::default();
        snap.aaguid = "11223344556677889900aabbccddeeff".to_string();
        snap.firmware_version = 512;

        let (disabled_c, disabled_ps) = preset_disabled_algorithms("pq").unwrap();
        let cfg = PackedAttestationConfig {
            batch_key: BatchKeyAlg::MlDsa65,
            cert_sig: CertSigAlg::P384,
        };
        let json = generate_mds3_metadata_json(&snap, &disabled_c, &disabled_ps, cfg);
        assert!(json.contains("\"aaguid\": \"11223344-5566-7788-9900-aabbccddeeff\""));
        assert!(json.contains("\"authenticatorVersion\": 512"));
        assert!(json.contains("\"firmwareVersion\": 512"));
        assert!(json.contains("\"mldsa44_mldsa_raw\""));
        assert!(json.contains("\"mldsa65_mldsa_raw\""));
        assert!(json.contains("\"mldsa87_mldsa_raw\""));
        assert!(!json.contains("\"secp256r1_ecdsa_sha256_raw\""));
        assert!(!json.contains("\"fndsa512_fndsa_raw\""));
        assert!(json.contains("\"attestationRootCertificates\""));
        assert!(json.contains("\"mtcTrustAnchors\""));
    }
}
