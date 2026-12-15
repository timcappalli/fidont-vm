//! Vendor command `0x40` for `tools/configure.py` provisioning (AAGUID, batch/enterprise/MTC certs).

use crate::env::PiEnv;
use core::convert::TryFrom;
use opensk::api::persist::{AAGUID_LENGTH, Attestation, AttestationId, Persist};
use opensk::ctap::data_formats::{
    extract_array, extract_byte_string, extract_integer, extract_map, extract_unsigned,
};
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use opensk::ctap::{Channel, cbor_read, cbor_write};
use sk_cbor::{Value, cbor_map_options, destructure_cbor_map};

const VENDOR_COMMAND_CONFIGURE: u8 = 0x40;

pub fn process_vendor_command(env: &mut PiEnv, bytes: &[u8], channel: Channel) -> Option<Vec<u8>> {
    if bytes.is_empty() || bytes[0] != VENDOR_COMMAND_CONFIGURE {
        return None;
    }
    process_cbor(env, &bytes[1..], channel).unwrap_or_else(|e| Some(vec![e as u8]))
}

fn process_cbor(
    env: &mut PiEnv,
    cbor_bytes: &[u8],
    channel: Channel,
) -> CtapResult<Option<Vec<u8>>> {
    let decoded_cbor = cbor_read(cbor_bytes)?;
    let params = VendorConfigureParameters::try_from(decoded_cbor)?;
    let response = process_vendor_configure(env, params, channel)?;
    Ok(Some(encode_cbor(response.into())))
}

fn encode_cbor(value: Value) -> Vec<u8> {
    let mut response_vec = vec![Ctap2StatusCode::CTAP2_OK as u8];
    if cbor_write(value, &mut response_vec).is_err() {
        vec![Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR as u8]
    } else {
        response_vec
    }
}

#[derive(Debug, PartialEq, Eq)]
struct VendorConfigureParameters {
    aaguid: Option<[u8; AAGUID_LENGTH]>,
    attestation_material: Option<Attestation>,
    cert_append: Option<Vec<u8>>,
    attestation_id: Option<AttestationId>,
    disabled_credential_algorithms: Option<Vec<i64>>,
    disabled_preview_sign_algorithms: Option<Vec<i64>>,
}

impl TryFrom<Value> for VendorConfigureParameters {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                0x01 => aaguid,
                0x02 => attestation_material,
                0x03 => cert_append,
                0x04 => attestation_id,
                0x05 => disabled_credential_algorithms,
                0x06 => disabled_preview_sign_algorithms,
            } = extract_map(cbor_value)?;
        }
        let aaguid = aaguid.map(extract_byte_string).transpose()?;
        let aaguid = aaguid
            .map(<[u8; AAGUID_LENGTH]>::try_from)
            .transpose()
            .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
        let attestation_material = attestation_material
            .map(Attestation::try_from)
            .transpose()?;
        let cert_append = cert_append.map(extract_byte_string).transpose()?;
        let attestation_id = match attestation_id {
            Some(val) => {
                let id_u64 = extract_unsigned(val)?;
                let id_u8 = u8::try_from(id_u64)
                    .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
                Some(
                    AttestationId::try_from(id_u8)
                        .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?,
                )
            }
            None => None,
        };
        let disabled_credential_algorithms = match disabled_credential_algorithms {
            Some(val) => {
                let arr = extract_array(val)?;
                let mut algs = Vec::with_capacity(arr.len());
                for item in arr {
                    algs.push(extract_integer(item)?);
                }
                Some(algs)
            }
            None => None,
        };
        let disabled_preview_sign_algorithms = match disabled_preview_sign_algorithms {
            Some(val) => {
                let arr = extract_array(val)?;
                let mut algs = Vec::with_capacity(arr.len());
                for item in arr {
                    algs.push(extract_integer(item)?);
                }
                Some(algs)
            }
            None => None,
        };
        Ok(VendorConfigureParameters {
            aaguid,
            attestation_material,
            cert_append,
            attestation_id,
            disabled_credential_algorithms,
            disabled_preview_sign_algorithms,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct VendorConfigureResponse {
    cert_programmed: bool,
    pkey_programmed: bool,
    aaguid_programmed: bool,
}

impl From<VendorConfigureResponse> for Value {
    fn from(vendor_response: VendorConfigureResponse) -> Self {
        let VendorConfigureResponse {
            cert_programmed,
            pkey_programmed,
            aaguid_programmed,
        } = vendor_response;

        cbor_map_options! {
            0x01 => cert_programmed,
            0x02 => pkey_programmed,
            0x03 => aaguid_programmed,
        }
    }
}

fn process_vendor_configure(
    env: &mut PiEnv,
    params: VendorConfigureParameters,
    channel: Channel,
) -> CtapResult<VendorConfigureResponse> {
    opensk::ctap::check_user_presence(env, channel)?;

    env.edit_image(|image| {
        let attestation_id = params.attestation_id.unwrap_or(AttestationId::Batch);
        let existing_attestation = image.get_attestation(attestation_id)?;
        let has_existing_attestation = existing_attestation.is_some();
        let has_existing_aaguid = image.find(opensk::api::persist::keys::AAGUID)?.is_some();

        let mut response = VendorConfigureResponse {
            cert_programmed: has_existing_attestation,
            pkey_programmed: has_existing_attestation,
            aaguid_programmed: has_existing_aaguid,
        };

        if let Some(data) = params.attestation_material {
            if has_existing_attestation {
                image.set_attestation(attestation_id, None)?;
            }
            image.set_attestation(attestation_id, Some(&data))?;
            if attestation_id == AttestationId::Enterprise {
                image.insert(opensk::api::persist::keys::ENTERPRISE_ATTESTATION, &[])?;
            }
            response.cert_programmed = true;
            response.pkey_programmed = true;
        }

        if let Some(extra_cert_bytes) = params.cert_append {
            let mut current = image
                .read_attestation_certificate_for_id(attestation_id)?
                .ok_or(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
            current.extend_from_slice(&extra_cert_bytes);
            image.write_attestation_certificate_for_id(attestation_id, Some(&current))?;
            response.cert_programmed = true;
        }

        if attestation_id == AttestationId::Batch {
            let current = image.get_attestation(attestation_id)?;
            if current.as_ref().map(|v| &v.certificate)
                != existing_attestation.as_ref().map(|v| &v.certificate)
            {
                crate::attestation::clear_profile(image)?;
            }
        }
        if let Some(aaguid_bytes) = params.aaguid {
            if image.aaguid()? != aaguid_bytes {
                crate::attestation::clear_profile(image)?;
            }
            image.set_aaguid(&aaguid_bytes)?;
            response.aaguid_programmed = true;
        }

        if let Some(algs) = params.disabled_credential_algorithms {
            let algs = crate::env::normalize_disabled(algs, false)
                .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
            crate::env::validate_credentials(&algs)?;
            image.set_disabled_credential_algorithms(&algs)?;
        }
        if let Some(algs) = params.disabled_preview_sign_algorithms {
            let algs = crate::env::normalize_disabled(algs, true)
                .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
            image.set_disabled_preview_sign_algorithms(&algs)?;
        }
        Ok(response)
    })
}
