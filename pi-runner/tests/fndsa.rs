// SPDX-License-Identifier: Apache-2.0
use fidont_pi::{
    control::{ControlState, UpMode},
    env::PiEnv,
    hid::{MemoryHidTransport, SharedHid},
};
use opensk::{
    api::{crypto::fndsa, private_key::PrivateKey},
    ctap::data_formats::SignatureAlgorithm,
    env::Env,
};
use std::sync::Arc;

#[test]
fn fndsa_pi_rng_and_credential_roundtrip() {
    let control = Arc::new(ControlState::new(
        UpMode::Auto,
        0,
        false,
        "/bin/false".into(),
    ));
    let mut env = PiEnv::new(
        None,
        SharedHid::new(MemoryHidTransport::default()),
        control.clone(),
    )
    .unwrap();
    let status = control.status_json();
    assert!(status.contains(&format!(
        r#""fndsa_float_profile":"{}""#,
        fndsa::FLOAT_PROFILE
    )));
    assert!(status.contains(&format!(r#""fndsa_self_check":{}"#, fndsa::SELF_CHECK)));
    assert!(status.contains(&format!(r#""fndsa_backend":"{}""#, fndsa::BACKEND)));
    assert!(status.contains(r#""fndsa_keygen_version":1"#));
    let validation = if fndsa::SELF_CHECK {
        "verify-before-return"
    } else {
        "unchecked"
    };
    assert!(status.contains(&format!(r#""fndsa_validation":"{validation}""#)));
    for (algorithm, size) in [
        (SignatureAlgorithm::FnDsa512, 666),
        (SignatureAlgorithm::FnDsa1024, 1280),
    ] {
        let key = PrivateKey::try_new(&mut env, algorithm).unwrap();
        let restored = PrivateKey::<PiEnv>::from_cbor(key.to_cbor()).unwrap();
        assert_eq!(key.get_pub_key().unwrap(), restored.get_pub_key().unwrap());
        let first = key.sign_and_encode(env.rng(), b"Pi test").unwrap();
        let second = restored.sign_and_encode(env.rng(), b"Pi test").unwrap();
        assert_eq!((first.len(), second.len()), (size, size));
        assert_ne!(first, second);
    }
}

#[test]
fn fndsa_wrapped_credentials_survive_store_reopen() {
    use opensk::api::key_store::{CBOR_CREDENTIAL_ID_SIZE, CredentialSource, KeyStore};
    use std::fs;
    let dir = std::env::temp_dir().join(format!("fidont-fndsa-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let reopen = || {
        PiEnv::new(
            Some(dir.join("store.bin")),
            SharedHid::new(MemoryHidTransport::default()),
            Arc::new(ControlState::new(
                UpMode::Auto,
                0,
                false,
                "/bin/false".into(),
            )),
        )
        .unwrap()
    };
    for alg in [SignatureAlgorithm::FnDsa512, SignatureAlgorithm::FnDsa1024] {
        let mut env = reopen();
        let key = PrivateKey::try_new(&mut env, alg).unwrap();
        let pk = key.get_pub_key().unwrap();
        let id = env
            .key_store()
            .wrap_credential(CredentialSource {
                wrapped_private_key: key.to_cbor(),
                rp_id_hash: [7; 32],
                cred_protect_policy: None,
                cred_blob: None,
                third_party_payment: false,
            })
            .unwrap();
        assert_eq!(id.len(), CBOR_CREDENTIAL_ID_SIZE);
        drop(key);
        drop(env);
        let mut fresh = reopen();
        let source = fresh
            .key_store()
            .unwrap_credential(&id, &[7; 32])
            .unwrap()
            .unwrap();
        let key = PrivateKey::<PiEnv>::from_cbor(source.wrapped_private_key).unwrap();
        assert_eq!(key.get_pub_key().unwrap(), pk);
        key.sign_and_encode(fresh.rng(), b"after restart").unwrap();
    }
    fs::remove_file(dir.join("store.bin")).unwrap();
    fs::remove_dir_all(dir).unwrap();
}
