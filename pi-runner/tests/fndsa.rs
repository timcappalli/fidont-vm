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
    for (algorithm, size) in [
        (SignatureAlgorithm::FnDsa512, 666),
        (SignatureAlgorithm::FnDsa1024, 1280),
    ] {
        let key = PrivateKey::new(&mut env, algorithm);
        let restored = PrivateKey::<PiEnv>::from_cbor(key.to_cbor()).unwrap();
        assert_eq!(key.get_pub_key().unwrap(), restored.get_pub_key().unwrap());
        let first = key.sign_and_encode(env.rng(), b"Pi test").unwrap();
        let second = restored.sign_and_encode(env.rng(), b"Pi test").unwrap();
        assert_eq!((first.len(), second.len()), (size, size));
        assert_ne!(first, second);
    }
}
