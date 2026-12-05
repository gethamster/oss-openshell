// SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
// SPDX-License-Identifier: Apache-2.0
#![cfg(any(feature = "aws-lc", feature = "openssl"))]
#[allow(dead_code)]
mod common;
use openshell_crypto::{jwt, pki};

#[test]
fn internal_signing_keys_require_matching_pairs_and_bind_the_algorithm() {
    #[cfg(feature = "openssl")]
    common::init_openssl();
    for key in [
        pki::generate_jwt_keypair().unwrap(),
        pki::generate_keypair().unwrap(),
    ] {
        let private = key.serialize_pem().unwrap();
        let public = key.public_key_pem();
        let verification = jwt::verification_key_from_pem(public.as_bytes()).unwrap();
        let (algorithm, signing) =
            jwt::signing_key_from_pem(private.as_bytes(), public.as_bytes()).unwrap();
        assert_eq!(algorithm, verification.algorithm());
        let token = jwt::encode(
            &jsonwebtoken::Header::new(algorithm),
            &serde_json::json!({"exp":4000000000_u64}),
            &signing,
        )
        .unwrap();
        jwt::decode::<serde_json::Value>(
            &token,
            verification.decoding_key(),
            &jsonwebtoken::Validation::new(algorithm),
        )
        .unwrap();
        let other = pki::generate_keypair().unwrap();
        assert!(
            jwt::signing_key_from_pem(private.as_bytes(), other.public_key_pem().as_bytes())
                .is_err()
        );
    }
    let unsupported = pki::generate_keypair_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    assert!(
        jwt::signing_key_from_pem(
            unsupported.serialize_pem().unwrap().as_bytes(),
            unsupported.public_key_pem().as_bytes()
        )
        .is_err()
    );
}

#[test]
fn internal_verification_keys_bind_algorithms_and_reject_other_curves_and_formats() {
    #[cfg(feature = "openssl")]
    common::init_openssl();
    for (key, algorithm) in [
        (
            pki::generate_jwt_keypair().unwrap(),
            jsonwebtoken::Algorithm::EdDSA,
        ),
        (
            pki::generate_keypair().unwrap(),
            jsonwebtoken::Algorithm::ES384,
        ),
    ] {
        let public = key.public_key_pem();
        let parsed = jwt::verification_key_from_pem(public.as_bytes()).unwrap();
        assert_eq!(parsed.algorithm(), algorithm);
        assert_eq!(
            parsed.public_key_bytes().len(),
            if algorithm == jsonwebtoken::Algorithm::EdDSA {
                32
            } else {
                97
            }
        );
        assert!(jwt::verification_key_from_pem(key.serialize_pem().unwrap().as_bytes()).is_err());
        assert!(jwt::verification_key_from_pem(format!("{public}{public}").as_bytes()).is_err());
        let mut header = jsonwebtoken::Header::new(algorithm);
        let claims = serde_json::json!({"sub":"test", "exp":4000000000_u64});
        let signing = if algorithm == jsonwebtoken::Algorithm::EdDSA {
            jsonwebtoken::EncodingKey::from_ed_pem(key.serialize_pem().unwrap().as_bytes()).unwrap()
        } else {
            jsonwebtoken::EncodingKey::from_ec_pem(key.serialize_pem().unwrap().as_bytes()).unwrap()
        };
        let token = jwt::encode(&header, &claims, &signing).unwrap();
        let validation = jsonwebtoken::Validation::new(parsed.algorithm());
        assert!(
            jwt::decode::<serde_json::Value>(&token, parsed.decoding_key(), &validation).is_ok()
        );
        header.alg = jsonwebtoken::Algorithm::HS384;
        let confused = jwt::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(public.as_bytes()),
        )
        .unwrap();
        assert!(
            jwt::decode::<serde_json::Value>(&confused, parsed.decoding_key(), &validation)
                .is_err()
        );
    }
    let ec = pki::generate_keypair().unwrap();
    let public = jwt::verification_key_from_pem(ec.public_key_pem().as_bytes()).unwrap();
    let mut malformed = ec.public_key_der();
    malformed.push(0);
    assert!(
        jwt::verification_key_from_pem(
            pem::encode(&pem::Pem::new("PUBLIC KEY", malformed)).as_bytes()
        )
        .is_err()
    );
    let mut off_curve = ec.public_key_der();
    let point_start = off_curve.len() - 97;
    assert_eq!(off_curve[point_start], 4);
    off_curve[point_start + 1..].fill(0);
    let off_curve = jwt::verification_key_from_pem(
        pem::encode(&pem::Pem::new("PUBLIC KEY", off_curve)).as_bytes(),
    )
    .unwrap();
    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES384);
    let claims = serde_json::json!({"sub":"test", "exp":4000000000_u64});
    let token = jwt::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_ec_pem(ec.serialize_pem().unwrap().as_bytes()).unwrap(),
    )
    .unwrap();
    let validation = jsonwebtoken::Validation::new(public.algorithm());
    assert!(
        jwt::decode::<serde_json::Value>(&token, off_curve.decoding_key(), &validation).is_err()
    );
    let small = pki::generate_keypair_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    assert!(jwt::verification_key_from_pem(small.public_key_pem().as_bytes()).is_err());
    assert!(jwt::verification_key_from_pem(b"not a PEM key").is_err());
}
