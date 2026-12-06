// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Gateway-minted JWT signing-key generation.
//!
//! The gateway mints per-sandbox identity tokens (see PR 2 of the
//! per-sandbox identity series, issue #1354) signed with an Ed25519 or
//! P-384 keypair generated once at initialization and persisted alongside
//! the existing PKI bundle. New installations use Ed25519 unless their
//! sandbox runtimes verify P-384 (see `pki::JwtKeyAlgorithm`). The signing key never leaves the gateway; the
//! public key plus a stable `kid` are consumed by the gateway's own
//! validator and any future external verifiers.

use miette::{IntoDiagnostic, Result, WrapErr};

/// All PEM-encoded material needed to mint and validate sandbox JWTs.
///
/// The signing key stays in the gateway process. The public key is shared
/// across gateway replicas (so any replica can validate a JWT minted by
/// any other replica). The `kid` is published in every minted JWT's
/// header so the validator can pick the right key after a future rotation.
pub struct JwtKeyMaterial {
    /// PKCS#8 PEM-encoded Ed25519 or P-384 private key.
    pub signing_key_pem: String,
    /// `SubjectPublicKeyInfo` PEM-encoded matching public key.
    pub public_key_pem: String,
    /// Stable identifier derived from the public key (SHA-256 hex prefix).
    /// Embedded in every minted JWT's `kid` header so future rotation can
    /// be performed in-place by adding a second key without breaking
    /// in-flight tokens.
    pub kid: String,
}

/// Generate an Ed25519 JWT signing key, which every sandbox runtime verifies.
///
/// Output PEM is in the formats `jsonwebtoken` consumes via
/// `EncodingKey::from_ed_pem` (signing) and `DecodingKey::from_ed_pem`
/// (validation), so the gateway can round-trip its own tokens with no
/// further conversion.
pub fn generate_jwt_key() -> Result<JwtKeyMaterial> {
    let keypair = openshell_crypto::pki::generate_jwt_keypair()
        .into_diagnostic()
        .wrap_err("failed to generate Ed25519 JWT signing key")?;
    key_material(keypair)
}

/// Generate a P-384 signing key for installations whose sandbox runtimes verify it.
///
/// # Errors
/// Returns an error when the configured cryptography backend cannot create a key.
pub fn generate_p384_jwt_key() -> Result<JwtKeyMaterial> {
    let keypair = openshell_crypto::pki::generate_keypair()
        .into_diagnostic()
        .wrap_err("failed to generate P-384 JWT signing key")?;
    key_material(keypair)
}

fn key_material(keypair: openshell_crypto::pki::KeyPair) -> Result<JwtKeyMaterial> {
    let signing_key_pem = keypair.serialize_pem().into_diagnostic()?;
    let public_key_pem = keypair.public_key_pem();
    let kid = kid_from_public_key_der(&keypair.public_key_der())?;
    Ok(JwtKeyMaterial {
        signing_key_pem,
        public_key_pem,
        kid,
    })
}

/// Stable `kid` derived from the SHA-256 of the public-key DER.
///
/// First 16 bytes hex-encoded — collision-resistant for the small N of
/// signing keys a single deployment ever has, while staying short enough
/// to keep JWT headers compact.
fn kid_from_public_key_der(public_key_der: &[u8]) -> Result<String> {
    let digest = openshell_crypto::sha256(public_key_der)
        .into_diagnostic()
        .wrap_err("failed to derive JWT signing key ID")?;
    Ok(hex_encode_prefix(&digest, 16))
}

fn hex_encode_prefix(bytes: &[u8], n: usize) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(n * 2);
    for byte in bytes.iter().take(n) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p384_generation_binds_the_private_key_to_a_p384_public_key() {
        use x509_parser::{pem::parse_x509_pem, prelude::FromDer, x509::SubjectPublicKeyInfo};
        let material = generate_p384_jwt_key().unwrap();
        let (_, pem) = parse_x509_pem(material.public_key_pem.as_bytes()).unwrap();
        let (_, public) = SubjectPublicKeyInfo::from_der(&pem.contents).unwrap();
        assert_eq!(
            public
                .algorithm
                .parameters
                .as_ref()
                .unwrap()
                .as_oid()
                .unwrap()
                .to_id_string(),
            "1.3.132.0.34"
        );
        openshell_crypto::jwt::signing_key_from_pem(
            material.signing_key_pem.as_bytes(),
            material.public_key_pem.as_bytes(),
        )
        .unwrap();
    }

    #[test]
    fn generate_jwt_key_produces_parseable_pem() {
        let material = generate_jwt_key().expect("generate_jwt_key");
        assert!(material.signing_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(material.public_key_pem.contains("BEGIN PUBLIC KEY"));
        assert_eq!(material.kid.len(), 32, "kid is 16 bytes hex-encoded");
        assert!(material.kid.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn kid_is_stable_for_identical_public_keys() {
        // Same input -> same kid. Hash of a fixed byte string.
        let kid_a = kid_from_public_key_der(b"abc").unwrap();
        let kid_b = kid_from_public_key_der(b"abc").unwrap();
        assert_eq!(kid_a, kid_b);
    }

    #[test]
    fn kid_differs_for_different_public_keys() {
        let kid_a = kid_from_public_key_der(b"first").unwrap();
        let kid_b = kid_from_public_key_der(b"second").unwrap();
        assert_ne!(kid_a, kid_b);
    }

    #[test]
    fn generated_keys_are_unique() {
        let a = generate_jwt_key().expect("generate_jwt_key");
        let b = generate_jwt_key().expect("generate_jwt_key");
        assert_ne!(
            a.kid, b.kid,
            "fresh keypairs must produce distinct public keys"
        );
        assert_ne!(a.signing_key_pem, b.signing_key_pem);
    }
}
