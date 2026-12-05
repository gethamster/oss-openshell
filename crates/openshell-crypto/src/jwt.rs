// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! JWT adapter preserving jsonwebtoken's algorithm binding and claims validation.
//! Existing process defaults are retained for compatibility with embedded users.

/// Sign claims without changing the caller's algorithm, headers, or key format.
pub fn encode<T: serde::Serialize>(
    header: &jsonwebtoken::Header,
    claims: &T,
    key: &jsonwebtoken::EncodingKey,
) -> jsonwebtoken::errors::Result<String> {
    crate::install_jwt_provider();
    jsonwebtoken::encode(header, claims, key)
}

/// Verify a token and all caller-specified claims constraints.
pub fn decode<T: serde::de::DeserializeOwned>(
    token: impl AsRef<[u8]>,
    key: &jsonwebtoken::DecodingKey,
    validation: &jsonwebtoken::Validation,
) -> jsonwebtoken::errors::Result<jsonwebtoken::TokenData<T>> {
    crate::install_jwt_provider();
    jsonwebtoken::decode(token, key, validation)
}

/// A public verification key with its algorithm bound by the SPKI key type and curve.
#[derive(Clone)]
pub struct VerificationKey {
    algorithm: jsonwebtoken::Algorithm,
    decoding_key: jsonwebtoken::DecodingKey,
    public_key: Vec<u8>,
}

impl VerificationKey {
    /// The only JWT algorithm accepted for this key.
    #[must_use]
    pub const fn algorithm(&self) -> jsonwebtoken::Algorithm {
        self.algorithm
    }

    /// The parsed public key for signature verification.
    #[must_use]
    pub const fn decoding_key(&self) -> &jsonwebtoken::DecodingKey {
        &self.decoding_key
    }

    /// Raw Ed25519 bytes or an uncompressed P-384 SEC1 point for public JWKS output.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }
}

/// Parse one SPKI public PEM key for internal JWT verification.
///
/// Ed25519 selects `EdDSA`; named-curve P-384 selects ES384. The selected JWT
/// backend verifies the signature and validates the public point on that curve.
///
/// # Errors
/// Rejects malformed, private, duplicate, unsupported or incorrectly sized keys.
pub fn verification_key_from_pem(pem: &[u8]) -> jsonwebtoken::errors::Result<VerificationKey> {
    use jsonwebtoken::{Algorithm, DecodingKey, errors::ErrorKind};
    use rustls::pki_types::pem::{PemObject, SectionKind};
    use x509_parser::{prelude::FromDer, x509::SubjectPublicKeyInfo};

    let invalid = || ErrorKind::InvalidKeyFormat;
    if pem.len() > 16 * 1024 {
        return Err(invalid().into());
    }
    let mut blocks = <(SectionKind, Vec<u8>)>::pem_slice_iter(pem);
    let Some(Ok((SectionKind::PublicKey, der))) = blocks.next() else {
        return Err(invalid().into());
    };
    if blocks.next().is_some() {
        return Err(invalid().into());
    }
    let (remainder, spki) = SubjectPublicKeyInfo::from_der(&der).map_err(|_| invalid())?;
    if !remainder.is_empty() || spki.subject_public_key.unused_bits != 0 {
        return Err(invalid().into());
    }
    let public_key = spki.subject_public_key.data.to_vec();
    let (algorithm, decoding_key) = match spki.algorithm.algorithm.to_id_string().as_str() {
        "1.3.101.112" if spki.algorithm.parameters.is_none() && public_key.len() == 32 => {
            (Algorithm::EdDSA, DecodingKey::from_ed_der(&public_key))
        }
        "1.2.840.10045.2.1"
            if spki
                .algorithm
                .parameters
                .as_ref()
                .is_some_and(|parameters| {
                    parameters
                        .as_oid()
                        .is_ok_and(|curve| curve.to_id_string() == "1.3.132.0.34")
                })
                && public_key.len() == 97
                && public_key[0] == 4 =>
        {
            (Algorithm::ES384, DecodingKey::from_ec_der(&public_key))
        }
        _ => return Err(invalid().into()),
    };
    Ok(VerificationKey {
        algorithm,
        decoding_key,
        public_key,
    })
}

/// Load an internal signing key and bind it to its matching public key and algorithm.
///
/// # Errors
/// Rejects unsupported curves, malformed keys and mismatched private/public pairs.
pub fn signing_key_from_pem(
    private_pem: &[u8],
    public_pem: &[u8],
) -> jsonwebtoken::errors::Result<(jsonwebtoken::Algorithm, jsonwebtoken::EncodingKey)> {
    use jsonwebtoken::{Algorithm, EncodingKey, errors::ErrorKind};

    let invalid = || ErrorKind::InvalidKeyFormat;
    if private_pem.len() > 16 * 1024 {
        return Err(invalid().into());
    }
    let private =
        crate::pki::KeyPair::from_pem(std::str::from_utf8(private_pem).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    let derived = verification_key_from_pem(private.public_key_pem().as_bytes())?;
    let public = verification_key_from_pem(public_pem)?;
    if derived.algorithm() != public.algorithm()
        || derived.public_key_bytes() != public.public_key_bytes()
    {
        return Err(invalid().into());
    }
    let algorithm = public.algorithm();
    let key = match algorithm {
        Algorithm::EdDSA => EncodingKey::from_ed_pem(private_pem)?,
        Algorithm::ES384 => EncodingKey::from_ec_pem(private_pem)?,
        _ => return Err(invalid().into()),
    };
    Ok((algorithm, key))
}
