// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(any(feature = "aws-lc", feature = "openssl"))]

mod common;

use common::handshake;
#[cfg(feature = "openssl")]
use openshell_crypto::{OpenSsl, ProtocolBackend};
use openshell_crypto::{pki, tls};
use std::sync::Arc;

#[cfg(feature = "openssl")]
#[test]
fn native_tls_library_is_available_for_linkage_check() {
    // The backend uses Rustls for TLS and libcrypto for primitives. Exercise
    // libssl explicitly so Linux's --as-needed linker retains both native
    // libraries for CI's dynamic-linkage assertion on this test executable.
    let _context = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls())
        .unwrap()
        .build();
}

fn init_backend() {
    #[cfg(feature = "openssl")]
    common::init_openssl();
    #[cfg(not(feature = "openssl"))]
    tls::ensure_default_provider();
}

fn leaf(
    ca: &pki::Certificate,
    ca_key: &pki::KeyPair,
    usage: rcgen::ExtendedKeyUsagePurpose,
) -> pki::CertifiedKey {
    let key_pair = pki::generate_keypair().unwrap();
    assert_eq!(key_pair.algorithm(), &rcgen::PKCS_ECDSA_P384_SHA384);
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.extended_key_usages = vec![usage];
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let cert = pki::signed_by(params, &key_pair, ca, ca_key).unwrap();
    pki::CertifiedKey { cert, key_pair }
}

#[test]
fn tls12_and_tls13_enforce_server_and_client_authentication() {
    init_backend();
    // An explicit empty protocol policy must not be replaced with defaults.
    assert!(tls::try_controlled_client_builder_with_protocol_versions(&[]).is_err());
    assert!(tls::try_controlled_server_builder_with_protocol_versions(&[]).is_err());
    #[cfg(feature = "openssl")]
    assert!(std::ptr::eq(
        tls::configuration_provider().secure_random,
        OpenSsl.tls_provider().secure_random
    ));
    let ca_key = pki::generate_keypair().unwrap();
    assert_eq!(ca_key.algorithm(), &rcgen::PKCS_ECDSA_P384_SHA384);
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca = pki::self_signed(params, &ca_key).unwrap();
    let server_key = leaf(&ca, &ca_key, rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let client_key = leaf(&ca, &ca_key, rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            tls::configuration_provider(),
        )
        .build()
        .unwrap();
        let server = tls::try_controlled_server_builder_with_protocol_versions(&[version])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server_key.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(
                    server_key.key_pair.serialize_der().unwrap(),
                )
                .into(),
            )
            .unwrap();
        let client = tls::try_controlled_client_builder_with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(
                vec![client_key.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(
                    client_key.key_pair.serialize_der().unwrap(),
                )
                .into(),
            )
            .unwrap();
        let expected_group = if version.version == rustls::ProtocolVersion::TLSv1_3
            && client
                .crypto_provider()
                .kx_groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768)
        {
            rustls::NamedGroup::X25519MLKEM768
        } else {
            rustls::NamedGroup::secp384r1
        };
        let (negotiated_client, negotiated_server) =
            handshake(client.clone(), server.clone(), "localhost").unwrap();
        assert_eq!(
            negotiated_client
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            expected_group
        );
        assert_eq!(
            negotiated_server
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            expected_group
        );
        assert!(matches!(
            handshake(client, server.clone(), "wrong.example"),
            Err(rustls::Error::InvalidCertificate(_))
        ));
        let anonymous = tls::try_controlled_client_builder_with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        assert!(matches!(
            handshake(anonymous, server.clone(), "localhost"),
            Err(rustls::Error::NoCertificatesPresented)
        ));
        let untrusted = tls::try_controlled_client_builder_with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert!(matches!(
            handshake(untrusted, server.clone(), "localhost"),
            Err(rustls::Error::InvalidCertificate(_))
        ));
        let stranger = pki::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let unauthorized = tls::try_controlled_client_builder_with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(
                vec![stranger.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(
                    stranger.key_pair.serialize_der().unwrap(),
                )
                .into(),
            )
            .unwrap();
        assert!(matches!(
            handshake(unauthorized, server, "localhost"),
            Err(rustls::Error::InvalidCertificate(_))
        ));
    }
}

#[test]
fn certificate_default_preserves_imported_keys_and_jwt_algorithm() {
    init_backend();
    let original = pki::generate_keypair_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let restored = pki::KeyPair::from_pem(&original.serialize_pem().unwrap()).unwrap();
    assert_eq!(restored.algorithm(), &rcgen::PKCS_ECDSA_P256_SHA256);
    assert_eq!(restored.public_key_der(), original.public_key_der());
    assert_eq!(
        pki::generate_jwt_keypair().unwrap().algorithm(),
        &rcgen::PKCS_ED25519
    );
    let generated = pki::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    assert_eq!(
        generated.key_pair.algorithm(),
        &rcgen::PKCS_ECDSA_P384_SHA384
    );
}

#[test]
fn controlled_links_accept_256_bit_aead_and_reject_aes128() {
    init_backend();
    let certificate = pki::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        tls::configuration_provider(),
    )
    .build()
    .unwrap();
    let private_key = || {
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.key_pair.serialize_der().unwrap())
            .into()
    };
    let original = tls::configuration_provider();
    for (version, suites) in [
        (
            &rustls::version::TLS13,
            [
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            ],
        ),
        (
            &rustls::version::TLS12,
            [
                rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ],
        ),
    ] {
        for (index, suite) in suites.into_iter().enumerate() {
            let mut provider = (*original).clone();
            provider
                .cipher_suites
                .retain(|candidate| candidate.suite() == suite);
            if provider.cipher_suites.is_empty() && index == 1 {
                // Some OpenSSL configurations do not offer ChaCha20.
                continue;
            }
            assert_eq!(provider.cipher_suites.len(), 1, "missing {suite:?}");
            provider
                .kx_groups
                .retain(|group| group.name() == rustls::NamedGroup::secp384r1);
            let provider = Arc::new(provider);
            let peer_client = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_client_auth_cert(vec![certificate.cert.der().clone()], private_key())
                .unwrap();
            let peer_server = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_client_cert_verifier(verifier.clone())
                .with_single_cert(vec![certificate.cert.der().clone()], private_key())
                .unwrap();
            let controlled_client =
                tls::try_controlled_client_builder_with_protocol_versions(&[version])
                    .unwrap()
                    .with_root_certificates(roots.clone())
                    .with_client_auth_cert(vec![certificate.cert.der().clone()], private_key())
                    .unwrap();
            let controlled_server =
                tls::try_controlled_server_builder_with_protocol_versions(&[version])
                    .unwrap()
                    .with_client_cert_verifier(verifier.clone())
                    .with_single_cert(vec![certificate.cert.der().clone()], private_key())
                    .unwrap();
            for result in [
                handshake(peer_client, controlled_server, "localhost"),
                handshake(controlled_client, peer_server, "localhost"),
            ] {
                if index == 2 {
                    assert!(
                        result.is_err(),
                        "AES128 must not negotiate on a controlled link"
                    );
                } else {
                    let (client, server) = result.unwrap();
                    assert_eq!(client.negotiated_cipher_suite().unwrap().suite(), suite);
                    assert_eq!(server.negotiated_cipher_suite().unwrap().suite(), suite);
                }
            }
        }
    }
    assert_eq!(
        tls::configuration_provider().cipher_suites,
        original.cipher_suites,
        "controlled builders must not change the selected provider"
    );
}

#[test]
fn controlled_links_reject_small_curves_and_fall_back_to_p384() {
    init_backend();
    let certificate = pki::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        tls::configuration_provider(),
    )
    .build()
    .unwrap();
    let private_key = || {
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.key_pair.serialize_der().unwrap())
            .into()
    };
    let original = tls::configuration_provider();
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let strong_client = || {
            tls::try_controlled_client_builder_with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_client_auth_cert(vec![certificate.cert.der().clone()], private_key())
                .unwrap()
        };
        let strong_server = || {
            tls::try_controlled_server_builder_with_protocol_versions(&[version])
                .unwrap()
                .with_client_cert_verifier(verifier.clone())
                .with_single_cert(vec![certificate.cert.der().clone()], private_key())
                .unwrap()
        };
        for group in [
            rustls::NamedGroup::X25519,
            rustls::NamedGroup::secp256r1,
            rustls::NamedGroup::secp384r1,
        ] {
            let mut provider = (*original).clone();
            provider
                .kx_groups
                .retain(|candidate| candidate.name() == group);
            if provider.kx_groups.is_empty() {
                continue;
            }
            let provider = Arc::new(provider);
            let peer_client = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_client_auth_cert(vec![certificate.cert.der().clone()], private_key())
                .unwrap();
            let peer_server = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_client_cert_verifier(verifier.clone())
                .with_single_cert(vec![certificate.cert.der().clone()], private_key())
                .unwrap();
            for result in [
                handshake(peer_client, strong_server(), "localhost"),
                handshake(strong_client(), peer_server, "localhost"),
            ] {
                if group == rustls::NamedGroup::secp384r1 {
                    let (client, server) = result.expect("P-384 remains a supported fallback");
                    assert_eq!(
                        client.negotiated_key_exchange_group().unwrap().name(),
                        group
                    );
                    assert_eq!(
                        server.negotiated_key_exchange_group().unwrap().name(),
                        group
                    );
                } else {
                    assert!(
                        result.is_err(),
                        "bare {group:?} must not negotiate on a controlled link"
                    );
                }
            }
        }
    }
    assert_eq!(
        tls::configuration_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect::<Vec<_>>(),
        original
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect::<Vec<_>>()
    );
}
