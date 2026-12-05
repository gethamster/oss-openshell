// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "aws-lc")]

#[test]
fn controlled_links_reject_weak_embedder_ciphers_without_replacing_provider() {
    // A separate executable isolates Rustls's process-default provider.
    let mut host = openshell_crypto::tls::provider();
    host.cipher_suites
        .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    host.kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::secp384r1);
    assert_eq!(host.cipher_suites.len(), 1);
    assert_eq!(host.kx_groups.len(), 1);
    host.install_default().unwrap();
    let installed = openshell_crypto::tls::ensure_default_provider();
    assert!(openshell_crypto::tls::try_controlled_client_builder().is_err());
    assert!(openshell_crypto::tls::try_controlled_server_builder().is_err());
    let generic = openshell_crypto::tls::try_client_builder()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    assert!(std::sync::Arc::ptr_eq(generic.crypto_provider(), installed));
    assert_eq!(installed.cipher_suites.len(), 1);
    assert_eq!(
        installed.cipher_suites[0].suite(),
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
    );
}
