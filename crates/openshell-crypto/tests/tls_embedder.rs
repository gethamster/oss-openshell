// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "aws-lc")]

#[test]
fn library_initialization_preserves_embedder_policy() {
    // Separate test executable: process-default state cannot leak from other tests.
    let mut host = openshell_crypto::tls::provider();
    host.cipher_suites.truncate(1);
    host.kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    host.install_default().unwrap();
    let installed = openshell_crypto::tls::ensure_default_provider();
    assert_eq!(installed.cipher_suites.len(), 1);
    assert!(openshell_crypto::tls::provider().cipher_suites.len() > 1);
    let client = openshell_crypto::tls::client_builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    assert!(std::sync::Arc::ptr_eq(client.crypto_provider(), installed));
    assert!(openshell_crypto::tls::try_controlled_client_builder().is_err());
    assert!(openshell_crypto::tls::try_controlled_server_builder().is_err());
    assert_eq!(installed.kx_groups.len(), 1);
    assert_eq!(installed.kx_groups[0].name(), rustls::NamedGroup::X25519);
}
