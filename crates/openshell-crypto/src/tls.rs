// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Rustls adapter. Explicit configurations use this provider. Library callers
//! may retain an embedder's process default; that default is not attested here.

pub mod spiffe;

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use std::sync::Arc;

/// Construct the application's TLS provider without changing the process default.
#[must_use]
pub fn provider() -> CryptoProvider {
    crate::default_context().backend().tls_provider()
}

/// Ensure a provider is available, preserving a host application's existing choice.
///
/// Returns the actual installed provider, including when another thread wins the
/// installation race. Callers must not infer backend identity from this operation.
pub fn ensure_default_provider() -> &'static Arc<CryptoProvider> {
    if CryptoProvider::get_default().is_none() {
        let _ = provider().install_default();
    }
    CryptoProvider::get_default().expect("a crypto provider was installed")
}

/// Verification algorithms for custom TLS certificate verifiers.
#[must_use]
pub fn signature_verification_algorithms() -> WebPkiSupportedAlgorithms {
    configuration_provider().signature_verification_algorithms
}

/// Load a TLS signing key through the selected provider's key adapter.
pub fn any_supported_signing_key(
    key: &rustls::pki_types::PrivateKeyDer<'_>,
) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
    configuration_provider()
        .key_provider
        .load_private_key(key.clone_key())
}

/// Provider for `OpenShell` configurations.
///
/// An explicitly selected context
/// wins even if a dependency initialized Rustls first. Otherwise retain an
/// embedder's installed provider, preserving the existing library contract.
#[must_use]
pub fn configuration_provider() -> Arc<CryptoProvider> {
    if crate::explicitly_selected() {
        Arc::new(provider())
    } else {
        ensure_default_provider().clone()
    }
}

/// Fallible client builder using the same provider as key loading and verifiers.
///
/// Returns a configuration error if the selected provider has no usable cipher
/// suites or key-exchange groups. Does not change providers or protocol policy.
pub fn try_client_builder()
-> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    try_client_builder_with_protocol_versions(rustls::DEFAULT_VERSIONS)
}

/// Fallible client builder preserving an explicit protocol-version policy.
pub fn try_client_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ClientConfig::builder_with_provider(configuration_provider())
        .with_protocol_versions(versions)
}

/// Fallible server builder using the selected configuration provider.
///
/// Returns a configuration error if the selected provider has no usable cipher
/// suites or key-exchange groups. Does not change providers or protocol policy.
pub fn try_server_builder()
-> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    try_server_builder_with_protocol_versions(rustls::DEFAULT_VERSIONS)
}

/// Fallible server builder preserving an explicit protocol-version policy.
pub fn try_server_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(configuration_provider())
        .with_protocol_versions(versions)
}

/// Compatibility client builder. Use [`try_client_builder`] in runtime code.
///
/// # Panics
/// Panics if the selected provider cannot support the default protocol versions.
#[must_use]
pub fn client_builder() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    client_builder_with_protocol_versions(rustls::DEFAULT_VERSIONS)
}

/// Compatibility client builder preserving an explicit protocol-version policy.
/// Prefer [`try_client_builder_with_protocol_versions`] in runtime code.
///
/// # Panics
/// Panics if the selected provider cannot support the requested protocol versions.
#[must_use]
pub fn client_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    try_client_builder_with_protocol_versions(versions)
        .expect("selected TLS provider must support the requested protocol versions")
}

/// Compatibility server builder. Use [`try_server_builder`] in runtime code.
///
/// # Panics
/// Panics if the selected provider cannot support the default protocol versions.
#[must_use]
pub fn server_builder() -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier> {
    server_builder_with_protocol_versions(rustls::DEFAULT_VERSIONS)
}

/// Compatibility server builder preserving an explicit protocol-version policy.
/// Prefer [`try_server_builder_with_protocol_versions`] in runtime code.
///
/// # Panics
/// Panics if the selected provider cannot support the requested protocol versions.
#[must_use]
pub fn server_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier> {
    try_server_builder_with_protocol_versions(versions)
        .expect("selected TLS provider must support the requested protocol versions")
}

/// Constrain a copy of the selected provider for links whose peers `OpenShell` controls.
fn controlled_connection_provider() -> Result<Arc<CryptoProvider>, rustls::Error> {
    let configured = configuration_provider();
    let mut provider = (*configured).clone();
    provider.kx_groups = [
        rustls::NamedGroup::X25519MLKEM768,
        rustls::NamedGroup::secp384r1,
    ]
    .into_iter()
    .filter_map(|name| {
        configured
            .kx_groups
            .iter()
            .find(|group| group.name() == name)
            .copied()
    })
    .collect();
    if provider.kx_groups.is_empty() {
        return Err(rustls::Error::General(
            "selected provider has no key exchange for controlled OpenShell links".into(),
        ));
    }
    provider.cipher_suites.retain(|suite| {
        matches!(
            suite.suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        )
    });
    if provider.cipher_suites.is_empty() {
        return Err(rustls::Error::General(
            "selected provider has no cipher suite for controlled OpenShell links".into(),
        ));
    }
    Ok(Arc::new(provider))
}

/// Client builder for controlled peers using 256-bit AEAD ciphers and preferring
/// hybrid ML-KEM with P-384 fallback.
///
/// # Errors
/// Rejects a provider that has no supported controlled-link key exchange, ciphers or TLS versions.
/// The selected provider and the process default remain unchanged.
pub fn try_controlled_client_builder()
-> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    try_controlled_client_builder_with_protocol_versions(rustls::DEFAULT_VERSIONS)
}

/// Controlled-peer client builder preserving the caller's TLS-version policy.
///
/// # Errors
/// Rejects missing compatible key exchanges, ciphers or versions without choosing another provider.
pub fn try_controlled_client_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ClientConfig::builder_with_provider(controlled_connection_provider()?)
        .with_protocol_versions(versions)
}

/// Server builder for controlled peers using 256-bit AEAD ciphers and preferring
/// hybrid ML-KEM with P-384 fallback.
///
/// # Errors
/// Rejects a provider that has no supported controlled-link key exchange, ciphers or TLS versions.
/// The selected provider and the process default remain unchanged.
pub fn try_controlled_server_builder()
-> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    try_controlled_server_builder_with_protocol_versions(rustls::DEFAULT_VERSIONS)
}

/// Controlled-peer server builder preserving the caller's TLS-version policy.
///
/// # Errors
/// Rejects missing compatible key exchanges, ciphers or versions without choosing another provider.
pub fn try_controlled_server_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(controlled_connection_provider()?)
        .with_protocol_versions(versions)
}
