// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Immutable gateway CA snapshot used by one provision or stopped restart.
use crate::config::PodmanComputeConfig;
use openshell_core::ComputeDriverError;
use sha2::{Digest, Sha256};

pub const GENERATION_LABEL: &str = "openshell.ai/gateway-ca-generation";
const PREFIX: &str = "openshell-tls-ca-";

pub struct GatewayCa {
    pub pem: Vec<u8>,
    pub generation: String,
}

impl GatewayCa {
    pub async fn read(config: &PodmanComputeConfig) -> Result<Option<Self>, ComputeDriverError> {
        let Some(path) = config.guest_tls_ca.as_ref() else {
            return Ok(None);
        };
        let pem = tokio::fs::read(path).await.map_err(|_| {
            ComputeDriverError::Precondition("cannot read gateway CA bundle".into())
        })?;
        if pem.is_empty() || pem.len() > 1024 * 1024 {
            return Err(ComputeDriverError::Precondition(
                "gateway CA bundle is empty or exceeds its size bound".into(),
            ));
        }
        let generation = format!("sha256:{:x}", Sha256::digest(&pem));
        Ok(Some(Self { pem, generation }))
    }

    pub fn secret_name(&self, sandbox_id: &str) -> String {
        format!("{PREFIX}{sandbox_id}-{}", &self.generation[7..])
    }
}

pub fn generation(ca: Option<&GatewayCa>) -> &str {
    ca.map_or("none", |ca| ca.generation.as_str())
}

pub fn belongs_to(name: &str, sandbox_id: &str) -> bool {
    let legacy = format!("{PREFIX}{sandbox_id}");
    name == legacy
        || name.strip_prefix(&(legacy + "-")).is_some_and(|digest| {
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gateway_ca_snapshot_retains_exact_bytes_when_source_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ca.crt");
        tokio::fs::write(&path, b"old trust bundle").await.unwrap();
        let config = PodmanComputeConfig {
            guest_tls_ca: Some(path.clone()),
            ..Default::default()
        };
        let old = GatewayCa::read(&config).await.unwrap().unwrap();
        tokio::fs::write(path, b"new trust bundle").await.unwrap();
        let new = GatewayCa::read(&config).await.unwrap().unwrap();
        assert_eq!(old.pem, b"old trust bundle");
        assert_ne!(old.generation, new.generation);
        assert_ne!(old.secret_name("sandbox"), new.secret_name("sandbox"));
        assert!(belongs_to(&new.secret_name("sandbox"), "sandbox"));
        assert!(!belongs_to(&new.secret_name("sandbox-other"), "sandbox"));
        assert!(!belongs_to("openshell-tls-ca-sandbox-unrelated", "sandbox"));
    }

    #[tokio::test]
    async fn gateway_ca_missing_empty_or_oversized_fails_before_provisioning() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ca.crt");
        let config = PodmanComputeConfig {
            guest_tls_ca: Some(path.clone()),
            ..Default::default()
        };
        assert!(GatewayCa::read(&config).await.is_err());
        tokio::fs::write(&path, b"").await.unwrap();
        assert!(GatewayCa::read(&config).await.is_err());
        tokio::fs::write(path, vec![b'x'; 1024 * 1024 + 1])
            .await
            .unwrap();
        assert!(GatewayCa::read(&config).await.is_err());
    }
}
