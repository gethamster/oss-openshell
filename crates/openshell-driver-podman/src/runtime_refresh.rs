// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Retained workload recovery identities. Rollback containers are recovery
//! resources, never active members of the sandbox inventory.

use crate::client::ContainerInspect;
use openshell_core::ComputeDriverError;
use sha2::{Digest, Sha256};

const PREFIX: &str = "openshell-workload-rollback-";

pub fn rollback_name(sandbox_id: &str, generation: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(sandbox_id.as_bytes());
    digest.update([0]);
    digest.update(generation.as_bytes());
    format!("{PREFIX}{:x}", digest.finalize())
}

pub fn is_rollback(name: &str) -> bool {
    name.trim_start_matches('/')
        .strip_prefix(PREFIX)
        .is_some_and(|suffix| suffix.len() == 64 && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Recreating a custom-WORKDIR container would change its writable workspace.
/// Only a managed, explicitly mounted workspace may move to a fresh runtime.
pub fn validate_workspace(
    inspect: &ContainerInspect,
    sandbox_id: &str,
) -> Result<(), ComputeDriverError> {
    let expected_volume = crate::container::volume_name(sandbox_id);
    let workspace = inspect
        .mounts
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|mount| {
            mount.get("Type").and_then(serde_json::Value::as_str) == Some("volume")
                && mount.get("Name").and_then(serde_json::Value::as_str)
                    == Some(expected_volume.as_str())
                && mount.get("Destination").and_then(serde_json::Value::as_str) == Some("/sandbox")
        });
    if !matches!(inspect.config.working_dir.as_str(), "" | "/" | "/sandbox") || !workspace {
        return Err(ComputeDriverError::Precondition(
            "runtime refresh requires the retained managed /sandbox volume; custom rootfs workspaces require an explicit data-preserving migration".into(),
        ));
    }
    if inspect.state.running {
        return Err(ComputeDriverError::Precondition(
            "runtime refresh requires a stopped workload".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_identity_is_retry_stable_and_exact() {
        let name = rollback_name("sandbox", "generation");
        assert_eq!(name, rollback_name("sandbox", "generation"));
        assert_ne!(name, rollback_name("sandbox", "next"));
        assert_ne!(name, rollback_name("another", "generation"));
        assert!(is_rollback(&name));
        assert!(is_rollback(&format!("/{name}")));
        assert!(!is_rollback("openshell-workload-rollback-user-data"));
        assert!(!is_rollback(&format!("{name}-extra")));
    }

    #[test]
    fn custom_rootfs_workspace_and_missing_volume_fail_closed() {
        let mut inspect: ContainerInspect = serde_json::from_value(serde_json::json!({
            "Id":"workload", "Name":"workload", "State":{"Status":"exited","Running":false},
            "Config":{"WorkingDir":"/"}, "Mounts":[{"Type":"volume","Name":"openshell-sandbox-id-workspace","Destination":"/sandbox"}]
        })).unwrap();
        validate_workspace(&inspect, "id").unwrap();
        inspect.config.working_dir = "/work".into();
        assert!(validate_workspace(&inspect, "id").is_err());
        inspect.config.working_dir = "/".into();
        inspect.mounts = None;
        assert!(validate_workspace(&inspect, "id").is_err());
    }
}
