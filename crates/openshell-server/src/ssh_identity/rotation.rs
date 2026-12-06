// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Explicit replacement of a stopped sandbox's persisted SSH host identity.

use super::{CANDIDATE_TYPE, CREDENTIAL_KEY, OBJECT_TYPE, SshIdentityStore, StoredIdentity};
use crate::persistence::{AtomicWrite, ObjectType, PersistenceError};
use openshell_core::proto::{RotateSandboxSshHostKeyResponse, Sandbox, SandboxPhase};
use openshell_core::{GetResourceVersion, ObjectId, ObjectWorkspace};
use prost::Message;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use std::collections::HashMap;
use tonic::Status;

impl SshIdentityStore {
    pub(crate) async fn rotate(
        &self,
        sandbox_id: &str,
        expected_version: u64,
        expected_fingerprint: &str,
    ) -> Result<RotateSandboxSshHostKeyResponse, Status> {
        let identities = self.clone();
        let sandbox_id = sandbox_id.to_owned();
        let expected_fingerprint = expected_fingerprint.to_owned();
        tokio::spawn(async move {
            let _local = identities.mutation_for(&sandbox_id).lock_owned().await;
            let _distributed = identities.lock_identity(&sandbox_id).await?;
            identities
                .rotate_locked(&sandbox_id, expected_version, &expected_fingerprint)
                .await
        })
        .await
        .map_err(|_| Status::internal("sandbox SSH key rotation worker failed"))?
    }

    async fn rotate_locked(
        &self,
        sandbox_id: &str,
        expected_version: u64,
        expected_fingerprint: &str,
    ) -> Result<RotateSandboxSshHostKeyResponse, Status> {
        let mut sandbox = self
            .store
            .get_message::<Sandbox>(sandbox_id)
            .await
            .map_err(|_| Status::unavailable("load sandbox SSH identity owner failed"))?
            .ok_or_else(|| Status::not_found("sandbox was deleted"))?;
        if sandbox.get_resource_version() != expected_version
            || sandbox.host_key_fingerprint != expected_fingerprint
        {
            return Err(Status::aborted(
                "sandbox SSH identity changed; inspect it before retrying",
            ));
        }
        if sandbox.phase() != SandboxPhase::Stopped as i32 {
            return Err(Status::failed_precondition(
                "stop the sandbox before rotating its SSH host key",
            ));
        }
        // Resolve and validate the existing binding before staging any replacement.
        self.prepare_locked(&mut sandbox).await?;
        let record = self
            .store
            .get(OBJECT_TYPE, &Self::identity_id(&sandbox))
            .await
            .map_err(|_| Status::unavailable("load sandbox SSH identity failed"))?
            .ok_or_else(|| Status::unavailable("sandbox SSH identity is missing"))?;
        let previous: StoredIdentity = serde_json::from_slice(&record.payload)
            .map_err(|_| Status::internal("invalid stored sandbox SSH identity"))?;
        let (candidate_id, replacement) = self.stage_rotation(&sandbox).await?;
        sandbox
            .host_key_fingerprint
            .clone_from(&replacement.fingerprint);
        let outcome = self
            .store
            .write_atomically(&[
                AtomicWrite::Update {
                    object_type: OBJECT_TYPE.into(),
                    id: record.id,
                    payload: encode(&replacement)?,
                    expected_version: record.resource_version,
                },
                AtomicWrite::Update {
                    object_type: Sandbox::object_type().into(),
                    id: sandbox_id.into(),
                    payload: sandbox.encode_to_vec(),
                    expected_version,
                },
                // The same commit transfers the candidate row to the retired key.
                // Either the old binding or the new binding always owns each handle.
                AtomicWrite::Update {
                    object_type: CANDIDATE_TYPE.into(),
                    id: candidate_id,
                    payload: encode(&previous)?,
                    expected_version: 1,
                },
            ])
            .await;
        #[cfg(test)]
        let outcome = if outcome.is_ok()
            && self
                .rotation_commit_reply_failure
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            Err(PersistenceError::Database("lost commit reply".into()))
        } else {
            outcome
        };
        let resource_version = match outcome {
            Ok(writes) => {
                writes[1]
                    .as_ref()
                    .expect("updated sandbox row")
                    .resource_version
            }
            Err(error) => {
                // A lost database reply can follow a committed transaction.
                // Reconcile both public and private bindings before cleanup.
                let current = self
                    .store
                    .get_message::<Sandbox>(sandbox_id)
                    .await
                    .map_err(|_| Status::unavailable("reconcile SSH key rotation failed"))?
                    .ok_or_else(|| Status::unavailable("SSH key rotation owner is missing"))?;
                let active = self
                    .load(&current)
                    .await?
                    .ok_or_else(|| Status::unavailable("SSH key rotation binding is missing"))?;
                if active.credential_handle == replacement.credential_handle
                    && current.host_key_fingerprint == replacement.fingerprint
                {
                    current.get_resource_version()
                } else if active.credential_handle == previous.credential_handle
                    && current.host_key_fingerprint == previous.fingerprint
                {
                    if self
                        .retire_candidates_locked(&current, &previous)
                        .await
                        .is_err()
                    {
                        tracing::warn!(sandbox_id, "SSH candidate cleanup remains pending");
                    }
                    return Err(match error {
                        PersistenceError::Conflict { .. }
                        | PersistenceError::UniqueViolation { .. } => {
                            Status::aborted("sandbox changed during SSH key rotation")
                        }
                        _ => Status::unavailable("persist sandbox SSH key rotation failed"),
                    });
                } else {
                    return Err(Status::unavailable(
                        "SSH key rotation outcome requires reconciliation",
                    ));
                }
            }
        };
        let previous_key_retired = self
            .retire_candidates_locked(&sandbox, &replacement)
            .await
            .is_ok();
        if !previous_key_retired {
            // The committed operation succeeds; normal start retries retirement
            // before it hands the replacement key to the supervisor.
            tracing::warn!(sandbox_id, "previous SSH key retirement remains pending");
        }
        Ok(RotateSandboxSshHostKeyResponse {
            host_key_fingerprint: replacement.fingerprint,
            resource_version,
            previous_key_retired,
        })
    }

    async fn stage_rotation(&self, sandbox: &Sandbox) -> Result<(String, StoredIdentity), Status> {
        let key = PrivateKey::random(
            &mut rand_ssh::rng(),
            Algorithm::Ecdsa {
                curve: russh::keys::ssh_key::EcdsaCurve::NistP384,
            },
        )
        .map_err(|_| Status::internal("generate sandbox SSH host key failed"))?;
        let private = key
            .to_openssh(russh::keys::ssh_key::LineEnding::default())
            .map_err(|_| Status::internal("encode sandbox SSH host key failed"))?;
        let candidate_id = uuid::Uuid::new_v4().to_string();
        let handles = self
            .credentials
            .store_secrets_with_object_id(
                Self::owner(sandbox),
                &candidate_id,
                &HashMap::from([(CREDENTIAL_KEY.into(), private.to_string())]),
                &HashMap::new(),
            )
            .await?;
        let handle = handles
            .get(CREDENTIAL_KEY)
            .ok_or_else(|| Status::internal("credential driver omitted sandbox SSH host key"))?;
        let replacement = StoredIdentity {
            fingerprint: key.public_key().fingerprint(HashAlg::Sha256).to_string(),
            credential_handle: handle.encode_to_vec(),
        };
        if self
            .store
            .create_scoped(
                CANDIDATE_TYPE,
                &candidate_id,
                &candidate_id,
                sandbox.object_workspace(),
                sandbox.object_id(),
                &encode(&replacement)?,
                None,
            )
            .await
            .is_err()
        {
            self.credentials
                .delete_secrets(Self::owner(sandbox), &handles)
                .await?;
            return Err(Status::unavailable("stage sandbox SSH key rotation failed"));
        }
        Ok((candidate_id, replacement))
    }

    pub(super) async fn retire_candidates_locked(
        &self,
        sandbox: &Sandbox,
        active: &StoredIdentity,
    ) -> Result<(), Status> {
        loop {
            let candidates = self
                .store
                .list_by_scope(CANDIDATE_TYPE, sandbox.object_id(), 100, 0)
                .await
                .map_err(|_| Status::unavailable("load retired SSH identities failed"))?;
            if candidates.is_empty() {
                return Ok(());
            }
            for candidate in candidates {
                let identity: StoredIdentity = serde_json::from_slice(&candidate.payload)
                    .map_err(|_| Status::internal("invalid staged sandbox SSH identity"))?;
                if identity.credential_handle != active.credential_handle {
                    self.delete_credential(sandbox, &identity).await?;
                }
                self.store
                    .delete(CANDIDATE_TYPE, &candidate.id)
                    .await
                    .map_err(|_| Status::unavailable("retire sandbox SSH identity failed"))?;
            }
        }
    }
}

fn encode(identity: &StoredIdentity) -> Result<Vec<u8>, Status> {
    serde_json::to_vec(identity).map_err(|_| Status::internal("encode sandbox SSH identity failed"))
}
