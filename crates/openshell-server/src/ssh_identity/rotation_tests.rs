// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::tests::{authentication, fixture, sandbox};
use super::{CANDIDATE_TYPE, CREDENTIAL_KEY, OBJECT_TYPE, SshIdentityStore, StoredIdentity};
use openshell_core::proto::{Sandbox, SandboxPhase, SandboxSpec, SandboxTemplate};
use openshell_core::{GetResourceVersion, ObjectId, ObjectWorkspace};
use prost::Message;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use std::collections::HashMap;

async fn stopped(identities: &SshIdentityStore) -> Sandbox {
    let sb = sandbox("sandbox-a");
    // Seed the existing Ed25519 identity that this migration must retire.
    let key = PrivateKey::random(&mut rand_ssh::rng(), Algorithm::Ed25519).unwrap();
    let private = key
        .to_openssh(russh::keys::ssh_key::LineEnding::default())
        .unwrap();
    let handles = identities
        .credentials
        .store_secrets_with_object_id(
            SshIdentityStore::owner(&sb),
            "legacy-key",
            &HashMap::from([(CREDENTIAL_KEY.into(), private.to_string())]),
            &HashMap::new(),
        )
        .await
        .unwrap();
    let legacy = StoredIdentity {
        fingerprint: key.public_key().fingerprint(HashAlg::Sha256).to_string(),
        credential_handle: handles[CREDENTIAL_KEY].encode_to_vec(),
    };
    identities
        .store
        .create_scoped(
            OBJECT_TYPE,
            &SshIdentityStore::identity_id(&sb),
            sb.object_id(),
            sb.object_workspace(),
            sb.object_id(),
            &serde_json::to_vec(&legacy).unwrap(),
            None,
        )
        .await
        .unwrap();
    identities
        .store
        .update_message_cas::<Sandbox, _>(sb.object_id(), 0, |sb| {
            sb.set_phase(SandboxPhase::Stopped.into());
            sb.host_key_fingerprint.clone_from(&legacy.fingerprint);
            sb.spec = Some(SandboxSpec {
                template: Some(SandboxTemplate {
                    image: "retained-image".into(),
                    ..Default::default()
                }),
                ..Default::default()
            });
        })
        .await
        .unwrap()
}

async fn stored(identities: &SshIdentityStore) -> Sandbox {
    identities
        .store
        .get_message::<Sandbox>("sandbox-a")
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn rotation_keeps_sandbox_identity_and_propagates_new_private_key() {
    let identities = fixture().await;
    let original = stopped(&identities).await;
    let result = identities
        .rotate(
            original.object_id(),
            original.get_resource_version(),
            &original.host_key_fingerprint,
        )
        .await
        .unwrap();
    let mut current = stored(&identities).await;
    assert_ne!(result.host_key_fingerprint, original.host_key_fingerprint);
    assert_eq!(current.host_key_fingerprint, result.host_key_fingerprint);
    assert_eq!(current.object_id(), original.object_id());
    assert_eq!(current.spec, original.spec);
    assert_eq!(current.status, original.status);
    assert!(result.previous_key_retired);
    assert_eq!(identities.credentials.stored_credential_count(), Some(1));
    let mut next_launch = authentication();
    identities
        .prepare(&mut current, &mut next_launch)
        .await
        .unwrap();
    let secret = next_launch.supervisor.ssh_host_private_key.unwrap();
    let key = PrivateKey::from_openssh(secret.expose_secret()).unwrap();
    assert_eq!(
        key.algorithm(),
        Algorithm::Ecdsa {
            curve: russh::keys::ssh_key::EcdsaCurve::NistP384
        }
    );
    assert_eq!(
        key.public_key().fingerprint(HashAlg::Sha256).to_string(),
        result.host_key_fingerprint
    );
}

#[tokio::test]
async fn rotation_refuses_running_or_stale_sandbox_without_changing_key() {
    let identities = fixture().await;
    let original = stopped(&identities).await;
    let current = identities
        .store
        .update_message_cas::<Sandbox, _>(original.object_id(), 0, |sb| {
            sb.set_phase(SandboxPhase::Ready.into());
        })
        .await
        .unwrap();
    let error = identities
        .rotate(
            current.object_id(),
            current.get_resource_version(),
            &current.host_key_fingerprint,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    let error = identities
        .rotate(
            original.object_id(),
            original.get_resource_version(),
            &original.host_key_fingerprint,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::Aborted);
    assert_eq!(
        stored(&identities).await.host_key_fingerprint,
        original.host_key_fingerprint
    );
    assert_eq!(identities.credentials.stored_credential_count(), Some(1));
}

#[tokio::test]
async fn failed_cas_never_replaces_or_deletes_winning_key() {
    for fail_cleanup in [false, true] {
        let identities = fixture().await;
        let original = stopped(&identities).await;
        let (entered, release) = identities.credentials.gate_next_store();
        let rotating = identities.clone();
        let input = original.clone();
        let task = tokio::spawn(async move {
            rotating
                .rotate(
                    input.object_id(),
                    input.get_resource_version(),
                    &input.host_key_fingerprint,
                )
                .await
        });
        entered.await.unwrap();
        identities
            .store
            .update_message_cas::<Sandbox, _>(original.object_id(), 0, |sb| {
                sb.metadata
                    .as_mut()
                    .unwrap()
                    .labels
                    .insert("concurrent".into(), "preserved".into());
            })
            .await
            .unwrap();
        if fail_cleanup {
            identities.credentials.fail_next_delete();
        }
        release.send(()).unwrap();
        assert_eq!(
            task.await.unwrap().unwrap_err().code(),
            tonic::Code::Aborted
        );
        let mut current = stored(&identities).await;
        assert_eq!(current.host_key_fingerprint, original.host_key_fingerprint);
        identities
            .prepare(&mut current, &mut authentication())
            .await
            .unwrap();
        assert_eq!(identities.credentials.stored_credential_count(), Some(1));
        assert!(
            identities
                .store
                .list_by_scope(CANDIDATE_TYPE, original.object_id(), 100, 0)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn committed_rotation_retries_retirement_before_launch() {
    let identities = fixture().await;
    let original = stopped(&identities).await;
    identities.credentials.fail_next_delete();
    let result = identities
        .rotate(
            original.object_id(),
            original.get_resource_version(),
            &original.host_key_fingerprint,
        )
        .await
        .unwrap();
    assert!(!result.previous_key_retired);
    assert_eq!(identities.credentials.stored_credential_count(), Some(2));
    let mut current = stored(&identities).await;
    assert_eq!(current.host_key_fingerprint, result.host_key_fingerprint);
    identities
        .prepare(&mut current, &mut authentication())
        .await
        .unwrap();
    assert_eq!(identities.credentials.stored_credential_count(), Some(1));
    assert_eq!(
        stored(&identities).await.host_key_fingerprint,
        result.host_key_fingerprint
    );
}

#[tokio::test]
async fn lost_commit_reply_preserves_the_committed_key_and_retires_only_the_old_key() {
    let identities = fixture().await;
    let original = stopped(&identities).await;
    identities
        .rotation_commit_reply_failure
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let result = identities
        .rotate(
            original.object_id(),
            original.get_resource_version(),
            &original.host_key_fingerprint,
        )
        .await
        .unwrap();
    let mut current = stored(&identities).await;
    assert_eq!(current.host_key_fingerprint, result.host_key_fingerprint);
    assert_ne!(current.host_key_fingerprint, original.host_key_fingerprint);
    assert!(result.previous_key_retired);
    identities
        .prepare(&mut current, &mut authentication())
        .await
        .unwrap();
    assert_eq!(identities.credentials.stored_credential_count(), Some(1));
}
