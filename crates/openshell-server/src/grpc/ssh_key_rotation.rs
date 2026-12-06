// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Authorized replacement of a stopped sandbox's SSH host identity.

use crate::ServerState;
use crate::auth::workspace_authz::{MinWorkspaceRole, selected_workspace_name};
use openshell_core::proto::{RotateSandboxSshHostKeyRequest, RotateSandboxSshHostKeyResponse};
use std::sync::Arc;
use tonic::{Request, Response, Status};

pub(super) async fn handle(
    state: &Arc<ServerState>,
    request: Request<RotateSandboxSshHostKeyRequest>,
) -> Result<Response<RotateSandboxSshHostKeyResponse>, Status> {
    let principal = super::extract_principal(&request)?;
    let input = request.into_inner();
    let sandbox = super::sandbox::resolve_and_authorize_sandbox_name(
        state,
        &principal,
        &input.name,
        selected_workspace_name(input.workspace_scope.as_ref())?,
        MinWorkspaceRole::Admin,
    )
    .await?;
    if input.expected_resource_version == 0 || input.expected_host_key_fingerprint.is_empty() {
        return Err(Status::invalid_argument(
            "the inspected sandbox version and SSH fingerprint are required",
        ));
    }
    state
        .compute
        .rotate_sandbox_ssh_host_key(
            &sandbox,
            input.expected_resource_version,
            &input.expected_host_key_fingerprint,
        )
        .await
        .map(Response::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::principal::{Principal, UserPrincipal};
    use crate::grpc::mutation_replay;
    use crate::grpc::test_support::{authed_request, test_server_state};
    use openshell_core::jwt::{
        CredentialEpoch, SandboxLaunchAuthentication, SecretJwt, SessionRotation,
        SupervisorAuthBundle,
    };
    use openshell_core::proto::datamodel::v1::ObjectMeta;
    use openshell_core::proto::{Sandbox, SandboxPhase, WorkspaceMember, WorkspaceRole};
    use openshell_core::{
        GetResourceVersion, ObjectId, SandboxSessionId, sandbox_generation::SandboxGenerationId,
    };

    async fn stopped(state: &ServerState) -> Sandbox {
        let mut sandbox = Sandbox {
            metadata: Some(ObjectMeta {
                id: uuid::Uuid::new_v4().to_string(),
                name: "retained".into(),
                workspace: "default".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sandbox.set_phase(SandboxPhase::Stopped.into());
        state.store.put_message(&sandbox).await.unwrap();
        let mut authentication = SandboxLaunchAuthentication {
            supervisor: SupervisorAuthBundle {
                session_id: SandboxSessionId::new(),
                runtime_generation: SandboxGenerationId::parse("generation").unwrap(),
                session_rotation: SessionRotation::new(1).unwrap(),
                auth_epoch: CredentialEpoch::new(1).unwrap(),
                gateway_token: SecretJwt::parse("gateway-token").unwrap(),
                gateway_expires_at: 0,
                sandbox_token: SecretJwt::parse("sandbox-token").unwrap(),
                sandbox_expires_at: 0,
                ssh_host_private_key: None,
                traces_otlp_headers: None,
                ocsf_otlp_headers: None,
                agent_otlp_headers: None,
                otlp_tls: Vec::new(),
                traces_otlp_tls: None,
                ocsf_otlp_tls: None,
                agent_otlp_tls: None,
            },
            gateway_id: "gateway".into(),
            verification_keys: Vec::new(),
        };
        state
            .compute
            .prepare_ssh_identity(&mut sandbox, &mut authentication)
            .await
            .unwrap();
        sandbox
    }

    fn input(sandbox: &Sandbox) -> RotateSandboxSshHostKeyRequest {
        RotateSandboxSshHostKeyRequest {
            name: "retained".into(),
            workspace_scope: Some(openshell_core::proto::workspace_selector("default")),
            expected_resource_version: sandbox.get_resource_version(),
            expected_host_key_fingerprint: sandbox.host_key_fingerprint.clone(),
            request_id: uuid::Uuid::new_v4().to_string(),
        }
    }

    #[tokio::test]
    async fn workspace_user_cannot_rotate_ssh_identity() {
        let mut state = test_server_state().await;
        Arc::get_mut(&mut state).unwrap().admin_role = "openshell-admin".into();
        let sandbox = stopped(&state).await;
        state
            .store
            .put_message(&WorkspaceMember {
                metadata: Some(ObjectMeta {
                    id: uuid::Uuid::new_v4().to_string(),
                    name: "dev-user".into(),
                    workspace: "default".into(),
                    ..Default::default()
                }),
                principal_subject: "dev-user".into(),
                role: WorkspaceRole::User.into(),
            })
            .await
            .unwrap();
        let mut request = authed_request(input(&sandbox));
        let Principal::User(UserPrincipal { identity }) =
            request.extensions_mut().get_mut::<Principal>().unwrap()
        else {
            panic!("user fixture");
        };
        identity.roles.clear();
        // The shared resolver hides unauthorized sandbox names.
        assert_eq!(
            handle(&state, request).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        let current = state
            .store
            .get_message::<Sandbox>(sandbox.object_id())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.host_key_fingerprint, sandbox.host_key_fingerprint);
    }

    #[tokio::test]
    async fn request_id_replays_one_rotation_without_generating_another_key() {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("replay-key");
        std::fs::write(&key, b"test-only request fingerprint material").unwrap();
        let mut state = test_server_state().await;
        Arc::get_mut(&mut state).unwrap().config.gateway_jwt =
            Some(openshell_core::config::GatewayJwtConfig {
                signing_key_path: key,
                public_key_path: directory.path().join("public"),
                kid_path: directory.path().join("kid"),
                gateway_id: "test".into(),
                ttl_secs: None,
            });
        let sandbox = stopped(&state).await;
        let request = input(&sandbox);
        let first = mutation_replay::run(&state, authed_request(request.clone()))
            .await
            .unwrap()
            .into_inner();
        let second = mutation_replay::run(&state, authed_request(request))
            .await
            .unwrap();
        assert_eq!(second.metadata().get("openshell-replayed").unwrap(), "true");
        assert_eq!(second.into_inner(), first);
        let current = state
            .store
            .get_message::<Sandbox>(sandbox.object_id())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.host_key_fingerprint, first.host_key_fingerprint);
        assert_ne!(current.host_key_fingerprint, sandbox.host_key_fingerprint);
        assert_eq!(current.get_resource_version(), first.resource_version);
    }
}
