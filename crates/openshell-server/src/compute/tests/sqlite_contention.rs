// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Busy periods must queue `SQLite` writes, never fail them with
//! "database is locked".

use super::*;
use crate::persistence::{PersistenceError, WriteCondition};

const SANDBOXES: usize = 8;
const EVENTS_PER_SANDBOX: usize = 40;
const MUTATORS: usize = 8;
const MUTATIONS_PER_MUTATOR: usize = 40;

/// A driver observation that differs from the previous one, so every event
/// writes the sandbox.
fn observation(index: usize, id: &str, name: &str, tick: usize) -> DriverSandbox {
    let mut sandbox = ready_driver_sandbox(id, name);
    let condition = &mut sandbox.status.as_mut().unwrap().conditions[0];
    if tick.is_multiple_of(2) {
        condition.status = "False".to_string();
        condition.reason = "BackendStarting".to_string();
    }
    condition.message = format!("sandbox {index} observation {tick}");
    sandbox
}

fn assert_not_busy(context: &str, error: &str) {
    assert!(
        !error.contains("database is locked") && !error.contains("database busy"),
        "{context} hit a busy database: {error}"
    );
}

/// One admission-style mutation: claim a row under a per-workspace cap, record
/// its outcome, then release it, the way mutation replay and sandbox creation
/// write while driver events land.
async fn mutate(store: &Store, mutator: usize, index: usize) -> Result<(), PersistenceError> {
    let id = format!("claim-{mutator}-{index}");
    let claim = store
        .create_if_workspace_count_below(
            "mutation_admission",
            &id,
            &id,
            "contention",
            b"claimed",
            None,
            u64::MAX,
        )
        .await?
        .expect("the cap is never reached");
    let completed = store
        .put_if(
            "mutation_admission",
            &id,
            &id,
            "contention",
            b"completed",
            None,
            WriteCondition::MatchResourceVersion(claim.resource_version),
        )
        .await?;
    let session = format!("session-{mutator}-{index}");
    store
        .create_relaxed(
            "ssh_session",
            &session,
            &session,
            "contention",
            b"issued",
            None,
        )
        .await?;
    store
        .delete_if("mutation_admission", &id, completed.resource_version)
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_driver_events_and_mutations_never_see_a_locked_database() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let url = format!(
        "sqlite:{}?mode=rwc",
        tmp.path().join("openshell.db").display()
    );
    // A busy timeout far below the burst's length: any writer left to
    // SQLite's own busy wait would fail with "database is locked".
    let store = Store::try_connect_with_database_auth(
        &url,
        None,
        None,
        openshell_core::config::DatabaseAuthMode::Default,
        Some(Duration::from_millis(10)),
    )
    .await
    .expect("valid sqlite settings")
    .expect("connect to on-disk sqlite");
    let runtime = Arc::new(ComputeRuntime {
        store: Arc::new(store),
        ..test_runtime(Arc::new(TestDriver::default())).await
    });

    let sandboxes: Vec<(String, String)> = (0..SANDBOXES)
        .map(|index| {
            (
                format!("sb-contention-{index}"),
                format!("contention-{index}"),
            )
        })
        .collect();
    for (id, name) in &sandboxes {
        let sandbox = sandbox_record(id, name, SandboxPhase::Provisioning);
        runtime.store.put_message(&sandbox).await.unwrap();
        runtime.sandbox_index.update_from_sandbox(&sandbox);
    }

    let events = sandboxes
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, (id, name))| {
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move {
                for tick in 0..EVENTS_PER_SANDBOX {
                    let event = sandbox_watch_event(observation(index, &id, &name, tick));
                    if let Err(error) = runtime.apply_watch_event(event).await {
                        assert_not_busy("a compute driver event", &error);
                        panic!("compute driver event failed: {error}");
                    }
                }
            })
        });
    let mutations = (0..MUTATORS).map(|mutator| {
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            for index in 0..MUTATIONS_PER_MUTATOR {
                if let Err(error) = mutate(&runtime.store, mutator, index).await {
                    assert_not_busy("a mutation", &error.to_string());
                    panic!("mutation failed: {error}");
                }
            }
        })
    });

    // Every task is spawned before the first await, so they all run at once.
    let writers: Vec<_> = events.chain(mutations).collect();
    for result in futures::future::join_all(writers).await {
        result.expect("writer task completed");
    }

    // Every observation differs from the one before it, so each event wrote
    // the sandbox once on top of its seed.
    for (id, _) in &sandboxes {
        let record = runtime
            .store
            .get(Sandbox::object_type(), id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            record.resource_version,
            1 + u64::try_from(EVENTS_PER_SANDBOX).unwrap(),
            "every driver event for {id} was applied"
        );
    }
    assert_eq!(
        runtime
            .store
            .count_in_workspace("ssh_session", "contention")
            .await
            .unwrap(),
        u64::try_from(MUTATORS * MUTATIONS_PER_MUTATOR).unwrap()
    );
}
