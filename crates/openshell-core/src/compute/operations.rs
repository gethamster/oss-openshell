// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Lifecycle operations a driver process has accepted and not yet finished.
//!
//! A driver whose resource changes are made only by work running in its own
//! process answers `SettleSandboxOperations` with this tracker. Work from an
//! earlier process ended with that process, so settlement for a sandbox waits
//! only for the work this process is running.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

#[derive(Debug, Default, Clone)]
pub struct OperationTracker {
    inner: Arc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    running: Mutex<HashMap<String, usize>>,
    finished: Notify,
}

/// Marks one accepted operation as running until it is dropped, including
/// when the caller abandons the call.
#[derive(Debug)]
pub struct OperationGuard {
    inner: Arc<Inner>,
    sandbox_id: String,
}

impl OperationTracker {
    pub fn begin(&self, sandbox_id: &str) -> OperationGuard {
        let mut running = self
            .inner
            .running
            .lock()
            .expect("operation tracker poisoned");
        *running.entry(sandbox_id.to_string()).or_default() += 1;
        OperationGuard {
            inner: self.inner.clone(),
            sandbox_id: sandbox_id.to_string(),
        }
    }

    /// Return once no operation accepted for the sandbox before this call is
    /// still running. An unknown sandbox has none, which is success.
    pub async fn settled(&self, sandbox_id: &str) {
        loop {
            let finished = self.inner.finished.notified();
            tokio::pin!(finished);
            // Register before checking so a finish between the check and the
            // wait is not missed.
            finished.as_mut().enable();
            if !self.is_running(sandbox_id) {
                return;
            }
            finished.await;
        }
    }

    fn is_running(&self, sandbox_id: &str) -> bool {
        self.inner
            .running
            .lock()
            .expect("operation tracker poisoned")
            .contains_key(sandbox_id)
    }
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        let mut running = self
            .inner
            .running
            .lock()
            .expect("operation tracker poisoned");
        if let Some(count) = running.get_mut(&self.sandbox_id) {
            *count -= 1;
            if *count == 0 {
                running.remove(&self.sandbox_id);
            }
        }
        drop(running);
        self.inner.finished.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::OperationTracker;
    use std::time::Duration;

    #[tokio::test]
    async fn a_sandbox_with_no_running_operation_is_settled_at_once() {
        let tracker = OperationTracker::default();
        let other = tracker.begin("other");
        tokio::time::timeout(Duration::from_secs(1), tracker.settled("sandbox"))
            .await
            .expect("an operation for another sandbox must not delay settlement");
        drop(other);
    }

    #[tokio::test]
    async fn settlement_waits_for_every_running_operation_of_the_sandbox() {
        let tracker = OperationTracker::default();
        let first = tracker.begin("sandbox");
        let second = tracker.begin("sandbox");
        let waiter = tokio::spawn({
            let tracker = tracker.clone();
            async move { tracker.settled("sandbox").await }
        });
        drop(first);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiter.is_finished(), "one operation is still running");
        drop(second);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("settlement must finish once the last operation ends")
            .unwrap();
    }
}
