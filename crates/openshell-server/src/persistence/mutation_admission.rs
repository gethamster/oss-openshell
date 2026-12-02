// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Durable mutation admission accounting shared by both backends.
//!
//! The per-caller limit counts only unresolved admissions: claims whose outcome
//! was never recorded. Admission writes [`UNRESOLVED_LABELS`] and completion
//! clears them, so the limit counts rows labeled `unresolved`. An operator who
//! reconciles a claim relabels it (for example `legacy-unresolved`), and rows
//! written by gateway versions that did not label claims are not counted.
//! Completed admissions stay replayable until the expiry sweeper removes them,
//! but never refuse new work.
//!
//! Each caller bucket has a counter row, a cached upper bound on its unresolved
//! admissions. Admission increments it under the bucket lock; completion does
//! not decrement it. When the cached count reaches the limit, admission
//! recounts the unresolved admissions, unless a recount within the last minute
//! already found the bucket full and nothing has since marked it for recount.
//! A full bucket therefore costs one count per minute, and capacity freed by
//! completions is found as soon as the cached count reaches the limit.

use super::{PersistenceResult, WriteResult, current_time_ms};

pub const ADMISSION_OBJECT_TYPE: &str = "mutation_admission_v1";
pub(super) const COUNTER_OBJECT_TYPE: &str = "mutation_admission_count_v1";
/// Counter `status` while deleted admissions are not yet reflected in its count.
pub(super) const RECOUNT_STATUS: &str = "recount";
/// Counter `status` after a recount found the bucket full. Older gateways read
/// any status as a recount mark, which only costs them an extra count.
pub(super) const FULL_STATUS: &str = "full";
const RECOUNT_INTERVAL_MS: i64 = 60_000;
/// Labels of an unresolved admission; completion replaces them with none.
pub(super) const UNRESOLVED_LABELS: &str = r#"{"openshell.io/admission-state":"unresolved"}"#;

pub(super) fn counter_id(bucket: &str) -> String {
    format!("mutation-admission-count:{bucket}")
}

/// A completed admission selected for expiry checks.
pub struct CompletedAdmission {
    pub id: String,
    pub payload: Vec<u8>,
    pub updated_at_ms: i64,
}

/// Position after the last completed admission a sweep has read, so a page
/// holding no expirable admission does not stop the sweep at that page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionCursor {
    pub updated_at_ms: i64,
    pub id: String,
}

impl CompletedAdmission {
    pub fn cursor(&self) -> AdmissionCursor {
        AdmissionCursor {
            updated_at_ms: self.updated_at_ms,
            id: self.id.clone(),
        }
    }
}

/// A counter row stores `count` in the `hit_count` column and its state in
/// `status`, reusing existing `objects` columns.
pub(super) struct Counter {
    pub count: i64,
    pub state: CounterState,
    pub updated_at_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CounterState {
    /// Maintained by increments since the last recount.
    Incremented,
    /// Deleted admissions are not yet reflected in the count.
    Recount,
    /// A recount found the bucket full.
    Full,
}

impl CounterState {
    pub(super) fn from_status(status: Option<&str>) -> Self {
        match status {
            None => Self::Incremented,
            Some(FULL_STATUS) => Self::Full,
            Some(_) => Self::Recount,
        }
    }

    pub(super) fn status(self) -> Option<&'static str> {
        match self {
            Self::Incremented => None,
            Self::Recount => Some(RECOUNT_STATUS),
            Self::Full => Some(FULL_STATUS),
        }
    }
}

/// Backend statements run inside one transaction that holds the bucket lock.
pub(super) trait AdmissionTx {
    async fn counter(&mut self, bucket: &str) -> PersistenceResult<Option<Counter>>;
    /// Count the bucket's admissions labeled `unresolved`.
    async fn count_unresolved(&mut self, bucket: &str) -> PersistenceResult<i64>;
    async fn insert(
        &mut self,
        id: &str,
        name: &str,
        bucket: &str,
        payload: &[u8],
        now_ms: i64,
    ) -> PersistenceResult<()>;
    async fn put_counter(
        &mut self,
        bucket: &str,
        counter: &Counter,
        now_ms: i64,
    ) -> PersistenceResult<()>;
    async fn commit(self) -> PersistenceResult<()>;
}

/// Insert an admission unless its bucket already holds `limit` unresolved
/// admissions.
pub(super) async fn admit(
    mut tx: impl AdmissionTx,
    id: &str,
    name: &str,
    bucket: &str,
    payload: &[u8],
    limit: u32,
) -> PersistenceResult<Option<WriteResult>> {
    let now_ms = current_time_ms();
    let limit = i64::from(limit);
    // Trust a full count only when a recent recount produced it.
    let trusted_full = |counter: &Counter| {
        counter.state == CounterState::Full
            && now_ms.saturating_sub(counter.updated_at_ms) < RECOUNT_INTERVAL_MS
    };
    let (mut counter, recounted) = match tx.counter(bucket).await? {
        Some(counter) if counter.count < limit || trusted_full(&counter) => (counter, false),
        _ => (
            Counter {
                count: tx.count_unresolved(bucket).await?,
                state: CounterState::Incremented,
                updated_at_ms: now_ms,
            },
            true,
        ),
    };
    let admitted = counter.count < limit;
    if admitted {
        tx.insert(id, name, bucket, payload, now_ms).await?;
        counter.count += 1;
        counter.state = CounterState::Incremented;
    } else if recounted {
        counter.state = CounterState::Full;
    }
    if admitted || recounted {
        tx.put_counter(bucket, &counter, now_ms).await?;
    }
    tx.commit().await?;
    Ok(admitted.then_some(WriteResult {
        resource_version: 1,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    }))
}
