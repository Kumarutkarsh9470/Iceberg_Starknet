//! One deadline per JSON-RPC request (RPC spec 2; Faults.md 3.2).
//!
//! A request's time is counted from its arrival, once: every local step
//! (verified state reads, SNAP and proof lookups, healing, local EVM) ends by
//! the request's local deadline, and a forwarded request ends by the
//! request's end. The local part stops at `arrival + local_execution_budget`
//! (12 s by default), so a forwarded request keeps the rest of
//! `PROVIDER_LIMIT` (25 s) however many local steps ran before it, and the
//! whole answer stays under the 30 s the app waits. Before this, the
//! forwarding limit was counted from the start of forwarding, after the local
//! attempt, so a request could take the local budget plus the full 25 s.
//!
//! Each step keeps its own limit (the constants it had before), now capped by
//! the request's deadlines. Outside a request (background work, tests) the
//! step's own limit applies alone.

use std::future::Future;
use std::time::{Duration, Instant};

/// A request's deadlines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub arrival: Instant,
    /// Local work (state reads, lookups, local EVM) ends here.
    pub local_end: Instant,
    /// The whole request (forwarding included) ends here.
    pub end: Instant,
}

impl Budget {
    /// `local` for the local part and `total` for the whole request, both
    /// from `arrival`; the local part never ends after the request.
    pub fn new(arrival: Instant, local: Duration, total: Duration) -> Self {
        let end = arrival + total;
        Self { arrival, local_end: (arrival + local).min(end), end }
    }
}

tokio::task_local! {
    static REQUEST: Budget;
}

/// Runs `request` with `budget` as its deadlines.
pub async fn scope<F: Future>(budget: Budget, request: F) -> F::Output {
    REQUEST.scope(budget, request).await
}

/// The current request's deadlines; `None` outside a request.
pub fn current() -> Option<Budget> {
    REQUEST.try_with(|budget| *budget).ok()
}

/// The deadline of a local step that may take `limit`: `limit` from now,
/// never past the request's local deadline.
pub fn local_deadline(limit: Duration) -> Instant {
    let own = Instant::now() + limit;
    current().map_or(own, |budget| own.min(budget.local_end))
}

/// The end of a forwarded request: the request's end, or `limit` from
/// `started` outside a request.
pub fn request_end(started: Instant, limit: Duration) -> Instant {
    current().map_or(started + limit, |budget| budget.end)
}

/// Runs `work` (for `spawn_blocking`) with the current request's deadlines.
pub fn carry<R>(work: impl FnOnce() -> R) -> impl FnOnce() -> R {
    let budget = current();
    move || match budget {
        Some(budget) => REQUEST.sync_scope(budget, work),
        None => work(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_steps_share_one_deadline_counted_from_arrival() {
        let long = Duration::from_secs(60);
        let outside = local_deadline(long);
        assert!(outside >= Instant::now() + long - Duration::from_secs(1), "outside a request: the step's own limit");
        let arrival = Instant::now() - Duration::from_secs(10);
        let budget = Budget::new(arrival, Duration::from_secs(12), Duration::from_secs(25));
        assert_eq!(budget.local_end, arrival + Duration::from_secs(12));
        scope(budget, async {
            // A step that would run 60 s ends with the request's local part
            // (2 s from now: 10 s were already used).
            assert_eq!(local_deadline(long), budget.local_end);
            // A shorter step keeps its own limit.
            let short = local_deadline(Duration::from_millis(500));
            assert!(short < budget.local_end);
            // Forwarding ends 25 s after arrival, not 25 s after it starts.
            assert_eq!(request_end(Instant::now(), Duration::from_secs(25)), arrival + Duration::from_secs(25));
            // Blocking work sees the same deadlines.
            let inside = tokio::task::spawn_blocking(carry(current)).await.unwrap();
            assert_eq!(inside, Some(budget));
        })
        .await;
        // The local part never outlasts the request.
        let tight = Budget::new(arrival, Duration::from_secs(30), Duration::from_secs(25));
        assert_eq!(tight.local_end, tight.end);
    }
}
