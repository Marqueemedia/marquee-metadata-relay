use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use tokio::sync::watch;
use tokio_util::task::TaskTracker;

type Slot<T, E> = watch::Receiver<Option<Result<T, E>>>;

struct InflightGuard<T: Clone + Send + Sync + 'static, E: Clone + Send + Sync + 'static> {
    inflight: Arc<Mutex<HashMap<String, Slot<T, E>>>>,
    key: String,
}

impl<T: Clone + Send + Sync + 'static, E: Clone + Send + Sync + 'static> Drop
    for InflightGuard<T, E>
{
    fn drop(&mut self) {
        let mut map = self
            .inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.remove(&self.key);
    }
}

/// Coalesces concurrent requests for the same cache key into a single upstream call.
///
/// Leader work runs in a detached Tokio task (optionally tracked by a `TaskTracker` for
/// graceful shutdown) guarded by a `Drop` cleanup handle so that cancelling or timing out
/// a single caller never orphans an in-flight key or breaks coalesced followers.
pub struct Singleflight<T: Clone + Send + Sync + 'static, E: Clone + Send + Sync + 'static = String>
{
    inflight: Arc<Mutex<HashMap<String, Slot<T, E>>>>,
    tasks: Option<TaskTracker>,
}

impl<T: Clone + Send + Sync + 'static, E: Clone + Send + Sync + 'static> Default
    for Singleflight<T, E>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone + Send + Sync + 'static, E: Clone + Send + Sync + 'static> Singleflight<T, E> {
    pub fn new() -> Self {
        Self {
            inflight: Arc::new(Mutex::new(HashMap::new())),
            tasks: None,
        }
    }

    pub fn with_tracker(tasks: TaskTracker) -> Self {
        Self {
            inflight: Arc::new(Mutex::new(HashMap::new())),
            tasks: Some(tasks),
        }
    }

    /// Runs `work` once for `key`, sharing the outcome with any concurrent callers for `key`.
    /// Returns `(result, was_coalesced)`.
    pub async fn work<F, Fut>(&self, key: &str, work: F) -> (Result<T, E>, bool)
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, E>> + Send + 'static,
        E: From<String>,
    {
        let (mut rx, coalesced) = {
            let mut map = self
                .inflight
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(existing_rx) = map.get(key) {
                (existing_rx.clone(), true)
            } else {
                let (tx, rx) = watch::channel(None);
                map.insert(key.to_string(), rx.clone());

                let inflight = Arc::clone(&self.inflight);
                let key_owned = key.to_string();
                let fut = async move {
                    let _guard = InflightGuard {
                        inflight,
                        key: key_owned,
                    };
                    let outcome = work().await;
                    let _ = tx.send(Some(outcome));
                };
                if let Some(ref tracker) = self.tasks {
                    tracker.spawn(fut);
                } else {
                    tokio::spawn(fut);
                }

                (rx, false)
            }
        };

        loop {
            if let Some(res) = rx.borrow().clone() {
                return (res, coalesced);
            }
            if rx.changed().await.is_err() {
                return (
                    Err(E::from(
                        "In-flight upstream request terminated unexpectedly".to_string(),
                    )),
                    coalesced,
                );
            }
        }
    }

    /// Returns `true` if `key` already has an active in-flight refresh.
    pub fn is_inflight(&self, key: &str) -> bool {
        self.inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(key)
    }

    /// Number of currently active singleflight keys.
    pub fn inflight_len(&self) -> usize {
        self.inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

pub type SharedSingleflight<T, E = String> = Arc<Singleflight<T, E>>;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn cancelled_leader_does_not_brick_key_or_followers() {
        let sf = Arc::new(Singleflight::<u32>::new());
        let calls = Arc::new(AtomicUsize::new(0));

        let sf_leader = Arc::clone(&sf);
        let calls_leader = Arc::clone(&calls);
        let leader_handle = tokio::spawn(async move {
            sf_leader
                .work("k1", move || async move {
                    calls_leader.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    Ok(42)
                })
                .await
        });

        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(sf.is_inflight("k1"));
        assert_eq!(sf.inflight_len(), 1);

        let sf_follower = Arc::clone(&sf);
        let follower_handle =
            tokio::spawn(async move { sf_follower.work("k1", || async { Ok(999) }).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        leader_handle.abort();

        let (res, coalesced) = follower_handle.await.unwrap();
        assert_eq!(res, Ok(42));
        assert!(coalesced);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        assert!(!sf.is_inflight("k1"));
        assert_eq!(sf.inflight_len(), 0);
        let (res2, coalesced2) = sf.work("k1", || async { Ok(7) }).await;
        assert_eq!(res2, Ok(7));
        assert!(!coalesced2);
    }

    #[tokio::test]
    async fn panicking_work_cleans_up_inflight_slot() {
        let sf = Arc::new(Singleflight::<u32>::new());
        let (res, coalesced) = sf
            .work("panic-key", || async {
                panic!("boom");
            })
            .await;
        assert!(res.is_err());
        assert!(!coalesced);
        assert!(!sf.is_inflight("panic-key"));

        let (res2, coalesced2) = sf.work("panic-key", || async { Ok(123) }).await;
        assert_eq!(res2, Ok(123));
        assert!(!coalesced2);
    }
}
