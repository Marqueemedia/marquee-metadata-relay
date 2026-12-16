use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use tokio::sync::{Mutex, watch};

type Slot<T> = watch::Receiver<Option<Result<T, String>>>;

/// Coalesces concurrent requests for the same cache key into a single upstream call.
pub struct Singleflight<T: Clone + Send + Sync + 'static> {
    inflight: Mutex<HashMap<String, Slot<T>>>,
}

impl<T: Clone + Send + Sync + 'static> Default for Singleflight<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone + Send + Sync + 'static> Singleflight<T> {
    pub fn new() -> Self {
        Self {
            inflight: Mutex::new(HashMap::new()),
        }
    }

    /// Runs `work` once for `key`, sharing the outcome with any concurrent callers for `key`.
    /// Returns `(result, was_coalesced)`.
    pub async fn work<F, Fut>(&self, key: &str, work: F) -> (Result<T, String>, bool)
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, String>>,
    {
        let maybe_rx = {
            let mut map = self.inflight.lock().await;
            if let Some(rx) = map.get(key) {
                Some(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                map.insert(key.to_string(), rx);
                drop(map);

                let outcome = work().await;
                let _ = tx.send(Some(outcome.clone()));

                let mut map = self.inflight.lock().await;
                map.remove(key);
                return (outcome, false);
            }
        };

        let mut rx = maybe_rx.expect("follower receiver");
        loop {
            if let Some(res) = rx.borrow().clone() {
                return (res, true);
            }
            if rx.changed().await.is_err() {
                return (
                    Err("In-flight upstream request terminated unexpectedly".to_string()),
                    true,
                );
            }
        }
    }

    /// Returns `true` if `key` already has an active in-flight refresh.
    pub async fn is_inflight(&self, key: &str) -> bool {
        self.inflight.lock().await.contains_key(key)
    }
}

pub type SharedSingleflight<T> = Arc<Singleflight<T>>;
