use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use moka::future::Cache;
use crate::sidecar::SidecarVault;

pub struct SidecarCache {
    inner: Cache<String, Arc<SidecarVault>>,
    max_bytes: u64,
}

impl SidecarCache {
    pub fn new(max_bytes: u64) -> Self {
        let inner = Cache::builder()
            .max_capacity(max_bytes)
            .weigher(|_k: &String, v: &Arc<SidecarVault>| -> u32 {
                v.approx_bytes().clamp(1, u32::MAX as usize) as u32
            })
            .time_to_idle(Duration::from_secs(1800))
            .build();
        Self { inner, max_bytes }
    }

    pub async fn get_or_load<F, Fut>(&self, key: &str, loader: F) -> Result<Arc<SidecarVault>, String>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<SidecarVault, String>>,
    {
        self.inner
            .try_get_with(key.to_string(), async move { loader().await.map(Arc::new) })
            .await
            .map_err(|e| (*e).clone())
    }

    pub async fn insert(&self, key: &str, vault: Arc<SidecarVault>) {
        self.inner.insert(key.to_string(), vault).await;
    }

    pub async fn stats(&self) -> (u64, u64, u64) {
        self.inner.run_pending_tasks().await;
        (self.inner.entry_count(), self.inner.weighted_size(), self.max_bytes)
    }
}
