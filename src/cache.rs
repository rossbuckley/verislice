//! Bounded caches for verified sidecars and verified leaf bytes.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use bytes::Bytes;
use crate::sidecar::{SidecarError, SidecarVault};

pub struct SidecarCache {
    inner: moka::future::Cache<String, Arc<SidecarVault>>,
    max_bytes: u64,
}

impl SidecarCache {
    /// Entries live at most `ttl`, so a re-seal done through another replica is picked up without a restart.
    pub fn new(max_bytes: u64, ttl: Duration) -> Self {
        let inner = moka::future::Cache::builder()
            .max_capacity(max_bytes)
            .weigher(|k: &String, v: &Arc<SidecarVault>| (k.len() + v.approx_bytes()).min(u32::MAX as usize) as u32)
            .time_to_live(ttl)
            .build();
        Self { inner, max_bytes }
    }

    /// Concurrent misses on one key share a single load.
    pub async fn get_or_load<Fut>(&self, key: &str, load: Fut) -> Result<Arc<SidecarVault>, SidecarError>
    where
        Fut: Future<Output = Result<SidecarVault, SidecarError>>,
    {
        self.inner.try_get_with_by_ref(key, async move { load.await.map(Arc::new) }).await.map_err(|e| (*e).clone())
    }

    pub async fn insert(&self, key: &str, vault: Arc<SidecarVault>) {
        self.inner.insert(key.to_string(), vault).await;
    }

    /// Drop `key` only if it still holds `stale`, so a crowd of failing readers causes one reload, not many.
    pub async fn invalidate_if(&self, key: &str, stale: &Arc<SidecarVault>) {
        if self.inner.get(key).await.is_some_and(|cur| Arc::ptr_eq(&cur, stale)) {
            self.inner.invalidate(key).await;
        }
    }

    pub async fn stats(&self) -> (u64, u64, u64) {
        self.inner.run_pending_tasks().await;
        (self.inner.entry_count(), self.inner.weighted_size(), self.max_bytes)
    }
}

/// Verified bytes of one leaf. Keyed by signed root, so an entry can never be stale. `view` tells apart the
/// per-scope scrubbed versions of a Parquet footer, and is zero for bytes served as they are.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct BlockKey {
    pub root: [u8; 32],
    pub leaf: usize,
    pub view: [u8; 32],
}

#[derive(Clone)]
pub struct Block {
    pub bytes: Bytes,
    pub scrubbed: usize,
}

pub struct BlockCache(Option<moka::sync::Cache<BlockKey, Block>>);

impl BlockCache {
    pub fn new(max_bytes: u64) -> Self {
        Self((max_bytes > 0).then(|| {
            moka::sync::Cache::builder()
                .max_capacity(max_bytes)
                .weigher(|_: &BlockKey, b: &Block| (b.bytes.len() + 160).min(u32::MAX as usize) as u32)
                .build()
        }))
    }
    pub fn get(&self, k: &BlockKey) -> Option<Block> {
        self.0.as_ref()?.get(k)
    }
    /// Copies the bytes: a slice would keep its whole parent buffer alive and break the size accounting.
    pub fn put(&self, k: BlockKey, bytes: &[u8], scrubbed: usize) {
        if let Some(c) = &self.0 {
            c.insert(k, Block { bytes: Bytes::copy_from_slice(bytes), scrubbed });
        }
    }
}
