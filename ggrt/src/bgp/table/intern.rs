// Copyright 2026 ggrt Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! One shared copy of each distinct set of path attributes.

use crate::bgp::table::{Path, PathAttrs};
use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

/// Fewest entries before a purge.
const MIN_PURGE_LEN: usize = 1024;

static CACHE: LazyLock<Mutex<AttrCache>> = LazyLock::new(|| Mutex::new(AttrCache::default()));

/// Attribute sets in use. An entry only the cache holds is garbage until
/// the next purge.
#[derive(Default)]
struct AttrCache {
    attrs: HashSet<Arc<PathAttrs>>,
    /// Entries left by the last purge.
    purged_len: usize,
    /// Lookups since the last purge.
    lookups: usize,
}

impl AttrCache {
    fn intern(&mut self, attrs: Arc<PathAttrs>) -> Arc<PathAttrs> {
        self.lookups += 1;
        if let Some(existing) = self.attrs.get(&*attrs) {
            return Arc::clone(existing);
        }
        let threshold = self.purged_len.max(MIN_PURGE_LEN);
        if self.attrs.len() >= 2 * threshold || self.lookups >= 2 * threshold {
            self.purge();
        }
        self.attrs.insert(Arc::clone(&attrs));
        attrs
    }

    fn purge(&mut self) {
        self.attrs.retain(|attrs| Arc::strong_count(attrs) > 1);
        self.attrs.shrink_to_fit();
        self.purged_len = self.attrs.len();
        self.lookups = 0;
    }
}

/// The shared copy of `attrs`.
pub fn intern(attrs: Arc<PathAttrs>) -> Arc<PathAttrs> {
    CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .intern(attrs)
}

/// Point `path` at the shared copy of its attributes.
pub fn intern_path(path: &mut Arc<Path>) {
    let attrs = intern(Arc::clone(&path.attrs));
    if !Arc::ptr_eq(&attrs, &path.attrs) {
        Arc::make_mut(path).attrs = attrs;
    }
}

/// Drop attribute sets no path uses anymore.
pub fn purge() {
    CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .purge();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::msg_update::NextHopAddr;
    use std::net::Ipv4Addr;

    fn attrs(med: u32) -> Arc<PathAttrs> {
        Arc::new(PathAttrs {
            med: Some(med),
            ..PathAttrs::local(NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)))
        })
    }

    #[test]
    fn test_intern() {
        let mut cache = AttrCache::default();
        let first = cache.intern(attrs(1));
        let same = cache.intern(attrs(1));
        let other = cache.intern(attrs(2));
        assert!(Arc::ptr_eq(&first, &same));
        assert!(!Arc::ptr_eq(&first, &other));

        drop(other);
        cache.purge();
        assert_eq!(cache.attrs.len(), 1);
        assert!(Arc::ptr_eq(&cache.intern(attrs(1)), &first));
    }

    #[test]
    fn test_purge_on_growth() {
        let mut cache = AttrCache::default();
        for med in 0..(4 * MIN_PURGE_LEN as u32) {
            cache.intern(attrs(med));
        }
        assert!(cache.attrs.len() < 2 * MIN_PURGE_LEN + 1);
    }
}
