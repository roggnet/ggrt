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

//! Interned values: one shared copy per distinct value, like FRR's
//! attribute hash. A value leaves its table when its last user drops it.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::ops::Deref;
use std::ptr;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};

static HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// A type with a table of interned values.
pub trait Intern: Eq + Hash + Sized + 'static {
    fn table() -> &'static InternTable<Self>;
}

/// Interned values by hash. A value whose hash another value holds is not
/// in the table, and is not shared.
pub struct InternTable<T: Intern>(Mutex<HashMap<u64, Weak<Entry<T>>>>);

impl<T: Intern> Default for InternTable<T> {
    fn default() -> Self {
        InternTable(Mutex::new(HashMap::new()))
    }
}

impl<T: Intern> InternTable<T> {
    fn lock(&self) -> MutexGuard<'_, HashMap<u64, Weak<Entry<T>>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Entry<T: Intern> {
    value: T,
    hash: u64,
}

impl<T: Intern> Drop for Entry<T> {
    fn drop(&mut self) {
        let mut table = T::table().lock();
        if table
            .get(&self.hash)
            .is_some_and(|entry| ptr::eq(entry.as_ptr(), self))
        {
            table.remove(&self.hash);
        }
    }
}

/// The one shared copy of a value. Cloning is cheap. Build one with
/// `into()`.
pub struct Interned<T: Intern>(Arc<Entry<T>>);

impl<T: Intern> From<T> for Interned<T> {
    fn from(value: T) -> Self {
        let hash = HASHER.hash_one(&value);
        let mut table = T::table().lock();
        // Dropped after the lock is released: dropping an Entry takes it.
        let existing = table.get(&hash).and_then(Weak::upgrade);
        let interned = match &existing {
            Some(entry) if entry.value == value => Interned(Arc::clone(entry)),
            Some(_) => Interned(Arc::new(Entry { value, hash })),
            None => {
                let entry = Arc::new(Entry { value, hash });
                table.insert(hash, Arc::downgrade(&entry));
                Interned(entry)
            }
        };
        drop(table);
        drop(existing);
        interned
    }
}

impl<T: Intern> Interned<T> {
    pub fn ptr_eq(this: &Self, other: &Self) -> bool {
        Arc::ptr_eq(&this.0, &other.0)
    }

    pub fn as_ptr(this: &Self) -> *const T {
        &this.0.value
    }
}

impl<T: Intern> Clone for Interned<T> {
    fn clone(&self) -> Self {
        Interned(Arc::clone(&self.0))
    }
}

impl<T: Intern> Deref for Interned<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0.value
    }
}

impl<T: Intern> PartialEq for Interned<T> {
    fn eq(&self, other: &Self) -> bool {
        Interned::ptr_eq(self, other) || self.0.value == other.0.value
    }
}

impl<T: Intern> Eq for Interned<T> {}

impl<T: Intern> Hash for Interned<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.value.hash(state);
    }
}

impl<T: Intern + fmt::Debug> fmt::Debug for Interned<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.value.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Eq, Hash)]
    struct Value(u32);

    impl Intern for Value {
        fn table() -> &'static InternTable<Self> {
            static TABLE: LazyLock<InternTable<Value>> = LazyLock::new(InternTable::default);
            &TABLE
        }
    }

    fn in_table(value: &Value) -> bool {
        Value::table()
            .lock()
            .get(&HASHER.hash_one(value))
            .is_some_and(|entry| entry.strong_count() > 0)
    }

    // Each test uses its own values: the table is shared by all tests.
    #[test]
    fn test_shared() {
        let first = Interned::from(Value(1001));
        let same = Interned::from(Value(1001));
        let other = Interned::from(Value(1002));
        assert!(Interned::ptr_eq(&first, &same));
        assert!(!Interned::ptr_eq(&first, &other));
    }

    #[test]
    fn test_removed_with_last_user() {
        let first = Interned::from(Value(2001));
        let second = Interned::from(Value(2001));
        drop(first);
        assert!(in_table(&Value(2001)));
        drop(second);
        assert!(!in_table(&Value(2001)));
    }

    #[test]
    fn test_hash_collision_not_shared() {
        let first = Interned::from(Value(3001));
        let hash = HASHER.hash_one(Value(3001));
        let collision = Interned(Arc::new(Entry {
            value: Value(3002),
            hash,
        }));
        drop(collision);
        assert!(in_table(&Value(3001)));
        assert!(Interned::ptr_eq(&Interned::from(Value(3001)), &first));
    }
}
