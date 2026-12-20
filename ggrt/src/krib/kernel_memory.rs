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

//! In-memory kernel, for tests and dry runs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::mpsc::UnboundedSender;

use super::interface::InterfaceInfo;
use super::kernel::{Kernel, KernelError, KernelEvent};
use super::KernelRoute;
use crate::net::IpNetwork;

#[derive(Default)]
struct MemoryState {
    /// Routes and their metrics.
    routes: HashMap<IpNetwork, (KernelRoute, u32)>,
    errors: HashMap<IpNetwork, KernelError>,
    interfaces: Vec<InterfaceInfo>,
    watchers: Vec<UnboundedSender<KernelEvent>>,
}

/// Kernel routes kept in memory. Clones share the same state.
#[derive(Clone, Default)]
pub struct MemoryKernel {
    state: Arc<Mutex<MemoryState>>,
}

impl MemoryKernel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Installed routes.
    pub fn routes(&self) -> HashMap<IpNetwork, KernelRoute> {
        self.lock()
            .routes
            .iter()
            .map(|(prefix, (route, _))| (*prefix, route.clone()))
            .collect()
    }

    /// The metric of the installed route for `prefix`.
    pub fn metric(&self, prefix: &IpNetwork) -> Option<u32> {
        self.lock().routes.get(prefix).map(|(_, metric)| *metric)
    }

    /// Removes a route, as the kernel does when a link goes down.
    pub fn remove_route(&self, prefix: &IpNetwork) {
        self.lock().routes.remove(prefix);
    }

    /// Fails every add of `prefix` with `error`, or stops failing with `None`.
    /// `Permission` also fails the startup delete.
    pub fn set_error(&self, prefix: IpNetwork, error: Option<KernelError>) {
        let mut state = self.lock();
        match error {
            Some(error) => state.errors.insert(prefix, error),
            None => state.errors.remove(&prefix),
        };
    }

    /// Replaces the interfaces and tells watchers.
    pub fn set_interfaces(&self, interfaces: Vec<InterfaceInfo>) {
        let mut state = self.lock();
        state.interfaces = interfaces;
        state
            .watchers
            .retain(|events| events.send(KernelEvent::InterfacesChanged).is_ok());
    }

    fn lock(&self) -> MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Kernel for MemoryKernel {
    async fn add_routes(
        &mut self,
        metric: u32,
        routes: &[KernelRoute],
    ) -> Vec<Result<(), KernelError>> {
        let mut state = self.lock();
        routes
            .iter()
            .map(|route| {
                if let Some(error) = state.errors.get(&route.prefix) {
                    return Err(error.clone());
                }
                state.routes.insert(route.prefix, (route.clone(), metric));
                Ok(())
            })
            .collect()
    }

    /// A route with another metric is not ours to delete: `NotFound`.
    async fn delete_routes(
        &mut self,
        metric: u32,
        prefixes: &[IpNetwork],
    ) -> Vec<Result<(), KernelError>> {
        let mut state = self.lock();
        prefixes
            .iter()
            .map(|prefix| match state.routes.get(prefix) {
                Some((_, installed)) if *installed == metric => {
                    state.routes.remove(prefix);
                    Ok(())
                }
                _ => Err(KernelError::NotFound),
            })
            .collect()
    }

    async fn delete_all_routes(&mut self) -> Result<(), KernelError> {
        let mut state = self.lock();
        let prefixes: Vec<IpNetwork> = state.routes.keys().copied().collect();
        for prefix in prefixes {
            match state.errors.get(&prefix) {
                Some(KernelError::Permission) => return Err(KernelError::Permission),
                Some(_) => {}
                None => {
                    state.routes.remove(&prefix);
                }
            }
        }
        Ok(())
    }

    async fn routes(&mut self, metric: u32) -> Result<Vec<IpNetwork>, KernelError> {
        Ok(self
            .lock()
            .routes
            .iter()
            .filter(|(_, (_, installed))| *installed == metric)
            .map(|(prefix, _)| *prefix)
            .collect())
    }

    async fn interfaces(&mut self) -> Result<Vec<InterfaceInfo>, KernelError> {
        Ok(self.lock().interfaces.clone())
    }

    fn watch(&mut self, events: UnboundedSender<KernelEvent>) -> Result<(), KernelError> {
        self.lock().watchers.push(events);
        Ok(())
    }
}
