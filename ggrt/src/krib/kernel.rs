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

//! The trait that reads interfaces and writes routes to the kernel.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::time::Duration;

use tokio::sync::mpsc::UnboundedSender;

use super::interface::InterfaceInfo;
use super::KernelRoute;
use crate::net::IpNetwork;

/// Wait before opening a new watch socket after an error.
pub(super) const WATCH_RETRY: Duration = Duration::from_secs(1);

/// Something that changed in the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelEvent {
    /// Interfaces or their addresses changed. Read them again.
    InterfacesChanged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelError {
    /// Gateway not on a connected subnet (ENETUNREACH).
    Unreachable,
    /// Someone else's route is in the way (EEXIST).
    Exists,
    /// No such route on delete (ESRCH, ENOENT).
    NotFound,
    /// Not allowed to write routes (EPERM).
    Permission,
    /// Any other errno.
    Io(i32),
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KernelError::Unreachable => write!(f, "next hop unreachable"),
            KernelError::Exists => write!(f, "route exists"),
            KernelError::NotFound => write!(f, "route not found"),
            KernelError::Permission => write!(f, "permission denied"),
            KernelError::Io(errno) => write!(f, "{}", io::Error::from_raw_os_error(*errno)),
        }
    }
}

impl Error for KernelError {}

/// Reads interfaces, and writes routes to the kernel's main table, marked
/// as ours.
pub trait Kernel: Send + 'static {
    /// Adds or replaces routes with kernel metric `metric`. One result per
    /// route, in order.
    fn add_routes(
        &mut self,
        metric: u32,
        routes: &[KernelRoute],
    ) -> impl Future<Output = Vec<Result<(), KernelError>>> + Send;

    /// Deletes our routes for these prefixes with kernel metric `metric`.
    /// One result per prefix, in order.
    fn delete_routes(
        &mut self,
        metric: u32,
        prefixes: &[IpNetwork],
    ) -> impl Future<Output = Vec<Result<(), KernelError>>> + Send;

    /// Deletes every route in the main table that we installed, by our
    /// protocol ID, whatever its metric.
    fn delete_all_routes(&mut self) -> impl Future<Output = Result<(), KernelError>> + Send;

    /// Prefixes of our routes in the main table with kernel metric `metric`.
    fn routes(
        &mut self,
        metric: u32,
    ) -> impl Future<Output = Result<Vec<IpNetwork>, KernelError>> + Send;

    /// Every interface and its addresses.
    fn interfaces(
        &mut self,
    ) -> impl Future<Output = Result<Vec<InterfaceInfo>, KernelError>> + Send;

    /// Sends `events` each change in the kernel, until krib is gone.
    fn watch(&mut self, events: UnboundedSender<KernelEvent>) -> Result<(), KernelError>;
}
