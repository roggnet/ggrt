// Copyright 2025 bgpgg Authors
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

//! Shared by ggrtd and ggbgpd: krib, BGP, gRPC and shutdown.

use ggrt::bgp::grpc::proto::bgp_service_server::BgpServiceServer;
use ggrt::bgp::grpc::BgpGrpcService;
use ggrt::bgp::server::BgpServer;
use ggrt::bgp::Server as Bgp;
use ggrt::conf::fs as conf_fs;
use ggrt::conf::language::parse;
use ggrt::conf::language_krib::KribServiceBody;
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
use ggrt::krib::BsdKernel;
#[cfg(target_os = "linux")]
use ggrt::krib::LinuxKernel;
use ggrt::krib::{self, KribClient, RunMode};
use std::error::Error;
use std::ffi::c_char;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Duration;
use tikv_jemallocator::Jemalloc;
use tokio::net::UnixListener;
use tokio::runtime::Builder;
use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::time::timeout;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;
use tracing::{error, info};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

/// jemalloc's `malloc_conf`: return freed memory to the OS within a
/// second, from a background thread.
#[repr(transparent)]
struct MallocConf(*const c_char);

// SAFETY: points to a static string that is never written.
unsafe impl Sync for MallocConf {}

#[unsafe(export_name = "_rjem_malloc_conf")]
static MALLOC_CONF: MallocConf =
    MallocConf(c"background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:1000".as_ptr());

/// How long shutdown waits for krib to delete our routes.
const KRIB_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Runs krib with `service krib` and BGP with `service bgp` until SIGTERM
/// or SIGINT. With `need_bgp`, a config without `service bgp` is an error.
pub fn run(config: PathBuf, grpc_socket: PathBuf, need_bgp: bool) -> Result<(), Box<dyn Error>> {
    let krib_body = read_krib_config(&config)?;
    let has_bgp = need_bgp
        || conf_fs::read_service_block(&config, "bgp")
            .map_err(|e| format!("{}: {}", config.display(), e))?
            .is_some();
    let server = has_bgp.then(|| {
        BgpServer::new(config.clone()).unwrap_or_else(|err| {
            eprintln!(
                "Error: failed to start BGP server from {}: {}",
                config.display(),
                err
            );
            process::exit(1);
        })
    });
    if server.is_none() && krib_body.is_none() {
        return Err(format!("{}: no service blocks", config.display()).into());
    }

    let level = match server
        .as_ref()
        .map(|server| server.config.log_level.to_lowercase())
    {
        Some(level) => match level.as_str() {
            "error" => LevelFilter::ERROR,
            "warn" => LevelFilter::WARN,
            "debug" => LevelFilter::DEBUG,
            "trace" => LevelFilter::TRACE,
            _ => LevelFilter::INFO,
        },
        None => LevelFilter::INFO,
    };
    tracing_subscriber::fmt()
        .with_max_level(level)
        .json()
        .with_current_span(false)
        .with_span_events(FmtSpan::NONE)
        .init();

    let runtime = Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(serve(grpc_socket, server, krib_body))
}

async fn serve(
    grpc_socket: PathBuf,
    server: Option<BgpServer>,
    krib_body: Option<KribServiceBody>,
) -> Result<(), Box<dyn Error>> {
    let run_mode = match &krib_body {
        Some(body) => RunMode::InstallRoutes {
            metric: body.metric(),
        },
        None => RunMode::InterfacesOnly,
    };
    let krib = start_krib(run_mode).await?;
    info!(?run_mode, "krib started");

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    let bgp = match server {
        Some(mut server) => {
            server.set_krib(krib.clone());
            let bgp = serve_bgp(&grpc_socket, server, &mut sigterm, &mut sigint).await?;
            Some(bgp)
        }
        None => {
            wait_for_signal(&mut sigterm, &mut sigint).await;
            None
        }
    };

    if let Some(bgp) = bgp {
        if let Err(e) = bgp.shutdown().await {
            error!(error = %e, "BGP server shutdown failed");
        }
        if let Err(e) = fs::remove_file(&grpc_socket) {
            error!(error = %e, grpc_socket = %grpc_socket.display(), "failed to remove gRPC socket");
        }
    }
    if timeout(KRIB_SHUTDOWN_TIMEOUT, krib.shutdown())
        .await
        .is_err()
    {
        error!("krib shutdown timed out");
    }
    Ok(())
}

/// Starts BGP and its gRPC service, and serves until a signal.
async fn serve_bgp(
    grpc_socket: &Path,
    server: BgpServer,
    sigterm: &mut Signal,
    sigint: &mut Signal,
) -> Result<Bgp, Box<dyn Error>> {
    let socket = conf_fs::bind_socket(grpc_socket).map_err(|e| {
        format!(
            "gRPC socket {}: {}; pick another path with --grpc-socket <path>",
            grpc_socket.display(),
            e
        )
    })?;
    socket.set_nonblocking(true)?;
    let socket = UnixListener::from_std(socket)?;

    info!(
        bgp_addr = %server.config.listen_addr,
        grpc_socket = %grpc_socket.display(),
        asn = server.config.asn,
        router_id = %server.config.router_id,
        "BGP starting"
    );

    let bgp = server.start().await?;
    let grpc_service = BgpGrpcService::new(bgp.clone());

    tokio::select! {
        result = Server::builder()
            .add_service(BgpServiceServer::new(grpc_service))
            .serve_with_incoming(UnixListenerStream::new(socket)) => {
            if let Err(e) = result {
                error!(error = %e, "gRPC server error");
            }
        },
        _ = wait_for_signal(sigterm, sigint) => {},
    }
    Ok(bgp)
}

async fn wait_for_signal(sigterm: &mut Signal, sigint: &mut Signal) {
    tokio::select! {
        _ = sigterm.recv() => info!("received SIGTERM; shutting down"),
        _ = sigint.recv() => info!("received SIGINT; shutting down"),
    }
}

/// The `service krib` block of ggrt.conf, if any.
fn read_krib_config(path: &Path) -> Result<Option<KribServiceBody>, String> {
    let text = conf_fs::read_service_block(path, "krib")
        .map_err(|e| format!("{}: {}", path.display(), e))?;
    let Some(text) = text else {
        return Ok(None);
    };
    let root = parse(&text).map_err(|e| format!("{}: {}", path.display(), e))?;
    Ok(root.krib().cloned())
}

#[cfg(target_os = "linux")]
async fn start_krib(run_mode: RunMode) -> Result<KribClient, String> {
    let krib_error = |e| format!("krib: {}", e);
    let kernel = LinuxKernel::new().map_err(krib_error)?;
    krib::start(kernel, run_mode).await.map_err(krib_error)
}

/// Starts krib. Installing routes isn't supported here yet.
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
async fn start_krib(run_mode: RunMode) -> Result<KribClient, String> {
    if run_mode != RunMode::InterfacesOnly {
        return Err("krib: installing routes is only supported on Linux for now".to_string());
    }
    let krib_error = |e| format!("krib: {}", e);
    let kernel = BsdKernel::new().map_err(krib_error)?;
    krib::start(kernel, run_mode).await.map_err(krib_error)
}
