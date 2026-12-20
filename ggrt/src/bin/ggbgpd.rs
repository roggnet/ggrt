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

//! Runs `service bgp` and `service krib` of ggrt.conf.

mod daemon;

use clap::Parser;
use ggrt::conf::fs as conf_fs;
use std::error::Error;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "ggbgpd")]
#[command(about = "BGP daemon: BGP and krib", version)]
struct Args {
    /// Path to ggrt.conf. Defaults to `/etc/ggrt/ggrt.conf`.
    #[arg(short, long, default_value_os_t = conf_fs::default_config_path())]
    config: PathBuf,

    /// gRPC socket. Defaults to `/run/ggrt/ggbgpd.sock` as root, else
    /// `$XDG_RUNTIME_DIR/ggrt/ggbgpd.sock` or `/tmp/ggrt-<uid>/ggbgpd.sock`.
    #[arg(long, default_value_os_t = conf_fs::default_socket_path("ggbgpd"))]
    grpc_socket: PathBuf,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    daemon::run(args.config, args.grpc_socket, true)
}
