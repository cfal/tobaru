//! Provides the tobaru library for the program, tests and fuzz targets, with no stable interface.
//!
//! Dependencies run from `lifecycle` to listeners and tunnels, from `tcp` to `http`,
//! and from both to `backend`, which uses `tunnel` to reach services behind a tunnel.
//! All of them use `config`. The only cycle is that `config` uses `http::syntax` to
//! validate header names and values.

mod backend;
pub mod cli;
mod config;
mod firewall;
mod hostname;
mod http;
mod lifecycle;
mod net;
mod tcp;
#[cfg(test)]
mod test_util;
mod tls;
mod tunnel;
mod udp;

use std::io;

pub async fn run(mode: cli::Mode) -> io::Result<()> {
    match mode {
        cli::Mode::Config { paths, urls, quick } => lifecycle::run(paths, urls, quick).await,
        cli::Mode::Static {
            address,
            directory,
            cache_secs,
            dry_run,
        } => {
            let config = config::static_http_server(address, directory, cache_secs).await?;
            lifecycle::run_standalone(config, dry_run).await
        }
        cli::Mode::Help { .. } => Ok(()),
    }
}
