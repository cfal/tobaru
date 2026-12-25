//! Provides the tobaru library for the program, tests and fuzz targets, with no stable interface.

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
