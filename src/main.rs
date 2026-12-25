use std::io::Write;

use log::{debug, error};
use tobaru::cli;
use tobaru::cli::{help_str, static_help_str};
use tokio::runtime::Builder;

fn print_help(command: &str, static_mode: bool, error: Option<&str>) -> ! {
    if let Some(s) = error {
        eprintln!("ERROR: {}", s);
        eprintln!();
    }
    eprintln!(
        "{}",
        if static_mode {
            static_help_str(command)
        } else {
            help_str(command)
        }
    );
    std::process::exit(if error.is_some() { 1 } else { 0 });
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format(|buf, record| {
            let timestamp = buf.timestamp();
            let level_style = buf.default_level_style(record.level());
            let sanitized_args = format!("{}", record.args())
                .chars()
                .map(|c| {
                    if c.is_ascii_graphic() || c == ' ' {
                        c
                    } else {
                        '?'
                    }
                })
                .collect::<String>();

            writeln!(
                buf,
                "[{} {level_style}{}{level_style:#} {}] {}",
                timestamp,
                record.level(),
                record.target(),
                sanitized_args
            )
        })
        .init();

    let mut args = std::env::args();
    let command = args.next().unwrap();
    let options = cli::parse(args)
        .unwrap_or_else(|error| print_help(&command, error.static_mode, Some(&error.message)));
    if let cli::Mode::Help { static_mode } = options.mode {
        print_help(&command, static_mode, None);
    }

    let num_threads = options.threads.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
    });

    debug!("Worker threads: {}", num_threads);

    let mut builder = if num_threads == 1 {
        Builder::new_current_thread()
    } else {
        let mut mt = Builder::new_multi_thread();
        mt.worker_threads(num_threads);
        mt
    };

    let runtime = builder
        .enable_io()
        .enable_time()
        .build()
        .expect("Could not build tokio runtime");

    let result = runtime.block_on(tobaru::run(options.mode));
    if let Err(error) = result {
        error!("{error}");
        std::process::exit(1);
    }
}
