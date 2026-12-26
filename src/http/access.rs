use super::{string_util::log_path, syntax};
use crate::backend::BackendFailure;
use log::Level;
use std::{borrow::Cow, fmt, io, net::SocketAddr};

#[derive(Default)]
pub(super) struct Access {
    request: String,
    pub received: bool,
    pub outcome: Cow<'static, str>,
}

impl Access {
    pub fn request_line(&mut self, line: &str) {
        let Some((method, path)) = line
            .rsplit_once(" HTTP/")
            .map(|(line, _)| line)
            .and_then(|line| line.split_once(' '))
        else {
            return;
        };
        if syntax::is_token(method.as_bytes()) && path.starts_with('/') && !path.contains(' ') {
            self.identify(method, path);
        }
    }

    pub fn identify(&mut self, method: &str, path: &str) {
        if log::log_enabled!(Level::Warn) {
            let path = if path.is_empty() { "-" } else { path };
            self.request
                .reserve(method.len().min(64) + 1 + path.len().min(256));
            self.request.extend(method.chars().take(64));
            self.request.push(' ');
            self.request.extend(log_path(path));
        }
    }

    pub fn write(&self, addr: &SocketAddr, level: Level, outcome: impl fmt::Display) {
        let request = if self.request.is_empty() {
            "- -"
        } else {
            &self.request
        };
        log::log!(level, "[http] {addr} {request} [{outcome}]");
    }

    pub fn finish(&self, addr: &SocketAddr, started: bool, error: Option<&io::Error>) {
        let Some(error) = error else {
            self.write(addr, Level::Info, &self.outcome);
            return;
        };
        if let Some(backend) = BackendFailure::get(error) {
            self.write(addr, Level::Warn, format_args!("no answer: {backend}"));
            return;
        }
        let reason = crate::net::failure::log_detail(error);
        let state = if started {
            "response failed after start"
        } else {
            "no answer"
        };
        self.write(addr, Level::Info, format_args!("{state}: {reason}"));
    }
}
