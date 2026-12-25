mod access;
mod body;
mod body_io;
mod bridge;
mod chunk_transfer;
pub(crate) mod detect;
pub(crate) mod h2;
mod header_map;
mod header_tuple;
mod http_parser;
mod line_reader;
mod local;
mod message;
mod proxy;
mod routing;
mod string_util;
pub(crate) mod syntax;
mod upload;

#[cfg(test)]
mod idle_tests;
#[cfg(test)]
mod parity_tests;
#[cfg(test)]
mod parser_tests;
#[cfg(test)]
mod session_tests;
#[cfg(test)]
mod timeout_tests;

use access::Access;
use radix_trie::Trie;
use rand::RngExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::async_stream::{AsyncStream, ResponseStream};
use crate::config::{HttpTimeouts, TcpKeepaliveConfig};
use crate::copy_bidirectional::copy_bidirectional;
use crate::tcp::{HttpTargetData, TargetHttpActionData, TargetHttpPathData};
use crate::tokio_util::with_timeout;
use header_map::HeaderMap;
use routing::find_matching_action;

pub(crate) fn log_incomplete_request(addr: &std::net::SocketAddr, error: &std::io::Error) {
    Access::default().finish(addr, false, Some(error));
}

struct CachedTarget<'a> {
    action: &'a TargetHttpActionData,
    stream: Box<dyn AsyncStream>,
    reader: line_reader::LineReader,
}

struct Session<'a> {
    access: Access,
    h2: h2::Context,
    tls: bool,
    stream: ResponseStream,
    reader: Option<line_reader::LineReader>,
    cached_target: Option<CachedTarget<'a>>,
    addr: &'a std::net::SocketAddr,
    tcp_nodelay: bool,
    tcp_keepalive: Option<TcpKeepaliveConfig>,
    timeouts: HttpTimeouts,
}

enum Outcome {
    Continue,
    Close,
    Tunnel(Box<dyn AsyncStream>, line_reader::LineReader),
}

struct Request<'a> {
    data: http_parser::ParsedHttpData,
    verb: String,
    path: String,
    id: String,
    base_path: &'a str,
    action: &'a TargetHttpActionData,
}

impl<'a> Request<'a> {
    fn new(
        data: http_parser::ParsedHttpData,
        id: String,
        path_configs: &'a Trie<String, Vec<TargetHttpPathData>>,
        default_action: &'a TargetHttpActionData,
    ) -> std::io::Result<Self> {
        if data.headers().header_values("host").count() > 1 {
            return Err(std::io::Error::other(
                "Multiple Host fields are not allowed",
            ));
        }
        let first_line = data
            .first_line()
            .strip_suffix(" HTTP/1.1")
            .ok_or_else(|| std::io::Error::other("Not a http/1.1 request"))?;
        let (verb, request_path) = first_line
            .split_once(' ')
            .ok_or_else(|| std::io::Error::other("Invalid http request directive"))?;
        if !syntax::is_token(verb.as_bytes())
            || !request_path.starts_with('/')
            || request_path.contains('#')
            || request_path
                .bytes()
                .any(|byte| byte <= b' ' || byte == 0x7f)
        {
            return Err(std::io::Error::other("Invalid http request path"));
        }

        let verb = verb.to_ascii_uppercase();
        let request_path = request_path.to_owned();

        let (base_path, path_action) =
            find_matching_action(path_configs, default_action, &request_path, &data)?;

        Ok(Self {
            data,
            verb,
            path: request_path,
            id,
            base_path,
            action: path_action,
        })
    }
}

impl<'a> Session<'a> {
    async fn read_request(
        &mut self,
        keepalive: bool,
    ) -> std::io::Result<http_parser::ParsedHttpData> {
        self.access = Access::default();
        let mut reader = self
            .reader
            .take()
            .expect("continued session must retain its reader");
        let request = async {
            if keepalive && reader.unparsed_data().is_empty() {
                let read = with_timeout(
                    self.timeouts.keepalive_idle_timeout_secs,
                    "HTTP keepalive idle",
                    reader.read_more(&mut self.stream),
                )
                .await?;
                if read == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "EOF while reading",
                    ));
                }
            }
            with_timeout(
                self.timeouts
                    .request_header_timeout_secs
                    .resolve(std::num::NonZeroU64::new(10)),
                "HTTP request headers",
                http_parser::ParsedHttpData::parse_request(
                    &mut self.stream,
                    reader,
                    &mut self.access,
                ),
            )
            .await
        };
        tokio::pin!(request);
        if let Some(target) = &mut self.cached_target {
            let mut byte = [0];
            tokio::select! {
                biased;
                _ = target.stream.read(&mut byte) => self.cached_target = None,
                data = &mut request => return data,
            }
        }
        // Preserve partial frontend parsing when an idle backend is retired.
        request.await
    }

    async fn close_target(&mut self) {
        if let Some(mut target) = self.cached_target.take() {
            let _ = target.stream.try_shutdown().await;
        }
    }

    async fn dispatch(&mut self, request: Request<'a>) -> std::io::Result<Outcome> {
        match request.action {
            TargetHttpActionData::CloseConnection => {
                self.access.outcome = "close".into();
                Ok(Outcome::Close)
            }
            TargetHttpActionData::ServeMessage { .. } => self.serve_message(request).await,
            TargetHttpActionData::ServeDirectory { .. } => self.serve_directory(request).await,
            TargetHttpActionData::Forward { .. } => self.forward(request).await,
        }
    }
}

#[cfg(test)]
pub async fn handle_http_stream(
    tcp_nodelay: bool,
    tcp_keepalive: Option<TcpKeepaliveConfig>,
    http: &HttpTargetData,
    stream: Box<dyn AsyncStream>,
    addr: &std::net::SocketAddr,
    initial_data: Option<Vec<u8>>,
) -> std::io::Result<()> {
    handle_http_stream_with_tls(
        tcp_nodelay,
        tcp_keepalive,
        http,
        stream,
        addr,
        initial_data,
        false,
    )
    .await
}

pub async fn handle_http_stream_with_tls(
    tcp_nodelay: bool,
    tcp_keepalive: Option<TcpKeepaliveConfig>,
    http: &HttpTargetData,
    stream: Box<dyn AsyncStream>,
    addr: &std::net::SocketAddr,
    initial_data: Option<Vec<u8>>,
    tls: bool,
) -> std::io::Result<()> {
    let mut session = Session {
        access: Access::default(),
        h2: h2::Context::new(*addr, tcp_nodelay, tcp_keepalive, http),
        tls,
        stream: ResponseStream::new(stream),
        reader: Some(initial_data.map_or_else(
            line_reader::LineReader::new,
            line_reader::LineReader::new_with_data,
        )),
        cached_target: None,
        addr,
        tcp_nodelay,
        tcp_keepalive,
        timeouts: http.http_timeouts,
    };
    let stream_id = format!("{:x}", rand::rng().random::<u64>());
    let mut iteration = 0usize;

    let result = async {
        loop {
            iteration = iteration.wrapping_add(1);
            if iteration > 1 {
                session.stream.flush().await?;
            }
            session.stream.started = false;
            let data = match session.read_request(iteration > 1).await {
                Ok(data) => data,
                Err(error) if !session.access.received && crate::tcp::idle_end(&error) => {
                    log::debug!("[http] {addr} idle connection ended");
                    break;
                }
                Err(error) => {
                    session.access.finish(addr, false, Some(&error));
                    return Err(crate::tcp::reported(error));
                }
            };
            let result = async {
                let request = Request::new(
                    data,
                    format!("{}#{}", stream_id, iteration),
                    &http.path_configs,
                    &http.default_http_action,
                )?;
                session.dispatch(request).await
            }
            .await;
            session
                .access
                .finish(addr, session.stream.started, result.as_ref().err());
            match result.map_err(crate::tcp::reported)? {
                Outcome::Continue => {}
                Outcome::Close => break,
                Outcome::Tunnel(mut target, target_reader) => {
                    let reader = session
                        .reader
                        .take()
                        .expect("upgrade must retain its reader");
                    tokio::try_join!(
                        crate::util::write_all(&mut session.stream, target_reader.unparsed_data()),
                        crate::util::write_all(&mut target, reader.unparsed_data()),
                    )?;
                    return copy_bidirectional(
                        &mut session.stream,
                        &mut target,
                        true,
                        !reader.unparsed_data().is_empty(),
                    )
                    .await
                    .map(|_| ());
                }
            }
        }

        session.stream.flush().await
    }
    .await;
    // A probing client must not learn whether a route exists from how the connection ends.
    if result.is_ok() || !session.stream.started {
        let _ = session.stream.try_shutdown().await;
    }
    session.close_target().await;
    session.h2.clients.shutdown().await;
    result
}
