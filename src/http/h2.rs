mod body;
mod client;
mod deadline;
mod exchange;
mod frontend;
mod io;
#[cfg(test)]
pub(crate) mod tests;

pub(crate) use client::Clients;
pub(crate) use exchange::Context;

use super::{
    local,
    message::{self, invalid, io_error, progress, Respond, SendBody},
    routing, Access,
};
use crate::config::Http2Config;
use crate::http::target::{HttpTargetData, TargetHttpActionData};
use crate::net::stream::AsyncStream;
use crate::tcp::{TargetActionData, TargetData};
use body::{H2Body, H2Response};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

pub(crate) struct Admission {
    connections: Arc<Semaphore>,
    backends: Arc<Semaphore>,
    physical_backends: Arc<Semaphore>,
    reload: Option<watch::Receiver<()>>,
}

impl Admission {
    pub fn new(config: Http2Config, reload: Option<watch::Receiver<()>>) -> Self {
        Self {
            connections: Arc::new(Semaphore::new(config.max_connections.get())),
            backends: Arc::new(Semaphore::new(config.max_backend_connections.get())),
            physical_backends: Arc::new(Semaphore::new(config.max_backend_connections.get())),
            reload,
        }
    }
}

async fn retired(generation: &mut Option<watch::Receiver<()>>) {
    match generation {
        Some(receiver) => {
            let _ = receiver.changed().await;
        }
        None => std::future::pending::<()>().await,
    }
}

pub(crate) fn validate_config(http: &HttpTargetData) -> std::io::Result<()> {
    use radix_trie::TrieCommon;
    for action in std::iter::once(&http.default_http_action).chain(
        http.path_configs
            .iter()
            .flat_map(|(_, paths)| paths.iter().map(|path| &path.http_action)),
    ) {
        let fields = match action {
            TargetHttpActionData::ServeMessage {
                status_code,
                content,
                response_headers,
                ..
            } => {
                if *status_code < 200 {
                    return Err(invalid("H2 local responses require final status >= 200"));
                }
                let mut response = local_head(*status_code, response_headers, None, "")?;
                message::validate_response(
                    &mut response,
                    http.http2.max_header_list_size.get() as usize,
                )?;
                if message::content_length(response.headers())?
                    .is_some_and(|n| n != content.len() as u64)
                {
                    return Err(invalid("Local Content-Length differs from content"));
                }
                Some(response_headers)
            }
            TargetHttpActionData::ServeDirectory {
                not_found_content,
                response_headers,
                response_id_header_name,
                ..
            } => {
                if let Some(content) = not_found_content {
                    let longest_id = format!("{:x}#{}", u64::MAX, u32::MAX);
                    let mut response = local_head(
                        404,
                        &Default::default(),
                        response_id_header_name.as_deref(),
                        &longest_id,
                    )?;
                    message::set(response.headers_mut(), "content-type", "text/plain")?;
                    message::set(
                        response.headers_mut(),
                        "content-length",
                        &content.len().to_string(),
                    )?;
                    message::validate_response(
                        &mut response,
                        http.http2.max_header_list_size.get() as usize,
                    )?;
                }
                Some(response_headers)
            }
            _ => None,
        };
        if let Some(fields) = fields {
            let mut headers = http::HeaderMap::new();
            for (name, value) in fields {
                message::set(&mut headers, name, value)?;
            }
            message::validate_multiplexed(
                &headers,
                false,
                http.http2.max_header_list_size.get() as usize,
            )?;
        }
    }
    Ok(())
}

fn h2_error(error: h2::Error) -> std::io::Error {
    // Display includes peer-supplied GOAWAY debug data.
    if let Some(reason) = error.reason() {
        let event = if error.is_reset() {
            "stream reset"
        } else {
            "connection closed"
        };
        let direction = if error.is_remote() {
            "by peer"
        } else {
            "locally"
        };
        return std::io::Error::other(format!("HTTP/2 {event} {direction}: {reason:?}"));
    }
    if error.is_io() {
        error.into_io().unwrap()
    } else {
        io_error(error)
    }
}

pub(crate) async fn handle(
    stream: Box<dyn AsyncStream>,
    addr: std::net::SocketAddr,
    target: Arc<TargetData>,
    initial: Option<Vec<u8>>,
) -> std::io::Result<()> {
    let TargetActionData::Http(http) = &target.action_data else {
        unreachable!()
    };
    let _connection = http
        .h2_admission
        .connections
        .clone()
        .try_acquire_owned()
        .map_err(|_| std::io::Error::other("max_connections reached"))?;
    let config = http.http2;
    let context = Arc::new(Context::new(
        addr,
        target.tcp_nodelay,
        target.tcp_keepalive,
        http,
    ));
    let mut reload = http.h2_admission.reload.clone();
    let header_seconds = http
        .http_timeouts
        .request_header_timeout_secs
        .resolve(Some(config.header_timeout_secs));
    let mut io = io::TimedIo::new(
        stream,
        initial.unwrap_or_default(),
        true,
        header_seconds.map(|seconds| Duration::from_secs(seconds.get())),
        config.max_header_list_size.get() as usize * 4,
        config.max_concurrent_streams.get() as usize,
    );
    let mut watchdog = io.watchdog();
    let mut connection = {
        let handshake = progress(config.connect_timeout_secs.get(), async {
            h2::server::Builder::new()
                .max_concurrent_streams(config.max_concurrent_streams.get())
                .max_header_list_size(config.max_header_list_size.get())
                .initial_window_size(65535)
                .initial_connection_window_size(1024 * 1024)
                .max_send_buffer_size(16384)
                .max_concurrent_reset_streams(64)
                .max_pending_accept_reset_streams(64)
                .reset_stream_duration(Duration::from_secs(1))
                .handshake(&mut io)
                .await
                .map_err(h2_error)
        });
        let result = tokio::select! {
            result = handshake => result,
            error = &mut watchdog => Err(error),
            _ = retired(&mut reload) => return Ok(()),
        };
        match result {
            Ok(connection) => connection,
            Err(_) => {
                // Consumes the result to release the handshake borrow before inspecting io.
                let error = result.err().unwrap();
                if io.awaiting_first_byte() && crate::net::failure::idle_end(&error) {
                    return Ok(());
                }
                return Err(error);
            }
        }
    };
    let mut tasks = JoinSet::new();
    let answered = Arc::new(AtomicBool::new(false));
    let mut admitted = 0;
    let limit = config.max_concurrent_streams.get();
    let idle_timeout = http.http_timeouts.keepalive_idle_timeout_secs;
    let idle_wait = || {
        crate::net::with_timeout(
            idle_timeout,
            "HTTP/2 keepalive idle",
            std::future::pending::<std::io::Result<()>>(),
        )
    };
    let idle = idle_wait();
    tokio::pin!(idle);
    let mut draining = false;
    let mut deadline = tokio::time::Instant::now();
    let result = loop {
        let unanswered =
            !draining && admitted != 0 && tasks.is_empty() && !answered.load(Ordering::Acquire);
        tokio::select! {
            biased;
            error = &mut watchdog => break Err(error),
            _ = retired(&mut reload), if !draining => {}
            _ = tokio::time::sleep_until(deadline), if draining => { connection.abrupt_shutdown(h2::Reason::CANCEL); break Ok(()); }
            _ = &mut idle, if tasks.is_empty() && !draining => {}
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result { log::error!("[h2] stream task failed: {error}"); }
                idle.set(idle_wait());
                continue;
            }
            // Refused requests cannot postpone GOAWAY after the budget is spent.
            next = connection.accept(), if !unanswered || admitted < limit => match next {
                Some(Ok((request, mut response))) => {
                    let pending = !answered.load(Ordering::Acquire);
                    if draining || tasks.len() >= limit as usize || (pending && admitted == limit) {
                        if log::log_enabled!(log::Level::Debug) {
                            let mut access = Access::default();
                            access.identify(request.method().as_str(), request.uri().path());
                            access.write(&addr, log::Level::Debug, "refused stream");
                        }
                        response.send_reset(h2::Reason::REFUSED_STREAM);
                        continue;
                    }
                    if pending { admitted += 1; }
                    spawn_stream(&mut tasks, request, response, context.clone(), target.clone(), answered.clone());
                    continue;
                }
                Some(Err(error)) => break Err(h2_error(error)),
                None => break Ok(()),
            },
            // Gives already queued requests priority over closing after a miss.
            _ = std::future::ready(()), if unanswered => {}
        }
        draining = true;
        deadline =
            tokio::time::Instant::now() + Duration::from_secs(config.drain_timeout_secs.get());
        connection.graceful_shutdown();
    };
    drop(connection);
    let result = match (result, io.incomplete_frame()) {
        (Ok(()), true) if !draining => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "Incomplete HTTP/2 frame or header block",
        )),
        (Err(error), false) if tasks.is_empty() && crate::net::failure::idle_end(&error) => Ok(()),
        (result, _) => result,
    };
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    context.clients.shutdown().await;
    result
}

fn spawn_stream(
    tasks: &mut JoinSet<()>,
    request: Request<h2::RecvStream>,
    response: h2::server::SendResponse<Bytes>,
    context: Arc<Context>,
    target: Arc<TargetData>,
    answered: Arc<AtomicBool>,
) {
    let mut access = Access::default();
    access.identify(request.method().as_str(), request.uri().path());
    let stream_log = StreamLog {
        access,
        addr: context.addr,
        response: H2Response::new(response, answered),
        result: None,
    };
    tasks.spawn(serve_stream(request, stream_log, context, target));
}

// Owns the log before spawn because the task may be aborted before its first poll.
struct StreamLog {
    access: Access,
    addr: std::net::SocketAddr,
    response: H2Response,
    result: Option<std::io::Result<()>>,
}

impl Drop for StreamLog {
    fn drop(&mut self) {
        let result = self
            .result
            .take()
            .unwrap_or_else(|| Err(std::io::ErrorKind::ConnectionAborted.into()));
        self.access.finish(
            &self.addr,
            result.is_err() && self.response.started(),
            result.as_ref().err(),
        );
    }
}

async fn serve_stream(
    request: Request<h2::RecvStream>,
    mut stream_log: StreamLog,
    context: Arc<Context>,
    target: Arc<TargetData>,
) {
    let stream_id = request.body().stream_id();
    let (parts, body) = request.into_parts();
    let mut request = Request::from_parts(parts, ());
    let mut response = stream_log.response.clone();
    let limit = context.config.max_header_list_size.get() as usize;
    if let Err(error) = message::normalize_request(&mut request, limit) {
        stream_log.result = Some(Err(error));
        response.reset(h2::Reason::PROTOCOL_ERROR);
        return;
    }
    let has_body = !body.is_end_stream();
    let mut body = H2Body::new(body);
    let access = &mut stream_log.access;
    let operation = async {
        let TargetActionData::Http(http) = &target.action_data else {
            unreachable!()
        };
        let path = request.uri().path_and_query().unwrap().as_str().to_owned();
        let (base, action) = routing::find_matching_headers(
            &http.path_configs,
            &http.default_http_action,
            &path,
            |name| {
                routing::single_required_header(
                    name,
                    request
                        .headers()
                        .get_all(name)
                        .iter()
                        .map(|value| value.to_str().map_err(io_error)),
                )
            },
        )?;
        let request_id = format!("{:x}#{}", rand::random::<u64>(), stream_id.as_u32());
        match action {
            TargetHttpActionData::CloseConnection => {
                access.outcome = "close".into();
                response.reset(h2::Reason::INTERNAL_ERROR);
            }
            TargetHttpActionData::Forward { .. } => {
                access.outcome = "forward".into();
                exchange::forward(
                    &context,
                    exchange::Plan {
                        action,
                        base_path: base,
                        request_id: &request_id,
                    },
                    request,
                    &mut body,
                    &mut response,
                    has_body,
                )
                .await?;
            }
            _ => {
                local_response(
                    action,
                    &request,
                    base,
                    &request_id,
                    &mut response,
                    context.config,
                    access,
                )
                .await?
            }
        }
        Ok::<_, std::io::Error>(())
    };
    let result = tokio::select! { biased; result = stream_log.response.cancelled() => result, result = operation => result };
    if result.is_err() {
        response.reset(h2::Reason::INTERNAL_ERROR);
    }
    stream_log.result = Some(result);
}

async fn local_response(
    action: &TargetHttpActionData,
    request: &Request<()>,
    base: &str,
    id: &str,
    output: &mut H2Response,
    config: Http2Config,
    access: &mut Access,
) -> std::io::Result<()> {
    if message::expect_continue(request.headers())? {
        access.outcome = if matches!(action, TargetHttpActionData::ServeMessage { .. }) {
            "serve message: expectation failed"
        } else {
            "serve file: expectation failed"
        }
        .into();
        return output
            .head(Response::builder().status(417).body(()).unwrap(), true)
            .await;
    }
    let (mut response, file, content) = match action {
        TargetHttpActionData::ServeMessage {
            status_code,
            content,
            response_headers,
            response_id_header_name,
            ..
        } => {
            access.outcome = format!("serve message: {status_code}").into();
            (
                local_head(
                    *status_code,
                    response_headers,
                    response_id_header_name.as_deref(),
                    id,
                )?,
                None,
                content.as_bytes(),
            )
        }
        TargetHttpActionData::ServeDirectory {
            path,
            not_found_content,
            response_headers,
            response_id_header_name,
        } => {
            if request.method() != http::Method::GET && request.method() != http::Method::HEAD {
                access.outcome = "serve file: method not implemented".into();
                return output
                    .head(
                        local_head(
                            501,
                            &Default::default(),
                            response_id_header_name.as_deref(),
                            id,
                        )?,
                        true,
                    )
                    .await;
            }
            let requested = local::static_file_path(
                path,
                request.uri().path_and_query().unwrap().as_str(),
                base,
            )?;
            let selected = local::resolve_file(path, &requested).await;
            let file = match selected {
                Ok(path) if tokio::fs::metadata(&path).await?.is_file() => Some(path),
                Ok(_) => {
                    access.outcome = "serve file: invalid, not a file".into();
                    None
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    access.outcome = "serve file: not found".into();
                    None
                }
                Err(error) => return Err(error),
            };
            if let Some(file) = file {
                let mut response = local_head(
                    200,
                    response_headers,
                    response_id_header_name.as_deref(),
                    id,
                )?;
                let mime = mime_guess::from_path(&file).first_or_octet_stream();
                access.outcome = format!("serve file: {}", mime.essence_str()).into();
                if !response.headers().contains_key("content-type") {
                    message::set(response.headers_mut(), "content-type", mime.essence_str())?;
                }
                (response, Some(tokio::fs::File::open(file).await?), &b""[..])
            } else {
                let mut response = local_head(
                    404,
                    &Default::default(),
                    response_id_header_name.as_deref(),
                    id,
                )?;
                let Some(content) = not_found_content else {
                    return output.head(response, true).await;
                };
                message::set(response.headers_mut(), "content-type", "text/plain")?;
                (response, None, content.as_bytes())
            }
        }
        _ => unreachable!(),
    };
    if response.status().is_informational() {
        return Err(invalid("Local response must be final"));
    }
    let length = match &file {
        Some(file) => file.metadata().await?.len(),
        None => content.len() as u64,
    };
    if message::content_length(response.headers())?.is_some_and(|value| value != length) {
        return Err(invalid("Local Content-Length differs from content"));
    }
    let empty = message::bodyless(request.method(), response.status());
    if !empty
        || request.method() == http::Method::HEAD
            && !matches!(
                response.status(),
                StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT
            )
    {
        message::set(
            response.headers_mut(),
            "content-length",
            &length.to_string(),
        )?;
    }
    message::validate_response(&mut response, config.max_header_list_size.get() as usize)?;
    output.head(response, empty || length == 0).await?;
    if empty || length == 0 {
        return Ok(());
    }
    let seconds = config.body_progress_timeout_secs.get();
    if let Some(mut file) = file {
        let mut buffer = vec![0; message::CHUNK_SIZE];
        let mut remaining = length;
        loop {
            let n = progress(seconds, file.read(&mut buffer)).await?;
            if n == 0 {
                if remaining != 0 {
                    return Err(invalid("Local file shrank during response"));
                }
                break;
            }
            remaining = remaining
                .checked_sub(n as u64)
                .ok_or_else(|| invalid("Local file grew during response"))?;
            progress(seconds, output.data(Bytes::copy_from_slice(&buffer[..n]))).await?;
        }
    } else {
        for chunk in content.chunks(message::CHUNK_SIZE) {
            progress(seconds, output.data(Bytes::copy_from_slice(chunk))).await?;
        }
    }
    output.finish().await
}

fn local_head(
    status: u16,
    fields: &std::collections::HashMap<String, String>,
    id_name: Option<&str>,
    id: &str,
) -> std::io::Result<Response<()>> {
    let mut response = Response::builder()
        .status(StatusCode::from_u16(status).map_err(io_error)?)
        .body(())
        .map_err(io_error)?;
    for (name, value) in fields {
        message::set(response.headers_mut(), name, value)?;
    }
    if let Some(name) = id_name {
        message::set(response.headers_mut(), name, id)?;
    }
    Ok(response)
}
