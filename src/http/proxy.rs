use std::io;
use std::pin::Pin;
use std::task::Poll;

use log::info;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::body::{forward_body, request_framing, response_framing, write_head, Framing};
use super::header_map::HeaderMap;
use super::http_parser::ParsedHttpData;
use super::line_reader::LineReader;
use super::{string_util, CachedTarget, Outcome, Request, Session};
use crate::async_stream::AsyncStream;
use crate::tcp::{setup_target_stream, TargetHttpActionData};

#[derive(PartialEq, Eq)]
struct Upgrade {
    enabled: bool,
    protocols: Vec<String>,
}

impl Upgrade {
    fn from_headers(headers: &impl HeaderMap) -> Self {
        Self {
            enabled: headers.websocket_upgrade(),
            protocols: headers
                .header_values("upgrade")
                .flat_map(|value| value.split(','))
                .map(|value| {
                    let value = value.trim_matches([' ', '\t']);
                    match value.split_once('/') {
                        Some((name, version)) => format!("{}/{version}", name.to_ascii_lowercase()),
                        None => value.to_ascii_lowercase(),
                    }
                })
                .collect(),
        }
    }

    fn accepts(&self, selected: &Self) -> bool {
        self.enabled
            && selected.enabled
            && !selected.protocols.is_empty()
            && selected
                .protocols
                .iter()
                .all(|protocol| !protocol.is_empty() && self.protocols.contains(protocol))
    }
}

impl<'a> Session<'a> {
    async fn target_for(
        &mut self,
        action: &'a TargetHttpActionData,
    ) -> io::Result<CachedTarget<'a>> {
        if let Some(target) = &mut self.cached_target {
            if std::ptr::eq(target.action, action) && transport_is_idle(&mut target.stream).await {
                return Ok(self.cached_target.take().unwrap());
            }
        }
        self.close_target().await;
        let TargetHttpActionData::Forward {
            location_data,
            next_address_index,
            ..
        } = action
        else {
            unreachable!("forward action required")
        };
        let index = if location_data.len() > 1 {
            next_address_index.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                % location_data.len()
        } else {
            0
        };
        let stream = setup_target_stream(
            self.addr,
            &location_data[index],
            self.tcp_nodelay,
            self.tcp_keepalive,
        )
        .await?;
        Ok(CachedTarget {
            action,
            stream,
            reader: LineReader::new(),
        })
    }

    pub(super) async fn forward(&mut self, mut request: Request<'a>) -> io::Result<Outcome> {
        if matches!(
            request.action,
            TargetHttpActionData::Forward {
                upstream_protocol: crate::config::HttpProtocol::Http2,
                ..
            }
        ) {
            return self.forward_h2(request).await;
        }
        let TargetHttpActionData::Forward {
            replacement_path,
            request_header_patch,
            response_header_patch,
            request_id_header_name,
            response_id_header_name,
            ..
        } = request.action
        else {
            unreachable!("forward action required")
        };

        let request_body = request_framing(request.data.headers())?;
        let request_codings = request.data.headers().transfer_codings();
        let client_upgrade = Upgrade::from_headers(request.data.headers());
        let client_close = request.data.headers().connection_close();
        if let Some(path) = replacement_path {
            let path = string_util::update_base_path(&request.path, request.base_path, path);
            request
                .data
                .set_first_line(format!("{} {} HTTP/1.1", request.verb, path));
        }
        request
            .data
            .headers_mut()
            .patch_headers(request_header_patch.as_deref());
        if let Some(name) = request_id_header_name {
            request
                .data
                .headers_mut()
                .insert(name.clone(), request.id.clone());
        }
        if request_framing(request.data.headers())? != request_body
            || (request_body != Framing::Empty
                && request.data.headers().transfer_codings() != request_codings)
        {
            return Err(io::Error::other(
                "Request header patch changes body framing",
            ));
        }
        request.data.headers().expect_100()?;
        let client_close = client_close || request.data.headers().connection_close();
        let forwarded_upgrade = Upgrade::from_headers(request.data.headers());

        let mut target = self.target_for(request.action).await?;
        write_head(&mut target.stream, &request.data).await?;
        target.stream.flush().await?;
        let (reader, mut response) = exchange(
            &mut self.stream,
            &mut target.stream,
            request.data.into_reader(),
            target.reader,
            request_body,
            self.timeouts.response_header_timeout_secs,
            self.timeouts.upstream_body_progress_timeout_secs,
        )
        .await?;
        let upload_complete = reader.is_some();
        self.reader = reader;
        let status = response.response_status()?;
        let response_body = response_framing(response.headers(), &request.verb, status)?;
        let response_codings = response.headers().transfer_codings();
        let upstream_upgrade = Upgrade::from_headers(response.headers());
        let upstream_close = response.headers().connection_close()
            || (response.first_line().starts_with("HTTP/1.0 ")
                && !response
                    .headers()
                    .contains_token("connection", "keep-alive"));

        response
            .headers_mut()
            .patch_headers(response_header_patch.as_deref());
        if let Some(name) = response_id_header_name {
            response.headers_mut().insert(name.clone(), request.id);
        }
        response
            .headers_mut()
            .update_path_headers(request.base_path, replacement_path);
        if response_framing(response.headers(), &request.verb, status)? != response_body
            || (response_body != Framing::Empty
                && response.headers().transfer_codings() != response_codings)
        {
            return Err(io::Error::other(
                "Response header patch changes body framing",
            ));
        }

        if status == 101 {
            let returned_upgrade = Upgrade::from_headers(response.headers());
            if request.verb == "HEAD"
                || !upload_complete
                || client_upgrade != forwarded_upgrade
                || upstream_upgrade != returned_upgrade
                || !client_upgrade.accepts(&upstream_upgrade)
            {
                return Err(io::Error::other("Invalid upstream protocol upgrade"));
            }
            write_head(&mut self.stream, &response).await?;
            info!(
                "[http] {} {} [forward-ws]",
                request.verb,
                string_util::log_path(&request.path)
            );
            return Ok(Outcome::Tunnel(target.stream, response.into_reader()));
        }

        let close = client_close
            || upstream_close
            || response.headers().connection_close()
            || !upload_complete
            || response_body == Framing::UntilEof;
        if close {
            response
                .headers_mut()
                .insert("connection".into(), "close".into());
        }
        write_head(&mut self.stream, &response).await?;
        target.reader = {
            let (mut target_read, mut target_write) = tokio::io::split(&mut target.stream);
            let mut target_read = super::body_io::UpstreamIo::new(
                &mut target_read,
                self.timeouts.upstream_body_progress_timeout_secs,
            );
            let drain = forward_body(
                &mut target_read,
                Some(&mut self.stream),
                response.into_reader(),
                response_body,
            );
            tokio::pin!(drain);
            // EOF replies may need request EOF, but TLS shutdown can itself block on writes.
            // Drain concurrently and stop waiting for shutdown once the response is complete.
            tokio::select! {
                biased;
                _ = target_write.shutdown(), if !upload_complete => drain.await?,
                reader = &mut drain => reader?,
            }
        };
        info!(
            "[http] {} {} [forward]",
            request.verb,
            string_util::log_path(&request.path)
        );
        if close {
            if upload_complete {
                let _ = target.stream.try_shutdown().await;
            }
            Ok(Outcome::Close)
        } else {
            if target.reader.unparsed_data().is_empty() {
                self.cached_target = Some(target);
            } else {
                // Only one request was sent. Surplus cannot be a subsequent response.
                let _ = target.stream.try_shutdown().await;
            }
            Ok(Outcome::Continue)
        }
    }
}

async fn transport_is_idle<R: AsyncRead + Unpin>(stream: &mut R) -> bool {
    // With no outstanding request, ready bytes, EOF, and errors all forbid reuse.
    std::future::poll_fn(|cx| {
        let mut byte = [0];
        let mut buffer = ReadBuf::new(&mut byte);
        Poll::Ready(
            Pin::new(&mut *stream)
                .poll_read(cx, &mut buffer)
                .is_pending(),
        )
    })
    .await
}

async fn exchange(
    client: &mut super::ResponseStream,
    target: &mut Box<dyn AsyncStream>,
    request_reader: LineReader,
    response_reader: LineReader,
    framing: Framing,
    response_timeout_secs: Option<std::num::NonZeroU64>,
    body_timeout_secs: Option<std::num::NonZeroU64>,
) -> io::Result<(Option<LineReader>, ParsedHttpData)> {
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut target_read, mut target_write) = tokio::io::split(target);
    let mut target_write = super::body_io::UpstreamIo::new(&mut target_write, body_timeout_secs);
    let upload = async {
        let reader = forward_body(
            &mut client_read,
            Some(&mut target_write),
            request_reader,
            framing,
        )
        .await?;
        target_write.flush().await?;
        Ok::<_, io::Error>(reader)
    };
    let response = crate::tokio_util::with_timeout(
        response_timeout_secs,
        "HTTP response headers",
        read_response(&mut target_read, &mut client_write, response_reader),
    );
    tokio::pin!(upload, response);
    tokio::select! {
        biased;
        reader = &mut upload => Ok((Some(reader?), response.await?)),
        response = &mut response => {
            // Cancellation may interrupt a partial upload. Neither connection can be reused.
            Ok((None, response?))
        }
    }
}

async fn read_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    target: &mut R,
    client: &mut W,
    mut reader: LineReader,
) -> io::Result<ParsedHttpData> {
    let mut informational = 0;
    loop {
        let response = ParsedHttpData::parse_response(target, reader).await?;
        let status = response.response_status()?;
        if status >= 200 || status == 101 {
            return Ok(response);
        }
        informational += 1;
        if informational > super::message::MAX_INFORMATIONAL_RESPONSES {
            return Err(io::Error::other("Too many informational responses"));
        }
        response_framing(response.headers(), "GET", status)?;
        write_head(client, &response).await?;
        client.flush().await?;
        reader = response.into_reader();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::header_map::Headers;

    #[tokio::test]
    async fn informational_responses_are_bounded_before_forwarding_excess_heads() {
        let interim = "HTTP/1.1 103 Early Hints\r\n\r\n";
        for count in [16, 17] {
            let wire = format!(
                "{}HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
                interim.repeat(count)
            );
            let mut output = Vec::new();
            let result = read_response(&mut wire.as_bytes(), &mut output, LineReader::new()).await;
            assert_eq!(result.is_ok(), count == 16);
            assert_eq!(output, interim.repeat(16).as_bytes());
        }
    }

    #[test]
    fn upgrade_names_ignore_case_but_versions_do_not() {
        let upgrade = |protocol: &str| {
            let mut headers = Headers::default();
            headers.append("connection".into(), "upgrade".into());
            headers.append("upgrade".into(), protocol.into());
            Upgrade::from_headers(&headers)
        };
        let offer = upgrade("CaseProto/V1");
        assert_eq!(offer.protocols, ["caseproto/V1"]);
        assert!(offer.accepts(&upgrade("caseproto/V1")));
        assert!(!offer.accepts(&upgrade("caseproto/v1")));
        assert!(!offer.accepts(&upgrade("caseproto")));
    }
}
