use memchr::{memchr, memmem};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::syntax::{is_field_value, is_token_byte, parse_field};

// 8 byte length + \r\n = 10 bytes. max chunk size is 0xffffffff which is over 4gb.
// We need to support semi-colon delimited chunk extensions, expect at most 64 bytes.
// TODO: is that enough?
const CHUNK_SIZE_LINE_MAX_LEN: usize = 10 + 64;
const TRAILER_HEADER_LEN: usize = 4096;
const TRAILER_MAX_BYTES: usize = 65536;

fn validate_extensions(mut bytes: &[u8]) -> std::io::Result<()> {
    let invalid =
        || std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid chunk extension");
    while !bytes.is_empty() {
        bytes = bytes.strip_prefix(b";").ok_or_else(invalid)?;
        bytes = bytes.trim_ascii_start();
        let name_end = bytes
            .iter()
            .position(|&b| !is_token_byte(b))
            .unwrap_or(bytes.len());
        if name_end == 0 {
            return Err(invalid());
        }
        bytes = bytes[name_end..].trim_ascii_start();
        if let Some(value) = bytes.strip_prefix(b"=") {
            bytes = value.trim_ascii_start();
            if let Some(quoted) = bytes.strip_prefix(b"\"") {
                bytes = quoted;
                loop {
                    match bytes.first() {
                        Some(b'"') => {
                            bytes = &bytes[1..];
                            break;
                        }
                        Some(b'\\') if bytes.len() >= 2 => bytes = &bytes[2..],
                        Some(b'\\') | None => return Err(invalid()),
                        Some(_) => bytes = &bytes[1..],
                    }
                }
            } else {
                let value_end = bytes
                    .iter()
                    .position(|&b| !is_token_byte(b))
                    .unwrap_or(bytes.len());
                if value_end == 0 {
                    return Err(invalid());
                }
                bytes = &bytes[value_end..];
            }
            bytes = bytes.trim_ascii_start();
        }
    }
    Ok(())
}

pub struct ChunkTransfer {
    state: ChunkTransferState,
    read_size_buf: Vec<u8>,
    trailer_header_buf: [u8; TRAILER_HEADER_LEN],
    trailer_fields: usize,
    trailer_bytes: usize,
}

#[derive(Debug, PartialEq, Eq)]
enum ChunkTransferState {
    ReadSize { cached_len: usize },
    ReadData { remaining_len: usize },
    ReadTrailer { cached_len: usize },
    Done,
}

impl ChunkTransfer {
    pub fn new() -> Self {
        Self {
            state: ChunkTransferState::ReadSize { cached_len: 0 },
            read_size_buf: Vec::with_capacity(CHUNK_SIZE_LINE_MAX_LEN),
            trailer_header_buf: [0u8; TRAILER_HEADER_LEN],
            trailer_fields: 0,
            trailer_bytes: 0,
        }
    }

    pub async fn run_prefix<T>(
        &mut self,
        data: &[u8],
        maybe_forward_stream: &mut Option<&mut T>,
    ) -> std::io::Result<usize>
    where
        T: AsyncWrite + Unpin,
    {
        use ChunkTransferState::*;

        let mut start_offset = 0usize;

        while start_offset < data.len() {
            let unused = &data[start_offset..data.len()];

            match self.state {
                ReadSize { cached_len } => {
                    // Determine how much we can copy without exceeding the buffer capacity
                    let space_available = CHUNK_SIZE_LINE_MAX_LEN.saturating_sub(cached_len);
                    let copy_len = std::cmp::min(space_available, unused.len());

                    // Append new data to the vector buffer
                    self.read_size_buf.extend_from_slice(&unused[0..copy_len]);
                    let new_cached_len = self.read_size_buf.len(); // Vector keeps track of its length

                    match memmem::find(&self.read_size_buf, b"\r\n") {
                        Some(crlf_index) => {
                            // Found the end of the chunk size line (including extensions)

                            // The complete chunk size line content (excluding CRLF)
                            let line_slice = &self.read_size_buf[0..crlf_index];

                            if !is_field_value(line_slice) {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "Control character in chunk size line",
                                ));
                            }

                            if line_slice.is_empty() {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData, // Use InvalidData for parse errors
                                    "empty chunk size line",
                                ));
                            }

                            // Find the end of the hex part (first ';' or end of line)
                            let hex_end_index =
                                memchr(b';', line_slice).unwrap_or(line_slice.len()); // If no ';', hex part is the whole line slice

                            let hex_part_slice = &line_slice[0..hex_end_index];

                            // Check if the hex part itself is empty (e.g., ";extension\r\n")
                            if hex_part_slice.is_empty() {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "chunk size hex part is empty",
                                ));
                            }

                            // Parse only the hex part
                            let hex_str = match std::str::from_utf8(hex_part_slice) {
                                Ok(s) => s,
                                Err(e) => {
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        format!("invalid utf8 in chunk size hex part: {}", e),
                                    ));
                                }
                            };

                            let trimmed_hex_str = if hex_end_index < line_slice.len() {
                                validate_extensions(&line_slice[hex_end_index..])?;
                                hex_str.trim_end_matches([' ', '\t'])
                            } else {
                                hex_str
                            };
                            if trimmed_hex_str.is_empty()
                                || !trimmed_hex_str.bytes().all(|byte| byte.is_ascii_hexdigit())
                            {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "invalid hex size",
                                ));
                            }

                            let chunk_len = match usize::from_str_radix(trimmed_hex_str, 16) {
                                Ok(len) => len,
                                Err(e) => {
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        format!("invalid hex size: {e}"),
                                    ));
                                }
                            };

                            // The total length of the size line including extensions and \r\n
                            let size_header_len = crlf_index + 2;

                            if let Some(ref mut forward_stream) = maybe_forward_stream {
                                forward_stream
                                    .write_all(&self.read_size_buf[0..size_header_len])
                                    .await?;
                            }

                            let used_from_unused = size_header_len - cached_len;
                            start_offset += used_from_unused;

                            // Reset the size buffer for the next chunk size line
                            self.read_size_buf.clear();

                            // Transition to the next state
                            if chunk_len > 0 {
                                self.state = ChunkTransferState::ReadData {
                                    // provided chunk length doesn't include \r\n, but we want to
                                    // include it when forwarding the data chunk itself.
                                    remaining_len: chunk_len.checked_add(2).ok_or_else(|| {
                                        std::io::Error::other("Chunk size overflow")
                                    })?,
                                };
                            } else {
                                // Zero chunk indicates end of data, potentially followed by trailers
                                // ref: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Trailers
                                self.state = ChunkTransferState::ReadTrailer { cached_len: 0 };
                            }
                        }
                        None => {
                            // CRLF not found yet.
                            if self.read_size_buf.len() >= CHUNK_SIZE_LINE_MAX_LEN {
                                // Buffer is full, but still no CRLF
                                return Err(std::io::Error::other(format!(
                                    "chunk size line exceeded max length ({}) without CRLF",
                                    CHUNK_SIZE_LINE_MAX_LEN
                                )));
                            }

                            self.state = ChunkTransferState::ReadSize {
                                cached_len: new_cached_len,
                            };

                            // We consumed all the data provided in this `run_prefix` call (`unused`)
                            start_offset += copy_len; // Consume the bytes we copied

                            // If we got here, we've used all the data, the read size buf is still
                            // waiting for a crlf, and we should break out of the while loop.
                            assert!(start_offset == data.len());
                        }
                    }
                }
                ReadData { remaining_len } => {
                    let forward_len = std::cmp::min(unused.len(), remaining_len);
                    for remaining in [2, 1] {
                        if remaining_len >= remaining {
                            let offset = remaining_len - remaining;
                            if offset < forward_len
                                && unused[offset] != if remaining == 2 { b'\r' } else { b'\n' }
                            {
                                return Err(std::io::Error::other(
                                    "Chunk data is not terminated by CRLF",
                                ));
                            }
                        }
                    }
                    if let Some(ref mut forward_stream) = maybe_forward_stream {
                        forward_stream.write_all(&unused[0..forward_len]).await?;
                    }

                    let new_remaining_len = remaining_len - forward_len;
                    start_offset += forward_len;

                    if new_remaining_len == 0 {
                        // Finished reading chunk data + CRLF, go back to reading size
                        self.state = ChunkTransferState::ReadSize { cached_len: 0 };
                    } else {
                        // Still more data needed for this chunk
                        self.state = ChunkTransferState::ReadData {
                            remaining_len: new_remaining_len,
                        }
                    }
                }

                ReadTrailer { cached_len } => {
                    let copy_len = std::cmp::min(TRAILER_HEADER_LEN - cached_len, unused.len());
                    let new_cached_len = cached_len + copy_len;
                    self.trailer_header_buf[cached_len..new_cached_len]
                        .copy_from_slice(&unused[0..copy_len]);

                    match memmem::find(&self.trailer_header_buf[0..new_cached_len], b"\r\n") {
                        Some(i) => {
                            let trailer_line_len = i + 2; // Includes CRLF

                            // Bytes consumed from the current `unused` slice
                            let used_len = trailer_line_len - cached_len;
                            start_offset += used_len;

                            if i > 0 {
                                self.trailer_fields += 1;
                                self.trailer_bytes += trailer_line_len;
                                if self.trailer_fields > super::message::MAX_FIELDS
                                    || self.trailer_bytes > TRAILER_MAX_BYTES
                                {
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        "HTTP trailers exceed field or byte limit",
                                    ));
                                }
                                // Process the trailer header line (content before CRLF)
                                let trailer_header_str =
                                    match std::str::from_utf8(&self.trailer_header_buf[0..i]) {
                                        Ok(s) => s,
                                        Err(e) => {
                                            return Err(std::io::Error::new(
                                                std::io::ErrorKind::InvalidData, // Use InvalidData
                                                format!(
                                                    "failed to parse trailer header utf8: {}",
                                                    e
                                                ),
                                            ));
                                        }
                                    };
                                let (name, _value) =
                                    parse_field(trailer_header_str).map_err(|error| {
                                        std::io::Error::new(
                                            std::io::ErrorKind::InvalidData,
                                            format!("invalid trailer header format: {error}"),
                                        )
                                    })?;
                                if ["content-length", "transfer-encoding", "host", "connection"]
                                    .iter()
                                    .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
                                {
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        "Framing or routing field in HTTP trailers",
                                    ));
                                }

                                self.state = ChunkTransferState::ReadTrailer { cached_len: 0 };
                            } else {
                                // i == 0 means an empty line "\r\n" was found, signaling the end
                                self.state = ChunkTransferState::Done;
                            }
                            if let Some(ref mut forward_stream) = maybe_forward_stream {
                                forward_stream
                                    .write_all(&self.trailer_header_buf[..trailer_line_len])
                                    .await?;
                            }
                        }
                        None => {
                            // CRLF not found yet
                            if new_cached_len == self.trailer_header_buf.len() {
                                return Err(std::io::Error::other(
                                    "could not read trailer header, line exceeded max length",
                                ));
                            }

                            self.state = ChunkTransferState::ReadTrailer {
                                cached_len: new_cached_len,
                            };

                            start_offset += copy_len; // Consume the copied bytes

                            // Expect to break out of the loop as all `unused` data was consumed
                            assert!(start_offset == data.len());
                        }
                    }
                }

                Done => {
                    return Ok(start_offset);
                }
            }
        } // end while start_offset < data.len()

        Ok(start_offset)
    }

    pub fn is_done(&self) -> bool {
        self.state == ChunkTransferState::Done
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    use crate::test_util::checked;

    struct Call {
        // Offset in the wire where the piece that was fed ends.
        end: usize,
        result: std::io::Result<usize>,
        // Says whether the decoder reported the body as complete after the call.
        done: bool,
    }

    // Feeds the pieces between the cuts to a new decoder, one call for each piece that is not
    // empty, and stops at the first refusal. Returns every call and, when it forwards, the
    // forwarded bytes.
    async fn run(wire: &[u8], cuts: &[usize], forward: bool) -> (Vec<Call>, Option<Vec<u8>>) {
        let mut transfer = ChunkTransfer::new();
        let mut written = Vec::new();
        let mut sink = forward.then_some(&mut written);
        let mut calls = Vec::new();
        let mut start = 0;
        for end in cuts.iter().copied().chain([wire.len()]) {
            let piece = &wire[start..end];
            start = end;
            if piece.is_empty() {
                continue;
            }
            let result = transfer.run_prefix(piece, &mut sink).await;
            let failed = result.is_err();
            calls.push(Call {
                end,
                result,
                done: transfer.is_done(),
            });
            if failed {
                break;
            }
        }
        (calls, forward.then_some(written))
    }

    // Returns the wire as the text that a failing assertion shows.
    fn shown(wire: &[u8]) -> String {
        format!("{:?}", String::from_utf8_lossy(wire))
    }

    struct Accepted {
        wire: Vec<u8>,
        // Number of bytes at the start of the wire that belong to the body.
        body: usize,
        cuts: Vec<usize>,
    }

    fn accepted(body: &[u8], rest: &[u8], cuts: &[usize]) -> Accepted {
        Accepted {
            wire: [body, rest].concat(),
            body: body.len(),
            cuts: cuts.to_vec(),
        }
    }

    #[rustfmt::skip]
    fn accepted_bodies() -> Vec<Accepted> {
        let one = b"A\r\n0123456789\r\n0\r\n\r\n";
        let trailers = b"3\r\nABC\r\n0\r\nTrailer-Key: Trailer Value\r\nAnother: Yes\r\n\r\n";
        let wide = [b"AB\r\n".as_slice(), &[b'X'; 0xAB], b"\r\n0\r\n\r\n"].concat();
        vec![
            accepted(one, b"", &[]),
            accepted(one, b"", &[2]), // A cut falls inside the size line.
            accepted(one, b"", &[7, 15]), // Cuts fall inside the chunk data and right after its CRLF.
            accepted(one, b"", &[14]), // A cut falls between the CR and the LF after the chunk data.
            accepted(one, b"", &[17]), // A cut falls between the CR and the LF of the last size line.
            accepted(b"3\r\nABC\r\n5\r\n12345\r\n0\r\n\r\n", b"", &[]),
            accepted(b"0\r\n\r\n", b"", &[]),
            accepted(b"0\r\n\r\n", b"", &[4]), // A cut falls between the CR and the LF of the last line.
            accepted(&wide, b"", &[1, 4, 14, 175]), // Cuts fall inside the hex digits, the chunk data and before its CRLF.
            accepted(trailers, b"", &[]),
            accepted(trailers, b"", &[15, 39, 54]), // Cuts fall inside a trailer name, after a trailer and between the CR and LF of the last line.
            accepted(b"A\r\n0123456789\r\n5\r\nABCDE\r\n0\r\nTrailer: Value\r\n\r\n", b"", &[1, 7, 17, 36]), // Cuts fall inside the size line, the chunk data, the next size line and the trailer line.
            accepted(b"A;extension=value\r\n0123456789\r\n0\r\n\r\n", b"", &[]),
            accepted(b"A;extension=value\r\n0123456789\r\n0;last=chunk\r\n\r\n", b"", &[5, 19, 31, 33, 45]), // Cuts fall inside both size lines.
            accepted(b"A ; extension=value \r\n0123456789\r\n0\r\n\r\n", b"", &[]),
            accepted(b"1 ; foo=\"a;\\\"b\"; flag\r\nx\r\n0\r\nX-End: ok\r\n\r\n", b"", &[]),
            accepted(b"1\r\na\r\n0\r\n\r\n", b"NEXT", &[]),
            accepted(b"0\r\nTrailer: Val\r\n\r\n", b"ExtraData", &[]),
            accepted(b"0\r\n\r\n", b"ExtraData", &[5]),
        ]
    }

    #[tokio::test]
    async fn accepted_bodies_are_forwarded_and_only_the_body_is_consumed() {
        checked(async {
            for row in accepted_bodies() {
                for forward in [true, false] {
                    let context = format!("{} cut at {:?}", shown(&row.wire), row.cuts);
                    let (calls, written) = run(&row.wire, &row.cuts, forward).await;
                    // Every piece is fed. After each call exactly the body or the piece is consumed,
                    // and the decoder reports completion as soon as the body is consumed.
                    assert_eq!(calls.len(), row.cuts.len() + 1, "{context}");
                    let mut consumed = 0;
                    for call in &calls {
                        consumed += call.result.as_ref().unwrap();
                        assert_eq!(consumed, call.end.min(row.body), "{context}");
                        assert_eq!(call.done, call.end >= row.body, "{context}");
                    }
                    if let Some(written) = written {
                        assert_eq!(written, row.wire[..row.body], "{context}");
                    }
                }
            }
        })
        .await;
    }

    // Refused input, where it is cut, and what the refusing call reports.
    #[rustfmt::skip]
    fn refused() -> Vec<(Vec<u8>, &'static [usize], ErrorKind, &'static str)> {
        let whole: &[usize] = &[];
        vec![
            (b"G\r\nData\r\n".to_vec(), whole, ErrorKind::InvalidData, "invalid hex size"),
            (b"\r\nData\r\n".to_vec(), whole, ErrorKind::InvalidData, "empty chunk size line"),
            (b";extension\r\nData\r\n".to_vec(), whole, ErrorKind::InvalidData, "chunk size hex part is empty"),
            (b"1;\r\n".to_vec(), whole, ErrorKind::InvalidData, "Invalid chunk extension"),
            (b"1\n\r\n".to_vec(), whole, ErrorKind::InvalidData, "Control character in chunk size line"),
            ([vec![b'1'; CHUNK_SIZE_LINE_MAX_LEN].as_slice(), b"A\r\nData\r\n"].concat(), whole, ErrorKind::Other, "chunk size line exceeded max length (74) without CRLF"),
            (format!("{:X}\r\n", usize::MAX).into_bytes(), whole, ErrorKind::Other, "Chunk size overflow"),
            (b"1\r\naXX".to_vec(), whole, ErrorKind::Other, "Chunk data is not terminated by CRLF"),
            (b"1\r\na\rX".to_vec(), whole, ErrorKind::Other, "Chunk data is not terminated by CRLF"),
            (b"1\r\na\rX".to_vec(), &[5], ErrorKind::Other, "Chunk data is not terminated by CRLF"), // The cut comes before the wrong byte.
            (b"0\r\nInvalid Header Line\r\n\r\n".to_vec(), whole, ErrorKind::InvalidData, "invalid trailer header format: HTTP field is missing a colon"),
            (b"0\r\nHost: other\r\n\r\n".to_vec(), whole, ErrorKind::InvalidData, "Framing or routing field in HTTP trailers"),
            ([b"0\r\n".as_slice(), &[b'a'; TRAILER_HEADER_LEN + 1][..], b"\r\n\r\n"].concat(), whole, ErrorKind::Other, "could not read trailer header, line exceeded max length"),
        ]
    }

    #[tokio::test]
    async fn refused_inputs_report_their_kind_and_text() {
        checked(async {
            for (wire, cuts, kind, text) in refused() {
                let context = shown(&wire);
                for forward in [true, false] {
                    let (calls, _) = run(&wire, cuts, forward).await;
                    // Every piece is fed, all calls but the last succeed and the last one refuses.
                    let (refusal, accepted) = calls.split_last().unwrap();
                    assert_eq!(calls.len(), cuts.len() + 1, "{context}");
                    assert!(accepted.iter().all(|call| call.result.is_ok()), "{context}");
                    let error = refusal.result.as_ref().unwrap_err();
                    assert_eq!(error.kind(), kind, "{context}");
                    assert_eq!(error.to_string(), text, "{context}");
                    assert!(!refusal.done, "{context}");
                }
            }
            // The reason comes from the integer parser and must not repeat the digits.
            let (calls, _) = run(b"ffffffffffffffffffff\r\n", &[], true).await;
            let reason = calls[0].result.as_ref().unwrap_err().to_string();
            assert!(
                reason.starts_with("invalid hex size: ") && !reason.contains("ffff"),
                "{reason}"
            );
        })
        .await;
    }

    // A size or trailer line that is refused wherever the wire is cut, with nothing behind the
    // body, and what was forwarded before that.
    #[rustfmt::skip]
    fn refused_lines() -> Vec<(Vec<u8>, &'static [u8])> {
        let size_line = |line: &str| format!("{line}\r\nx\r\n0\r\n\r\n").into_bytes();
        let trailer = |line: &str| format!("0\r\n{line}\r\n\r\n").into_bytes();
        vec![
            (size_line("+1"), b""),
            (size_line(" 1"), b""),
            (size_line("1 "), b""),
            (size_line("1\t"), b""),
            (size_line("1\n"), b""),
            (size_line("1;foo=\r0"), b""),
            (size_line("1;foo=\u{7f}"), b""),
            (size_line("1;"), b""),
            (size_line("1;=value"), b""),
            (size_line("1;foo="), b""),
            (size_line("1;foo=\"unterminated"), b""),
            (size_line("1;foo=\"ok\"junk"), b""),
            (trailer(" X-Key: value"), b"0\r\n"),
            (trailer("X-Key : value"), b"0\r\n"),
            (trailer("X-Key: a\nb"), b"0\r\n"),
            (trailer("X-Key: a\rb"), b"0\r\n"),
            (trailer("Content-Length: 0"), b"0\r\n"),
            (trailer("Transfer-Encoding: chunked"), b"0\r\n"),
            (trailer("Host: other"), b"0\r\n"),
            (trailer("Connection: keep-alive"), b"0\r\n"),
        ]
    }

    #[tokio::test]
    async fn refused_lines_are_refused_at_every_split_without_being_forwarded() {
        checked(async {
            for (wire, forwarded) in refused_lines() {
                for split in 0..=wire.len() {
                    let context = format!("{} at {split}", shown(&wire));
                    let (calls, written) = run(&wire, &[split], true).await;
                    assert!(calls.iter().any(|call| call.result.is_err()), "{context}");
                    assert_eq!(written.unwrap(), forwarded, "{context}");
                }
            }
        })
        .await;
    }
}
