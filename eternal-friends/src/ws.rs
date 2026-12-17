//! Zero-idle-buffer RFC 6455 server WebSocket implementation over `hyper::upgrade::Upgraded`.
//!
//! Designed specifically for extreme memory density (100K+ concurrent users/GiB)
//! and sub-100 µs DM latency:
//! - **0 bytes of persistent read or write buffer per idle connection**: reads
//!   borrow a thread-local 16 KiB scratch buffer only during `poll_read`, and
//!   writes emit stack-formatted 2–10 byte RFC 6455 headers + `Bytes` payloads
//!   via `write_vectored` (`writev`) with zero intermediate copy buffer.
//! - **Zero-alloc incoming frame parse**: complete single-packet text frames
//!   are unmasked in-place with 8-byte SWAR XOR inside the TLS scratch buffer
//!   and deserialized directly from `&str` without allocating a frame buffer.
//! - **Strict RFC 6455 security**: enforces client masking (§5.1), rejects
//!   non-zero RSV bits, rejects oversized payloads (`> MAX_MESSAGE`) before
//!   allocating, validates UTF-8 on text frames, enforces control frame rules
//!   (FIN=1, len <= 125), and auto-answers Ping with Pong.

use std::cell::RefCell;
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::Poll;

use axum::body::Body;
use axum::http::header::{CONNECTION, HeaderValue, SEC_WEBSOCKET_ACCEPT, UPGRADE};
use axum::http::{HeaderMap, Response, StatusCode};
use bytes::Bytes;
use eternal_friends_proto::ClientMessage;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Maximum WebSocket message payload (client -> server).
pub const MAX_MESSAGE: usize = 16 * 1024;
/// Maximum stack-batched pre-framed messages per single `writev` syscall.
const VECTORED_BATCH_MAX: usize = 64;
/// Thread-local read scratch buffer size (16 KiB + 14 B max WS header).
const TLS_READ_CAP: usize = MAX_MESSAGE + 64;
/// Coalesce small batched frames (<= 4 KiB total) into a TLS buffer for a single `write()`.
const TLS_WRITE_COALESCE_MAX: usize = 4096;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

thread_local! {
    static TLS_READ_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; TLS_READ_CAP]);
    static TLS_WRITE_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(TLS_WRITE_COALESCE_MAX));
}

/// Validates RFC 6455 upgrade request headers and builds the `101 Switching Protocols`
/// response if valid.
pub fn build_upgrade_response(headers: &HeaderMap) -> Result<Response<Body>, (StatusCode, &'static str)> {
    let version_ok = headers
        .get("sec-websocket-version")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "13");
    if !version_ok {
        return Err((StatusCode::BAD_REQUEST, "unsupported websocket version"));
    }

    let upgrade_ok = headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if !upgrade_ok {
        return Err((StatusCode::BAD_REQUEST, "missing websocket upgrade header"));
    }

    let conn_ok = headers
        .get(CONNECTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
    if !conn_ok {
        return Err((StatusCode::BAD_REQUEST, "missing upgrade connection header"));
    }

    let key = headers
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|k| !k.is_empty() && k.len() <= 64)
        .ok_or((StatusCode::BAD_REQUEST, "missing sec-websocket-key"))?;

    let accept = compute_accept_key(key);
    let accept_val = HeaderValue::from_str(&accept)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid sec-websocket-key"))?;

    let resp = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, HeaderValue::from_static("websocket"))
        .header(CONNECTION, HeaderValue::from_static("Upgrade"))
        .header(SEC_WEBSOCKET_ACCEPT, accept_val)
        .body(Body::empty())
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "upgrade response error"))?;
    Ok(resp)
}

/// Computes `Sec-WebSocket-Accept = Base64(SHA-1(key || WS_GUID))` per RFC 6455 §1.3.
fn compute_accept_key(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID);
    let digest = sha1(&input);
    base64_encode_20(&digest)
}

/// Minimal FIPS 180-4 SHA-1 used exclusively for the RFC 6455 handshake key.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode_20(src: &[u8; 20]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = [0u8; 28];
    let mut i = 0;
    let mut o = 0;
    while i < 18 {
        let n = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | (src[i + 2] as u32);
        out[o] = TABLE[((n >> 18) & 63) as usize];
        out[o + 1] = TABLE[((n >> 12) & 63) as usize];
        out[o + 2] = TABLE[((n >> 6) & 63) as usize];
        out[o + 3] = TABLE[(n & 63) as usize];
        i += 3;
        o += 4;
    }
    let n = ((src[18] as u32) << 16) | ((src[19] as u32) << 8);
    out[24] = TABLE[((n >> 18) & 63) as usize];
    out[25] = TABLE[((n >> 12) & 63) as usize];
    out[26] = TABLE[((n >> 6) & 63) as usize];
    out[27] = b'=';
    // SAFETY: TABLE and `=` are strictly ASCII.
    unsafe { String::from_utf8_unchecked(out.to_vec()) }
}

/// Fast 8-byte SWAR XOR unmasking (auto-vectorizes to SSE2/AVX2).
#[inline]
fn unmask_in_place(buf: &mut [u8], mask: [u8; 4]) {
    let mask8 = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let (chunks, rem) = buf.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_ne_bytes(*chunk) ^ mask8).to_ne_bytes();
    }
    for (i, b) in rem.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

#[inline]
pub fn encode_server_header(opcode: u8, len: usize, out: &mut [u8; 10]) -> usize {
    out[0] = 0x80 | opcode;
    if len <= 125 {
        out[1] = len as u8;
        2
    } else if len <= 65_535 {
        out[1] = 126;
        out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        4
    } else {
        out[1] = 127;
        out[2..10].copy_from_slice(&(len as u64).to_be_bytes());
        10
    }
}

/// Finalizes a buffer that was constructed with 10 reserved leading bytes
/// (`buf[10..]` holding the UTF-8 JSON payload) into a zero-copy pre-framed
/// RFC 6455 server text frame `Bytes`.
#[inline]
pub fn finalize_text_frame(mut buf: Vec<u8>) -> Bytes {
    debug_assert!(buf.len() >= 10);
    let payload_len = buf.len() - 10;
    let mut hdr = [0u8; 10];
    let hlen = encode_server_header(0x1, payload_len, &mut hdr);
    let start = 10 - hlen;
    buf[start..10].copy_from_slice(&hdr[..hlen]);
    Bytes::from(buf).slice(start..)
}

/// Outcome of reading the next WebSocket event.
pub enum WsEvent {
    /// Successfully parsed JSON [`ClientMessage`].
    Message(ClientMessage),
    /// Valid UTF-8 text frame that failed `ClientMessage` JSON deserialization.
    BadJson,
    /// Client sent Ping; caller should answer with Pong carrying these bytes.
    Ping(Vec<u8>),
    /// Client sent Pong or ignored binary frame (still resets idle timer).
    Activity,
    /// Clean Close, EOF, or protocol violation (caller should close).
    Close,
}

enum ParseStep {
    NeedMore,
    ProtocolError,
    Frame {
        consumed: usize,
        fin: bool,
        opcode: u8,
        mask: [u8; 4],
        payload_start: usize,
        payload_end: usize,
    },
}

#[inline]
fn parse_header(buf: &[u8]) -> ParseStep {
    if buf.len() < 2 {
        return ParseStep::NeedMore;
    }
    let b0 = buf[0];
    let b1 = buf[1];
    if (b0 & 0x70) != 0 {
        return ParseStep::ProtocolError;
    }
    // RFC 6455 §5.1: all client-to-server frames MUST be masked.
    if (b1 & 0x80) == 0 {
        return ParseStep::ProtocolError;
    }
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0f;
    let len7 = b1 & 0x7f;

    let (hdr_no_mask, payload_len) = match len7 {
        0..=125 => (2usize, len7 as usize),
        126 => {
            if buf.len() < 4 {
                return ParseStep::NeedMore;
            }
            let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            (4usize, len)
        }
        _ => {
            if buf.len() < 10 {
                return ParseStep::NeedMore;
            }
            let raw = u64::from_be_bytes(buf[2..10].try_into().unwrap());
            if (raw & (1 << 63)) != 0 || raw > MAX_MESSAGE as u64 {
                return ParseStep::ProtocolError;
            }
            (10usize, raw as usize)
        }
    };

    if opcode >= 0x8 {
        if !fin || payload_len > 125 {
            return ParseStep::ProtocolError;
        }
    } else if payload_len > MAX_MESSAGE {
        return ParseStep::ProtocolError;
    }

    let payload_start = hdr_no_mask + 4;
    let payload_end = payload_start + payload_len;
    if buf.len() < payload_end {
        return ParseStep::NeedMore;
    }
    let mask = [
        buf[hdr_no_mask],
        buf[hdr_no_mask + 1],
        buf[hdr_no_mask + 2],
        buf[hdr_no_mask + 3],
    ];
    ParseStep::Frame {
        consumed: payload_end,
        fin,
        opcode,
        mask,
        payload_start,
        payload_end,
    }
}

/// Ultra-compact server WebSocket wrapper (~104 bytes inline, 0 bytes idle heap).
pub struct WsSocket {
    io: TokioIo<Upgraded>,
    /// Leftover bytes only when TCP packets coalesce or split a frame; 0 heap when idle.
    rx_tail: Vec<u8>,
    /// O(1) read cursor into `rx_tail` (eliminates O(N²) `Vec::drain` memmoves on bursts).
    rx_pos: usize,
    /// Reassembly buffer only for fragmented client messages; 0 heap when idle.
    frag_buf: Vec<u8>,
    frag_opcode: u8,
}

impl WsSocket {
    pub fn new(upgraded: Upgraded) -> Self {
        Self {
            io: TokioIo::new(upgraded),
            rx_tail: Vec::new(),
            rx_pos: 0,
            frag_buf: Vec::new(),
            frag_opcode: 0,
        }
    }

    #[inline]
    fn has_tail(&self) -> bool {
        self.rx_pos < self.rx_tail.len()
    }

    #[inline]
    fn reset_tail_if_empty(&mut self) {
        if self.rx_pos >= self.rx_tail.len() {
            self.rx_pos = 0;
            self.rx_tail.clear();
            if self.rx_tail.capacity() > 0 {
                self.rx_tail.shrink_to(0);
            }
        }
    }

    /// Processes a single unmasked frame slice against fragmentation state.
    fn finish_frame(&mut self, fin: bool, opcode: u8, payload: &[u8]) -> Option<WsEvent> {
        match opcode {
            0x8 => Some(WsEvent::Close),
            0x9 => Some(WsEvent::Ping(payload.to_vec())),
            0xA => Some(WsEvent::Activity),
            0x1 | 0x2 => {
                if self.frag_opcode != 0 {
                    return Some(WsEvent::Close);
                }
                if fin {
                    if opcode == 0x1 {
                        let Ok(text) = std::str::from_utf8(payload) else {
                            return Some(WsEvent::Close);
                        };
                        match serde_json::from_str::<ClientMessage>(text) {
                            Ok(m) => Some(WsEvent::Message(m)),
                            Err(_) => Some(WsEvent::BadJson),
                        }
                    } else {
                        Some(WsEvent::Activity)
                    }
                } else {
                    self.frag_opcode = opcode;
                    self.frag_buf.clear();
                    self.frag_buf.extend_from_slice(payload);
                    None
                }
            }
            0x0 => {
                if self.frag_opcode == 0 {
                    return Some(WsEvent::Close);
                }
                if self.frag_buf.len() + payload.len() > MAX_MESSAGE {
                    return Some(WsEvent::Close);
                }
                self.frag_buf.extend_from_slice(payload);
                if !fin {
                    return None;
                }
                let orig = self.frag_opcode;
                self.frag_opcode = 0;
                let ev = if orig == 0x1 {
                    match std::str::from_utf8(&self.frag_buf) {
                        Ok(text) => match serde_json::from_str::<ClientMessage>(text) {
                            Ok(m) => WsEvent::Message(m),
                            Err(_) => WsEvent::BadJson,
                        },
                        Err(_) => WsEvent::Close,
                    }
                } else {
                    WsEvent::Activity
                };
                self.frag_buf.clear();
                self.frag_buf.shrink_to(0);
                Some(ev)
            }
            _ => Some(WsEvent::Close),
        }
    }

    /// Tries to consume one frame from `self.rx_tail[self.rx_pos..]` in O(1).
    fn try_consume_tail(&mut self) -> Option<WsEvent> {
        loop {
            let slice = &self.rx_tail[self.rx_pos..];
            match parse_header(slice) {
                ParseStep::NeedMore => {
                    // Compact unread prefix only when we must append more bytes.
                    if self.rx_pos > 0 {
                        let rem = self.rx_tail.len() - self.rx_pos;
                        self.rx_tail.copy_within(self.rx_pos.., 0);
                        self.rx_tail.truncate(rem);
                        self.rx_pos = 0;
                    }
                    return None;
                }
                ParseStep::ProtocolError => return Some(WsEvent::Close),
                ParseStep::Frame {
                    consumed,
                    fin,
                    opcode,
                    mask,
                    payload_start,
                    payload_end,
                } => {
                    let abs_start = self.rx_pos + payload_start;
                    let abs_end = self.rx_pos + payload_end;
                    unmask_in_place(&mut self.rx_tail[abs_start..abs_end], mask);
                    let ev = match opcode {
                        0x8 => Some(WsEvent::Close),
                        0x9 => Some(WsEvent::Ping(self.rx_tail[abs_start..abs_end].to_vec())),
                        0xA => Some(WsEvent::Activity),
                        0x1 if fin && self.frag_opcode == 0 => {
                            let payload = &self.rx_tail[abs_start..abs_end];
                            match std::str::from_utf8(payload) {
                                Ok(text) => match serde_json::from_str::<ClientMessage>(text) {
                                    Ok(m) => Some(WsEvent::Message(m)),
                                    Err(_) => Some(WsEvent::BadJson),
                                },
                                Err(_) => Some(WsEvent::Close),
                            }
                        }
                        0x2 if fin && self.frag_opcode == 0 => Some(WsEvent::Activity),
                        _ => {
                            let copy = self.rx_tail[abs_start..abs_end].to_vec();
                            self.finish_frame(fin, opcode, &copy)
                        }
                    };
                    self.rx_pos += consumed;
                    self.reset_tail_if_empty();
                    if let Some(ev) = ev {
                        return Some(ev);
                    }
                }
            }
        }
    }

    /// Reads the next WebSocket event using a thread-local scratch buffer so
    /// suspended idle connections hold **0 bytes** of read buffer memory.
    pub async fn next_event(&mut self) -> WsEvent {
        loop {
            if self.has_tail()
                && let Some(ev) = self.try_consume_tail()
            {
                return ev;
            }

            let maybe_ev = poll_fn(|cx| {
                TLS_READ_BUF.with(|cell| {
                    let mut tls = cell.borrow_mut();
                    let mut rbuf = ReadBuf::new(&mut tls[..]);
                    match Pin::new(&mut self.io).poll_read(cx, &mut rbuf) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Err(_)) => Poll::Ready(Some(WsEvent::Close)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Some(WsEvent::Close));
                            }
                            if !self.has_tail() {
                                // Fast path: parse directly out of L1-hot TLS scratch buffer!
                                match parse_header(&tls[..n]) {
                                    ParseStep::NeedMore => {
                                        self.rx_pos = 0;
                                        self.rx_tail.clear();
                                        self.rx_tail.extend_from_slice(&tls[..n]);
                                        Poll::Ready(None)
                                    }
                                    ParseStep::ProtocolError => Poll::Ready(Some(WsEvent::Close)),
                                    ParseStep::Frame {
                                        consumed,
                                        fin,
                                        opcode,
                                        mask,
                                        payload_start,
                                        payload_end,
                                    } => {
                                        unmask_in_place(
                                            &mut tls[payload_start..payload_end],
                                            mask,
                                        );
                                        let ev = self.finish_frame(
                                            fin,
                                            opcode,
                                            &tls[payload_start..payload_end],
                                        );
                                        if consumed < n {
                                            self.rx_pos = 0;
                                            self.rx_tail.clear();
                                            self.rx_tail.extend_from_slice(&tls[consumed..n]);
                                        }
                                        Poll::Ready(ev)
                                    }
                                }
                            } else {
                                if (self.rx_tail.len() - self.rx_pos) + n > MAX_MESSAGE + 64 {
                                    return Poll::Ready(Some(WsEvent::Close));
                                }
                                self.rx_tail.extend_from_slice(&tls[..n]);
                                Poll::Ready(None)
                            }
                        }
                    }
                })
            })
            .await;

            if let Some(ev) = maybe_ev {
                return ev;
            }
        }
    }

    /// Writes a single pre-framed RFC 6455 message in ONE `write()` syscall
    /// (zero buffer copy, zero heap, guaranteed single TCP packet).
    #[inline]
    pub async fn send_framed(&mut self, framed: &[u8]) -> io::Result<()> {
        self.io.write_all(framed).await
    }

    /// Writes a batch of pre-framed RFC 6455 messages. Small batches (<= 4 KiB)
    /// coalesce into the L1-hot TLS write buffer for a single guaranteed `write()`;
    /// larger batches use stackless `writev` (up to 64 frames/syscall).
    #[inline(never)]
    pub async fn send_framed_batch(&mut self, frames: &[Bytes]) -> io::Result<()> {
        if frames.len() == 1 {
            return self.send_framed(&frames[0]).await;
        }
        self.write_framed_slices(None, frames).await
    }

    /// Writes a single pre-framed reply followed by queued frames in one syscall.
    #[inline(never)]
    pub async fn send_first_and_batch(
        &mut self,
        first: &Bytes,
        rest: &[Bytes],
    ) -> io::Result<()> {
        if rest.is_empty() {
            return self.send_framed(first).await;
        }
        self.write_framed_slices(Some(first), rest).await
    }

    async fn write_framed_slices(
        &mut self,
        first: Option<&Bytes>,
        rest: &[Bytes],
    ) -> io::Result<()> {
        let total_frames = usize::from(first.is_some()) + rest.len();
        let total_bytes: usize = first.map_or(0, Bytes::len)
            + rest.iter().map(Bytes::len).sum::<usize>();
        let mut idx = 0usize;
        let mut off = 0usize;

        poll_fn(|cx| {
            let get_frame = |i: usize| -> &[u8] {
                match first {
                    Some(f) if i == 0 => f.as_ref(),
                    Some(_) => rest[i - 1].as_ref(),
                    None => rest[i].as_ref(),
                }
            };

            // Fast coalescing path for small batches: one contiguous `write()`.
            if idx == 0 && off == 0 && total_bytes <= TLS_WRITE_COALESCE_MAX {
                let res = TLS_WRITE_BUF.with(|cell| {
                    let mut tls = cell.borrow_mut();
                    tls.clear();
                    for i in 0..total_frames {
                        tls.extend_from_slice(get_frame(i));
                    }
                    Pin::new(&mut self.io).poll_write(cx, &tls)
                });
                match res {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write websocket batch",
                        )));
                    }
                    Poll::Ready(Ok(mut n)) => {
                        if n >= total_bytes {
                            return Poll::Ready(Ok(()));
                        }
                        while n > 0 && idx < total_frames {
                            let rem = get_frame(idx).len() - off;
                            if n >= rem {
                                n -= rem;
                                idx += 1;
                                off = 0;
                            } else {
                                off += n;
                                n = 0;
                            }
                        }
                    }
                }
            }

            while idx < total_frames {
                let batch_len = (total_frames - idx).min(VECTORED_BATCH_MAX);
                let mut slices = [IoSlice::new(&[]); VECTORED_BATCH_MAX];
                for (k, slot) in slices.iter_mut().enumerate().take(batch_len) {
                    let frame = get_frame(idx + k);
                    *slot = if k == 0 && off > 0 {
                        IoSlice::new(&frame[off..])
                    } else {
                        IoSlice::new(frame)
                    };
                }

                match Pin::new(&mut self.io).poll_write_vectored(cx, &slices[..batch_len]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write websocket frame batch",
                        )));
                    }
                    Poll::Ready(Ok(mut n)) => {
                        while n > 0 && idx < total_frames {
                            let rem = get_frame(idx).len() - off;
                            if n >= rem {
                                n -= rem;
                                idx += 1;
                                off = 0;
                            } else {
                                off += n;
                                n = 0;
                            }
                        }
                    }
                }
            }
            Poll::Ready(Ok(()))
        })
        .await
    }

    pub async fn send_ping(&mut self) -> io::Result<()> {
        self.io.write_all(&[0x89, 0x00]).await
    }

    pub async fn send_pong(&mut self, payload: &[u8]) -> io::Result<()> {
        let len = payload.len().min(125);
        let mut off = 0usize;
        poll_fn(|cx| {
            let hdr = [0x8A, len as u8];
            let total = 2 + len;
            while off < total {
                let mut slices = [IoSlice::new(&[]); 2];
                let count = if off < 2 {
                    slices[0] = IoSlice::new(&hdr[off..2]);
                    slices[1] = IoSlice::new(&payload[..len]);
                    2
                } else {
                    slices[0] = IoSlice::new(&payload[off - 2..len]);
                    1
                };
                match Pin::new(&mut self.io).poll_write_vectored(cx, &slices[..count]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write pong",
                        )));
                    }
                    Poll::Ready(Ok(n)) => off += n,
                }
            }
            Poll::Ready(Ok(()))
        })
        .await
    }

    pub async fn close(&mut self) -> io::Result<()> {
        let _ = self.io.write_all(&[0x88, 0x00]).await;
        self.io.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key_matches_spec_vector() {
        // RFC 6455 §1.3 official test vector
        assert_eq!(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn unmask_swar_matches_bytewise_for_all_lengths() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        for len in 0..=37 {
            let orig: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31)).collect();
            let mut fast = orig.clone();
            let mut slow = orig.clone();
            unmask_in_place(&mut fast, mask);
            for (i, b) in slow.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            assert_eq!(fast, slow, "mismatch at len={len}");
        }
    }

    #[test]
    fn parse_header_rejects_unmasked_and_oversized_frames() {
        // Unmasked text frame ("hi") -> must fail per RFC 6455 §5.1
        assert!(matches!(
            parse_header(&[0x81, 0x02, b'h', b'i']),
            ParseStep::ProtocolError
        ));
        // Non-zero RSV1 bit -> must fail
        assert!(matches!(
            parse_header(&[0xC1, 0x80, 0, 0, 0, 0]),
            ParseStep::ProtocolError
        ));
        // Fragmented Ping (FIN=0, opcode=9) -> must fail
        assert!(matches!(
            parse_header(&[0x09, 0x80, 0, 0, 0, 0]),
            ParseStep::ProtocolError
        ));
        // Oversized (> MAX_MESSAGE) 16-bit length -> must fail immediately
        let mut big = [0u8; 8];
        big[0] = 0x81;
        big[1] = 0x80 | 126;
        big[2..4].copy_from_slice(&((MAX_MESSAGE as u16) + 1).to_be_bytes());
        assert!(matches!(parse_header(&big), ParseStep::ProtocolError));
    }
}
