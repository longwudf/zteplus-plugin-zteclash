use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::TargetAddr;
use crate::reality::DirectCopyStream;
use crate::transport::{connect_outer_tls_for_vision, dial_and_apply_transport, BoxStream};
use bytes::{Buf, BytesMut};
use rand::RngCore;
use sha1::{Digest, Sha1};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const CMD_PADDING_CONTINUE: u8 = 0x00;
const CMD_PADDING_END: u8 = 0x01;
const CMD_PADDING_DIRECT: u8 = 0x02;
const VISION_FLOW_WIRE: &str = "xtls-rprx-vision";

pub struct VlessOutbound {
    node: Node,
    ctx: DialContext,
    uuid_bytes: [u8; 16],
}

/// Parse standard UUID or deterministically map arbitrary non-UUID strings via UUIDv5
/// (zero namespace, SHA-1, RFC 4122) — mirrors Xray-core & Mihomo `utils.UUIDMap`.
fn parse_or_map_uuid(raw: &str) -> Result<[u8; 16], String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("VLESS UUID 不能为空".into());
    }
    if let Ok(u) = uuid::Uuid::parse_str(s) {
        return Ok(*u.as_bytes());
    }
    let mut h = Sha1::new();
    h.update([0u8; 16]);
    h.update(s.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out[6] = (out[6] & 0x0f) | 0x50; // version 5
    out[8] = (out[8] & 0x3f) | 0x80; // RFC 4122 variant
    Ok(out)
}

impl VlessOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        let uid_str = node.uuid.as_deref().unwrap_or("");
        let uuid_bytes = parse_or_map_uuid(uid_str)?;
        Ok(Self {
            node,
            ctx,
            uuid_bytes,
        })
    }

    fn is_vision(&self) -> bool {
        matches!(
            self.node.flow.as_deref().map(str::trim),
            Some("xtls-rprx-vision" | "xtls-rprx-vision-udp443")
        )
    }

    fn build_request_header(&self, target: &TargetAddr, with_vision: bool) -> Vec<u8> {
        // VLESS v0 Request: ver(0) + uuid(16) + addons_len(1) + [addons] + cmd(1=TCP) + port(2 BE) + atyp + addr
        let mut hdr = Vec::with_capacity(96);
        hdr.push(0); // version
        hdr.extend_from_slice(&self.uuid_bytes);
        if with_vision {
            // Protobuf Addons { string Flow = 1; } -> field 1 wire type 2 (0x0a), len 16, "xtls-rprx-vision"
            let fb = VISION_FLOW_WIRE.as_bytes();
            hdr.push((2 + fb.len()) as u8);
            hdr.push(0x0a);
            hdr.push(fb.len() as u8);
            hdr.extend_from_slice(fb);
        } else {
            hdr.push(0);
        }
        hdr.push(1); // TCP command
        hdr.extend_from_slice(&target.port().to_be_bytes());
        match target {
            TargetAddr::Ip(SocketAddr::V4(v4)) => {
                hdr.push(1);
                hdr.extend_from_slice(&v4.ip().octets());
            }
            TargetAddr::Domain(host, _) => {
                hdr.push(2);
                let b = host.as_bytes();
                let l = b.len().min(255);
                hdr.push(l as u8);
                hdr.extend_from_slice(&b[..l]);
            }
            TargetAddr::Ip(SocketAddr::V6(v6)) => {
                hdr.push(3);
                hdr.extend_from_slice(&v6.ip().octets());
            }
        }
        hdr
    }
}

impl Outbound for VlessOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "vless"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let net = self.node.network.as_deref().unwrap_or("tcp");

            // XTLS-Vision requires TCP + outer TLS 1.3 (REALITY or TLS)
            if self.is_vision() && (net == "tcp" || net.is_empty()) {
                let base = self.ctx.dial_server(&self.node.server, self.node.port).await?;
                let outer = connect_outer_tls_for_vision(
                    base,
                    &self.node,
                    self.ctx.pinned_sha256.as_deref(),
                    self.ctx.skip_verify,
                )
                .await?;
                let hdr = self.build_request_header(target, true);
                return Ok(Box::new(VisionStream::new(outer, self.uuid_bytes, hdr)) as BoxStream);
            }

            let stream = dial_and_apply_transport(&self.ctx, &self.node).await?;

            // Coalesce VLESS header with the first payload write (so WS `early-data` carries
            // VLESS header + initial payload together in 0-RTT, and normal WS avoids empty-payload frames).
            let hdr = self.build_request_header(target, false);
            Ok(Box::new(VlessStream {
                inner: stream,
                pending_hdr: hdr,
                write_buf: BytesMut::new(),
                write_pending_user: 0,
                resp_hdr_done: false,
                read_buf: BytesMut::with_capacity(64),
            }) as BoxStream)
        })
    }
}

struct VlessStream {
    inner: BoxStream,
    pending_hdr: Vec<u8>,
    write_buf: BytesMut,
    write_pending_user: usize,
    resp_hdr_done: bool,
    read_buf: BytesMut,
}

impl AsyncRead for VlessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.resp_hdr_done {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }

        loop {
            if self.read_buf.len() >= 2 {
                let ver = self.read_buf[0];
                let addon_len = self.read_buf[1] as usize;
                if ver != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected VLESS resp ver {ver}"),
                    )));
                }
                if self.read_buf.len() >= 2 + addon_len {
                    self.read_buf.advance(2 + addon_len);
                    self.resp_hdr_done = true;
                    if !self.read_buf.is_empty() {
                        let n = self.read_buf.len().min(buf.remaining());
                        buf.put_slice(&self.read_buf.split_to(n));
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut self.inner).poll_read(cx, buf);
                }
            }
            let mut tmp = [0u8; 512];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    me.write_buf.clear();
                    me.write_pending_user = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        if me.write_pending_user > 0 {
            let done = me.write_pending_user;
            me.write_pending_user = 0;
            return Poll::Ready(Ok(done));
        }

        if !me.pending_hdr.is_empty() {
            let take = buf.len().min(16000);
            let hdr = std::mem::take(&mut me.pending_hdr);
            me.write_buf.extend_from_slice(&hdr);
            me.write_buf.extend_from_slice(&buf[..take]);
            me.write_pending_user = take;
            while !me.write_buf.is_empty() {
                match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        me.write_buf.clear();
                        me.write_pending_user = 0;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "VLESS write zero",
                        )))
                    }
                    Poll::Ready(Ok(n)) => me.write_buf.advance(n),
                }
            }
            me.write_pending_user = 0;
            return Poll::Ready(Ok(take));
        }

        Pin::new(&mut me.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Shared traffic classification state between Vision reader & writer (mirrors Xray-core `TrafficState`).
struct VisionTrafficState {
    user_uuid: [u8; 16],
    packets_to_filter: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    cipher: u16,
    remaining_server_hello: i32,
}

impl VisionTrafficState {
    fn new(user_uuid: [u8; 16]) -> Self {
        Self {
            user_uuid,
            packets_to_filter: 8,
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            cipher: 0,
            remaining_server_hello: -1,
        }
    }

    /// Inspect inner traffic packets to detect inner TLS 1.3 handshake (`XtlsFilterTls`).
    fn filter_tls(&mut self, data: &[u8]) {
        if self.packets_to_filter <= 0 || data.is_empty() {
            return;
        }
        self.packets_to_filter -= 1;
        if data.len() >= 6 {
            // ServerHello: 16 03 03 len(2) 02
            if data[0] == 0x16 && data[1] == 0x03 && data[2] == 0x03 && data[5] == 0x02 {
                self.remaining_server_hello =
                    (((data[3] as i32) << 8) | (data[4] as i32)) + 5;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if data.len() >= 79 && self.remaining_server_hello >= 79 {
                    let sid_len = data[43] as usize;
                    if 43 + sid_len + 3 <= data.len() {
                        self.cipher =
                            u16::from_be_bytes([data[43 + sid_len + 1], data[43 + sid_len + 2]]);
                    }
                }
            } else if data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01 {
                // ClientHello
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(data.len());
            self.remaining_server_hello -= data.len() as i32;
            // supported_versions extension indicating TLS 1.3: 00 2b 00 02 03 04
            if data[..end].windows(6).any(|w| w == [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]) {
                // Enable XTLS direct copy for all standard TLS 1.3 suites except CCM_8 (0x1305)
                if matches!(self.cipher, 0x1301 | 0x1302 | 0x1303 | 0x1304) {
                    self.enable_xtls = true;
                }
                self.packets_to_filter = 0;
            } else if self.remaining_server_hello <= 0 {
                self.packets_to_filter = 0;
            }
        }
    }
}

/// Walk inner TLS records in `b` to detect complete Application Data (`0x17`) record boundaries.
fn tls_record_end(b: &[u8], skip: i32, mut typ: u8) -> (usize, i32, u8) {
    let mut i = skip.max(0) as usize;
    let mut handshake = skip > 0 && typ == 0x16;
    let mut end = if skip > 0 && typ == 0x17 && i <= b.len() {
        i
    } else {
        0
    };
    while i + 5 <= b.len() {
        typ = b[i];
        if !(0x14..=0x17).contains(&typ) || b[i + 1] != 0x03 {
            return (0, -1, 0);
        }
        handshake = handshake || typ == 0x16;
        let next = i + 5 + (((b[i + 3] as usize) << 8) | (b[i + 4] as usize));
        if typ == 0x17 && next <= b.len() {
            end = next;
        }
        i = next;
    }
    if handshake {
        end = 0;
    }
    if i < b.len() {
        (end, -1, 0)
    } else {
        (end, (i - b.len()) as i32, typ)
    }
}

fn xtls_pad_block(
    content: &[u8],
    command: u8,
    write_once_uuid: &mut Option<[u8; 16]>,
    long_padding: bool,
    out: &mut BytesMut,
) {
    let content_len = content.len();
    let max_pad = 8192usize.saturating_sub(21 + content_len);
    let mut padding_len = if content_len < 900 && long_padding {
        let r = (rand::thread_rng().next_u32() as usize) % 500;
        (r + 900).saturating_sub(content_len)
    } else {
        (rand::thread_rng().next_u32() as usize) % 256
    };
    if padding_len > max_pad {
        padding_len = max_pad;
    }
    if let Some(uuid) = write_once_uuid.take() {
        out.extend_from_slice(&uuid);
    }
    out.extend_from_slice(&[
        command,
        ((content_len >> 8) & 0xff) as u8,
        (content_len & 0xff) as u8,
        ((padding_len >> 8) & 0xff) as u8,
        (padding_len & 0xff) as u8,
    ]);
    out.extend_from_slice(content);
    let start = out.len();
    out.resize(start + padding_len, 0);
    rand::thread_rng().fill_bytes(&mut out[start..]);
}

/// Full XTLS-Vision (`xtls-rprx-vision`) stream wrapping an outer TLS 1.3 `DirectCopyStream`.
struct VisionStream<S: DirectCopyStream> {
    inner: S,
    state: VisionTrafficState,
    // Uplink write state
    pending_vless_hdr: Vec<u8>,
    write_once_uuid: Option<[u8; 16]>,
    write_padding: bool,
    write_switched_direct: bool,
    switch_write_after_flush: bool,
    write_record_rem: i32,
    write_record_type: u8,
    write_buf: BytesMut,
    write_pending_user: usize,
    // Downlink read state
    resp_hdr_done: bool,
    read_within_padding: bool,
    read_switched_direct: bool,
    rem_cmd: i32,
    rem_content: i32,
    rem_padding: i32,
    cur_cmd: u8,
    read_raw: BytesMut,
    read_out: BytesMut,
}

impl<S: DirectCopyStream> VisionStream<S> {
    fn new(inner: S, user_uuid: [u8; 16], vless_hdr: Vec<u8>) -> Self {
        Self {
            inner,
            state: VisionTrafficState::new(user_uuid),
            pending_vless_hdr: vless_hdr,
            write_once_uuid: Some(user_uuid),
            write_padding: true,
            write_switched_direct: false,
            switch_write_after_flush: false,
            write_record_rem: -1,
            write_record_type: 0,
            write_buf: BytesMut::with_capacity(2048),
            write_pending_user: 0,
            resp_hdr_done: false,
            read_within_padding: true,
            read_switched_direct: false,
            rem_cmd: -1,
            rem_content: -1,
            rem_padding: -1,
            cur_cmd: 0,
            read_raw: BytesMut::with_capacity(2048),
            read_out: BytesMut::with_capacity(2048),
        }
    }

    fn process_downlink(&mut self) -> io::Result<()> {
        // 1. Strip VLESS response header: [ver(0), addon_len, addons...]
        if !self.resp_hdr_done {
            if self.read_raw.len() < 2 {
                return Ok(());
            }
            let ver = self.read_raw[0];
            let addon_len = self.read_raw[1] as usize;
            if ver != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected VLESS resp ver {ver}"),
                ));
            }
            if self.read_raw.len() < 2 + addon_len {
                return Ok(());
            }
            self.read_raw.advance(2 + addon_len);
            self.resp_hdr_done = true;
        }

        if self.read_raw.is_empty() {
            return Ok(());
        }

        if self.read_switched_direct {
            self.read_out.extend_from_slice(&self.read_raw.split());
            return Ok(());
        }

        if self.read_within_padding {
            let mut unpadded = Vec::new();
            if self.rem_cmd == -1 && self.rem_content == -1 && self.rem_padding == -1 {
                if self.read_raw.len() < 21 {
                    return Ok(());
                }
                if &self.read_raw[..16] == &self.state.user_uuid {
                    self.read_raw.advance(16);
                    self.rem_cmd = 5;
                } else {
                    // Server did not send Vision padding
                    self.read_within_padding = false;
                    let rest = self.read_raw.split();
                    self.state.filter_tls(&rest);
                    self.read_out.extend_from_slice(&rest);
                    return Ok(());
                }
            }

            while !self.read_raw.is_empty() {
                if self.rem_cmd > 0 {
                    let b = self.read_raw.get_u8();
                    match self.rem_cmd {
                        5 => self.cur_cmd = b,
                        4 => self.rem_content = (b as i32) << 8,
                        3 => self.rem_content |= b as i32,
                        2 => self.rem_padding = (b as i32) << 8,
                        1 => self.rem_padding |= b as i32,
                        _ => {}
                    }
                    self.rem_cmd -= 1;
                } else if self.rem_content > 0 {
                    let n = (self.rem_content as usize).min(self.read_raw.len());
                    unpadded.extend_from_slice(&self.read_raw.split_to(n));
                    self.rem_content -= n as i32;
                } else if self.rem_padding > 0 {
                    let n = (self.rem_padding as usize).min(self.read_raw.len());
                    self.read_raw.advance(n);
                    self.rem_padding -= n as i32;
                }

                if self.rem_cmd <= 0 && self.rem_content <= 0 && self.rem_padding <= 0 {
                    if self.cur_cmd == CMD_PADDING_CONTINUE {
                        self.rem_cmd = 5;
                    } else {
                        self.rem_cmd = -1;
                        self.rem_content = -1;
                        self.rem_padding = -1;
                        self.read_within_padding = false;
                        if self.cur_cmd == CMD_PADDING_DIRECT {
                            self.read_switched_direct = true;
                            self.inner.switch_to_direct_read();
                        }
                        if !self.read_raw.is_empty() {
                            unpadded.extend_from_slice(&self.read_raw.split());
                        }
                        break;
                    }
                }
            }

            if !unpadded.is_empty() {
                if self.state.packets_to_filter > 0 {
                    self.state.filter_tls(&unpadded);
                }
                self.read_out.extend_from_slice(&unpadded);
            }
        } else {
            let chunk = self.read_raw.split();
            if self.state.packets_to_filter > 0 {
                self.state.filter_tls(&chunk);
            }
            self.read_out.extend_from_slice(&chunk);
        }
        Ok(())
    }
}

impl<S: DirectCopyStream> AsyncRead for VisionStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_out.is_empty() {
                let n = self.read_out.len().min(buf.remaining());
                buf.put_slice(&self.read_out.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if self.read_switched_direct && self.read_raw.is_empty() {
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.read_raw.extend_from_slice(filled);
                    if let Err(e) = self.process_downlink() {
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
    }
}

impl<S: DirectCopyStream> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    me.write_buf.clear();
                    me.write_pending_user = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Vision write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        if me.switch_write_after_flush {
            me.switch_write_after_flush = false;
            me.write_switched_direct = true;
            me.inner.switch_to_direct_write();
        }
        if me.write_pending_user > 0 {
            let done = me.write_pending_user;
            me.write_pending_user = 0;
            return Poll::Ready(Ok(done));
        }

        if me.write_switched_direct || !me.write_padding {
            return Pin::new(&mut me.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if me.state.packets_to_filter > 0 {
            me.state.filter_tls(buf);
        }

        // Prepend VLESS request header to the very first padded write
        if !me.pending_vless_hdr.is_empty() {
            let hdr = std::mem::take(&mut me.pending_vless_hdr);
            me.write_buf.extend_from_slice(&hdr);
        }

        let (end, rem, typ) =
            tls_record_end(buf, me.write_record_rem.max(0), me.write_record_type);
        me.write_record_rem = rem;
        me.write_record_type = typ;
        let is_complete = me.state.is_tls && end > 0;
        let to_pad = if is_complete && end < buf.len() {
            &buf[..end]
        } else {
            buf
        };

        let mut offset = 0usize;
        let max_chunk = 8100usize;
        while offset < to_pad.len() {
            let next = (offset + max_chunk).min(to_pad.len());
            let is_last = next == to_pad.len();
            let piece = &to_pad[offset..next];
            offset = next;

            let mut cmd = CMD_PADDING_CONTINUE;
            let mut long_pad = me.state.is_tls;
            if is_complete {
                long_pad = true;
                if is_last {
                    me.write_padding = false;
                    if me.state.enable_xtls {
                        cmd = CMD_PADDING_DIRECT;
                        me.switch_write_after_flush = true;
                    } else {
                        cmd = CMD_PADDING_END;
                    }
                }
            } else if !me.state.is_tls12_or_above && me.state.packets_to_filter <= 1 {
                me.write_padding = false;
                if is_last {
                    cmd = CMD_PADDING_END;
                }
            }
            xtls_pad_block(
                piece,
                cmd,
                &mut me.write_once_uuid,
                long_pad,
                &mut me.write_buf,
            );
        }

        me.write_pending_user = to_pad.len();
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    me.write_buf.clear();
                    me.write_pending_user = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Vision write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        if me.switch_write_after_flush {
            me.switch_write_after_flush = false;
            me.write_switched_direct = true;
            me.inner.switch_to_direct_write();
        }
        me.write_pending_user = 0;
        Poll::Ready(Ok(to_pad.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Vision flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        if me.switch_write_after_flush {
            me.switch_write_after_flush = false;
            me.write_switched_direct = true;
            me.inner.switch_to_direct_write();
        }
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vision_vless_header_contains_protobuf_flow_addon() {
        let node = Node {
            name: "test".into(),
            kind: "vless".into(),
            server: "1.1.1.1".into(),
            port: 443,
            uuid: Some("11111111-2222-3333-4444-555555555555".into()),
            flow: Some("xtls-rprx-vision".into()),
            ..Default::default()
        };
        let ctx = DialContext {
            upstream_dns: "1.1.1.1:53".parse().unwrap(),
            family: "auto".into(),
            pinned_sha256: None,
            skip_verify: false,
            relay: None,
        };
        let ob = VlessOutbound::new(node, ctx).unwrap();
        let hdr = ob.build_request_header(&TargetAddr::Domain("www.gstatic.com".into(), 443), true);
        assert_eq!(hdr[0], 0);
        // addons_len = 18 -> [0x0a, 0x10, "xtls-rprx-vision"]
        assert_eq!(hdr[17], 18);
        assert_eq!(hdr[18], 0x0a);
        assert_eq!(hdr[19], 16);
        assert_eq!(&hdr[20..36], b"xtls-rprx-vision");
        assert_eq!(hdr[36], 1); // TCP command
    }

    #[test]
    fn vision_padding_and_unpadding_roundtrip() {
        let uuid = [0xABu8; 16];
        let mut w_uuid = Some(uuid);
        let mut wire = BytesMut::new();
        // VLESS response header [0, 0] + padded block 1 (continue) + padded block 2 (end)
        wire.extend_from_slice(&[0x00, 0x00]);
        xtls_pad_block(b"hello ", CMD_PADDING_CONTINUE, &mut w_uuid, false, &mut wire);
        assert!(w_uuid.is_none());
        xtls_pad_block(b"vision!", CMD_PADDING_END, &mut w_uuid, false, &mut wire);
        wire.extend_from_slice(b" tail");

        struct DummyStream;
        impl AsyncRead for DummyStream {
            fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for DummyStream {
            fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(b.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl DirectCopyStream for DummyStream {
            fn switch_to_direct_read(&mut self) {}
            fn switch_to_direct_write(&mut self) {}
        }

        let mut vs = VisionStream::new(DummyStream, uuid, vec![]);
        vs.read_raw.extend_from_slice(&wire);
        vs.process_downlink().unwrap();
        assert_eq!(&vs.read_out[..], b"hello vision! tail");
        assert!(!vs.read_within_padding);
    }

    #[tokio::test]
    async fn vless_stream_coalesces_header_with_first_payload() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client_io, mut server_io) = tokio::io::duplex(2048);
        let node = Node {
            name: "test".into(),
            kind: "vless".into(),
            server: "1.1.1.1".into(),
            port: 443,
            uuid: Some("11111111-2222-3333-4444-555555555555".into()),
            ..Default::default()
        };
        let ctx = DialContext {
            upstream_dns: "1.1.1.1:53".parse().unwrap(),
            family: "auto".into(),
            pinned_sha256: None,
            skip_verify: false,
            relay: None,
        };
        let ob = VlessOutbound::new(node, ctx).unwrap();
        let hdr = ob.build_request_header(&TargetAddr::Domain("www.gstatic.com".into(), 443), false);
        let expected_hdr_len = hdr.len();

        let mut vless = VlessStream {
            inner: Box::new(client_io),
            pending_hdr: hdr,
            write_buf: BytesMut::new(),
            write_pending_user: 0,
            resp_hdr_done: false,
            read_buf: BytesMut::new(),
        };

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let n = server_io.read(&mut buf).await.unwrap();
            // First write must carry VLESS header + first payload together
            assert_eq!(n, expected_hdr_len + 11);
            assert_eq!(&buf[expected_hdr_len..n], b"FIRST-CHUNK");
            server_io.write_all(&[0x00, 0x00, b'O', b'K']).await.unwrap();
        });

        vless.write_all(b"FIRST-CHUNK").await.unwrap();
        vless.flush().await.unwrap();
        let mut out = [0u8; 2];
        vless.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"OK");
        server.await.unwrap();
    }

    #[test]
    fn vision_switches_to_direct_read_on_cmd_direct() {
        let uuid = [0x33u8; 16];
        let mut w_uuid = Some(uuid);
        let mut wire = BytesMut::new();
        wire.extend_from_slice(&[0x00, 0x00]);
        xtls_pad_block(b"inner-tls-rec", CMD_PADDING_DIRECT, &mut w_uuid, true, &mut wire);

        struct TrackStream {
            direct_r: bool,
            direct_w: bool,
        }
        impl AsyncRead for TrackStream {
            fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for TrackStream {
            fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(b.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl DirectCopyStream for TrackStream {
            fn switch_to_direct_read(&mut self) {
                self.direct_r = true;
            }
            fn switch_to_direct_write(&mut self) {
                self.direct_w = true;
            }
        }

        let mut vs = VisionStream::new(
            TrackStream {
                direct_r: false,
                direct_w: false,
            },
            uuid,
            vec![],
        );
        vs.read_raw.extend_from_slice(&wire);
        vs.process_downlink().unwrap();
        assert_eq!(&vs.read_out[..], b"inner-tls-rec");
        assert!(vs.read_switched_direct);
        assert!(vs.inner.direct_r);
    }

    #[test]
    fn non_uuid_string_maps_deterministically_via_uuidv5() {
        let a = parse_or_map_uuid("my-custom-vless-secret").unwrap();
        let b = parse_or_map_uuid("my-custom-vless-secret").unwrap();
        assert_eq!(a, b);
        assert_eq!(a[6] >> 4, 5); // UUIDv5
        assert_eq!(a[8] >> 6, 2); // RFC 4122 variant
    }
}
