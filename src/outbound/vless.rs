use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::TargetAddr;
use crate::transport::{apply_transport, BoxStream};
use bytes::{Buf, BytesMut};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

pub struct VlessOutbound {
    node: Node,
    ctx: DialContext,
    uuid_bytes: [u8; 16],
}

impl VlessOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        let uid_str = node.uuid.as_deref().unwrap_or("");
        let parsed =
            uuid::Uuid::parse_str(uid_str).map_err(|_| "VLESS UUID 格式无效".to_string())?;
        Ok(Self {
            node,
            ctx,
            uuid_bytes: *parsed.as_bytes(),
        })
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
            let base = self.ctx.dial_server(&self.node.server, self.node.port).await?;
            let mut stream = apply_transport(
                base,
                &self.node,
                self.ctx.pinned_sha256.as_deref(),
                self.ctx.skip_verify,
            )
            .await?;

            // VLESS v0 Request: ver(0) + uuid(16) + addons_len(1) + cmd(1=TCP) + port(2 BE) + atyp + addr
            let mut hdr = Vec::with_capacity(64);
            hdr.push(0); // version
            hdr.extend_from_slice(&self.uuid_bytes);
            hdr.push(0); // addons len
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
            stream.write_all(&hdr).await?;
            stream.flush().await?;

            Ok(Box::new(VlessStream {
                inner: stream,
                resp_hdr_done: false,
                read_buf: BytesMut::with_capacity(64),
            }) as BoxStream)
        })
    }
}

struct VlessStream {
    inner: BoxStream,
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
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
