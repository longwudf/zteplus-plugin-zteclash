use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::TargetAddr;
use crate::transport::{wrap_tls, BoxStream};
use bytes::{Bytes, BytesMut};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQ: u8 = 8;
const CMD_HEART_RESP: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

pub struct AnyTlsOutbound {
    node: Node,
    ctx: DialContext,
    password_hash: [u8; 32],
    pool: Arc<Mutex<Vec<PooledSession>>>,
}

struct PooledSession {
    session: Arc<AnyTlsSession>,
    last_used: Instant,
}

struct AnyTlsSession {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<io::Result<Bytes>>>>>,
    next_sid: AtomicU32,
    closed: Arc<std::sync::atomic::AtomicBool>,
}

impl AnyTlsSession {
    async fn connect(node: &Node, ctx: &DialContext, pass_hash: &[u8; 32]) -> io::Result<Arc<Self>> {
        let base = ctx.dial_server(&node.server, node.port).await?;
        let mut tls = wrap_tls(
            base,
            node.sni_or_server(),
            &node.alpn,
            ctx.pinned_sha256.as_deref(),
            ctx.skip_verify,
        )
        .await?;

        // AnyTLS auth header: sha256(password) + padding_len(0)
        let mut auth = Vec::with_capacity(34 + 7 + 48);
        auth.extend_from_slice(pass_hash);
        auth.extend_from_slice(&0u16.to_be_bytes());
        // Initial SETTINGS frame
        let settings_body = b"v=2\nclient=zteclash/1.0\npadding-md5=0\n";
        encode_frame(&mut auth, CMD_SETTINGS, 0, settings_body);
        tls.write_all(&auth).await?;
        tls.flush().await?;

        let (mut rd, mut wr) = tokio::io::split(tls);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<io::Result<Bytes>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let closed_w = closed.clone();
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
                if rx.is_empty() && wr.flush().await.is_err() {
                    break;
                }
            }
            closed_w.store(true, Ordering::Relaxed);
        });

        let streams_r = streams.clone();
        let tx_r = tx.clone();
        let closed_r = closed.clone();
        tokio::spawn(async move {
            let mut hdr = [0u8; 7];
            loop {
                if rd.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let dlen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut data = vec![0u8; dlen];
                if dlen > 0 && rd.read_exact(&mut data).await.is_err() {
                    break;
                }
                match cmd {
                    CMD_PSH => {
                        let guard = streams_r.lock().await;
                        if let Some(ch) = guard.get(&sid) {
                            let _ = ch.send(Ok(Bytes::from(data)));
                        }
                    }
                    CMD_FIN => {
                        let mut guard = streams_r.lock().await;
                        guard.remove(&sid);
                    }
                    CMD_SYNACK => {
                        if !data.is_empty() {
                            let msg = String::from_utf8_lossy(&data).to_string();
                            let mut guard = streams_r.lock().await;
                            if let Some(ch) = guard.remove(&sid) {
                                let _ = ch.send(Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    msg,
                                )));
                            }
                        }
                    }
                    CMD_ALERT => {
                        let msg = String::from_utf8_lossy(&data).to_string();
                        let mut guard = streams_r.lock().await;
                        for (_, ch) in guard.drain() {
                            let _ = ch.send(Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                msg.clone(),
                            )));
                        }
                        break;
                    }
                    CMD_HEART_REQ => {
                        let mut resp = Vec::with_capacity(7);
                        encode_frame(&mut resp, CMD_HEART_RESP, sid, &[]);
                        let _ = tx_r.send(resp);
                    }
                    CMD_WASTE | CMD_UPDATE_PADDING | CMD_SERVER_SETTINGS | CMD_HEART_RESP => {}
                    _ => {}
                }
            }
            closed_r.store(true, Ordering::Relaxed);
            let mut guard = streams_r.lock().await;
            guard.clear();
        });

        Ok(Arc::new(Self {
            tx,
            streams,
            next_sid: AtomicU32::new(1),
            closed,
        }))
    }

    fn is_alive(&self) -> bool {
        !self.closed.load(Ordering::Relaxed)
    }

    async fn open_stream(self: &Arc<Self>, target: &TargetAddr) -> io::Result<BoxStream> {
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (stx, srx) = mpsc::unbounded_channel();
        {
            let mut guard = self.streams.lock().await;
            guard.insert(sid, stx);
        }
        let addr_bytes = target.to_socks5_bytes();
        let mut init = Vec::with_capacity(14 + addr_bytes.len());
        encode_frame(&mut init, CMD_SYN, sid, &[]);
        encode_frame(&mut init, CMD_PSH, sid, &addr_bytes);
        self.tx
            .send(init)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls session closed"))?;

        Ok(Box::new(AnyTlsStream {
            sid,
            session: self.clone(),
            rx: srx,
            buf: BytesMut::new(),
            eof: false,
        }))
    }
}

fn encode_frame(out: &mut Vec<u8>, cmd: u8, sid: u32, payload: &[u8]) {
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

struct AnyTlsStream {
    sid: u32,
    session: Arc<AnyTlsSession>,
    rx: mpsc::UnboundedReceiver<io::Result<Bytes>>,
    buf: BytesMut,
    eof: bool,
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        let mut fin = Vec::with_capacity(7);
        encode_frame(&mut fin, CMD_FIN, self.sid, &[]);
        let _ = self.session.tx.send(fin);
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.buf.is_empty() {
            let n = self.buf.len().min(buf.remaining());
            buf.put_slice(&self.buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e)),
            Poll::Ready(Some(Ok(data))) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    self.buf.extend_from_slice(&data[n..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.session.is_alive() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            )));
        }
        let chunk = &buf[..buf.len().min(16384)];
        let mut frame = Vec::with_capacity(7 + chunk.len());
        encode_frame(&mut frame, CMD_PSH, self.sid, chunk);
        self.session
            .tx
            .send(frame)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls send failed"))?;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut fin = Vec::with_capacity(7);
        encode_frame(&mut fin, CMD_FIN, self.sid, &[]);
        let _ = self.session.tx.send(fin);
        Poll::Ready(Ok(()))
    }
}

impl AnyTlsOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Self {
        let mut h = Sha256::new();
        h.update(node.password.as_deref().unwrap_or("").as_bytes());
        let password_hash: [u8; 32] = h.finalize().into();
        Self {
            node,
            ctx,
            password_hash,
            pool: Arc::new(Mutex::new(Vec::new())),
        }
    }

    async fn acquire_session(&self) -> io::Result<Arc<AnyTlsSession>> {
        let idle_timeout = Duration::from_secs(
            self.node
                .idle_session_timeout
                .unwrap_or(60)
                .clamp(5, 3600) as u64,
        );
        if !self.node.disable_reuse {
            let mut guard = self.pool.lock().await;
            guard.retain(|p| p.session.is_alive() && p.last_used.elapsed() < idle_timeout);
            if let Some(p) = guard.last_mut() {
                p.last_used = Instant::now();
                return Ok(p.session.clone());
            }
        }
        let session = AnyTlsSession::connect(&self.node, &self.ctx, &self.password_hash).await?;
        if !self.node.disable_reuse {
            let mut guard = self.pool.lock().await;
            if guard.len() >= 4 {
                guard.remove(0);
            }
            guard.push(PooledSession {
                session: session.clone(),
                last_used: Instant::now(),
            });
        }
        Ok(session)
    }
}

impl Outbound for AnyTlsOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "anytls"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let session = self.acquire_session().await?;
            session.open_stream(target).await
        })
    }
}
