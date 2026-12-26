use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::TargetAddr;
use crate::transport::apply_transport;
use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

pub struct TrojanOutbound {
    node: Node,
    ctx: DialContext,
    password_hash: [u8; 56],
}

impl TrojanOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Self {
        let mut h = Sha224::new();
        h.update(node.password.as_deref().unwrap_or("").as_bytes());
        let hex_str = hex::encode(h.finalize());
        let mut password_hash = [0u8; 56];
        password_hash.copy_from_slice(&hex_str.as_bytes()[..56]);
        Self {
            node,
            ctx,
            password_hash,
        }
    }
}

impl Outbound for TrojanOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "trojan"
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

            // Trojan header: hex(SHA224(password)) + CRLF + CMD(0x01=CONNECT) + SOCKS5_ADDR + CRLF
            let addr = target.to_socks5_bytes();
            let mut hdr = Vec::with_capacity(56 + 2 + 1 + addr.len() + 2);
            hdr.extend_from_slice(&self.password_hash);
            hdr.extend_from_slice(b"\r\n");
            hdr.push(0x01); // TCP CONNECT
            hdr.extend_from_slice(&addr);
            hdr.extend_from_slice(b"\r\n");
            stream.write_all(&hdr).await?;
            stream.flush().await?;
            Ok(stream)
        })
    }
}
