//! Check the three accept loops without sending upstream queries or opening proxy connections.
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub type Inbox = mpsc::Receiver<oneshot::Sender<()>>;
type Sender = mpsc::Sender<oneshot::Sender<()>>;

pub struct Health {
    udp: Sender,
    tcp: Sender,
    redirect: Sender,
}

impl Health {
    pub fn new() -> (Self, Inbox, Inbox, Inbox) {
        let (udp, a) = mpsc::channel(4);
        let (tcp, b) = mpsc::channel(4);
        let (redirect, c) = mpsc::channel(4);
        (Self { udp, tcp, redirect }, a, b, c)
    }

    async fn probe(tx: &Sender) -> bool {
        let (ack, rx) = oneshot::channel();
        tx.try_send(ack).is_ok()
            && matches!(tokio::time::timeout(Duration::from_secs(1), rx).await, Ok(Ok(())))
    }

    pub async fn status(&self) -> (u16, serde_json::Value) {
        let (udp, tcp, redirect) = tokio::join!(
            Self::probe(&self.udp),
            Self::probe(&self.tcp),
            Self::probe(&self.redirect)
        );
        let ok = udp && tcp && redirect;
        (if ok { 200 } else { 503 }, serde_json::json!({
            "ok": ok, "dns_udp": udp, "dns_tcp": tcp, "redirect_tcp": redirect
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn reports_dead_listener() {
        let (health, mut udp, mut tcp, redirect) = Health::new();
        drop(redirect);
        let ((code, body), _, _) = tokio::join!(
            health.status(),
            async { udp.recv().await.unwrap().send(()).unwrap(); },
            async { tcp.recv().await.unwrap().send(()).unwrap(); }
        );
        assert_eq!(code, 503);
        assert_eq!(body["dns_udp"], true);
        assert_eq!(body["dns_tcp"], true);
        assert_eq!(body["redirect_tcp"], false);
    }
}
