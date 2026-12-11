// Same 256 x 128-byte IPv4 loopback exchanges as UDPRecoveryWorkload. Uses the
// selected runtime's Tokio UDP API; socket setup and joined reader/echo tasks
// are included. No crypto, discovery, loss or rebinding is timed.
#[path = "../benches/support/mod.rs"]
mod support;
use std::sync::Arc;
use tokio::{net::UdpSocket, sync::mpsc};

async fn exchange() -> usize {
    let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let mut buffer = [0; 65535];
        loop {
            let (length, source) = server.recv_from(&mut buffer).await.unwrap();
            server.send_to(&buffer[..length], source).await.unwrap();
        }
    });
    let (send, mut received) = mpsc::channel(1);
    let reader = Arc::clone(&client);
    let read = tokio::spawn(async move {
        let mut buffer = [0; 65535];
        loop {
            let (length, _) = reader.recv_from(&mut buffer).await.unwrap();
            if send.send(buffer[..length].to_vec()).await.is_err() {
                break;
            }
        }
    });
    let packet = [0x42; 128];
    let mut count = 0;
    for _ in 0..256 {
        client.send_to(&packet, address).await.unwrap();
        let reply = received.recv().await.unwrap();
        assert_eq!(reply, packet);
        count += reply.len();
    }
    read.abort();
    echo.abort();
    let _ = read.await;
    let _ = echo.await;
    count
}

fn main() {
    // Validate the external profiler independently of asynchronous scheduler
    // allocations. The socket workload's process deltas are reported as samples.
    if std::env::var("SWIFT_TAILSCALE_ALLOCATION_WORKLOAD").as_deref() == Ok("udpSocket.allocationControl") {
        support::run("udpSocket.allocationControl", 37, || {
            std::hint::black_box(vec![0u8; 37]).len()
        });
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    support::run("udpSocket.loopback256", 256 * 128, || {
        runtime.block_on(exchange())
    });
}
