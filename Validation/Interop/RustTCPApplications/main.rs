// Adapter around the unchanged pinned Rust wrapper. No unsafe code.
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinSet,
};
use ts_netstack_smoltcp::{
    CreateSocket, HasChannel, Netstack, WakingPipe, WakingPipeDev,
    netcore::{AsyncWakeDevice, Config, NetstackControl},
    netsock,
    smoltcp::{
        phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium},
        time::Instant,
    },
};
type Error = Box<dyn std::error::Error + Send + Sync>;

// The upstream pipe assumes checksum offload. This real wire adapter advertises
// no offload, matching Swift and the Linux peer. All computation stays upstream.
struct WireDevice(WakingPipeDev);
impl Device for WireDevice {
    type RxToken<'a> = <WakingPipeDev as Device>::RxToken<'a>;
    type TxToken<'a> = <WakingPipeDev as Device>::TxToken<'a>;
    fn receive(&mut self, now: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.0.receive(now)
    }
    fn transmit(&mut self, now: Instant) -> Option<Self::TxToken<'_>> {
        self.0.transmit(now)
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = self.0.capabilities();
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}
impl AsyncWakeDevice for WireDevice {
    fn poll_rx(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.0).poll_rx(cx)
    }
    fn poll_tx(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.0).poll_tx(cx)
    }
}

async fn forward(stream: netsock::TcpStream, port: u16) -> Result<(), Error> {
    let mut host = TcpStream::connect(("127.0.0.1", port)).await?;
    let (mut input, mut output) = host.split();
    let to_host = async {
        loop {
            let bytes = stream.recv_bytes().await?;
            if bytes.is_empty() {
                break;
            }
            output.write_all(&bytes).await?;
        }
        output.shutdown().await?;
        Ok::<_, Error>(())
    };
    let to_stack = async {
        let mut buffer = [0u8; 16384];
        loop {
            let count = input.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            let mut rest = &buffer[..count];
            while !rest.is_empty() {
                let n = stream.send(rest).await?;
                rest = &rest[n..];
            }
        }
        Ok::<_, Error>(())
    };
    tokio::pin!(to_host, to_stack);
    // The wrapper's AsyncWrite::shutdown is a no-op. Drop queues its ordinary
    // Close after the backend has supplied its complete response. No patch to
    // upstream and no claim that this repairs its general half-close API.
    tokio::select! {
        result = &mut to_stack => result?,
        result = &mut to_host => { result?; to_stack.await?; }
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:42614").await?);
    udp.connect("127.0.0.1:42615").await?;
    let (device_pipe, mut bridge) = WakingPipe::bounded(256);
    let device = WireDevice(WakingPipeDev {
        pipe: device_pipe,
        mtu: 1280,
        medium: Medium::Ip,
    });
    let mut stack = Netstack::new(device, Config::default());
    let control = stack.command_channel();
    let mut tasks = JoinSet::<Result<(), Error>>::new();
    tasks.spawn(async move {
        stack.run_tokio().await;
        Ok(())
    });
    control
        .set_ips(["192.168.32.33".parse()?, "fd00::33".parse()?])
        .await?;
    for address in ["192.168.32.33", "fd00::33"] {
        for port in [8080, 5201] {
            let listener = control
                .tcp_listen(std::net::SocketAddr::new(address.parse()?, port))
                .await?;
            let listener = Arc::new(listener);
            // The command-channel accept future must not be cancelled when an
            // unrelated handler finishes. Keep four persistent accept workers,
            // matching the Swift adapter's bounded concurrency.
            for _ in 0..4 {
                let listener = listener.clone();
                tasks.spawn(async move {
                    loop {
                        forward(listener.accept().await?, port).await?;
                    }
                });
            }
        }
    }
    let outbound = udp.clone();
    tasks.spawn(async move {
        while let Some(packet) = bridge.rx.recv_async().await {
            outbound.send(&packet).await?;
        }
        Ok(())
    });
    udp.send(b"ready").await?;
    let input = async {
        let mut buffer = [0u8; 65535];
        loop {
            let count = udp.recv(&mut buffer).await?;
            if count == 0 {
                return Ok::<_, Error>(());
            }
            bridge.tx.send_async(&buffer[..count]).await;
        }
    };
    tokio::select! {
        result = input => result?,
        result = tasks.join_next() => { result.unwrap()??; return Err("runner ended unexpectedly".into()); },
        _ = tokio::time::sleep(std::time::Duration::from_secs(120)) => return Err("deadline".into()),
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
