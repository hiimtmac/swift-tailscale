// Project-authored application over the pinned public SSH helpers. The only
// reference-source patch is the existing private-fixture CA trust injection.
use russh::{
    Channel, ChannelId,
    server::{Auth, ChannelOpenHandle, Handle, Handler, Msg, Session},
};
use std::{error::Error, fs, net::SocketAddr, path::PathBuf, time::Duration};
use tailscale::{
    Device, ShutdownStatus,
    ssh::{ChannelEvent, ChannelHandler, ChannelServer, TailnetServer, russh},
};

type Failure = Box<dyn Error + Send + Sync>;

struct Echo {
    channel: ChannelId,
    session: Handle,
}

impl ChannelHandler for Echo {
    type Error = std::io::Error;

    fn new(
        _: tokio::runtime::Handle,
        channel: ChannelId,
        session: Handle,
        _: Device,
    ) -> Result<Self, Self::Error> {
        Ok(Self { channel, session })
    }

    async fn handle_event(&mut self, event: &ChannelEvent) -> Result<(), Self::Error> {
        match event {
            ChannelEvent::Data(data) => {
                self.session
                    .data(self.channel, data.clone())
                    .await
                    .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
            }
            ChannelEvent::Eof => {
                self.session
                    .exit_status_request(self.channel, 0)
                    .await
                    .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
                self.session
                    .eof(self.channel)
                    .await
                    .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
                self.session
                    .close(self.channel)
                    .await
                    .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
            }
            ChannelEvent::Resize { width, height } => {
                eprintln!("REFERENCE resize {width} {height}")
            }
            ChannelEvent::Signal(signal) => eprintln!("REFERENCE signal {signal:?}"),
            ChannelEvent::Close => {}
        }
        Ok(())
    }
}

// ChannelServer supplies known-peer authentication and the original per-channel
// event tasks. Exec acceptance is application policy; its default has no exec
// handler, so explicitly accept the same in-process echo command as Swift.
struct Application(ChannelServer<Echo>);

impl TailnetServer for Application {
    fn new_client(dev: Device, addr: SocketAddr) -> Self {
        Self(ChannelServer::new_client(dev, addr))
    }
}

impl Handler for Application {
    type Error = Failure;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Failure> {
        self.0.auth_none(user).await
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Failure> {
        self.0.channel_open_session(channel, reply, session).await
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Failure> {
        self.0.data(channel, data, session).await
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Failure> {
        self.0.channel_eof(channel, session).await
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Failure> {
        self.0.channel_close(channel, session).await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Failure> {
        if command == b"echo" {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Failure> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        width: u32,
        height: u32,
        modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Failure> {
        self.0
            .pty_request(channel, term, cols, rows, width, height, modes, session)
            .await
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        cols: u32,
        rows: u32,
        width: u32,
        height: u32,
        session: &mut Session,
    ) -> Result<(), Failure> {
        self.0
            .window_change_request(channel, cols, rows, width, height, session)
            .await
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: russh::Sig,
        session: &mut Session,
    ) -> Result<(), Failure> {
        self.0.signal(channel, signal, session).await
    }
}

async fn run() -> Result<(), Failure> {
    let directory = PathBuf::from(std::env::var("SWIFT_TAILSCALE_SSH_DIR")?);
    let mut config = tailscale::Config::default();
    config.control_server_url = std::env::var("SWIFT_TAILSCALE_SSH_CONTROL")?.parse()?;
    config.requested_hostname = Some("swift-ssh".into()); // Same fixture peer selector.
    config.ephemeral = true;
    let dev = Device::new(
        &config,
        Some(fs::read_to_string(std::env::var("SWIFT_TAILSCALE_SSH_AUTH")?)?),
    )
    .await?;
    let result = async {
        let key = russh::keys::PrivateKey::from_openssh(fs::read(directory.join("host-key"))?)?;
        let host_key = key.public_key().to_openssh()?;
        let ip = dev.ipv4_addr().await?;
        let configuration = russh::server::Config {
            keys: vec![key],
            ..Default::default()
        };
        let owner = dev.clone();
        let service = tokio::spawn(async move {
            owner
                .serve_ssh::<Application>(configuration, (ip, 8022).into())
                .await
        });
        // Fixture startup only; measured exchanges begin after path warmup.
        tokio::time::sleep(Duration::from_millis(100)).await;
        if service.is_finished() {
            service.await??;
            return Err("SSH listener exited".into());
        }
        let ready = serde_json::json!({"ip":ip.to_string(), "port":8022, "hostKey":host_key});
        fs::write(
            directory.join("swift-ready.tmp"),
            serde_json::to_vec(&ready)?,
        )?;
        fs::rename(
            directory.join("swift-ready.tmp"),
            directory.join("swift-ready.json"),
        )?;
        while !directory.join("openssh-done").try_exists()? {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        service.abort();
        if let Err(error) = service.await {
            if !error.is_cancelled() {
                return Err(error.into());
            }
        }
        Ok::<(), Failure>(())
    }
    .await;
    // Each SSH connection holds a `Device` clone (83331e5, #545); `InUse` means one remains.
    match dev.shutdown(Some(Duration::from_secs(20))).await {
        ShutdownStatus::Success => {}
        ShutdownStatus::InUse => return Err("SSH connection owners remain after client shutdown".into()),
        ShutdownStatus::TimedOut => return Err("node shutdown did not complete".into()),
    }
    result?;
    fs::write(directory.join("swift-done"), "joined")?;
    println!("SSH_REFERENCE complete");
    Ok(())
}

fn main() -> Result<(), Failure> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?
        .block_on(run())
}
