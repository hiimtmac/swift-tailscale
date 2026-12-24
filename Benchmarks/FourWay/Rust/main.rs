// Public tailscale::Device application. Library sources and lockfile are pinned by build.py.
use std::{
    error::Error,
    fs,
    path::Path,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use std::sync::{Arc, Mutex};

type Failure = Box<dyn Error + Send + Sync>;

async fn wait(dir: &str, name: &str) -> Result<(), Failure> {
    while !Path::new(dir).join(name).try_exists()? {
        // 100 ms: barriers are published 200 ms ahead, and idle samples count this poll.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if name == "start" || name == "payload" {
        let timestamp: u64 = fs::read_to_string(Path::new(dir).join(name))?.parse()?;
        let deadline = std::time::UNIX_EPOCH + Duration::from_nanos(timestamp);
        if let Ok(delay) = deadline.duration_since(std::time::SystemTime::now()) {
            tokio::time::sleep(delay).await;
        }
    }
    Ok(())
}

fn write(dir: &str, name: &str, value: serde_json::Value) -> Result<(), Failure> {
    let path = Path::new(dir).join(format!("{name}.json"));
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec(&value)?)?;
    fs::rename(tmp, path)?;
    Ok(())
}

async fn run() -> Result<(), Failure> {
    let filename = std::env::args()
        .nth(1)
        .ok_or("usage: four-way-rust CONFIG.json")?;
    let c: serde_json::Value = serde_json::from_slice(&fs::read(filename)?)?;
    let text = |name: &str| -> Result<&str, Failure> {
        c[name].as_str().ok_or_else(|| "missing string".into())
    };
    let number = |name: &str| -> Result<usize, Failure> {
        let n = c[name].as_u64().ok_or("missing positive integer")? as usize;
        if n == 0 {
            return Err("empty workload".into());
        }
        Ok(n)
    };
    let dir = text("Directory")?;
    let bytes = number("Bytes")?;
    let chunk = number("Chunk")?;
    let count = number("Connections")?;
    let warmup = c["Warmup"].as_u64().ok_or("missing warmup")? as usize;
    let start = Instant::now();
    let mut config = tailscale::Config::default();
    config.control_server_url = text("Control")?.parse()?;
    config.requested_hostname = Some("four-way-rust".into());
    config.ephemeral = true;
    let dev = tailscale::Device::new(&config, Some(fs::read_to_string(text("Auth")?)?)).await?;
    let result = async {
        let ip = dev.ipv4_addr().await?;
        let receiving = text("Role")? == "receive";
        let listener = if receiving {Some(dev.tcp_listen((ip, 8000).into()).await?)} else {None};
        write(dir, "ready", serde_json::json!({"ip":ip.to_string(),"pid":std::process::id(),"startup_ns":start.elapsed().as_nanos() as u64}))?;
        wait(dir, "start").await?;
        let start = Instant::now();
        let measurement = Arc::new(Mutex::new((None::<Instant>, None::<Instant>, 0usize)));
        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..count {
            let opening = Instant::now();
            let mut conn = if let Some(ref listener) = listener {listener.accept().await?} else {
                dev.tcp_connect(format!("{}:8000", text("Peer")?).parse()?).await?
            };
            write(dir, &format!("connection-{index}"),serde_json::json!({"elapsed_ns":opening.elapsed().as_nanos() as u64}))?;
            let measurement = measurement.clone();
            let directory = dir.to_owned();
            tasks.spawn(async move {
                let mut buf = vec![90u8; chunk];
                for (phase, phase_bytes) in [warmup, bytes].into_iter().enumerate() {
                    if phase == 1 {
                        let warmed = {let mut m = measurement.lock().unwrap(); m.2 += 1; m.2};
                        if warmed == count {write(&directory,"warm",serde_json::json!({"connections":warmed}))?;}
                        wait(&directory,"payload").await?;
                        measurement.lock().unwrap().0.get_or_insert_with(Instant::now);
                    }
                    let mut remaining = phase_bytes;
                while remaining > 0 {
                    let n = remaining.min(chunk);
                    if receiving {
                        conn.read_exact(&mut buf[..n]).await?;
                        // Branch-free, as in the Swift and Kit drivers, so LLVM vectorizes the check.
                        if buf[..n].iter().fold(0u8, |d, b| d | (b ^ 90)) != 0 {return Err::<(), Failure>("payload mismatch".into());}
                    } else {conn.write_all(&buf[..n]).await?;}
                    remaining -= n;
                }
                }
                if receiving {
                    if conn.read(&mut buf[..1]).await? != 0 {return Err("expected EOF".into());}
                } else {conn.shutdown().await?;}
                measurement.lock().unwrap().1 = Some(Instant::now());
                Ok::<(), Failure>(())
            });
        }
        while let Some(result) = tasks.join_next().await { result??; }
        let payload_ns = { let m = measurement.lock().unwrap(); m.1.unwrap().duration_since(m.0.unwrap()).as_nanos() as u64 };
        write(dir, "result", serde_json::json!({"bytes":bytes*count,"elapsed_ns":start.elapsed().as_nanos() as u64,"payload_elapsed_ns":payload_ns}))?;
        wait(dir, "stop").await?;
        Ok::<(), Failure>(())
    }.await;
    if !matches!(
        dev.shutdown(Some(Duration::from_secs(20))).await,
        tailscale::ShutdownStatus::Success
    ) {
        if result.is_ok() {
            return Err("node cleanup exceeded completion budget".into());
        }
        eprintln!("cleanup exceeded completion budget after application failure");
    }
    result
}

fn main() -> Result<(), Failure> {
    let workers: usize = std::env::var("FOUR_WAY_CPUS")?.parse()?;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?
        .block_on(run())
}
