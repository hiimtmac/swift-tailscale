// Public tailscale::Device + axum HTTP server for the application-path matrix.
// Library sources and lockfile are pinned by build.py; axum is the crate's own
// optional feature. Server role only: the reference has no HTTP client adapter.
use std::{
    error::Error,
    fs,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Body,
    extract::{Path as Segment, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use bytes::Bytes;

type Failure = Box<dyn Error + Send + Sync>;

async fn wait(dir: &str, name: &str) -> Result<(), Failure> {
    while !Path::new(dir).join(name).try_exists()? {
        tokio::time::sleep(Duration::from_millis(10)).await;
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

#[derive(Default)]
struct Progress {
    started: Option<Instant>,
    opened: usize,
    warmed: usize,
    first: Option<Instant>,
    last: Option<Instant>,
    bytes: usize,
    requests: usize,
}

struct Shared {
    dir: String,
    connections: usize,
    payload: usize,
    requests_workload: bool,
    chunk: Bytes,
    progress: Mutex<Progress>,
    failure: Mutex<Option<String>>,
}

impl Shared {
    fn fail(&self, error: Failure) {
        self.failure.lock().unwrap().get_or_insert(error.to_string());
    }

    fn open(&self) {
        let (index, elapsed) = {
            let mut p = self.progress.lock().unwrap();
            p.opened += 1;
            (p.opened - 1, p.started.map(|s| s.elapsed()).unwrap_or_default())
        };
        if index < self.connections {
            if let Err(e) = write(&self.dir, &format!("connection-{index}"), serde_json::json!({"elapsed_ns": elapsed.as_nanos() as u64})) {
                self.fail(e);
            }
        }
    }

    fn warm(&self) {
        let warmed = {
            let mut p = self.progress.lock().unwrap();
            p.warmed += 1;
            p.warmed
        };
        if warmed == self.connections {
            if let Err(e) = write(&self.dir, "warm", serde_json::json!({"connections": warmed})) {
                self.fail(e);
            }
        }
    }

    fn arrived(&self) {
        self.progress.lock().unwrap().first.get_or_insert_with(Instant::now);
    }

    fn finished(&self, n: usize) {
        let done = {
            let mut p = self.progress.lock().unwrap();
            p.bytes += n;
            p.requests += 1;
            p.last = Some(Instant::now());
            p.bytes >= self.payload
        };
        if done {
            let p = self.progress.lock().unwrap();
            let result = serde_json::json!({
                "bytes": p.bytes, "requests": p.requests,
                "elapsed_ns": p.started.map(|s| s.elapsed().as_nanos() as u64).unwrap_or(0),
                "payload_elapsed_ns": p.last.unwrap().duration_since(p.first.unwrap()).as_nanos() as u64,
            });
            drop(p);
            if let Err(e) = write(&self.dir, "result", result) {
                self.fail(e);
            }
        }
    }
}

/// Streams `count` bytes as clones of one shared chunk; runs `done` with the last chunk.
fn stream(shared: Arc<Shared>, count: usize, done: impl FnOnce(&Shared) + Send + 'static) -> Response {
    let chunk = shared.chunk.clone();
    let mut remaining = count;
    let mut done = Some(done);
    let body = futures_util::stream::iter(std::iter::from_fn(move || {
        if remaining == 0 {
            return None;
        }
        let n = remaining.min(chunk.len());
        remaining -= n;
        // hyper stops polling once Content-Length bytes are produced, so the
        // final chunk, not end-of-stream, marks completion.
        if remaining == 0 {
            if let Some(done) = done.take() {
                done(&shared);
            }
        }
        Some(Ok::<Bytes, std::convert::Infallible>(chunk.slice(..n)))
    }));
    ([(header::CONTENT_LENGTH, count.to_string())], Body::from_stream(body)).into_response()
}

fn parse(count: &str) -> Result<usize, StatusCode> {
    count.parse::<usize>().ok().filter(|n| *n > 0).ok_or(StatusCode::BAD_REQUEST)
}

async fn probe(State(s): State<Arc<Shared>>, Segment(count): Segment<String>) -> Result<Response, StatusCode> {
    Ok(stream(s, parse(&count)?, |_| {}))
}

async fn warmup(State(s): State<Arc<Shared>>, Segment(count): Segment<String>) -> Result<Response, StatusCode> {
    let count = parse(&count)?;
    s.open();
    Ok(stream(s, count, |s| s.warm()))
}

async fn payload(State(s): State<Arc<Shared>>, Segment(count): Segment<String>) -> Result<Response, StatusCode> {
    let count = parse(&count)?;
    s.arrived();
    Ok(stream(s, count, move |s| s.finished(count)))
}

async fn small(State(s): State<Arc<Shared>>, Segment(count): Segment<String>) -> Result<Response, StatusCode> {
    let count = parse(&count)?;
    if s.requests_workload {
        let claim = {
            let p = s.progress.lock().unwrap();
            p.warmed < s.connections
        };
        if claim {
            s.open();
            s.warm();
            return Ok(stream(s, count, |_| {}));
        }
    }
    s.arrived();
    Ok(stream(s, count, move |s| s.finished(count)))
}

async fn run() -> Result<(), Failure> {
    let filename = std::env::args().nth(1).ok_or("usage: four-way-rust-app CONFIG.json")?;
    let c: serde_json::Value = serde_json::from_slice(&fs::read(filename)?)?;
    let text = |name: &str| -> Result<String, Failure> { Ok(c[name].as_str().ok_or("missing string")?.to_owned()) };
    let number = |name: &str| -> Result<usize, Failure> { Ok(c[name].as_u64().ok_or("missing integer")? as usize) };
    let dir = text("Directory")?;
    if text("Role")? != "send" || c["TLS"].as_bool() == Some(true) {
        return Err("the Rust application reference is a plain-HTTP server only".into());
    }
    let workload = text("Workload")?;
    let requests_workload = workload == "http-requests";
    if workload != "http" && !requests_workload {
        return Err("unsupported workload".into());
    }
    let connections = number("Connections")?;
    let payload_bytes = number("Bytes")? * connections * if requests_workload { number("Requests")? } else { 1 };
    let start = Instant::now();
    let mut config = tailscale::Config::default();
    config.control_server_url = text("Control")?.parse()?;
    config.requested_hostname = Some(text("Hostname")?);
    config.ephemeral = true;
    let dev = tailscale::Device::new(&config, Some(fs::read_to_string(text("Auth")?)?)).await?;
    let result = async {
        let ip = dev.ipv4_addr().await?;
        let ipv6 = dev.ipv6_addr().await?;
        let shared = Arc::new(Shared {
            dir: dir.clone(), connections, payload: payload_bytes, requests_workload,
            chunk: Bytes::from(vec![90u8; number("Chunk")?]),
            progress: Mutex::new(Progress::default()), failure: Mutex::new(None),
        });
        let router = Router::new()
            .route("/probe/{count}", get(probe))
            .route("/warmup/{count}", get(warmup))
            .route("/payload/{count}", get(payload))
            .route("/small/{count}", get(small))
            .with_state(shared.clone());
        let mut servers = tokio::task::JoinSet::new();
        for address in [std::net::IpAddr::from(ip), std::net::IpAddr::from(ipv6)] {
            let listener: tailscale::axum::Listener = dev.tcp_listen((address, 8080).into()).await?.into();
            let router = router.clone();
            servers.spawn(async move { axum::serve(listener, router).await });
        }
        write(&dir, "ready", serde_json::json!({"ip": ip.to_string(), "ipv6": ipv6.to_string(),
            "pid": std::process::id(), "startup_ns": start.elapsed().as_nanos() as u64}))?;
        wait(&dir, "start").await?;
        shared.progress.lock().unwrap().started = Some(Instant::now());
        wait(&dir, "stop").await?;
        servers.abort_all();
        if let Some(failure) = shared.failure.lock().unwrap().take() {
            return Err(failure.into());
        }
        if shared.progress.lock().unwrap().bytes != payload_bytes {
            return Err("stop before payload completion".into());
        }
        Ok::<(), Failure>(())
    }
    .await;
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
    tokio::runtime::Builder::new_multi_thread().worker_threads(workers).enable_all().build()?.block_on(run())
}
