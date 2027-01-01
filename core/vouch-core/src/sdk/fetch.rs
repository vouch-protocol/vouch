//! Get DID documents, did:webvh logs and status lists from the web safely.
//!
//! The rules are [`crate::fetch_rules`]: https only, public addresses only, one
//! look-up whose addresses are all checked, no proxy, no redirect, one
//! deadline and a size limit. This module makes the connection.
//!
//! **https does not work by itself in Rust.** Rust's standard library has no
//! TLS, and this crate does not add a library for it. You give [`Network::tls`]
//! a function that runs TLS over an open connection and checks the certificate
//! for the host name, with the TLS library your program already uses. Without
//! it, every safe fetch and every https sidecar address is refused. A sidecar on
//! this machine over plain http works as it is.
//!
//! ```no_run
//! use vouch_core::sdk::fetch::{safe_fetch_json, Network};
//!
//! # fn main() -> Result<(), vouch_core::sdk::BoxError> {
//! let network = Network::new().tls(|_tcp, _host| Err("your TLS client goes here".into()));
//! let list = safe_fetch_json("https://example.com/status/1", &network)?;
//! # Ok(())
//! # }
//! ```

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{json, Value};

use super::BoxError;
use crate::identity;

/// A connection: what a TLS function gives back.
pub trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

type Resolve = Arc<dyn Fn(&str, u16) -> std::io::Result<Vec<IpAddr>> + Send + Sync>;
type Connect = Arc<dyn Fn(IpAddr, u16, Duration) -> std::io::Result<TcpStream> + Send + Sync>;
type Tls = Arc<dyn Fn(TcpStream, &str) -> Result<Box<dyn Stream>, BoxError> + Send + Sync>;

/// How names are looked up and connections are made.
#[derive(Clone, Default)]
pub struct Network {
    resolve: Option<Resolve>,
    connect: Option<Connect>,
    tls: Option<Tls>,
}

impl Network {
    /// The system's name look-up and TCP, and no TLS.
    pub fn new() -> Self {
        Self::default()
    }

    /// Look names up with your function.
    pub fn resolve(
        mut self,
        run: impl Fn(&str, u16) -> std::io::Result<Vec<IpAddr>> + Send + Sync + 'static,
    ) -> Self {
        self.resolve = Some(Arc::new(run));
        self
    }

    /// Open connections with your function. It is given an address that has
    /// passed the checks.
    pub fn connect(
        mut self,
        run: impl Fn(IpAddr, u16, Duration) -> std::io::Result<TcpStream> + Send + Sync + 'static,
    ) -> Self {
        self.connect = Some(Arc::new(run));
        self
    }

    /// Wrap a connection in TLS, checking the certificate for the host name.
    pub fn tls(
        mut self,
        run: impl Fn(TcpStream, &str) -> Result<Box<dyn Stream>, BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.tls = Some(Arc::new(run));
        self
    }

    /// The addresses `host` stands for, by the deadline.
    pub(crate) fn addresses(
        &self,
        host: &str,
        port: u16,
        deadline: Instant,
    ) -> Result<Vec<IpAddr>, String> {
        let (send, receive) = mpsc::channel();
        let resolve = self.resolve.clone();
        let name = host.to_string();
        // The look-up has no time limit of its own, so it runs on a thread.
        std::thread::spawn(move || {
            let found = match resolve {
                Some(run) => run(&name, port),
                None => (name.as_str(), port)
                    .to_socket_addrs()
                    .map(|all| all.map(|at| at.ip()).collect()),
            };
            let _ = send.send(found);
        });
        match receive.recv_timeout(left(deadline)?) {
            Ok(Ok(found)) => Ok(found),
            Ok(Err(e)) => Err(format!("the host could not be resolved: {e}")),
            Err(_) => Err("it did not answer in time".into()),
        }
    }

    /// Connect to the first of `addresses` that answers, then TLS when asked.
    pub(crate) fn open(
        &self,
        addresses: &[IpAddr],
        port: u16,
        host: &str,
        tls: bool,
        deadline: Instant,
    ) -> Result<Box<dyn Stream>, String> {
        if tls && self.tls.is_none() {
            return Err("https needs a TLS function: give one with Network::tls".into());
        }
        let mut last = "no address was found".to_string();
        for ip in addresses {
            let time = left(deadline)?;
            let made = match &self.connect {
                Some(run) => run(*ip, port, time),
                None => TcpStream::connect_timeout(&SocketAddr::new(*ip, port), time),
            };
            let tcp = match made {
                Ok(tcp) => tcp,
                Err(e) => {
                    last = e.to_string();
                    continue;
                }
            };
            let time = left(deadline)?;
            tcp.set_read_timeout(Some(time))
                .and_then(|()| tcp.set_write_timeout(Some(time)))
                .map_err(|e| e.to_string())?;
            if !tls {
                return Ok(Box::new(tcp));
            }
            let Some(wrap) = &self.tls else {
                return Err("https needs a TLS function: give one with Network::tls".into());
            };
            // The handle kept here shuts the connection when the time is up,
            // whatever the TLS function does.
            let watch = tcp.try_clone().map_err(|e| e.to_string())?;
            let (done, stop) = mpsc::channel::<()>();
            std::thread::spawn(move || {
                if stop.recv_timeout(time) == Err(mpsc::RecvTimeoutError::Timeout) {
                    let _ = watch.shutdown(std::net::Shutdown::Both);
                }
            });
            let inner = wrap(tcp, host).map_err(|e| e.to_string())?;
            return Ok(Box::new(Watched { inner, _done: done }));
        }
        Err(last)
    }
}

/// Ends the watcher thread when the connection is dropped.
struct Watched {
    inner: Box<dyn Stream>,
    _done: mpsc::Sender<()>,
}

impl Read for Watched {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for Watched {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn left(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| "it did not answer in time".to_string())
}

/// What an answer was, or why there is none. `status` is set when the server
/// answered with one that is refused.
pub(crate) enum Answer {
    Got(String),
    Refused {
        why: String,
        status: Option<u16>,
        unusable: bool,
    },
}

/// The server answered, and what it sent is no document or log. A guard
/// refuses it whatever keys are pinned, as it does for an empty answer.
#[derive(Debug)]
pub(crate) struct UnusableAnswer(String);

impl std::fmt::Display for UnusableAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnusableAnswer {}

/// One rule of the core, as its answer.
pub(crate) fn rule(request: Value) -> Result<Value, String> {
    identity::rules_json(&request).map_err(|e| e.to_string())
}

/// Send `request` and read the answer, which the core reads as it comes.
pub(crate) fn exchange(
    mut stream: Box<dyn Stream>,
    request: &[u8],
    kind: &str,
    deadline: Instant,
) -> Result<Answer, String> {
    let slow = |e: std::io::Error| match left(deadline) {
        Err(slow) => slow,
        Ok(_) => e.to_string(),
    };
    stream.write_all(request).map_err(slow)?;
    stream.flush().map_err(slow)?;
    let mut bytes = Vec::new();
    let mut buffer = vec![0u8; 65_536];
    let mut needed = 0usize;
    loop {
        left(deadline)?;
        let read = stream.read(&mut buffer).map_err(slow)?;
        if read == 0 {
            // The watcher shuts the connection at the deadline, which a TLS
            // function may report as a clean end.
            left(deadline)?;
        }
        bytes.extend_from_slice(&buffer[..read]);
        if read != 0 && bytes.len() < needed {
            continue;
        }
        let text = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let answer = rule(json!({
            "fn": "httpAnswer", "kind": kind, "bytesB64": text, "ended": read == 0,
        }))?;
        if let Some(why) = answer["refusal"].as_str() {
            return Ok(Answer::Refused {
                why: why.into(),
                status: answer["status"].as_u64().map(|s| s as u16),
                unusable: answer["unusable"] == true,
            });
        }
        if let Some(text) = answer["text"].as_str() {
            return Ok(Answer::Got(text.into()));
        }
        if read == 0 {
            return Err("the answer ended early".into());
        }
        // Never more than the core reads: it refuses past its own limit.
        let more = answer["more"].as_u64().unwrap_or(0) as usize;
        needed = bytes.len() + more.min(8 << 20);
    }
}

fn fetch(request: Value, kind: &str, network: &Network) -> Result<String, BoxError> {
    let at = rule(request)?;
    if let Some(why) = at["refusal"].as_str() {
        return Err(why.into());
    }
    let (Some(host), Some(port)) = (at["host"].as_str(), at["port"].as_u64()) else {
        return Err("the core gave no address".into());
    };
    let port = port as u16;
    if network.tls.is_none() {
        return Err("https needs a TLS function: give one with Network::tls".into());
    }
    let deadline = Instant::now() + Duration::from_secs(at["seconds"].as_u64().unwrap_or(10));
    let found = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => network.addresses(host, port, deadline)?,
    };
    let ips: Vec<String> = found.iter().map(IpAddr::to_string).collect();
    let allowed = rule(json!({"fn": "addresses", "ips": ips}))?;
    if let Some(why) = allowed["refusal"].as_str() {
        return Err(why.into());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(at["request"].as_str().unwrap_or_default())?;
    let stream = network.open(&found, port, host, true, deadline)?;
    match exchange(stream, &bytes, kind, deadline)? {
        Answer::Got(text) => Ok(text),
        Answer::Refused {
            why,
            unusable: true,
            ..
        } => Err(Box::new(UnusableAnswer(why))),
        Answer::Refused { why, .. } => Err(why.into()),
    }
}

/// The DID document of a `did:web` DID, as JSON text. `hosts`, when not empty,
/// are the only hosts it may be fetched from.
pub fn safe_fetch_did_document(
    did: &str,
    hosts: &[&str],
    network: &Network,
) -> Result<String, BoxError> {
    let request = json!({"fn": "fetchUrl", "kind": "document", "did": did, "hosts": hosts});
    fetch(request, "document", network)
}

/// The log of a `did:webvh` DID, as text. Verify it before you use it.
pub fn safe_fetch_did_log(
    did: &str,
    hosts: &[&str],
    network: &Network,
) -> Result<String, BoxError> {
    let request = json!({"fn": "fetchUrl", "kind": "log", "did": did, "hosts": hosts});
    fetch(request, "log", network)
}

/// A JSON object at an https address, such as a status list, as text. At most
/// 5 MiB.
///
/// ```
/// use vouch_core::sdk::{safe_fetch_json, Network};
///
/// // Only public addresses are fetched. This one is this machine.
/// assert!(safe_fetch_json("https://127.0.0.1/status.json", &Network::new()).is_err());
/// ```
pub fn safe_fetch_json(url: &str, network: &Network) -> Result<String, BoxError> {
    let request = json!({"fn": "fetchUrl", "kind": "statusList", "url": url});
    fetch(request, "statusList", network)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A server on this machine that sends `answer` and then waits, holding
    /// the connection open.
    fn stalling(answer: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut socket, _)) = listener.accept() {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer);
                let _ = socket.write_all(answer);
                std::thread::sleep(Duration::from_secs(5));
            }
        });
        port
    }

    /// A TLS function that passes the connection through and waits on reads
    /// with no time limit, as a lenient TLS library may.
    fn lenient(port: u16) -> Network {
        Network::new()
            .connect(move |_, _, _| TcpStream::connect(("127.0.0.1", port)))
            .tls(|tcp, _| {
                tcp.set_read_timeout(None)?;
                Ok(Box::new(tcp))
            })
    }

    #[test]
    fn a_connection_shut_at_the_deadline_is_a_timeout_and_not_an_answer() {
        let port = stalling(b"HTTP/1.1 200 OK\r\n\r\n{}");
        let network = lenient(port);
        let deadline = Instant::now() + Duration::from_millis(400);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let stream = network
            .open(&[ip], port, "e.example", true, deadline)
            .unwrap();
        let got = exchange(stream, b"GET / HTTP/1.1\r\n\r\n", "document", deadline);
        assert_eq!(got.err().as_deref(), Some("it did not answer in time"));
    }

    #[test]
    fn https_with_no_tls_function_is_refused_before_connecting() {
        let tried = Arc::new(AtomicBool::new(false));
        let seen = tried.clone();
        let network = Network::new().connect(move |_, _, _| {
            seen.store(true, Ordering::SeqCst);
            Err(std::io::Error::other("no connection in this test"))
        });
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let why = network
            .open(&[ip], 443, "e.example", true, deadline)
            .err()
            .unwrap();
        assert!(why.contains("https needs a TLS function"), "{why}");
        assert!(!tried.load(Ordering::SeqCst));
        let why = safe_fetch_json("https://e.example/status/1", &network).unwrap_err();
        assert!(
            why.to_string().contains("https needs a TLS function"),
            "{why}"
        );
        assert!(!tried.load(Ordering::SeqCst));
    }
}
