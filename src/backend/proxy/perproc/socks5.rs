//! Minimal SOCKS5 client (RFC 1928, plus the RFC 1929 username/password method).
//!
//! TCP `CONNECT` only, which is all the per-process proxy needs on either
//! platform. We speak the protocol directly instead of pulling in a client
//! crate for two reasons:
//!
//! * the only peer is zju-connect's own SOCKS5 listener, whose behaviour we
//!   need to second-guess (it answers *errors* only, so a failed CONNECT is
//!   our only insight into the tunnel);
//! * the relay is the one place where a clear error message reaches the user.
//!   The previous ProxyBridge integration happily reported "connected" while
//!   the application timed out — every failure here produces a log line that
//!   names the destination and the SOCKS5 reply code.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::relay::Target;

const VERSION: u8 = 0x05;
const AUTH_VERSION: u8 = 0x01;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// How long the greeting + CONNECT exchange may take before we give up. The
/// SOCKS listener is on loopback and the tunnel is already up, so anything
/// slower than this means something is wedged.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// SOCKS5 proxy endpoint. `username` empty means "no authentication".
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Proxy {
    pub addr: Option<SocketAddr>,
    pub username: String,
    pub password: String,
}

// Hand-written: the derived `Debug` printed the password, and this value travels
// into logs (`format!(\"{proxy:?}\")` is an easy accident in a diagnostics patch).
impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("addr", &self.addr)
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .finish()
    }
}

impl Proxy {
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr: Some(addr),
            username: String::new(),
            password: String::new(),
        }
    }

    pub fn with_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.username = username.into();
        self.password = password.into();
        self
    }

    fn needs_auth(&self) -> bool {
        !self.username.is_empty()
    }
}

/// Why a CONNECT did not produce a usable stream.
///
/// `Rejected` carries the SOCKS5 reply code because it is the difference
/// between "the tunnel lost the route" and "we sent garbage": the VPN client
/// answers `0x01`/`0x03`/`0x04` when its dial fails and `0x02` when its ACL
/// refuses the destination.
#[derive(Debug)]
pub enum SocksError {
    Io(io::Error),
    /// The proxy answered with a message we do not understand.
    Protocol(String),
    /// The proxy refused the CONNECT request (`REP` != 0).
    Rejected {
        code: u8,
        destination: String,
    },
    /// No proxy configured.
    NotConfigured,
}

impl fmt::Display for SocksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SocksError::Io(err) => write!(f, "{err}"),
            SocksError::Protocol(msg) => write!(f, "SOCKS5 protocol error: {msg}"),
            SocksError::Rejected { code, destination } => write!(
                f,
                "SOCKS5 refused CONNECT to {destination}: {} (reply {code:#04x})",
                reply_reason(*code)
            ),
            SocksError::NotConfigured => write!(f, "no SOCKS5 proxy configured"),
        }
    }
}

impl std::error::Error for SocksError {}

impl From<io::Error> for SocksError {
    fn from(err: io::Error) -> Self {
        SocksError::Io(err)
    }
}

/// Human-readable meaning of a SOCKS5 `REP` field (RFC 1928 §6).
pub fn reply_reason(code: u8) -> &'static str {
    match code {
        0x00 => "succeeded",
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown reply code",
    }
}

/// Open a TCP stream to `target` through the SOCKS5 proxy.
///
/// The caller keeps ownership of the returned stream; the relay splices it
/// against the application's socket.
pub async fn connect(proxy: &Proxy, target: &Target) -> Result<TcpStream, SocksError> {
    connect_with_timeout(proxy, target, DEFAULT_HANDSHAKE_TIMEOUT).await
}

pub async fn connect_with_timeout(
    proxy: &Proxy,
    target: &Target,
    timeout: Duration,
) -> Result<TcpStream, SocksError> {
    let addr = proxy.addr.ok_or(SocksError::NotConfigured)?;
    match tokio::time::timeout(timeout, handshake(proxy, addr, target)).await {
        Ok(result) => result,
        Err(_) => Err(SocksError::Protocol(format!(
            "handshake with {addr} timed out after {timeout:?}"
        ))),
    }
}

async fn handshake(
    proxy: &Proxy,
    addr: SocketAddr,
    target: &Target,
) -> Result<TcpStream, SocksError> {
    let mut stream = TcpStream::connect(addr).await.map_err(|err| {
        SocksError::Io(io::Error::new(
            err.kind(),
            format!("connect to {addr}: {err}"),
        ))
    })?;
    stream.set_nodelay(true).ok();

    // Greeting: offer both methods so an authenticated listener still works.
    let methods: &[u8] = if proxy.needs_auth() {
        &[METHOD_NO_AUTH, METHOD_USER_PASS]
    } else {
        &[METHOD_NO_AUTH]
    };
    let mut greeting = Vec::with_capacity(2 + methods.len());
    greeting.push(VERSION);
    greeting.push(methods.len() as u8);
    greeting.extend_from_slice(methods);
    stream.write_all(&greeting).await?;

    let mut selected = [0u8; 2];
    stream.read_exact(&mut selected).await?;
    if selected[0] != VERSION {
        return Err(SocksError::Protocol(format!(
            "proxy answered version {:#04x} instead of 0x05",
            selected[0]
        )));
    }
    match selected[1] {
        METHOD_NO_AUTH => {}
        METHOD_USER_PASS if proxy.needs_auth() => authenticate(&mut stream, proxy).await?,
        METHOD_USER_PASS => {
            return Err(SocksError::Protocol(
                "proxy requires authentication but no username is configured".into(),
            ))
        }
        other => {
            return Err(SocksError::Protocol(format!(
                "proxy requires an unsupported authentication method ({other:#04x})"
            )))
        }
    }

    let mut request = Vec::with_capacity(262);
    request.push(VERSION);
    request.push(CMD_CONNECT);
    request.push(0x00);
    match target.host.as_deref().filter(|host| !host.is_empty()) {
        Some(host) => {
            // ATYP 3 lets the proxy resolve the name, which keeps split-horizon
            // VPN DNS working even though we only ever see the IP.
            let bytes = host.as_bytes();
            if bytes.len() > 255 {
                return Err(SocksError::Protocol(format!(
                    "destination name too long: {host}"
                )));
            }
            request.push(ATYP_DOMAIN);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
        }
        None => match target.ip {
            IpAddr::V4(ip) => {
                request.push(ATYP_IPV4);
                request.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                request.push(ATYP_IPV6);
                request.extend_from_slice(&ip.octets());
            }
        },
    }
    request.extend_from_slice(&target.port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(SocksError::Protocol(format!(
            "CONNECT reply has version {:#04x}",
            head[0]
        )));
    }
    if head[1] != 0 {
        return Err(SocksError::Rejected {
            code: head[1],
            destination: target.describe(),
        });
    }
    // Consume the bound address so the stream is positioned at payload.
    match head[3] {
        ATYP_IPV4 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        ATYP_IPV6 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        other => {
            return Err(SocksError::Protocol(format!(
                "CONNECT reply has unknown address type {other:#04x}"
            )))
        }
    }
    Ok(stream)
}

async fn authenticate(stream: &mut TcpStream, proxy: &Proxy) -> Result<(), SocksError> {
    let user = proxy.username.as_bytes();
    let pass = proxy.password.as_bytes();
    if user.len() > 255 || pass.len() > 255 {
        return Err(SocksError::Protocol(
            "username/password longer than 255 bytes".into(),
        ));
    }
    let mut request = Vec::with_capacity(3 + user.len() + pass.len());
    request.push(AUTH_VERSION);
    request.push(user.len() as u8);
    request.extend_from_slice(user);
    request.push(pass.len() as u8);
    request.extend_from_slice(pass);
    stream.write_all(&request).await?;

    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply[0] != AUTH_VERSION {
        return Err(SocksError::Protocol(format!(
            "unexpected SOCKS version {} in the authentication reply",
            reply[0]
        )));
    }
    if reply[1] != 0 {
        return Err(SocksError::Protocol(
            "proxy rejected the username/password".into(),
        ));
    }
    Ok(())
}

/// Parse `host:port` / `[v6]:port` the way the rest of the app stores it.
///
/// Only a literal address is accepted: the settings store a socket address, and
/// resolving a name here would make the value context-dependent.
pub fn parse_bind_addr(text: &str) -> Option<SocketAddr> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    text.parse::<SocketAddr>().ok()
}

/// Best-effort conversion for the loopback listeners we create ourselves.
pub fn socket_addr(ip: IpAddr, port: u16) -> SocketAddr {
    SocketAddr::new(ip, port)
}

pub fn loopback_v4(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

pub fn loopback_v6(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn target(ip: &str, port: u16) -> Target {
        Target {
            host: None,
            ip: ip.parse().unwrap(),
            port,
        }
    }

    /// A scripted SOCKS5 server: performs the handshake, records what the
    /// client asked for, then echoes a marker back.
    async fn spawn_server(
        reply_code: u8,
        require_auth: bool,
    ) -> (
        SocketAddr,
        tokio::task::JoinHandle<(u8, Option<IpAddr>, u16)>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 2];
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], VERSION);
            let mut methods = vec![0u8; head[1] as usize];
            socket.read_exact(&mut methods).await.unwrap();
            if require_auth {
                socket
                    .write_all(&[VERSION, METHOD_USER_PASS])
                    .await
                    .unwrap();
                let mut auth_head = [0u8; 2];
                socket.read_exact(&mut auth_head).await.unwrap();
                let mut user = vec![0u8; auth_head[1] as usize];
                socket.read_exact(&mut user).await.unwrap();
                let mut pass_len = [0u8; 1];
                socket.read_exact(&mut pass_len).await.unwrap();
                let mut pass = vec![0u8; pass_len[0] as usize];
                socket.read_exact(&mut pass).await.unwrap();
                assert_eq!(String::from_utf8(user).unwrap(), "alice");
                assert_eq!(String::from_utf8(pass).unwrap(), "secret");
                socket.write_all(&[AUTH_VERSION, 0x00]).await.unwrap();
            } else {
                socket.write_all(&[VERSION, METHOD_NO_AUTH]).await.unwrap();
            }

            let mut verb = [0u8; 4];
            socket.read_exact(&mut verb).await.unwrap();
            assert_eq!(verb[1], CMD_CONNECT);
            let (host, port) = match verb[3] {
                ATYP_IPV4 => {
                    let mut raw = [0u8; 6];
                    socket.read_exact(&mut raw).await.unwrap();
                    let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
                    (Some(IpAddr::V4(ip)), u16::from_be_bytes([raw[4], raw[5]]))
                }
                ATYP_DOMAIN => {
                    let mut len = [0u8; 1];
                    socket.read_exact(&mut len).await.unwrap();
                    let mut name = vec![0u8; len[0] as usize];
                    socket.read_exact(&mut name).await.unwrap();
                    let mut port = [0u8; 2];
                    socket.read_exact(&mut port).await.unwrap();
                    // The domain itself is checked here; the caller only cares that
                    // the request was a name rather than a resolved address.
                    assert_eq!(
                        String::from_utf8(name).unwrap(),
                        "rdp.example.com",
                        "the request must carry the hostname, not a resolved address"
                    );
                    (None, u16::from_be_bytes(port))
                }
                other => panic!("unexpected ATYP {other}"),
            };
            let mut reply = vec![VERSION, reply_code, 0x00, ATYP_IPV4];
            reply.extend_from_slice(&[127, 0, 0, 1]);
            reply.extend_from_slice(&0u16.to_be_bytes());
            socket.write_all(&reply).await.unwrap();
            if reply_code == 0 {
                socket.write_all(b"OK").await.unwrap();
            }
            (reply_code, host, port)
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn connect_ipv4_destination() {
        let (addr, server) = spawn_server(0, false).await;
        let mut stream = connect_with_timeout(
            &Proxy::new(addr),
            &target("10.1.2.3", 3389),
            Duration::from_secs(5),
        )
        .await
        .expect("handshake should succeed");
        let mut marker = [0u8; 2];
        stream.read_exact(&mut marker).await.unwrap();
        assert_eq!(&marker, b"OK");

        let (code, host, port) = server.await.unwrap();
        assert_eq!(code, 0);
        assert_eq!(host, Some("10.1.2.3".parse().unwrap()));
        assert_eq!(port, 3389);
    }

    #[tokio::test]
    async fn domain_destination_is_forwarded_to_the_proxy() {
        let (addr, server) = spawn_server(0, false).await;
        let mut target = target("10.1.2.3", 3389);
        target.host = Some("rdp.example.com".into());
        let _stream = connect_with_timeout(&Proxy::new(addr), &target, Duration::from_secs(5))
            .await
            .unwrap();
        let (_, host, _) = server.await.unwrap();
        assert!(host.is_none(), "domain ATYP was expected, not an IP");
    }

    #[tokio::test]
    async fn credentials_use_the_username_password_method() {
        let (addr, server) = spawn_server(0, true).await;
        let proxy = Proxy::new(addr).with_credentials("alice", "secret");
        let _stream =
            connect_with_timeout(&proxy, &target("10.1.2.3", 3389), Duration::from_secs(5))
                .await
                .unwrap();
        let (code, _, _) = server.await.unwrap();
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn rejection_reports_the_reply_code() {
        let (addr, _server) = spawn_server(0x04, false).await;
        let err = connect_with_timeout(
            &Proxy::new(addr),
            &target("10.1.2.3", 3389),
            Duration::from_secs(5),
        )
        .await
        .expect_err("a refused CONNECT must not produce a stream");
        let text = err.to_string();
        assert!(
            text.contains("host unreachable"),
            "unexpected message: {text}"
        );
        assert!(
            text.contains("10.1.2.3:3389"),
            "destination missing: {text}"
        );
    }

    #[tokio::test]
    async fn missing_proxy_is_reported() {
        let err = connect(&Proxy::default(), &target("10.1.2.3", 3389))
            .await
            .expect_err("no proxy configured");
        assert!(matches!(err, SocksError::NotConfigured));
    }

    #[test]
    fn reply_codes_have_readable_meanings() {
        assert_eq!(reply_reason(0x02), "connection not allowed by ruleset");
        assert_eq!(reply_reason(0xff), "unknown reply code");
    }

    #[test]
    fn parse_bind_addr_accepts_the_stored_form() {
        assert_eq!(parse_bind_addr("127.0.0.1:1080"), Some(loopback_v4(1080)));
        assert!(parse_bind_addr("  ").is_none());
    }

    #[test]
    fn debug_output_never_contains_the_password() {
        let proxy = Proxy::new(loopback_v4(1080)).with_credentials("user", "hunter2");
        let rendered = format!("{proxy:?}");
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(rendered.contains("redacted"), "{rendered}");
        assert!(rendered.contains("user"));
    }
}
