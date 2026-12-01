//! Minimal SOCKS5 client (RFC 1928, plus the RFC 1929 username/password method).
//!
//! Two commands: TCP `CONNECT`, and `UDP ASSOCIATE` — which opens a control
//! connection plus a UDP relay endpoint that datagrams are framed for. We speak the
//! protocol directly instead of pulling in a client crate for two reasons:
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
const CMD_ASSOCIATE: u8 = 0x03;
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
                "SOCKS5 refused request for {destination}: {} (reply {code:#04x})",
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
    let mut stream = open_control_stream(proxy, addr).await?;
    let request = request_for(CMD_CONNECT, target)?;
    stream.write_all(&request).await?;
    let (code, relay) = read_reply_head(&mut stream).await?;
    if code != 0 {
        return Err(SocksError::Rejected {
            code,
            destination: target.describe(),
        });
    }
    // The reply carries the address the proxy bound. For CONNECT it is irrelevant,
    // for ASSOCIATE it is the relay endpoint — the shared reader returns it and
    // each caller decides what to do with it.
    let _ = relay;
    Ok(stream)
}

/// Connect to the proxy and complete the version/authentication exchange.
///
/// Shared by `CONNECT` and `UDP ASSOCIATE`: both start with the same greeting, and
/// a second hand-written copy of it would drift.
/// Resolve a wildcard bind address (`0.0.0.0` / `[::]`) to loopback before
/// calling `TcpStream::connect`: Winsock rejects `connect(INADDR_ANY)` with
/// `WSAEADDRNOTAVAIL`.
fn dial_addr(addr: SocketAddr) -> SocketAddr {
    let ip = super::relay::canonical_ip(addr.ip());
    let resolved = if ip.is_unspecified() {
        match ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        }
    } else {
        ip
    };
    SocketAddr::new(resolved, addr.port())
}

async fn open_control_stream(proxy: &Proxy, addr: SocketAddr) -> Result<TcpStream, SocksError> {
    let target = dial_addr(addr);
    let mut stream = TcpStream::connect(target).await.map_err(|err| {
        SocksError::Io(io::Error::new(
            err.kind(),
            format!("connect to {target}: {err}"),
        ))
    })?;
    stream.set_nodelay(true).ok();
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10));
    let sock = socket2::SockRef::from(&stream);
    let _ = sock.set_keepalive(true);
    let _ = sock.set_tcp_keepalive(&ka);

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
    Ok(stream)
}

/// Build a `VER, CMD, RSV, ATYP, ADDR, PORT` request.
fn request_for(command: u8, target: &Target) -> Result<Vec<u8>, SocksError> {
    let mut request = Vec::with_capacity(262);
    request.push(VERSION);
    request.push(command);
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
        None => match super::relay::canonical_ip(target.ip) {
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
    Ok(request)
}

/// Read `VER, REP, RSV, ATYP, BND.ADDR, BND.PORT` from a reply.
///
/// Returns the reply code together with the bound address, which is the UDP relay
/// endpoint for `UDP ASSOCIATE` and meaningless for `CONNECT`. A domain-typed
/// bound address yields `None`: both of our request forms send an address, so the
/// proxy answers with one, and resolving a name here would need DNS we do not have.
async fn read_reply_head(stream: &mut TcpStream) -> Result<(u8, Option<SocketAddr>), SocksError> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(SocksError::Protocol(format!(
            "reply has version {:#04x}",
            head[0]
        )));
    }
    let code = head[1];
    if code != 0 {
        return Ok((code, None));
    }
    match head[3] {
        ATYP_IPV4 => {
            let mut body = [0u8; 6];
            stream.read_exact(&mut body).await?;
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            Ok((
                code,
                Some(SocketAddr::new(
                    IpAddr::V4(ip),
                    u16::from_be_bytes([body[4], body[5]]),
                )),
            ))
        }
        ATYP_IPV6 => {
            let mut body = [0u8; 18];
            stream.read_exact(&mut body).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[..16]);
            Ok((
                code,
                Some(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(octets)),
                    u16::from_be_bytes([body[16], body[17]]),
                )),
            ))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
            Ok((code, None))
        }
        other => Err(SocksError::Protocol(format!(
            "reply has unknown address type {other:#04x}"
        ))),
    }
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

/// A live SOCKS5 `UDP ASSOCIATE` session.
///
/// RFC 1928 does not associate UDP with the TCP connection carrying the reply —
/// the association exists for exactly as long as that TCP connection is open. So
/// the control stream is owned here and dropped together with the association;
/// losing it silently means every later datagram is dropped by the proxy.
///
/// One association carries every UDP flow of one process: the destination travels
/// in each datagram's header, so nothing is bound per target. `relay` is where the
/// datagrams have to be sent (the `BND.ADDR:BND.PORT` of the reply).
#[derive(Debug)]
pub struct UdpAssociation {
    control: TcpStream,
    relay: SocketAddr,
}

impl UdpAssociation {
    /// Ask the proxy for a UDP relay endpoint.
    ///
    /// The request carries `0.0.0.0:0` as the client address, which tells the
    /// proxy "do not filter on my source address/port" (RFC 1928 §6: the client
    /// may not know them yet). zju-connect's SOCKS5 layer runs
    /// `things-go/go-socks5`, whose `handleAssociate` treats an unspecified
    /// address as "accept datagrams from anywhere", so this is the form that
    /// works with it.
    pub async fn open(proxy: &Proxy) -> Result<Self, SocksError> {
        Self::open_with_timeout(proxy, DEFAULT_HANDSHAKE_TIMEOUT).await
    }

    pub async fn open_with_timeout(proxy: &Proxy, timeout: Duration) -> Result<Self, SocksError> {
        let addr = proxy.addr.ok_or(SocksError::NotConfigured)?;
        match tokio::time::timeout(timeout, associate(proxy, addr)).await {
            Ok(result) => result,
            Err(_) => Err(SocksError::Protocol(format!(
                "UDP ASSOCIATE with {addr} timed out after {timeout:?}"
            ))),
        }
    }

    /// Address the proxy told us to send datagrams to.
    pub fn relay(&self) -> SocketAddr {
        self.relay
    }

    /// Whether the TCP control connection is still alive.
    ///
    /// A closed association makes every datagram silently disappear on the proxy
    /// side, so the UDP relay polls this to decide when to re-associate instead
    /// of forwarding into a dead session.
    #[cfg(test)]
    pub fn is_alive(&mut self) -> bool {
        // `try_read` on a stream with nothing pending reports `WouldBlock` while
        // the peer is alive and `Ok(0)`/an error once it closed.
        let mut probe = [0u8; 1];
        matches!(
            self.control.try_read(&mut probe),
            Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
        )
    }

    /// Wait asynchronously until the TCP control stream closes or errors.
    pub async fn closed(&mut self) {
        let mut probe = [0u8; 64];
        loop {
            match self.control.read(&mut probe).await {
                Ok(0) => return,
                Ok(_) => continue,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        }
    }
}

async fn associate(proxy: &Proxy, addr: SocketAddr) -> Result<UdpAssociation, SocksError> {
    let mut stream = open_control_stream(proxy, addr).await?;
    // DST.ADDR = 0.0.0.0 / ::, DST.PORT = 0: match the control stream's family.
    if addr.is_ipv6() {
        let mut request = [0u8; 22];
        request[0] = VERSION;
        request[1] = CMD_ASSOCIATE;
        request[3] = ATYP_IPV6;
        stream.write_all(&request).await?;
    } else {
        let request = [VERSION, CMD_ASSOCIATE, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
        stream.write_all(&request).await?;
    }
    let (code, relay) = read_reply_head(&mut stream).await?;
    if code != 0 {
        return Err(SocksError::Rejected {
            code,
            destination: "UDP relay".to_string(),
        });
    }
    let relay = relay.ok_or_else(|| {
        SocksError::Protocol("UDP ASSOCIATE reply carried no relay address".to_string())
    })?;
    if relay.port() == 0 {
        return Err(SocksError::Protocol(
            "UDP ASSOCIATE reply carried port 0".to_string(),
        ));
    }
    // A proxy on another host may answer with a wildcard address meaning "send it
    // to me". A dual-stack proxy bound to `[::]` can accept IPv4 datagrams on the
    // control host's IPv4 address, whereas `0.0.0.0` cannot be reached over IPv6.
    let relay_ip = super::relay::canonical_ip(relay.ip());
    let proxy_ip = super::relay::canonical_ip(addr.ip());
    let relay = if relay_ip.is_unspecified() {
        if relay_ip.is_ipv4() && proxy_ip.is_ipv6() {
            return Err(SocksError::Protocol(
                "UDP ASSOCIATE wildcard relay address family mismatches proxy address".to_string(),
            ));
        }
        let target_ip = if proxy_ip.is_unspecified() {
            if proxy_ip.is_ipv6() {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            }
        } else {
            proxy_ip
        };
        SocketAddr::new(target_ip, relay.port())
    } else {
        SocketAddr::new(relay_ip, relay.port())
    };
    Ok(UdpAssociation {
        control: stream,
        relay,
    })
}

/// Longest SOCKS5 UDP header: RSV(2) + FRAG(1) + ATYP(1) + 16-byte address + port.
pub const UDP_HEADER_MAX: usize = 22;

/// Encode `payload` as a SOCKS5 UDP request datagram (RFC 1928 §10.1).
///
/// `FRAG` is always 0: this client never fragments, and a proxy that requires
/// fragmentation support for a datagram this large is not one we can use — the
/// alternative would be silently reassembling in the wrong order.
pub fn encode_datagram(target: &Target, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(UDP_HEADER_MAX + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV, RSV, FRAG
    match super::relay::canonical_ip(target.ip) {
        IpAddr::V4(ip) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Split a SOCKS5 UDP datagram into its destination and payload.
///
/// `None` means "not something this client may forward": a truncated header, an
/// unknown address type, or a non-zero `FRAG` (a fragment of a larger datagram,
/// which we never asked the proxy to produce and cannot reassemble).
pub fn decode_datagram(datagram: &[u8]) -> Option<(Target, &[u8])> {
    if datagram.len() < 4 || datagram[0] != 0x00 || datagram[1] != 0x00 {
        return None;
    }
    if datagram[2] != 0x00 {
        return None;
    }
    let atyp = datagram[3];
    let mut at = 4;
    let ip = match atyp {
        ATYP_IPV4 => {
            let bytes = datagram.get(at..at + 4)?;
            at += 4;
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(datagram.get(at..at + 16)?);
            at += 16;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        // A name in a reply is legal but the SOCKS layer we talk to resolves
        // names itself, so it always answers with an address. Reading one would
        // only accept a datagram we have no way to compare against.
        _ => return None,
    };
    let port_bytes = datagram.get(at..at + 2)?;
    at += 2;
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
    Some((
        Target::new(ip, port),
        datagram.get(at..).unwrap_or_default(),
    ))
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

    #[test]
    fn udp_datagrams_round_trip_through_the_header() {
        let target = target("10.1.2.3", 53);
        let datagram = encode_datagram(&target, b"query");
        assert_eq!(datagram[..4], [0x00, 0x00, 0x00, ATYP_IPV4]);
        let (decoded, payload) = decode_datagram(&datagram).expect("decodes");
        assert_eq!(decoded.ip, "10.1.2.3".parse::<IpAddr>().unwrap());
        assert_eq!(decoded.port, 53);
        assert_eq!(payload, b"query");
    }

    #[test]
    fn udp_datagrams_carry_ipv6_destinations() {
        let mut target = target("::1", 5353);
        target.ip = "2001:db8::1".parse().unwrap();
        let datagram = encode_datagram(&target, b"v6");
        assert_eq!(datagram[3], ATYP_IPV6);
        let (decoded, payload) = decode_datagram(&datagram).expect("decodes");
        assert_eq!(decoded.ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(decoded.port, 5353);
        assert_eq!(payload, b"v6");
    }

    #[test]
    fn udp_datagrams_reject_fragments_and_short_headers() {
        let target = target("10.1.2.3", 53);
        let mut fragmented = encode_datagram(&target, b"x");
        fragmented[2] = 1; // FRAG != 0: a fragment we cannot reassemble.
        assert!(decode_datagram(&fragmented).is_none());
        assert!(decode_datagram(&[0x00, 0x00, 0x00]).is_none());
        assert!(decode_datagram(&[]).is_none());
        // A v4 header that stops before the address does.
        assert!(decode_datagram(&[0x00, 0x00, 0x00, ATYP_IPV4, 10, 1]).is_none());
        // The reserved bytes and the address type both have to match the RFC.
        let mut bad_reserved = encode_datagram(&target, b"x");
        bad_reserved[0] = 1;
        assert!(decode_datagram(&bad_reserved).is_none());
        let mut bad_atyp = encode_datagram(&target, b"x");
        bad_atyp[3] = 0x03;
        assert!(decode_datagram(&bad_atyp).is_none());
    }

    #[test]
    fn an_empty_udp_payload_still_decodes() {
        let datagram = encode_datagram(&target("10.1.2.3", 53), &[]);
        let (decoded, payload) = decode_datagram(&datagram).expect("decodes");
        assert_eq!(decoded.port, 53);
        assert!(payload.is_empty());
    }

    /// `UDP ASSOCIATE` against a scripted proxy: the reply's `BND.ADDR` is the
    /// relay endpoint, and the association must survive as a live TCP connection.
    #[tokio::test]
    async fn udp_associate_reads_the_relay_endpoint() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 2];
            socket.read_exact(&mut head).await.unwrap();
            let mut methods = vec![0u8; head[1] as usize];
            socket.read_exact(&mut methods).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            let mut request = [0u8; 4];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(request[1], CMD_ASSOCIATE, "must ask for ASSOCIATE");
            assert_eq!(request[3], ATYP_IPV4);
            let mut wildcard = [0u8; 6];
            socket.read_exact(&mut wildcard).await.unwrap();
            assert_eq!(
                wildcard,
                [0, 0, 0, 0, 0, 0],
                "an unspecified client address tells the proxy not to filter"
            );
            // Bound relay endpoint: 127.0.0.1:40000.
            socket
                .write_all(&[0x05, 0x00, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0x9c, 0x40])
                .await
                .unwrap();
            // Hold the control stream open until the test drops it.
            let mut sink = [0u8; 1];
            let _ = socket.read(&mut sink).await;
        });
        let addr = rx.await.unwrap();
        let mut association = UdpAssociation::open(&Proxy::new(addr))
            .await
            .expect("associate must succeed");
        assert_eq!(association.relay(), "127.0.0.1:40000".parse().unwrap());
        assert!(association.is_alive(), "the control stream is open");
        drop(association);
        server.await.unwrap();
    }

    /// A wildcard `BND.ADDR` is not a sendable destination; the proxy's own host
    /// with the returned port is.
    #[tokio::test]
    async fn a_wildcard_relay_address_falls_back_to_the_proxy_host() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 2];
            socket.read_exact(&mut head).await.unwrap();
            let mut methods = vec![0u8; head[1] as usize];
            socket.read_exact(&mut methods).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            let mut request = [0u8; 10];
            socket.read_exact(&mut request).await.unwrap();
            socket
                .write_all(&[0x05, 0x00, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0x1f, 0x90])
                .await
                .unwrap();
            let mut sink = [0u8; 1];
            let _ = socket.read(&mut sink).await;
        });
        let addr = rx.await.unwrap();
        let association = UdpAssociation::open(&Proxy::new(addr))
            .await
            .expect("associate must succeed");
        assert_eq!(
            association.relay(),
            SocketAddr::new(addr.ip(), 8080),
            "0.0.0.0 must become the proxy's host, keeping the relay port"
        );
    }

    #[tokio::test]
    async fn a_refused_associate_reports_the_reply_code() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 2];
            socket.read_exact(&mut head).await.unwrap();
            let mut methods = vec![0u8; head[1] as usize];
            socket.read_exact(&mut methods).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            let mut request = [0u8; 10];
            socket.read_exact(&mut request).await.unwrap();
            // REP = 0x07: command not supported.
            socket
                .write_all(&[0x05, 0x07, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let addr = rx.await.unwrap();
        let err = UdpAssociation::open(&Proxy::new(addr))
            .await
            .expect_err("ASSOCIATE was refused");
        let text = err.to_string();
        assert!(text.contains("command not supported"), "{text}");
        assert!(text.contains("0x07"), "{text}");
    }

    #[tokio::test]
    async fn udp_associate_without_a_proxy_is_reported() {
        let err = UdpAssociation::open(&Proxy::default())
            .await
            .expect_err("no proxy configured");
        assert!(matches!(err, SocksError::NotConfigured));
    }

    #[test]
    fn dial_addr_maps_wildcard_binds_to_loopback() {
        // Winsock rejects `connect(INADDR_ANY)` with WSAEADDRNOTAVAIL, so a
        // proxy configured as `0.0.0.0:1080` (LAN-shared mode) must be dialled
        // on loopback instead of failing every forward.
        assert_eq!(
            dial_addr(SocketAddr::from(([0, 0, 0, 0], 1080))),
            SocketAddr::from(([127, 0, 0, 1], 1080))
        );
        assert_eq!(
            dial_addr(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 1081))),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 1081))
        );
    }

    #[test]
    fn dial_addr_canonicalises_ipv4_mapped_addresses() {
        // `::ffff:127.0.0.1` and `::ffff:0.0.0.0` are the same IPv4 endpoint;
        // without canonicalisation the wildcard check above would miss the
        // mapped form and the control stream would be dialled at `::ffff:0.0.0.0`.
        assert_eq!(
            dial_addr("[::ffff:0.0.0.0]:1080".parse().unwrap()),
            SocketAddr::from(([127, 0, 0, 1], 1080))
        );
        let mapped_loopback: SocketAddr = "[::ffff:127.0.0.1]:1080".parse().unwrap();
        assert_eq!(
            dial_addr(mapped_loopback),
            SocketAddr::from(([127, 0, 0, 1], 1080))
        );
    }

    #[test]
    fn dial_addr_leaves_ordinary_addresses_alone() {
        let lan: SocketAddr = "192.168.1.5:1080".parse().unwrap();
        assert_eq!(dial_addr(lan), lan);
        let v6: SocketAddr = "[2001:db8::1]:1080".parse().unwrap();
        assert_eq!(dial_addr(v6), v6);
    }
}
