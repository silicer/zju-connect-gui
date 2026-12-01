pub fn readiness_dial_address(bind: &str) -> String {
    let trimmed = bind.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((host, port)) = split_host_port(trimmed) {
        let host = if host.is_empty() {
            "127.0.0.1"
        } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if ip.is_unspecified() {
                if ip.is_ipv4() {
                    "127.0.0.1"
                } else {
                    "::1"
                }
            } else {
                host
            }
        } else {
            host
        };
        if host.contains(':') {
            return format!("[{host}]:{port}");
        }
        return format!("{host}:{port}");
    }
    trimmed.to_string()
}

fn split_host_port(s: &str) -> Option<(&str, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port: u16 = after.strip_prefix(':')?.parse().ok()?;
        return Some((host, port));
    }
    let idx = s.rfind(':')?;
    let host = &s[..idx];
    let port: u16 = s[idx + 1..].parse().ok()?;
    if host.contains(':') {
        return None;
    }
    Some((host, port))
}

pub async fn check_tcp_connect(target: &str, timeout: std::time::Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    let resolved: Vec<_> =
        match tokio::time::timeout_at(deadline, tokio::net::lookup_host(target)).await {
            Ok(Ok(addrs)) => addrs.collect(),
            _ => return false,
        };
    if resolved.is_empty() {
        return false;
    }
    // A dual-stack name (`localhost`) resolves to `::1` and `127.0.0.1`; dialling
    // them one after the other spent the whole 200 ms budget on the first
    // address when only the other family listened. Race the families in parallel
    // instead, and treat the first success as the verdict; the losers are
    // aborted, which closes their sockets.
    let mut set = tokio::task::JoinSet::new();
    for addr in resolved {
        set.spawn(async move {
            matches!(
                tokio::time::timeout_at(deadline, tokio::net::TcpStream::connect(addr)).await,
                Ok(Ok(_))
            )
        });
    }
    let mut ready = false;
    while let Some(joined) = set.join_next().await {
        if matches!(joined, Ok(true)) {
            ready = true;
            break;
        }
    }
    set.shutdown().await;
    ready
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_dial_address_localhost_for_wildcard() {
        assert_eq!(readiness_dial_address("0.0.0.0:1080"), "127.0.0.1:1080");
        assert_eq!(readiness_dial_address("127.0.0.1:1080"), "127.0.0.1:1080");
    }

    #[test]
    fn readiness_dial_address_loopback_for_v6_wildcard() {
        assert_eq!(readiness_dial_address("[::]:8888"), "[::1]:8888");
        assert_eq!(readiness_dial_address("[::0]:8888"), "[::1]:8888");
        assert_eq!(
            readiness_dial_address("[0:0:0:0:0:0:0:0]:8888"),
            "[::1]:8888"
        );
    }

    #[test]
    fn readiness_dial_address_passthrough_for_named_host() {
        assert_eq!(readiness_dial_address("proxy.local:443"), "proxy.local:443");
    }

    #[test]
    fn readiness_dial_address_returns_input_for_malformed() {
        assert_eq!(readiness_dial_address("not_a_bind"), "not_a_bind");
        assert_eq!(readiness_dial_address("0.0.0.0:badport"), "0.0.0.0:badport");
    }

    #[tokio::test]
    async fn check_tcp_connect_succeeds_for_local_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        assert!(check_tcp_connect(&addr, std::time::Duration::from_secs(1)).await);
        let _ = accept_task.await;
    }
}
