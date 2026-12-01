//! In-place rewriting of captured IPv4/IPv6 TCP packets and UDP datagrams.
//!
//! This is deliberately platform independent and dependency free so that it can
//! be unit tested everywhere — the only caller is the Windows WinDivert layer,
//! which is impossible to exercise in a CI container. Everything that decides
//! *which* packets to touch lives in `windows.rs`; everything that *alters* them
//! lives here.
//!
//! The rewrites we need for TCP:
//!
//! * **Redirect** an outbound SYN: swap the addresses and replace the
//!   destination port with the relay port, then inject it back as *inbound*.
//!   The application's stack sees `SYN-ACK` from its original destination, and
//!   the relay sees a connection whose peer is the original destination and
//!   whose source port is the application's. Nothing points at 127.0.0.1, which
//!   matters: on Windows an injected packet addressed to loopback is not
//!   delivered to the loopback interface.
//! * **Restore** the relay's reply: the relay's outbound packet has the relay
//!   port as its source port, so swapping the addresses and putting the
//!   application's source port back makes it look like a reply from the real
//!   server.
//!
//! UDP has no handshake to redirect, so a datagram cannot be reflected: the
//! application's socket stays `connect()`ed to the real destination and the
//! captured datagram is *consumed*. The answer has to be synthesised with
//! [`build_udp_datagram`] and injected as inbound traffic, which is why this
//! module can also build packets from scratch, not just rewrite them.
//!
//! Checksums are recomputed here rather than delegated to
//! `WinDivertHelperCalcChecksums`, so the arithmetic is covered by tests. The
//! IPv4 header checksum is only recomputed when the header length makes it
//! valid; WinDivert never hands us a packet whose header we cannot parse.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

/// Offsets and decoded fields of a captured TCP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketInfo {
    pub is_v6: bool,
    pub ip_header_len: usize,
    pub total_len: usize,
    pub protocol: u8,
    pub transport_offset: usize,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub tcp_flags: u8,
    pub tcp_seq: u32,
}

impl Default for PacketInfo {
    fn default() -> Self {
        Self {
            is_v6: false,
            ip_header_len: 0,
            total_len: 0,
            protocol: 0,
            transport_offset: 0,
            source: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            source_port: 0,
            destination_port: 0,
            tcp_flags: 0,
            tcp_seq: 0,
        }
    }
}

impl PacketInfo {
    pub fn is_tcp(&self) -> bool {
        self.protocol == PROTO_TCP
    }
    pub fn is_syn(&self) -> bool {
        self.tcp_flags & TCP_SYN != 0
    }
    pub fn is_ack(&self) -> bool {
        self.tcp_flags & TCP_ACK != 0
    }
    pub fn is_fin(&self) -> bool {
        self.tcp_flags & TCP_FIN != 0
    }
    pub fn is_rst(&self) -> bool {
        self.tcp_flags & TCP_RST != 0
    }
    /// A brand-new connection attempt: SYN without ACK.
    pub fn is_new_connection(&self) -> bool {
        self.is_syn() && !self.is_ack()
    }
    /// Offset of the checksum field inside the transport header.
    ///
    /// TCP keeps it at 16, UDP at 6. Everything else in the rewriting path is
    /// shared, so this is the only place the protocol matters.
    pub fn checksum_offset(&self) -> usize {
        if self.protocol == PROTO_UDP {
            6
        } else {
            16
        }
    }
    /// Whether this packet carries a UDP datagram.
    pub fn is_udp(&self) -> bool {
        self.protocol == PROTO_UDP
    }
}

fn be16(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
}

fn be32(p: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

fn put16(p: &mut [u8], at: usize, value: u16) {
    p[at..at + 2].copy_from_slice(&value.to_be_bytes());
}

/// Walks hop-by-hop / routing / destination-options headers of an IPv6 packet.
fn skip_v6_extensions(packet: &[u8], total: usize) -> Option<(u8, usize)> {
    let mut next = packet[6];
    let mut offset = 40usize;
    while matches!(next, 0 | 43 | 60) {
        if offset + 8 > total {
            return None;
        }
        // RFC 8200 §8.1: a Routing Header with Segments Left > 0 changes the
        // final destination used in the transport pseudo-header checksum, so
        // rewriting/reflecting such a packet would corrupt it.
        if next == 43 && packet[offset + 3] != 0 {
            return None;
        }
        let following = packet[offset];
        offset += (packet[offset + 1] as usize + 1) * 8;
        if offset > total {
            return None;
        }
        next = following;
    }
    Some((next, offset))
}

/// Parse an unfragmented TCP packet. Fragments and other protocols yield `None`.
pub fn parse(packet: &[u8]) -> Option<PacketInfo> {
    let info = parse_ip(packet)?;
    parse_tcp_from_ip(packet, info)
}

fn parse_tcp_from_ip(packet: &[u8], mut info: PacketInfo) -> Option<PacketInfo> {
    if info.protocol != PROTO_TCP {
        return None;
    }
    let segment = info.total_len - info.transport_offset;
    if segment < 20 {
        return None;
    }
    let data_offset = (packet[info.transport_offset + 12] >> 4) as usize * 4;
    if data_offset < 20 || data_offset > segment {
        return None;
    }
    info.source_port = be16(packet, info.transport_offset);
    info.destination_port = be16(packet, info.transport_offset + 2);
    info.tcp_seq = be32(packet, info.transport_offset + 4);
    info.tcp_flags = packet[info.transport_offset + 13];
    Some(info)
}

/// Parse an unfragmented UDP datagram. Fragments and other protocols yield `None`.
///
/// UDP packets are re-injected as inbound on Windows to deliver replies, so the
/// same rewriting helpers have to work on them. They deliberately share
/// [`PacketInfo`]: a UDP datagram has no flags, and `tcp_flags` stays 0, which
/// makes `is_new_connection()` false — a datagram never opens a connection.
pub fn parse_udp(packet: &[u8]) -> Option<PacketInfo> {
    let info = parse_ip(packet)?;
    parse_udp_from_ip(packet, info)
}

fn parse_udp_from_ip(packet: &[u8], mut info: PacketInfo) -> Option<PacketInfo> {
    if info.protocol != PROTO_UDP {
        return None;
    }
    let segment = info.total_len - info.transport_offset;
    // The UDP header is 8 bytes; a zero-length payload is legitimate (used by
    // keep-alives and by discard-port probes) so the segment may be exactly 8.
    if segment < 8 {
        return None;
    }
    info.source_port = be16(packet, info.transport_offset);
    info.destination_port = be16(packet, info.transport_offset + 2);
    // Reject a length field that disagrees with the IP header: a datagram whose
    // real extent we cannot determine must not be rewritten.
    let declared = be16(packet, info.transport_offset + 4) as usize;
    if declared != segment {
        return None;
    }
    Some(info)
}

/// Parse a TCP packet or a UDP datagram, whichever the packet carries.
///
/// The Windows capture path needs the protocol before it can decide anything, so
/// it uses this instead of the TCP-only [`parse`].
pub fn parse_any(packet: &[u8]) -> Option<PacketInfo> {
    let info = parse_ip(packet)?;
    match info.protocol {
        PROTO_TCP => parse_tcp_from_ip(packet, info),
        PROTO_UDP => parse_udp_from_ip(packet, info),
        _ => None,
    }
}

/// Walk the IP header and fill in everything that does not depend on the
/// transport protocol.
fn parse_ip(packet: &[u8]) -> Option<PacketInfo> {
    if packet.len() < 20 {
        return None;
    }
    let mut info = PacketInfo::default();
    let total;
    let transport_offset = match packet[0] >> 4 {
        4 => {
            let ihl = (packet[0] & 0x0F) as usize * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let mut declared = be16(packet, 2) as usize;
            // Large Send Offload: a captured outbound segment larger than the MTU
            // can reach WinDivert before the NIC fills in the IPv4 Total Length, so
            // the field reads 0. Rejecting that packet would forward a live
            // connection's data straight to the public network instead of through
            // the relay — a stalled transfer or a RST halfway through an RDP
            // session. The captured buffer length is the segment length in that case.
            //
            // The length also has to fit back into the 16-bit header field:
            // `update_checksums` writes `total_len as u16`, and a packet longer than
            // 65535 bytes (a whole offloaded super-packet handed over as one buffer)
            // would be written back as 0 — recreating exactly the inconsistent header
            // this branch exists to repair.
            if declared == 0 && packet.len() > ihl && packet.len() <= u16::MAX as usize {
                declared = packet.len();
            }
            total = declared;
            if total < ihl || total > packet.len() {
                return None;
            }
            // Fragments do not reliably carry the ports we need.
            if be16(packet, 6) & 0x3FFF != 0 {
                return None;
            }
            info.ip_header_len = ihl;
            info.protocol = packet[9];
            info.source = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            info.destination = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            ihl
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = be16(packet, 4) as usize;
            total = 40 + payload_len;
            if payload_len == 0 || total > packet.len() {
                return None;
            }
            let (next, offset) = skip_v6_extensions(packet, total)?;
            // A fragment header means the ports may be missing.
            if next == 44 {
                return None;
            }
            info.is_v6 = true;
            info.ip_header_len = 40;
            info.protocol = next;
            let mut src = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&packet[24..40]);
            info.source = IpAddr::V6(Ipv6Addr::from(src));
            info.destination = IpAddr::V6(Ipv6Addr::from(dst));
            offset
        }
        _ => return None,
    };

    info.total_len = total;
    info.transport_offset = transport_offset;
    Some(info)
}

/// Swap the source and destination addresses in place.
pub fn swap_addresses(packet: &mut [u8], info: &PacketInfo) {
    if info.is_v6 {
        let (a, b) = packet[8..40].split_at_mut(16);
        a.swap_with_slice(b);
    } else {
        let (a, b) = packet[12..20].split_at_mut(4);
        a.swap_with_slice(b);
    }
}

pub fn set_source_port(packet: &mut [u8], info: &PacketInfo, port: u16) {
    put16(packet, info.transport_offset, port);
}

pub fn set_destination_port(packet: &mut [u8], info: &PacketInfo, port: u16) {
    put16(packet, info.transport_offset + 2, port);
}

/// Recompute the IPv4 header checksum (when applicable) and the transport
/// checksum (TCP or UDP, depending on [`PacketInfo::protocol`]).
pub fn update_checksums(packet: &mut [u8], info: &PacketInfo) {
    if packet.len() < info.total_len {
        return;
    }
    if !info.is_v6 {
        // A segment captured before the NIC filled in the Total Length (Large Send
        // Offload) arrives with this field zeroed. We re-inject it as inbound with
        // the checksum-valid bits set, which tells the driver not to recompute
        // anything, so the real length has to be written here or the peer would see
        // a zero-length IPv4 datagram.
        put16(packet, 2, info.total_len as u16);
        put16(packet, 10, 0);
        let checksum = !fold(sum(&packet[..info.ip_header_len], 0));
        put16(packet, 10, checksum);
    }
    let at = info.transport_offset + info.checksum_offset();
    put16(packet, at, 0);
    let mut checksum = !fold(transport_sum(packet, info));
    if checksum == 0 && info.is_udp() {
        // For UDP a zero checksum means "not computed", which the receiver must
        // accept as valid but which would also silently disable integrity
        // checking. RFC 768 requires the all-ones form instead.
        checksum = 0xFFFF;
    }
    put16(packet, at, checksum);
}

/// One's complement checksum over pseudo header + transport segment, without
/// folding.
fn transport_sum(packet: &[u8], info: &PacketInfo) -> u64 {
    let segment_len = info.total_len - info.transport_offset;
    let protocol = info.protocol as u64;
    let mut s: u64 = if info.is_v6 {
        sum(&packet[8..40], 0)
            + (segment_len >> 16) as u64
            + (segment_len & 0xFFFF) as u64
            + protocol
    } else {
        sum(&packet[12..20], 0) + protocol + segment_len as u64
    };
    s = sum(&packet[info.transport_offset..info.total_len], s);
    s
}

/// Full transport checksum as it appears in the packet (0 when correct).
pub fn transport_checksum(packet: &[u8], info: &PacketInfo) -> u16 {
    !fold(transport_sum(packet, info))
}

/// True when the IPv4 header checksum (if any) and the transport checksum are
/// valid.
///
/// Both are one's-complement sums that include the checksum field itself, so a
/// correct packet folds to `0xFFFF` (the header) or `0` (the transport checksum
/// after inversion). A zero UDP checksum is legitimate ("not computed" per RFC
/// 768), so it is accepted as valid rather than reported as corruption.
pub fn verify_checksums(packet: &[u8], info: &PacketInfo) -> bool {
    if packet.len() < info.total_len {
        return false;
    }
    if !info.is_v6 && fold(sum(&packet[..info.ip_header_len], 0)) != 0xFFFF {
        return false;
    }
    // RFC 768 allows a zero UDP checksum on IPv4 ("not computed"), whereas
    // RFC 8200 §8.1 forbids omitting the UDP checksum on IPv6.
    if info.is_udp() && be16(packet, info.transport_offset + 6) == 0 {
        return !info.is_v6;
    }
    transport_checksum(packet, info) == 0
}

fn sum(data: &[u8], mut s: u64) -> u64 {
    let (pairs, rest) = data.as_chunks::<2>();
    for pair in pairs {
        s += u16::from_be_bytes(*pair) as u64;
    }
    if let [last] = rest {
        s += (*last as u64) << 8;
    }
    s
}

fn fold(mut s: u64) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s as u16
}

/// Build the IPv4/IPv6 header + TCP header + payload of one re-injected packet.
///
/// Only used for the reply path: an intercepted reply is synthesised from scratch
/// rather than rewritten from a captured packet (on Linux nothing is captured at
/// all, so a reply has to be constructed). The return value is a complete packet
/// with valid checksums, ready for `WinDivertSend`.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_segment(
    source: IpAddr,
    source_port: u16,
    destination: IpAddr,
    destination_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let is_v6 = matches!(source, IpAddr::V6(_));
    if is_v6 != matches!(destination, IpAddr::V6(_)) {
        return None;
    }
    let ip_header_len = if is_v6 { 40 } else { 20 };
    let total = ip_header_len + 20 + payload.len();
    let exceeds_limit = if is_v6 {
        total - ip_header_len > u16::MAX as usize
    } else {
        total > u16::MAX as usize
    };
    if exceeds_limit {
        return None;
    }
    let mut packet = vec![0u8; total];
    if is_v6 {
        packet[0] = 0x60;
        put16(&mut packet, 4, (total - ip_header_len) as u16);
        packet[6] = PROTO_TCP;
        packet[7] = 64;
        if let IpAddr::V6(address) = source {
            packet[8..24].copy_from_slice(&address.octets());
        }
        if let IpAddr::V6(address) = destination {
            packet[24..40].copy_from_slice(&address.octets());
        }
    } else {
        packet[0] = 0x45;
        put16(&mut packet, 2, total as u16);
        packet[8] = 64;
        packet[9] = PROTO_TCP;
        if let IpAddr::V4(address) = source {
            packet[12..16].copy_from_slice(&address.octets());
        }
        if let IpAddr::V4(address) = destination {
            packet[16..20].copy_from_slice(&address.octets());
        }
    }
    let at = ip_header_len;
    put16(&mut packet, at, source_port);
    put16(&mut packet, at + 2, destination_port);
    packet[at + 4..at + 8].copy_from_slice(&seq.to_be_bytes());
    packet[at + 8..at + 12].copy_from_slice(&ack.to_be_bytes());
    packet[at + 12] = 0x50;
    packet[at + 13] = flags;
    // A window sized so a peer never stalls waiting for one: the application reads
    // through its own socket immediately, so the advertised window only matters for
    // the round trip.
    put16(&mut packet, at + 14, 0xFFFF);
    packet[at + 20..].copy_from_slice(payload);
    let info = PacketInfo {
        is_v6,
        ip_header_len,
        total_len: total,
        protocol: PROTO_TCP,
        transport_offset: ip_header_len,
        source,
        destination,
        source_port,
        destination_port,
        tcp_flags: flags,
        tcp_seq: seq,
    };
    update_checksums(&mut packet, &info);
    Some(packet)
}

/// Build one re-injected UDP datagram (IPv4 or IPv6) with valid checksums.
///
/// Used to hand a proxied UDP reply back to the application on Windows, where the
/// application's socket is still `connect()`ed to the real destination and only an
/// injected packet can satisfy it.
pub fn build_udp_datagram(
    source: IpAddr,
    source_port: u16,
    destination: IpAddr,
    destination_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let is_v6 = matches!(source, IpAddr::V6(_));
    if is_v6 != matches!(destination, IpAddr::V6(_)) {
        return None;
    }
    let ip_header_len = if is_v6 { 40 } else { 20 };
    let total = ip_header_len + 8 + payload.len();
    let exceeds_limit = if is_v6 {
        total - ip_header_len > u16::MAX as usize
    } else {
        total > u16::MAX as usize
    };
    if exceeds_limit {
        return None;
    }
    let mut packet = vec![0u8; total];
    if is_v6 {
        packet[0] = 0x60;
        put16(&mut packet, 4, (total - ip_header_len) as u16);
        packet[6] = PROTO_UDP;
        packet[7] = 64;
        if let IpAddr::V6(address) = source {
            packet[8..24].copy_from_slice(&address.octets());
        }
        if let IpAddr::V6(address) = destination {
            packet[24..40].copy_from_slice(&address.octets());
        }
    } else {
        packet[0] = 0x45;
        put16(&mut packet, 2, total as u16);
        packet[8] = 64;
        packet[9] = PROTO_UDP;
        if let IpAddr::V4(address) = source {
            packet[12..16].copy_from_slice(&address.octets());
        }
        if let IpAddr::V4(address) = destination {
            packet[16..20].copy_from_slice(&address.octets());
        }
    }
    let at = ip_header_len;
    put16(&mut packet, at, source_port);
    put16(&mut packet, at + 2, destination_port);
    put16(&mut packet, at + 4, (8 + payload.len()) as u16);
    packet[at + 8..].copy_from_slice(payload);
    let info = PacketInfo {
        is_v6,
        ip_header_len,
        total_len: total,
        protocol: PROTO_UDP,
        transport_offset: ip_header_len,
        source,
        destination,
        source_port,
        destination_port,
        tcp_flags: 0,
        // UDP carries no TCP sequence number; the field only exists because
        // `PacketInfo` is shared by both parsers.
        tcp_seq: 0,
    };
    update_checksums(&mut packet, &info);
    Some(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an IPv4 TCP packet with correct checksums.
    pub fn tcp_v4(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, flags: u8) -> Vec<u8> {
        tcp_v4_with_payload(src, sport, dst, dport, flags, &[])
    }

    /// Same, with a TCP payload of arbitrary length.
    ///
    /// A one's-complement sum has to pad an odd trailing byte, so a payload whose
    /// length is odd exercises a different code path in [`sum`] than the empty
    /// payload every other test uses.
    pub fn tcp_v4_with_payload(
        src: [u8; 4],
        sport: u16,
        dst: [u8; 4],
        dport: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        put16(&mut packet, 2, total as u16);
        packet[8] = 64;
        packet[9] = PROTO_TCP;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        put16(&mut packet, 20, sport);
        put16(&mut packet, 22, dport);
        packet[32] = 0x50;
        packet[33] = flags;
        packet[40..].copy_from_slice(payload);
        let info = parse(&packet).expect("parses");
        update_checksums(&mut packet, &info);
        packet
    }

    /// Build an IPv4 UDP datagram with correct checksums.
    pub fn udp_v4(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        put16(&mut packet, 2, total as u16);
        packet[8] = 64;
        packet[9] = PROTO_UDP;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        put16(&mut packet, 20, sport);
        put16(&mut packet, 22, dport);
        put16(&mut packet, 24, (8 + payload.len()) as u16);
        packet[28..].copy_from_slice(payload);
        let info = parse_udp(&packet).expect("parses");
        update_checksums(&mut packet, &info);
        packet
    }

    /// Build an IPv6 UDP datagram with correct checksums.
    pub fn udp_v6(src: Ipv6Addr, sport: u16, dst: Ipv6Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 40 + 8 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x60;
        put16(&mut packet, 4, (8 + payload.len()) as u16);
        packet[6] = PROTO_UDP;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());
        put16(&mut packet, 40, sport);
        put16(&mut packet, 42, dport);
        put16(&mut packet, 44, (8 + payload.len()) as u16);
        packet[48..].copy_from_slice(payload);
        let info = parse_udp(&packet).expect("parses");
        update_checksums(&mut packet, &info);
        packet
    }

    #[test]
    fn parses_ipv4_udp_fields() {
        let packet = udp_v4([192, 168, 1, 10], 50000, [10, 1, 2, 3], 53, b"\x01\x02");
        let info = parse_udp(&packet).expect("parses");
        assert!(info.is_udp());
        assert!(!info.is_tcp());
        assert_eq!(info.source, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(info.destination, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(info.source_port, 50000);
        assert_eq!(info.destination_port, 53);
        assert_eq!(info.checksum_offset(), 6);
        assert!(verify_checksums(&packet, &info));
        // A datagram never opens a connection: every packet of a UDP flow looks
        // like the first one, which is why the pump keys flows on the four-tuple.
        assert!(!info.is_new_connection());
        // `parse` is TCP-only and must keep rejecting UDP.
        assert!(parse(&packet).is_none());
    }

    #[test]
    fn parse_udp_accepts_an_empty_payload_but_rejects_a_bad_length() {
        let packet = udp_v4([192, 168, 1, 10], 50000, [10, 1, 2, 3], 53, &[]);
        let info = parse_udp(&packet).expect("a zero-length datagram is legal");
        assert_eq!(info.total_len, 28);
        assert!(verify_checksums(&packet, &info));

        // The UDP length field must agree with the IP total length; a mismatch means
        // we cannot know the datagram's real extent, so it must not be rewritten.
        let mut lying = packet.clone();
        put16(&mut lying, 24, 400);
        assert!(parse_udp(&lying).is_none());
    }

    #[test]
    fn parses_ipv6_udp_fields() {
        let packet = udp_v6(
            Ipv6Addr::LOCALHOST,
            50002,
            "2001:db8::1".parse().unwrap(),
            53,
            b"query",
        );
        let info = parse_udp(&packet).expect("parses");
        assert!(info.is_v6);
        assert!(info.is_udp());
        assert_eq!(info.source_port, 50002);
        assert_eq!(info.destination_port, 53);
        assert!(verify_checksums(&packet, &info));
    }

    #[test]
    fn a_built_udp_datagram_is_a_valid_packet() {
        // This is the Windows reply path: the application's socket is still
        // connected to the real destination, so a reply has to be synthesised and
        // injected. It must parse, verify, and carry the original four-tuple.
        let packet = build_udp_datagram(
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            53,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            50000,
            b"answer",
        )
        .expect("builds");
        let info = parse_udp(&packet).expect("parses");
        assert_eq!(info.source, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(info.source_port, 53);
        assert_eq!(info.destination_port, 50000);
        assert_eq!(
            &packet[info.transport_offset + 8..],
            b"answer",
            "the payload must be placed right after the UDP header"
        );
        assert!(verify_checksums(&packet, &info));

        let v6 = build_udp_datagram(
            "2001:db8::1".parse().unwrap(),
            53,
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            50000,
            b"answer",
        )
        .expect("builds");
        let info = parse_udp(&v6).expect("parses");
        assert!(info.is_v6);
        assert!(verify_checksums(&v6, &info));

        // Mixed families cannot be framed at all.
        assert!(build_udp_datagram(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            1,
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            1,
            b""
        )
        .is_none());
    }

    #[test]
    fn a_built_tcp_segment_is_a_valid_packet() {
        let packet = build_tcp_segment(
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            3389,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            50000,
            1000,
            2000,
            TCP_SYN | TCP_ACK,
            &[],
        )
        .expect("builds");
        let info = parse(&packet).expect("parses");
        assert_eq!(info.source, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(info.source_port, 3389);
        assert_eq!(info.destination_port, 50000);
        assert!(info.is_syn() && info.is_ack());
        assert_eq!(
            u32::from_be_bytes([packet[24], packet[25], packet[26], packet[27]]),
            1000,
            "the sequence number must be written into the TCP header"
        );
        assert_eq!(
            u16::from_be_bytes([packet[34], packet[35]]),
            0xFFFF,
            "the advertised window must be non-zero or the peer stalls"
        );
        assert!(verify_checksums(&packet, &info));
    }

    #[test]
    fn checksums_use_the_transport_protocol_from_the_packet() {
        // A UDP datagram rewritten with a TCP pseudo header would verify as
        // corrupt; with the protocol taken from `PacketInfo` it must still verify.
        let mut packet = udp_v4([192, 168, 1, 10], 50000, [10, 1, 2, 3], 53, b"payload");
        let info = parse_udp(&packet).expect("parses");
        swap_addresses(&mut packet, &info);
        set_destination_port(&mut packet, &info, 40001);
        update_checksums(&mut packet, &info);
        let rewritten = parse_udp(&packet).expect("parses");
        assert_eq!(rewritten.destination_port, 40001);
        assert!(
            verify_checksums(&packet, &rewritten),
            "the pseudo header must use IPPROTO_UDP (17), not IPPROTO_TCP (6)"
        );
    }

    #[test]
    fn a_zero_udp_checksum_is_accepted_as_valid() {
        // RFC 768: zero means "not computed". Treating it as corruption would reject
        // datagrams from stacks that legitimately omit the checksum.
        let mut packet = udp_v4([192, 168, 1, 10], 50000, [10, 1, 2, 3], 53, b"x");
        let info = parse_udp(&packet).expect("parses");
        put16(&mut packet, info.transport_offset + 6, 0);
        assert!(verify_checksums(&packet, &info));

        // A non-zero wrong checksum is still corruption.
        put16(&mut packet, info.transport_offset + 6, 0x1234);
        assert!(!verify_checksums(&packet, &info));
    }

    #[test]
    fn parses_ipv4_tcp_fields() {
        let packet = tcp_v4([192, 168, 1, 10], 50000, [10, 1, 2, 3], 3389, TCP_SYN);
        let info = parse(&packet).expect("parses");
        assert!(!info.is_v6);
        assert_eq!(info.source, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(info.destination, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(info.source_port, 50000);
        assert_eq!(info.destination_port, 3389);
        assert!(info.is_new_connection());
        assert_eq!(info.ip_header_len, 20);
        assert_eq!(info.transport_offset, 20);
    }

    #[test]
    fn rejects_non_tcp_and_truncated_packets() {
        let mut packet = tcp_v4([1, 1, 1, 1], 1, [2, 2, 2, 2], 2, TCP_SYN);
        packet[9] = 17; // UDP
        assert!(parse(&packet).is_none());
        assert!(parse(&[]).is_none());
        assert!(parse(&packet[..10]).is_none());
        // total length larger than the buffer
        let mut short = packet.clone();
        put16(&mut short, 2, 4000);
        assert!(parse(&short).is_none());
    }

    #[test]
    fn redirect_swaps_addresses_and_replaces_the_destination_port() {
        let mut packet = tcp_v4([192, 168, 1, 10], 50000, [10, 1, 2, 3], 3389, TCP_SYN);
        let info = parse(&packet).expect("parses");
        swap_addresses(&mut packet, &info);
        set_destination_port(&mut packet, &info, 40001);
        update_checksums(&mut packet, &info);

        let rewritten = parse(&packet).expect("parses");
        assert_eq!(rewritten.source, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(
            rewritten.destination,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))
        );
        assert_eq!(rewritten.source_port, 50000);
        assert_eq!(rewritten.destination_port, 40001);
        assert!(verify_checksums(&packet, &rewritten));
    }

    #[test]
    fn restoring_the_reply_puts_the_original_source_port_back() {
        // The relay answers from its own address (192.168.1.10:40001) to the
        // reflected source it saw (10.1.2.3:50000); the application must see the
        // reply coming from the real server, 10.1.2.3:3389.
        let mut packet = tcp_v4(
            [192, 168, 1, 10],
            40001,
            [10, 1, 2, 3],
            50000,
            TCP_SYN | TCP_ACK,
        );
        let info = parse(&packet).expect("parses");
        swap_addresses(&mut packet, &info);
        set_source_port(&mut packet, &info, 3389);
        update_checksums(&mut packet, &info);

        let rewritten = parse(&packet).expect("parses");
        assert_eq!(rewritten.source, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(
            rewritten.destination,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))
        );
        assert_eq!(rewritten.source_port, 3389);
        assert_eq!(rewritten.destination_port, 50000);
        assert!(verify_checksums(&packet, &rewritten));
    }

    #[test]
    fn parses_ipv6_tcp_fields() {
        let mut packet = vec![0u8; 40 + 20];
        packet[0] = 0x60;
        put16(&mut packet, 4, 20);
        packet[6] = PROTO_TCP;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        put16(&mut packet, 40, 50001);
        put16(&mut packet, 42, 3389);
        packet[52] = 0x50;
        packet[53] = TCP_SYN;
        let info = parse(&packet).expect("parses");
        update_checksums(&mut packet, &info);
        let info = parse(&packet).expect("parses");
        assert!(info.is_v6);
        assert_eq!(info.source, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(info.source_port, 50001);
        assert!(verify_checksums(&packet, &info));

        swap_addresses(&mut packet, &info);
        update_checksums(&mut packet, &info);
        let info = parse(&packet).expect("parses");
        assert_eq!(
            info.source,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
        );
        assert_eq!(info.destination, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(verify_checksums(&packet, &info));
    }

    #[test]
    fn checksum_verification_rejects_a_corrupted_packet() {
        let packet = tcp_v4([192, 168, 1, 10], 50000, [10, 1, 2, 3], 3389, TCP_SYN);
        let info = parse(&packet).expect("parses");
        assert!(verify_checksums(&packet, &info));
        let mut corrupted = packet.clone();
        corrupted[36] ^= 0xFF; // sequence number byte inside the TCP header
        let info = parse(&corrupted).expect("parses");
        assert!(!verify_checksums(&corrupted, &info));
    }

    #[test]
    fn odd_length_payload_checksums_round_trip() {
        // 5 bytes: the one's-complement sum has to pad the final byte with a zero
        // low half-word, which the empty-payload fixtures never exercise.
        for payload in [&b"hello"[..], &b"hell"[..], &b"h"[..]] {
            let mut packet = tcp_v4_with_payload(
                [192, 168, 1, 10],
                50000,
                [10, 1, 2, 3],
                3389,
                TCP_ACK,
                payload,
            );
            let info = parse(&packet).expect("parses");
            assert_eq!(info.total_len, 40 + payload.len());
            assert!(
                verify_checksums(&packet, &info),
                "a correctly built packet must verify (payload {} bytes)",
                payload.len()
            );

            // Rewriting the addresses must leave both checksums valid: the pseudo
            // header changes, so `update_checksums` has to recompute rather than
            // patch an increment.
            swap_addresses(&mut packet, &info);
            set_destination_port(&mut packet, &info, 40001);
            update_checksums(&mut packet, &info);
            let rewritten = parse(&packet).expect("parses");
            assert_eq!(rewritten.destination_port, 40001);
            assert!(verify_checksums(&packet, &rewritten));
        }
    }

    #[test]
    fn large_send_offload_packets_are_parsed_and_repaired() {
        // A NIC with Large Send Offload enabled hands WinDivert an outbound segment
        // whose IPv4 Total Length is still zero; the hardware fills it in later. The
        // captured bytes are what the segment really is, so the field has to be
        // repaired rather than the packet rejected — a rejected packet is forwarded
        // unproxied, which stalls or resets a live connection mid-transfer.
        let payload = vec![0xA5u8; 1200];
        let mut packet = tcp_v4_with_payload(
            [192, 168, 1, 10],
            50000,
            [10, 1, 2, 3],
            3389,
            TCP_ACK,
            &payload,
        );
        put16(&mut packet, 2, 0);
        let info = parse(&packet).expect("an LSO packet still parses");
        assert_eq!(info.total_len, packet.len());
        assert_eq!(info.source_port, 50000);
        assert_eq!(info.destination_port, 3389);

        // Re-injecting it requires the real length in the header, because the
        // checksum-valid bits tell the driver not to recompute anything.
        update_checksums(&mut packet, &info);
        assert_eq!(be16(&packet, 2) as usize, packet.len());
        let repaired = parse(&packet).expect("parses");
        assert!(verify_checksums(&packet, &repaired));
    }

    #[test]
    fn ipv6_udp_zero_checksum_is_rejected_even_when_sum_folds_to_ffff() {
        // Craft an IPv6 UDP datagram whose checksum field is 0x0000 and whose
        // 2-byte payload makes the one's-complement sum fold to 0xFFFF (so
        // `transport_checksum` returns 0). RFC 8200 §8.1 still forbids 0x0000.
        let mut packet = udp_v6(
            Ipv6Addr::LOCALHOST,
            50002,
            "2001:db8::1".parse().unwrap(),
            53,
            &[0, 0],
        );
        let info = parse_udp(&packet).expect("parses");
        put16(&mut packet, info.transport_offset + 6, 0);
        let needed = !fold(transport_sum(&packet, &info));
        put16(&mut packet, info.transport_offset + 8, needed);

        assert_eq!(transport_checksum(&packet, &info), 0);
        assert!(!verify_checksums(&packet, &info));

        // Representing the same checksum as 0xFFFF per RFC 8200 / RFC 768 is valid.
        put16(&mut packet, info.transport_offset + 6, 0xFFFF);
        assert!(verify_checksums(&packet, &info));
    }
}
