//! In-place rewriting of captured IPv4/IPv6 TCP packets.
//!
//! This is deliberately platform independent and dependency free so that it can
//! be unit tested everywhere — the only caller is the Windows WinDivert layer,
//! which is impossible to exercise in a CI container. Everything that decides
//! *which* packets to touch lives in `windows.rs`; everything that *alters* them
//! lives here.
//!
//! The two rewrites we need:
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
//! Checksums are recomputed here rather than delegated to
//! `WinDivertHelperCalcChecksums`, so the arithmetic is covered by tests. The
//! IPv4 header checksum is only recomputed when the header length makes it
//! valid; WinDivert never hands us a packet whose header we cannot parse.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_TCP: u8 = 6;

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
}

fn be16(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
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
    let segment = total - transport_offset;
    if info.protocol != PROTO_TCP {
        return None;
    }
    if segment < 20 {
        return None;
    }
    let data_offset = (packet[transport_offset + 12] >> 4) as usize * 4;
    if data_offset < 20 || data_offset > segment {
        return None;
    }
    info.source_port = be16(packet, transport_offset);
    info.destination_port = be16(packet, transport_offset + 2);
    info.tcp_flags = packet[transport_offset + 13];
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

/// Recompute the IPv4 header checksum (when applicable) and the TCP checksum.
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
    let at = info.transport_offset + 16;
    put16(packet, at, 0);
    let checksum = !fold(transport_sum(packet, info));
    put16(packet, at, checksum);
}

/// One's complement checksum over pseudo header + TCP segment, without folding.
fn transport_sum(packet: &[u8], info: &PacketInfo) -> u64 {
    let segment_len = info.total_len - info.transport_offset;
    let mut s: u64 = if info.is_v6 {
        sum(&packet[8..40], 0)
            + (segment_len >> 16) as u64
            + (segment_len & 0xFFFF) as u64
            + PROTO_TCP as u64
    } else {
        sum(&packet[12..20], 0) + PROTO_TCP as u64 + segment_len as u64
    };
    s = sum(&packet[info.transport_offset..info.total_len], s);
    s
}

/// Full transport checksum as it appears in the packet (0 when correct).
pub fn transport_checksum(packet: &[u8], info: &PacketInfo) -> u16 {
    !fold(transport_sum(packet, info))
}

/// True when the IPv4 header checksum (if any) and the TCP checksum are valid.
///
/// Both are one's-complement sums that include the checksum field itself, so a
/// correct packet folds to `0xFFFF` (the header) or `0` (the transport checksum
/// after inversion).
pub fn verify_checksums(packet: &[u8], info: &PacketInfo) -> bool {
    if packet.len() < info.total_len {
        return false;
    }
    if !info.is_v6 && fold(sum(&packet[..info.ip_header_len], 0)) != 0xFFFF {
        return false;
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
}
