//! Packet capture (pcap and pcapng) inspection. Packets are decoded down to
//! IP and TCP/UDP headers to count conversations and service ports, and a
//! few cleartext fields are read from the first bytes of each payload: DNS
//! question names, HTTP request hosts and paths, and the TLS ClientHello
//! server name. Streams are not reassembled, so a field split across
//! packets is missed. Names and addresses feed IOC extraction.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use md5::Md5;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::document::DocumentReport;

const MAX_PACKETS: usize = 5_000_000;
const MAX_TRACKED: usize = 10_000;
const MAX_LISTED: usize = 32;
const MAX_TOP: usize = 10;
const MAX_TEXT_VALUES: usize = 8_192;

pub(super) fn is_pcap(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(..4),
        Some(
            [0xD4, 0xC3, 0xB2, 0xA1]
                | [0xA1, 0xB2, 0xC3, 0xD4]
                | [0x4D, 0x3C, 0xB2, 0xA1]
                | [0xA1, 0xB2, 0x3C, 0x4D]
                | [0x0A, 0x0D, 0x0D, 0x0A]
        )
    )
}

#[derive(Clone, Copy)]
struct Order(bool);

impl Order {
    fn u16(self, bytes: &[u8], offset: usize) -> Option<u16> {
        let raw: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
        Some(if self.0 {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        })
    }

    fn u32(self, bytes: &[u8], offset: usize) -> Option<u32> {
        let raw: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
        Some(if self.0 {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    }
}

fn be16(bytes: &[u8], offset: usize) -> Option<u16> {
    Order(false).u16(bytes, offset)
}

struct Packet<'a> {
    /// Seconds since the Unix epoch, when the capture records it.
    time: Option<f64>,
    link: u32,
    data: &'a [u8],
}

/// Walks a classic pcap file. Returns a parse note when the file ends early.
fn classic(bytes: &[u8], visit: &mut dyn FnMut(Packet<'_>) -> bool) -> Option<String> {
    let (order, nanoseconds) = match bytes.get(..4)? {
        [0xD4, 0xC3, 0xB2, 0xA1] => (Order(true), false),
        [0xA1, 0xB2, 0xC3, 0xD4] => (Order(false), false),
        [0x4D, 0x3C, 0xB2, 0xA1] => (Order(true), true),
        _ => (Order(false), true),
    };
    let Some(link) = order.u32(bytes, 20) else {
        return Some("pcap header is truncated".to_owned());
    };
    let mut position = 24;
    while position < bytes.len() {
        let (Some(seconds), Some(fraction), Some(length)) = (
            order.u32(bytes, position),
            order.u32(bytes, position + 4),
            order.u32(bytes, position + 8),
        ) else {
            return Some(format!("packet record at offset {position} is truncated"));
        };
        let start = position + 16;
        let Some(data) = bytes.get(start..start.saturating_add(length as usize)) else {
            return Some(format!("packet data at offset {start} is truncated"));
        };
        let divisor = if nanoseconds { 1e9 } else { 1e6 };
        let time = f64::from(seconds) + f64::from(fraction) / divisor;
        if !visit(Packet {
            time: Some(time),
            link,
            data,
        }) {
            return None;
        }
        position = start + data.len();
    }
    None
}

struct Interface {
    link: u32,
    /// Timestamp units per second.
    resolution: f64,
}

fn interface_resolution(order: Order, block: &[u8]) -> f64 {
    // Options follow LinkType (2), reserved (2) and SnapLen (4).
    let mut position = 16;
    while let (Some(code), Some(length)) =
        (order.u16(block, position), order.u16(block, position + 2))
    {
        if code == 0 {
            break;
        }
        let value = position + 4;
        if code == 9
            && length >= 1
            && let Some(raw) = block.get(value)
        {
            let exponent = i32::from(raw & 0x7F);
            return if raw & 0x80 == 0 {
                10f64.powi(exponent)
            } else {
                2f64.powi(exponent)
            };
        }
        position = value + usize::from(length).div_ceil(4) * 4;
    }
    1e6
}

/// Walks a pcapng file. Returns a parse note when a block is malformed.
fn pcapng(bytes: &[u8], visit: &mut dyn FnMut(Packet<'_>) -> bool) -> Option<String> {
    let mut order = Order(true);
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut position = 0;
    while position + 12 <= bytes.len() {
        let block_type = Order(true).u32(bytes, position)?;
        if block_type == 0x0A0D_0D0A {
            order = match bytes.get(position + 8..position + 12)? {
                [0x4D, 0x3C, 0x2B, 0x1A] => Order(true),
                [0x1A, 0x2B, 0x3C, 0x4D] => Order(false),
                _ => {
                    return Some(format!(
                        "section header at offset {position} has an unknown byte order"
                    ));
                }
            };
            interfaces.clear();
        }
        let block_type = order.u32(bytes, position)?;
        let length = order.u32(bytes, position + 4)? as usize;
        if length < 12 || !length.is_multiple_of(4) {
            return Some(format!(
                "block at offset {position} has an invalid length {length}"
            ));
        }
        let Some(block) = bytes.get(position..position + length) else {
            return Some(format!("block at offset {position} is truncated"));
        };
        match block_type {
            1 => interfaces.push(Interface {
                link: u32::from(order.u16(block, 8).unwrap_or_default()),
                resolution: interface_resolution(order, block),
            }),
            6 | 2 => {
                let interface = if block_type == 6 {
                    order.u32(block, 8).unwrap_or_default() as usize
                } else {
                    usize::from(order.u16(block, 8).unwrap_or_default())
                };
                let (Some(high), Some(low), Some(captured)) = (
                    order.u32(block, 12),
                    order.u32(block, 16),
                    order.u32(block, 20),
                ) else {
                    return Some(format!("packet block at offset {position} is truncated"));
                };
                let Some(data) = block.get(28..28usize.saturating_add(captured as usize)) else {
                    return Some(format!(
                        "packet block at offset {position} overruns its length"
                    ));
                };
                let interface = interfaces.get(interface);
                let ticks = (u64::from(high) << 32) | u64::from(low);
                if !visit(Packet {
                    time: interface.map(|interface| ticks as f64 / interface.resolution),
                    link: interface.map_or(1, |interface| interface.link),
                    data,
                }) {
                    return None;
                }
            }
            3 => {
                let original = order.u32(block, 8).unwrap_or_default() as usize;
                let data = &block[12.min(block.len())..block.len().saturating_sub(4).max(12)];
                let data = &data[..data.len().min(original)];
                if !visit(Packet {
                    time: None,
                    link: interfaces.first().map_or(1, |interface| interface.link),
                    data,
                }) {
                    return None;
                }
            }
            _ => {}
        }
        position += length;
    }
    None
}

/// EtherType of a raw IP packet, from its version nibble.
fn by_version(data: &[u8]) -> Option<(u16, &[u8])> {
    match data.first()? >> 4 {
        4 => Some((0x0800, data)),
        6 => Some((0x86DD, data)),
        _ => None,
    }
}

/// Network-layer packet extracted from a link-layer frame.
fn network(link: u32, frame: &[u8]) -> Option<(u16, &[u8])> {
    match link {
        1 => {
            let mut ethertype = be16(frame, 12)?;
            let mut offset = 14;
            for _ in 0..2 {
                if matches!(ethertype, 0x8100 | 0x88A8) {
                    ethertype = be16(frame, offset + 2)?;
                    offset += 4;
                }
            }
            Some((ethertype, frame.get(offset..)?))
        }
        0 | 108 => {
            let family = u32::from_le_bytes(frame.get(..4)?.try_into().ok()?);
            let family = if family > 0xFFFF {
                family.swap_bytes()
            } else {
                family
            };
            match family {
                2 => Some((0x0800, frame.get(4..)?)),
                24 | 28 | 30 => Some((0x86DD, frame.get(4..)?)),
                _ => None,
            }
        }
        12 | 14 | 101 => by_version(frame),
        228 => Some((0x0800, frame)),
        229 => Some((0x86DD, frame)),
        113 => Some((be16(frame, 14)?, frame.get(16..)?)),
        276 => Some((be16(frame, 0)?, frame.get(20..)?)),
        _ => None,
    }
}

struct Transport<'a> {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    ports: Option<(u16, u16)>,
    payload: &'a [u8],
}

fn transport(ethertype: u16, packet: &[u8]) -> Option<Transport<'_>> {
    let (source, destination, mut protocol, mut payload) = match ethertype {
        0x0800 => {
            let header = usize::from(packet.first()? & 0x0F) * 4;
            // A crafted header length beyond the packet yields no payload.
            let total = usize::from(be16(packet, 2)?).min(packet.len());
            let source = Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(12..16)?).ok()?);
            let destination = Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(16..20)?).ok()?);
            let fragment = be16(packet, 6)? & 0x1FFF;
            let payload = if fragment == 0 {
                packet.get(header..total).unwrap_or_default()
            } else {
                &[][..]
            };
            (
                IpAddr::V4(source),
                IpAddr::V4(destination),
                *packet.get(9)?,
                payload,
            )
        }
        0x86DD => {
            let source = Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(8..24)?).ok()?);
            let destination = Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(24..40)?).ok()?);
            (
                IpAddr::V6(source),
                IpAddr::V6(destination),
                *packet.get(6)?,
                packet.get(40..)?,
            )
        }
        _ => return None,
    };
    // IPv6 extension headers: hop-by-hop, routing, destination, fragment.
    for _ in 0..8 {
        match protocol {
            0 | 43 | 60 => {
                let length = (usize::from(*payload.get(1)?) + 1) * 8;
                protocol = *payload.first()?;
                payload = payload.get(length..)?;
            }
            44 => {
                protocol = *payload.first()?;
                payload = payload.get(8..)?;
            }
            _ => break,
        }
    }
    let (ports, payload) = match protocol {
        6 => {
            let offset = usize::from(payload.get(12)? >> 4) * 4;
            (
                Some((be16(payload, 0)?, be16(payload, 2)?)),
                payload.get(offset..).unwrap_or_default(),
            )
        }
        17 => (
            Some((be16(payload, 0)?, be16(payload, 2)?)),
            payload.get(8..).unwrap_or_default(),
        ),
        _ => (None, payload),
    };
    Some(Transport {
        source,
        destination,
        protocol,
        ports,
        payload,
    })
}

/// First question name and QTYPE of a DNS message.
fn dns_question(message: &[u8]) -> Option<(String, u16, usize)> {
    if be16(message, 4)? == 0 {
        return None;
    }
    let mut labels = Vec::new();
    let mut max_label = 0_usize;
    let mut position = 12;
    loop {
        let length = usize::from(*message.get(position)?);
        if length == 0 {
            break;
        }
        if length & 0xC0 != 0 || labels.len() >= 127 {
            return None;
        }
        let label = message.get(position + 1..position + 1 + length)?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        max_label = max_label.max(length);
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        position += 1 + length;
    }
    let qtype = be16(message, position + 1).unwrap_or(0);
    (!labels.is_empty()).then(|| (labels.join("."), qtype, max_label))
}

/// Detect QUIC Initial (v1 `0x00000001` or v2 `0x6B3343CF`) long-header UDP packet.
fn quic_initial_version(payload: &[u8]) -> Option<&'static str> {
    if payload.len() < 16 {
        return None;
    }
    let first = payload[0];
    // Long header (bit 7 = 1) + Fixed Bit (bit 6 = 1), Initial type (bits 4..5 == 0b00 for v1)
    if (first & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    match version {
        0x0000_0001 if (first & 0x30) == 0x00 => Some("QUICv1 Initial"),
        0x6B33_43CF if (first & 0x30) == 0x10 => Some("QUICv2 Initial"),
        _ => None,
    }
}

/// Extracts DNS-over-HTTPS query name from GET parameters or RFC 8484 POST wire body.
fn doh_query(payload: &[u8], path: &str) -> Option<String> {
    let lower_path = path.to_ascii_lowercase();
    let head = String::from_utf8_lossy(&payload[..payload.len().min(4096)]);
    let has_doh_ctype = head
        .lines()
        .take_while(|l| !l.trim().is_empty())
        .any(|l| l.to_ascii_lowercase().contains("application/dns-"));
    let is_doh_path = lower_path.starts_with("/dns-query") || lower_path.starts_with("/resolve");
    if !is_doh_path && !has_doh_ctype {
        return None;
    }
    if let Some((_, qs)) = path.split_once('?') {
        for pair in qs.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k.eq_ignore_ascii_case("name")
            {
                let safe: String = v
                    .trim()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                    .take(253)
                    .collect();
                if !safe.is_empty() {
                    return Some(safe.to_ascii_lowercase());
                }
            }
        }
    }
    if let Some(pos) = payload.windows(4).position(|w| w == b"\r\n\r\n")
        && let Some((qname, _, _)) = dns_question(&payload[pos + 4..])
    {
        return Some(qname);
    }
    None
}

/// Extracts SOCKS proxy target, SSH banner, or SMB2/3 negotiate indicator from TCP payloads.
fn raw_tcp_protocol(payload: &[u8]) -> Option<(&'static str, String)> {
    if payload.starts_with(b"SSH-") {
        let banner = String::from_utf8_lossy(&payload[..payload.len().min(96)])
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_owned();
        if !banner.is_empty() {
            return Some(("ssh", banner));
        }
    }
    if payload.len() >= 8 && &payload[4..8] == b"\xfeSMB" {
        return Some(("smb", format!("SMB2/3 ({}B)", payload.len())));
    }
    if payload.len() >= 7 && payload[0] == 0x05 && matches!(payload[1], 1..=3) {
        let target = match payload[3] {
            1 if payload.len() >= 10 => {
                let ip = format!(
                    "{}.{}.{}.{}",
                    payload[4], payload[5], payload[6], payload[7]
                );
                let port = u16::from_be_bytes([payload[8], payload[9]]);
                Some(format!("socks5:{ip}:{port}"))
            }
            3 if payload.len() >= 7 => {
                let len = usize::from(payload[4]);
                if payload.len() >= 5 + len + 2 {
                    let domain = String::from_utf8_lossy(&payload[5..5 + len]).to_ascii_lowercase();
                    let port = u16::from_be_bytes([payload[5 + len], payload[6 + len]]);
                    Some(format!("socks5:{domain}:{port}"))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(t) = target {
            return Some(("socks", t));
        }
    }
    let line = String::from_utf8_lossy(&payload[..payload.len().min(128)])
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    let upper = line.to_ascii_uppercase();
    if upper.starts_with("USER ") {
        return Some(("ftp", line));
    }
    if upper.starts_with("PASS ") {
        return Some(("ftp", "PASS <redacted>".to_owned()));
    }
    if upper.starts_with("AUTH PLAIN") || upper.starts_with("AUTH LOGIN") {
        let mech = line
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        return Some(("smtp", mech));
    }
    if upper.starts_with("NICK ") || upper.starts_with("JOIN #") {
        return Some(("irc", line));
    }
    None
}

fn http_auth_scheme(payload: &[u8]) -> Option<String> {
    let head = String::from_utf8_lossy(&payload[..payload.len().min(4096)]);
    for line in head.lines().take_while(|l| !l.trim().is_empty()) {
        if let Some((k, v)) = line.split_once(':')
            && (k.trim().eq_ignore_ascii_case("authorization")
                || k.trim().eq_ignore_ascii_case("proxy-authorization"))
        {
            let scheme = v.split_whitespace().next().unwrap_or("present").trim();
            if !scheme.is_empty() {
                return Some(scheme.to_owned());
            }
        }
    }
    None
}

fn is_likely_dga_domain(domain: &str) -> bool {
    let left = domain.trim().split('.').next().unwrap_or("");
    if left.len() < 14 || left.chars().any(char::is_whitespace) {
        return false;
    }
    let lower = left.to_ascii_lowercase();
    let mut counts = [0u32; 256];
    let bytes = lower.as_bytes();
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let n = bytes.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum();
    if entropy < 3.6 {
        return false;
    }
    let has_digit = lower.bytes().any(|b| b.is_ascii_digit());
    let distinct_consonants = lower
        .bytes()
        .filter(|b| {
            b.is_ascii_alphabetic() && !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y')
        })
        .collect::<BTreeSet<_>>()
        .len();
    has_digit || distinct_consonants >= 5
}

/// Host and path of a cleartext HTTP request at the start of a payload.
fn http_request(payload: &[u8]) -> Option<(String, String)> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    if !METHODS.iter().any(|method| payload.starts_with(method)) {
        return None;
    }
    let head = String::from_utf8_lossy(&payload[..payload.len().min(4096)]);
    let mut lines = head.split("\r\n");
    let path = lines.next()?.split(' ').nth(1)?.to_owned();
    let host = lines.take_while(|line| !line.is_empty()).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("host")
            .then(|| value.trim().to_owned())
    })?;
    (!host.is_empty() && host.len() <= 255).then_some((host, path))
}

struct TlsClientHello {
    sni: Option<String>,
    alpn: Option<String>,
    ja3: String,
    ja4: String,
}

fn is_grease(value: u16) -> bool {
    (value & 0x0F0F) == 0x0A0A && (value >> 8) == (value & 0xFF)
}

fn sha256_prefix_12(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(12);
    for byte in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn md5_hex(input: &str) -> String {
    let digest = Md5::digest(input.as_bytes());
    let mut out = String::with_capacity(32);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Server name, ALPN, JA3, and JA4 fingerprints from a TLS ClientHello payload.
fn tls_client_hello(payload: &[u8]) -> Option<TlsClientHello> {
    if payload.first() != Some(&0x16) || payload.get(1) != Some(&3) || payload.get(5) != Some(&1) {
        return None;
    }
    let legacy_version = be16(payload, 9)?;
    let mut position = 5 + 4 + 2 + 32;
    position += 1 + usize::from(*payload.get(position)?);

    let cipher_len = usize::from(be16(payload, position)?);
    position += 2;
    let cipher_bytes = payload.get(position..position.checked_add(cipher_len)?)?;
    if cipher_bytes.len() % 2 != 0 {
        return None;
    }
    let ciphers: Vec<u16> = cipher_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_be_bytes(*chunk))
        .filter(|value| !is_grease(*value))
        .collect();
    position += cipher_len;

    position += 1 + usize::from(*payload.get(position)?);
    let ext_len = usize::from(be16(payload, position)?);
    let end = position.checked_add(2 + ext_len)?.min(payload.len());
    position += 2;

    let mut sni: Option<String> = None;
    let mut alpn: Option<String> = None;
    let mut extensions = Vec::new();
    let mut curves = Vec::new();
    let mut point_formats = Vec::new();
    let mut sig_algs = Vec::new();
    let mut supported_version: Option<u16> = None;

    while position + 4 <= end {
        let kind = be16(payload, position)?;
        let length = usize::from(be16(payload, position + 2)?);
        let body = payload.get(position + 4..position + 4 + length)?;
        if !is_grease(kind) {
            extensions.push(kind);
            match kind {
                // Server Name Indication
                0x0000 if sni.is_none() && body.get(2) == Some(&0) => {
                    if let Some(name_length) = be16(body, 3).map(usize::from)
                        && let Some(name) = body.get(5..5 + name_length)
                        && name.iter().all(|byte| byte.is_ascii_graphic())
                    {
                        sni = Some(String::from_utf8_lossy(name).to_ascii_lowercase());
                    }
                }
                // Elliptic Curves / Supported Groups
                0x000A => {
                    if let Some(list_len) = be16(body, 0).map(usize::from)
                        && let Some(list) = body.get(2..2 + list_len)
                    {
                        for chunk in list.as_chunks::<2>().0 {
                            let group = u16::from_be_bytes(*chunk);
                            if !is_grease(group) {
                                curves.push(group);
                            }
                        }
                    }
                }
                // EC Point Formats
                0x000B => {
                    if let Some(&count) = body.first()
                        && let Some(formats) = body.get(1..1 + usize::from(count))
                    {
                        point_formats.extend_from_slice(formats);
                    }
                }
                // Signature Algorithms
                0x000D => {
                    if let Some(list_len) = be16(body, 0).map(usize::from)
                        && let Some(list) = body.get(2..2 + list_len)
                    {
                        for chunk in list.as_chunks::<2>().0 {
                            sig_algs.push(u16::from_be_bytes(*chunk));
                        }
                    }
                }
                // Application-Layer Protocol Negotiation
                0x0010 if alpn.is_none() => {
                    if let Some(list_len) = be16(body, 0).map(usize::from)
                        && let Some(list) = body.get(2..2 + list_len)
                        && let Some(&proto_len) = list.first()
                        && let Some(proto) = list.get(1..1 + usize::from(proto_len))
                        && proto.iter().all(|byte| byte.is_ascii_graphic())
                    {
                        alpn = Some(String::from_utf8_lossy(proto).into_owned());
                    }
                }
                // Supported Versions
                0x002B => {
                    if let Some(&list_len) = body.first()
                        && let Some(list) = body.get(1..1 + usize::from(list_len))
                    {
                        for chunk in list.as_chunks::<2>().0 {
                            let ver = u16::from_be_bytes(*chunk);
                            if !is_grease(ver) && supported_version.is_none_or(|cur| ver > cur) {
                                supported_version = Some(ver);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        position += 4 + length;
    }

    let join_dec = |values: &[u16]| -> String {
        values
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join("-")
    };
    let point_str = point_formats
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join("-");
    let ja3_raw = format!(
        "{legacy_version},{},{},{},{point_str}",
        join_dec(&ciphers),
        join_dec(&extensions),
        join_dec(&curves)
    );
    let ja3 = md5_hex(&ja3_raw);

    let ja4_ver = match supported_version.unwrap_or(legacy_version) {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    };
    let sni_flag = if sni.is_some() { 'd' } else { 'i' };
    let cipher_count = ciphers.len().min(99);
    let ext_count = extensions.len().min(99);
    let alpn_code = alpn
        .as_deref()
        .and_then(|value| {
            let bytes = value.as_bytes();
            let first = *bytes.first()?;
            let last = *bytes.last()?;
            (first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric())
                .then(|| format!("{}{}", first as char, last as char))
        })
        .unwrap_or_else(|| "00".to_owned());

    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let ja4_b = if sorted_ciphers.is_empty() {
        "000000000000".to_owned()
    } else {
        let joined = sorted_ciphers
            .iter()
            .map(|c| format!("{c:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        sha256_prefix_12(&joined)
    };

    let mut sorted_exts: Vec<u16> = extensions
        .iter()
        .copied()
        .filter(|ext| !matches!(*ext, 0x0000 | 0x0010))
        .collect();
    sorted_exts.sort_unstable();
    let exts_csv = sorted_exts
        .iter()
        .map(|ext| format!("{ext:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_c_input = if exts_csv.is_empty() && sig_algs.is_empty() {
        String::new()
    } else if sig_algs.is_empty() {
        exts_csv
    } else {
        let sigs_csv = sig_algs
            .iter()
            .map(|sig| format!("{sig:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        if exts_csv.is_empty() {
            sigs_csv
        } else {
            format!("{exts_csv}_{sigs_csv}")
        }
    };
    let ja4_c = if ja4_c_input.is_empty() {
        "000000000000".to_owned()
    } else {
        sha256_prefix_12(&ja4_c_input)
    };
    let ja4 =
        format!("t{ja4_ver}{sni_flag}{cipher_count:02}{ext_count:02}{alpn_code}_{ja4_b}_{ja4_c}");

    Some(TlsClientHello {
        sni,
        alpn,
        ja3,
        ja4,
    })
}

fn link_name(link: u32) -> String {
    match link {
        0 => "BSD loopback".to_owned(),
        1 => "Ethernet".to_owned(),
        12 | 14 | 101 => "raw IP".to_owned(),
        108 => "OpenBSD loopback".to_owned(),
        113 => "Linux cooked (SLL)".to_owned(),
        228 => "raw IPv4".to_owned(),
        229 => "raw IPv6".to_owned(),
        276 => "Linux cooked (SLL2)".to_owned(),
        other => format!("link type {other}"),
    }
}

/// Counts with a cap on distinct keys, so a crafted capture cannot grow
/// the maps without bound.
struct Counter<K: Ord> {
    counts: BTreeMap<K, usize>,
    truncated: bool,
}

impl<K: Ord + Clone> Counter<K> {
    fn new() -> Self {
        Self {
            counts: BTreeMap::new(),
            truncated: false,
        }
    }

    fn add(&mut self, key: K) {
        if let Some(count) = self.counts.get_mut(&key) {
            *count += 1;
        } else if self.counts.len() < MAX_TRACKED {
            self.counts.insert(key, 1);
        } else {
            self.truncated = true;
        }
    }

    fn top(&self, limit: usize) -> Vec<(K, usize)> {
        let mut entries: Vec<(K, usize)> = self
            .counts
            .iter()
            .map(|(key, count)| (key.clone(), *count))
            .collect();
        entries.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
        entries.truncate(limit);
        entries
    }
}

fn format_time(seconds: f64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(seconds as i64)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

pub(super) fn inspect(bytes: &[u8]) -> DocumentReport {
    let ng = bytes.starts_with(&[0x0A, 0x0D, 0x0D, 0x0A]);
    let mut report = DocumentReport::new(if ng {
        "Packet capture (pcapng)"
    } else {
        "Packet capture (pcap)"
    });
    report.notes.push(
        "packets are decoded to IP and TCP/UDP headers; DNS, HTTP and TLS fields are read \
         from single packets without stream reassembly"
            .to_owned(),
    );

    let mut packets = 0_usize;
    let mut captured = 0_usize;
    let mut decoded = 0_usize;
    let (mut first, mut last) = (f64::INFINITY, f64::NEG_INFINITY);
    let mut links = BTreeSet::new();
    let mut conversations = Counter::<(IpAddr, IpAddr)>::new();
    let mut services = Counter::<(&'static str, u16)>::new();
    let mut dns = Counter::<String>::new();
    let mut dns_txt = Counter::<String>::new();
    let mut doh_queries = Counter::<String>::new();
    let mut quic_initial = Counter::<String>::new();
    let mut proto_banners = Counter::<String>::new();
    let mut http_auth = Counter::<String>::new();
    let mut dns_tunnel_candidates = BTreeSet::<String>::new();
    let mut dga_candidates = BTreeSet::<String>::new();
    let mut http_hosts = Counter::<String>::new();
    let mut sni = Counter::<String>::new();
    let mut ja3 = Counter::<String>::new();
    let mut ja4 = Counter::<String>::new();
    let mut alpn = Counter::<String>::new();
    let mut addresses = BTreeSet::<IpAddr>::new();
    let mut urls = BTreeSet::<String>::new();
    let mut raw_ip_http = BTreeSet::<String>::new();
    let mut limit_reached = false;

    let mut visit = |packet: Packet<'_>| -> bool {
        if packets >= MAX_PACKETS {
            limit_reached = true;
            return false;
        }
        packets += 1;
        captured += packet.data.len();
        if let Some(time) = packet.time.filter(|time| time.is_finite() && *time > 0.0) {
            first = first.min(time);
            last = last.max(time);
        }
        links.insert(packet.link);
        let Some(segment) = network(packet.link, packet.data)
            .and_then(|(ethertype, data)| transport(ethertype, data))
        else {
            return true;
        };
        decoded += 1;
        let (low, high) = if segment.source <= segment.destination {
            (segment.source, segment.destination)
        } else {
            (segment.destination, segment.source)
        };
        conversations.add((low, high));
        for address in [segment.source, segment.destination] {
            if addresses.len() < MAX_TEXT_VALUES {
                addresses.insert(address);
            }
        }
        let Some((source_port, destination_port)) = segment.ports else {
            return true;
        };
        let name = if segment.protocol == 6 { "tcp" } else { "udp" };
        services.add((name, source_port.min(destination_port)));
        if segment.protocol == 17 && (source_port == 53 || destination_port == 53) {
            if let Some((name, qtype, max_label)) = dns_question(segment.payload) {
                if qtype == 16 {
                    dns_txt.add(name.clone());
                }
                if (max_label >= 32 || name.len() > 64) && dns_tunnel_candidates.len() < MAX_LISTED
                {
                    dns_tunnel_candidates.insert(name.clone());
                }
                if is_likely_dga_domain(&name) && dga_candidates.len() < MAX_LISTED {
                    dga_candidates.insert(name.clone());
                }
                dns.add(name);
            }
        } else if segment.protocol == 17 {
            if let Some(ver) = quic_initial_version(segment.payload) {
                quic_initial.add(format!(
                    "{}:{} -> {}:{} ({ver})",
                    segment.source, source_port, segment.destination, destination_port
                ));
            }
        } else if segment.protocol == 6 {
            if let Some((host, path)) = http_request(segment.payload) {
                if let Some(scheme) = http_auth_scheme(segment.payload) {
                    http_auth.add(format!("{scheme}@{host}"));
                }
                if let Some(qname) = doh_query(segment.payload, &path) {
                    doh_queries.add(qname.clone());
                    dns.add(qname);
                }
                let url = format!("http://{host}{path}");
                let bare = host
                    .rsplit_once(':')
                    .map_or(host.as_str(), |(name, _)| name);
                if bare.parse::<IpAddr>().is_ok() && raw_ip_http.len() < MAX_LISTED {
                    raw_ip_http.insert(url.clone());
                }
                if urls.len() < MAX_TEXT_VALUES {
                    urls.insert(url);
                }
                http_hosts.add(host);
            } else if let Some(hello) = tls_client_hello(segment.payload) {
                if let Some(name) = hello.sni {
                    sni.add(name);
                }
                if let Some(proto) = hello.alpn {
                    alpn.add(proto);
                }
                ja3.add(hello.ja3);
                ja4.add(hello.ja4);
            } else if let Some((kind_lbl, detail)) = raw_tcp_protocol(segment.payload) {
                proto_banners.add(format!("{kind_lbl}:{detail}"));
            }
        }
        true
    };
    let problem = if ng {
        pcapng(bytes, &mut visit)
    } else {
        classic(bytes, &mut visit)
    };

    if let Some(problem) = problem {
        report.notes.push(problem);
    }
    if limit_reached {
        report.notes.push(format!(
            "packet limit of {MAX_PACKETS} reached; later packets were not read"
        ));
    }
    report.property(
        "Link types",
        links
            .iter()
            .map(|link| link_name(*link))
            .collect::<Vec<_>>()
            .join(", "),
    );
    report.property("Packets", packets.to_string());
    report.property("Captured bytes", captured.to_string());
    report.property("IP packets decoded", decoded.to_string());
    if first.is_finite()
        && let (Some(start), Some(end)) = (format_time(first), format_time(last))
    {
        report.property("Time range (UTC)", format!("{start} to {end}"));
    }
    let listed = |entries: Vec<String>| entries.join(", ");
    if !conversations.counts.is_empty() {
        report.property(
            "Top conversations",
            listed(
                conversations
                    .top(MAX_TOP)
                    .into_iter()
                    .map(|((left, right), count)| format!("{left} <-> {right} x{count}"))
                    .collect(),
            ),
        );
    }
    if !services.counts.is_empty() {
        report.property(
            "Top service ports",
            listed(
                services
                    .top(MAX_TOP)
                    .into_iter()
                    .map(|((protocol, port), count)| format!("{protocol}/{port} x{count}"))
                    .collect(),
            ),
        );
    }
    for (label, counter) in [
        ("DNS queries", &dns),
        ("DNS TXT queries", &dns_txt),
        ("DoH queries", &doh_queries),
        ("HTTP hosts", &http_hosts),
        ("TLS server names", &sni),
        ("TLS ALPN protocols", &alpn),
        ("TLS JA3 fingerprints", &ja3),
        ("TLS JA4 fingerprints", &ja4),
        ("QUIC Initial packets", &quic_initial),
        ("HTTP Authorization headers", &http_auth),
        ("TCP protocol banners/proxies", &proto_banners),
    ] {
        if counter.counts.is_empty() {
            continue;
        }
        let names = counter
            .top(MAX_LISTED)
            .into_iter()
            .map(|(name, count)| format!("{name} x{count}"))
            .collect::<Vec<_>>();
        let more = counter.counts.len().saturating_sub(names.len());
        let suffix = if more > 0 || counter.truncated {
            format!(" (+{more} more)")
        } else {
            String::new()
        };
        report.property(label, format!("{}{suffix}", names.join(", ")));
    }
    if conversations.truncated || services.truncated {
        report.notes.push(format!(
            "only the first {MAX_TRACKED} distinct conversations and ports are counted"
        ));
    }
    for url in &raw_ip_http {
        report.suspicious_properties.push(format!(
            "cleartext HTTP request to an IP address host: {url}"
        ));
    }
    for name in &dns_tunnel_candidates {
        report.suspicious_properties.push(format!(
            "unusually long DNS query name/label (potential DNS tunneling): {name}"
        ));
    }
    for name in &dga_candidates {
        report.suspicious_properties.push(format!(
            "high-entropy DNS query name (potential DGA domain): {name}"
        ));
    }
    if !http_auth.counts.is_empty() {
        report
            .suspicious_properties
            .push("cleartext HTTP Authorization header observed".to_owned());
    }
    for banner in proto_banners.counts.keys() {
        let lower = banner.to_ascii_lowercase();
        if lower.starts_with("socks")
            || lower.starts_with("irc:")
            || lower.starts_with("ftp:pass")
            || lower.starts_with("smtp:auth")
        {
            report.suspicious_properties.push(format!(
                "suspicious cleartext or proxy protocol banner: {banner}"
            ));
        }
    }

    report.extra_text = dns
        .counts
        .into_keys()
        .chain(http_hosts.counts.into_keys())
        .chain(sni.counts.into_keys())
        .chain(urls)
        .chain(addresses.into_iter().map(|address| address.to_string()))
        .take(MAX_TEXT_VALUES * 2)
        .collect();
    report
}

#[cfg(test)]
mod tests {
    use super::{inspect, is_pcap};

    fn ipv4_udp(
        source: [u8; 4],
        destination: [u8; 4],
        ports: (u16, u16),
        payload: &[u8],
    ) -> Vec<u8> {
        let mut udp = Vec::new();
        udp.extend(ports.0.to_be_bytes());
        udp.extend(ports.1.to_be_bytes());
        udp.extend(((8 + payload.len()) as u16).to_be_bytes());
        udp.extend([0, 0]);
        udp.extend(payload);
        ipv4(17, source, destination, &udp)
    }

    fn ipv4_tcp(
        source: [u8; 4],
        destination: [u8; 4],
        ports: (u16, u16),
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::new();
        tcp.extend(ports.0.to_be_bytes());
        tcp.extend(ports.1.to_be_bytes());
        tcp.extend([0; 8]);
        tcp.extend([0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]);
        tcp.extend(payload);
        ipv4(6, source, destination, &tcp)
    }

    fn ipv4(protocol: u8, source: [u8; 4], destination: [u8; 4], body: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x45, 0];
        packet.extend(((20 + body.len()) as u16).to_be_bytes());
        packet.extend([0, 0, 0x40, 0, 64, protocol, 0, 0]);
        packet.extend(source);
        packet.extend(destination);
        packet.extend(body);
        packet
    }

    fn ethernet(packet: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x02; 12];
        frame.extend([0x08, 0x00]);
        frame.extend(packet);
        frame
    }

    fn dns_query(name: &str) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend(label.as_bytes());
        }
        message.extend([0, 0, 1, 0, 1]);
        message
    }

    fn client_hello(name: &str) -> Vec<u8> {
        let mut extension = Vec::new();
        extension.extend(((name.len() + 3) as u16).to_be_bytes());
        extension.push(0);
        extension.extend((name.len() as u16).to_be_bytes());
        extension.extend(name.as_bytes());
        let mut extensions = vec![0, 0];
        extensions.extend((extension.len() as u16).to_be_bytes());
        extensions.extend(extension);
        let mut hello = vec![3, 3];
        hello.extend([0; 32]);
        hello.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        hello.extend((extensions.len() as u16).to_be_bytes());
        hello.extend(extensions);
        let mut handshake = vec![1, 0];
        handshake.extend((hello.len() as u16).to_be_bytes());
        handshake.extend(hello);
        let mut record = vec![0x16, 3, 1];
        record.extend((handshake.len() as u16).to_be_bytes());
        record.extend(handshake);
        record
    }

    fn frames() -> Vec<Vec<u8>> {
        let client = [192, 0, 2, 10];
        vec![
            ethernet(&ipv4_udp(
                client,
                [192, 0, 2, 53],
                (50000, 53),
                &dns_query("update.example.net"),
            )),
            ethernet(&ipv4_tcp(
                client,
                [198, 51, 100, 7],
                (50001, 80),
                b"GET /payload.bin HTTP/1.1\r\nHost: 198.51.100.7\r\nUser-Agent: x\r\n\r\n",
            )),
            ethernet(&ipv4_tcp(
                client,
                [203, 0, 113, 5],
                (50002, 443),
                &client_hello("cdn.example.org"),
            )),
        ]
    }

    fn classic(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut file = vec![0xD4, 0xC3, 0xB2, 0xA1, 2, 0, 4, 0];
        file.extend([0; 8]);
        file.extend(65535u32.to_le_bytes());
        file.extend(1u32.to_le_bytes());
        for (index, frame) in frames.iter().enumerate() {
            file.extend((1_700_000_000u32 + index as u32).to_le_bytes());
            file.extend(250_000u32.to_le_bytes());
            file.extend((frame.len() as u32).to_le_bytes());
            file.extend((frame.len() as u32).to_le_bytes());
            file.extend(frame);
        }
        file
    }

    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let padded = body.len().div_ceil(4) * 4;
        let length = (12 + padded) as u32;
        let mut block = kind.to_le_bytes().to_vec();
        block.extend(length.to_le_bytes());
        block.extend(body);
        block.extend(vec![0; padded - body.len()]);
        block.extend(length.to_le_bytes());
        block
    }

    fn pcapng(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut section = 0x1A2B_3C4Du32.to_le_bytes().to_vec();
        section.extend([1, 0, 0, 0]);
        section.extend(u64::MAX.to_le_bytes());
        let mut file = block(0x0A0D_0D0A, &section);
        // Ethernet, snaplen 65535, if_tsresol = 10^-9.
        let mut interface = vec![1, 0, 0, 0];
        interface.extend(65535u32.to_le_bytes());
        interface.extend([9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
        file.extend(block(1, &interface));
        for frame in frames {
            let ticks = 1_700_000_000_000_000_000u64;
            let mut packet = 0u32.to_le_bytes().to_vec();
            packet.extend(((ticks >> 32) as u32).to_le_bytes());
            packet.extend((ticks as u32).to_le_bytes());
            packet.extend((frame.len() as u32).to_le_bytes());
            packet.extend((frame.len() as u32).to_le_bytes());
            packet.extend(frame);
            file.extend(block(6, &packet));
        }
        file
    }

    fn property<'a>(report: &'a crate::file_inspect::DocumentReport, name: &str) -> &'a str {
        report
            .properties
            .iter()
            .find(|property| property.name == name)
            .map(|property| property.value.as_str())
            .unwrap_or_else(|| panic!("missing {name}: {:?}", report.properties))
    }

    #[test]
    fn reads_classic_and_ng_captures_alike() {
        for (bytes, kind) in [(classic(&frames()), "pcap"), (pcapng(&frames()), "pcapng")] {
            assert!(is_pcap(&bytes), "{kind}");
            let report = inspect(&bytes);
            assert!(report.kind.contains(kind));
            assert_eq!(property(&report, "Packets"), "3", "{kind}");
            assert_eq!(property(&report, "IP packets decoded"), "3", "{kind}");
            assert_eq!(property(&report, "Link types"), "Ethernet");
            assert_eq!(property(&report, "DNS queries"), "update.example.net x1");
            assert_eq!(property(&report, "HTTP hosts"), "198.51.100.7 x1");
            assert_eq!(property(&report, "TLS server names"), "cdn.example.org x1");
            assert!(property(&report, "Top service ports").contains("tcp/443 x1"));
            assert!(property(&report, "Time range (UTC)").starts_with("2023-11-14T22:13:20Z"));
            assert_eq!(
                report.suspicious_properties,
                ["cleartext HTTP request to an IP address host: http://198.51.100.7/payload.bin"]
            );
            let text = report.analysis_text();
            for value in ["update.example.net", "cdn.example.org", "203.0.113.5"] {
                assert!(text.contains(value), "{kind}: {value}");
            }
        }
    }

    #[test]
    fn truncated_and_garbage_captures_are_noted() {
        let mut bytes = classic(&frames());
        bytes.truncate(bytes.len() - 10);
        let report = inspect(&bytes);
        assert_eq!(property(&report, "Packets"), "2");
        assert!(report.notes.iter().any(|note| note.contains("truncated")));

        let mut garbage = vec![0x0A, 0x0D, 0x0D, 0x0A];
        garbage.extend([0xFF; 64]);
        let report = inspect(&garbage);
        assert_eq!(property(&report, "Packets"), "0");
        assert!(!is_pcap(b"GIF89a"));
    }

    #[test]
    fn extracts_tls_ja3_ja4_and_alpn_with_grease_filtering() {
        let sni_name = b"c2.tls.example";
        let mut sni_ext = Vec::new();
        sni_ext.extend(((sni_name.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend((sni_name.len() as u16).to_be_bytes());
        sni_ext.extend(sni_name);

        let mut alpn_ext = Vec::new();
        alpn_ext.extend(3_u16.to_be_bytes());
        alpn_ext.push(2);
        alpn_ext.extend(b"h2");

        let mut extensions = Vec::new();
        // GREASE extension 0x1A1A (ignored in JA3/JA4)
        extensions.extend([0x1A, 0x1A, 0, 0]);
        // SNI (0x0000)
        extensions.extend(0x0000_u16.to_be_bytes());
        extensions.extend((sni_ext.len() as u16).to_be_bytes());
        extensions.extend(&sni_ext);
        // ALPN (0x0010)
        extensions.extend(0x0010_u16.to_be_bytes());
        extensions.extend((alpn_ext.len() as u16).to_be_bytes());
        extensions.extend(&alpn_ext);
        // Supported groups (0x000A): GREASE + x25519 (0x001D)
        extensions.extend([0x00, 0x0A, 0x00, 0x06, 0x00, 0x04, 0x2A, 0x2A, 0x00, 0x1D]);
        // EC point formats (0x000B): uncompressed (0)
        extensions.extend([0x00, 0x0B, 0x00, 0x02, 0x01, 0x00]);
        // Signature algorithms (0x000D): ecdsa_secp256r1_sha256 (0x0403)
        extensions.extend([0x00, 0x0D, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03]);
        // Supported versions (0x002B): GREASE + TLS 1.3 (0x0304)
        extensions.extend([0x00, 0x2B, 0x00, 0x05, 0x04, 0x3A, 0x3A, 0x03, 0x04]);

        let mut hello = vec![3, 3];
        hello.extend([0; 32]);
        // session id len = 0, cipher suites len = 4 (GREASE 0x0A0A + 0x1301)
        hello.extend([0, 0, 4, 0x0A, 0x0A, 0x13, 0x01, 1, 0]);
        hello.extend((extensions.len() as u16).to_be_bytes());
        hello.extend(extensions);

        let mut handshake = vec![1, 0];
        handshake.extend((hello.len() as u16).to_be_bytes());
        handshake.extend(hello);
        let mut record = vec![0x16, 3, 1];
        record.extend((handshake.len() as u16).to_be_bytes());
        record.extend(handshake);

        let frame = ethernet(&ipv4_tcp(
            [192, 0, 2, 10],
            [203, 0, 113, 9],
            (51000, 443),
            &record,
        ));
        let report = inspect(&classic(&[frame]));
        assert_eq!(property(&report, "TLS server names"), "c2.tls.example x1");
        assert_eq!(property(&report, "TLS ALPN protocols"), "h2 x1");

        // JA3 string: 771,4865,0-16-10-11-13-43,29,0
        let ja3_prop = property(&report, "TLS JA3 fingerprints");
        assert!(ja3_prop.ends_with(" x1"));
        assert_eq!(ja3_prop.trim_end_matches(" x1").len(), 32);

        // JA4 prefix: t13d0106h2_..._...
        let ja4_prop = property(&report, "TLS JA4 fingerprints");
        assert!(ja4_prop.starts_with("t13d0106h2_"), "{ja4_prop}");
        let parts: Vec<&str> = ja4_prop.trim_end_matches(" x1").split('_').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[1].len(), 12);
        assert_eq!(parts[2].len(), 12);
    }

    #[test]
    fn detects_quic_initial_dns_txt_and_long_dns_tunnel_candidates() {
        let mut quic_payload = vec![0xC0, 0x00, 0x00, 0x00, 0x01, 0x08];
        quic_payload.extend(vec![0xAA; 20]);
        let quic_frame = ethernet(&ipv4_udp(
            [192, 0, 2, 10],
            [203, 0, 113, 9],
            (51515, 443),
            &quic_payload,
        ));

        let long_label = "a".repeat(36);
        let mut dns_payload = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        dns_payload.push(long_label.len() as u8);
        dns_payload.extend(long_label.as_bytes());
        dns_payload.push(7);
        dns_payload.extend(b"example");
        dns_payload.push(0);
        // QTYPE=16 (TXT), QCLASS=1 (IN)
        dns_payload.extend(16_u16.to_be_bytes());
        dns_payload.extend(1_u16.to_be_bytes());
        let dns_frame = ethernet(&ipv4_udp(
            [192, 0, 2, 10],
            [192, 0, 2, 53],
            (52525, 53),
            &dns_payload,
        ));

        let report = inspect(&classic(&[quic_frame, dns_frame]));
        assert!(property(&report, "QUIC Initial packets").contains("QUICv1 Initial"));
        assert!(property(&report, "DNS TXT queries").contains(&format!("{long_label}.example")));
        assert!(
            report
                .suspicious_properties
                .iter()
                .any(|item| item.contains("potential DNS tunneling"))
        );
    }

    #[test]
    fn extracts_doh_ssh_smb_and_socks5_targets() {
        let doh = ethernet(&ipv4_tcp(
            [192, 0, 2, 10],
            [203, 0, 113, 9],
            (51001, 443),
            b"GET /dns-query?name=doh.c2.example&type=A HTTP/1.1\r\nHost: dns.google\r\n\r\n",
        ));
        let ssh = ethernet(&ipv4_tcp(
            [192, 0, 2, 10],
            [203, 0, 113, 9],
            (51002, 22),
            b"SSH-2.0-OpenSSH_9.6\r\n",
        ));
        let socks5 = ethernet(&ipv4_tcp(
            [192, 0, 2, 10],
            [203, 0, 113, 9],
            (51003, 1080),
            &[
                0x05, 0x01, 0x00, 0x03, 7, b't', b'o', b'r', b'.', b'n', b'e', b't', 0x01, 0xBB,
            ],
        ));
        let smb = ethernet(&ipv4_tcp(
            [192, 0, 2, 10],
            [203, 0, 113, 9],
            (51004, 445),
            &[0x00, 0x00, 0x00, 0x10, 0xfe, b'S', b'M', b'B', 0x40, 0x00],
        ));
        let report = inspect(&classic(&[doh, ssh, socks5, smb]));
        assert!(property(&report, "DoH queries").contains("doh.c2.example"));
        assert!(
            property(&report, "TCP protocol banners/proxies").contains("ssh:SSH-2.0-OpenSSH_9.6")
        );
        assert!(
            property(&report, "TCP protocol banners/proxies").contains("socks:socks5:tor.net:443")
        );
        assert!(property(&report, "TCP protocol banners/proxies").contains("smb:SMB2/3"));
    }

    #[test]
    fn detects_http_auth_cleartext_ftp_irc_and_dga_dns() {
        let http = ethernet(&ipv4_tcp(
            [192, 0, 2, 10],
            [203, 0, 113, 9],
            (52001, 80),
            b"GET /secret HTTP/1.1\r\nHost: login.example\r\nAuthorization: Bearer tok123\r\n\r\n",
        ));
        let ftp = ethernet(&ipv4_tcp(
            [192, 0, 2, 10],
            [203, 0, 113, 9],
            (52002, 21),
            b"PASS supersecret\r\n",
        ));
        let irc = ethernet(&ipv4_tcp(
            [192, 0, 2, 10],
            [203, 0, 113, 9],
            (52003, 6667),
            b"JOIN #botnet\r\n",
        ));
        let mut dns_payload = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 18,
        ];
        dns_payload.extend_from_slice(b"xk9q2m7v4p8z3n6w1r");
        dns_payload.extend_from_slice(&[3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        let dns = ethernet(&ipv4_udp(
            [192, 0, 2, 10],
            [8, 8, 8, 8],
            (52004, 53),
            &dns_payload,
        ));

        let report = inspect(&classic(&[http, ftp, irc, dns]));
        assert!(property(&report, "HTTP Authorization headers").contains("Bearer@login.example"));
        let banners = property(&report, "TCP protocol banners/proxies");
        assert!(banners.contains("ftp:PASS <redacted>"), "{banners}");
        assert!(banners.contains("irc:JOIN #botnet"), "{banners}");
        assert!(
            report
                .suspicious_properties
                .iter()
                .any(|p| p.contains("potential DGA domain") && p.contains("xk9q2m7v4p8z3n6w1r.com")),
            "{:?}",
            report.suspicious_properties
        );
        assert!(
            report
                .suspicious_properties
                .iter()
                .any(|p| p.contains("irc:JOIN #botnet")),
            "{:?}",
            report.suspicious_properties
        );
    }
}
