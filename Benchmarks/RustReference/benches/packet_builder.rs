// Reference: etherparse 0.19.0.
use etherparse::*;
use std::hint::black_box;
mod support;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fixtures() {
    println!("// Generated from etherparse 0.19.0 src/packet_builder.rs.");
    println!(
        "// Used by tailscale-rs v0.6.1. Regenerate: scripts/references/fixtures.py write wire-packet-builder"
    );
    println!("// kind | IP input | transport input | payload | complete Rust packet");
    println!("let packetBuilderReferenceCases = \"\"\"");
    for kind in 0..9 {
        for i in 0..256usize {
            let v4 = matches!(kind, 0 | 2 | 4 | 6);
            let n = [0, 1, 2, 3, 7, 31, 64, 255][i % 8];
            let mut payload: Vec<u8> = (0..n).map(|j| (i * 17 + j * 31) as u8).collect();
            let ip = if v4 {
                let mut h =
                    Ipv4Header::new(777, i as u8, 253.into(), [13, 14, 15, 16], [17, 18, 19, 20])
                        .unwrap();
                h.dscp = ((i % 64) as u8).try_into().unwrap();
                h.ecn = ((i % 4) as u8).try_into().unwrap();
                h.identification = (i * 511) as u16;
                h.dont_fragment = i & 1 != 0;
                h.more_fragments = i & 2 != 0;
                h.fragment_offset = ((i * 63 % 8192) as u16).try_into().unwrap();
                h.options = vec![i as u8; i % 11 * 4].as_slice().try_into().unwrap();
                IpHeaders::Ipv4(h, Default::default())
            } else {
                IpHeaders::Ipv6(
                    Ipv6Header {
                        traffic_class: (i * 17) as u8,
                        flow_label: ((i * 8191 % 1048576) as u32).try_into().unwrap(),
                        payload_length: 777,
                        next_header: 253.into(),
                        hop_limit: i as u8,
                        source: [0x11; 16],
                        destination: [0x22; 16],
                    },
                    Default::default(),
                )
            };
            let input_ip = match &ip {
                IpHeaders::Ipv4(h, _) => h.to_bytes().to_vec(),
                IpHeaders::Ipv6(h, _) => h.to_bytes().to_vec(),
            };
            let b = PacketBuilder::ip(ip);
            let mut output = Vec::new();
            let mut transport = Vec::new();
            match kind {
                0 | 1 => b.write(&mut output, 200.into(), &payload).unwrap(),
                2 | 3 => {
                    let h = UdpHeader {
                        source_port: (i * 257) as u16,
                        destination_port: (65535 - i * 17) as u16,
                        length: 333,
                        checksum: 123,
                    };
                    transport = h.to_bytes().to_vec();
                    b.udp(h.source_port, h.destination_port)
                        .write(&mut output, &payload)
                        .unwrap();
                }
                4 | 5 => {
                    let mut h = TcpHeader::new(
                        (i * 257) as u16,
                        (65535 - i * 17) as u16,
                        (i * 0x01010101) as u32,
                        (i * 511) as u16,
                    );
                    h.acknowledgment_number = !(i as u32);
                    h.urgent_pointer = (i * 129) as u16;
                    h.ns = i & 1 != 0;
                    h.fin = i & 2 != 0;
                    h.syn = i & 4 != 0;
                    h.rst = i & 8 != 0;
                    h.psh = i & 16 != 0;
                    h.ack = i & 32 != 0;
                    h.urg = i & 64 != 0;
                    h.ece = i & 1 == 0;
                    h.cwr = i & 2 == 0;
                    h.set_options_raw(&vec![i as u8; i % 41]).unwrap();
                    h.checksum = 123;
                    transport = h.to_bytes().to_vec();
                    b.tcp_header(h).write(&mut output, &payload).unwrap();
                }
                6 | 7 => {
                    let types = [0, 3, 5, 8, 11, 12, 13, 14, 255];
                    let t = types[i % types.len()];
                    let code = match t {
                        0 | 8 | 13 | 14 => 0,
                        3 => (i / 9 % 16) as u8,
                        5 => (i / 9 % 4) as u8,
                        11 => (i / 9 % 2) as u8,
                        12 => (i / 9 % 3) as u8,
                        _ => i as u8,
                    };
                    transport = vec![t, code, 0, 0, i as u8, 2, 3, 4];
                    if t == 13 || t == 14 {
                        transport.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
                        payload.clear();
                    }
                    let ty = Icmpv4Slice::from_slice(&transport).unwrap().icmp_type();
                    b.icmpv4(ty).write(&mut output, &payload).unwrap();
                }
                _ => {
                    let types = [1, 2, 3, 4, 128, 129, 135, 136, 255];
                    let t = types[i % types.len()];
                    let code = match t {
                        1 => (i / 9 % 7) as u8,
                        3 => (i / 9 % 2) as u8,
                        4 => (i / 9 % 11) as u8,
                        255 => i as u8,
                        _ => 0,
                    };
                    transport = vec![t, code, 0, 0, (i * 17) as u8, 2, 3, 4];
                    let ty = Icmpv6Slice::from_slice(&transport).unwrap().icmp_type();
                    b.icmpv6(ty).write(&mut output, &payload).unwrap();
                }
            }
            println!(
                "{kind}|{}|{}|{}|{}",
                hex(&input_ip),
                hex(&transport),
                hex(&payload),
                hex(&output)
            );
        }
    }
    println!("\"\"\"");
}

#[inline(never)]
fn observe(bytes: &[u8]) -> usize {
    bytes.iter().map(|&b| b as usize).sum::<usize>() + bytes.len()
}

fn batch(kind: &str, payload: &[u8]) -> usize {
    let mut total = 0;
    let mut storage = [0u8; 1400];
    for i in 0..256u16 {
        let mut output = &mut storage[..];
        match kind {
            "udp4" => PacketBuilder::ipv4([13, 14, 15, 16], [17, 18, 19, 20], 64)
                .udp(i, 443)
                .write(&mut output, payload)
                .unwrap(),
            "tcp6" => {
                let mut tcp = TcpHeader::new(i, 443, 0x12345678, 4096);
                tcp.ack = true;
                tcp.acknowledgment_number = 0x87654321;
                PacketBuilder::ipv6([0x11; 16], [0x22; 16], 64)
                    .tcp_header(tcp)
                    .write(&mut output, payload)
                    .unwrap();
            }
            "icmp4" => PacketBuilder::ipv4([13, 14, 15, 16], [17, 18, 19, 20], 64)
                .icmpv4_echo_request(i, 7)
                .write(&mut output, payload)
                .unwrap(),
            "icmp6" => PacketBuilder::ipv6([0x11; 16], [0x22; 16], 64)
                .icmpv6_echo_request(i, 7)
                .write(&mut output, payload)
                .unwrap(),
            _ => PacketBuilder::ipv6([0x11; 16], [0x22; 16], 64)
                .write(&mut output, 200.into(), payload)
                .unwrap(),
        }
        let length = 1400 - output.len();
        total += observe(&storage[..length]);
        black_box(total);
    }
    total
}

fn main() {
    if std::env::args().any(|a| a == "--fixtures") {
        fixtures();
        return;
    }
    for (kind, n) in [
        ("udp4", 32),
        ("udp4", 1280),
        ("tcp6", 32),
        ("tcp6", 1280),
        ("icmp4", 32),
        ("icmp6", 1280),
        ("raw6", 1280),
    ] {
        let payload: Vec<u8> = (0..n).map(|i| (i * 31 + 17) as u8).collect();
        let expected = match (kind, n) {
            ("udp4", 32) => 1368201,
            ("udp4", 1280) => 42456351,
            ("tcp6", 32) => 1625367,
            ("tcp6", 1280) => 42714765,
            ("icmp4", 32) => 1328610,
            ("icmp6", 1280) => 42528348,
            _ => 42419456,
        };
        support::run(&format!("builder.{kind}.{n}"), expected, || {
            batch(kind, &payload)
        });
    }
}
