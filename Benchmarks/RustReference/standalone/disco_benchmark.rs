#[path = "../benches/support/mod.rs"]
mod support;
use ts_disco_protocol::{CallMeMaybe, Endpoint, Header, Ping, Pong};
use zerocopy::{FromBytes, IntoBytes};

#[inline(never)]
fn read(bytes: &[u8], kind: usize) -> usize {
    if (1..=3).contains(&kind) {
        assert_eq!(bytes[0], kind as u8);
        assert_eq!(bytes[1], 0);
    }
    match kind {
        0 => {
            Header::from_bytes(bytes).unwrap();
            usize::from(bytes[6]) + usize::from(bytes[61])
        }
        1 => {
            let p = Ping::ref_from_bytes(&bytes[2..]).unwrap();
            usize::from(p.tx_id[0]) + usize::from(p.node_key.as_bytes()[0]) + p.padding.len()
        }
        2 => {
            let p = Pong::ref_from_bytes(&bytes[2..]).unwrap();
            usize::from(p.tx_id[0])
                + usize::from(p.src.addr_v6().octets()[0])
                + usize::from(p.src.port())
        }
        3 => {
            let p = CallMeMaybe::ref_from_bytes(&bytes[2..]).unwrap();
            p.endpoints.len()
                + p.endpoints
                    .iter()
                    .map(|e| usize::from(e.port()) + usize::from(e.addr_v6().octets()[0]))
                    .sum::<usize>()
        }
        _ => {
            let p = ts_disco_protocol::Packet::from_encrypted_bytes(bytes).unwrap();
            usize::from(p.sender_pubkey().as_bytes()[0])
                + usize::from(bytes[62])
                + p.payload_bytes().len()
        }
    }
}

#[inline(never)]
fn checksum(bytes: &[u8]) -> usize {
    bytes.len() + bytes.iter().map(|b| usize::from(*b)).sum::<usize>()
}

#[inline(never)]
fn write(kind: usize) -> usize {
    let header = Header::new(ts_keys::DiscoPublicKey::from_bytes([9; 32]), [8; 24]);
    let endpoint = Endpoint::from_socket_addr(std::net::SocketAddr::new(
        std::net::IpAddr::V6(std::net::Ipv6Addr::from([7; 16])),
        1234,
    ));
    let mut storage = [0u8; 146];
    let len = match kind {
        0 => 62,
        1 => 78,
        2 => 32,
        3 => 146,
        _ => 110,
    };
    let bytes = &mut storage[..len];
    match kind {
        0 => {
            header.write_to(bytes).unwrap();
        }
        1 => {
            bytes[0] = 1;
            let p = Ping::mut_from_bytes(&mut bytes[2..]).unwrap();
            p.tx_id = [7; 12];
            p.node_key = ts_keys::NodePublicKey::from_bytes([9; 32]);
            p.padding.fill(0);
        }
        2 => {
            bytes[0] = 2;
            Pong {
                tx_id: [7; 12],
                src: endpoint,
            }
            .write_to(&mut bytes[2..])
            .unwrap();
        }
        3 => {
            bytes[0] = 3;
            let p = CallMeMaybe::mut_from_bytes(&mut bytes[2..]).unwrap();
            p.endpoints.fill(endpoint);
        }
        _ => {
            header.write_to(&mut bytes[..62]).unwrap();
            bytes[62..].fill(7);
        }
    }
    checksum(std::hint::black_box(bytes))
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--controls")
        || std::env::var("SWIFT_TAILSCALE_ALLOCATION_WORKLOAD")
            .is_ok_and(|name| name.starts_with("discoControl."))
    {
        support::run("discoControl.selector64", 192, || {
            (0..64).map(|_| std::hint::black_box(3usize)).sum()
        });
        let input = [7; 146];
        support::run("discoControl.checksum146x64", 74752, || {
            (0..64)
                .map(|_| checksum(&input[..std::hint::black_box(146)]))
                .sum()
        });
        return;
    }
    let header = Header::new(ts_keys::DiscoPublicKey::from_bytes([9; 32]), [8; 24])
        .as_bytes()
        .to_vec();
    let mut endpoint = vec![7; 16];
    endpoint.extend_from_slice(&[4, 210]);
    let mut ping = vec![1, 0];
    ping.extend_from_slice(&[7; 12]);
    ping.extend_from_slice(&[9; 32]);
    ping.extend_from_slice(&[0; 32]);
    let mut pong = vec![2, 0];
    pong.extend_from_slice(&[7; 12]);
    pong.extend_from_slice(&endpoint);
    let mut cmm = vec![3, 0];
    for _ in 0..8 {
        cmm.extend_from_slice(&endpoint);
    }
    let mut packet = header.clone();
    packet.extend_from_slice(&[7; 48]);
    for (kind, (name, input)) in ["header", "ping32", "pong", "callMeMaybe8", "packet32"]
        .into_iter()
        .zip([header, ping, pong, cmm, packet])
        .enumerate()
    {
        let expected_write = input.len() + input.iter().map(|b| usize::from(*b)).sum::<usize>();
        assert_eq!(write(kind), expected_write);
        for writing in [false, true] {
            let name = format!("disco.{name}.{}64", if writing { "write" } else { "read" });
            let checksum = 64
                * if writing {
                    expected_write
                } else {
                    read(&input, kind)
                };
            support::run(&name, checksum, || {
                let mut total = 0;
                for _ in 0..64 {
                    total += if writing {
                        write(std::hint::black_box(kind))
                    } else {
                        read(&input, std::hint::black_box(kind))
                    };
                }
                total
            });
        }
    }
}
