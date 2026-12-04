use std::io::{self, BufRead};
use ts_disco_protocol::{CallMeMaybe, Header, MessageType, Packet, Ping, Plaintext, Pong};
use zerocopy::{FromBytes, IntoBytes};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let text = line.unwrap();
        let bytes: Vec<u8> = text
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let mut storage = vec![0; 78];
        storage.extend_from_slice(&bytes);
        let packet = Packet::<Plaintext>::ref_from_bytes(&storage).unwrap();
        if packet.validate().is_err() {
            println!("error");
            continue;
        }
        match packet.ty() {
            Some(MessageType::Ping) => match packet.as_msg::<Ping>() {
                Some(p) => println!(
                    "ping,{},{},{}",
                    hex(&p.tx_id),
                    hex(p.node_key.as_bytes()),
                    p.padding.len()
                ),
                None => println!("error"),
            },
            Some(MessageType::Pong) => match packet.as_msg::<Pong>() {
                Some(p) => println!(
                    "pong,{},{},{}",
                    hex(&p.tx_id),
                    hex(&p.src.addr_v6().octets()),
                    p.src.port()
                ),
                None => println!("error"),
            },
            Some(MessageType::CallMeMaybe) => match packet.as_msg::<CallMeMaybe>() {
                Some(p) => println!("cmm,{}", hex(p.as_bytes())),
                None => println!("error"),
            },
            _ => println!("error"),
        }
    }
    assert_eq!(Packet::size_for_message(Ping::size_with_padding(0)), 124);
    let header = Header::new(ts_keys::DiscoPublicKey::from_bytes([7; 32]), [8; 24]);
    assert_eq!(header.as_bytes().len(), 62);
}
