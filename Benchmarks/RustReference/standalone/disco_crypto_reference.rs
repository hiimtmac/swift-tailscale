// Development-only oracle: pinned ts_disco_protocol and its crypto_box dependency.
use crypto_box::aead::Aead;
use std::io::{self, BufRead};
use ts_disco_protocol::{Header, Packet};
use ts_keys::{DiscoPrivateKey, DiscoPublicKey, Export};
use zerocopy::IntoBytes;

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        let secret =
            Export::<DiscoPrivateKey>::from_bytes(unhex(fields[1]).try_into().unwrap()).import();
        match fields[0] {
            "seal" => {
                let peer = DiscoPublicKey::from_bytes(unhex(fields[2]).try_into().unwrap());
                let nonce: [u8; 24] = unhex(fields[3]).try_into().unwrap();
                let bx = crypto_box::SalsaBox::new(&peer.to_crypto_box(), &secret.to_crypto_box());
                let sealed = bx
                    .encrypt(&nonce.into(), unhex(fields[4]).as_slice())
                    .unwrap();
                let mut packet = Header::new(secret.public_key(), nonce).as_bytes().to_vec();
                packet.extend_from_slice(&sealed);
                println!("{}", hex(&packet));
            }
            "open" => {
                let mut bytes = unhex(fields[2]);
                match Packet::from_encrypted_bytes_mut(&mut bytes)
                    .and_then(|packet| packet.decrypt_in_place(&secret))
                {
                    Ok(packet) => println!("{}", hex(&packet.as_bytes()[78..])),
                    Err(error) => println!("error:{error:?}"),
                }
            }
            "public" => println!("{}", hex(secret.public_key().as_bytes())),
            _ => panic!("unknown operation"),
        }
    }
}
