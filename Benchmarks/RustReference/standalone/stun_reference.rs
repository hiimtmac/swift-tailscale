use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let text = line.unwrap();
        let request = text.starts_with("request:");
        let bytes: Vec<u8> = text
            .strip_prefix("request:")
            .unwrap_or(&text)
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        if request {
            let id: [u8; 12] = bytes.try_into().unwrap();
            let message = stun_rs::StunMessageBuilder::new(
                stun_rs::methods::BINDING,
                stun_rs::MessageClass::Request,
            )
            .with_transaction_id(stun_rs::TransactionId::from(id))
            .with_attribute(stun_rs::attributes::stun::Software::new("tailnode").unwrap())
            .with_attribute(stun_rs::attributes::stun::Fingerprint::default())
            .build();
            let mut output = bytes::BytesMut::zeroed(128);
            let n = stun_rs::MessageEncoderBuilder::default()
                .build()
                .encode(&mut output, &message)
                .unwrap();
            println!(
                "{}",
                output[..n]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            continue;
        }
        match ts_netcheck::stun::try_decode(&bytes) {
            Some((tx, addr)) => println!(
                "{},{}",
                tx.as_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                addr
            ),
            None => println!("error"),
        }
    }
}
