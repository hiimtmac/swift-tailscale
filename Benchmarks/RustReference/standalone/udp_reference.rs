// Focused UDP behavior probe for tailscale-rs 0d41a6ff725c.
// smoltcp 0.14.0 uses the explicit native-std build workaround. No Swift linkage.
#![forbid(unsafe_code)]
use std::{io::{self, BufRead}, num::NonZeroUsize};
use bytes::Bytes;
use ts_netstack_smoltcp::{netcore, smoltcp, flume};
use smoltcp::{phy::Medium, time::Instant, iface::SocketHandle};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
}
fn hex(s: &[u8]) -> String { s.iter().map(|b| format!("{b:02x}")).collect() }
fn request(core: &mut netcore::Netstack, handle: Option<SocketHandle>, cmd: netcore::udp::Command) -> Option<netcore::Response> {
    let (tx, rx) = flume::bounded(1);
    core.process_one_cmd(netcore::Request { command: cmd.into(), handle, resp: tx, complete_if_channel_dropped: false });
    rx.try_recv().ok()
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let f: Vec<_> = line.split('|').collect();
        assert_eq!(f.len(), 10);
        let mut config = netcore::Config::default();
        config.mtu = f[1].parse().unwrap();
        config.udp_buffer_size = f[3].parse().unwrap();
        config.udp_message_count = f[4].parse().unwrap();
        let mut core = netcore::Netstack::new(config.clone(), Instant::ZERO);
        assert!(core.direct_set_ips(f[2].split(',').filter(|s| !s.is_empty()).map(|s| s.parse().unwrap())));
        let (local, remote) = netcore::Pipe::unbounded();
        let mut device = netcore::PipeDev { pipe: local, mtu: config.mtu, medium: Medium::Ip };
        let mut handles = Vec::new();
        for endpoint in f[5].split(',') {
            let response = request(&mut core, None, netcore::udp::Command::Bind { endpoint: endpoint.parse().unwrap() });
            let Some(netcore::Response::Udp(netcore::udp::Response::Bound { handle, .. })) = response else { panic!("bind") };
            handles.push(handle);
        }
        if f[9] != "-" {
            let (tx, rx) = flume::bounded(1);
            core.process_one_cmd(netcore::Request { command: netcore::raw::Command::Open {
                ip_version: if f[9] == "4" { smoltcp::wire::IpVersion::Ipv4 } else { smoltcp::wire::IpVersion::Ipv6 },
                protocol: smoltcp::wire::IpProtocol::Udp,
            }.into(), handle: None, resp: tx, complete_if_channel_dropped: false });
            assert!(matches!(rx.recv().unwrap(), netcore::Response::Raw(_)));
        }
        for packet in f[6].split(',').filter(|s| !s.is_empty()) {
            remote.tx.send(Bytes::from(unhex(packet))).unwrap();
            core.poll_device_io(Instant::ZERO, &mut device);
        }
        let mut sends = Vec::new();
        for command in f[7].split(';').filter(|s| !s.is_empty()) {
            let parts: Vec<_> = command.split(',').collect();
            let response = request(&mut core, Some(handles[parts[0].parse::<usize>().unwrap()]), netcore::udp::Command::Send {
                endpoint: parts[1].parse().unwrap(), buf: Bytes::from(unhex(parts[2])),
            });
            let value = match response {
                Some(netcore::Response::Ok) => "ok",
                Some(netcore::Response::Error(e)) if e == netcore::Error::wrong_ip_version() => "family",
                Some(netcore::Response::Error(e)) if e == netcore::Error::big_packet() => "large",
                Some(netcore::Response::Error(e)) if e == netcore::Error::unaddressable() => "address",
                None => "blocked",
                _ => panic!("response"),
            };
            sends.push(value);
            for _ in 0..64 { core.poll_device_io(Instant::ZERO, &mut device); }
        }
        let output: Vec<_> = remote.rx.try_iter().map(|p| hex(&p)).collect();
        let mut received = Vec::new();
        for (index, handle) in handles.iter().enumerate() {
            loop {
                let response = request(&mut core, Some(*handle), netcore::udp::Command::Recv { max_len: NonZeroUsize::new(f[8].parse().unwrap()) });
                let Some(netcore::Response::Udp(netcore::udp::Response::RecvFrom { buf, remote, truncated })) = response else { break };
                received.push(format!("{index},{remote},{},{}", truncated.unwrap_or(0), hex(&buf)));
            }
        }
        println!("{}|{}|{}|{}", f[0], sends.join(","), output.join(","), received.join(";"));
    }
}
