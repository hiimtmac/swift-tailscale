// Reference harness for ts_netstack_smoltcp selected by upstream.json.
// Request cancellation field adapted at tailscale-rs f75435f.
// Development-only: no Swift target builds or links this executable.
#![forbid(unsafe_code)]
use std::io::{self, BufRead};
use bytes::Bytes;
use ts_netstack_smoltcp::{netcore, smoltcp};
use smoltcp::{phy::Medium, time::Instant, wire::{IpProtocol, IpVersion}};

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn hex(s: &[u8]) -> String {
    s.iter().map(|b| format!("{b:02x}")).collect()
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        if line.starts_with('#') || line.is_empty() { continue; }
        let fields: Vec<_> = line.split('|').collect();
        assert_eq!(fields.len(), 5);
        let mut config = netcore::Config::default();
        config.mtu = fields[1].parse().unwrap();
        let mut core = netcore::Netstack::new(config.clone(), Instant::ZERO);
        assert!(core.direct_set_ips(fields[2].split(',').filter(|s| !s.is_empty()).map(|s| s.parse().unwrap())));
        let (local, remote) = netcore::Pipe::unbounded();
        let mut device = netcore::PipeDev { pipe: local, mtu: config.mtu, medium: Medium::Ip };
        let handle = if fields[3] == "-" { None } else {
            let parts: Vec<_> = fields[3].trim_start_matches("tx").split(':').collect();
            let (tx, rx) = ts_netstack_smoltcp::flume::bounded(1);
            core.process_one_cmd(netcore::Request {
                command: netcore::raw::Command::Open {
                    ip_version: if parts[0] == "4" { IpVersion::Ipv4 } else { IpVersion::Ipv6 },
                    protocol: IpProtocol::from(parts[1].parse::<u8>().unwrap()),
                }.into(), handle: None, resp: tx, complete_if_channel_dropped: false,
            });
            let netcore::Response::Raw(netcore::raw::Response::Opened { handle }) = rx.recv().unwrap() else { panic!() };
            Some(handle)
        };
        for packet in fields[4].split(',') {
            if fields[3].starts_with("tx") {
                let (tx, rx) = ts_netstack_smoltcp::flume::bounded(1);
                core.process_one_cmd(netcore::Request {
                    command: netcore::raw::Command::Send { buf: Bytes::from(unhex(packet)) }.into(),
                    handle, resp: tx, complete_if_channel_dropped: false,
                });
                assert!(matches!(rx.recv().unwrap(), netcore::Response::Ok));
            } else {
                remote.tx.send(Bytes::from(unhex(packet))).unwrap();
            }
            core.poll_device_io(Instant::ZERO, &mut device);
            // Drain remaining fragments as the asynchronous runner's immediate
            // poll deadline would. The number is bounded by these small fixtures.
            for _ in 0..32 { core.poll_device_io(Instant::ZERO, &mut device); }
        }
        let packets: Vec<_> = remote.rx.try_iter().map(|p| hex(&p)).collect();
        let mut captured = Vec::new();
        if let Some(handle) = handle {
            loop {
                let (tx, rx) = ts_netstack_smoltcp::flume::bounded(1);
                core.process_one_cmd(netcore::Request {
                    command: netcore::raw::Command::Recv { max_len: None }.into(),
                    handle: Some(handle), resp: tx, complete_if_channel_dropped: false,
                });
                let Ok(netcore::Response::Raw(netcore::raw::Response::Recv { buf, .. })) = rx.try_recv() else { break };
                captured.push(hex(&buf));
            }
        }
        println!("{}|{}|{}", fields[0], packets.join(","), captured.join(","));
    }
}
