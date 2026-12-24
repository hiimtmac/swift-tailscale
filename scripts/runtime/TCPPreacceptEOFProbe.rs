// Project-authored pre-accept EOF check. At tailscale-rs 0d41a6ff725c through f75435f an
// unaccepted CLOSE_WAIT connection was never accepted (the 16.15 defect); from a2a56c4 (#475)
// both accept orderings must deliver the buffered request and EOF, like Swift.
// Uses the public command interface; no reference checkout changes or Swift linkage.
#![forbid(unsafe_code)]
use bytes::Bytes;
use smoltcp::{iface::SocketHandle, phy::Medium, time::Instant};
use std::net::SocketAddr;
use ts_netstack_smoltcp::{flume, netcore, smoltcp};

fn request(
    core: &mut netcore::Netstack,
    handle: Option<SocketHandle>,
    command: impl Into<netcore::Command>,
) -> flume::Receiver<netcore::Response> {
    let (resp, rx) = flume::bounded(1);
    core.process_one_cmd(netcore::Request {
        command: command.into(),
        handle,
        resp,
        complete_if_channel_dropped: false,
    });
    rx
}

fn pump(
    client: &mut netcore::Netstack,
    server: &mut netcore::Netstack,
    client_device: &mut netcore::PipeDev,
    server_device: &mut netcore::PipeDev,
) {
    for _ in 0..64 {
        client.poll_device_io(Instant::ZERO, client_device);
        server.poll_device_io(Instant::ZERO, server_device);
    }
}

fn main() {
    for ipv6 in [false, true] {
        for accept_before_fin in [true, false] {
            let local: SocketAddr = if ipv6 {
                "[fd00::1]:8000"
            } else {
                "100.64.0.1:8000"
            }
            .parse()
            .unwrap();
            let remote: SocketAddr = if ipv6 {
                "[fd00::2]:49500"
            } else {
                "100.64.0.2:49500"
            }
            .parse()
            .unwrap();
            let config = netcore::Config::default();
            let mut client = netcore::Netstack::new(config.clone(), Instant::ZERO);
            let mut server = netcore::Netstack::new(config.clone(), Instant::ZERO);
            assert!(client.direct_set_ips([remote.ip()]));
            assert!(server.direct_set_ips([local.ip()]));
            let (cp, sp) = netcore::Pipe::unbounded();
            let mut cd = netcore::PipeDev {
                pipe: cp,
                mtu: config.mtu,
                medium: Medium::Ip,
            };
            let mut sd = netcore::PipeDev {
                pipe: sp,
                mtu: config.mtu,
                medium: Medium::Ip,
            };
            let listener = request(
                &mut server,
                None,
                netcore::tcp::listen::Command::Listen {
                    local_endpoint: local,
                },
            )
            .try_recv()
            .unwrap();
            let netcore::Response::TcpListen(netcore::tcp::listen::Response::Listening {
                handle: listener,
            }) = listener
            else {
                panic!("listen failed")
            };
            let connected = request(
                &mut client,
                None,
                netcore::tcp::stream::Command::Connect {
                    local_endpoint: remote,
                    remote_endpoint: local,
                },
            );
            pump(&mut client, &mut server, &mut cd, &mut sd);
            let netcore::Response::TcpStream(netcore::tcp::stream::Response::Connected { handle }) =
                connected.try_recv().unwrap()
            else {
                panic!("connect failed")
            };
            let early = accept_before_fin.then(|| {
                request(
                    &mut server,
                    None,
                    netcore::tcp::listen::Command::Accept { handle: listener },
                )
            });
            let sent = request(
                &mut client,
                Some(handle),
                netcore::tcp::stream::Command::Send {
                    buf: Bytes::from_static(&[1, 42, 255]),
                },
            )
            .try_recv()
            .unwrap();
            assert!(matches!(
                sent,
                netcore::Response::TcpStream(netcore::tcp::stream::Response::Sent { n: 3 })
            ));
            assert!(matches!(
                request(
                    &mut client,
                    Some(handle),
                    netcore::tcp::stream::Command::Shutdown
                )
                .try_recv()
                .unwrap(),
                netcore::Response::Ok
            ));
            pump(&mut client, &mut server, &mut cd, &mut sd);
            let accepted = early.unwrap_or_else(|| {
                request(
                    &mut server,
                    None,
                    netcore::tcp::listen::Command::Accept { handle: listener },
                )
            });
            pump(&mut client, &mut server, &mut cd, &mut sd);
            let netcore::Response::TcpListen(netcore::tcp::listen::Response::Accepted {
                handle,
                ..
            }) = accepted.try_recv().unwrap_or_else(|_| {
                panic!("ipv6={ipv6} accept_before_fin={accept_before_fin}: accept never returned")
            })
            else {
                panic!("accept failed")
            };
            let received = request(
                &mut server,
                Some(handle),
                netcore::tcp::stream::Command::Recv { max_len: None },
            )
            .try_recv()
            .unwrap();
            let netcore::Response::TcpStream(netcore::tcp::stream::Response::Recv { buf }) =
                received
            else {
                panic!("missing payload")
            };
            assert_eq!(buf.as_ref(), &[1, 42, 255]);
            assert!(matches!(
                request(
                    &mut server,
                    Some(handle),
                    netcore::tcp::stream::Command::Recv { max_len: None }
                )
                .try_recv()
                .unwrap(),
                netcore::Response::TcpStream(netcore::tcp::stream::Response::Finished)
            ));
            println!("ipv6={ipv6} accept_before_fin={accept_before_fin}: payload=3 EOF=true");
        }
    }
}
