#![forbid(unsafe_code)]
#[path = "../benches/support/mod.rs"]
mod support;
use bytes::Bytes;
use ts_netstack_smoltcp::{netcore, smoltcp};
use smoltcp::{iface::{Config, Interface, SocketSet},
    phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{raw, udp, tcp}, time::Instant,
    wire::{HardwareAddress, IpCidr, IpProtocol, IpVersion, Ipv4Address, Ipv4Packet, Ipv4Repr}};

// A safe, owned-packet device adapter matches StackInterface.process's input
// ownership and output collection. Pipe/channel work is measured separately.
#[derive(Default)]
struct PacketDevice { input: Option<Vec<u8>>, output: Vec<Vec<u8>> }
struct Receive(Vec<u8>);
struct Transmit<'a>(&'a mut Vec<Vec<u8>>);
impl RxToken for Receive {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(&self.0) }
}
impl TxToken for Transmit<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = vec![0; len];
        let result = f(&mut bytes);
        self.0.push(bytes);
        result
    }
}
impl Device for PacketDevice {
    type RxToken<'a> = Receive;
    type TxToken<'a> = Transmit<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Receive, Transmit<'_>)> {
        self.input.take().map(|bytes| (Receive(bytes), Transmit(&mut self.output)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Transmit<'_>> { Some(Transmit(&mut self.output)) }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1280;
        caps
    }
}

fn input(destination: u8, fragment: Option<usize>) -> Vec<u8> {
    let length = match fragment { Some(0) => 24, Some(_) => 6, None => 64 };
    let repr = Ipv4Repr { src_addr: Ipv4Address::new(127, 0, 0, 2),
        dst_addr: Ipv4Address::new(127, 0, 0, destination), next_header: IpProtocol::Unknown(99),
        payload_len: length, hop_limit: 64 };
    let mut bytes = vec![0; 20 + length];
    let mut packet = Ipv4Packet::new_unchecked(&mut bytes[..]);
    repr.emit(&mut packet, &ChecksumCapabilities::default());
    if let Some(fragment) = fragment {
        packet.set_ident(0x1234);
        packet.set_dont_frag(false);
        packet.set_more_frags(fragment == 0);
        packet.set_frag_offset(if fragment == 0 { 0 } else { 24 });
        packet.fill_checksum();
    }
    packet.payload_mut().fill(if fragment == Some(1) { 0xbb } else { 0xaa });
    bytes
}

#[inline(never)]
fn process(input: &[u8], second: Option<&[u8]>) -> usize {
    let mut device = PacketDevice::default();
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
    iface.update_ip_addrs(|addresses| addresses.push(IpCidr::new(Ipv4Address::new(127, 0, 0, 1).into(), 32)).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    let handle = second.map(|_| {
        let buffer = || raw::PacketBuffer::new(vec![raw::PacketMetadata::EMPTY; 32], vec![0; 4096]);
        sockets.add(raw::Socket::new(Some(IpVersion::Ipv4), Some(IpProtocol::Unknown(99)), buffer(), buffer()))
    });
    let mut result = 0;
    for _ in 0..if second.is_some() { 32 } else { 64 } {
        device.input = Some(std::hint::black_box(input).to_vec());
        iface.poll(Instant::ZERO, &mut device, &mut sockets);
        result += std::mem::take(&mut device.output).iter().map(|p| p.len()).sum::<usize>();
        if let (Some(second), Some(handle)) = (second, handle) {
            device.input = Some(std::hint::black_box(second).to_vec());
            iface.poll(Instant::ZERO, &mut device, &mut sockets);
            let bytes = sockets.get_mut::<raw::Socket>(handle).recv().unwrap().to_vec();
            result += std::hint::black_box(bytes).len();
        }
    }
    result
}

fn main() {
    let local = input(1, None);
    let foreign = input(3, None);
    let first = input(1, Some(0));
    let last = input(1, Some(1));
    support::run("netstack.unreachable64", 7168, || process(&local, None));
    support::run("netstack.discard64", 0, || process(&foreign, None));
    support::run("netstack.reassemble32", 1600, || process(&first, Some(&last)));
    support::run("netstack.pipe64", 5376, || {
        let (first, second) = netcore::Pipe::unbounded();
        for _ in 0..64 { first.tx.send(Bytes::copy_from_slice(std::hint::black_box(&local))).unwrap(); }
        (0..64).map(|_| second.rx.recv().unwrap().len()).sum()
    });
    for ipv6 in [false, true] {
        let local: smoltcp::wire::IpAddress = if ipv6 { "fd00::1" } else { "127.0.0.1" }.parse().unwrap();
        let remote: smoltcp::wire::IpAddress = if ipv6 { "fd00::2" } else { "127.0.0.2" }.parse().unwrap();
        let repr = smoltcp::wire::IpRepr::new(remote, local, IpProtocol::Udp, 72, 64);
        let mut input = vec![0; repr.buffer_len()];
        repr.emit(&mut input[..repr.header_len()], &ChecksumCapabilities::default());
        smoltcp::wire::UdpRepr { src_port: 49500, dst_port: 53 }.emit(
            &mut smoltcp::wire::UdpPacket::new_unchecked(&mut input[repr.header_len()..]),
            &remote, &local, 64, |payload| payload.fill(42), &ChecksumCapabilities::default());
        support::run(if ipv6 { "netstack.udp6Echo64" } else { "netstack.udp4Echo64" }, if ipv6 { 11264 } else { 9984 }, || udp_echo(&input, local));
        let inputs = tcp_inputs(local, remote);
        support::run(if ipv6 { "netstack.tcp6Echo64" } else { "netstack.tcp4Echo64" }, if ipv6 { 12032 } else { 10752 }, || tcp_echo(&inputs, local, remote));
    }
}

#[inline(never)]
fn udp_echo(input: &[u8], local: smoltcp::wire::IpAddress) -> usize {
    let mut device = PacketDevice::default();
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
    iface.update_ip_addrs(|addresses| addresses.push(IpCidr::new(local, if local.version() == IpVersion::Ipv4 { 32 } else { 128 })).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0;4096]);
    let mut socket = udp::Socket::new(buffer(), buffer());
    socket.bind((local,53)).unwrap();
    let handle = sockets.add(socket);
    let mut result = 0;
    for _ in 0..64 {
        device.input = Some(std::hint::black_box(input).to_vec());
        iface.poll(Instant::ZERO, &mut device, &mut sockets);
        let socket = sockets.get_mut::<udp::Socket>(handle);
        let (payload, meta) = socket.recv().unwrap();
        let payload = payload.to_vec();
        result += payload.len();
        socket.send_slice(&payload, meta.endpoint).unwrap();
        iface.poll(Instant::ZERO, &mut device, &mut sockets);
        result += std::mem::take(&mut device.output).iter().map(|p| p.len()).sum::<usize>();
    }
    result
}

fn tcp_inputs(local: smoltcp::wire::IpAddress, remote: smoltcp::wire::IpAddress) -> Vec<Vec<u8>> {
    use smoltcp::wire::{IpRepr,TcpRepr,TcpControl,TcpSeqNumber,TcpPacket};
    (-1..64i32).map(|i| {
        let payload = vec![42; if i < 0 { 0 } else { 64 }];
        let tcp = TcpRepr { src_port:49500,dst_port:80,
            control:if i < 0 {TcpControl::Syn}else{TcpControl::Psh},
            seq_number:TcpSeqNumber((-10001i32).wrapping_add(if i < 0 {0}else{1+i*64})),
            ack_number:Some(TcpSeqNumber((0xfdecf8a3u32).wrapping_add(i.max(0) as u32 * 64) as i32)),
            window_len:16384,window_scale:None,max_seg_size:None,sack_permitted:false,
            sack_ranges:[None;3],timestamp:None,payload:&payload };
        let ip = IpRepr::new(remote,local,IpProtocol::Tcp,tcp.buffer_len(),64);
        let mut bytes = vec![0;ip.buffer_len()];
        ip.emit(&mut bytes[..ip.header_len()],&ChecksumCapabilities::default());
        tcp.emit(&mut TcpPacket::new_unchecked(&mut bytes[ip.header_len()..]),&remote,&local,&ChecksumCapabilities::default());
        bytes
    }).collect()
}

#[inline(never)]
fn tcp_echo(inputs: &[Vec<u8>], local: smoltcp::wire::IpAddress, remote: smoltcp::wire::IpAddress) -> usize {
    let mut device = PacketDevice::default();
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
    iface.update_ip_addrs(|a| a.push(IpCidr::new(local,if local.version()==IpVersion::Ipv4{32}else{128})).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    let buffer = || tcp::SocketBuffer::new(vec![0;16384]);
    let mut socket = tcp::Socket::new(buffer(),buffer());
    socket.connect(iface.context(),(remote,49500),(local,80)).unwrap();
    let handle = sockets.add(socket);
    iface.poll(Instant::ZERO,&mut device,&mut sockets);
    device.output.clear();
    device.input = Some(inputs[0].clone());
    iface.poll(Instant::ZERO,&mut device,&mut sockets);
    device.output.clear();
    let mut total = 0;
    for input in &inputs[1..] {
        device.input = Some(std::hint::black_box(input).clone());
        iface.poll(Instant::ZERO,&mut device,&mut sockets);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        let bytes = socket.recv(|b|(b.len(),b.to_vec())).unwrap();
        total += bytes.len();
        assert_eq!(socket.send_slice(&bytes).unwrap(),64);
        iface.poll(Instant::ZERO,&mut device,&mut sockets);
        total += std::mem::take(&mut device.output).iter().map(|p|p.len()).sum::<usize>();
    }
    total
}
