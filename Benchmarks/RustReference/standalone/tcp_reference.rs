// TCP behavior probe: selected smoltcp 0.14.0 through the reviewed wrapper graph.
// Explicit native-std workaround; never built or linked by Swift targets.
#![forbid(unsafe_code)]
use std::{collections::VecDeque, io::{self, BufRead}};
use ts_netstack_smoltcp::smoltcp::{
    iface::{Config, Interface, SocketSet}, phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp, time::Instant, wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint},
};
#[derive(Default)]
struct Wire { input: VecDeque<Vec<u8>>, output: Vec<Vec<u8>>, mtu: usize }
struct RX(Vec<u8>);
struct TX<'a>(&'a mut Vec<Vec<u8>>);
impl RxToken for RX { fn consume<R,F:FnOnce(&[u8])->R>(self, f:F)->R { f(&self.0) } }
impl TxToken for TX<'_> { fn consume<R,F:FnOnce(&mut [u8])->R>(self, len:usize, f:F)->R { let mut b=vec![0;len]; let r=f(&mut b); self.0.push(b); r } }
impl Device for Wire {
    type RxToken<'a> = RX;
    type TxToken<'a> = TX<'a>;
    fn receive(&mut self, _:Instant)->Option<(RX,TX<'_>)> { self.input.pop_front().map(|p| (RX(p),TX(&mut self.output))) }
    fn transmit(&mut self, _:Instant)->Option<TX<'_>> { Some(TX(&mut self.output)) }
    fn capabilities(&self)->DeviceCapabilities { let mut c=DeviceCapabilities::default(); c.medium=Medium::Ip; c.max_transmission_unit=self.mtu; c }
}
fn hex(b:&[u8])->String { b.iter().map(|b|format!("{b:02x}")).collect() }
fn unhex(s:&str)->Vec<u8> { (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect() }
fn main() {
 for line in io::stdin().lock().lines() {
    let line=line.unwrap(); let f:Vec<_>=line.split('|').collect();
    let local:IpAddress=f[1].parse().unwrap(); let remote:IpAddress=f[2].parse().unwrap();
    let capacity:usize=f[3].parse().unwrap();
    let mut device=Wire{mtu:f[4].parse().unwrap(),..Default::default()};
    let mut iface=Interface::new(Config::new(HardwareAddress::Ip),&mut device,Instant::ZERO);
    iface.update_ip_addrs(|a| { a.push(IpCidr::new(local, if matches!(local,IpAddress::Ipv4(_)){32}else{128})).unwrap(); });
    let mut socket=tcp::Socket::new(tcp::SocketBuffer::new(vec![0;capacity]),tcp::SocketBuffer::new(vec![0;capacity]));
    if f[5]=="listen" { socket.listen(IpEndpoint::new(local,80)).unwrap(); }
    else { socket.connect(iface.context(),IpEndpoint::new(remote,49500),IpEndpoint::new(local,80)).unwrap(); }
    let mut sockets=SocketSet::new(vec![]); let handle=sockets.add(socket);
    let mut now=Instant::ZERO; let mut result=Vec::new();
    for action in f[6].split(';') {
      let (op,arg)=action.split_once(':').unwrap_or((action,""));
      let mut response=String::new();
      match op {
        "i" => device.input.push_back(unhex(arg)),
        "p" => now=Instant::from_millis(arg.parse::<i64>().unwrap()),
        "s" => response=match sockets.get_mut::<tcp::Socket>(handle).send_slice(&unhex(arg)) { Ok(n)=>format!("send={n}"),Err(_)=>"invalid".into() },
        "r" => { let n=arg.parse::<usize>().unwrap(); response=match sockets.get_mut::<tcp::Socket>(handle).recv(|b|{let n=b.len().min(n);(n,hex(&b[..n]))}){Ok(b)=>format!("data={b}"),Err(tcp::RecvError::Finished)=>"eof".into(),Err(_)=>"invalid".into()}; },
        "c" => sockets.get_mut::<tcp::Socket>(handle).close(),
        "a" => sockets.get_mut::<tcp::Socket>(handle).abort(),
        "x" => iface.update_ip_addrs(|a|a.clear()),
        _ => panic!("unknown action"),
      }
      for _ in 0..256 { iface.poll(now,&mut device,&mut sockets); }
      let s=sockets.get::<tcp::Socket>(handle);
      result.push(format!("{:?},{},{},{},{}",s.state(),s.send_queue(),s.recv_queue(),response,device.output.drain(..).map(|p|hex(&p)).collect::<Vec<_>>().join("/")));
    }
    println!("{}|{}",f[0],result.join(";"));
 }
}
