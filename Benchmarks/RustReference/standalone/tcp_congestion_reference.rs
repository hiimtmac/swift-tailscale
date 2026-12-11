// Focused test projection of private smoltcp controller/RTT state.
// The generator inserts an exact RTT source excerpt and includes unchanged
// controller files. No dependency tests or modified dependency checkout.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use smoltcp::time;
mod socket {
    pub mod tcp {
        use crate::time::{Duration, Instant};
        use smoltcp::wire::TcpSeqNumber;
        use std::io::{self, BufRead};
        macro_rules! tcp_trace {
            ($($token:tt)*) => {};
        }
        // RTT_SOURCE
        #[path = "CONGESTION_SOURCE"]
        mod congestion;
        pub fn run() {
            for line in io::stdin().lock().lines() {
                let line = line.unwrap();
                let (name, actions) = line.split_once('|').unwrap();
                let mut cubic = congestion::AnyController::new();
                assert!(matches!(cubic, congestion::AnyController::Cubic(_)));
                let mut rtt = RttEstimator::default();
                let mut mss = 1024;
                let mut states = Vec::new();
                for action in actions.split(';') {
                    let f: Vec<_> = action.split(':').collect();
                    let now = Instant::from_micros(f[1].parse::<i64>().unwrap());
                    let number = |i: usize| f[i].parse::<usize>().unwrap();
                    let flight = |i: usize| {
                        if f[i] == "w" {
                            cubic.inner().window().saturating_sub(mss)
                        } else {
                            number(i)
                        }
                    };
                    match f[0] {
                        "m" => {
                            mss = number(2);
                            cubic.inner_mut().set_mss(mss);
                        }
                        "w" => cubic.inner_mut().set_remote_window(number(2)),
                        "r" => rtt.sample(number(2) as u32),
                        "a" => {
                            let n = flight(3);
                            cubic.inner_mut().on_ack(now, number(2), n, &rtt);
                        }
                        "l" => {
                            let n = flight(2);
                            cubic.inner_mut().on_loss(now, n);
                            rtt.on_retransmit();
                        }
                        "t" => {
                            let n = flight(2);
                            cubic.inner_mut().on_rto(now, n);
                            rtt.on_rto();
                            rtt.on_retransmit();
                        }
                        "d" => cubic.inner_mut().on_dup_ack(now, mss, 0),
                        "p" => cubic.inner_mut().post_transmit(now, 1),
                        "s" => rtt.on_send(now, TcpSeqNumber(number(2) as i32)),
                        "k" => rtt.on_ack(now, TcpSeqNumber(number(2) as i32)),
                        _ => panic!("unknown action"),
                    }
                    states.push(format!(
                        "{},{},{},{}",
                        cubic.inner().window(),
                        rtt.smoothed_rtt(),
                        rtt.rto,
                        rtt.have_measurement as u8
                    ));
                }
                println!("{}|{}", name, states.join(";"));
            }
        }
    }
}
fn main() {
    // Verify the effective default in the real compiled dependency too, not
    // only the private-source projection selected for event observation.
    let socket = smoltcp::socket::tcp::Socket::new(
        smoltcp::socket::tcp::SocketBuffer::new(vec![0; 16384]),
        smoltcp::socket::tcp::SocketBuffer::new(vec![0; 16384]),
    );
    assert_eq!(
        socket.congestion_control(),
        smoltcp::socket::tcp::CongestionControl::Cubic
    );
    socket::tcp::run();
}
