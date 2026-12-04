// Calls the unmodified reference selected in upstream.json; no independent routing oracle is substituted.
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use ts_bart::{
    Child, RouteModification, RoutingTable, RoutingTableExt, SimpleTable, StrideOps, Table,
};

trait ReferenceTable: RoutingTable<Value = i64> {
    fn counts(&self) -> String;
    fn descendants(&self) -> String;
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn address(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => hex(&ip.octets()),
        IpAddr::V6(ip) => hex(&ip.octets()),
    }
}
fn prefix(net: IpNet) -> String {
    format!("{}/{}", address(net.addr()), net.prefix_len())
}
fn optional(value: Option<i64>) -> String {
    value.map_or_else(|| "-".into(), |v| v.to_string())
}
fn joined(values: Vec<String>) -> String {
    if values.is_empty() {
        "-".into()
    } else {
        values.join(",")
    }
}
fn local(node: &ts_bart::DefaultNode<i64>) -> String {
    joined(
        node.direct_prefixes()
            .map(|(i, v)| format!("{i}={v}"))
            .collect(),
    )
}
impl ReferenceTable for SimpleTable<i64> {
    fn counts(&self) -> String {
        self.size().to_string()
    }
    fn descendants(&self) -> String {
        let children: Vec<_> = self
            .root()
            .descendants(true)
            .map(|(path, child)| {
                let path = if path.is_empty() {
                    "-".into()
                } else {
                    hex(&path)
                };
                match child {
                    Child::Path(node) => format!("{path}:N:{}", local(node)),
                    Child::Leaf { prefix: net, value } => {
                        format!("{path}:L:{}={value}", prefix(net))
                    }
                    Child::Fringe(value) => format!("{path}:F:{value}"),
                }
            })
            .collect();
        let nodes: Vec<_> = self
            .root()
            .descendant_nodes(true)
            .map(|(path, _)| {
                if path.is_empty() {
                    "-".into()
                } else {
                    hex(&path)
                }
            })
            .collect();
        format!("{}/{}", children.join(";"), nodes.join(","))
    }
}
impl ReferenceTable for Table<i64> {
    fn counts(&self) -> String {
        format!("{},{},{}", self.size(), self.size4(), self.size6())
    }
    fn descendants(&self) -> String {
        panic!("Swift split-stack roots are not exposed")
    }
}

struct Transcript<T> {
    table: T,
    simple: bool,
}
impl<T: ReferenceTable> Transcript<T> {
    fn new(name: &str, table: T, simple: bool) -> Self {
        println!(
            "    \"\"\"\n    {name}|{}",
            if simple { "simple" } else { "split" }
        );
        Self { table, simple }
    }
    fn insert(&mut self, net: IpNet, value: i64) {
        let old = self.table.insert(net, value);
        println!(
            "    I|{}|{value}|{};{}",
            prefix(net),
            optional(old),
            self.table.counts()
        );
    }
    fn remove(&mut self, net: IpNet) {
        let old = self.table.remove(net);
        println!(
            "    R|{}|{};{}",
            prefix(net),
            optional(old),
            self.table.counts()
        );
    }
    fn modify(&mut self, net: IpNet, action: char, value: i64, delta: i64) {
        let mut calls = 0;
        let mut seen = None;
        let old = self.table.modify(net, |entry| {
            calls += 1;
            if let Some(entry) = entry {
                seen = Some(*entry);
                *entry += delta;
            }
            match action {
                'I' => RouteModification::Insert(value),
                'R' => RouteModification::Remove,
                'N' => RouteModification::Noop,
                _ => unreachable!(),
            }
        });
        println!(
            "    M|{}|{action}|{value}|{delta}|{calls};{};{};{}",
            prefix(net),
            optional(seen),
            optional(old),
            self.table.counts()
        );
    }
    fn query(&self, ip: IpAddr) {
        let matches = joined(self.table.lookup_all(ip).map(|v| v.to_string()).collect());
        println!(
            "    A|{}|{};{};{matches}",
            address(ip),
            self.table.contains(ip),
            optional(self.table.lookup(ip).copied())
        );
    }
    fn prefix_query(&self, net: IpNet, exact: bool) {
        let found = self
            .table
            .lookup_prefix_lpm(net)
            .map(|(p, v)| format!("{}={v}", prefix(p)));
        println!(
            "    {}|{}|{};{};{}",
            if exact { "P" } else { "Q" },
            prefix(net),
            if exact {
                optional(self.table.lookup_prefix_exact(net).copied())
            } else {
                "omitted".into()
            },
            optional(self.table.lookup_prefix(net).copied()),
            found.unwrap_or_else(|| "-".into())
        );
    }
    fn inspect(&self, net: IpNet) {
        self.query(net.addr());
        self.prefix_query(net, true);
        self.prefix_query(net.trunc(), true);
    }
    fn snapshot(&self) {
        if self.simple {
            println!("    D|{}", self.table.descendants());
        }
    }
    fn clear(&mut self) {
        self.table.clear();
        println!("    C|{}", self.table.counts());
        self.snapshot();
    }
    fn finish(mut self) {
        self.clear();
        self.inspect("1.2.3.4/32".parse().unwrap());
        self.inspect("2001:db8::1/128".parse().unwrap());
        println!("    \"\"\",");
    }
}

fn lengths(v4: bool, reverse: bool) {
    let ip: IpAddr = if v4 {
        "173.91.207.255"
    } else {
        "abcd:1234:5678:9abc:def0:1234:5678:ffff"
    }
    .parse()
    .unwrap();
    let width = if v4 { 32 } else { 128 };
    let mut t = Transcript::new(
        &format!("lengths-v{}-reverse-{reverse}", if v4 { 4 } else { 6 }),
        SimpleTable::EMPTY,
        true,
    );
    t.inspect(IpNet::new(ip, width).unwrap());
    t.snapshot();
    let mut lengths: Vec<_> = (0..=width).collect();
    if reverse {
        lengths.reverse();
    }
    for &len in &lengths {
        let net = IpNet::new(ip, len).unwrap();
        t.insert(net, i64::from(len));
        t.inspect(net);
        t.prefix_query(IpNet::new(ip, len.saturating_sub(1)).unwrap(), true);
        if len % 8 == 0 {
            t.snapshot();
        }
    }
    for &len in &lengths {
        let net = IpNet::new(ip, len).unwrap();
        t.insert(net, -i64::from(len) - 1);
        t.modify(net, 'N', 0, 7);
        t.inspect(net);
    }
    // Opposite removal order exercises both fallback and repeated path compression.
    for &len in lengths.iter().rev() {
        let net = IpNet::new(ip, len).unwrap();
        t.modify(
            net,
            if len % 2 == 0 { 'R' } else { 'I' },
            900 + i64::from(len),
            -3,
        );
        t.inspect(net);
        t.remove(net);
        t.remove(net);
        t.inspect(net);
        if len % 8 == 0 {
            t.snapshot();
        }
    }
    t.finish();
}

fn dense(v4: bool) {
    let mut t = Transcript::new(
        &format!("dense-v{}", if v4 { 4 } else { 6 }),
        SimpleTable::EMPTY,
        true,
    );
    let net = |i: u8, second: u8, len| {
        let ip = if v4 {
            IpAddr::V4(Ipv4Addr::new(i, second, 123, 255))
        } else {
            let mut bytes = [0xa5; 16];
            bytes[0] = i;
            bytes[1] = second;
            IpAddr::V6(Ipv6Addr::from(bytes))
        };
        IpNet::new(ip, len).unwrap()
    };
    for i in 0..=255_u8 {
        t.insert(net(i.wrapping_mul(73), 17, 16), i64::from(i));
        t.insert(net(i.wrapping_mul(73), 18, 15), 1000 + i64::from(i));
    }
    t.snapshot();
    for i in 0..=255_u8 {
        t.inspect(net(i, 17, 16));
        t.inspect(net(i, 19, 16));
        t.inspect(net(i, 20, 16));
        t.remove(net(i, 17, 16));
        t.inspect(net(i, 17, 16));
    }
    t.snapshot();
    for i in (0..=255_u8).rev() {
        t.remove(net(i, 18, 15));
    }
    t.snapshot();
    t.insert(net(255, 17, 16), 42);
    t.inspect(net(255, 17, 16));
    t.finish();
}

// Fixed xorshift64 sequence: independent of std RNG algorithms and platform word size.
struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn net(&mut self, v4: bool) -> IpNet {
        let mut bytes = [0; 16];
        for b in &mut bytes {
            *b = self.next() as u8;
        }
        // Shared ancestors encourage collisions, leaf expansion and compression.
        bytes[0] %= 4;
        bytes[1] %= 4;
        if self.next().is_multiple_of(2) {
            bytes[2..12].fill(0);
        }
        let ip = if v4 {
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        } else {
            IpAddr::V6(Ipv6Addr::from(bytes))
        };
        IpNet::new(ip, (self.next() % if v4 { 33 } else { 129 }) as u8).unwrap()
    }
}
fn random<T: ReferenceTable>(table: T, family: u8, seed: u64, simple: bool) {
    let mut t = Transcript::new(&format!("seed-{seed:016x}-family-{family}"), table, simple);
    let mut rng = Random(seed);
    let pool: Vec<_> = (0..96)
        .map(|i| rng.net(family == 4 || (family == 0 && i % 2 == 0)))
        .collect();
    for (i, &net) in pool.iter().enumerate() {
        t.insert(net, i as i64);
    }
    for step in 0..640 {
        let mut net = pool[(rng.next() % pool.len() as u64) as usize];
        if rng.next().is_multiple_of(3) {
            net = net.trunc();
        }
        let value = step * 17 - 4096;
        match rng.next() % 8 {
            0..=2 => t.insert(net, value),
            3 => t.remove(net),
            4 => t.modify(net, 'I', value, 11),
            5 => t.modify(net, 'R', 0, -7),
            6 => t.modify(net, 'N', 0, 3),
            _ => t.inspect(net),
        }
        t.inspect(net);
        let other = rng.net(net.addr().is_ipv4());
        t.inspect(other);
        if step % 128 == 127 {
            t.snapshot();
        }
        if step == 319 {
            t.clear();
        }
    }
    for net in pool {
        t.remove(net);
        t.inspect(net);
    }
    t.snapshot();
    t.finish();
}

fn quirks<T: ReferenceTable>(table: T, simple: bool) {
    let mut t = Transcript::new(
        if simple {
            "quirks-simple"
        } else {
            "quirks-split"
        },
        table,
        simple,
    );
    let p = |s: &str| s.parse::<IpNet>().unwrap();
    t.insert(p("10.1.0.0/16"), 16);
    for query in ["10.2.0.0/16", "10.0.0.0/8", "10.1.2.3/16"] {
        t.inspect(p(query));
    }
    t.insert(p("10.2.0.0/16"), 216);
    t.inspect(p("10.1.2.3/16"));
    t.inspect(p("10.1.2.3/32"));
    t.snapshot();
    t.clear();
    for (net, value) in [
        ("0.0.0.0/0", 4),
        ("::/0", 6),
        ("8.0.0.0/8", 8),
        ("800::/8", 80),
    ] {
        t.insert(p(net), value);
        t.inspect(p(net));
    }
    t.snapshot();
    t.clear();
    t.insert(p("8.0.0.0/16"), 1);
    t.modify(p("800::/16"), 'I', 2, 10);
    t.inspect(p("8.0.0.0/16"));
    t.inspect(p("800::/16"));
    t.snapshot();
    t.remove(p("8.0.0.0/16"));
    t.clear();
    t.insert(p("::/40"), 40);
    t.insert(p("::1/128"), 128);
    // Exact exhaustion panics in SimpleTable; existing Rust/Swift death tests cover it.
    t.prefix_query(p("0.0.0.0/32"), !simple);
    t.query(p("0.0.0.0/32").addr());
    t.remove(p("0.0.0.0/32"));
    for action in ['N', 'I', 'R'] {
        t.modify(p("0.0.0.0/32"), action, 32, 9);
    }
    t.snapshot();
    t.inspect(p("::1/128"));
    t.finish();
}

fn main() {
    println!("// Generated by scripts/references/fixtures.py write bart; do not edit.");
    let revision = std::env::var("TAILSCALE_RS_REVISION").expect("TAILSCALE_RS_REVISION");
    println!("// Oracle: tailscale-rs {revision}, ts_bart.");
    println!(
        "// Format and coverage: Sources/BART/BART.docc/BARTReferenceFixtures.md.\nenum BARTReferenceCases {{\n  static let scenarios = ["
    );
    for v4 in [true, false] {
        for reverse in [false, true] {
            lengths(v4, reverse);
        }
        dense(v4);
        for seed in [0x5eed_ba47_1234_5678, 0xcafe_f00d_dead_beef] {
            random(SimpleTable::EMPTY, if v4 { 4 } else { 6 }, seed, true);
        }
    }
    for seed in [0x5eed_ba47_1234_5678, 0xcafe_f00d_dead_beef] {
        random(Table::EMPTY, 0, seed, false);
    }
    quirks(SimpleTable::EMPTY, true);
    quirks(Table::EMPTY, false);
    println!("  ]\n}}");
}
