// Calls the unmodified reference selected in upstream.json. Neither SwiftPM target builds Rust.
use std::collections::BTreeMap;
use ts_bart_packetfilter::BartFilter;
use ts_packetfilter::{
    BTreeFilter, DstMatch, Filter, FilterStorage, FilterStorageExt, IpProto, PacketInfo, Rule,
    Ruleset, SrcMatch, apply_update,
};

fn hex(s: &str) -> String {
    if s.is_empty() {
        return "_".into();
    }
    s.bytes().map(|b| format!("{b:02x}")).collect::<String>()
}
fn list(v: impl IntoIterator<Item = String>) -> String {
    let s = v.into_iter().collect::<Vec<_>>().join(",");
    if s.is_empty() { "-".into() } else { s }
}
fn rules_text(rules: &[Rule]) -> String {
    if rules.is_empty() {
        return "-".into();
    }
    rules
        .iter()
        .map(|r| {
            format!(
                "{};{};{};{}",
                list(r.src.pfxs.iter().map(ToString::to_string)),
                list(r.src.caps.iter().map(|s| hex(s))),
                list(r.protos.iter().map(|p| i64::from(*p).to_string())),
                if r.dst.is_empty() {
                    "-".into()
                } else {
                    r.dst
                        .iter()
                        .map(|d| {
                            format!(
                                "{}@{}:{}",
                                list(d.ips.iter().map(ToString::to_string)),
                                d.ports.start(),
                                d.ports.end()
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("^")
                }
            )
        })
        .collect::<Vec<_>>()
        .join("!")
}
fn rule(src: &str, dst: &str, first: u16, last: u16, proto: i64) -> Rule {
    Rule {
        src: SrcMatch {
            pfxs: vec![src.parse().unwrap()],
            caps: vec![],
        },
        protos: vec![IpProto::new(proto)],
        dst: vec![DstMatch {
            ips: vec![dst.parse().unwrap()],
            ports: first..=last,
        }],
    }
}
struct Oracle {
    map: BTreeFilter,
    bart: BartFilter,
}
impl Oracle {
    fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            bart: BartFilter::default(),
        }
    }
    fn insert(&mut self, name: &str, rules: Ruleset) {
        println!("I|{}|{}", hex(name), rules_text(&rules));
        self.map.insert(name.to_string(), rules.clone());
        self.bart.insert(name, rules);
    }
    fn remove(&mut self, name: &str) {
        println!("R|{}", hex(name));
        self.map.remove(name);
        self.bart.remove(name);
    }
    fn clear(&mut self) {
        println!("C");
        self.map.clear();
        self.bart.clear();
    }
    fn update(&mut self, legacy: Option<Ruleset>, updates: BTreeMap<String, Option<Ruleset>>) {
        println!(
            "U|{}|{}",
            legacy.as_ref().map(|r| rules_text(r)).unwrap_or("~".into()),
            updates
                .iter()
                .map(|(k, v)| format!(
                    "{}={}",
                    hex(k),
                    v.as_ref().map(|r| rules_text(r)).unwrap_or("~".into())
                ))
                .collect::<Vec<_>>()
                .join("|")
        );
        let clear = matches!(updates.get("*"), Some(None));
        apply_update(
            &mut self.map,
            legacy.clone(),
            clear,
            &mut updates.iter().map(|(k, v)| (k.as_str(), v.clone())),
        );
        apply_update(
            &mut self.bart,
            legacy,
            clear,
            &mut updates.iter().map(|(k, v)| (k.as_str(), v.clone())),
        );
    }
    fn query(&self, src: &str, dst: &str, port: u16, proto: i64, caps: &[String]) {
        let info = PacketInfo {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            port,
            ip_proto: IpProto::new(proto),
        };
        let m = self
            .map
            .match_for(&info, &mut caps.iter().map(String::as_str));
        let b = self
            .bart
            .match_for(&info, &mut caps.iter().map(String::as_str));
        assert_eq!(
            m.is_some(),
            self.map
                .matches(&info, &mut caps.iter().map(String::as_str))
        );
        assert_eq!(
            b.is_some(),
            self.bart
                .matches(&info, &mut caps.iter().map(String::as_str))
        );
        println!(
            "Q|{src}|{dst}|{proto}|{port}|{}|{}|{}",
            list(caps.iter().map(|c| hex(c))),
            m.map(hex).unwrap_or("~".into()),
            b.map(hex).unwrap_or("~".into())
        );
    }
}
struct Random(u64);
impl Random {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 32) as usize) % n
    }
}
fn main() {
    let revision = std::env::var("TAILSCALE_RS_REVISION").expect("TAILSCALE_RS_REVISION");
    println!(
        "// Generated from unmodified tailscale-rs {revision}.\n// Regenerate with scripts/references/fixtures.py write filter.\n\nenum FilterReferenceCases {{\n  static let transcript = \"\"\""
    );
    let mut o = Oracle::new();
    o.query("1.2.3.4", "5.6.7.8", 80, 6, &[]);
    let wide = rule("0.0.0.0/0", "0.0.0.0/0", 80, 80, 6);
    o.insert("z", vec![wide.clone()]);
    o.insert("a", vec![wide.clone()]);
    o.query("1.2.3.4", "5.6.7.8", 80, 6, &[]);
    o.insert("narrow", vec![rule("1.2.3.7/24", "0.0.0.0/0", 80, 80, 17)]);
    o.query("1.2.3.4", "5.6.7.8", 80, 6, &[]);
    o.remove("narrow");
    for (first, last) in [
        (0, 65534),
        (1, 65535),
        (65535, 0),
        (0, 65535),
        (65535, 65535),
    ] {
        o.clear();
        o.insert(
            "range",
            vec![rule("0.0.0.0/0", "::/0", first, last, i64::MIN)],
        );
        for port in [0, 1, 65534, 65535] {
            o.query("1.2.3.4", "2001:db8::1", port, i64::MIN, &[]);
        }
    }
    o.clear();
    for name in ["é", "e\u{301}", "", "nul\0cap"] {
        let mut r = wide.clone();
        r.src.pfxs.clear();
        r.src.caps = vec![name.into()];
        o.insert(name, vec![r]);
        for cap in ["é", "e\u{301}", "", "nul\0cap"] {
            o.query("1.2.3.4", "5.6.7.8", 80, 6, &[cap.into()]);
        }
    }
    for legacy in [None, Some(vec![]), Some(vec![wide.clone()])] {
        for changes in [
            vec![],
            vec![("*", None)],
            vec![("*", None), ("base", Some(vec![wide.clone()]))],
            vec![("*", Some(vec![wide.clone()])), ("base", Some(vec![]))],
            vec![("base", None)],
        ] {
            o.update(
                legacy.clone(),
                changes
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
            );
            o.query("1.2.3.4", "5.6.7.8", 80, 6, &[]);
        }
    }
    // Every prefix length, both address families, and spill across 64/128 IDs.
    o.clear();
    for family in [true, false] {
        let width = if family { 32 } else { 128 };
        let addr = if family {
            "10.1.2.3"
        } else {
            "2001:db8:1234:5678::abcd"
        };
        let rules = (0..=width)
            .map(|len| {
                rule(
                    &format!("{addr}/{len}"),
                    &format!("{addr}/{len}"),
                    443,
                    443,
                    i64::MAX,
                )
            })
            .collect();
        o.insert(if family { "v4" } else { "v6" }, rules);
        o.query(addr, addr, 443, i64::MAX, &[]);
        o.query(addr, addr, 442, i64::MAX, &[]);
    }
    o.remove("v4");
    o.insert("reuse", vec![wide.clone(); 80]);
    o.query("10.1.2.3", "5.6.7.8", 80, 6, &[]);
    o.remove("v6");
    o.remove("reuse");
    let prefixes = [
        "0.0.0.0/0",
        "10.0.0.0/8",
        "10.1.2.7/24",
        "10.1.2.3/32",
        "128.0.0.0/1",
        "::/0",
        "2001:db8::/32",
        "2001:db8::1/128",
    ];
    let addresses = ["1.2.3.4", "10.1.2.3", "128.1.2.3", "2001:db8::1", "fd00::1"];
    let protocols = [i64::MIN, -1, 0, 1, 6, 17, 58, 256, i64::MAX];
    for seed in [1, 7, 56, 1234, 0x571f, 0xffff] {
        o.clear();
        let mut rng = Random(seed);
        for step in 0..150 {
            let name = format!("set-{}", rng.next(16));
            if step % 11 == 0 {
                o.remove(&name);
            } else {
                let mut rules = Vec::new();
                for _ in 0..rng.next(5) {
                    let lo = rng.next(65536) as u16;
                    let hi = rng.next(65536) as u16;
                    let mut r = rule(
                        prefixes[rng.next(prefixes.len())],
                        prefixes[rng.next(prefixes.len())],
                        lo.min(hi),
                        lo.max(hi),
                        protocols[rng.next(protocols.len())],
                    );
                    if rng.next(4) == 0 {
                        r.src.pfxs.clear();
                    }
                    if rng.next(2) == 0 {
                        r.src.caps = vec![format!("cap-{}", rng.next(5))];
                    }
                    if rng.next(2) == 0 {
                        r.protos.push(IpProto::TCP);
                    }
                    if rng.next(2) == 0 {
                        r.dst.push(DstMatch {
                            ips: vec![prefixes[rng.next(prefixes.len())].parse().unwrap()],
                            ports: 80..=443,
                        });
                    }
                    rules.push(r);
                }
                o.insert(&name, rules.clone());
                for r in &rules {
                    for d in &r.dst {
                        if let (Some(src), Some(dst), Some(proto)) =
                            (r.src.pfxs.first(), d.ips.first(), r.protos.first())
                        {
                            o.query(
                                &src.addr().to_string(),
                                &dst.addr().to_string(),
                                *d.ports.start(),
                                i64::from(*proto),
                                &r.src.caps,
                            );
                        }
                    }
                }
            }
            for _ in 0..6 {
                o.query(
                    addresses[rng.next(addresses.len())],
                    addresses[rng.next(addresses.len())],
                    if rng.next(2) == 0 {
                        80
                    } else {
                        rng.next(65536) as u16
                    },
                    protocols[rng.next(protocols.len())],
                    &[format!("cap-{}", rng.next(5))],
                );
            }
        }
    }
    println!("\"\"\"\n}}");
}
