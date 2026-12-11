// Appended to the verbatim pinned path_discoverer.rs by the companion runner.
// Exercise actual start_probes/GC methods and actual bus delivery, with seeded
// successful probes. This is not a live network or complete actor-lifecycle test.
mod task_10_11_probe {
    use super::*;
    use crate::retained_bus::{Register, RetainedBus};

    #[derive(Default, kameo::Actor)]
    struct Publications(Vec<Option<(UnderlayTransportId, DynEndpoint)>>);

    impl Message<PeerBestPath> for Publications {
        type Reply = ();
        async fn handle(&mut self, msg: PeerBestPath, _: &mut Context<Self, ()>) {
            self.0.push(msg.ep);
        }
    }

    struct Snapshot;
    impl Message<Snapshot> for Publications {
        type Reply = Vec<Option<(UnderlayTransportId, DynEndpoint)>>;
        async fn handle(&mut self, _: Snapshot, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
            self.0.clone()
        }
    }

    // FIFO barriers ensure absence assertions do not rely on sleeping/yielding.
    struct Flush;
    impl Message<Flush> for RetainedBus {
        type Reply = ();
        async fn handle(&mut self, _: Flush, _: &mut Context<Self, ()>) {}
    }

    async fn publications(
        env: &Env,
        observer: &ActorRef<Publications>,
    ) -> Vec<Option<(UnderlayTransportId, DynEndpoint)>> {
        env.bus.ask(Flush).await.unwrap();
        observer.ask(Snapshot).await.unwrap()
    }

    pub(super) async fn run() {
        let env = Env::new(ts_keys::NodeState::generate());
        let observer = Publications::spawn_default();
        env.bus
            .ask(Register(observer.clone().recipient::<PeerBestPath>()))
            .await
            .unwrap();
        let remote = ts_keys::NodeState::generate();
        let slow = DynEndpoint::udp("192.0.2.1:1001".parse().unwrap());
        let fast = DynEndpoint::udp("192.0.2.2:1002".parse().unwrap());
        let transport = UnderlayTransportId(1);
        let mut peer = PeerPd {
            peer_id: PeerId(1),
            disco_key: Some(remote.disco_keys.public),
            started_probing: false,
            current_probes: Default::default(),
            tx_lookup: Default::default(),
            previous_probe_latencies: Default::default(),
            this_node_endpoints: vec![ts_control::Endpoint {
                endpoint: "192.0.2.3:1003".parse().unwrap(),
                ty: ts_control::EndpointType::Local,
            }]
            .into(),
            coord_endpoints_ctrl: HashSet::from([DynEndpoint::derp(remote.node_keys.public)]),
            endpoints_ctrl: HashSet::from([slow.clone(), fast.clone()]),
            endpoints_cmm: Default::default(),
            seen_peer_endpoints: Default::default(),
            env: env.clone(),
        };

        peer.start_probes().await;
        assert_eq!(peer.current_probes.len(), 2);
        assert_eq!(peer.tx_lookup.len(), 2);
        assert!(publications(&env, &observer).await.is_empty());
        println!(
            "PASS: initial generation probes both candidates without publishing an unmeasured route"
        );

        // Seed the state the real Pong handler writes; no method under test is
        // replaced. The generation boundary should publish the lowest RTT.
        for (endpoint, milliseconds) in [(slow.clone(), 20), (fast.clone(), 5)] {
            peer.current_probes.insert(
                endpoint,
                ProbeState::Success {
                    latency: Duration::from_millis(milliseconds),
                    transport,
                },
            );
        }
        peer.start_probes().await;
        let selected = Some((transport, fast.clone()));
        assert_eq!(publications(&env, &observer).await, vec![selected.clone()]);
        println!("PASS: next generation selects the 5 ms candidate over the 20 ms candidate");

        for generation in 1..=3 {
            // Every current probe remains InFlight, simulating no replies.
            peer.start_probes().await;
            assert!(peer.previous_probe_latencies.is_empty());
            assert_eq!(publications(&env, &observer).await, vec![selected.clone()]);
            println!(
                "CONFIRMED: failed generation {generation} has no valid latency but emits no withdrawal; old direct route remains selected"
            );
        }

        peer.current_probes.insert(
            slow.clone(),
            ProbeState::Success {
                latency: Duration::from_millis(30),
                transport,
            },
        );
        peer.start_probes().await;
        assert_eq!(
            publications(&env, &observer).await,
            vec![selected, Some((transport, slow))]
        );
        println!("PASS: a later successful generation replaces the stale route");

        peer.seen_peer_endpoints
            .insert(fast.clone(), Instant::now() - Duration::from_secs(31));
        peer.gc_seen_endpoints();
        assert!(!peer.seen_peer_endpoints.contains_key(&fast));
        println!(
            "PASS: seen-endpoint garbage collection removes an endpoint older than 30 seconds"
        );

        observer.stop_gracefully().await.unwrap();
        observer.wait_for_shutdown().await;
        env.scheduler.stop_gracefully().await.unwrap();
        env.scheduler.wait_for_shutdown().await;
        env.registry.stop_gracefully().await.unwrap();
        env.registry.wait_for_shutdown().await;
        env.bus.stop_gracefully().await.unwrap();
        env.bus.wait_for_shutdown().await;
    }
}

pub(crate) async fn task_10_11_reference_probe() {
    task_10_11_probe::run().await;
}
