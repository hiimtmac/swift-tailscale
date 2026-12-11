// Appended to verbatim pinned disco.rs; executes its real actor handler and bus.
mod task_10_3_probe {
    use super::*;
    use crate::retained_bus::{Register, RetainedBus};
    use kameo::actor::Spawn;
    use ts_disco_protocol::{Packet, Plaintext};
    use ts_transport::UnderlayTransportId;

    #[derive(Default, kameo::Actor)]
    struct Publications(Vec<SendDisco>);
    impl Message<SendDisco> for Publications {
        type Reply = ();
        async fn handle(&mut self, msg: SendDisco, _: &mut Context<Self, ()>) {
            self.0.push(msg);
        }
    }
    struct Snapshot;
    impl Message<Snapshot> for Publications {
        type Reply = Vec<SendDisco>;
        async fn handle(&mut self, _: Snapshot, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
            self.0.clone()
        }
    }
    struct Flush;
    impl Message<Flush> for RetainedBus {
        type Reply = ();
        async fn handle(&mut self, _: Flush, _: &mut Context<Self, ()>) {}
    }

    pub(super) async fn run() {
        let env = Env::new(ts_keys::NodeState::generate());
        let remote = ts_keys::NodeState::generate();
        let observer = Publications::spawn_default();
        env.bus.ask(Register(observer.clone().recipient::<SendDisco>())).await.unwrap();
        let responder = Disco::spawn(env.clone());
        responder.wait_for_startup().await;
        let encrypted = Disco::mk_pkt::<Ping>(
            Ping::size_with_padding(0), &remote.disco_keys, &env.keys.disco_keys.public,
            |ping| { ping.tx_id = [7; 12]; ping.node_key = remote.node_keys.public; });
        let mut bytes = ts_packet::PacketMut::from(encrypted.as_ref());
        Packet::from_encrypted_bytes_mut(bytes.as_mut()).unwrap()
            .decrypt_in_place(&env.keys.disco_keys.private).unwrap();
        // The safe zerocopy view follows successful authenticated validation.
        let packet = yoke::Yoke::<&'static Packet<Plaintext>, _>::try_attach_to_cart(
            bytes.freeze(), |bytes| Packet::<Plaintext>::try_ref_from_bytes(bytes).map_err(|_| ())).unwrap();
        let udp = DynEndpoint::udp("192.0.2.1:1234".parse().unwrap());
        for sender in [udp.clone(), DynEndpoint::derp(remote.node_keys.public)] {
            responder.ask(IncomingDiscoMsg {
                transport: UnderlayTransportId(1), sender, packet: packet.clone(),
            }).await.unwrap();
            env.bus.ask(Flush).await.unwrap();
            let replies = observer.ask(Snapshot).await.unwrap();
            assert_eq!(replies.len(), 1);
            assert_eq!(replies[0].ep, udp);
            let mut reply = replies[0].buf.to_vec();
            let plaintext = Packet::from_encrypted_bytes_mut(&mut reply).unwrap()
                .decrypt_in_place(&remote.disco_keys.private).unwrap();
            let pong = plaintext.as_msg::<Pong>().unwrap();
            assert_eq!(pong.tx_id, [7; 12]);
            assert_eq!(pong.src.socket_addr(), "192.0.2.1:1234".parse().unwrap());
        }
        println!("CONFIRMED: authenticated UDP Ping produces one matching Pong; the same Ping over DERP adds no reply");
        responder.stop_gracefully().await.unwrap(); responder.wait_for_shutdown().await;
        observer.stop_gracefully().await.unwrap(); observer.wait_for_shutdown().await;
        env.scheduler.stop_gracefully().await.unwrap(); env.scheduler.wait_for_shutdown().await;
        env.registry.stop_gracefully().await.unwrap(); env.registry.wait_for_shutdown().await;
        env.bus.stop_gracefully().await.unwrap(); env.bus.wait_for_shutdown().await;
    }
}
pub(crate) async fn task_10_3_reference_probe() { task_10_3_probe::run().await; }
