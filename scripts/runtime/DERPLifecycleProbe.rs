// Reproduce ts_runtime::multiderp::uniderp lifecycle edges using its actual Task
// implementation and the selected reference's locked Kameo version.
use futures::FutureExt;
use kameo::{
    actor::{ActorRef, Spawn},
    error::Infallible,
    message::{Context, Message},
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use ts_runtime::{ErasedTask, Task};

#[derive(Default, kameo::Actor)]
struct Supervisor;

struct Region {
    task: ActorRef<ErasedTask>,
}

impl kameo::Actor for Region {
    type Args = Arc<AtomicUsize>;
    type Error = Infallible;

    async fn on_start(starts: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        starts.fetch_add(1, Ordering::SeqCst);
        // Same error handling as uniderp::start_runner: log an ordinary I/O
        // failure and return (), without turning the error into an actor failure.
        let task = Task::spawn_link(
            &slf,
            async {
                let result: Result<(), &str> = Err("injected DERP connection failure");
                if let Err(error) = result {
                    println!("runner: {error}");
                }
            }
            .boxed(),
        )
        .await;
        Ok(Self { task })
    }
}

struct Inspect;
impl Message<Inspect> for Region {
    type Reply = bool;
    async fn handle(&mut self, _: Inspect, _: &mut Context<Self, Self::Reply>) -> bool {
        self.task.wait_for_shutdown().await;
        self.task.is_alive()
    }
}

// Uniderp calls ctx.stop() when its region disappears from the DERP map.
struct Remove;
impl Message<Remove> for Region {
    type Reply = ();
    async fn handle(&mut self, _: Remove, ctx: &mut Context<Self, Self::Reply>) {
        ctx.stop();
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let supervisor = Supervisor::spawn_default();
    let starts = Arc::new(AtomicUsize::new(0));
    let region = Region::supervise(&supervisor, starts.clone()).spawn().await;
    assert!(!region.ask(Inspect).await.unwrap());
    assert!(region.is_alive());
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    println!("CONFIRMED: connection task stopped normally; region remains alive without retry");

    region.ask(Remove).await.unwrap();
    // Supervision retains the actor reference/mailbox across replacement. An
    // ask after shutdown is handled by the new region, providing a barrier.
    assert!(!region.ask(Inspect).await.unwrap());
    assert!(region.is_alive());
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    println!("CONFIRMED: normal region removal restarts the supervised region");

    supervisor.stop_gracefully().await.unwrap();
    supervisor.wait_for_shutdown().await;
}
