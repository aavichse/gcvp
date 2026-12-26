//! Entry point for new detection code written in Rust.
//!
//! `start()` runs during gc-detection-agent init (from `da_rust_start`) and spawns the
//! `darust-poc` thread, which runs `run()` until `stop()` is called during agent cleanup (from
//! `da_rust_stop`). `stop()` signals the thread and joins it, so the agent exits only after the
//! thread has finished.
//!
//! An optional Tetragon startup check runs on this thread before periodic ticks.

use std::sync::{Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::oneshot::{self, Receiver, Sender};

/// Status polling interval. A slow inspection never overlaps the next one.
pub const TICK_INTERVAL: Duration = Duration::from_secs(10);

/// Name of the POC thread (visible in /proc/<pid>/task/*/comm, top -H, gdb).
pub const THREAD_NAME: &str = "vp-poc";

struct Worker {
    stop_tx: Sender<()>,
    handle: JoinHandle<()>,
}

static WORKER: Mutex<Option<Worker>> = Mutex::new(None);

fn worker() -> MutexGuard<'static, Option<Worker>> {
    // A panic while holding the lock can't leave Option<Worker> half-updated, so recover it.
    WORKER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Spawn the POC thread. Returns false if it could not be spawned. Calling it while the thread
/// is already running is a no-op that returns true.
pub fn start() -> bool {
    let mut worker = worker();
    if worker.is_some() {
        log::warn!("poc: already running");
        return true;
    }

    let Some(storage) = crate::pkg_dir() else {
        log::error!("poc: agent storage directory is unavailable");
        return false;
    };
    let vp_dir = storage.join("vp");
    if let Err(err) = std::fs::create_dir_all(&vp_dir) {
        log::error!("poc: failed to create {}: {err}", vp_dir.display());
        return false;
    }

    let (stop_tx, stop_rx) = oneshot::channel();
    match thread::Builder::new()
        .name(THREAD_NAME.to_string())
        .spawn(move || run(stop_rx, storage))
    {
        Ok(handle) => {
            *worker = Some(Worker { stop_tx, handle });
            log::info!("poc: started thread {THREAD_NAME}");
            true
        }
        Err(err) => {
            log::error!("poc: failed to spawn thread {THREAD_NAME}: {err}");
            false
        }
    }
}

/// True while the POC thread is running (between `start()` and `stop()`).
pub fn is_running() -> bool {
    worker().is_some()
}

/// Signal the POC thread to exit and wait for it. Safe to call if it was never started.
pub fn stop() {
    // Take the worker out first so the lock isn't held while joining.
    let Some(Worker { stop_tx, handle }) = worker().take() else {
        return;
    };
    // A send error means the thread already exited; joining below still reaps it.
    let _ = stop_tx.send(());
    if handle.join().is_err() {
        log::error!("poc: thread {THREAD_NAME} panicked");
    }
    log::info!("poc: stopped thread {THREAD_NAME}");
}

/// Run the optional startup probe once. Shutdown cancels even a stalled RPC.
fn run(mut stop_rx: Receiver<()>, storage: &std::path::Path) {
    let vp_dir = storage.join("vp");
    log::info!("poc: thread running");
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            log::error!("poc: cannot create runtime: {err}");
            return;
        }
    };
    runtime.block_on(async {
        let mut manager = crate::patch::PatchManager::default();
        #[cfg(feature = "native-ebpf")]
        match crate::ebpf::EbpfHandler::configured() {
            Ok(handler) => manager.register(handler),
            Err(error) => log::error!("native eBPF registration failed: {error:#}"),
        }
        let (queries, mut requests) = tokio::sync::mpsc::channel(8);
        crate::grpc::start(storage.join("vp.grpc.sock"), queries);
        let mut updates = crate::policy::subscribe();
        updates.mark_changed();
        if let Some(handler) = crate::tetragon_handler::TetragonHandler::configured(storage) {
            let path = handler.socket().to_owned();
            manager.register(handler);
            tokio::select! {
                _ = &mut stop_rx => return,
                result = crate::tetragon::probe(&path) => {
                    if let Err(err) = result {
                        log::warn!("Tetragon check failed socket={}: {err}", path.display());
                    }
                }
            }
        }
        let mut ticks = tokio::time::interval(TICK_INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                Ok(()) = updates.changed() => {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        _ = manager.process(&vp_dir, &mut updates) => {}
                    }
                }
                _ = ticks.tick() => {
                    log::debug!("poc: tick");
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        _ = manager.poll(&updates) => {}
                    }
                }
                Some(request) = requests.recv() => request.respond(&manager),
            }
        }
    });
    log::info!("poc: thread exiting");
}
