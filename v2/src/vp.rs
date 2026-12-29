//! Entry point for the VP code written in Rust.
//!
//! `start()` runs during gc-detection-agent init (from `da_rust_start`) and spawns the
//! `vp` thread, which runs `run()` until `stop()` is called during agent cleanup (from
//! `da_rust_stop`). `stop()` signals the thread and joins it, so the agent exits only after the
//! thread has finished.

use crate::manager::PatchManager;
use crate::tetragon::TetragonWorker;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::oneshot::{self, Receiver, Sender};

/// Interval of the periodic tick.
pub const TICK_INTERVAL: Duration = Duration::from_secs(10);

/// Name of the VP thread (visible in /proc/<pid>/task/*/comm, top -H, gdb).
pub const THREAD_NAME: &str = "vp";

/// File name of the gRPC socket inside the storage directory.
pub const GRPC_SOCKET: &str = "vp.grpc.sock";

/// Directory of the packages inside the storage directory: one subdirectory per package.
pub const PACKAGES_DIR: &str = "vp";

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

/// Spawn the VP thread. Returns false if it could not be spawned. Calling it while the thread
/// is already running is a no-op that returns true.
pub fn start() -> bool {
    let mut worker = worker();
    if worker.is_some() {
        log::warn!("already running");
        return true;
    }

    let Some(storage) = crate::pkg_dir() else {
        log::error!("agent storage directory is unavailable");
        return false;
    };
    if let Err(err) = std::fs::create_dir_all(storage) {
        log::error!("failed to create {}: {err}", storage.display());
        return false;
    }

    ignore_sigpipe();
    let (stop_tx, stop_rx) = oneshot::channel();
    match thread::Builder::new()
        .name(THREAD_NAME.to_string())
        .spawn(move || run(stop_rx, storage))
    {
        Ok(handle) => {
            *worker = Some(Worker { stop_tx, handle });
            log::info!("started thread {THREAD_NAME}");
            true
        }
        Err(err) => {
            log::error!("failed to spawn thread {THREAD_NAME}: {err}");
            false
        }
    }
}

/// Make a write to a socket whose peer is gone fail with an error, in place of ending the
/// agent.
///
/// Such a write raises SIGPIPE, which ends the process unless it is ignored. The Rust runtime
/// ignores it for a Rust `main`, but the agent's `main` is C, so it is done here. Both sockets
/// of the VP thread need it: Tetragon can stop while the Tetragon worker writes to it, and a
/// `vp-cli` can be interrupted while the gRPC server writes to it.
fn ignore_sigpipe() {
    // SAFETY: SIG_IGN installs no handler, so nothing of the agent runs in signal context.
    if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) } == libc::SIG_ERR {
        log::error!(
            "cannot ignore SIGPIPE: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// True while the VP thread is running (between `start()` and `stop()`).
pub fn is_running() -> bool {
    worker().is_some()
}

/// Signal the VP thread to exit and wait for it. Safe to call if it was never started.
pub fn stop() {
    // Take the worker out first so the lock isn't held while joining.
    let Some(Worker { stop_tx, handle }) = worker().take() else {
        return;
    };
    // A send error means the thread already exited; joining below still reaps it.
    let _ = stop_tx.send(());
    if handle.join().is_err() {
        log::error!("thread {THREAD_NAME} panicked");
    }
    log::info!("stopped thread {THREAD_NAME}");
}

/// The runtime owns the gRPC server, so dropping it on exit closes the socket.
fn run(stop_rx: Receiver<()>, storage: &Path) {
    log::info!("thread running");
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            log::error!("cannot create runtime: {err}");
            return;
        }
    };
    runtime.block_on(async {
        let mut manager = PatchManager::new(storage.join(PACKAGES_DIR));
        // The worker connects when first needed, so Tetragon may start after the agent.
        manager.register(Box::new(TetragonWorker::new(storage)));
        serve(manager, storage.join(GRPC_SOCKET), stop_rx).await;
    });
    log::info!("thread exiting");
}

/// The loop of the VP thread: it owns `manager`, and is the only one to change it. It serves
/// the gRPC socket at `socket` until `stop` fires. It must be called from the runtime.
pub async fn serve(mut manager: PatchManager, socket: PathBuf, mut stop: Receiver<()>) {
    let mut policies = crate::policy::subscribe();
    // A policy accepted before this thread started is still the desired state.
    if policies.borrow().is_some() {
        policies.mark_changed();
    }
    // Every worker sends its incidents here, and each is filed as it arrives.
    let Some(mut incidents) = manager.take_incidents() else {
        log::error!("the incident channel of the patch manager was already taken");
        return;
    };
    let (queries_tx, mut queries) = tokio::sync::mpsc::channel(8);
    crate::grpc::start(socket, queries_tx, manager.filed());
    let mut ticks = tokio::time::interval(TICK_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        // Shutdown can interrupt a check that waits on a worker.
        tokio::select! {
            biased;
            _ = &mut stop => break,
            Ok(()) = policies.changed() => {
                let Some(policy) = policies.borrow_and_update().clone() else {
                    continue;
                };
                tokio::select! {
                    _ = &mut stop => break,
                    _ = manager.set_policy(policy) => {}
                }
            }
            _ = ticks.tick() => {
                log::debug!("tick");
                tokio::select! {
                    _ = &mut stop => break,
                    _ = manager.check() => {}
                }
            }
            Some(query) = queries.recv() => query.respond(&manager),
            Some((kind, incident)) = incidents.recv() => manager.file(kind, incident),
        }
    }
}
