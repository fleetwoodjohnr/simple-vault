//! Progress and cancellation for long operations. The window numbers each operation.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::locked;

#[derive(Default)]
pub struct Ops(Mutex<HashMap<u32, Arc<AtomicBool>>>);

impl Ops {
    /// Asks every running operation to stop (used when locking).
    pub fn cancel_all(&self) {
        locked(&self.0).values().for_each(|f| f.store(true, Ordering::SeqCst));
    }

    pub fn busy(&self) -> bool {
        !locked(&self.0).is_empty()
    }
}

#[derive(Clone, Serialize)]
struct Progress {
    op: u32,
    done: u64,
    total: u64,
}

pub struct Operation {
    app: AppHandle,
    op: u32,
    total: u64,
    done: u64,
    last: Instant,
    cancel: Arc<AtomicBool>,
}

impl Operation {
    /// `total` is 0 when unknown.
    pub fn start(app: &AppHandle, op: u32, total: u64) -> Operation {
        let cancel = Arc::new(AtomicBool::new(false));
        locked(&app.state::<Ops>().0).insert(op, cancel.clone());
        Operation { app: app.clone(), op, total, done: 0, last: Instant::now(), cancel }
    }

    /// The callback handed to the core.
    pub fn callback(&mut self) -> impl FnMut(u64) -> bool + '_ {
        move |n| {
            self.done += n;
            if self.last.elapsed() >= Duration::from_millis(120) {
                self.last = Instant::now();
                let _ = self.app.emit("progress", Progress { op: self.op, done: self.done, total: self.total });
            }
            !self.cancel.load(Ordering::Relaxed)
        }
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        locked(&self.app.state::<Ops>().0).remove(&self.op);
    }
}

#[tauri::command]
pub fn cancel_op(ops: State<'_, Ops>, op: u32) {
    if let Some(flag) = locked(&ops.0).get(&op) {
        flag.store(true, Ordering::SeqCst);
    }
}

/// Size of files and folders on disk, for progress estimates. Links are not followed.
pub fn disk_size(paths: &[std::path::PathBuf]) -> u64 {
    let mut stack: Vec<std::path::PathBuf> = paths.to_vec();
    let mut total = 0u64;
    let mut seen = 0u32;
    while let Some(p) = stack.pop() {
        seen += 1;
        if seen > 200_000 {
            return 0;
        }
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => stack.extend(std::fs::read_dir(&p).into_iter().flatten().flatten().map(|e| e.path())),
            Ok(m) if m.is_file() => total = total.saturating_add(m.len()),
            _ => {}
        }
    }
    total
}
