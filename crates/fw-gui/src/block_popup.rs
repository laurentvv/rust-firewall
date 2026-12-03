//! The block popup: raised by a watcher thread the moment the firewall blocks an
//! application by its default policy.
//!
//! The decision is taken in a thread, not in a frame of the window, on purpose: a
//! hidden or minimized window gets no frame, and the popup must be able to wake it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossbeam_channel::Receiver;
use eframe::egui;
use fw_core::{BlockAlertQueue, EventSource, NetEvent, NetEventAction, NetEventSubscription, WfpEngine};
use tracing::debug;
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::WindowsAndMessaging::{
    IsIconic, IsWindowVisible, ShowWindow, SW_RESTORE, SW_SHOWNA,
};

/// Blocked connections buffered for the watcher. Beyond that they are dropped:
/// a popup asks about an application once anyway.
const ALERT_CHANNEL_CAPACITY: usize = 256;

/// Events older than this are the history WFP replays to a new subscription, not
/// a connection that was just blocked.
const MAX_AGE: Duration = Duration::from_secs(30);

fn max_age() -> chrono::Duration {
    chrono::Duration::from_std(MAX_AGE).unwrap_or_else(|_| chrono::Duration::seconds(30))
}

/// Upper bound of the catch-all filter cache, in entries.
const FILTER_CACHE_LIMIT: usize = 4096;

/// What the window thread shares with the watcher.
#[derive(Clone)]
pub struct BlockPopup {
    /// The applications waiting for an answer, shown together in one window.
    alerts: Arc<Mutex<BlockAlertQueue>>,
    /// Whether the user wants popups (`popup_on_block`).
    enabled: Arc<AtomicBool>,
}

impl BlockPopup {
    /// Starts the watcher for the window of `ctx`. The blocked connections of
    /// every subscription of the process are sent to it from now on.
    pub fn start(ctx: egui::Context, engine: Arc<WfpEngine>, window: Option<isize>) -> Self {
        let (sender, events) = crossbeam_channel::bounded(ALERT_CHANNEL_CAPACITY);
        NetEventSubscription::set_alert_sender(sender);

        let popup = Self {
            alerts: Arc::new(Mutex::new(BlockAlertQueue::new())),
            enabled: Arc::new(AtomicBool::new(true)),
        };
        let watched = popup.clone();
        std::thread::Builder::new()
            .name("block-popup".into())
            .spawn(move || watch(events, engine, watched, ctx, window))
            .expect("the block popup watcher could not start");
        popup
    }

    /// Whether popups are wanted. To call whenever the setting may have changed.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Applies `update` to the popups and returns what it gives.
    pub fn with_alerts<R>(&self, update: impl FnOnce(&mut BlockAlertQueue) -> R) -> R {
        let mut alerts = self.alerts.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        update(&mut alerts)
    }
}

/// Reads the blocked connections until the process ends and raises the popups.
fn watch(
    events: Receiver<NetEvent>,
    engine: Arc<WfpEngine>,
    popup: BlockPopup,
    ctx: egui::Context,
    window: Option<isize>,
) {
    let mut catch_all: HashMap<u64, bool> = HashMap::new();
    for mut event in events {
        if !popup.enabled.load(Ordering::Relaxed)
            || event.action != NetEventAction::Blocked
            || event.app_path.is_empty()
            || chrono::Local::now() - event.timestamp > max_age()
        {
            continue;
        }
        // A popup is about the default policy, and the engine has the last word
        // on who blocked: the callback only knows a snapshot of our filters.
        if !is_catch_all(&engine, &mut catch_all, event.filter_id) {
            continue;
        }
        event.source = EventSource::Firewall;
        let (added, first) = popup.with_alerts(|alerts| {
            let first = alerts.is_empty();
            (alerts.offer(event), first)
        });
        if added && first {
            debug!("Block popup raised");
            wake(&ctx, window);
        } else if added {
            // The window is already up: the list just grows.
            ctx.request_repaint();
        }
    }
}

/// Whether the filter that decided a connection is one of the catch-all filters
/// of rust-firewall. Cached: a filter id is never reused.
fn is_catch_all(
    engine: &WfpEngine,
    cache: &mut HashMap<u64, bool>,
    filter_id: u64,
) -> bool {
    if let Some(known) = cache.get(&filter_id) {
        return *known;
    }
    // Unknown id: a filter installed by the CLI or the service a moment ago, or
    // a filter of another firewall.
    let known = engine.is_default_policy_filter(filter_id).unwrap_or(false);
    if cache.len() >= FILTER_CACHE_LIMIT {
        cache.clear();
    }
    cache.insert(filter_id, known);
    known
}

/// Makes the window get a frame: shown when it was hidden, restored when it was
/// minimized, then repainted at once instead of at the next idle frame.
fn wake(ctx: &egui::Context, window: Option<isize>) {
    if let Some(window) = window {
        // ShowWindow is called from another thread than the window's, which is
        // allowed; without activation, the frame that shows the popup takes it.
        unsafe {
            let window = HWND(window as *mut core::ffi::c_void);
            if !IsWindowVisible(window).as_bool() {
                let _ = ShowWindow(window, SW_SHOWNA);
            } else if IsIconic(window).as_bool() {
                let _ = ShowWindow(window, SW_RESTORE);
            }
        }
    }
    ctx.request_repaint();
}
