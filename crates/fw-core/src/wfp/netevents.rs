//! Live network events (blocked and allowed connections) through `FwpmNetEventSubscribe`.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Local};
use crossbeam_channel::{bounded, Receiver, Sender};
use tracing::{debug, warn};
use windows::core::GUID;
use windows::Win32::Foundation::{ERROR_SUCCESS, FILETIME, HANDLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use crate::error::{FwError, Result};
use crate::path_util::{file_name_of, nt_to_dos_path};
use crate::rules::Protocol;
use crate::wfp::engine::{check_wfp, free_wfp, WfpEngine};
use crate::wfp::ids::{CONNECT_LAYERS, FLOW_ESTABLISHED_LAYERS, RECV_ACCEPT_LAYERS};

/// Events buffered for the consumer; older ones are dropped when it falls behind.
const CHANNEL_CAPACITY: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetEventAction {
    Blocked,
    Allowed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetEventDirection {
    Outbound,
    Inbound,
    Unknown,
}

/// Which firewall decided the outcome. Network events are system-wide: the drops of
/// Windows Firewall and of any other filter are reported too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSource {
    /// One of our filters matched.
    Firewall,
    /// Another filter installed on the system matched.
    External,
}

#[derive(Debug, Clone)]
pub struct NetEvent {
    pub timestamp: DateTime<Local>,
    pub action: NetEventAction,
    pub direction: NetEventDirection,
    pub source: EventSource,
    pub protocol: &'static str,
    pub local_addr: Option<IpAddr>,
    pub local_port: u16,
    pub remote_addr: Option<IpAddr>,
    pub remote_port: u16,
    /// DOS path of the executable; empty for the system and for packaged (UWP) apps.
    pub app_path: String,
    pub app_name: String,
    pub filter_id: u64,
    /// Run-time layer id; resolved into a direction by the subscription.
    pub(crate) layer_id: u16,
}

/// One-line rendering, as used by the CLI.
impl std::fmt::Display for NetEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let action = match self.action {
            NetEventAction::Blocked => "BLOCK",
            NetEventAction::Allowed => "ALLOW",
        };
        let direction = match self.direction {
            NetEventDirection::Outbound => "OUT",
            NetEventDirection::Inbound => "IN ",
            NetEventDirection::Unknown => "?  ",
        };
        let remote = self
            .remote_addr
            .map(|ip| format!("{ip}:{}", self.remote_port))
            .unwrap_or_else(|| "-".to_string());
        let source = match self.source {
            EventSource::Firewall => "",
            EventSource::External => " [other firewall]",
        };
        write!(
            f,
            "[{}] {action} {direction} {:5} {:24} -> {:22} ({}){source}",
            self.timestamp.format("%H:%M:%S"),
            self.protocol,
            self.app_name,
            remote,
            self.app_path
        )
    }
}

/// State shared with the callback, which WFP invokes on its own threads.
///
/// It lives for the whole process: a callback may still be running when the
/// subscription is dropped, so it must never point to freed memory. The callback only
/// reads this state and pushes to the channel; anything slower, such as calling back
/// into the engine, happens on the consumer thread.
#[derive(Default)]
struct Shared {
    sender: Option<Sender<NetEvent>>,
    /// Filter ids of rust-firewall, refreshed after every apply.
    own_filters: HashSet<u64>,
    /// Second destination of the blocked connections, for the block popup of the
    /// GUI. Unlike the main channel, it outlives the subscriptions: the popup
    /// watcher of the GUI runs for the whole process.
    alert_sender: Option<Sender<NetEvent>>,
}

fn shared() -> &'static Mutex<Shared> {
    static SHARED: OnceLock<Mutex<Shared>> = OnceLock::new();
    SHARED.get_or_init(|| Mutex::new(Shared::default()))
}

fn lock_shared() -> std::sync::MutexGuard<'static, Shared> {
    shared()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A live subscription. Dropping it unsubscribes and puts the engine options back.
///
/// Read events with [`Self::try_recv`] or [`Self::recv_timeout`].
/// One subscription per process: starting a new one disconnects the previous receiver.
pub struct NetEventSubscription {
    engine: Arc<WfpEngine>,
    handle: HANDLE,
    /// Engine options we changed, with their previous value.
    restore: Vec<(FWPM_ENGINE_OPTION, u32)>,
    rx: Receiver<NetEvent>,
    /// Run-time layer ids resolved into layer keys.
    layer_keys: HashMap<u16, Option<GUID>>,
    /// Filter ids resolved into their owner (see [`Self::source_of`]).
    sources: HashMap<u64, EventSource>,
}

/// Upper bound of the ownership cache, in entries.
const SOURCE_CACHE_LIMIT: usize = 4096;

impl NetEventSubscription {
    /// Subscribes to dropped connections, and to allowed ones when `include_allowed`.
    pub fn start(engine: Arc<WfpEngine>, include_allowed: bool) -> Result<Self> {
        let restore = set_engine_options(&engine, include_allowed);

        let (tx, rx) = bounded(CHANNEL_CAPACITY);
        {
            let mut shared = lock_shared();
            shared.sender = Some(tx);
            shared.own_filters.clear();
        }
        Self::refresh_own_filters(&engine);

        let mut handle = HANDLE::default();
        let code = unsafe {
            FwpmNetEventSubscribe1(
                engine.handle(),
                &FWPM_NET_EVENT_SUBSCRIPTION0::default(),
                Some(net_event_callback),
                None,
                &mut handle,
            )
        };
        if code != ERROR_SUCCESS.0 {
            lock_shared().sender = None;
            restore_engine_options(&engine, &restore);
            return Err(FwError::Wfp {
                op: "FwpmNetEventSubscribe1",
                code,
            });
        }

        debug!("WFP NetEvent subscription started");
        Ok(Self {
            engine,
            handle,
            restore,
            rx,
            layer_keys: HashMap::new(),
            sources: HashMap::new(),
        })
    }

    /// Next pending event, with its direction resolved. `None` when none is pending.
    pub fn try_recv(&mut self) -> Option<NetEvent> {
        let event = self.rx.try_recv().ok()?;
        self.resolve(event)
    }

    /// Like [`Self::try_recv`], but waits up to `timeout` for an event.
    pub fn recv_timeout(&mut self, timeout: Duration) -> Option<NetEvent> {
        if let Some(event) = self.try_recv() {
            return Some(event);
        }
        // Nothing was waiting: block for the next one, which is consumed here and
        // must be resolved too, not thrown away.
        let event = self.rx.recv_timeout(timeout).ok()?;
        self.resolve(event)
    }

    /// Resolves the direction of an event just taken from the channel. Skips the
    /// events of the informational layers by taking the next pending event instead.
    fn resolve(&mut self, event: NetEvent) -> Option<NetEvent> {
        let mut event = event;
        loop {
            match self.layer_key_of(event.layer_id) {
                None => return Some(self.confirm_source(event)),
                // The authorization layer already reported the flow.
                Some(key) if FLOW_ESTABLISHED_LAYERS.contains(&key) => {
                    event = self.rx.try_recv().ok()?;
                }
                Some(key) => {
                    event.direction =
                        direction_from_layer(&key).unwrap_or(NetEventDirection::Unknown);
                    return Some(self.confirm_source(event));
                }
            }
        }
    }

    /// The callback attributes events with a snapshot of our filter ids. Filters
    /// are re-created (with new ids) on every apply, so right after an apply made
    /// by another process an event of ours can look external: the provider of the
    /// filter has the last word.
    fn confirm_source(&mut self, mut event: NetEvent) -> NetEvent {
        if event.source == EventSource::External {
            event.source = self.source_of(event.filter_id);
        }
        event
    }

    /// Who owns a filter, by its provider key. Cached; a filter id is never reused.
    fn source_of(&mut self, filter_id: u64) -> EventSource {
        if let Some(cached) = self.sources.get(&filter_id) {
            return *cached;
        }
        let is_ours = unsafe {
            let mut filter: *mut FWPM_FILTER0 = std::ptr::null_mut();
            let code = FwpmFilterGetById0(self.engine.handle(), filter_id, &mut filter);
            let ours = code == ERROR_SUCCESS.0
                && !filter.is_null()
                && (*filter)
                    .providerKey
                    .as_ref()
                    .is_some_and(|key| *key == super::ids::PROVIDER_GUID);
            free_wfp(&mut filter);
            ours
        };
        let source = if is_ours {
            EventSource::Firewall
        } else {
            EventSource::External
        };
        if self.sources.len() >= SOURCE_CACHE_LIMIT {
            self.sources.clear();
        }
        self.sources.insert(filter_id, source);
        source
    }

    /// Re-reads which filter ids belong to rust-firewall, so events can be attributed.
    /// To call after every apply or disable. Returns how many were found.
    pub fn refresh_own_filters(engine: &WfpEngine) -> usize {
        match engine.own_filter_ids() {
            Ok(ids) => {
                let count = ids.len();
                lock_shared().own_filters = ids.into_iter().collect();
                count
            }
            Err(e) => {
                warn!("Could not enumerate rust-firewall filters: {e}");
                0
            }
        }
    }

    /// Same as [`Self::refresh_own_filters`], for the engine of this subscription.
    pub fn resync(&mut self) -> usize {
        self.sources.clear();
        Self::refresh_own_filters(&self.engine)
    }

    /// Replaces the set of filter ids the callback attributes events to, from a
    /// snapshot the caller already took (see [`crate::WfpEngine::snapshot`]).
    pub fn set_own_filter_ids(ids: Vec<u64>) {
        lock_shared().own_filters = ids.into_iter().collect();
    }

    /// Where the callback also sends the blocked connections of an identified
    /// application: the block popup of the GUI (see [`crate::BlockAlertQueue`]).
    /// A bounded channel is expected; events are dropped, never waited for.
    pub fn set_alert_sender(sender: Sender<NetEvent>) {
        lock_shared().alert_sender = Some(sender);
    }

    /// The layer key of a run-time layer id, cached. `None` when WFP does not know it.
    fn layer_key_of(&mut self, layer_id: u16) -> Option<GUID> {
        if let Some(cached) = self.layer_keys.get(&layer_id) {
            return *cached;
        }
        let resolved = unsafe {
            let mut layer: *mut FWPM_LAYER0 = std::ptr::null_mut();
            let code = FwpmLayerGetById0(self.engine.handle(), layer_id, &mut layer);
            let key = (code == ERROR_SUCCESS.0 && !layer.is_null()).then(|| (*layer).layerKey);
            free_wfp(&mut layer);
            key
        };
        self.layer_keys.insert(layer_id, resolved);
        resolved
    }
}

impl Drop for NetEventSubscription {
    fn drop(&mut self) {
        unsafe {
            let _ = FwpmNetEventUnsubscribe0(self.engine.handle(), self.handle);
        }
        restore_engine_options(&self.engine, &self.restore);
        lock_shared().sender = None;
        debug!("WFP NetEvent subscription stopped");
    }
}

/// Enables what the subscription needs, keeping the previous values to restore them.
/// The options are engine-wide: other firewalls read them too, so ours are only
/// added to the current ones.
fn set_engine_options(engine: &WfpEngine, include_allowed: bool) -> Vec<(FWPM_ENGINE_OPTION, u32)> {
    let mut keywords = FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST | FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST;
    if include_allowed {
        keywords |= FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW;
    }
    let wanted = [
        (FWPM_ENGINE_COLLECT_NET_EVENTS, 1),
        (FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, keywords),
    ];

    let mut restore = Vec::new();
    for (option, minimum) in wanted {
        let current = match get_uint32_option(engine, option) {
            Ok(value) => value,
            Err(e) => {
                warn!("Could not read engine option {option:?}: {e}");
                continue;
            }
        };
        if current | minimum == current {
            continue;
        }
        if let Err(e) = set_uint32_option(engine, option, current | minimum) {
            warn!("Could not set engine option {option:?}: {e}");
            continue;
        }
        restore.push((option, current));
    }
    restore
}

fn restore_engine_options(engine: &WfpEngine, restore: &[(FWPM_ENGINE_OPTION, u32)]) {
    for (option, value) in restore {
        if let Err(e) = set_uint32_option(engine, *option, *value) {
            warn!("Could not restore engine option {option:?}: {e}");
        }
    }
}

fn get_uint32_option(engine: &WfpEngine, option: FWPM_ENGINE_OPTION) -> Result<u32> {
    let mut value: *mut FWP_VALUE0 = std::ptr::null_mut();
    unsafe {
        check_wfp(
            "FwpmEngineGetOption0",
            FwpmEngineGetOption0(engine.handle(), option, &mut value),
        )?;
        let outcome = if (*value).r#type == FWP_UINT32 {
            Ok((*value).Anonymous.uint32)
        } else {
            Err(FwError::Other(format!(
                "engine option {option:?} is not a UINT32"
            )))
        };
        free_wfp(&mut value);
        outcome
    }
}

fn set_uint32_option(engine: &WfpEngine, option: FWPM_ENGINE_OPTION, value: u32) -> Result<()> {
    let value = FWP_VALUE0 {
        r#type: FWP_UINT32,
        Anonymous: FWP_VALUE0_0 { uint32: value },
    };
    unsafe {
        check_wfp(
            "FwpmEngineSetOption0",
            FwpmEngineSetOption0(engine.handle(), option, &value),
        )
    }
}

unsafe extern "system" fn net_event_callback(_context: *mut c_void, event: *const FWPM_NET_EVENT2) {
    let Some(event) = (unsafe { event.as_ref() }) else {
        return;
    };
    let Some(net_event) = classify_event(event) else {
        return;
    };

    let shared = lock_shared();
    let Some(sender) = &shared.sender else {
        return;
    };
    if sender.is_full() {
        debug!("Network event dropped: the consumer fell behind");
    }
    let _ = sender.try_send(net_event.clone());
    // Every blocked application is forwarded, whoever blocked it: the watcher
    // tells ours from the others with the engine, which must not be called here.
    if net_event.action == NetEventAction::Blocked && !net_event.app_path.is_empty() {
        if let Some(alerts) = &shared.alert_sender {
            if alerts.is_full() {
                debug!("Block alert dropped: the popup watcher fell behind");
            }
            let _ = alerts.try_send(net_event);
        }
    }
}

/// Extracts what we log from a connection drop or allow. Returns `None` for the other
/// event types (IPsec failures, capability changes, ...).
///
/// Only `filterId` and `layerId` are read from the classify structures. `msFwpDirection`
/// is not trusted: events carry values there that are neither inbound nor outbound, and
/// simplewall works around the same field (its issue #581). The direction comes from
/// the layer instead, resolved on the consumer thread.
fn classify_event(event: &FWPM_NET_EVENT2) -> Option<NetEvent> {
    let (action, filter_id, layer_id) = match event.r#type {
        FWPM_NET_EVENT_TYPE_CLASSIFY_DROP => {
            let drop = unsafe { event.Anonymous.classifyDrop.as_ref() }?;
            (NetEventAction::Blocked, drop.filterId, drop.layerId)
        }
        FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW => {
            let allow = unsafe { event.Anonymous.classifyAllow.as_ref() }?;
            (NetEventAction::Allowed, allow.filterId, allow.layerId)
        }
        _ => return None,
    };

    let header = &event.header;
    let (local_addr, remote_addr) = unsafe { addresses_of(header) };
    let (app_path, app_name) = unsafe { app_identity_of(header) };
    let source = if lock_shared().own_filters.contains(&filter_id) {
        EventSource::Firewall
    } else {
        EventSource::External
    };

    Some(NetEvent {
        timestamp: event_time(header.timeStamp),
        action,
        direction: NetEventDirection::Unknown,
        source,
        protocol: Protocol::from_ip_proto(header.ipProtocol),
        local_addr,
        local_port: header.localPort,
        remote_addr,
        remote_port: header.remotePort,
        app_path,
        app_name,
        filter_id,
        layer_id,
    })
}

/// When the event happened, as stamped by the filter engine. Not the receipt time:
/// a new subscription is first sent the events of the last few seconds.
fn event_time(filetime: FILETIME) -> DateTime<Local> {
    // FILETIME counts 100 ns intervals since 1601; 116 444 736 000 000 000 of them
    // separate that origin from the Unix epoch.
    const UNIX_OFFSET_100NS: i64 = 116_444_736_000_000_000;
    let ticks = (i64::from(filetime.dwHighDateTime) << 32) | i64::from(filetime.dwLowDateTime);
    DateTime::from_timestamp_micros((ticks - UNIX_OFFSET_100NS) / 10)
        .map(|utc| utc.with_timezone(&Local))
        .unwrap_or_else(Local::now)
}
/// The layer tells the direction: connections are authorized on the connect layers
/// (outbound) and accepted on the receive/accept layers (inbound).
fn direction_from_layer(layer: &GUID) -> Option<NetEventDirection> {
    if RECV_ACCEPT_LAYERS.contains(layer) {
        Some(NetEventDirection::Inbound)
    } else if CONNECT_LAYERS.contains(layer) {
        Some(NetEventDirection::Outbound)
    } else {
        None
    }
}

unsafe fn addresses_of(header: &FWPM_NET_EVENT_HEADER2) -> (Option<IpAddr>, Option<IpAddr>) {
    let is_set = |flag: u32| header.flags & flag != 0;
    match header.ipVersion {
        FWP_IP_VERSION_V4 => (
            is_set(FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET)
                .then_some(IpAddr::V4(Ipv4Addr::from(header.Anonymous1.localAddrV4))),
            is_set(FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET)
                .then_some(IpAddr::V4(Ipv4Addr::from(header.Anonymous2.remoteAddrV4))),
        ),
        FWP_IP_VERSION_V6 => (
            is_set(FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET).then_some(IpAddr::V6(Ipv6Addr::from(
                header.Anonymous1.localAddrV6.byteArray16,
            ))),
            is_set(FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET).then_some(IpAddr::V6(Ipv6Addr::from(
                header.Anonymous2.remoteAddrV6.byteArray16,
            ))),
        ),
        _ => (None, None),
    }
}

/// The application behind an event: a path for desktop programs, empty for the
/// system and for packaged (UWP) apps, which are identified by a SID, not by a path.
unsafe fn app_identity_of(header: &FWPM_NET_EVENT_HEADER2) -> (String, String) {
    let path = app_id_path(&header.appId);
    if path.is_empty() {
        (String::new(), "System".to_string())
    } else {
        let name = file_name_of(&path);
        (path, name)
    }
}

/// Decodes the UTF-16 NT path of an application id into a DOS path.
unsafe fn app_id_path(blob: &FWP_BYTE_BLOB) -> String {
    if blob.data.is_null() || blob.size < 2 {
        return String::new();
    }
    let units = std::slice::from_raw_parts(blob.data.cast::<u16>(), blob.size as usize / 2);
    let nt_path = String::from_utf16_lossy(units);
    if !nt_path.starts_with('\\') {
        return String::new();
    }
    nt_to_dos_path(&nt_path)
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    #[test]
    fn direction_comes_from_the_layer() {
        assert_eq!(
            direction_from_layer(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
            Some(NetEventDirection::Inbound)
        );
        assert_eq!(
            direction_from_layer(&FWPM_LAYER_ALE_AUTH_CONNECT_V6),
            Some(NetEventDirection::Outbound)
        );
        assert_eq!(
            direction_from_layer(&FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4),
            None
        );
    }

    #[test]
    fn event_time_is_the_engine_stamp() {
        let unix_epoch = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let expected = DateTime::<Utc>::from_timestamp_micros(-11_644_473_600_000_000)
            .unwrap()
            .with_timezone(&Local);
        assert_eq!(event_time(unix_epoch), expected);

        // 2020-01-01T00:00:00Z is 132 223 104 000 000 000 intervals after 1601.
        let new_year_2020 = FILETIME {
            dwLowDateTime: 0x6905_0000,
            dwHighDateTime: 0x01D5_C036,
        };
        let expected = DateTime::<Utc>::from_timestamp_micros(1_577_836_800_000_000).unwrap();
        assert_eq!(event_time(new_year_2020).with_timezone(&Utc), expected);
    }

    #[test]
    fn non_path_application_ids_are_not_decoded() {
        let mut units: Vec<u16> = "S-1-15-2-1".encode_utf16().collect();
        let blob = FWP_BYTE_BLOB {
            size: (units.len() * 2) as u32,
            data: units.as_mut_ptr().cast::<u8>(),
        };
        assert_eq!(unsafe { app_id_path(&blob) }, "");

        let blob = FWP_BYTE_BLOB {
            size: 2,
            data: std::ptr::null_mut(),
        };
        assert_eq!(unsafe { app_id_path(&blob) }, "");
    }
}
