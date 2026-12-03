//! Block alerts: the connections that deserve a popup, grouped in one list.
//!
//! A popup is about an application blocked by the default policy. All the applications
//! waiting for an answer are shown together, so that the burst at logon is one window
//! and not one popup per program. Once the user has answered (or ignored) an
//! application, it is not asked about again during the session: a firewall that keeps
//! asking gets switched off.

use std::collections::HashSet;

use crate::wfp::{EventSource, NetEvent, NetEventAction};

#[derive(Debug, Default)]
pub struct BlockAlertQueue {
    /// Blocked connections waiting for an answer, in arrival order.
    queue: Vec<NetEvent>,
    /// Applications already presented (lower-cased paths).
    seen: HashSet<String>,
}

impl BlockAlertQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Offers a blocked connection. Only our own blocks of an identified application
    /// are accepted, once per application. Returns `true` when it was added to the list.
    pub fn offer(&mut self, event: NetEvent) -> bool {
        if event.action != NetEventAction::Blocked
            || event.source != EventSource::Firewall
            || event.app_path.is_empty()
        {
            return false;
        }
        if !self.seen.insert(event.app_path.to_lowercase()) {
            return false;
        }
        self.queue.push(event);
        true
    }

    /// The blocked applications waiting for an answer, oldest first.
    pub fn entries(&self) -> &[NetEvent] {
        &self.queue
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Removes the application of `app_path` from the list (answered or ignored).
    pub fn remove(&mut self, app_path: &str) {
        self.queue
            .retain(|event| !event.app_path.eq_ignore_ascii_case(app_path));
    }

    /// Forgets every waiting application. The ones already presented stay so.
    pub fn clear(&mut self) {
        self.queue.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wfp::NetEventDirection;
    use chrono::TimeZone;
    use std::net::{IpAddr, Ipv4Addr};

    fn event(app: &str, action: NetEventAction, source: EventSource) -> NetEvent {
        NetEvent {
            timestamp: chrono::Local.with_ymd_and_hms(2026, 12, 3, 21, 0, 0).unwrap(),
            action,
            direction: NetEventDirection::Outbound,
            source,
            protocol: "TCP",
            local_addr: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 18))),
            local_port: 50000,
            remote_addr: Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
            remote_port: 443,
            app_path: app.into(),
            app_name: crate::path_util::file_name_of(app),
            filter_id: 7,
            layer_id: 48,
        }
    }

    #[test]
    fn only_our_blocks_of_an_identified_app_are_offered() {
        let mut queue = BlockAlertQueue::new();
        let blocked = NetEventAction::Blocked;
        let allowed = NetEventAction::Allowed;

        assert!(!queue.offer(event("", blocked, EventSource::Firewall)), "no app");
        assert!(!queue.offer(event("C:\\a.exe", allowed, EventSource::Firewall)), "allowed");
        assert!(
            !queue.offer(event("C:\\a.exe", blocked, EventSource::External)),
            "someone else's block"
        );
        assert!(queue.is_empty());

        assert!(queue.offer(event("C:\\a.exe", blocked, EventSource::Firewall)));
        assert_eq!(queue.entries()[0].app_name, "a.exe");
    }

    #[test]
    fn an_application_is_asked_about_once_per_session() {
        let mut queue = BlockAlertQueue::new();
        let blocked = NetEventAction::Blocked;
        let ours = EventSource::Firewall;

        assert!(queue.offer(event("C:\\Tools\\App.exe", blocked, ours)), "added");
        assert!(!queue.offer(event("C:\\Tools\\App.exe", blocked, ours)), "same app");
        assert!(
            !queue.offer(event("c:\\tools\\app.exe", blocked, ours)),
            "same app, other case"
        );
        assert_eq!(queue.entries().len(), 1);

        assert!(queue.offer(event("C:\\Tools\\Other.exe", blocked, ours)), "grouped");
        assert_eq!(queue.entries().len(), 2);
    }

    #[test]
    fn applications_are_grouped_and_answered_one_by_one() {
        let mut queue = BlockAlertQueue::new();
        for app in ["C:\\a.exe", "C:\\b.exe", "C:\\c.exe"] {
            queue.offer(event(app, NetEventAction::Blocked, EventSource::Firewall));
        }
        let names: Vec<_> = queue.entries().iter().map(|e| e.app_name.as_str()).collect();
        assert_eq!(names, ["a.exe", "b.exe", "c.exe"]);

        queue.remove("C:\\B.EXE");
        let names: Vec<_> = queue.entries().iter().map(|e| e.app_name.as_str()).collect();
        assert_eq!(names, ["a.exe", "c.exe"]);
        assert!(!queue.is_empty());
    }

    #[test]
    fn clearing_drops_waiting_apps_but_not_the_memory_of_presented_apps() {
        let mut queue = BlockAlertQueue::new();
        for app in ["C:\\a.exe", "C:\\b.exe"] {
            queue.offer(event(app, NetEventAction::Blocked, EventSource::Firewall));
        }
        queue.clear();
        assert!(queue.is_empty());

        assert!(
            !queue.offer(event("C:\\a.exe", NetEventAction::Blocked, EventSource::Firewall)),
            "already presented: not asked again"
        );
        assert!(queue.is_empty());
    }
}
