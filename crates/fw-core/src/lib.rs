pub mod alerts;
pub mod autostart;
pub mod config;
pub mod connections;
pub mod error;
pub mod eventlog;
pub mod i18n;
pub mod import;
pub mod path_util;
pub mod privilege;
pub mod rules;
pub mod wfp;

pub use alerts::BlockAlertQueue;
pub use config::FirewallConfig;
pub use connections::{list_active_connections, ActiveConnection, ConnProtocol};
pub use error::{FwError, Result, RuleProblem};
pub use eventlog::{log_path_for, EventLog, HISTORY_LINES};
pub use i18n::{language, set_language, tr, tr_args, Language};
pub use import::{import_blocklist_file, import_simplewall_xml, ImportReport};
pub use privilege::is_elevated;
/// `FWPM_FILTER_FLAG_INDEXED`: the filter has an explicit weight.
pub const FILTER_FLAG_INDEXED: u32 =
    windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_FLAG_INDEXED.0;
/// `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`: the decision cannot be overridden.
pub const FILTER_FLAG_HARD: u32 = windows::Win32::NetworkManagement::WindowsFilteringPlatform::
    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
    .0;
pub use rules::{AppEntry, CustomRule, FirewallMode, Protocol, RuleAction, RuleDirection};
pub use wfp::filters::DEFAULT_POLICY_FILTER_PREFIX;
pub use wfp::{
    validate_rule, ApplyReport, EventSource, FilterSnapshot, FilterSummary, NetEvent,
    NetEventAction, NetEventDirection, NetEventSubscription, OwnFilter, WfpEngine,
};
