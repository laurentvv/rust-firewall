//! WFP engine session: provider, sublayer and filter lifecycle.

use std::ffi::c_void;

use tracing::{debug, info};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use crate::config::FirewallConfig;
use crate::error::{FwError, Result};
use crate::privilege::is_elevated;
use crate::rules::RuleAction;

use super::{filters, ids};

/// How long to wait for a transaction started elsewhere (another instance, Windows
/// Firewall) before giving up.
const TRANSACTION_TIMEOUT_MS: u32 = 9000;

/// Outcome of a successful [`WfpEngine::apply_config`].
#[derive(Debug, Clone)]
pub struct ApplyReport {
    pub filter_count: usize,
    /// Configuration entries that could not be turned into filters.
    pub warnings: Vec<String>,
}

/// What is currently installed on the system.
#[derive(Debug, Clone)]
pub struct FilterSummary {
    pub active: bool,
    pub filter_count: usize,
    /// Whether the installed objects survive a reboot.
    pub persistent: bool,
}

/// Everything the engine holds for rust-firewall, read in one pass.
#[derive(Debug, Clone)]
pub struct FilterSnapshot {
    pub filters: Vec<OwnFilter>,
    /// Whether the installed objects survive a reboot.
    pub persistent: bool,
}

impl FilterSnapshot {
    pub fn summary(&self) -> FilterSummary {
        FilterSummary {
            active: !self.filters.is_empty(),
            filter_count: self.filters.len(),
            persistent: self.persistent,
        }
    }

    /// Ids of the catch-all filters. A connection they blocked was blocked by the
    /// default policy, not by an explicit rule.
    pub fn default_policy_filter_ids(&self) -> Vec<u64> {
        self.filters
            .iter()
            .filter(|filter| filter.is_default_policy())
            .map(|filter| filter.id)
            .collect()
    }
}

/// One installed rust-firewall filter, as the engine reports it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct OwnFilter {
    pub name: String,
    /// Short name of the filtering layer (see [`ids::layer_name`]).
    pub layer: &'static str,
    /// Raw `FWPM_FILTER_FLAG_*` bits.
    pub flags: u32,
    pub id: u64,
}

impl OwnFilter {
    pub fn is_boottime(&self) -> bool {
        self.flags & FWPM_FILTER_FLAG_BOOTTIME.0 != 0
    }

    pub fn is_persistent(&self) -> bool {
        self.flags & FWPM_FILTER_FLAG_PERSISTENT.0 != 0
    }

    /// Whether this is one of the catch-all filters deciding the firewall mode.
    pub fn is_default_policy(&self) -> bool {
        self.name.starts_with(filters::DEFAULT_POLICY_FILTER_PREFIX)
    }
}

/// Checks a status code returned by the WFP API.
pub(crate) fn check_wfp(op: &'static str, code: u32) -> Result<()> {
    if code == ERROR_SUCCESS.0 {
        Ok(())
    } else {
        Err(FwError::Wfp { op, code })
    }
}

/// Frees memory allocated by the WFP API. `FwpmFreeMemory0` nulls the pointer it is given.
pub(crate) unsafe fn free_wfp<T>(ptr: &mut *mut T) {
    if ptr.is_null() {
        return;
    }
    let mut raw = ptr.cast::<c_void>();
    FwpmFreeMemory0(&mut raw);
    *ptr = raw.cast();
}

fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn persistence_flags(persistent: bool, flag: u32) -> u32 {
    if persistent {
        flag
    } else {
        0
    }
}

/// An object has to be recreated when its persistence differs from the requested one.
fn needs_rebuild(existing: Option<u32>, flag: u32, persistent: bool) -> bool {
    existing.is_some_and(|flags| (flags & flag != 0) != persistent)
}

/// Flags of the object returned by a `Fwpm*GetByKey0` call, or `None` when it is
/// not installed.
unsafe fn installed_flags<T>(
    code: u32,
    object: *mut T,
    flags: unsafe fn(*mut T) -> u32,
) -> Option<u32> {
    if code != ERROR_SUCCESS.0 || object.is_null() {
        debug!("Object not installed (status 0x{code:08X})");
        return None;
    }
    Some(flags(object))
}

unsafe fn provider_flags_of(provider: *mut FWPM_PROVIDER0) -> u32 {
    (*provider).flags
}

unsafe fn sublayer_flags_of(sublayer: *mut FWPM_SUBLAYER0) -> u32 {
    (*sublayer).flags
}

pub struct WfpEngine {
    handle: HANDLE,
}

// The engine handle is an RPC context handle; the RPC runtime serializes calls made
// from several threads.
unsafe impl Send for WfpEngine {}
unsafe impl Sync for WfpEngine {}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        if !self.handle.is_invalid() && !self.handle.0.is_null() {
            unsafe {
                let _ = FwpmEngineClose0(self.handle);
            }
        }
    }
}

impl WfpEngine {
    /// Opens a WFP engine session. Requires Administrator privileges.
    pub fn open() -> Result<Self> {
        if !is_elevated() {
            return Err(FwError::ElevationRequired);
        }

        let mut name = to_wide("rust-firewall");
        let mut description = to_wide("rust-firewall WFP session");
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(description.as_mut_ptr()),
            },
            txnWaitTimeoutInMSec: TRANSACTION_TIMEOUT_MS,
            ..Default::default()
        };

        let mut handle = HANDLE::default();
        let code = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut handle,
            )
        };
        check_wfp("FwpmEngineOpen0", code)?;
        Ok(Self { handle })
    }

    pub(crate) fn handle(&self) -> HANDLE {
        self.handle
    }

    /// Whether rust-firewall filters are installed, how many, and whether they
    /// survive a reboot.
    pub fn status(&self) -> Result<FilterSummary> {
        Ok(self.snapshot()?.summary())
    }

    /// Every rust-firewall filter with its flags, read in one pass.
    pub fn snapshot(&self) -> Result<FilterSnapshot> {
        Ok(FilterSnapshot {
            filters: self.own_filters()?,
            persistent: self
                .provider_flags()?
                .is_some_and(|flags| flags & FWPM_PROVIDER_FLAG_PERSISTENT != 0),
        })
    }

    /// Whether a filter is one of our catch-all filters. `false` for a filter that
    /// no longer exists, or that belongs to someone else.
    pub fn is_default_policy_filter(&self, filter_id: u64) -> Result<bool> {
        let mut filter: *mut FWPM_FILTER0 = std::ptr::null_mut();
        let name = unsafe {
            let code = FwpmFilterGetById0(self.handle, filter_id, &mut filter);
            let ours = code == ERROR_SUCCESS.0
                && !filter.is_null()
                && (*filter)
                    .providerKey
                    .as_ref()
                    .is_some_and(|key| *key == ids::PROVIDER_GUID);
            let name = if ours {
                (*filter).displayData.name.to_string().unwrap_or_default()
            } else {
                String::new()
            };
            free_wfp(&mut filter);
            name
        };
        Ok(name.starts_with(filters::DEFAULT_POLICY_FILTER_PREFIX))
    }

    /// Replaces every rust-firewall filter by the ones described by `config`.
    ///
    /// The replacement is atomic: either the whole new set is in place, or the
    /// previous one remains.
    pub fn apply_config(&self, config: &FirewallConfig) -> Result<ApplyReport> {
        let persistent = !config.temporary_filters;
        info!(
            "Applying WFP config (mode={:?}, persistent={}, apps={}, rules={})",
            config.mode,
            persistent,
            config.apps.len(),
            config.rules.len()
        );

        self.transaction(|| {
            let removed = self.delete_own_filters()?;
            self.reconcile_provider_and_sublayer(persistent)?;

            let (filters, warnings) = filters::compile_config(config)?;
            for filter in &filters {
                self.add_filter(filter, persistent)?;
            }
            for warning in &warnings {
                debug!("Skipped entry: {warning}");
            }

            info!(
                "WFP transaction committed: {} filters installed, {removed} removed",
                filters.len()
            );
            Ok(ApplyReport {
                filter_count: filters.len(),
                warnings,
            })
        })
    }

    /// Removes every rust-firewall object: filters, sublayer and provider.
    pub fn disable_all(&self) -> Result<usize> {
        self.transaction(|| {
            let removed = self.delete_own_filters()?;
            unsafe {
                let _ = FwpmSubLayerDeleteByKey0(self.handle, &ids::SUBLAYER_GUID);
                let _ = FwpmProviderDeleteByKey0(self.handle, &ids::PROVIDER_GUID);
            }
            info!("WFP disabled: {removed} filters removed");
            Ok(removed)
        })
    }

    /// Ids of the installed rust-firewall filters, as reported by network events.
    pub fn own_filter_ids(&self) -> Result<Vec<u64>> {
        Ok(self
            .enumerate_own_filters()?
            .into_iter()
            .map(|(_, filter)| filter.id)
            .collect())
    }

    /// Every rust-firewall filter currently installed, with its layer and flags.
    pub fn own_filters(&self) -> Result<Vec<OwnFilter>> {
        Ok(self
            .enumerate_own_filters()?
            .into_iter()
            .map(|(_, filter)| filter)
            .collect())
    }

    /// Runs `body` inside a WFP transaction: either every change is applied, or none.
    fn transaction<T>(&self, body: impl FnOnce() -> Result<T>) -> Result<T> {
        unsafe {
            check_wfp(
                "FwpmTransactionBegin0",
                FwpmTransactionBegin0(self.handle, 0),
            )?;
        }

        let outcome = body().and_then(|value| {
            unsafe {
                check_wfp(
                    "FwpmTransactionCommit0",
                    FwpmTransactionCommit0(self.handle),
                )?;
            }
            Ok(value)
        });

        if outcome.is_err() {
            unsafe {
                let _ = FwpmTransactionAbort0(self.handle);
            }
        }
        outcome
    }

    fn provider_flags(&self) -> Result<Option<u32>> {
        unsafe {
            let mut provider: *mut FWPM_PROVIDER0 = std::ptr::null_mut();
            let code = FwpmProviderGetByKey0(self.handle, &ids::PROVIDER_GUID, &mut provider);
            let flags = installed_flags(code, provider, provider_flags_of);
            free_wfp(&mut provider);
            Ok(flags)
        }
    }

    fn sublayer_flags(&self) -> Result<Option<u32>> {
        unsafe {
            let mut sublayer: *mut FWPM_SUBLAYER0 = std::ptr::null_mut();
            let code = FwpmSubLayerGetByKey0(self.handle, &ids::SUBLAYER_GUID, &mut sublayer);
            let flags = installed_flags(code, sublayer, sublayer_flags_of);
            free_wfp(&mut sublayer);
            Ok(flags)
        }
    }

    /// Makes sure the provider and the sublayer exist with the requested persistence.
    ///
    /// WFP cannot change the persistence flag of an existing object, so an object that
    /// disagrees is deleted and re-added. Must run once our filters are deleted: they
    /// reference both.
    fn reconcile_provider_and_sublayer(&self, persistent: bool) -> Result<()> {
        let provider = self.provider_flags()?;
        let sublayer = self.sublayer_flags()?;
        let rebuild_provider = needs_rebuild(provider, FWPM_PROVIDER_FLAG_PERSISTENT, persistent);
        let rebuild_sublayer = needs_rebuild(sublayer, FWPM_SUBLAYER_FLAG_PERSISTENT, persistent);

        // The sublayer references the provider: delete it first, re-add it last.
        unsafe {
            if rebuild_sublayer {
                check_wfp(
                    "FwpmSubLayerDeleteByKey0",
                    FwpmSubLayerDeleteByKey0(self.handle, &ids::SUBLAYER_GUID),
                )?;
            }
            if rebuild_provider {
                check_wfp(
                    "FwpmProviderDeleteByKey0",
                    FwpmProviderDeleteByKey0(self.handle, &ids::PROVIDER_GUID),
                )?;
            }
        }
        if rebuild_provider || provider.is_none() {
            self.add_provider(persistent)?;
        }
        if rebuild_sublayer || sublayer.is_none() {
            self.add_sublayer(persistent)?;
        }
        Ok(())
    }

    fn add_provider(&self, persistent: bool) -> Result<()> {
        let mut name = to_wide("rust-firewall");
        let mut description = to_wide("rust-firewall WFP provider");
        let provider = FWPM_PROVIDER0 {
            providerKey: ids::PROVIDER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(description.as_mut_ptr()),
            },
            flags: persistence_flags(persistent, FWPM_PROVIDER_FLAG_PERSISTENT),
            ..Default::default()
        };
        unsafe {
            check_wfp(
                "FwpmProviderAdd0",
                FwpmProviderAdd0(self.handle, &provider, None),
            )
        }
    }

    fn add_sublayer(&self, persistent: bool) -> Result<()> {
        let mut name = to_wide("rust-firewall sublayer");
        let mut description = to_wide("rust-firewall filtering sublayer");
        let mut provider_key = ids::PROVIDER_GUID;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: ids::SUBLAYER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(description.as_mut_ptr()),
            },
            flags: persistence_flags(persistent, FWPM_SUBLAYER_FLAG_PERSISTENT),
            providerKey: &mut provider_key,
            weight: ids::SUBLAYER_WEIGHT,
            ..Default::default()
        };
        unsafe {
            check_wfp(
                "FwpmSubLayerAdd0",
                FwpmSubLayerAdd0(self.handle, &sublayer, None),
            )
        }
    }

    /// Every rust-firewall filter as `(filter key, description)`.
    fn enumerate_own_filters(&self) -> Result<Vec<(GUID, OwnFilter)>> {
        let mut enum_handle = HANDLE::default();
        unsafe {
            check_wfp(
                "FwpmFilterCreateEnumHandle0",
                FwpmFilterCreateEnumHandle0(self.handle, None, &mut enum_handle),
            )?;
        }
        // An enumeration of every filter on the system: WFP refuses a template without
        // a layer key, so the provider cannot narrow it on the engine side.
        let outcome = self.drain_filter_enum(enum_handle);
        unsafe {
            let _ = FwpmFilterDestroyEnumHandle0(self.handle, enum_handle);
        }
        outcome
    }

    fn drain_filter_enum(&self, enum_handle: HANDLE) -> Result<Vec<(GUID, OwnFilter)>> {
        let mut own = Vec::new();
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut returned = 0u32;
            unsafe {
                check_wfp(
                    "FwpmFilterEnum0",
                    FwpmFilterEnum0(self.handle, enum_handle, 256, &mut entries, &mut returned),
                )?;
            }
            if returned == 0 || entries.is_null() {
                break;
            }
            unsafe {
                for slot in std::slice::from_raw_parts(entries, returned as usize) {
                    let Some(filter) = slot.as_ref() else {
                        continue;
                    };
                    let is_ours = filter
                        .providerKey
                        .as_ref()
                        .is_some_and(|key| *key == ids::PROVIDER_GUID);
                    if is_ours {
                        own.push((
                            filter.filterKey,
                            OwnFilter {
                                name: filter.displayData.name.to_string().unwrap_or_default(),
                                layer: ids::layer_name(&filter.layerKey),
                                flags: filter.flags.0,
                                id: filter.filterId,
                            },
                        ));
                    }
                }
                free_wfp(&mut entries);
            }
        }
        Ok(own)
    }

    fn delete_own_filters(&self) -> Result<usize> {
        let mut removed = 0;
        let mut failures = Vec::new();
        for (key, filter) in self.enumerate_own_filters()? {
            let code = unsafe { FwpmFilterDeleteByKey0(self.handle, &key) };
            if code == ERROR_SUCCESS.0 {
                removed += 1;
            } else {
                failures.push(format!("'{}' ({}): 0x{code:08X}", filter.name, filter.layer));
            }
        }
        // A filter left behind would keep blocking while the caller reports success:
        // fail, so the transaction is aborted and the user knows.
        if failures.is_empty() {
            Ok(removed)
        } else {
            Err(FwError::Other(format!(
                "Cannot delete {} filter(s): {}",
                failures.len(),
                failures.join("; ")
            )))
        }
    }

    fn add_filter(&self, filter: &filters::CompiledFilter, persistent: bool) -> Result<()> {
        let mut name = to_wide(&filter.name);
        let mut description = to_wide("Managed by rust-firewall");
        let mut provider_key = ids::PROVIDER_GUID;

        let mut flags = if filter.boottime {
            // WFP forbids combining BOOTTIME with PERSISTENT or INDEXED.
            FWPM_FILTER_FLAG_BOOTTIME
        } else {
            let mut f = FWPM_FILTER_FLAG_INDEXED;
            if persistent {
                f |= FWPM_FILTER_FLAG_PERSISTENT;
            }
            f
        };
        if filter.hard || filter.callout.is_some() {
            flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        }

        let action = if let Some(callout_key) = filter.callout {
            FWPM_ACTION0 {
                r#type: FWP_ACTION_CALLOUT_TERMINATING,
                Anonymous: FWPM_ACTION0_0 {
                    calloutKey: callout_key,
                },
            }
        } else {
            FWPM_ACTION0 {
                r#type: match filter.action {
                    RuleAction::Allow => FWP_ACTION_PERMIT,
                    RuleAction::Block => FWP_ACTION_BLOCK,
                },
                ..Default::default()
            }
        };

        let native = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(description.as_mut_ptr()),
            },
            flags,
            providerKey: &mut provider_key,
            layerKey: filter.layer,
            subLayerKey: ids::SUBLAYER_GUID,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: filter.weight,
                },
            },
            numFilterConditions: filter.condition_count() as u32,
            filterCondition: filter.conditions_ptr(),
            action,
            ..Default::default()
        };

        let mut id = 0u64;
        let code = unsafe { FwpmFilterAdd0(self.handle, &native, None, Some(&mut id)) };
        check_wfp("FwpmFilterAdd0", code)
            .map_err(|e| FwError::Other(format!("Cannot add filter '{}': {e}", filter.name)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_object_is_rebuilt_only_when_its_persistence_changes() {
        let flag = FWPM_PROVIDER_FLAG_PERSISTENT;

        assert!(!needs_rebuild(None, flag, true));
        assert!(!needs_rebuild(None, flag, false));
        assert!(!needs_rebuild(Some(flag), flag, true));
        assert!(!needs_rebuild(Some(0), flag, false));
        assert!(needs_rebuild(Some(flag), flag, false));
        assert!(needs_rebuild(Some(0), flag, true));
    }
}
