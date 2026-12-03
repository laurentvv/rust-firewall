use std::cmp::Ordering;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use eframe::egui;
use fw_core::autostart::{is_autostart_enabled, set_autostart};
use fw_core::{
    import_blocklist_file, BlockAlertQueue, import_simplewall_xml, is_elevated, list_active_connections,
    log_path_for, validate_rule, ActiveConnection, CustomRule, EventLog, FilterSummary,
    EventSource, FirewallConfig, FirewallMode, NetEvent, NetEventAction, NetEventDirection, NetEventSubscription, Protocol,
    RuleAction, RuleDirection, WfpEngine, HISTORY_LINES, tr, tr_args, Language,
};
use tracing::info;
use uuid::Uuid;
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_SHUTTINGDOWN};

use crate::block_popup::BlockPopup;
use crate::platform::{relaunch_elevated, window_handle, SingleInstance};
use crate::tray::{TrayCommand, TrayController};

/// Events kept in memory for the tr("Log", "Journal") tab.
const MAX_LOG_ENTRIES: usize = 500;

const RED: egui::Color32 = egui::Color32::from_rgb(231, 76, 60);
const GREEN: egui::Color32 = egui::Color32::from_rgb(46, 204, 113);
const GREY: egui::Color32 = egui::Color32::from_rgb(127, 140, 141);
const AMBER: egui::Color32 = egui::Color32::from_rgb(241, 196, 15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Apps,
    Rules,
    Connections,
    Logs,
    Settings,
}

impl Tab {
    const ALL: [Tab; 5] = [
        Tab::Apps,
        Tab::Rules,
        Tab::Connections,
        Tab::Logs,
        Tab::Settings,
    ];

    fn title(self) -> &'static str {
        match self {
            Tab::Apps => "Applications",
            Tab::Rules => tr("Rules", "Règles"),
            Tab::Connections => tr("Connections", "Connexions"),
            Tab::Logs => tr("Log", "Journal"),
            Tab::Settings => tr("Settings", "Paramètres"),
        }
    }
}

struct RuleForm {
    /// `Some(id)` when editing an existing custom rule; `None` when creating a new one.
    editing_id: Option<Uuid>,
    name: String,
    action: RuleAction,
    direction: RuleDirection,
    protocol: Protocol,
    remote: String,
    local: String,
    apps: Vec<String>,
    /// Semicolon-separated Windows service names (e.g. `wuauserv; Dnscache`).
    services: String,
    error: Option<String>,
}

impl Default for RuleForm {
    fn default() -> Self {
        Self {
            editing_id: None,
            name: String::new(),
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            protocol: Protocol::Any,
            remote: String::new(),
            local: String::new(),
            apps: Vec::new(),
            services: String::new(),
            error: None,
        }
    }
}

impl RuleForm {
    fn from_rule(rule: &CustomRule) -> Self {
        Self {
            editing_id: Some(rule.id),
            name: rule.name.clone(),
            action: rule.action,
            direction: rule.direction,
            protocol: rule.protocol,
            remote: rule.remote.clone(),
            local: rule.local.clone(),
            apps: rule.apps.clone(),
            services: rule.services.join("; "),
            error: None,
        }
    }
}

pub struct FirewallApp {
    config_path: PathBuf,
    config: FirewallConfig,
    /// Last observed modification time of `config_path` (for CLI ↔ GUI auto-reload).
    config_mtime: Option<SystemTime>,
    /// Set when the configuration file could not be read: the original is copied
    /// aside before the first save.
    unreadable_config: Option<String>,
    elevated: bool,
    autostart_enabled: bool,
    sort_apps: Option<SortState>,
    sort_rules: Option<SortState>,
    sort_conns: Option<SortState>,
    sort_logs: Option<SortState>,
    engine: Option<Arc<WfpEngine>>,
    net_sub: Option<NetEventSubscription>,
    status: FilterSummary,
    status_msg: String,
    /// Saved filter settings differ from the installed filters.
    filters_dirty: bool,
    tab: Tab,
    app_search: String,
    log_search: String,
    conn_search: String,
    connections: Vec<ActiveConnection>,
    last_conn_refresh: Instant,
    last_status_check: Instant,
    logs: VecDeque<NetEvent>,
    event_log: EventLog,
    history_lines: Vec<String>,
    /// The block popups, raised by their own thread (see [`BlockPopup`]). `None`
    /// without administrator rights: there are no network events to watch.
    popups: Option<BlockPopup>,
    /// The window was put on top for the popup on screen.
    popup_raised: bool,
    new_rule: RuleForm,
    tray: Option<TrayController>,
    /// Set when the user really wants to leave (tray menu, relaunch): the close button
    /// otherwise only hides the window in the notification area.
    quitting: bool,
    single_instance: Option<SingleInstance>,
}

/// Sort state of a table: the column that was clicked and the direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SortState {
    column: usize,
    descending: bool,
}

/// A clickable column title. Clicking cycles ascending, descending, then back to the
/// natural order of the table. The arrow is painted, not typed: the default font has no
/// triangle glyph and would show an empty box.
fn sort_header(ui: &mut egui::Ui, label: &str, column: usize, sort: &mut Option<SortState>) {
    let active = match sort {
        Some(state) if state.column == column => Some(state.descending),
        _ => None,
    };
    let response = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let title = ui.add(
                egui::Label::new(egui::RichText::new(label).strong()).sense(egui::Sense::click()),
            );
            let mut response = title;
            if let Some(descending) = active {
                let (rect, arrow) =
                    ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::click());
                let c = rect.center();
                let points = if descending {
                    vec![c + egui::vec2(-4.0, -2.5), c + egui::vec2(4.0, -2.5), c + egui::vec2(0.0, 3.5)]
                } else {
                    vec![c + egui::vec2(-4.0, 2.5), c + egui::vec2(4.0, 2.5), c + egui::vec2(0.0, -3.5)]
                };
                ui.painter().add(egui::Shape::convex_polygon(
                    points,
                    ui.visuals().strong_text_color(),
                    egui::Stroke::NONE,
                ));
                response = response.union(arrow);
            }
            response
        })
        .inner
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(tr("Click to sort", "Cliquer pour trier"));
    if response.clicked() {
        *sort = match *sort {
            Some(state) if state.column == column && !state.descending => {
                Some(SortState { column, descending: true })
            }
            Some(state) if state.column == column => None,
            _ => Some(SortState { column, descending: false }),
        };
    }
}

/// Indices of `items` in display order. Without a sort, the natural order is kept
/// (the sort is stable, so equal rows keep their relative order too).
fn sorted_order<T>(
    items: &[T],
    sort: Option<SortState>,
    compare: impl Fn(usize, &T, &T) -> Ordering,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..items.len()).collect();
    if let Some(state) = sort {
        order.sort_by(|&a, &b| {
            let ordering = compare(state.column, &items[a], &items[b]);
            if state.descending {
                ordering.reverse()
            } else {
                ordering
            }
        });
    }
    order
}

/// What the user answered for one application of the block popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlertChoice {
    Allow,
    Block,
    Ignore,
}

impl FirewallApp {
    pub fn new(cc: &eframe::CreationContext<'_>, single_instance: SingleInstance) -> Self {
        let config_path = FirewallConfig::default_path();
        let (config, unreadable_config) = match FirewallConfig::load(&config_path) {
            Ok(config) => (config, None),
            Err(e) => (
                FirewallConfig::default(),
                Some(format!("{} : {e}", config_path.display())),
            ),
        };
        fw_core::set_language(config.language);
        let elevated = is_elevated();
        let mut config = config;
        // Start with Windows by default (once): elevated, minimized to the tray.
        // Release builds only: a development build must not register its own path.
        if !cfg!(debug_assertions)
            && elevated
            && config.autostart_setup < fw_core::config::AUTOSTART_SETUP_VERSION
            && unreadable_config.is_none()
        {
            if let Ok(exe) = std::env::current_exe() {
                if set_autostart(true, &exe).is_ok() {
                    config.autostart_setup = fw_core::config::AUTOSTART_SETUP_VERSION;
                    let _ = config.save(&config_path);
                }
            }
        }

        let mut status_msg = String::new();
        let engine = if elevated {
            match WfpEngine::open() {
                Ok(engine) => Some(Arc::new(engine)),
                Err(e) => {
                    status_msg = tr_args("Cannot open the WFP engine: {}", "Impossible d'ouvrir le moteur WFP : {}", &[&e]);
                    None
                }
            }
        } else {
            None
        };

        // Blocking is on by default: the configuration is applied at every launch.
        if let (Some(engine), None) = (&engine, &unreadable_config) {
            match engine.apply_config(&config) {
                Ok(report) => info!("Startup: {} filters applied", report.filter_count),
                Err(e) => status_msg = tr_args("Cannot apply the filters at startup: {}", "Erreur d'application WFP au démarrage : {}", &[&e]),
            }
        }

        let mut status = FilterSummary {
            active: false,
            filter_count: 0,
            persistent: false,
        };
        if let Some(engine) = &engine {
            match engine.snapshot() {
                Ok(snapshot) => {
                    status = snapshot.summary();
                    NetEventSubscription::set_own_filter_ids(
                        snapshot.filters.iter().map(|filter| filter.id).collect(),
                    );
                }
                Err(e) => status_msg = tr_args("Cannot read the filter state: {}", "Impossible de lire l'état des filtres : {}", &[&e]),
            }
        }

        let net_sub = Self::start_log_subscription(&engine, &config, &mut status_msg);
        let popups = engine
            .clone()
            .map(|engine| BlockPopup::start(cc.egui_ctx.clone(), engine, window_handle(cc)));
        if let Some(popups) = &popups {
            popups.set_enabled(config.popup_on_block);
        }
        let window = window_handle(cc);
        let tray = TrayController::new(status.active, cc.egui_ctx.clone(), window);
        let event_log = EventLog::new(log_path_for(&config_path));
        let history_lines = event_log.read_history(HISTORY_LINES);
        let config_mtime = std::fs::metadata(&config_path)
            .and_then(|m| m.modified())
            .ok();
        let autostart_enabled = is_autostart_enabled();

        Self {
            config_path,
            config,
            config_mtime,
            unreadable_config,
            elevated,
            autostart_enabled,
            sort_apps: None,
            sort_rules: None,
            sort_conns: None,
            sort_logs: None,
            engine,
            net_sub,
            status,
            status_msg,
            filters_dirty: false,
            tab: Tab::Apps,
            app_search: String::new(),
            log_search: String::new(),
            conn_search: String::new(),
            connections: Vec::new(),
            last_conn_refresh: Instant::now() - Duration::from_secs(10),
            last_status_check: Instant::now(),
            logs: VecDeque::with_capacity(MAX_LOG_ENTRIES),
            event_log,
            history_lines,
            popups,
            popup_raised: false,
            new_rule: RuleForm::default(),
            tray,
            quitting: false,
            single_instance: Some(single_instance),
        }
    }

    fn start_log_subscription(
        engine: &Option<Arc<WfpEngine>>,
        config: &FirewallConfig,
        status_msg: &mut String,
    ) -> Option<NetEventSubscription> {
        // The block popups are fed by the same events: keep the flow when only
        // the journal is switched off.
        if !(config.log_enabled || config.popup_on_block) {
            return None;
        }
        let engine = engine.as_ref()?;
        match NetEventSubscription::start(engine.clone(), config.log_allowed) {
            Ok(subscription) => Some(subscription),
            Err(e) => {
                *status_msg = tr_args("Cannot follow network events: {}", "Impossible de suivre les événements réseau : {}", &[&e]);
                None
            }
        }
    }

    fn save_config(&mut self) {
        // Never destroy a configuration file we could not read: keep a copy first.
        if let Some(description) = self.unreadable_config.take() {
            match FirewallConfig::backup_unreadable(&self.config_path) {
                Ok(backup) => {
                    self.status_msg = tr_args(
                        "Unreadable configuration ({}). A copy was kept in {}.",
                        "Configuration illisible ({}). Copie conservée dans {}.",
                        &[&description, &backup.display()],
                    );
                }
                Err(e) => {
                    self.unreadable_config = Some(description);
                    self.status_msg = tr_args(
                        "Unreadable configuration and cannot back it up ({}): nothing was overwritten.",
                        "Configuration illisible et impossible à sauvegarder ({}) : rien n'a été écrasé.",
                        &[&e],
                    );
                    return;
                }
            }
        }
        if let Err(e) = self.config.save(&self.config_path) {
            self.status_msg = tr_args("Cannot save the configuration: {}", "Erreur de sauvegarde de la configuration : {}", &[&e]);
        } else {
            self.config_mtime = std::fs::metadata(&self.config_path)
                .and_then(|m| m.modified())
                .ok();
        }
    }

    /// Re-reads the installed filters in one pass and brings the GUI in step with
    /// them. The CLI changes filters behind the GUI's back: the
    /// badge, the tray icon, the attribution of events and the catch-all filter
    /// ids all follow.
    fn sync_with_engine(&mut self, engine: &WfpEngine) {
        let Ok(snapshot) = engine.snapshot() else {
            return;
        };
        let status = snapshot.summary();
        let became_active = status.active != self.status.active;
        self.status = status;
        NetEventSubscription::set_own_filter_ids(
            snapshot.filters.iter().map(|filter| filter.id).collect(),
        );
        if became_active {
            if let Some(tray) = &mut self.tray {
                tray.set_active(self.status.active);
            }
        }
    }

    /// Filters can be changed by the CLI while the GUI runs.
    fn refresh_installed_status(&mut self) {
        if let Some(engine) = self.engine.clone() {
            self.sync_with_engine(&engine);
        }
    }

    /// Reloads `config.toml` when it was modified externally (e.g. by `rust-firewall-cli`).
    ///
    /// Checked on every frame: a metadata query costs microseconds, and the check
    /// must run before the frame handles a click. A click made after the CLI saved
    /// would otherwise apply and save a configuration that no longer matches the
    /// file, silently undoing the CLI change.
    fn check_external_config_reload(&mut self) {
        let current = std::fs::metadata(&self.config_path)
            .and_then(|m| m.modified())
            .ok();
        if current.is_some() && current != self.config_mtime {
            if let Ok(reloaded) = FirewallConfig::load(&self.config_path) {
                self.config = reloaded;
                self.config_mtime = current;
                if let Some(engine) = self.engine.clone() {
                    self.sync_with_engine(&engine);
                }
                self.status_msg = tr("Configuration reloaded after an external change.", "Configuration rechargée suite à une modification externe.").into();
            }
        }
    }

    /// Persists the configuration and replaces the installed filters by it.
    fn apply_filters(&mut self) {
        self.save_config();
        let Some(engine) = self.engine.clone() else {
            self.status_msg = tr("Administrator rights are required to apply the filters.", "Droits administrateur requis pour appliquer les filtres.").into();
            return;
        };
        match engine.apply_config(&self.config) {
            Ok(report) => {
                self.filters_dirty = false;
                self.status_msg = tr_args(
                    "Filtering active: {} WFP filters applied.",
                    "Filtrage actif : {} filtres WFP appliqués.",
                    &[&report.filter_count],
                );
                if !report.warnings.is_empty() {
                    self.status_msg.push_str(&tr_args(
                        " Skipped entries: {}.",
                        " Entrées ignorées : {}.",
                        &[&report.warnings.join("; ")],
                    ));
                }
                if let Some(tray) = &mut self.tray {
                    tray.set_active(true);
                }
                // The filters have new ids: re-read them.
                self.sync_with_engine(&engine);
            }
            Err(e) => {
                self.status_msg = tr_args("WFP apply error: {}", "Erreur d'application WFP : {}", &[&e]);
            }
        }
    }

    fn disable_filters(&mut self) {
        let Some(engine) = self.engine.clone() else {
            self.status_msg = tr("Administrator rights are required to disable filtering.", "Droits administrateur requis pour désactiver le filtrage.").into();
            return;
        };
        match engine.disable_all() {
            Ok(removed) => {
                self.filters_dirty = false;
                self.status_msg = tr_args(
                    "Filtering disabled: {} filters removed.",
                    "Filtrage désactivé : {} filtres supprimés.",
                    &[&removed],
                );
                if let Some(tray) = &mut self.tray {
                    tray.set_active(false);
                }
                self.sync_with_engine(&engine);
            }
            Err(e) => {
                self.status_msg = tr_args("WFP disable error: {}", "Erreur de désactivation WFP : {}", &[&e]);
            }
        }
    }

    fn refresh_log_subscription(&mut self) {
        self.net_sub = None;
        let mut message = String::new();
        self.net_sub = Self::start_log_subscription(&self.engine, &self.config, &mut message);
        if !message.is_empty() {
            self.status_msg = message;
        }
    }

    /// Empties the network events into the journal. The block popups do not come
    /// from here: they are raised by their own thread, which also wakes a hidden
    /// window, where no frame runs.
    fn drain_net_events(&mut self) {
        let Some(subscription) = &mut self.net_sub else {
            return;
        };
        let journal = self.config.log_enabled;
        while let Some(event) = subscription.try_recv() {
            if !journal {
                continue;
            }
            if self.config.log_to_file {
                let _ = self.event_log.append(&event);
            }
            if self.logs.len() >= MAX_LOG_ENTRIES {
                self.logs.pop_front();
            }
            self.logs.push_back(event);
        }
    }

    /// Follows the popups of the watcher: the window goes on top while one is on
    /// screen, and back to its normal level once the last one is answered.
    fn sync_popup_window(&mut self, ctx: &egui::Context) {
        let Some(popups) = &self.popups else {
            return;
        };
        // Popups switched off from outside (configuration reloaded): none may stay.
        let on_screen = popups.with_alerts(|alerts| {
            if !self.config.popup_on_block {
                alerts.clear();
            }
            !alerts.is_empty()
        });
        if on_screen == self.popup_raised {
            return;
        }
        self.popup_raised = on_screen;
        if on_screen {
            Self::bring_to_front(ctx);
        } else {
            Self::back_to_normal_level(ctx);
        }
    }

    /// Makes sure the window is seen: shown, restored, above the other windows
    /// and focused. A block popup that stays hidden is not a popup.
    fn bring_to_front(ctx: &egui::Context) {
        for command in [
            egui::ViewportCommand::Visible(true),
            egui::ViewportCommand::Minimized(false),
            egui::ViewportCommand::WindowLevel(egui::WindowLevel::AlwaysOnTop),
            egui::ViewportCommand::Focus,
        ] {
            ctx.send_viewport_cmd(command);
        }
    }

    fn back_to_normal_level(ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(egui::WindowLevel::Normal));
    }

    /// The block popup: every blocked application waiting for an answer, in one window.
    fn ui_block_alert(&mut self, ctx: &egui::Context) {
        let Some(popups) = self.popups.clone() else {
            return;
        };
        let waiting = popups.with_alerts(|alerts| alerts.entries().to_vec());
        if waiting.is_empty() {
            return;
        }
        let mut answers: Vec<(String, AlertChoice)> = Vec::new();
        let mut disable_popups = false;

        let response = egui::Modal::new(egui::Id::new("block_alert"))
            .frame(egui::Frame::window(&ctx.style()).inner_margin(20.0))
            .show(ctx, |ui| {
                ui.set_max_width(640.0);
                ui.set_min_width(520.0);
                ui.vertical_centered(|ui| {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(if waiting.len() == 1 {
                                tr("Connection blocked", "Connexion bloquée").to_string()
                            } else {
                                tr_args("{} applications blocked", "{} applications bloquées", &[&waiting.len()])
                            })
                            .strong()
                            .size(21.0)
                            .color(RED),
                        )
                        .selectable(false),
                    );
                });
                ui.add_space(8.0);
                egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                    for alert in &waiting {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(egui::RichText::new(&alert.app_name).strong());
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&alert.app_path).small().color(GREY),
                                    )
                                    .truncate(),
                                );
                                ui.label(
                                    egui::RichText::new(Self::alert_destination(alert)).small(),
                                );
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button(tr("Ignore", "Ignorer")).clicked() {
                                    answers.push((alert.app_path.clone(), AlertChoice::Ignore));
                                }
                                if ui
                                    .add(egui::Button::new(egui::RichText::new(tr("Block", "Bloquer")).color(RED)))
                                    .clicked()
                                {
                                    answers.push((alert.app_path.clone(), AlertChoice::Block));
                                }
                                if ui
                                    .add(egui::Button::new(
                                        egui::RichText::new(tr("Allow", "Autoriser")).color(GREEN),
                                    ))
                                    .clicked()
                                {
                                    answers.push((alert.app_path.clone(), AlertChoice::Allow));
                                }
                            });
                        });
                        ui.separator();
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if waiting.len() > 1 {
                        if ui.button(tr("Block all", "Tout bloquer")).clicked() {
                            answers.extend(
                                waiting.iter().map(|a| (a.app_path.clone(), AlertChoice::Block)),
                            );
                        }
                        if ui.button(tr("Ignore all", "Tout ignorer")).clicked() {
                            answers.extend(
                                waiting.iter().map(|a| (a.app_path.clone(), AlertChoice::Ignore)),
                            );
                        }
                    }
                    if ui
                        .small_button(tr("Stop showing the block window", "Ne plus afficher de fenêtre de blocage"))
                        .clicked()
                    {
                        disable_popups = true;
                    }
                });
            });

        // A click outside the popup or the Escape key means "leave them blocked for now".
        if answers.is_empty() && !disable_popups && response.should_close() {
            answers.extend(waiting.iter().map(|a| (a.app_path.clone(), AlertChoice::Ignore)));
        }

        if disable_popups {
            self.config.popup_on_block = false;
            self.save_config();
            self.status_msg =
                tr("Block window disabled (Settings → Log & notifications).", "Fenêtre de blocage désactivée (Paramètres → Journal & notifications).").into();
            self.refresh_log_subscription();
            popups.with_alerts(BlockAlertQueue::clear);
            return;
        }
        if answers.is_empty() {
            return;
        }

        // One save and one application of the filters for the whole batch.
        let mut changed = 0;
        for (path, choice) in &answers {
            let action = match choice {
                AlertChoice::Allow => RuleAction::Allow,
                AlertChoice::Block => RuleAction::Block,
                AlertChoice::Ignore => continue,
            };
            self.config.set_app_action(path, action);
            changed += 1;
        }
        if changed > 0 {
            self.save_config();
            if self.status.active {
                self.apply_filters();
            }
            self.status_msg = tr_args("{} application(s) updated.", "{} application(s) mise(s) à jour.", &[&changed]);
        }
        popups.with_alerts(|alerts| {
            for (path, _) in &answers {
                alerts.remove(path);
            }
        });
    }

    fn alert_destination(alert: &NetEvent) -> String {
        let remote = alert
            .remote_addr
            .map(|ip| format!("{ip}:{}", alert.remote_port))
            .unwrap_or_else(|| "-".into());
        let what = match alert.direction {
            NetEventDirection::Outbound => tr("outbound connection", "connexion sortante"),
            NetEventDirection::Inbound => tr("inbound connection", "connexion entrante"),
            NetEventDirection::Unknown => tr("connection", "connexion"),
        };
        tr_args(
            "{} to {} ({}) at {}",
            "{} vers {} ({}) à {}",
            &[&what, &remote, &alert.protocol, &alert.timestamp.format("%H:%M:%S")],
        )
    }

    fn handle_tray(&mut self, ctx: &egui::Context) {
        let Some(command) = self.tray.as_ref().and_then(TrayController::poll_command) else {
            return;
        };
        match command {
            TrayCommand::Show => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            TrayCommand::Enable => self.apply_filters(),
            TrayCommand::Disable => self.disable_filters(),
            TrayCommand::Quit => {
                self.quitting = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    /// Adds or updates an application, and applies the change right away.
    fn set_app_action(&mut self, path: String, action: RuleAction) {
        self.config.set_app_action(&path, action);
        self.save_config();
        if self.status.active {
            self.apply_filters();
        }
    }

    fn relaunch_elevated(&mut self, ctx: &egui::Context) {
        // Release the single-instance lock first, or the new process would not start.
        drop(self.single_instance.take());
        if let Err(e) = relaunch_elevated() {
            self.status_msg = tr_args("Cannot restart: {}", "Relance impossible : {}", &[&e]);
            self.single_instance = SingleInstance::acquire();
            return;
        }
        self.quitting = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    /// The close button hides the window in the notification area: a firewall is meant
    /// to keep running. Without a tray icon there would be no way back, so it quits then.
    fn hide_instead_of_closing(&mut self, ctx: &egui::Context) {
        if self.quitting || self.tray.is_none() || !ctx.input(|i| i.viewport().close_requested()) {
            return;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        self.status_msg = tr(
            "rust-firewall keeps running in the notification area. Use its icon to reopen or quit.",
            "rust-firewall continue de tourner dans la zone de notification. Utilisez son icône pour rouvrir ou quitter.",
        )
        .into();
    }
}

impl eframe::App for FirewallApp {
    /// Quitting must not leave the machine locked out: persistent filters outlive this
    /// process, and in whitelist mode nothing would remain to let applications through.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // A system shutdown or logoff keeps the filters: they are persistent, so the
        // protection holds until the application starts again.
        if unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) } != 0 {
            return;
        }
        if let Some(engine) = &self.engine {
            match engine.disable_all() {
                Ok(removed) => tracing::info!("GUI exit: {removed} filters removed"),
                Err(e) => tracing::warn!("GUI exit: cannot remove filters: {e}"),
            }
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.hide_instead_of_closing(ctx);
        self.handle_tray(ctx);
        self.drain_net_events();
        self.check_external_config_reload();
        if self.tab == Tab::Connections && self.last_conn_refresh.elapsed() >= Duration::from_secs(3)
        {
            self.connections = list_active_connections();
            self.last_conn_refresh = Instant::now();
        }
        // Filters can be changed by the CLI while the GUI runs:
        // keep the badge and the tray icon in step with the engine.
        if self.last_status_check.elapsed() >= Duration::from_secs(5) {
            self.last_status_check = Instant::now();
            self.refresh_installed_status();
        }
        // The journal is the only view that changes on its own.
        let idle_repaint = if self.tab == Tab::Logs && self.net_sub.is_some() {
            250
        } else {
            500
        };
        ctx.request_repaint_after(Duration::from_millis(idle_repaint));

        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("rust-firewall");
                ui.separator();

                let (badge, color) = if self.status.active {
                    (tr_args("ACTIVE ({} filters)", "ACTIF ({} filtres)", &[&self.status.filter_count]), GREEN)
                } else {
                    (tr("INACTIVE", "INACTIF").to_string(), GREY)
                };
                ui.colored_label(color, egui::RichText::new(badge).strong());
                if self.status.active {
                    ui.label(if self.status.persistent {
                        "· permanent"
                    } else {
                        tr("· temporary", "· temporaire")
                    });
                    ui.separator();
                    if self.filters_dirty {
                        ui.colored_label(AMBER, tr("Settings changed, not applied yet", "Réglages modifiés, pas encore appliqués"));
                    }
                    if ui.button(tr("Disable", "Désactiver")).clicked() {
                        self.disable_filters();
                    }
                    if ui.button(tr("Reapply", "Réappliquer")).clicked() {
                        self.apply_filters();
                    }
                } else if ui
                    .add_enabled(self.elevated, egui::Button::new(tr("Enable filtering", "Activer le filtrage")))
                    .clicked()
                {
                    self.apply_filters();
                }
            });

            if !self.elevated {
                ui.horizontal(|ui| {
                    ui.colored_label(
                        AMBER,
                        tr("No administrator rights: configuration is read-only, WFP is unavailable.", "Sans droits administrateur : configuration en lecture seule, WFP inaccessible."),
                    );
                    if ui.button(tr("Restart as administrator", "Relancer en tant qu'administrateur")).clicked() {
                        self.relaunch_elevated(ctx);
                    }
                });
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                for tab in Tab::ALL {
                    let count = match tab {
                        Tab::Apps => format!(" ({})", self.config.apps.len()),
                        Tab::Rules => format!(" ({})", self.config.rules.len()),
                        Tab::Connections => format!(" ({})", self.connections.len()),
                        Tab::Logs => format!(" ({})", self.logs.len()),
                        Tab::Settings => String::new(),
                    };
                    ui.selectable_value(&mut self.tab, tab, format!("{}{count}", tab.title()));
                }
            });
            ui.add_space(2.0);
        });

        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.add_space(2.0);
            ui.label(&self.status_msg);
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Apps => self.ui_apps(ui),
            Tab::Rules => self.ui_rules(ui),
            Tab::Connections => self.ui_connections(ui),
            Tab::Logs => self.ui_logs(ui),
            Tab::Settings => self.ui_settings(ui),
        });

        self.ui_block_alert(ctx);
        // The setting is cheap to follow every frame; the window level follows it.
        if let Some(popups) = &self.popups {
            popups.set_enabled(self.config.popup_on_block);
        }
        self.sync_popup_window(ctx);
    }
}

fn action_label(action: RuleAction) -> (&'static str, egui::Color32) {
    match action {
        RuleAction::Allow => (tr("Allow", "Autoriser"), GREEN),
        RuleAction::Block => (tr("Block", "Bloquer"), RED),
    }
}

fn direction_label(direction: RuleDirection) -> &'static str {
    match direction {
        RuleDirection::Outbound => tr("Outbound", "Sortant"),
        RuleDirection::Inbound => tr("Inbound", "Entrant"),
        RuleDirection::Both => tr("Both", "Les deux"),
    }
}

fn protocol_label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Any => tr("Any", "Tous"),
        Protocol::Tcp => "TCP",
        Protocol::Udp => "UDP",
        Protocol::Icmp => "ICMP",
        Protocol::IcmpV6 => "ICMPv6",
    }
}

impl FirewallApp {
    fn ui_apps(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(tr("Filter:", "Filtrer :"));
            ui.add(egui::TextEdit::singleline(&mut self.app_search).desired_width(220.0));
            if ui.button(tr("Add an application…", "Ajouter une application…")).clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter(tr("Executables", "Exécutables"), &["exe"])
                    .pick_file()
                {
                    let default_action = match self.config.mode {
                        FirewallMode::Whitelist => RuleAction::Allow,
                        FirewallMode::Blacklist => RuleAction::Block,
                    };
                    self.set_app_action(path.to_string_lossy().to_string(), default_action);
                }
            }
        });
        ui.separator();

        let search = self.app_search.to_ascii_lowercase();
        let mut changed = false;
        let mut to_remove: Option<usize> = None;

        let order = sorted_order(&self.config.apps, self.sort_apps, |column, a, b| match column {
            0 => a.enabled.cmp(&b.enabled),
            1 => action_label(a.action).0.cmp(action_label(b.action).0),
            2 => a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()),
            _ => a.path.to_lowercase().cmp(&b.path.to_lowercase()),
        });
        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                egui::Grid::new("apps_grid")
                    .striped(true)
                    .num_columns(5)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        sort_header(ui, tr("Enabled", "Actif"), 0, &mut self.sort_apps);
                        sort_header(ui, "Action", 1, &mut self.sort_apps);
                        sort_header(ui, "Application", 2, &mut self.sort_apps);
                        sort_header(ui, tr("Path", "Chemin"), 3, &mut self.sort_apps);
                        ui.strong("");
                        ui.end_row();

                        for index in order {
                            let app = &mut self.config.apps[index];
                            if !search.is_empty()
                                && !app.display_name.to_ascii_lowercase().contains(&search)
                                && !app.path.to_ascii_lowercase().contains(&search)
                            {
                                continue;
                            }
                            if ui.checkbox(&mut app.enabled, "").changed() {
                                changed = true;
                            }
                            let (label, color) = action_label(app.action);
                            if ui.button(egui::RichText::new(label).color(color)).clicked() {
                                app.action = match app.action {
                                    RuleAction::Allow => RuleAction::Block,
                                    RuleAction::Block => RuleAction::Allow,
                                };
                                changed = true;
                            }
                            ui.label(&app.display_name);
                            ui.label(&app.path);
                            if ui.small_button(tr("Remove", "Retirer")).clicked() {
                                to_remove = Some(index);
                            }
                            ui.end_row();
                        }
                    });
            });

        if let Some(index) = to_remove {
            let _ = self.config.apps.remove(index);
            changed = true;
        }
        if changed {
            self.save_config();
            if self.status.active {
                self.apply_filters();
            }
        }
    }

    fn ui_rules(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        let mut to_remove: Option<usize> = None;

        let form_title = if self.new_rule.editing_id.is_some() {
            tr("Edit rule", "Modifier la règle")
        } else {
            tr("Add rule", "Ajouter une règle")
        };
        let open_by_default = self.new_rule.editing_id.is_some();
        egui::CollapsingHeader::new(form_title)
            .id_salt("rule_editor_header")
            .default_open(open_by_default)
            .open(open_by_default.then_some(true))
            .show(ui, |ui| {
                egui::Grid::new("new_rule_grid")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label(tr("Name:", "Nom :"));
                        ui.text_edit_singleline(&mut self.new_rule.name);
                        ui.end_row();

                        ui.label(tr("Action:", "Action :"));
                        ui.horizontal(|ui| {
                            ui.radio_value(&mut self.new_rule.action, RuleAction::Allow, tr("Allow", "Autoriser"));
                            ui.radio_value(&mut self.new_rule.action, RuleAction::Block, tr("Block", "Bloquer"));
                        });
                        ui.end_row();

                        ui.label(tr("Direction:", "Direction :"));
                        ui.horizontal(|ui| {
                            ui.radio_value(
                                &mut self.new_rule.direction,
                                RuleDirection::Outbound,
                                tr("Outbound", "Sortant"),
                            );
                            ui.radio_value(
                                &mut self.new_rule.direction,
                                RuleDirection::Inbound,
                                tr("Inbound", "Entrant"),
                            );
                            ui.radio_value(
                                &mut self.new_rule.direction,
                                RuleDirection::Both,
                                tr("Both", "Les deux"),
                            );
                        });
                        ui.end_row();

                        ui.label(tr("Protocol:", "Protocole :"));
                        ui.horizontal(|ui| {
                            for protocol in [
                                Protocol::Any,
                                Protocol::Tcp,
                                Protocol::Udp,
                                Protocol::Icmp,
                                Protocol::IcmpV6,
                            ] {
                                ui.radio_value(
                                    &mut self.new_rule.protocol,
                                    protocol,
                                    protocol_label(protocol),
                                );
                            }
                        });
                        ui.end_row();

                        ui.label(tr("Remote:", "Distant :"));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_rule.remote)
                                .desired_width(420.0),
                        );
                        ui.end_row();

                        ui.label(tr("Local:", "Local :"));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_rule.local)
                                .desired_width(420.0),
                        );
                        ui.end_row();

                        ui.label(tr("Applications:", "Applications :"));
                        ui.vertical(|ui| {
                            let mut remove_app = None;
                            for (i, path) in self.new_rule.apps.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    ui.label(path);
                                    if ui.small_button("×").clicked() {
                                        remove_app = Some(i);
                                    }
                                });
                            }
                            if let Some(i) = remove_app {
                                self.new_rule.apps.remove(i);
                            }
                            if ui.small_button(tr("+ Add an executable…", "+ Associer un exécutable…")).clicked() {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter(tr("Executables", "Exécutables"), &["exe"])
                                    .pick_file()
                                {
                                    let s = path.to_string_lossy().into_owned();
                                    if !self.new_rule.apps.contains(&s) {
                                        self.new_rule.apps.push(s);
                                    }
                                }
                            }
                        });
                        ui.end_row();

                        ui.label(tr("Services:", "Services :"));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_rule.services)
                                .desired_width(420.0)
                                .hint_text(tr("e.g. wuauserv; Dnscache (optional)", "ex. wuauserv; Dnscache (optionnel)")),
                        );
                        ui.end_row();
                    });
                ui.small(tr(
                    "Addresses, ranges (a-b), prefixes (a.b.c.d/24) and ports, separated by semicolons. Leave empty for no constraint.",
                    "Adresses, plages (a-b), préfixes (a.b.c.d/24) et ports, séparés par des points-virgules. Laisser vide = aucune contrainte.",
                ));

                if let Some(error) = &self.new_rule.error {
                    ui.colored_label(RED, error);
                }

                ui.horizontal(|ui| {
                    let submit_label = if self.new_rule.editing_id.is_some() {
                        tr("Save changes", "Enregistrer les modifications")
                    } else {
                        tr("Create rule", "Créer la règle")
                    };
                    if ui.button(submit_label).clicked() {
                        let services: Vec<String> = self
                            .new_rule
                            .services
                            .split(';')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect();
                        let candidate = CustomRule {
                            id: self.new_rule.editing_id.unwrap_or_else(Uuid::new_v4),
                            name: self.new_rule.name.trim().to_string(),
                            enabled: true,
                            action: self.new_rule.action,
                            direction: self.new_rule.direction,
                            protocol: self.new_rule.protocol,
                            remote: self.new_rule.remote.trim().to_string(),
                            local: self.new_rule.local.trim().to_string(),
                            apps: self.new_rule.apps.clone(),
                            services,
                            is_system: false,
                        };
                        self.new_rule.error = None;
                        if candidate.name.is_empty() {
                            self.new_rule.error =
                                Some(tr("The rule name is required.", "Le nom de la règle est obligatoire.").into());
                        } else if let Err(e) = validate_rule(&candidate) {
                            self.new_rule.error = Some(e.display_localized());
                        } else {
                            if let Some(id) = self.new_rule.editing_id {
                                if let Some(existing) =
                                    self.config.rules.iter_mut().find(|r| r.id == id)
                                {
                                    let was_enabled = existing.enabled;
                                    *existing = candidate;
                                    existing.enabled = was_enabled;
                                }
                            } else {
                                self.config.rules.push(candidate);
                            }
                            self.new_rule = RuleForm::default();
                            changed = true;
                        }
                    }
                    if self.new_rule.editing_id.is_some() && ui.button(tr("Cancel", "Annuler")).clicked() {
                        self.new_rule = RuleForm::default();
                    }
                });
            });

        ui.separator();

        let rules_order = sorted_order(&self.config.rules, self.sort_rules, |column, a, b| match column {
            0 => a.enabled.cmp(&b.enabled),
            1 => a.is_system.cmp(&b.is_system),
            2 => action_label(a.action).0.cmp(action_label(b.action).0),
            3 => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            4 => protocol_label(a.protocol).cmp(protocol_label(b.protocol)),
            5 => direction_label(a.direction).cmp(direction_label(b.direction)),
            6 => a.remote.to_lowercase().cmp(&b.remote.to_lowercase()),
            _ => a.local.to_lowercase().cmp(&b.local.to_lowercase()),
        });
        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                egui::Grid::new("rules_grid")
                    .striped(true)
                    .num_columns(8)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        sort_header(ui, tr("Enabled", "Actif"), 0, &mut self.sort_rules);
                        sort_header(ui, "Type", 1, &mut self.sort_rules);
                        sort_header(ui, "Action", 2, &mut self.sort_rules);
                        sort_header(ui, tr("Name", "Nom"), 3, &mut self.sort_rules);
                        sort_header(ui, tr("Protocol", "Protocole"), 4, &mut self.sort_rules);
                        sort_header(ui, "Direction", 5, &mut self.sort_rules);
                        sort_header(ui, tr("Remote", "Distant"), 6, &mut self.sort_rules);
                        sort_header(ui, "Local", 7, &mut self.sort_rules);
                        ui.end_row();

                        let mut to_edit: Option<CustomRule> = None;
                        for index in rules_order {
                            let rule = &mut self.config.rules[index];
                            if ui.checkbox(&mut rule.enabled, "").changed() {
                                changed = true;
                            }
                            ui.label(if rule.is_system {
                                tr("System", "Système")
                            } else {
                                tr("Custom", "Personnalisée")
                            });
                            let (label, color) = action_label(rule.action);
                            ui.colored_label(color, label);
                            ui.label(&rule.name);
                            ui.label(protocol_label(rule.protocol));
                            ui.label(direction_label(rule.direction));
                            ui.label(&rule.remote);
                            ui.label(&rule.local);
                            if !rule.is_system {
                                ui.horizontal(|ui| {
                                    if ui.small_button(tr("Edit", "Modifier")).clicked() {
                                        to_edit = Some(rule.clone());
                                    }
                                    if ui.small_button(tr("Remove", "Retirer")).clicked() {
                                        to_remove = Some(index);
                                    }
                                });
                            } else {
                                ui.label("");
                            }
                            ui.end_row();
                        }
                        if let Some(rule) = to_edit {
                            self.new_rule = RuleForm::from_rule(&rule);
                        }
                    });
            });

        if let Some(index) = to_remove {
            let _ = self.config.rules.remove(index);
            changed = true;
        }
        if changed {
            self.save_config();
            if self.status.active {
                self.apply_filters();
            }
        }
    }

    fn ui_connections(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button(tr("Refresh", "Actualiser")).clicked() {
                self.connections = list_active_connections();
                self.last_conn_refresh = Instant::now();
            }
            ui.separator();
            ui.label(tr("Filter:", "Filtrer :"));
            ui.add(egui::TextEdit::singleline(&mut self.conn_search).desired_width(260.0));
            if ui.small_button(tr("Clear", "Effacer")).clicked() {
                self.conn_search.clear();
            }
        });
        ui.separator();

        let search = self.conn_search.to_ascii_lowercase();
        let mut quick_action: Option<(String, RuleAction)> = None;

        let order = sorted_order(&self.connections, self.sort_conns, |column, a, b| match column {
            0 => a.app_name.to_lowercase().cmp(&b.app_name.to_lowercase()),
            1 => a.pid.cmp(&b.pid),
            2 => (a.protocol as u8).cmp(&(b.protocol as u8)),
            3 => a.state.cmp(b.state),
            4 => (a.local_addr, a.local_port).cmp(&(b.local_addr, b.local_port)),
            _ => (a.remote_addr, a.remote_port).cmp(&(b.remote_addr, b.remote_port)),
        });
        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                egui::Grid::new("connections_grid")
                    .striped(true)
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        sort_header(ui, "Application", 0, &mut self.sort_conns);
                        sort_header(ui, "PID", 1, &mut self.sort_conns);
                        sort_header(ui, tr("Protocol", "Protocole"), 2, &mut self.sort_conns);
                        sort_header(ui, tr("State", "État"), 3, &mut self.sort_conns);
                        sort_header(ui, "Local", 4, &mut self.sort_conns);
                        sort_header(ui, tr("Remote", "Distant"), 5, &mut self.sort_conns);
                        ui.strong("");
                        ui.end_row();

                        for index in order {
                            let conn = &self.connections[index];
                            let local = format!("{}:{}", conn.local_addr, conn.local_port);
                            let remote = conn
                                .remote_addr
                                .map(|ip| format!("{ip}:{}", conn.remote_port.unwrap_or(0)))
                                .unwrap_or_else(|| "*:*".into());
                            if !search.is_empty()
                                && !conn.app_name.to_ascii_lowercase().contains(&search)
                                && !conn.app_path.to_ascii_lowercase().contains(&search)
                                && !local.to_ascii_lowercase().contains(&search)
                                && !remote.to_ascii_lowercase().contains(&search)
                                && !conn.state.to_ascii_lowercase().contains(&search)
                            {
                                continue;
                            }

                            ui.label(&conn.app_name).on_hover_text(&conn.app_path);
                            ui.label(conn.pid.to_string());
                            ui.label(match conn.protocol {
                                fw_core::ConnProtocol::Tcp => "TCP",
                                fw_core::ConnProtocol::Udp => "UDP",
                            });
                            ui.label(conn.state);
                            ui.label(&local);
                            ui.label(&remote);
                            if !conn.app_path.is_empty() {
                                let path = conn.app_path.clone();
                                ui.horizontal(|ui| {
                                    if ui.small_button(tr("Allow", "Autoriser")).clicked() {
                                        quick_action = Some((path.clone(), RuleAction::Allow));
                                    }
                                    if ui.small_button(tr("Block", "Bloquer")).clicked() {
                                        quick_action = Some((path, RuleAction::Block));
                                    }
                                });
                            } else {
                                ui.label("");
                            }
                            ui.end_row();
                        }
                    });
            });

        if let Some((path, action)) = quick_action {
            self.set_app_action(path, action);
        }
    }

    fn ui_logs(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(tr("Filter:", "Filtrer :"));
            ui.add(egui::TextEdit::singleline(&mut self.log_search).desired_width(280.0));
            if ui.small_button(tr("Clear filter", "Effacer le filtre")).clicked() {
                self.log_search.clear();
            }
            if ui.button(tr("Clear log", "Vider le journal")).clicked() {
                self.logs.clear();
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !self.config.log_enabled {
                    ui.colored_label(AMBER, tr("Logging disabled (see Settings)", "Journalisation désactivée (voir Paramètres)"));
                } else if self.net_sub.is_none() {
                    ui.colored_label(AMBER, tr("Event stream unavailable", "Flux d'événements indisponible"));
                }
            });
        });
        ui.separator();

        let search = self.log_search.to_ascii_lowercase();
        let mut quick_action: Option<(String, RuleAction)> = None;

        // Natural order: newest first.
        let events: Vec<&NetEvent> = self.logs.iter().rev().collect();
        let order = sorted_order(&events, self.sort_logs, |column, a, b| match column {
            0 => a.timestamp.cmp(&b.timestamp),
            1 => (a.action as u8).cmp(&(b.action as u8)),
            2 => (a.direction as u8).cmp(&(b.direction as u8)),
            3 => (a.source as u8).cmp(&(b.source as u8)),
            4 => a.protocol.cmp(b.protocol),
            5 => a.app_name.to_lowercase().cmp(&b.app_name.to_lowercase()),
            _ => (a.remote_addr, a.remote_port).cmp(&(b.remote_addr, b.remote_port)),
        });
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                egui::Grid::new("logs_grid")
                    .striped(true)
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        sort_header(ui, tr("Time", "Heure"), 0, &mut self.sort_logs);
                        sort_header(ui, "Action", 1, &mut self.sort_logs);
                        sort_header(ui, tr("Direction", "Sens"), 2, &mut self.sort_logs);
                        sort_header(ui, tr("Decided by", "Décidé par"), 3, &mut self.sort_logs);
                        sort_header(ui, tr("Protocol", "Protocole"), 4, &mut self.sort_logs);
                        sort_header(ui, "Application", 5, &mut self.sort_logs);
                        sort_header(ui, tr("Remote", "Distant"), 6, &mut self.sort_logs);
                        ui.strong("");
                        ui.end_row();

                        for index in order {
                            let event = events[index];
                            let remote = event
                                .remote_addr
                                .map(|ip| format!("{ip}:{}", event.remote_port))
                                .unwrap_or_else(|| "-".to_string());
                            let local = event
                                .local_addr
                                .map(|ip| format!("{ip}:{}", event.local_port))
                                .unwrap_or_default();
                            if !search.is_empty()
                                && !event.app_name.to_ascii_lowercase().contains(&search)
                                && !event.app_path.to_ascii_lowercase().contains(&search)
                                && !event.protocol.to_ascii_lowercase().contains(&search)
                                && !remote.to_ascii_lowercase().contains(&search)
                                && !local.to_ascii_lowercase().contains(&search)
                            {
                                continue;
                            }

                            ui.label(event.timestamp.format("%H:%M:%S").to_string());
                            match event.action {
                                NetEventAction::Blocked => ui.colored_label(RED, tr("Blocked", "Bloqué")),
                                NetEventAction::Allowed => ui.colored_label(GREEN, tr("Allowed", "Autorisé")),
                            };
                            ui.label(match event.direction {
                                NetEventDirection::Outbound => tr("Outbound", "Sortant"),
                                NetEventDirection::Inbound => tr("Inbound", "Entrant"),
                                NetEventDirection::Unknown => "?",
                            });
                            match event.source {
                                EventSource::Firewall => {
                                    ui.label("rust-firewall");
                                }
                                EventSource::External => {
                                    ui.colored_label(GREY, tr("other firewall", "autre pare-feu"));
                                }
                            }
                            ui.label(event.protocol);
                            ui.label(&event.app_name).on_hover_text(&event.app_path);
                            ui.label(&remote).on_hover_text(tr_args("local: {}", "local : {}", &[&local]));
                            // Only our own decisions can be changed here, and only for
                            // applications identified by a path.
                            if event.source == EventSource::Firewall && !event.app_path.is_empty() {
                                let path = event.app_path.clone();
                                ui.horizontal(|ui| {
                                    if ui.small_button(tr("Allow", "Autoriser")).clicked() {
                                        quick_action = Some((path.clone(), RuleAction::Allow));
                                    }
                                    if ui.small_button(tr("Block", "Bloquer")).clicked() {
                                        quick_action = Some((path, RuleAction::Block));
                                    }
                                });
                            } else {
                                ui.label("");
                            }
                            ui.end_row();
                        }
                    });
            });

        if let Some((path, action)) = quick_action {
            self.set_app_action(path, action);
        }

        if !self.history_lines.is_empty() {
            ui.separator();
            ui.collapsing(
                tr_args(
                    "Previous history ({} lines in {})",
                    "Historique précédent ({} lignes dans {})",
                    &[&self.history_lines.len(), &self.event_log.path().display()],
                ),
                |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("history_scroll")
                        .max_height(180.0)
                        .show(ui, |ui| {
                            for line in self.history_lines.iter().rev() {
                                ui.monospace(line);
                            }
                        });
                },
            );
        }
    }

    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        let mut logging_changed = false;

        ui.horizontal(|ui| {
            ui.label(tr("Language:", "Langue :"));
            for language in Language::ALL {
                if ui
                    .selectable_value(&mut self.config.language, language, language.native_name())
                    .clicked()
                {
                    fw_core::set_language(language);
                    self.save_config();
                }
            }
        });
        ui.separator();

        ui.heading(tr("Filtering mode", "Mode de filtrage"));
        ui.radio_value(
            &mut self.config.mode,
            FirewallMode::Whitelist,
            tr("Whitelist: everything is blocked except allowed applications", "Liste blanche : tout est bloqué, sauf les applications autorisées"),
        );
        ui.radio_value(
            &mut self.config.mode,
            FirewallMode::Blacklist,
            tr("Blacklist: everything is allowed except blocked applications", "Liste noire : tout est autorisé, sauf les applications bloquées"),
        );

        ui.separator();
        ui.heading(tr("Filters", "Filtres"));
        changed |= ui
            .checkbox(
                &mut self.config.temporary_filters,
                tr("Temporary filters (removed at next reboot)", "Filtres temporaires (supprimés au prochain redémarrage)"),
            )
            .changed();
        ui.add_enabled_ui(!self.config.temporary_filters, |ui| {
            changed |= ui
                .checkbox(
                    &mut self.config.boottime_filters,
                    tr("Boot-time filters (protection before logon)", "Filtres boot-time (protection avant ouverture de session)"),
                )
                .changed();
        });
        changed |= ui
            .checkbox(
                &mut self.config.stealth_mode,
                tr("Stealth mode (block ICMP/RST port scans and unsolicited inbound traffic)", "Mode furtif (bloquer les scans de ports ICMP/RST et le trafic entrant non sollicité)"),
            )
            .changed();
        changed |= ui
            .checkbox(
                &mut self.config.allow_loopback,
                tr("Allow local traffic (127.0.0.1, ::1)", "Autoriser le trafic local (127.0.0.1, ::1)"),
            )
            .changed();
        changed |= ui
            .checkbox(
                &mut self.config.allow_ipv6_essential,
                tr("Allow ICMPv6 (IPv6 stops working without it)", "Autoriser ICMPv6 (sans lui, IPv6 cesse de fonctionner)"),
            )
            .changed();

        ui.separator();
        ui.heading(tr("Log & notifications", "Journal & notifications"));
        if ui
            .checkbox(&mut self.config.log_enabled, tr("Track network events", "Suivre les événements réseau"))
            .changed()
        {
            changed = true;
            logging_changed = true;
        }
        if ui
            .checkbox(
                &mut self.config.log_allowed,
                tr("Also include allowed connections", "Inclure aussi les connexions autorisées"),
            )
            .changed()
        {
            changed = true;
            logging_changed = true;
        }
        changed |= ui
            .checkbox(
                &mut self.config.log_to_file,
                tr_args(
                    "Save the log in {}",
                    "Enregistrer le journal dans {}",
                    &[&self.event_log.path().display()],
                ),
            )
            .changed();
        if ui
            .checkbox(
                &mut self.config.popup_on_block,
                tr("Show a block window when an unknown application is blocked by the default policy", "Afficher une fenêtre de blocage quand une application inconnue est bloquée par la politique par défaut"),
            )
            .changed()
        {
            self.save_config();
            // The events are no longer needed when the journal is off too.
            self.refresh_log_subscription();
        }

        ui.separator();
        ui.heading(tr("System & import", "Système & import"));
        if ui
            .checkbox(
                &mut self.autostart_enabled,
                tr("Start rust-firewall with Windows (minimized to the notification area)", "Démarrer rust-firewall avec Windows (réduit dans la zone de notification)"),
            )
            .changed()
        {
            match std::env::current_exe()
                .map_err(fw_core::FwError::from)
                .and_then(|exe| set_autostart(self.autostart_enabled, &exe))
            {
                Ok(()) => {
                    self.status_msg = if self.autostart_enabled {
                        tr("Autostart enabled.", "Démarrage automatique activé.").into()
                    } else {
                        tr("Autostart disabled.", "Démarrage automatique désactivé.").into()
                    };
                }
                Err(e) => {
                    self.autostart_enabled = !self.autostart_enabled;
                    self.status_msg = tr_args("Autostart error: {}", "Erreur démarrage automatique : {}", &[&e.display_localized()]);
                }
            }
        }
        ui.horizontal(|ui| {
            if ui.button(tr("Import a simplewall profile (.xml)…", "Importer un profil simplewall (.xml)…")).clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter(tr("simplewall XML profile", "Profil simplewall XML"), &["xml"])
                    .pick_file()
                {
                    match import_simplewall_xml(&path, &mut self.config) {
                        Ok(report) => {
                            self.save_config();
                            self.filters_dirty = self.status.active;
                            self.status_msg = tr_args(
                                "simplewall profile imported: {} apps added, {} updated, {} rules added ({} skipped).",
                                "Profil simplewall importé : {} apps ajoutées, {} mises à jour, {} règles ajoutées ({} ignorées).",
                                &[&report.apps_added, &report.apps_updated, &report.rules_added, &report.skipped],
                            );
                        }
                        Err(e) => {
                            self.status_msg = tr_args("Import error: {}", "Erreur d'import : {}", &[&e.display_localized()]);
                        }
                    }
                }
            }
            if ui.button(tr("Import an IP blocklist (.txt)…", "Importer une blocklist IP (.txt)…")).clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter(tr("IP blocklist", "Blocklist IP"), &["txt", "list"])
                    .pick_file()
                {
                    let name = path
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "Blocklist".into());
                    match import_blocklist_file(&path, &name, &mut self.config) {
                        Ok(report) => {
                            self.save_config();
                            self.filters_dirty = self.status.active;
                            self.status_msg = tr_args(
                                "Blocklist \"{}\" imported: {} rules added ({} lines skipped).",
                                "Blocklist « {} » importée : {} règles ajoutées ({} lignes ignorées).",
                                &[&name, &report.rules_added, &report.skipped],
                            );
                        }
                        Err(e) => {
                            self.status_msg = tr_args("Import error: {}", "Erreur d'import : {}", &[&e.display_localized()]);
                        }
                    }
                }
            }
        });

        ui.separator();
        ui.label(tr_args("Configuration: {}", "Configuration : {}", &[&self.config_path.display()]));
        if !self.elevated {
            ui.colored_label(
                AMBER,
                tr("These settings will take effect the next time filtering is enabled from an administrator session.", "Ces réglages seront pris en compte à la prochaine activation, par une session administrateur."),
            );
        } else {
            let apply = ui.add_enabled(
                self.status.active,
                egui::Button::new(tr("Reapply settings", "Réappliquer les réglages")),
            );
            if !self.status.active {
                apply.on_hover_text(
                    tr("Filtering is not active: enable it to apply these settings.", "Le filtrage n'est pas actif : activez-le pour appliquer ces réglages."),
                );
            } else if apply.clicked() {
                self.apply_filters();
            }
        }

        ui.add_space(12.0);
        if ui
            .add_enabled(
                self.elevated && self.status.active,
                egui::Button::new(tr("Disable and remove all WFP filters", "Désactiver et retirer tous les filtres WFP")),
            )
            .clicked()
        {
            self.disable_filters();
        }

        if changed {
            self.save_config();
            // Filters are rebuilt as a whole: wait for an explicit "reapply" instead
            // of doing it on every tick of a check box.
            self.filters_dirty = self.status.active;
        }
        if logging_changed {
            self.refresh_log_subscription();
        }
    }
}
