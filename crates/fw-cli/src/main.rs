use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use fw_core::{
    import_blocklist_file, import_simplewall_xml, is_elevated, list_active_connections,
    ApplyReport, FilterSummary, FirewallConfig, FirewallMode, NetEventSubscription, RuleAction,
    WfpEngine,
};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "rust-firewall-cli",
    about = "Windows WFP firewall CLI (inspired by simplewall)"
)]
struct Cli {
    /// Custom path to config.toml
    #[arg(long)]
    config: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show the current status and the installed WFP filter count
    Status,
    /// Enable filtering and apply the configuration
    Enable(EnableArgs),
    /// Disable filtering and remove every rust-firewall WFP object
    Disable,
    /// Allow an executable and reapply if the firewall is active
    Allow { path: String },
    /// Block an executable and reapply if the firewall is active
    Block { path: String },
    /// Forget an executable and reapply if the firewall is active
    Remove { path: String },
    /// List the configured applications and rules
    List,
    /// List currently active TCP connections and UDP sockets
    Connections,
    /// List the rust-firewall filters currently installed in the WFP engine
    Filters,
    /// Import a simplewall profile.xml or a plain-text IP/CIDR blocklist
    Import(ImportArgs),
    /// Watch live network events (blocked, and allowed with --all)
    Watch {
        /// Also show allowed connections
        #[arg(long)]
        all: bool,
        /// Stop after N seconds (0 = run until interrupted)
        #[arg(long, default_value_t = 0)]
        seconds: u64,
    },
}

#[derive(Args)]
struct EnableArgs {
    /// Filters are cleared on the next reboot
    #[arg(long, conflicts_with = "permanent")]
    temp: bool,
    /// Filters survive reboots (default, and the opposite of --temp)
    #[arg(long)]
    permanent: bool,
    /// Override the mode (whitelist or blacklist)
    #[arg(long)]
    mode: Option<String>,
    /// Enable stealth mode (block port scanning)
    #[arg(long, conflicts_with = "no_stealth")]
    stealth: bool,
    /// Disable stealth mode
    #[arg(long)]
    no_stealth: bool,
    /// Enable boot-time filters (requires permanent mode)
    #[arg(long, conflicts_with = "no_boottime")]
    boottime: bool,
    /// Disable boot-time filters
    #[arg(long)]
    no_boottime: bool,
}

#[derive(Args)]
struct ImportArgs {
    /// Path to a plain-XML simplewall profile.xml
    #[arg(long, conflicts_with = "blocklist")]
    simplewall: Option<PathBuf>,
    /// Path to a plain-text IP/CIDR blocklist (one entry per line)
    #[arg(long)]
    blocklist: Option<PathBuf>,
    /// Rule name prefix when importing a blocklist
    #[arg(long, default_value = "Blocklist")]
    name: String,
}

#[derive(Serialize)]
struct StatusJson {
    config_path: String,
    elevated: bool,
    mode: &'static str,
    stealth_mode: bool,
    boottime_filters: bool,
    apps: usize,
    rules: usize,
    wfp_active: Option<bool>,
    wfp_filters: Option<usize>,
    persistent: Option<bool>,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let json = cli.json;
    let config_path = cli.config.unwrap_or_else(FirewallConfig::default_path);
    let mut config = FirewallConfig::load(&config_path)?;

    match cli.command {
        Commands::Status => {
            let wfp = query_status().ok();
            if json {
                let payload = StatusJson {
                    config_path: config_path.display().to_string(),
                    elevated: is_elevated(),
                    mode: mode_name(config.mode),
                    stealth_mode: config.stealth_mode,
                    boottime_filters: config.boottime_filters,
                    apps: config.apps.len(),
                    rules: config.rules.len(),
                    wfp_active: wfp.as_ref().map(|s| s.active),
                    wfp_filters: wfp.as_ref().map(|s| s.filter_count),
                    persistent: wfp.as_ref().map(|s| s.persistent),
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("Config path : {}", config_path.display());
                println!("Elevated    : {}", is_elevated());
                println!("Mode        : {}", mode_name(config.mode));
                println!("Stealth     : {}", config.stealth_mode);
                println!("Boottime    : {}", config.boottime_filters);
                println!("Apps        : {}", config.apps.len());
                println!("Rules       : {}", config.rules.len());
                if let Some(status) = wfp {
                    println!("WFP active  : {}", status.active);
                    println!("WFP filters : {}", status.filter_count);
                    println!("Persistent  : {}", status.persistent);
                } else {
                    println!("WFP status  : (run as Administrator to query WFP)");
                }
            }
        }
        Commands::Enable(args) => {
            if args.temp {
                config.temporary_filters = true;
            }
            if args.permanent {
                config.temporary_filters = false;
            }
            if args.stealth {
                config.stealth_mode = true;
            }
            if args.no_stealth {
                config.stealth_mode = false;
            }
            if args.boottime {
                config.boottime_filters = true;
            }
            if args.no_boottime {
                config.boottime_filters = false;
            }
            if let Some(mode) = args.mode {
                config.mode = parse_mode(&mode)?;
            }
            config.save(&config_path)?;

            let report = apply_config(&config)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "enabled": true,
                        "mode": mode_name(config.mode),
                        "filter_count": report.filter_count,
                        "warnings": report.warnings,
                    }))?
                );
            } else {
                println!(
                    "Firewall ENABLED ({}): {} WFP filters installed.",
                    mode_name(config.mode),
                    report.filter_count
                );
                print_warnings(&report.warnings);
            }
        }
        Commands::Disable => {
            let removed = disable_all()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "enabled": false,
                        "removed": removed,
                    }))?
                );
            } else {
                println!("Firewall DISABLED: {removed} WFP filters removed.");
            }
        }
        Commands::Allow { path } => {
            config.set_app_action(&path, RuleAction::Allow);
            let reapplied = save_and_reapply(&config, &config_path, json)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "action": "allow",
                        "path": path,
                        "reapplied_filters": reapplied,
                    }))?
                );
            } else {
                println!("Allowed: {path}");
            }
        }
        Commands::Block { path } => {
            config.set_app_action(&path, RuleAction::Block);
            let reapplied = save_and_reapply(&config, &config_path, json)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "action": "block",
                        "path": path,
                        "reapplied_filters": reapplied,
                    }))?
                );
            } else {
                println!("Blocked: {path}");
            }
        }
        Commands::Remove { path } => {
            let existed = config.remove_app(&path);
            let reapplied = save_and_reapply(&config, &config_path, json)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "action": "remove",
                        "path": path,
                        "existed": existed,
                        "reapplied_filters": reapplied,
                    }))?
                );
            } else if existed {
                println!("Removed: {path}");
            } else {
                println!("Not configured: {path}");
            }
        }
        Commands::List => {
            if json {
                println!("{}", serde_json::to_string_pretty(&config)?);
            } else {
                println!("Applications ({}):", config.apps.len());
                for app in &config.apps {
                    let state = if app.enabled { "" } else { " (disabled)" };
                    let action = match app.action {
                        RuleAction::Allow => "allow",
                        RuleAction::Block => "block",
                    };
                    println!("  {action:5} {state:11} {}", app.path);
                }
                println!("Rules ({}):", config.rules.len());
                for rule in &config.rules {
                    let kind = if rule.is_system { "system" } else { "custom" };
                    let action = match rule.action {
                        RuleAction::Allow => "allow",
                        RuleAction::Block => "block",
                    };
                    let state = if rule.enabled { "on" } else { "off" };
                    let apps = if rule.apps.is_empty() {
                        String::new()
                    } else {
                        format!("  apps: {}", rule.apps.join(", "))
                    };
                    let svcs = if rule.services.is_empty() {
                        String::new()
                    } else {
                        format!("  services: {}", rule.services.join(", "))
                    };
                    println!(
                        "  {kind:6} {state:3} {action:5} {:?} {:?}  '{}'  remote='{}' local='{}'{apps}{svcs}",
                        rule.protocol, rule.direction, rule.name, rule.remote, rule.local
                    );
                }
            }
        }
        Commands::Connections => {
            let conns = list_active_connections();
            if json {
                println!("{}", serde_json::to_string_pretty(&conns)?);
            } else {
                println!("Active connections ({}):", conns.len());
                for c in conns {
                    let remote = c
                        .remote_addr
                        .map(|ip| format!("{ip}:{}", c.remote_port.unwrap_or(0)))
                        .unwrap_or_else(|| "*:*".into());
                    println!(
                        "  {:?} {:11} {:22} -> {:22} PID {:5} {}",
                        c.protocol,
                        c.state,
                        format!("{}:{}", c.local_addr, c.local_port),
                        remote,
                        c.pid,
                        if c.app_path.is_empty() {
                            &c.app_name
                        } else {
                            &c.app_path
                        }
                    );
                }
            }
        }
        Commands::Filters => {
            // A read-only query: no need to go through the service.
            let filters = WfpEngine::open()?.own_filters()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&filters)?);
            } else {
                println!("Installed rust-firewall filters ({}):", filters.len());
                for filter in &filters {
                    let mut tags = Vec::new();
                    if filter.is_persistent() {
                        tags.push("persistent");
                    }
                    if filter.is_boottime() {
                        tags.push("boottime");
                    }
                    if filter.flags & fw_core::FILTER_FLAG_INDEXED != 0 {
                        tags.push("indexed");
                    }
                    if filter.flags & fw_core::FILTER_FLAG_HARD != 0 {
                        tags.push("hard");
                    }
                    println!(
                        "  {:<34} {:<24} {:<26} id {}",
                        filter.name,
                        filter.layer,
                        tags.join("+"),
                        filter.id
                    );
                }
            }
        }
        Commands::Import(args) => {
            let report = if let Some(xml_path) = args.simplewall {
                import_simplewall_xml(&xml_path, &mut config)?
            } else if let Some(txt_path) = args.blocklist {
                import_blocklist_file(&txt_path, &args.name, &mut config)?
            } else {
                anyhow::bail!("Provide either --simplewall <profile.xml> or --blocklist <list.txt>");
            };
            // Imported rules take effect right away when the firewall is active.
            save_and_reapply(&config, &config_path, true)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Imported: {} apps added, {} updated, {} rules added ({} skipped).",
                    report.apps_added, report.apps_updated, report.rules_added, report.skipped
                );
                print_warnings(&report.warnings);
            }
        }
        Commands::Watch { all, seconds } => {
            let engine = Arc::new(WfpEngine::open()?);
            let mut subscription = NetEventSubscription::start(engine, all)?;
            if !json {
                println!("Watching WFP network events (allowed included: {all})...");
            }
            let deadline =
                (seconds > 0).then(|| std::time::Instant::now() + Duration::from_secs(seconds));
            loop {
                if deadline.is_some_and(|at| std::time::Instant::now() >= at) {
                    break;
                }
                if let Some(event) = subscription.recv_timeout(Duration::from_millis(250)) {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "timestamp": event.timestamp.to_rfc3339(),
                                "action": format!("{:?}", event.action),
                                "direction": format!("{:?}", event.direction),
                                "source": format!("{:?}", event.source),
                                "protocol": event.protocol,
                                "local_addr": event.local_addr,
                                "local_port": event.local_port,
                                "remote_addr": event.remote_addr,
                                "remote_port": event.remote_port,
                                "app_path": event.app_path,
                                "app_name": event.app_name,
                                "filter_id": event.filter_id,
                            }))?
                        );
                    } else {
                        println!("{event}");
                    }
                }
            }
        }
    }

    Ok(())
}

fn query_status() -> Result<FilterSummary> {
    let engine = WfpEngine::open()?;
    Ok(engine.status()?)
}

fn apply_config(config: &FirewallConfig) -> Result<ApplyReport> {
    let engine = WfpEngine::open()?;
    Ok(engine.apply_config(config)?)
}

fn disable_all() -> Result<usize> {
    let engine = WfpEngine::open()?;
    Ok(engine.disable_all()?)
}

fn parse_mode(mode: &str) -> Result<FirewallMode> {
    match mode.to_ascii_lowercase().as_str() {
        "whitelist" => Ok(FirewallMode::Whitelist),
        "blacklist" => Ok(FirewallMode::Blacklist),
        other => anyhow::bail!("Unknown mode '{other}' (expected whitelist|blacklist)"),
    }
}

fn mode_name(mode: FirewallMode) -> &'static str {
    match mode {
        FirewallMode::Whitelist => "whitelist",
        FirewallMode::Blacklist => "blacklist",
    }
}

fn print_warnings(warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    println!("Skipped entries:");
    for warning in warnings {
        println!("  {warning}");
    }
}

/// Persists the configuration and, when filters are installed, reapplies them so the
/// change takes effect immediately.
fn save_and_reapply(config: &FirewallConfig, path: &Path, quiet: bool) -> Result<Option<usize>> {
    config.save(path)?;
    let status = match query_status() {
        Ok(s) => s,
        Err(_) => {
            if !quiet {
                println!("Saved. Run as Administrator to reapply the running filters.");
            }
            return Ok(None);
        }
    };
    if !status.active {
        if !quiet {
            println!("Saved. The firewall is not active; run `enable` to apply.");
        }
        return Ok(None);
    }
    let report = apply_config(config)?;
    if !quiet {
        println!("Reapplied {} WFP filters.", report.filter_count);
        print_warnings(&report.warnings);
    }
    Ok(Some(report.filter_count))
}
