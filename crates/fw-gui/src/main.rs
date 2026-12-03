#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod block_popup;
mod platform;
mod tray;

use app::FirewallApp;
use eframe::egui;
use platform::{show_message, SingleInstance};

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let Some(instance) = SingleInstance::acquire() else {
        show_message(fw_core::tr("rust-firewall is already running.", "rust-firewall est déjà en cours d'exécution."), false);
        return Ok(());
    };

    let start_minimized = std::env::args().any(|a| a == "--minimized");
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1040.0, 680.0])
        .with_min_inner_size([800.0, 520.0])
        .with_title("rust-firewall");
    if start_minimized {
        viewport = viewport.with_visible(false);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "rust-firewall",
        options,
        Box::new(|cc| {
            let app = FirewallApp::new(cc, instance);
            Ok(Box::new(app))
        }),
    )
}
