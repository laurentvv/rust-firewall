use crossbeam_channel::{Receiver, Sender};
use eframe::egui;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    Show,
    Enable,
    Disable,
    Quit,
}

pub struct TrayController {
    tray: TrayIcon,
    commands: Receiver<TrayCommand>,
}

impl TrayController {
    /// Creates the tray icon. A hidden window gets no frame, so the tray events cannot
    /// wait for one: handlers registered here forward each command and wake the window
    /// (`window` is its native handle) so that a frame runs and takes it.
    pub fn new(active: bool, ctx: egui::Context, window: Option<isize>) -> Option<Self> {
        let menu = Menu::new();
        let item_show = MenuItem::new(fw_core::tr("Open rust-firewall", "Ouvrir rust-firewall"), true, None);
        let item_enable = MenuItem::new(fw_core::tr("Enable filtering", "Activer le filtrage"), true, None);
        let item_disable = MenuItem::new(fw_core::tr("Disable filtering", "Désactiver le filtrage"), true, None);
        let item_quit = MenuItem::new(fw_core::tr("Quit", "Quitter"), true, None);

        let id_show = item_show.id().clone();
        let id_enable = item_enable.id().clone();
        let id_disable = item_disable.id().clone();
        let id_quit = item_quit.id().clone();

        let _ = menu.append(&item_show);
        let _ = menu.append(&item_enable);
        let _ = menu.append(&item_disable);
        let _ = menu.append(&item_quit);

        let icon = build_shield_icon(active)?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("rust-firewall (WFP)")
            .with_icon(icon)
            .build()
            .ok()?;

        let (sender, commands) = crossbeam_channel::unbounded();
        let menu_sender = sender.clone();
        let menu_ctx = ctx.clone();
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            let command = if event.id == id_show {
                Some(TrayCommand::Show)
            } else if event.id == id_enable {
                Some(TrayCommand::Enable)
            } else if event.id == id_disable {
                Some(TrayCommand::Disable)
            } else if event.id == id_quit {
                Some(TrayCommand::Quit)
            } else {
                None
            };
            if let Some(command) = command {
                forward(&menu_sender, &menu_ctx, window, command);
            }
        }));
        // A click on the icon itself reopens the window; the menu is on right click.
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                forward(&sender, &ctx, window, TrayCommand::Show);
            }
        }));

        Some(Self { tray, commands })
    }

    /// Green shield when filters are installed, grey one otherwise.
    pub fn set_active(&mut self, active: bool) {
        if let Some(icon) = build_shield_icon(active) {
            let _ = self.tray.set_icon(Some(icon));
        }
        let tooltip = if active {
            fw_core::tr("rust-firewall: filtering active", "rust-firewall : filtrage actif")
        } else {
            fw_core::tr("rust-firewall: filtering inactive", "rust-firewall : filtrage inactif")
        };
        let _ = self.tray.set_tooltip(Some(tooltip));
    }

    /// The command the tray asked for since the last call, if any.
    pub fn poll_command(&self) -> Option<TrayCommand> {
        let mut command = None;
        while let Ok(next) = self.commands.try_recv() {
            command = command.or(Some(next));
        }
        command
    }
}

/// Queues a command and wakes the window: shown if it was hidden, restored if minimized.
fn forward(sender: &Sender<TrayCommand>, ctx: &egui::Context, window: Option<isize>, command: TrayCommand) {
    let _ = sender.send(command);
    crate::block_popup::wake(ctx, window);
}

/// Generates a 32x32 RGBA shield icon.
fn build_shield_icon(active: bool) -> Option<Icon> {
    const SIZE: u32 = 32;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];

    let (r, g, b) = if active {
        (46, 204, 113)
    } else {
        (127, 140, 141)
    };

    for y in 0..SIZE {
        for x in 0..SIZE {
            let fx = (x as f32 - 15.5).abs() / 13.0;
            let fy = y as f32 / 31.0;
            let inside = if fy < 0.12 || fy > 0.92 {
                false
            } else if fy < 0.55 {
                fx < 0.85
            } else {
                let t = (fy - 0.55) / 0.37;
                fx < 0.85 * (1.0 - t)
            };

            if inside {
                let idx = ((y * SIZE + x) * 4) as usize;
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = 255;
            }
        }
    }

    Icon::from_rgba(rgba, SIZE, SIZE).ok()
}
