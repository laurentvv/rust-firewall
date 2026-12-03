use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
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
    id_show: MenuId,
    id_enable: MenuId,
    id_disable: MenuId,
    id_quit: MenuId,
}

impl TrayController {
    pub fn new(active: bool) -> Option<Self> {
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

        Some(Self {
            tray,
            id_show,
            id_enable,
            id_disable,
            id_quit,
        })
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

    /// Drains the tray events and returns the first command they ask for.
    pub fn poll_command(&self) -> Option<TrayCommand> {
        let mut command = None;

        while let Ok(event) = MenuEvent::receiver().try_recv() {
            let found = if event.id == self.id_show {
                Some(TrayCommand::Show)
            } else if event.id == self.id_enable {
                Some(TrayCommand::Enable)
            } else if event.id == self.id_disable {
                Some(TrayCommand::Disable)
            } else if event.id == self.id_quit {
                Some(TrayCommand::Quit)
            } else {
                None
            };
            command = command.or(found);
        }

        // A click on the icon itself reopens the window; the menu is on right click.
        while let Ok(event) = TrayIconEvent::receiver().try_recv() {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                command = Some(TrayCommand::Show);
            }
        }

        command
    }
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
