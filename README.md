<p align="center">
  <img src="docs/banner.svg" alt="rust-firewall: a per-application firewall for Windows, built in Rust on the Windows Filtering Platform" width="100%">
</p>

<p align="center">
  <a href="https://github.com/laurentvv/rust-firewall/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/laurentvv/rust-firewall/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/laurentvv/rust-firewall/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/laurentvv/rust-firewall?color=d9480f"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Platform: Windows 10/11 x64" src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-0078d4">
  <img alt="Built with Rust" src="https://img.shields.io/badge/built%20with-Rust-dea584">
</p>

<p align="center">
  <b>Block everything, allow what you trust.</b><br>
  A lightweight, no-driver application firewall for Windows that drives the built-in
  Windows Filtering Platform (WFP): one window to answer, one CLI to script.
</p>

<p align="center">
  <a href="#installation">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#command-line">CLI</a> ·
  <a href="#safety-and-recovery">Safety</a> ·
  <a href="#building-from-source">Build</a>
</p>

<p align="center">
  <img src="docs/demo.gif" alt="rust-firewall in action: sorting the application list, a grouped block popup with three applications, allowing one and blocking the others, the event log, and the English/French switch" width="880">
</p>

---

## Why rust-firewall?

The Windows firewall is powerful but it is built around ports and profiles, not around the
question you actually ask: **which program is allowed to talk to the network?**
rust-firewall answers it directly. It runs in *whitelist* mode by default: every
connection is blocked unless its application is allowed, and the first time an unknown
program tries to connect you get a single, grouped prompt instead of a stream of pop-ups.

It is a small Rust program with no kernel driver and no background service: the rules live
in the Windows kernel (WFP), so they keep protecting the machine even when the interface
is closed or crashes.

## Features

**Filtering**
- **Whitelist or blacklist mode**: block everything except the applications you allow, or allow everything except the ones you block.
- **Per-application rules** by executable path, for IPv4 and IPv6, inbound and outbound.
- **Custom rules** on address, range, CIDR prefix, port or port range, protocol (TCP, UDP, ICMP, ICMPv6), direction, and Windows **service** (matched by service SID, so `svchost.exe` does not have to be allowed as a whole).
- **Built-in system rules** for DHCP, DNS, local network (RFC 1918), NTP and Windows Update, so a whitelist does not cut you off from the basics.
- **Stealth mode**: silently drop unsolicited inbound traffic and port-scan probes (ICMP and TCP RST).
- **Boot-time and persistent filters**: protection that is already there before you log in, or temporary filters that Windows clears at the next reboot.
- **Atomic updates**: a new configuration replaces the previous one in a single WFP transaction, so there is never a half-applied firewall.

**Interface**
- **Grouped block alerts**: every blocked application waits in one window. Allow, block or ignore each one, or block/ignore them all at once.
- **Live tables** for applications, rules, active connections and the event log, with **click-to-sort columns** and filtering.
- **System tray** icon, **start with Windows** (a logon task with highest privileges, no UAC prompt), single-instance guard.
- **English and French** interface, switchable at runtime (English by default).

**Tooling**
- **CLI** with `--json` output for scripts, and a live `watch` command.
- **Import** simplewall profiles and plain-text IP / CIDR blocklists.
- **Event journal** written to `firewall.log` with size-based rotation.
- A **safe by design** lifecycle: see [Safety and recovery](#safety-and-recovery).

## Installation

**Requirements:** Windows 10 or 11 (x64) and administrator rights. WFP can only be configured by an administrator.

### Option 1: installer (recommended)

1. Download `rust-firewall-<version>-x64.msi` from the [latest release](https://github.com/laurentvv/rust-firewall/releases/latest).
2. Double-click it and accept the administrator prompt. There is no wizard: it takes a few seconds.
3. rust-firewall starts by itself (accept the second administrator prompt). It applies the blocking, registers itself to start with Windows, and lives in the notification area.

The installer puts the program in `C:\Program Files\rust-firewall`, adds a Start Menu shortcut, and adds the `rust-firewall-cli` command to your `PATH`. For unattended deployment:

```powershell
msiexec /i rust-firewall-<version>-x64.msi /qn
```

### Option 2: portable executables

Download `rust-firewall.exe` (the application) and, optionally, `rust-firewall-cli.exe` from the release page and run them from any folder. To keep the configuration next to the executable instead of in your profile, create an empty `config.toml` beside it.

### Verify your download

Each release ships a `SHA256SUMS.txt`:

```powershell
Get-FileHash .\rust-firewall-<version>-x64.msi -Algorithm SHA256
```

> **SmartScreen.** The binaries are not code-signed yet, so Windows SmartScreen may show "Windows protected your PC" the first time. Choose *More info*, then *Run anyway*, after checking the hash above. You can also [build it yourself](#building-from-source).

### Uninstall

*Settings → Apps → Installed apps → rust-firewall → Uninstall.* The uninstaller first closes the application, **removes every firewall filter** and the startup task, then deletes the files: it cannot leave your machine cut off from the network. Your configuration in `%APPDATA%\rust-firewall` is kept.

## Quick start

1. **Start in whitelist mode.** The first time you launch rust-firewall, everything not covered by the built-in system rules is blocked.
2. **Answer the prompts.** When programs try to reach the network, they appear together in one *Connection blocked* window. Choose **Allow**, **Block** or **Ignore** for each one, or use **Block all** / **Ignore all**. Your answers are remembered.
3. **Review and tune.** The *Applications* tab lists what you allowed or blocked (click a column title to sort). The *Rules* tab holds custom and system rules, *Connections* shows what is open right now, and *Log* the recent events, each with one-click Allow / Block.
4. **Adjust the behaviour** in *Settings*: filtering mode, stealth mode, temporary or boot-time filters, logging, language, start with Windows.

Prefer the terminal?

```powershell
rust-firewall-cli enable                       # apply the configuration (admin terminal)
rust-firewall-cli allow "C:\Tools\curl.exe"    # allow one program
rust-firewall-cli watch                        # follow blocked connections live
rust-firewall-cli disable                      # remove every filter
```

## Command line

`rust-firewall-cli` shares its configuration and engine with the application. Add `--json` to any command for machine-readable output and `--config <path>` to use another configuration file.

| Command | What it does |
|---|---|
| `status` | Show whether filtering is active, the mode, and the number of installed WFP filters. |
| `enable [--mode whitelist\|blacklist] [--temp\|--permanent] [--stealth\|--no-stealth] [--boottime\|--no-boottime]` | Apply the configuration. |
| `disable` | Remove every rust-firewall filter, sublayer and provider. |
| `allow <exe>` / `block <exe>` / `remove <exe>` | Add, change or forget an application, then re-apply if active. |
| `list` | List the configured applications and rules. |
| `connections` | List active TCP connections and UDP sockets with their owning process. |
| `filters` | List the filters installed in the WFP engine. |
| `import --simplewall <profile.xml>` / `import --blocklist <list.txt> [--name <prefix>]` | Import a simplewall profile or an IP / CIDR blocklist. |
| `watch [--all] [--seconds <n>]` | Stream network events (blocked, plus allowed with `--all`). |

### Rule syntax

Custom rules take semicolon-separated address expressions, in the same syntax as simplewall:

```text
192.168.0.1              192.168.0.0/24           192.168.0.1-192.168.0.255
192.168.0.1:443          192.168.0.1-192.168.0.255:80
fe80::/10                [fc00::1]:443            ::1
443                      8000-8080
```

A rule combines an action, a protocol, a direction, a remote and a local expression, and optionally a list of executables and Windows services it applies to.

## How it works

```mermaid
flowchart LR
    A[rust-firewall GUI / CLI] -->|one WFP transaction| B[(Windows Filtering Platform<br/>kernel, own provider + sublayer)]
    C[Application tries to connect] --> B
    B -->|allow / block| C
    B -->|net events| A
```

- **No driver, no service.** rust-firewall is a user-mode program that registers a WFP *provider* and *sublayer* and installs filters in the ALE (application layer enforcement) layers: connect, and receive/accept, for IPv4 and IPv6. Windows itself enforces them, even when the interface is not running.
- **Weights decide.** Loopback and essential system traffic come first, then your block rules, your allow rules, and finally a *default* filter that blocks (whitelist) or allows (blacklist) everything else. A connection blocked by that default filter is the one that raises the prompt.
- **Persistent or temporary.** Persistent filters survive reboots and apply before the interface starts; temporary filters are cleared by Windows at the next reboot; optional boot-time filters protect the machine before the network stack is fully up.
- **Event-driven prompts.** The interface subscribes to WFP network events, keeps the blocked ones that come from the default policy, and groups them per application.

The code is a Cargo workspace:

| Crate | Role |
|---|---|
| [`fw-core`](crates/fw-core) | WFP engine, rule compiler and parser, configuration, event stream, importers, translations. |
| [`fw-gui`](crates/fw-gui) | The desktop application ([egui](https://github.com/emilk/egui) / eframe), tray icon, block popup. |
| [`fw-cli`](crates/fw-cli) | The command-line front end ([clap](https://github.com/clap-rs/clap)). |

## Safety and recovery

A firewall that blocks by default must never lock you out. rust-firewall is designed around that:

- **The close button hides the window** in the notification area and the firewall keeps running; click the tray icon to reopen it. A newly blocked application brings the window back by itself.
- **Quitting (tray icon → Quit) lifts the filters** (unless Windows is shutting down). A stopped firewall never leaves a half-active whitelist behind.
- **A shutdown or logoff keeps persistent filters**, so protection holds until the application starts again at the next logon.
- **Uninstalling removes everything**: filters, startup task, files.
- **A deletion that fails is reported**, never silently ignored: the transaction is rolled back and you are told.
- **An unreadable configuration is never overwritten**: a backup copy is made first.

If you ever lose connectivity, open a terminal **as administrator** and run:

```powershell
rust-firewall-cli disable
```

This removes every filter created by rust-firewall and nothing else. Windows Firewall is a separate component and is left untouched.

## Configuration

The configuration is a TOML file, `%APPDATA%\rust-firewall\config.toml` (or `config.toml` next to the executable, for a portable setup). The journal is `firewall.log` in the same folder. The application reloads the file when the CLI (or you) change it.

```toml
language = "en"          # "en" or "fr"
mode = "whitelist"       # or "blacklist"
temporary_filters = false
stealth_mode = false

[[apps]]
path = 'C:\Program Files\Mozilla Firefox\firefox.exe'
display_name = "firefox.exe"
enabled = true
action = "allow"         # or "block"
```

## Building from source

You need the stable Rust toolchain for Windows (MSVC). The WiX CLI (`dotnet tool install --global wix`) is only needed for the installer.

```powershell
git clone https://github.com/laurentvv/rust-firewall.git
cd rust-firewall
cargo build --release          # target\release\rust-firewall.exe and rust-firewall-cli.exe
cargo test --workspace         # unit tests
.\scripts\build-release.ps1    # dist\: executables, MSI and SHA256SUMS.txt
```

Release builds ask for administrator rights at launch (a manifest requirement). Debug builds start as a normal user, in read-only mode, so `cargo run` works from any terminal.

Two helper scripts use [Windows Sandbox](https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/) to stay clean of any personal data:
`scripts\demo\record-demo.ps1` regenerates the GIF above, and `scripts\test-msi.ps1` installs the MSI in a disposable machine and checks that the uninstall leaves no filter behind.

## Limitations

- Windows 10 / 11 on x64 only. IPv4 and IPv6 are both filtered.
- Applications are identified by **path**, not by signature or hash: a program replaced at the same path inherits its rule.
- It filters **connections**, not packet contents: there is no deep packet inspection.
- The binaries are not signed yet.
- Rules for processes that already hold an open connection apply to *new* connections.

## Contributing

Issues and pull requests are welcome. Please run `cargo clippy --workspace --all-targets` and `cargo test --workspace` before opening a pull request; the same checks run in CI. User-facing strings are written once per language with `tr("English", "Français")`, so a new text always comes with both translations.

## License

[MIT](LICENSE) © laurentvv
