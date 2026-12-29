# VoIPconf

Multi-vendor LAN scanner and 3CX auto-provisioning utility written in Rust with a native GPU-rendered [Rune](https://github.com/anomalyco/rune) GUI and CLI.

## Supported 3CX Phone Vendors

| Vendor | MAC OUIs | Default Login | Provisioning Support |
| --- | --- | --- | --- |
| **Fanvil** | `0C:38:3E`, `00:A8:59` | `admin` / `admin` | WebConfig CGI, Push XML (`/xmlService`), Legacy MD5-nonce form, Action URI reboot |
| **Grandstream** | `00:0B:82`, `C0:74:AD`, `EC:74:D7` | `admin` / `admin` | `/cgi-bin/dologin` + `api.values.post` (`P237`/`P212`/`P194`), fallback `api-setting`, reboot |
| **Snom** | `00:04:13` | `admin` / `admin` | `/dummy.htm?settings=save&setting_server=...`, reboot `/advanced_update.htm` |
| **Poly / Polycom** | `00:04:F2`, `64:16:7F`, `48:25:67` | `Polycom` / `456` | REST `POST /api/v1/mgmt/config/set` + `safeReboot` |
| **Yealink** | `00:15:65`, `80:5E:C0`, `80:5E:0C`, `24:9A:D8`, `C4:FC:22` | `admin` / `admin` | Discovery, login check, Action URI reboot, `.cfg` snippet (`v84+` blocks stateless HTTP writes) |

## Usage

### Desktop GUI
Launch `voipconf.exe` (or run `cargo run --release`). On Windows the GUI runs without spawning a console window (`windows_subsystem = "windows"`), and `ipconfig`/`arp` run with `CREATE_NO_WINDOW`.

### CLI
```sh
voipconf scan --cidr 192.168.1.0/24
voipconf probe 192.168.1.101 --vendor fanvil --user admin --pass admin
voipconf provision 192.168.1.102 --vendor grandstream --server 192.168.1.50 --proto http --reboot
voipconf curl 192.168.1.105 --vendor yealink --server 192.168.1.50
```

CLI subcommands support `--json`, `--https`, `--port`, `--file`, `--pnp`, `--reboot`, `--fanvil-only`, and `--all`.

## Building

Requires Rust (2024 edition). On Windows MSVC, `build.rs` embeds `assets/icon.ico` and PE version metadata (`ProductName = VoIPconf`, `ProductVersion`) using `rc.exe`.

```sh
cargo test
cargo build --release
```

## Documentation

- [Code signing](docs/code-signing.md) — How Windows releases are signed with SignPath Foundation, and the code signing policy.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org). Team roles and the privacy policy are in [docs/code-signing.md](docs/code-signing.md#code-signing-policy).

## License

[MIT](LICENSE) — Built by [ahmedfayaz.com](https://ahmedfayaz.com).
