# Culvert

A simple Linux app for OpenVPN and WireGuard. Add the `.ovpn` or `.conf` file you were given, then turn it on with a switch.

- **Saved files with versions.** Add a newer file and the old one stays, so you can switch back.
- **One switch per VPN.** Turning one on turns the other off.
- **DNS that sorts itself out.** Like Windows, names inside the VPN and normal websites can work at the same time.
- **Everything through the VPN.** All traffic goes through the company and only its DNS is used. Turn this off for a VPN to keep normal websites on your own internet.
- **Lives in the tray.** Close the window and it stays by the clock. Click the icon to open it, or right-click to turn a VPN on or off.
- **Drag and drop.** Drop a VPN file on the window to add it. Drop it on a VPN's page to add a newer version.
- **Plain messages.** Problems are explained in sentences, with the full log one click away.

## Install on any Linux system

Download [Culvert.flatpak](https://github.com/Mouhand-Kaddo/culvert/releases/latest/download/Culvert.flatpak), then open it with your software app or run:

```bash
flatpak install --user Culvert.flatpak
```

It brings its own OpenVPN. You need [Flatpak](https://flatpak.org/setup/), which many systems already have, and a 64-bit Intel or AMD computer.

The first time you turn a VPN on, your system asks for an administrator password. That puts the part that changes the network in `/var/lib/culvert`. Removing the app leaves that part behind; delete it with:

```bash
sudo rm -rf /var/lib/culvert /usr/share/polkit-1/actions/io.github.mouhand_kaddo.Culvert.flatpak.policy /etc/polkit-1/rules.d/49-io.github.mouhand_kaddo.Culvert.flatpak.rules
```

On GNOME without tray icons, such as Fedora, the icon needs the AppIndicator extension. Without a tray, closing the window closes the app unless a VPN is on.

## Install from source

Culvert runs on systems with OpenVPN 2.6+, polkit and libadwaita 1.6+. Building it needs Rust 1.90+ and these packages:

| System | Packages |
| --- | --- |
| Arch | `rust openvpn libadwaita libsecret polkit` |
| Fedora | `cargo openvpn libadwaita-devel libsecret-devel polkit` |
| Debian | `cargo openvpn libadwaita-1-dev libsecret-1-dev pkexec` |

```bash
make build
sudo make install
```

Remove it with `sudo make uninstall`. Your saved VPNs stay in `~/.local/share/culvert`.

## How DNS works

With **Send everything through this VPN** off, Culvert asks the VPN's DNS server a test question and picks a setup:

| The VPN | What Culvert does |
| --- | --- |
| Carries all traffic, and its DNS knows public websites | Uses the VPN's DNS for everything |
| Carries some traffic, or its DNS only knows internal names | Asks the VPN's DNS and the normal DNS, and uses whichever answers |
| Names the domains its DNS is for | Sends only those domains to the VPN's DNS |
| Has a DNS server that does not answer | Keeps the normal DNS, and switches when it answers |
| Sends no DNS settings | Keeps the normal DNS |

It checks again every 20 seconds and repairs the setup if another program overwrites it.
With **Send everything through this VPN** on, which is the default, websites and IPv6 go through the VPN and only its DNS is asked, even when it does not answer. Traffic stays inside while the VPN reconnects. Printers and other devices on the home network keep working.

A file containing `block-outside-dns` always uses only the VPN's DNS.

Asking two DNS servers at once needs systemd-resolved. Without it, Culvert edits `/etc/resolv.conf` and restores it afterwards.
In that case, a VPN whose DNS only knows internal names cannot be combined with normal websites, and the app says so.

## Safety

- The window runs as the normal user. Only `culvert-helper` runs as root.
- The helper accepts a fixed list of OpenVPN and WireGuard settings. Scripts, plugins and file paths in a VPN file never reach it.
- The person at the computer can turn VPNs on without an administrator password, as with NetworkManager. Change `allow_active` in the polkit policy to `auth_admin` to ask every time.
- VPN files are readable only by their owner. Passwords go in the desktop keyring.
- If the app closes or crashes, the VPN stops and the normal DNS returns.

## Develop

| Folder | What it is |
| --- | --- |
| `crates/core` | Rules for cleaning up VPN files and choosing a DNS setup |
| `crates/helper` | `culvert-helper`, the small program that runs as root. It speaks [this protocol](docs/helper-protocol.md) |
| `crates/app` | The GTK app |
| `flatpak` | The Flatpak recipe and its one-time set-up |

```bash
make check        # lints and unit tests
make integration  # real OpenVPN and WireGuard servers and six Linux setups in Docker
tests/distros/run.sh  # the Flatpak on five real Linux systems in virtual machines
make tour         # clicks through the app on a virtual display and saves pictures
make keyring      # saving sign-ins, with a throwaway keyring
flatpak/build.sh  # builds dist/Culvert.flatpak, needs flatpak-builder
demo/start.sh     # a local VPN to try the app with
```

Never run the client containers with `--privileged` and systemd as init: that can take over the host's screen.
