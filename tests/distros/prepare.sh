#!/bin/bash
set -euo pipefail
app=io.github.mouhand_kaddo.Culvert
if command -v apt-get; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -q
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends flatpak curl python3 dbus-user-session $(apt-cache show pkexec >/dev/null 2>&1 && echo pkexec || echo policykit-1)
elif command -v zypper; then
    sudo zypper --non-interactive install --no-recommends flatpak curl python3 polkit pkexec
elif command -v dnf; then
    sudo dnf install -y -q flatpak curl python3 polkit
elif command -v pacman; then
    sudo pacman -Syu --noconfirm --needed flatpak curl python polkit
fi
systemctl --user daemon-reload
systemctl --user start dbus.socket || true
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
flatpak install --user -y --noninteractive "$HOME/Culvert.flatpak"

rule=/etc/polkit-1/rules.d/00-test.rules
old_rule=/etc/polkit-1/localauthority/50-local.d/test.pkla
if sudo test -d /etc/polkit-1/localauthority/50-local.d; then
    printf '[test]\nIdentity=unix-user:sam\nAction=org.freedesktop.policykit.exec\nResultAny=yes\nResultInactive=yes\nResultActive=yes\n' | sudo tee $old_rule >/dev/null
fi
echo 'polkit.addRule(function (action) { if (action.id === "org.freedesktop.policykit.exec") return polkit.Result.YES; });' |
    sudo install -Dm 644 /dev/stdin $rule
sleep 2
place=$(flatpak info --show-location $app)/files/libexec/culvert
flatpak run --command=flatpak-spawn $app --host --directory=/ /bin/sh "$place/start.sh" </dev/null
sudo rm -f $rule $old_rule
sleep 2
sudo ls -l /var/lib/culvert /usr/share/polkit-1/actions/*culvert* /usr/share/polkit-1/actions/*Culvert* /etc/polkit-1/rules.d/ 2>/dev/null || true
cat /var/lib/culvert/version
