#!/bin/sh
set -eu
umask 022
bundled=$(dirname "$(readlink -f "$0")")
installed=/var/lib/culvert
fresh=$(mktemp -d /var/lib/culvert.XXXXXX)
trap 'rm -rf "$fresh"' EXIT
cp -r "$bundled/." "$fresh"
chown -R 0:0 "$fresh"
chmod -R u=rwX,go=rX "$fresh"
rm -rf $installed
mv "$fresh" $installed

name=io.github.mouhand_kaddo.Culvert.flatpak
actions=/usr/share/polkit-1/actions
if [ -w $actions ]; then
    install -m 644 $installed/connect.policy $actions/$name.policy
else
    install -Dm 644 $installed/connect.rules /etc/polkit-1/rules.d/49-$name.rules
fi
