#!/bin/bash
set -euo pipefail
printf test | gnome-keyring-daemon --unlock --foreground --components=secrets >/dev/null &
keyring=$!
trap 'kill $keyring' EXIT
until busctl --user list 2>/dev/null | grep -q org.freedesktop.secrets; do sleep 0.1; done
"$@"
