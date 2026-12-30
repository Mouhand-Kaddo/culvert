#!/bin/bash
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -m 700 "$work/run"
cat > "$work/bus.conf" <<'CONF'
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <auth>EXTERNAL</auth>
  <policy context="default"><allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy>
</busconfig>
CONF
tour=()
for name in ${!CULVERT_TOUR_@}; do tour+=("$name=${!name}"); done
env -i PATH=/usr/bin HOME="$work" LANG=C.UTF-8 XDG_RUNTIME_DIR="$work/run" XDG_DATA_HOME="$work/data" \
    ADW_DISABLE_PORTAL=1 GDK_DEBUG=no-portals GTK_A11Y=none GDK_BACKEND=x11 GSK_RENDERER=cairo LIBGL_ALWAYS_SOFTWARE=1 "${tour[@]}" \
    xvfb-run -a -s "-screen 0 1400x1400x24" dbus-run-session --config-file="$work/bus.conf" -- "$@"
