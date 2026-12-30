ARG BASE
FROM ${BASE}
RUN if command -v pacman; then pacman -Syu --noconfirm openvpn python iproute2 procps-ng dbus; \
    elif command -v zypper; then zypper --non-interactive install --no-recommends openvpn python3 iproute2 procps dbus-1 gawk; \
    elif command -v dnf; then dnf install -y --setopt=install_weak_deps=False systemd-resolved dbus-daemon openvpn python3 iproute procps-ng; \
    else apt-get update && apt-get install -y --no-install-recommends systemd-resolved dbus openvpn python3 iproute2 procps; fi
CMD ["sleep", "infinity"]
