#!/bin/bash
set -euo pipefail
work=${CULVERT_MACHINES:-$HOME/.cache/culvert-machines}
mkdir -p "$work/seed"
key=$work/key
options=(-i "$key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
[ -e "$key" ] || ssh-keygen -q -t ed25519 -N '' -f "$key"

start() {
    local image=$1 name=$2 port=$3 memory=${4:-2048}
    local seed=$work/seed/$name seed_port=$((port + 1000))
    mkdir -p "$seed"
    printf 'instance-id: %s\nlocal-hostname: %s\n' "$name-$port" "$name" > "$seed/meta-data"
    : > "$seed/vendor-data"
    cat > "$seed/user-data" <<DATA
#cloud-config
users:
  - name: sam
    shell: /bin/bash
    lock_passwd: false
    plain_text_passwd: sam
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ["$(cat "$key.pub")"]
growpart: {mode: auto, devices: ["/"]}
write_files:
  - path: /etc/systemd/system/getty@tty1.service.d/autologin.conf
    content: |
      [Service]
      ExecStart=
      ExecStart=-/sbin/agetty --autologin sam --noclear %I linux
runcmd:
  - systemctl daemon-reload
  - systemctl restart getty@tty1
DATA
    qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$work/$name.disk" 24G
    python3 -m http.server --bind 127.0.0.1 --directory "$seed" $seed_port >/dev/null 2>&1 &
    echo $! > "$work/$name.seed.pid"
    qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m "$memory" -display none -daemonize -pidfile "$work/$name.pid" \
        -serial "file:$work/$name.console" -drive "file=$work/$name.disk,if=virtio,cache=unsafe" \
        -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-rng-pci \
        -smbios "type=1,serial=ds=nocloud-net;s=http://10.0.2.2:$seed_port/"
    for _ in $(seq 60); do
        ssh "${options[@]}" -p "$port" sam@127.0.0.1 true 2>/dev/null && return
        sleep 1
    done
    echo "$name did not start; see $work/$name.console" >&2
    return 1
}

stop() {
    for file in "$work/$1.pid" "$work/$1.seed.pid"; do
        [ -e "$file" ] && kill "$(cat "$file")" 2>/dev/null || true
        rm -f "$file"
    done
    rm -rf "$work/$1.disk" "$work/$1.console" "$work/seed/$1"
}

action=$1
shift
case $action in
    start) start "$@" ;;
    stop) stop "$1" ;;
    run) port=$1; shift; ssh "${options[@]}" -p "$port" sam@127.0.0.1 "$@" ;;
    copy) scp -q "${options[@]}" -P "$1" "$2" "sam@127.0.0.1:$3" ;;
    fetch) scp -q "${options[@]}" -P "$1" "sam@127.0.0.1:$2" "$3" ;;
esac
