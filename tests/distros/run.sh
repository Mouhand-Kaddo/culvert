#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=${CULVERT_MACHINES:-$HOME/.cache/culvert-machines}
machine=$here/machine.sh
server=culvert-distros-server
declare -A images=(
    [fedora]=https://download.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2
    [ubuntu2604]=https://cloud-images.ubuntu.com/releases/26.04/release/ubuntu-26.04-server-cloudimg-amd64.img
    [ubuntu2204]=https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img
    [debian12]=https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2
    [opensuse]=https://download.opensuse.org/tumbleweed/appliances/openSUSE-Tumbleweed-Minimal-VM.x86_64-Cloud.qcow2
)
names=("$@")
[ $# -gt 0 ] || names=("${!images[@]}")
mkdir -p "$work/files"

cleanup() {
    docker rm -f $server >/dev/null 2>&1 || true
    for name in "${names[@]}"; do "$machine" stop "test-$name"; done
}
trap cleanup EXIT

cargo build --quiet --release --locked --manifest-path "$root/Cargo.toml" -p culvert-core --example prepare
docker rm -f $server >/dev/null 2>&1 || true
docker build -q -t culvert-test-server -f "$root/tests/integration/server.Dockerfile" "$root/tests/integration" >/dev/null
docker run -d --name $server --cap-add NET_ADMIN --device /dev/net/tun --tmpfs /out \
    -e HOME_DNS=no -e WEB=yes -e WIREGUARD_CLIENTS="${names[*]}" culvert-test-server >/dev/null
until docker exec $server test -e /out/ready; do sleep 0.5; done

clean_file() {
    docker exec $server cat "/out/$1" > "$work/files/raw-$2"
    "$root/target/release/examples/prepare" "$work/files/raw-$2" > "$work/files/$2"
}

wait_for_desktop_user() {
    local question='loginctl show-session "$(loginctl show-user sam --property=Display --value)" --property=Remote --value'
    for _ in $(seq 60); do
        [ "$("$machine" run "$1" "$question")" = no ] && return
        sleep 1
    done
    echo "nobody signed in at the computer" >&2
    return 1
}

check() {
    local name=$1 port=$2 image=$work/$1.qcow2
    [ -e "$image" ] || { curl -sfL --retry 3 -o "$image.part" "${images[$name]}" && mv "$image.part" "$image"; }
    "$machine" start "$image" "test-$name" "$port" 1536
    wait_for_desktop_user "$port"
    "$machine" run "$port" mkdir -p vpns
    clean_file login.ovpn "$name.ovpn" && "$machine" copy "$port" "$work/files/$name.ovpn" "vpns/Demo office.ovpn"
    clean_file "wireguard-$name.conf" "$name.conf" && "$machine" copy "$port" "$work/files/$name.conf" "vpns/Demo WireGuard.conf"
    for file in "$root/dist/Culvert.flatpak" "$here/prepare.sh" "$here/check.py"; do
        "$machine" copy "$port" "$file" "$(basename "$file")"
    done
    "$machine" run "$port" ./prepare.sh
    "$machine" run "$port" python3 -u check.py
}

port=2410
jobs=()
for name in "${names[@]}"; do
    port=$((port + 1))
    check "$name" $port > "$work/$name.log" 2>&1 &
    jobs+=($!)
done
status=0
for index in "${!jobs[@]}"; do
    name=${names[$index]}
    wait "${jobs[$index]}" && result=passed || { result=FAILED; status=1; }
    echo "######## $name: $result, $(grep -c '^ok' "$work/$name.log" || true) checks ok"
    [ $result = passed ] || tail -40 "$work/$name.log"
done
exit $status
