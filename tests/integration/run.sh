#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
profiles=$work/profiles
network=culvert-test
home_network=culvert-home
clients=()
systems=(
    "debian resolved debian:trixie"
    "debian plain debian:trixie"
    "ubuntu resolved ubuntu:24.04"
    "fedora resolved fedora:latest"
    "opensuse plain opensuse/tumbleweed"
    "archlinux resolved archlinux:latest"
)
mkdir "$profiles"

remove_leftovers() {
    docker ps -aq --filter name=^culvert-test- | xargs -r docker rm -f >/dev/null 2>&1 || true
    docker network rm $network $home_network >/dev/null 2>&1 || true
}

cleanup() {
    remove_leftovers
    docker run --rm -v "$work:/out" culvert-test-server find /out -mindepth 1 -delete >/dev/null 2>&1 || true
    rmdir "$work" || true
}
trap cleanup EXIT
remove_leftovers

cargo build --quiet --release --manifest-path "$root/Cargo.toml" -p culvert-helper
cargo build --quiet --release --manifest-path "$root/Cargo.toml" -p culvert-core --example prepare
docker build -q -t culvert-test-server -f "$here/server.Dockerfile" "$here" >/dev/null
builds=()
while read -r system base; do
    docker build -q -t "culvert-test-client-$system" --build-arg "BASE=$base" -f "$here/client.Dockerfile" "$here" >/dev/null &
    builds+=($!)
done < <(printf '%s\n' "${systems[@]}" | awk '{ print $1, $3 }' | sort -u)
for build in "${builds[@]}"; do wait "$build"; done
docker network create $network >/dev/null
docker network create $home_network >/dev/null
docker run -d --name culvert-test-server --network $network --cap-add NET_ADMIN --device /dev/net/tun -v "$profiles:/out" culvert-test-server >/dev/null
for _ in $(seq 60); do [ -e "$profiles/ready" ] && break; sleep 0.5; done
docker network connect $home_network culvert-test-server
router=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$home_network\").IPAddress}}" culvert-test-server)

check() {
    local system=$1 mode=$2 name=culvert-test-$1-$2
    docker run -d --init --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
        --name "$name" --network $home_network --cap-add NET_ADMIN --device /dev/net/tun \
        -v "$root:/app:ro" -v "$profiles:/profiles:ro" "culvert-test-client-$system" >/dev/null
    docker exec "$name" ip route replace default via "$router"
    if [ "$mode" = resolved ]; then
        docker exec "$name" sh -c "mkdir -p /run/dbus /run/systemd/resolve && chown systemd-resolve: /run/systemd/resolve && dbus-daemon --system --fork"
        docker exec -d "$name" /usr/lib/systemd/systemd-resolved
        docker exec "$name" timeout 15 sh -c "until resolvectl status >/dev/null 2>&1; do sleep 0.3; done
            resolvectl dns eth0 $router && resolvectl default-route eth0 yes && echo 'nameserver 127.0.0.53' > /etc/resolv.conf"
    else
        docker exec "$name" sh -c "echo 'nameserver $router' > /etc/resolv.conf"
    fi
    docker exec "$name" timeout 170 python3 -u /app/tests/integration/check.py "$mode" "$system-$mode"
}

jobs=()
for client in "${systems[@]}"; do
    read -r system mode _ <<< "$client"
    clients+=("$system-$mode")
    check "$system" "$mode" > "$work/$system-$mode.log" 2>&1 &
    jobs+=($!)
done
status=0
for index in "${!jobs[@]}"; do
    name=${clients[$index]}
    wait "${jobs[$index]}" && result=passed || { result=FAILED; status=1; }
    echo "######## $name: $result, $(grep -c '^ok' "$work/$name.log" || true) checks ok"
    [ $result = passed ] || cat "$work/$name.log"
done
exit $status
