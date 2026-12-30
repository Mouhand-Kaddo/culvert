#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source_folder="$here/../tests/integration"
mkdir -p "$here/out"
docker rm -f culvert-demo >/dev/null 2>&1 || true
docker build -q -t culvert-test-server -f "$source_folder/server.Dockerfile" "$source_folder" >/dev/null
staging=$(docker create --name culvert-demo --cap-add NET_ADMIN --device /dev/net/tun -e HOME_DNS=no -e WEB=yes --tmpfs /out culvert-test-server)
docker start "$staging" >/dev/null
until docker exec culvert-demo test -e /out/ready; do sleep 0.5; done
docker exec culvert-demo cat /out/login.ovpn > "$here/out/Demo office.ovpn"
docker exec culvert-demo cat /out/wireguard-demo.conf > "$here/out/Demo WireGuard.conf"
mkdir -p "$here/out/newer"
{ cat "$here/out/Demo office.ovpn"; echo "connect-timeout 20"; } > "$here/out/newer/Demo office.ovpn"
echo "Files: $here/out/Demo office.ovpn and $here/out/newer/Demo office.ovpn"
echo "WireGuard file: $here/out/Demo WireGuard.conf"
echo "Username demo, password demo. Then open http://intranet.corp.test"
echo "Stop with: docker rm -f culvert-demo"
