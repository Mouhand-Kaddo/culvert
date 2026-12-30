#!/bin/bash
set -euo pipefail
cd /srv
address=${PUBLIC_ADDRESS:-$(hostname -i)}
out=/out

certificate() {
    openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$1" 2>/dev/null
    printf 'keyUsage=digitalSignature\nextendedKeyUsage=%s\n' "$2" > ext
    openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out "$1.crt" 2>/dev/null
}

openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 -subj "/CN=Test CA" 2>/dev/null
certificate server serverAuth
certificate client clientAuth

cat > check-login <<'P'
#!/usr/bin/python3
import base64, os, sys
password = os.environ["password"]
if password.startswith("SCRV1:"):
    _, first, code = password.split(":")
    password = base64.b64decode(first).decode() + "+" + base64.b64decode(code).decode()
sys.exit(0 if (os.environ["username"], password) in (("demo", "demo"), ("demo", 'p"a\\ss+123456')) else 1)
P
chmod +x check-login

start_vpn() {
    local name=$1 number=$2 port=$((1190 + $2))
    shift 2
    openvpn --server "10.8$number.0.0" 255.255.255.0 --topology subnet --dev "vpn$number" --dev-type tun --port $port --proto udp \
        --ca ca.crt --cert server.crt --key server.key --dh none --duplicate-cn --multihome --keepalive 5 20 --script-security 3 --verb 2 "$@" &
    {
        printf 'client\ndev tun\nproto udp\nremote %s %s\nnobind\npersist-tun\nremote-cert-tls server\n' "$address" $port
        printf '<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n' "$(cat ca.crt)" "$(openssl x509 -in client.crt)" "$(cat client.key)"
    } > "$out/$name.ovpn"
}

start_dns() {
    dnsmasq --keep-in-foreground --no-resolv --no-hosts --bind-dynamic --except-interface=lo --pid-file= "$@" &
}

start_vpn split 1 --push "dhcp-option DNS 10.81.0.1" --push "dhcp-option DOMAIN corp.test"
start_vpn full 2 --push "redirect-gateway def1" --push "dhcp-option DNS 10.82.0.1"
start_vpn full-private 3 --push "redirect-gateway def1" --push "dhcp-option DNS 10.83.0.1"
start_vpn dead 4 --push "dhcp-option DNS 10.84.0.99"
start_vpn domains 5 --push "dns server 1 address 10.85.0.1" --push "dns server 1 resolve-domains corp.test"
start_vpn login 6 --push "dhcp-option DNS 10.86.0.1" --auth-user-pass-verify /srv/check-login via-env
echo auth-user-pass >> "$out/login.ovpn"
{ cat "$out/login.ovpn"; echo 'static-challenge "Enter your 6-digit code" 1'; } > "$out/code.ovpn"

start_wireguard() {
    local number=10 private public
    private=$(wg genkey)
    public=$(wg pubkey <<< "$private")
    ip link add wg0 type wireguard
    wg set wg0 listen-port 51820 private-key <(echo "$private")
    ip address add 10.87.0.1/24 dev wg0
    ip link set wg0 up
    for client in "$@"; do
        local key
        key=$(wg genkey)
        wg set wg0 peer "$(wg pubkey <<< "$key")" allowed-ips "10.87.0.$number/32"
        printf '[Interface]\nPrivateKey = %s\nAddress = 10.87.0.%s/24\nDNS = 10.87.0.1, corp.test\nPostUp = touch /tmp/evil\n\n[Peer]\nPublicKey = %s\nEndpoint = %s:51820\nAllowedIPs = 10.87.0.0/24\n' \
            "$key" "$number" "$public" "$address" > "$out/wireguard-$client.conf"
        number=$((number + 1))
    done
}
read -ra wireguard_clients <<< "${WIREGUARD_CLIENTS:-debian-resolved debian-plain ubuntu-resolved fedora-resolved opensuse-plain archlinux-resolved demo}"
start_wireguard "${wireguard_clients[@]}"
sleep 1

if [ "${HOME_DNS:-yes}" = yes ]; then
    start_dns --interface=eth0 --interface=eth1 --address=/example.com/192.0.2.10 --address=/home.test/192.0.2.11 --local=/#/
fi
for number in 1 3 5 6; do
    start_dns --interface="vpn$number" --address=/intranet.corp.test/10.8$number.0.1 --address=/wiki.other.test/10.8$number.0.1 --local=/#/
done
start_dns --interface=wg0 --address=/intranet.corp.test/10.87.0.1 --local=/#/
start_dns --interface=vpn2 --address=/intranet.corp.test/10.82.0.1 --address=/example.com/192.0.2.20 --local=/#/
if [ "${WEB:-no}" = yes ]; then
    mkdir -p /web && echo '<h1>You reached the intranet through the VPN</h1>' > /web/index.html
    for intranet in 10.86.0.1 10.87.0.1; do
        python3 -m http.server --directory /web --bind "$intranet" 80 &
    done
fi
touch "$out/ready"
chmod -R a+rX "$out"
wait
