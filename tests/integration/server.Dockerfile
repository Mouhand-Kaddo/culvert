FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends openvpn dnsmasq-base openssl wireguard-tools iproute2 iptables python3 && rm -rf /var/lib/apt/lists/*
COPY server.sh /server.sh
CMD ["/server.sh"]
