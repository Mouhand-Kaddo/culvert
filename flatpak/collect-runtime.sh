#!/bin/sh
set -eu
target=$1
helper=$2
openvpn=$(command -v openvpn || echo /app/sbin/openvpn)
mkdir -p "$target"
install -m 755 "$openvpn" "$target/openvpn"
install -m 755 "$helper" "$target/helper"
strip "$target/openvpn" "$target/helper"
ldd "$openvpn" "$helper" | awk '$2 == "=>" { print $3 }' | sort -u | while read -r library; do
    install -m 755 "$library" "$target/"
done
loader=$(ldd "$openvpn" | awk '$1 ~ /^\// { print $1 }')
install -m 755 "$loader" "$target/loader"
libraries=$(dirname "$(ldd "$openvpn" | awk '$1 ~ /^libcrypto/ { print $3 }')")
install -m 755 "$libraries/ossl-modules/legacy.so" "$target/"
"$target/loader" --inhibit-cache --library-path "$target" "$target/openvpn" --version | head -1
