#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$here/..
id=io.github.mouhand_kaddo.Culvert
flathub=https://dl.flathub.org/repo/flathub.flatpakrepo
work=${CULVERT_FLATPAK_WORK:-$here/build}
mkdir -p "$here/build" "$work" "$root/dist"
python3 "$here/cargo-sources.py" "$root/Cargo.lock" > "$here/build/cargo-sources.json"
tar -czf "$here/build/culvert.tar.gz" -C "$root" Cargo.toml Cargo.lock crates data flatpak/culvert-helper flatpak/{collect-runtime,start,set-up}.sh flatpak/connect.{policy,rules}
flatpak remote-add --user --if-not-exists flathub $flathub
flatpak-builder --user --force-clean --disable-rofiles-fuse --install-deps-from=flathub \
    --state-dir="$work/state" --repo="$work/repo" "$work/app" "$here/$id.yml"
flatpak build-bundle --runtime-repo=$flathub "$work/repo" "$root/dist/Culvert.flatpak" $id
