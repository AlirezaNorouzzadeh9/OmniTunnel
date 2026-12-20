#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source <(sed -n '/^peer_scp() {/,/^}/p' omnitunnel.sh)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/bin"
info() { :; }
warn() { :; }
peer_ssh() {
    [[ $mode != offline ]] || return 255
    bash -c "${2//\/opt\/omnitunnel/$tmp}" | sed "s|^$tmp/|/opt/omnitunnel/|"
}
peer_scp_raw() {
    count=$((count+1))
    local dest="$tmp${3#/opt/omnitunnel}"
    case "$mode" in
        interrupted) echo partial > "$dest"; return 1 ;;
        corrupt) echo corrupt > "$dest" ;;
        *) cp "$2" "$dest" ;;
    esac
}
for file in omnitunnel.sh bin/omnitun-amd64 bin/hysteria-arm64; do
    dest="/opt/omnitunnel/$file"
    mode=normal count=0
    peer_scp mock README.md "$dest"
    peer_scp mock README.md "$dest"
    [[ $count == 1 ]]
    for mode in offline interrupted corrupt; do
        if peer_scp mock LICENSE "$dest"; then exit 1; fi
        cmp README.md "$tmp/$file"
        if compgen -G "$tmp/$file.part.*" >/dev/null; then exit 1; fi
    done
    mode=normal
    peer_scp mock LICENSE "$dest"
    cmp LICENSE "$tmp/$file"
    [[ $count == 4 ]]
    echo "PASS $file"
done
