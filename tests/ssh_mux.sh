#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
PEER_DIR=$tmp
SSH_MUX_DIR=$tmp/socket
source <(sed -n '/^_peer_transport_opts() {/,/^}/p; /^peer_ssh_close() {/,/^}/p; /^_port_opts() {/,/^}/p; /^peer_ssh() {/,/^}/p; /^peer_scp_raw() {/,/^}/p' omnitunnel.sh)
_peer_creds() { PEER_PASS=; PEER_USER=root; PEER_PORT=2222; }
_proxy_opts() { PROXY_OPTS=(); }
warn() { :; }
ssh() { echo "$*"; }
scp() { echo "$*"; }
unset OMNITUN_SSH_MUX
touch "$tmp/a.no-mux"
[[ $(peer_ssh a true) == *"ControlMaster=no -o ControlPath=none -o ControlPersist=no -p 2222"* ]]
[[ $(peer_scp_raw a src dst) == *"ControlPath=none -o ControlPersist=no -P 2222"* ]]
[[ $(peer_ssh b true) == *"ControlMaster=auto"* ]]
[[ $(OMNITUN_SSH_MUX=1 peer_ssh a true) == *"ControlMaster=auto"* ]]
[[ $(OMNITUN_SSH_MUX=0 peer_ssh b true) == *"ControlPath=none"* ]]
if OMNITUN_SSH_MUX=invalid peer_ssh b true; then exit 1; fi
ssh() { touch "$tmp/closed"; }
peer_ssh_close a
[[ ! -e $tmp/closed ]]
peer_ssh_close b
[[ -e $tmp/closed ]]
echo "PASS SSH and SCP sharing modes"
