#!/bin/bash
# Inside a container/prefix with wine and WireGuard's wg.exe:  tests/windows-wine.sh <meshlan-config.exe> <wg.exe>
set -u
EXE=$1; export WINEDEBUG=-all; D=$(mktemp -d); W="Z:${D//\//\\}"
mkdir -p "$(winepath -u 'C:\Program Files\WireGuard')"; cp "$2" "$(winepath -u 'C:\Program Files\WireGuard')/wg.exe"
m() { wine "$EXE" "$@" 2>&1 | tr -d '\r'; return "${PIPESTATUS[0]}"; }
bad=0; ck() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; bad=1; fi; }
m --help > "$D/help"; ck $? "--help"; grep -q 'LIMITED Windows build' "$D/help"; ck $? "help says it is limited"
A=$(m --dir "$W" init a); [[ $A =~ ^[A-Za-z0-9+/]{43}=$ ]]; ck $? "init prints a public key"
[ "$A" = "$(m --dir "$W" init a)" ]; ck $? "init keeps an existing key"
echo "{\"port\": 47900, \"members\": {\"a\": {\"ip\": \"10.213.99.1\", \"pubkey\": \"$A\", \"hints\": [\"192.0.2.1\"]}, \"win\": {\"ip\": \"10.213.99.2\", \"agent\": false}}}" > "$D/network.json"
m --dir "$W" export win > "$D/out"; ck $? "export"; cat "$D/out"
grep -q "PublicKey = $A" "$D/win.conf" && grep -q 'Endpoint = 192.0.2.1:47900' "$D/win.conf"; ck $? "exported config is complete"
for c in up status refresh; do m --dir "$W" $c > "$D/$c"; r=$?; [ $r = 1 ] && grep -q 'not available' "$D/$c"; ck $? "$c is refused with an explanation"; done
m init a > /dev/null; ls "$(winepath -u 'C:\users')"/*/AppData/Local/meshlan/private.key > /dev/null; ck $? "default folder is the user's AppData"
rm -rf "$D"; exit $bad
