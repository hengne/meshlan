#!/bin/bash
# tests/smoke.sh <meshlan command...>
# Starts and stops the real agent once on this machine. Needs sudo, wg, and wireguard-go on macOS.
# It checks the interface, status, refresh and clean-up. It does NOT connect to another machine.
set -eu
D=$(mktemp -d); M=("$@"); ROOT=(sudo env "PATH=$PATH")
fail() { echo "FAIL $*"; [ -f "$D/log" ] && cat "$D/log"; exit 1; }
iface() { if [ "$(uname)" = Darwin ]; then ifconfig | grep -q 'inet 10\.213\.99\.1 '; else ip -br addr | grep -q ' 10\.213\.99\.1/'; fi; }
trap '[ -f "$D/pid" ] && "${ROOT[@]}" kill "$(cat "$D/pid")" 2>/dev/null || true; "${ROOT[@]}" rm -rf "$D"' EXIT

"${M[@]}" --help | grep -q refresh || fail "--help"
A=$("${M[@]}" --dir "$D" init a); B=$(wg genkey | wg pubkey)
[ "$A" = "$("${M[@]}" --dir "$D" init a)" ] || fail "init changed an existing key"
cat > "$D/network.json" <<X
{"subnet": "10.213.99.0/24", "port": 47900, "interface": "meshsmoke0", "members": {
  "a": {"ip": "10.213.99.1", "pubkey": "$A"},
  "b": {"ip": "10.213.99.2", "pubkey": "$B", "hints": ["192.0.2.1"]},
  "phone": {"ip": "10.213.99.3", "agent": false}}}
X
"${M[@]}" --dir "$D" export phone | grep -q 'public key of phone' || fail "export"
grep -q "PublicKey = $A" "$D/phone.conf" || fail "exported config"
echo "PASS --help, init, export"

iface && fail "10.213.99.1 is already in use"
"${ROOT[@]}" "${M[@]}" --dir "$D" up > "$D/log" 2>&1 &
for _ in $(seq 60); do [ -f "$D/status.json" ] && break; sleep .5; done
[ -f "$D/status.json" ] || fail "agent did not start"
iface || fail "no interface with the virtual IP"
"${M[@]}" --dir "$D" status | tee "$D/out"; grep -Eq '^  b .*offline' "$D/out" || fail "status"
"${ROOT[@]}" "${M[@]}" --dir "$D" refresh; sleep 2
kill -0 $! 2>/dev/null || fail "agent died after refresh"
echo "PASS up, status, refresh"

"${ROOT[@]}" kill "$(cat "$D/pid")"; wait $! || true
for _ in $(seq 20); do iface || break; sleep .5; done
iface && fail "interface still there after stop"
grep -Eq 'Traceback|bad packet' "$D/log" && fail "errors in the log"
echo "PASS stop removes the interface"
