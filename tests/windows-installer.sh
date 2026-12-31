#!/bin/bash
# In a disposable container with wine (32 and 64 bit), dist/release at /r and WireGuard's wg.exe at /opt/WireGuard, and as /stub.exe a wireguard.exe that appends its arguments to C:\wg-calls.txt
W='C:\Program Files\meshlan'; U=$(winepath -u "$W"); M="$(winepath -u 'C:\ProgramData')/Microsoft/Windows/Start Menu/Programs/meshlan.lnk"
t() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fi; }
wine /r/meshlan-setup-windows-x86_64.exe /S 2>/dev/null; wineserver -w
t "silent install" '[ -f "$U/meshlan.exe" ] && [ -f "$U/uninstall.exe" ]'; t "start menu entry" '[ -f "$M" ]'
wine reg query 'HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\meshlan' /reg:64 2>/dev/null | tr -d '\r' | grep -E 'Display|Uninst'
m() { wine "$W\\meshlan.exe" "$@" 2>&1 | tr -d '\r'; return ${PIPESTATUS[0]}; }
t "--help says limited" 'm --help | grep -q LIMITED'; t "up refused" 'm up | grep -q "not available"'; t "invite refused" 'm invite | grep -q "not available"'
printf "\r\n" > /tmp/in; (cat /tmp/in; sleep 5) | wine "$W\\meshlan.exe" 2>&1 | cat > /tmp/g; echo "guide without WireGuard:"; tr -d "\r" < /tmp/g | head -12
mkdir -p "$(winepath -u 'C:\Program Files\WireGuard')"; cp /opt/WireGuard/wg.exe "$(winepath -u 'C:\Program Files\WireGuard')"; t "init with the official wg.exe" 'm init a | grep -qE "^[A-Za-z0-9+/]{43}=$"'
G="$(winepath -u 'C:\Program Files\WireGuard')"; cp /stub.exe "$G/wireguard.exe"      # records its arguments: the real one needs a Windows driver
printf '[Interface]\r\nPrivateKey = x\r\nAddress = 10.9.9.9/32\r\nMTU = 1280\r\n\r\n[Peer]\r\nPublicKey = y\r\nAllowedIPs = 10.9.9.0/24\r\nEndpoint = 192.0.2.1:1\r\nPersistentKeepalive = 25\r\n' > "$(winepath -u 'C:\')/w.conf"
sed 's/^MTU.*/PostUp = calc.exe\r/' "$(winepath -u 'C:\')/w.conf" > "$(winepath -u 'C:\')/evil.conf"
C="$(winepath -u 'C:\')/wg-calls.txt"; P="$(winepath -u 'C:\ProgramData')/meshlan"
m connect 'C:\evil.conf' > /tmp/e; t "config with commands refused" '[ ! -e "$C" ] && [ ! -e "$P/meshlan.conf" ]'
m connect 'C:\w.conf'; t "connect registers the tunnel service" 'grep -qF "[/installtunnelservice][C:\\ProgramData\\meshlan\\meshlan.conf]" "$C" && [ -f "$P/meshlan.conf" ]'
wine "$W\\uninstall.exe" /S 2>/dev/null; sleep 3; wineserver -w; t "silent uninstall" '[ ! -e "$U" ] && [ ! -e "$M" ]'; t "uninstall removes the tunnel service and the key" 'grep -qF "[/uninstalltunnelservice][meshlan]" "$C" && [ ! -e "$P" ]'
