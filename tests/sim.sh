#!/bin/bash
# Rootless simulation: ./tests/sim.sh            all scenarios in parallel
#                      ./tests/sim.sh <scenario> one of: roam lan phone return relay
# MESHLAN=dist/bin/meshlan-linux-x86_64 ./tests/sim.sh tests a packaged binary instead of meshlan.py
# srv1, srv2: public addresses behind a perimeter firewall + own host firewall, plus a direct cable
# home:     UDP port reachable from outside;  laptop, phone: behind port-changing NATs
cd "$(dirname "$(readlink -f "$0")")/.." || exit 1
if [ -z "$1" ]; then
  for s in roam lan phone return relay; do "$0" $s > /dev/shm/meshlan-sim-$$.$s 2>&1 & done; wait
  cat /dev/shm/meshlan-sim-$$.*; ! grep -q FAIL /dev/shm/meshlan-sim-$$.*; r=$?; rm -f /dev/shm/meshlan-sim-$$.*; exit $r
fi
[ -n "$SIM" ] || SIM=1 exec unshare -Urnm --propagation private --pid --fork --kill-child "$0" "$1"
S=$1; say() { printf "[%-6s] %s\n" $S "$*"; }; mount -t tmpfs t /run; mount -t tmpfs t /mnt; mkdir -p /run/netns; PY=/usr/bin/python3; read -ra MESHLAN <<< "${MESHLAN:-$PY meshlan.py}"; WG=$PWD/bin/wg; [ -x "$WG" ] || WG=wg
ns() { local n=$1; shift; ip netns exec $n "$@"; }
link() { ip link add $2 netns $1 type veth peer name $4 netns $3; ip -n $1 addr add $5 dev $2; ip -n $3 addr add $6 dev $4; ip -n $1 link set $2 up; ip -n $3 link set $4 up; }
for n in net srv1 srv2 home nat1 nat2 laptop phone; do ip netns add $n; ip -n $n link set lo up; done
for n in net nat1 nat2; do ns $n sysctl -qw net.ipv4.ip_forward=1; done
link net c5 srv1 e0 20.1.5.1/24 20.1.5.5/24;  link net c6 srv2 e0 20.1.6.1/24 20.1.6.6/24
link net h0 home e0 20.2.0.1/24 20.2.0.10/24
link net n1 nat1 e0 20.3.0.1/24 20.3.0.10/24; link net n2 nat2 e0 20.4.0.1/24 20.4.0.10/24
link srv1 d0 srv2 d0 10.99.0.5/30 10.99.0.6/30
i=1; for d in laptop phone; do for k in 1 2; do link nat$k $d $d w$k 192.168.$k$i.1/24 192.168.$k$i.2/24; done; ip -n $d link set w2 down; i=$((i+1)); done
for x in "srv1 20.1.5.1" "srv2 20.1.6.1" "home 20.2.0.1" "nat1 20.3.0.1" "nat2 20.4.0.1" "laptop 192.168.11.1" "phone 192.168.12.1"; do set -- $x; ip -n $1 route add default via $2; done
# perimeter: nothing uninvited gets in from outside
ns net nft -f - <<X || { say "FAIL firewall setup"; exit 1; }
table ip f { set block { type ipv4_addr . ipv4_addr; }
 chain c { type filter hook forward priority 0; policy accept; ip saddr . ip daddr @block drop
  iifname { "c5", "c6" } accept; oifname { "c5", "c6" } ct state established,related accept; oifname { "c5", "c6" } drop;
 }
}
X
for h in srv1 srv2; do ns $h nft -f - <<X || { say "FAIL firewall setup"; exit 1; }
table ip f { chain c { type filter hook input priority 0; policy drop; iif lo accept; ct state established,related accept; ip protocol icmp accept;
 }
}
X
done
for k in 1 2; do ns nat$k nft -f - <<X || { say "FAIL firewall setup"; exit 1; }
table ip f { chain p { type nat hook postrouting priority 100;
  iifname "laptop" udp sport 47800 snat to 20.$((k+2)).0.10:5${k}100
  iifname "phone"  udp sport 47800 snat to 20.$((k+2)).0.10:5${k}200
  oifname "e0" masquerade random; }
 chain c { type filter hook forward priority 0; policy accept; iifname "e0" ct state established,related accept; iifname "e0" drop;
 }
}
X
done
# hints as in reality: only fixed machines are known in advance
$PY - "$WG" <<'X'
import json,subprocess,sys,os
hints={'srv1':['10.99.0.5','20.1.5.5'],'srv2':['10.99.0.6','20.1.6.6'],'home':['20.2.0.10'],'laptop':[],'phone':[]}
cfg={'subnet':'10.213.77.0/24','port':47800,'members':{}}
for i,(n,h) in enumerate(hints.items()):
    d=f'/mnt/{n}'; os.mkdir(d); wg=sys.argv[1]
    k=subprocess.run([wg,'genkey'],capture_output=True,text=True).stdout
    open(d+'/private.key','w').write(k); open(d+'/name','w').write(n)
    cfg['members'][n]={'ip':f'10.213.77.{i+1}','pubkey':subprocess.run([wg,'pubkey'],input=k,capture_output=True,text=True).stdout.strip(),
                       'hints':h,'agent':n!='phone','relay':n in('home','srv1')}
for n in hints: json.dump(cfg,open(f'/mnt/{n}/network.json','w'))
c=open('/mnt/phone.wg','w'); c.write(f"[Interface]\nPrivateKey={open('/mnt/phone/private.key').read()}\nListenPort=47800\n")
for n,m in cfg['members'].items():
    if n!='phone': c.write(f"[Peer]\nPublicKey={m['pubkey']}\nAllowedIPs={m['ip']}/32\nPersistentKeepalive=25\n"+(f"Endpoint={hints[n][-1]}:47800\n" if hints[n] else ''))
X
declare -A IP=([srv1]=10.213.77.1 [srv2]=10.213.77.2 [home]=10.213.77.3 [laptop]=10.213.77.4 [phone]=10.213.77.5)
up() { ns $1 "${MESHLAN[@]}" --dir /mnt/$1 up > /mnt/$1/log 2>&1 & }
T0=$SECONDS; 
ok() { ns $1 ping -qc1 -W1 ${IP[$2]} >/dev/null 2>&1; }
expect() { # seconds "a>b c>d" text : all pings must succeed at the same time within the limit
  local lim=$1 t0=$(date +%s.%N) bad; while :; do bad=; for p in $2; do ok ${p%>*} ${p#*>} || bad+=" $p"; done
    local dt=$(echo "$(date +%s.%N)-$t0" | bc); [ -z "$bad" ] && { say "PASS $3 (${dt%.*}.$(echo $dt|cut -d. -f2|cut -c1) s)"; return; }
    (( ${dt%.*}+0 >= lim )) && { say "FAIL $3: no ping$bad after ${lim}s"; for h in srv1 srv2 home laptop; do echo "--- $h"; tail -12 /mnt/$h/log; done; exit 1; }; sleep .3; done; }
route() { # seconds host peer regex text
  for _ in $(seq $(($1*2))); do ns $2 "${MESHLAN[@]}" --dir /mnt/$2 status 2>/dev/null | grep -E "^  $3 " | grep -qE "$4" && { say "PASS $5"; return; }; sleep .5; done
  say "FAIL $5"; ns $2 "${MESHLAN[@]}" --dir /mnt/$2 status; tail -12 /mnt/$2/log; exit 1; }
move() { ip -n $1 link set w$2 down; ip -n $1 link set w$3 up; ip -n $1 route add default via 192.168.$3$4.1; }
phone_up() { ip -n phone link add wg0 type wireguard; ns phone $WG setconf wg0 /mnt/phone.wg; ip -n phone addr add 10.213.77.5/24 dev wg0; ip -n phone link set wg0 up; }
FIX="srv1>srv2 srv2>srv1 srv1>home home>srv2"; LAP="laptop>srv1 laptop>srv2 laptop>home srv1>laptop srv2>laptop"; PH="phone>srv1 phone>srv2 phone>home srv2>phone"
for h in srv1 srv2 home laptop; do [ $S = lan ] && [ $h = laptop ] || up $h; done
case $S in
 lan) expect 30 "$FIX" "fixed hosts find each other"
   route 20 srv1 srv2 "direct 10\.99\.0\.6" "srv1-srv2 use the direct cable"
   ip -n srv1 link set d0 down; ip -n srv2 link set d0 down; expect 30 "srv1>srv2 srv2>srv1" "cable cut: fails over to the campus network"
   ip -n srv1 link set d0 up; ip -n srv2 link set d0 up; route 25 srv1 srv2 "direct 10\.99\.0\.6" "cable back: returns to it"; expect 5 "srv1>srv2 srv2>srv1" "still connected";;
 roam) expect 40 "$FIX $LAP" "laptop behind NAT, address unknown to all, joins"
   route 10 laptop srv2 direct "laptop-srv2 is direct, not relayed"
   move laptop 1 2 1; expect 40 "$LAP" "laptop moves to an unknown network, nobody told"
   route 25 srv2 laptop "direct 20\.4\.0\.10:52100" "srv2 reaches it directly at the new address";;
 phone) phone_up; expect 45 "$FIX $PH" "phone with plain WireGuard joins"
   move phone 1 2 2; expect 60 "$PH" "phone changes network";;
 return) expect 40 "$FIX $LAP" "laptop joins"; sleep 6; pkill -f 'dir /mnt/home up'; ip -n home link set e0 down
   expect 5 "laptop>srv1 laptop>srv2" "reachable member dies: existing links stay"
   move laptop 1 2 1; sleep 15; ok laptop srv1 && say "NOTE unexpectedly connected" || say "INFO new network and no reachable member: no connection, as predicted"
   move laptop 2 1 1; expect 40 "laptop>srv1 laptop>srv2 srv2>laptop" "back on a known network: reconnects without any reachable member";;
 relay) ns net nft add element ip f block '{ 20.3.0.10 . 20.1.6.6, 20.1.6.6 . 20.3.0.10 }'
   expect 50 "$FIX $LAP" "laptop-srv2 path blocked: connected through a relay"; route 5 laptop srv2 "relayed by" "status shows the relay"
   ns net nft flush set ip f block; route 40 laptop srv2 direct "path unblocked: direct again"; expect 10 "$LAP" "still connected";;
esac
say "done in $((SECONDS-T0))s"; grep -l Traceback /mnt/*/log && { say "FAIL traceback"; grep -h -A15 Traceback /mnt/*/log | head -40; }
