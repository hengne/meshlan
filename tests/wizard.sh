#!/bin/bash
# Joining with the wizard commands in the simulated network, rootless.
#   ./tests/wizard.sh             all scenarios in parallel
#   ./tests/wizard.sh <scenario>  code | misuse | nat-fw | fw-fw | nat-nat | sym (these four: nobody is reachable from outside) | device | relay
cd "$(dirname "$(readlink -f "$0")")/.." || exit 1
if [ -z "$1" ]; then
  T=$(mktemp -d); for s in ${SCENARIOS:-code misuse nat-fw fw-fw nat-nat sym device relay}; do "$0" $s > $T/$s 2>&1 & done; wait
  cat $T/*; ! grep -q FAIL $T/*; r=$?; rm -rf $T; exit $r
fi
[ -n "$SIM" ] || SIM=1 exec unshare -Urnm --propagation private --pid --fork --mount-proc --kill-child "$0" "$1"
S=$1; say() { printf "[%-6s] %s\n" $S "$*"; }; mount -t tmpfs t /run; mount -t tmpfs t /mnt; mkdir -p /run/netns
read -ra MESHLAN <<< "${MESHLAN:-/usr/bin/python3 meshlan.py}"; export PATH=$PWD/bin:$PATH; unset SUDO_USER
. tests/net.sh
export MESHLAN_STUN="20.2.0.1:3478 20.2.0.10:3478"
ns net /usr/bin/python3 tests/stun_server.py 20.2.0.1 & ns home /usr/bin/python3 tests/stun_server.py 20.2.0.10 &
m() { local h=$1; shift; mkdir -p /mnt/$h; ns $h "${MESHLAN[@]}" --dir /mnt/$h "$@"; }
die() { say "FAIL $*"; for f in /mnt/*/log /mnt/*.out; do echo "--- $f"; tail -15 $f; done; exit 1; }
await() { for _ in $(seq $(($1*5))); do grep -q "$3" $2 2>/dev/null && return; sleep .2; done; return 1; }
ipof() { m $1 status | awk 'NR==1{print $2}'; }
pings() { for _ in $(seq $1); do local bad=; for p in $2; do ns ${p%>*} ping -qc1 -W1 $(ipof ${p#*>}) >/dev/null 2>&1 || bad+=" $p"; done; [ -z "$bad" ] && return; sleep .5; done; echo "no ping:$bad"; return 1; }
invite() { # host: starts invite in the background; its keyboard is fd 7, the code in $CODE
  rm -f /mnt/$1.kbd /mnt/$1.out; mkfifo /mnt/$1.kbd; exec 7<>/mnt/$1.kbd; m $1 invite < /mnt/$1.kbd > /mnt/$1.out 2>&1 7>&- & INV=$!
  await 10 /mnt/$1.out '^mesh1-' || die "no code from $1"; CODE=$(grep '^mesh1-' /mnt/$1.out); }
join() { # inviter newcomer: whole join by code, compares the fingerprints
  local t0=$SECONDS; invite $1; m $2 join --name $2 "$CODE" > /mnt/$2.out 2>&1 7>&- & local J=$!
  await 15 /mnt/$1.out '请求加入' || die "$2: request does not arrive at $1"
  local fp=$(grep -oE '指纹 [0-9a-f-]{19}' /mnt/$2.out); grep -q "$fp" /mnt/$1.out || die "fingerprints differ"
  echo y >&7; wait $J || die "$2: join failed"; wait $INV || die "$1: invite failed"; say "PASS $2 joins with a code from $1 ($((SECONDS-t0)) s)"; }
punch() { # inviter newcomer: neither side reachable, reply code needed
  local t0=$SECONDS; invite $1; m $2 join --name $2 "$CODE" > /mnt/$2.out 2>&1 7>&- & local J=$!
  await 20 /mnt/$2.out '^回执码' || die "$2: no reply code"; local R=$(sed -n 's/^回执码：  //p' /mnt/$2.out)
  grep -q 请求加入 /mnt/$1.out && die "request arrived without punching: the test proves nothing"
  echo wrong >&7; echo "$R" >&7; await 15 /mnt/$1.out 请求加入 || die "punching failed"; grep -q 这不是有效的回执码 /mnt/$1.out || die "typo accepted"
  echo y >&7; wait $J || die "$2: join failed"; wait $INV || die "$1: invite failed"; pings 20 "$1>$2 $2>$1" || die "no ping"
  say "PASS $2 joins $1 with reply code $R ($((SECONDS-t0)) s)"; }
same() { # hosts: identical member lists
  for _ in $(seq 40); do [ "$(for h in $1; do m $h members | sort | md5sum; done | sort -u | wc -l)" = 1 ] && return; sleep .3; done; return 1; }
case $S in
 code) m home create --name home > /mnt/home.out 2>&1 || die create; say "PASS home founds the network"
   join home laptop; pings 20 "home>laptop laptop>home" || die "home-laptop"
   join home srv1; pings 40 "laptop>srv1 srv1>laptop" || die "laptop-srv1"; same "home laptop srv1" || die "member lists differ"
   say "PASS laptop learned about srv1 without any manual change, and they are connected"
   m laptop invite > /mnt/x.out 2>&1 && die "non-admin can invite"; say "PASS only admins can invite"
   m home admin add srv1 >/dev/null || die "admin add"; for _ in $(seq 30); do m srv1 members | grep -q 'srv1.*管理员' && break; sleep .3; done
   join srv1 srv2; same "home laptop srv1 srv2" || die "lists differ"; pings 40 "srv2>laptop laptop>srv2 srv2>srv1 srv2>home" || die "srv2"
   say "PASS second admin adds srv2; everybody is connected"
   L=$(ipof laptop); m home remove laptop > /dev/null || die remove; same "home srv1 srv2" || die "lists differ after removal"; sleep 1
   for h in home srv1 srv2; do ns $h ping -qc1 -W1 $L >/dev/null 2>&1 && die "$h still reaches the removed laptop"; done; say "PASS removed laptop is cut off everywhere"
   m laptop leave --yes > /dev/null || die leave; join home laptop; pings 40 "laptop>srv1 srv2>laptop" || die "rejoin"; say "PASS laptop leaves and joins again"
   for h in home srv1 srv2; do m $h down || die "down $h"; done; for h in home srv1 srv2; do m $h up --background || die "restart $h"; done
   pings 40 "srv1>srv2 srv2>home home>srv1" || die "after restart"; say "PASS all restart from their saved state";;
 misuse) m home create --name home > /mnt/home.out 2>&1 || die create; invite home
   m laptop join --name laptop "${CODE:0:80}" > /mnt/laptop.out 2>&1 && die "truncated code accepted"; say "PASS truncated code is refused"
   m laptop join --name laptop "$CODE" > /mnt/laptop.out 2>&1 7>&- & J=$!; await 10 /mnt/home.out 请求加入 || die "no request"
   ns laptop ping -qc1 -W1 10.213.77.1 >/dev/null 2>&1 && die "network reachable before approval"; [ -z "$(ns home bin/wg show mesh0 peers 2>/dev/null || ns home wg show mesh0 peers)" ] || die "peer before approval"
   say "PASS no access before the admin agrees"
   echo n >&7; wait $J && die "refused machine joined"; grep -q 拒绝 /mnt/laptop.out || die "no message"; say "PASS admin says no"
   m srv1 join --name srv1 "$CODE" > /mnt/srv1.out 2>&1 7>&- & J=$!; for _ in $(seq 50); do [ $(grep -c 请求加入 /mnt/home.out) = 2 ] && break; sleep .2; done; echo y >&7; wait $J || die "srv1"; wait $INV; say "PASS same invitation still works for the right machine"
   m srv2 join --name srv2 "$CODE" > /mnt/srv2.out 2>&1 && die "code used twice"; grep -q 已经用过 /mnt/srv2.out || die "no message"; say "PASS code works only once"
   m home create > /mnt/x.out 2>&1 && die "second create"; say "PASS create does not overwrite an existing network";;
 nat-fw) m laptop create --name laptop >/dev/null || die create; punch laptop srv1; grep -q '目前没有成员能被主动连入' /mnt/laptop.out || die "entry check"; say "PASS entry check: none"
   sleep 25; pings 5 "laptop>srv1 srv1>laptop" || die "lost later"; say "PASS still connected later"
   grep -q STUN /mnt/srv1.out || die; punch laptop home; pings 40 "home>laptop laptop>home" || die home; say "PASS third machine joins";;
 fw-fw) m srv1 create --name srv1 >/dev/null || die create; punch srv1 srv2; grep -q STUN /mnt/srv1.out && die "asked STUN without need"; say "PASS inviter with a public address does not ask STUN";;
 nat-nat) move phone 1 2 2; m laptop create --name laptop >/dev/null || die create; punch laptop phone;;
 sym) ns nat1 nft flush chain ip f p; ns nat1 nft add rule ip f p oifname e0 masquerade random; m srv1 create --name srv1 >/dev/null || die create
   invite srv1; m laptop join --name laptop "$CODE" > /mnt/laptop.out 2>&1 7>&- & await 25 /mnt/laptop.out '^回执码' || die "no code"; await 3 /mnt/laptop.out 对称 || die "no warning"
   say "PASS symmetric NAT is recognised and explained"; kill $INV
   m home create --name home > /dev/null || die; pkill -9 -f 'mnt/laptop join' || die "pkill"; for _ in $(seq 20); do pgrep -f 'mnt/laptop join' >/dev/null || break; sleep .1; done; join home laptop; pings 20 "home>laptop laptop>home" || die; grep -q '能被主动连入.*home' /mnt/home.out || die "home not recognised as reachable"; say "PASS with a reachable member it joins; home is recognised as reachable";;
 device) # srv1 is open to strangers too, so the phone gets two configs
   ns net nft insert rule ip f c ip daddr 20.1.5.5 udp dport 47800-47801 accept; ns srv1 nft insert rule ip f c udp dport 47800-47801 accept
   m home create --name home >/dev/null || die create; join home srv1; join home laptop; pings 40 "srv1>laptop" || die mesh
   for _ in $(seq 50); do m home status | grep -q '主动连入.*home（.*srv1（\|主动连入.*srv1（.*home（' && break; sleep .3; done
   m home device phone --out /mnt/phone.conf > /mnt/x.out || die device; grep -q '没有验证过' /mnt/x.out && die "no verified member used"
   at() { sed -n 's/^Endpoint = \(.*\):47800/\1/p' $1 | sed 's/20.2.0.10/home/;s/20.1.5.5/srv1/'; }
   A=$(at /mnt/phone.conf) B=$(at /mnt/phone-1.conf); [ "$(printf '%s\n' $A $B | sort | xargs)" = "home srv1" ] || die "configs: $A $B"; say "PASS two configs, chosen automatically: $A, spare $B"
   IP=$(sed -n 's/^Address = \(.*\)\/32/\1/p' /mnt/phone.conf)
   use() { ip -n phone link del wg0 2>/dev/null; ip -n phone link add wg0 type wireguard; ns phone wg setconf wg0 <(echo "[Interface]"; echo ListenPort=47800; grep -vE '^(Address|MTU|\[Interface)' $1); ip -n phone addr add $IP/24 dev wg0; ip -n phone link set wg0 up; }
   use /mnt/phone.conf; ALL="home srv1 laptop"
   allp() { for _ in $(seq $1); do local bad=; for h in $ALL; do ns phone ping -qc1 -W1 $(ipof $h) >/dev/null 2>&1 || bad+=" phone>$h"; ns $h ping -qc1 -W1 $IP >/dev/null 2>&1 || bad+=" $h>phone"; done; [ -z "$bad" ] && return; sleep .5; done; echo "no ping$bad"; return 1; }
   allp 30 || die "phone"; say "PASS phone with the official config reaches everybody through $A, and they reach it"
   t0=$SECONDS; ns $A wg show mesh0 endpoints | grep -q 20.3.0.10:51200 || die "old address"; move phone 1 2 2; allp 40 || die "phone moved"; ns $A wg show mesh0 endpoints | grep -q 20.4.0.10:52200 || die "address did not change"; say "PASS phone changes network ($((SECONDS-t0)) s)"
   join home srv2; ALL="home srv1 srv2 laptop"; allp 10 || die srv2; say "PASS phone reaches a machine added later, without a new config"
   t0=$SECONDS; use /mnt/phone-1.conf; allp 60 || die "phone switched"; m laptop status | grep -q "phone.*relayed by $B" || die "not through $B"; say "PASS phone switches to $B while $A is still up ($((SECONDS-t0)) s)"
   use /mnt/phone.conf; allp 60 || die "phone back"; m home remove srv2 >/dev/null
   t0=$SECONDS; m $A down; use /mnt/phone-1.conf; ALL="$B laptop"; allp 60 || die "spare"; say "PASS $A goes down: phone and members carry on through $B ($((SECONDS-t0)) s)"
   m $A up --background; ALL="home srv1 laptop"; allp 60 || die "$A back"; m home remove phone >/dev/null; sleep 5; for h in home srv1; do ns phone ping -qc1 -W1 $(ipof $h) >/dev/null && die "removed phone still connected"; done; say "PASS lost phone is cut off";;
 relay) m home create --name home >/dev/null || die create; for h in srv1 srv2 laptop; do join home $h; done; pings 40 "laptop>srv2 srv2>laptop" || die mesh
   P="laptop>srv2 srv2>laptop"; by() { for _ in $(seq $(($1*3))); do m laptop status | grep -qE "^  srv2 .*$2" && m srv2 status | grep -qE "^  laptop .*$2" && return; sleep .3; done; m laptop status; m srv2 status; return 1; }
   t0=$SECONDS; ns net nft add element ip f block '{ 20.3.0.10 . 20.1.6.6, 20.1.6.6 . 20.3.0.10 }'; by 40 "relayed by home" || die "no relay"; pings 20 "$P" || die ping; say "PASS direct path lost: relayed by home, nobody configured that ($((SECONDS-t0)) s)"
   t0=$SECONDS; m home down; by 40 "relayed by srv1" || die "no other relay"; pings 20 "$P" || die ping; say "PASS home goes down: srv1 takes over ($((SECONDS-t0)) s)"
   m home up --background; sleep 15; by 1 "relayed by srv1" && pings 1 "$P" || die "needless change"; say "PASS home is back: no needless change"
   # a member tries to get through srv1 into srv1's other networks
   V=$(ipof srv1); K=$(ns srv1 wg show mesh0 public-key); for t in 20.1.6.6 10.99.0.6; do ip -n laptop route add $t dev mesh0
     for _ in $(seq 8); do ns laptop wg set mesh0 peer $K allowed-ips "$V/32,$(ipof srv2)/32,20.1.6.6/32,10.99.0.6/32"      # the agent undoes this now and then
       ns laptop ping -c1 -W1 $t > /mnt/x.out 2>&1 && die "srv1 forwards to $t"; grep -q "From $V .*Unreachable" /mnt/x.out && break; done
     grep -q "From $V .*Unreachable" /mnt/x.out || { cat /mnt/x.out; die "$t: packet did not get to srv1, test proves nothing"; }; ip -n laptop route del $t; done; say "PASS a relay does not pass anything on to its other networks"
   t0=$SECONDS; ns srv1 nft 'add table ip x; add chain ip x f { type filter hook forward priority 0; policy drop; }'; by 40 "relayed by home" || die "blocked relay kept"; pings 20 "$P" || die ping; say "PASS srv1's firewall starts to block relaying: noticed, home takes over ($((SECONDS-t0)) s)"
   ns home nft 'add table ip x; add chain ip x f { type filter hook forward priority 0; policy drop; }'; by 40 "offline \(trying" || die "status claims a connection"; say "PASS nobody can relay: status says so"
   t0=$SECONDS; ns srv1 nft delete table ip x; by 60 "relayed by srv1" || die "srv1 open again"; pings 20 "$P" || die; say "PASS srv1 can relay again: found without help ($((SECONDS-t0)) s)"
   ns net nft flush set ip f block; by 60 "direct" || die "direct again"; pings 10 "$P" || die; say "PASS direct path back: direct again"
   m srv1 down; [ -z "$(ip -n srv1 rule | grep mesh0)" ] || die "rule left behind"; say "PASS nothing left behind after stop";;
esac
grep -l Traceback /mnt/*/log /mnt/*.out && die "traceback"; grep -h 'bad packet' /mnt/*/log && die "bad packets"; say "done in ${SECONDS}s"
