# Simulated network, sourced by sim.sh and wizard.sh inside their own namespaces.
# srv1, srv2: public addresses behind a perimeter firewall + own host firewall, plus a direct cable
# home:       UDP port reachable from outside;  laptop, phone: behind port-changing NATs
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
  iifname "laptop" udp sport 47801 snat to 20.$((k+2)).0.10:5${k}101
  iifname "phone"  udp sport 47800 snat to 20.$((k+2)).0.10:5${k}200
  iifname "phone"  udp sport 47801 snat to 20.$((k+2)).0.10:5${k}201
  oifname "e0" masquerade random; }
 chain i { type filter hook input priority 0; policy accept; iifname "e0" ct state established,related accept; iifname "e0" drop; }
 chain c { type filter hook forward priority 0; policy accept; iifname "e0" ct state established,related accept; iifname "e0" drop;
 }
}
X
done
move() { ip -n $1 link set w$2 down; ip -n $1 link set w$3 up; ip -n $1 route add default via 192.168.$3$4.1; }
