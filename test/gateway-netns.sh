#!/usr/bin/env bash
# Run with bash test/gateway-netns.sh. No host interfaces or routes are used.
set -euo pipefail
cd "$(dirname "$0")/../live"
exec unshare -Urn bash -euo pipefail -c "$(cat <<'ISOLATED'
unshare -n sleep 45 &
router=$!
unshare -n sleep 45 &
client=$!
trap 'kill "$client" "$router" 2>/dev/null || true' EXIT
sleep .15
on_router() { nsenter -t "$router" -n -- "$@"; }
on_client() { nsenter -t "$client" -n -- "$@"; }
ip link add wifi0 type veth peer name ap0 netns "$router"
on_router ip link add ap1 type veth peer name phone0 netns "$client"
on_router ip link add lan type bridge
for iface in ap0 ap1; do
  on_router ip link set "$iface" master lan
  on_router ip link set "$iface" up
done
on_router ip link set lan up
on_router ip addr add 10.42.7.1/24 dev lan
on_router ip addr add 1.1.1.1/32 dev lo
on_router ip link set lo up
# The fake internet responds only if the gateway translated the source.
on_router iptables -A INPUT -d 1.1.1.1 ! -s 10.42.7.2 -j DROP
ip link set wifi0 up
ip addr add 10.42.7.2/24 dev wifi0
ip route add default via 10.42.7.1
on_client ip link set phone0 up
on_client ip addr add 10.42.7.33/24 dev phone0
on_client ip route add default via 10.42.7.2
echo 0 > /proc/sys/net/ipv4/conf/all/send_redirects
echo 1 > /proc/sys/net/ipv4/conf/wifi0/forwarding
echo 1 > /proc/sys/net/ipv4/conf/wifi0/send_redirects
iptables -P FORWARD DROP
iptables -A FORWARD -d 203.0.113.10 -j DROP
before=$(iptables -S FORWARD)
coproc GW { python3 -Bu -c 'import gateway as g; g.profile = lambda dev: "a"*36; g.serve(g.inspect()["key"])'; }
pid=$GW_PID
read -r -t 8 started <&"${GW[0]}"
[[ "$started" == '{"changes": []}' ]]
[[ $(cat /proc/sys/net/ipv4/conf/wifi0/send_redirects) == 0 ]]
on_client ping -c 1 -W 2 1.1.1.1
read -r -t 8 sample <&"${GW[0]}"
echo "$sample"
[[ "$sample" == *'"10.42.7.33", "1.1.1.1", 84'* ]]
# A test connection in the client namespace should increment only the mail counter.
on_client python3 -c 'import socket; socket.socket().connect_ex(("1.1.1.1",25))'
read -r -t 8 mail <&"${GW[0]}"
[[ "$mail" == *'"mail"'* && "$mail" != *'"outbound"'* ]]
python3 -B ../test/firewall-netns.py "$client" "$router"
exec {GW[1]}>&-
wait "$pid"
[[ $(cat /proc/sys/net/ipv4/conf/wifi0/send_redirects) == 1 ]]
[[ $(iptables -S FORWARD) == "$before" ]]
[[ $(nft list tables) != *egress_lens* ]]
echo 'Verified forwarding, NAT, client byte counts and automatic rollback.'
ISOLATED
)"
