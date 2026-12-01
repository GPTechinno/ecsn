#!/usr/bin/env bash
# Hole punching through real Linux NATs, without root. In a user namespace, the network namespace
# of the script is the Internet (10.0.0.0/24 on a bridge, the coordinator at 10.0.0.1); two NAT
# routers (masquerade, and a firewall that drops what comes in unasked, as a home router does) sit
# on it, with a host behind each (`two`), or both hosts behind the first, on two of its LANs
# (`same`: the coordinator then sends each its partner's own address). The coordinator and an
# `ecsn-host` punch client on each host run for `seconds`; the test passes when the coordinator
# logs both clients linked. The client whose key sorts first asks every 25 s, and may ask before
# its partner registers: 35 s by default.
#
#   just punch-netns [two|same] [seconds]
#
# Needs unprivileged user namespaces, and unshare, nsenter, ip and nft on the PATH; the binaries
# from `BIN` (target/debug by default).
set -euo pipefail
MODE=${1:-two}
SECS=${2:-35}

if [ -z "${PUNCH_NETNS:-}" ]; then
    BIN=$(realpath "${BIN:-target/debug}")
    WORK=$(mktemp -d)
    export PUNCH_NETNS=1 BIN WORK
    "$BIN/ecsn-host" --key "$WORK/a.key" --show-key >"$WORK/a.pub"
    "$BIN/ecsn-host" --key "$WORK/b.key" --show-key >"$WORK/b.pub"
    status=0
    unshare -Urn bash "$0" "$MODE" "$SECS" || status=$?
    echo "logs in $WORK"
    exit "$status"
fi

# a network namespace held by a `sleep`, its pid in LAST
netns() {
    unshare -n sleep infinity >/dev/null 2>&1 &
    LAST=$!
    while [ "$(readlink /proc/$LAST/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.01; done
}
inns() {
    local pid=$1
    shift
    nsenter -t "$pid" -n -- "$@"
}

# router NAME PUBLIC_IP: a NAT router on the Internet, its pid in LAST
router() {
    local pid
    netns
    pid=$LAST
    ip link add "$1-wan" type veth peer name "$1-up"
    ip link set "$1-up" master br0 up
    ip link set "$1-wan" netns "$pid"
    inns "$pid" ip link set lo up
    inns "$pid" ip link set "$1-wan" name eth0
    inns "$pid" ip addr add "$2/24" dev eth0
    inns "$pid" ip link set eth0 up
    inns "$pid" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
    inns "$pid" nft -f - <<'NFT'
table ip nat {
  chain post {
    type nat hook postrouting priority 100;
    oifname "eth0" masquerade
  }
}
table ip filter {
  chain inbound {
    type filter hook input priority 0;
    iifname "eth0" ct state established,related accept
    iifname "eth0" drop
  }
  chain through {
    type filter hook forward priority 0;
    iifname "eth0" ct state established,related accept
    iifname "eth0" drop
  }
}
NFT
    LAST=$pid
}

# host ROUTER_PID IP ROUTER_IP INDEX: a host on its own LAN behind a router, its pid in LAST
host() {
    local pid
    netns
    pid=$LAST
    ip link add "h$4" type veth peer name "r$4"
    ip link set "h$4" netns "$pid"
    ip link set "r$4" netns "$1"
    inns "$1" ip addr add "$3/24" dev "r$4"
    inns "$1" ip link set "r$4" up
    inns "$pid" ip link set lo up
    inns "$pid" ip link set "h$4" name eth0
    inns "$pid" ip addr add "$2/24" dev eth0
    inns "$pid" ip link set eth0 up
    inns "$pid" ip route add default via "$3"
    LAST=$pid
}

ip link set lo up
ip link add br0 type bridge
ip addr add 10.0.0.1/24 dev br0
ip link set br0 up
router nat-a 10.0.0.2
RA=$LAST
host "$RA" 192.168.10.2 192.168.10.1 1
HA=$LAST
if [ "$MODE" = same ]; then
    host "$RA" 192.168.11.2 192.168.11.1 2
else
    router nat-b 10.0.0.3
    host "$LAST" 192.168.20.2 192.168.20.1 2
fi
HB=$LAST

export RUST_LOG=info NO_COLOR=1
"$BIN/ecsn-rendezvous" --network bitcoin --listen 10.0.0.1:8335 >"$WORK/coordinator.log" 2>&1 &
sleep 0.5
inns "$HA" "$BIN/ecsn-host" --network bitcoin --key "$WORK/a.key" --partner "$(cat "$WORK/b.pub")" \
    --coordinator 10.0.0.1:8335 >"$WORK/a.log" 2>&1 &
sleep 1
inns "$HB" "$BIN/ecsn-host" --network bitcoin --key "$WORK/b.key" --partner "$(cat "$WORK/a.pub")" \
    --coordinator 10.0.0.1:8335 >"$WORK/b.log" 2>&1 &
sleep "$SECS"
kill $(jobs -p) 2>/dev/null || true
wait 2>/dev/null || true

cut -c28- "$WORK/coordinator.log"
for side in a b; do
    grep -h "punching to\|linked toward" "$WORK/$side.log" | cut -c28- || true
done
linked=$(grep -c "linked with partner" "$WORK/coordinator.log" || true)
if [ "$linked" -ge 2 ]; then
    echo "PASS ($MODE): both linked"
else
    echo "FAIL ($MODE): $linked of 2 linked"
    exit 1
fi
