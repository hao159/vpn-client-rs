#!/bin/sh
# Runs one live test of debian_lab behind a bad path, inside a container: the test sits in
# a network namespace of its own, and netem impairs both directions between that namespace
# and the container. No interface of this host or of a server is touched. The way out
# crosses two address translations, the container's and Docker's.
#
#   docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
#       -v TEST_BINARY:/debian_lab:ro -v ~/vpnrs-lab/profiles-debian:/p:ro \
#       -v $PWD/scripts/interop/debian-lab:/ref:ro vpnrs-routeros-ref \
#       /ref/path.sh PROFILE TEST [NETEM ARGUMENT...]
#
# e.g. "wg together::one_session_over_the_given_path loss 5% delay 40ms 10ms". The netem
# arguments apply once in each direction; without any the path is clean.
set -eu
profile="$1" test="$2"; shift 2
ip netns add client
# docker exec enters the namespace of the test; soak.py reaches this one by its name.
ip netns attach outside $$
ip link add up0 type veth peer name eth0 netns client
ip address add 10.99.0.1/24 dev up0
ip link set up0 up
ip -n client address add 10.99.0.2/24 dev eth0
ip -n client link set eth0 up
ip -n client link set lo up
ip -n client route add default via 10.99.0.1
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ]
nft -f - <<'NFT'
table ip path {
    chain out {
        type nat hook postrouting priority 100;
        oifname "eth0" masquerade
    }
}
NFT
if [ $# -gt 0 ]; then
    tc qdisc add dev up0 root netem limit 10000 "$@"
    ip netns exec client tc qdisc add dev eth0 root netem limit 10000 "$@"
fi
# The library reads a profile only from a directory of the user who runs it.
cp -r /p /profiles && chown -R 0:0 /profiles && chmod 700 /profiles
exec ip netns exec client env VPNRS_DEBIAN_PROFILES=/profiles VPNRS_PATH_PROFILE="$profile" \
    /debian_lab --ignored --exact --nocapture "$test"
