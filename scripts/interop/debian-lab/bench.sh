#!/bin/sh
# One measurement inside a fresh container of the reference image; started by bench.py.
#   bench.sh lib|stock PROFILE TEST     with the test binary lab_bench at /lab_bench
set -eu
client="$1" profile="$2" test="$3"
export VPNRS_BENCH_PROFILE="$profile" VPNRS_DEBIAN_PROFILES=/profiles
# The library reads a profile only from a directory of the user who runs it.
cp -r /p /profiles && chown -R 0:0 /profiles && chmod 700 /profiles
if [ "$client" = stock ]; then
    # Until the tunnel is up, and if it falls, nothing may take another way to the target.
    ip route add unreachable 172.30.54.0/24 metric 4000
    export VPNRS_BENCH_STOCK=openvpn,wireguard-go,charon,sstpc,pppd
    VPNRS_REFERENCE_ONLY_CONNECT=1 /ref/reference.sh "$profile" > /tmp/reference.log 2>&1 &
fi
exec /lab_bench --ignored --exact --nocapture "$test"
