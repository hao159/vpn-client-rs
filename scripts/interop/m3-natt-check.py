#!/usr/bin/env python3
"""Check a single gateway swanctl --list-sas --raw snapshot, taken during TCP echo.

The neutral strongSwan control must use ESP without UDP. On the same direct
bridge, the Rust initiator must induce remote-only NAT detection and ESP-in-UDP.
This is an interop assertion, not the client's gateway authentication rule.
"""

import ipaddress
import re
import sys


def check(text, role, gateway, peer, trace=""):
    if role not in ("oracle", "proto"):
        raise ValueError("expected oracle or proto")
    if ipaddress.IPv4Address(gateway) == ipaddress.IPv4Address(peer):
        raise ValueError("expected a distinct direct IPv4 peer")
    # strongSwan 6.0.1 vici_query.c emits a field only when a flag is set.
    # The un-prettified list-sa event is one line; list-sas itself also
    # produces a final, empty reply, which does not count as an event.
    events = [line for line in text.splitlines() if line.startswith("list-sa event ")]
    if len(events) != 1 or not events[0].startswith("list-sa event {rw-" + role + " {"):
        raise ValueError(f"expected exactly one rw-{role} gateway SA")
    fields = re.findall(r"(?:^|[\s{])([\w-]+)=([^\s{}]+)", events[0])

    def expect(name, *values):
        got = [v for k, v in fields if k == name]
        if got != list(values):
            raise ValueError(f"rw-{role}: expected {name} {values}, got {got}")

    expect("state", "ESTABLISHED", "INSTALLED")
    expect("version", "2")
    expect("local-host", gateway)
    expect("local-port", "4500")
    expect("remote-host", peer)
    if role == "proto":
        # The peer IP alone would not detect source port translation. Match
        # the pre-translation socket tuple to the one observed by charon.
        pattern = rf"<UDP:\[{re.escape(peer)}:(\d+)->{re.escape(gateway)}:4500\]>"
        ports = set(re.findall(pattern, trace))
        if len(ports) != 1:
            raise ValueError("expected one direct connected UDP socket in strace -yy")
        expect("remote-port", ports.pop())
    else:
        expect("remote-port", "4500")
    expect("remote-id", f"vpnrs-{role}@vpnrs-m3.test")
    expect("protocol", "ESP")
    expect("nat-local")
    expect("nat-fake")
    flags = ("yes",) if role == "proto" else ()
    for key in ("nat-remote", "nat-any", "encap"):
        expect(key, *flags)


def selftest():
    gateway = "192.0.2.2"
    peer = "192.0.2.3"
    control = ("list-sa event {rw-oracle {state=ESTABLISHED version=2 "
               "local-host=192.0.2.2 local-port=4500 remote-host=192.0.2.3 "
               "remote-port=4500 remote-id=vpnrs-oracle@vpnrs-m3.test child-sas {net-1 "
               "{state=INSTALLED protocol=ESP}}}}\nlist-sas reply {}\n")
    client = control.replace("oracle", "proto").replace(
        "child-sas", "nat-remote=yes nat-any=yes child-sas").replace(
        "protocol=ESP", "protocol=ESP encap=yes")
    client = client.replace("remote-port=4500", "remote-port=49152")
    trace = "sendto(7<UDP:[192.0.2.3:49152->192.0.2.2:4500]>, ...)"
    check(control, "oracle", gateway, peer)
    check(client, "proto", gateway, peer, trace)
    bad = [
        ("oracle", control.replace("protocol=ESP", "protocol=ESP encap=yes")),
        ("oracle", control.replace("version=2", "version=2 nat-local=yes")),
        ("proto", control),
        ("proto", client + client),
        ("proto", client.replace("nat-remote=yes", "nat-fake=yes")),
        ("proto", client.replace("nat-any=yes", "nat-any=yes nat-local=yes")),
        ("proto", client.replace("encap=yes", "")),
        ("proto", client.replace("nat-remote=yes", "")),
        ("proto", client.replace(peer, gateway)),
        ("proto", client.replace("49152", "49153")),
        ("proto", client.replace("INSTALLED", "INSTALLING")),
        ("proto", client.replace("protocol=ESP", "protocol=AH")),
        ("proto", ""),
    ]
    for role, raw in bad:
        try:
            check(raw, role, gateway, peer, trace)
        except ValueError:
            continue
        raise AssertionError("accepted an invalid SA snapshot")
    print(f"NAT-T checker: two synthetic positives and {len(bad)} rejections passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        selftest()
    elif len(sys.argv) in (4, 5):
        trace = ""
        if len(sys.argv) == 5:
            with open(sys.argv[4], encoding="utf-8", errors="replace") as f:
                trace = f.read()
        try:
            check(sys.stdin.read(), *sys.argv[1:4], trace)
        except ValueError as error:
            sys.exit(f"client-natt: {error}")
        print(f"client-natt: verified {sys.argv[1]} gateway SA during echo")
    else:
        sys.exit("usage: m3-natt-check.py selftest | <oracle|proto> <gateway-ip> <peer-ip> [client-trace]")
