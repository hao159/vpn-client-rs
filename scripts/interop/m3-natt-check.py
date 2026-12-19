#!/usr/bin/env python3
"""Check a single gateway swanctl --list-sas --raw snapshot, taken during TCP echo.

The neutral strongSwan control must use ESP without UDP. On the same direct
bridge, the Rust initiator must induce remote-only NAT detection and ESP-in-UDP.
This is an interop assertion, not the client's gateway authentication rule.

In nat mode both initiators sit behind a masquerading router. The gateway must
see each one only at the router's address and a translated port, and the
router's own translation table must map exactly that port back to the
initiator's socket.
"""

import ipaddress
import re
import sys


def check(text, role, gateway, peer, trace=""):
    if role not in ("oracle", "proto"):
        raise ValueError("expected oracle or proto")
    if ipaddress.IPv4Address(gateway) == ipaddress.IPv4Address(peer):
        raise ValueError("expected a distinct direct IPv4 peer")
    fields = sa_fields(text, role)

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
        # Some strace/kernel combinations report only an inode in -yy.
        # Require the test's two kernel-derived markers, the same connected
        # socket before and after echo, and agreement with any annotations.
        pattern = (rf'"/vpnrs-audit/ike-udp/(before|after)/{re.escape(peer)}:(\d+)/'
                   rf'{re.escape(gateway)}:4500/(\d+)"')
        observations = re.findall(pattern, trace)
        if (trace.count('"/vpnrs-audit/ike-udp/') != 2
                or [row[0] for row in observations] != ["before", "after"]
                or observations[0][1:] != observations[1][1:]):
            raise ValueError("expected one unchanged connected UDP socket bracketing echo")
        _, port, inode = observations[0]
        if not 0 < int(port) <= 65535 or not int(inode):
            raise ValueError("invalid connected socket metadata")
        decorated = set(re.findall(r"<UDP:\[([\d.:]+)->([\d.:]+)\]>", trace))
        if decorated and decorated != {(f"{peer}:{port}", f"{gateway}:4500")}:
            raise ValueError("connected socket and strace -yy disagree")
        expect("remote-port", port)
    else:
        expect("remote-port", "4500")
    expect("remote-id", f"vpnrs-{role}@vpnrs-m3.test")
    expect("protocol", "ESP")
    expect("nat-local")
    expect("nat-fake")
    flags = ("yes",) if role == "proto" else ()
    for key in ("nat-remote", "nat-any", "encap"):
        expect(key, *flags)


def sa_fields(text, role):
    # strongSwan 6.0.1 vici_query.c emits a field only when a flag is set.
    # The un-prettified list-sa event is one line; list-sas itself also
    # produces a final, empty reply, which does not count as an event.
    events = [line for line in text.splitlines() if line.startswith("list-sa event ")]
    if len(events) != 1 or not events[0].startswith("list-sa event {rw-" + role + " {"):
        raise ValueError(f"expected exactly one rw-{role} gateway SA")
    return re.findall(r"(?:^|[\s{])([\w-]+)=([^\s{}]+)", events[0])


def socket_markers(trace, gateway):
    # The test's stderr copy of each audit marker (support/audit.rs); no strace here.
    pattern = (r"^AUDIT ike-udp/(before|after)/([\d.]+):(\d+)/"
               rf"{re.escape(gateway)}:4500/(\d+)\b")
    observations = re.findall(pattern, trace, re.MULTILINE)
    if (trace.count("AUDIT ike-udp/") != 2
            or [row[0] for row in observations] != ["before", "after"]
            or observations[0][1:] != observations[1][1:]):
        raise ValueError("expected one unchanged connected UDP socket bracketing echo")
    _, addr, port, inode = observations[0]
    if not 0 < int(port) <= 65535 or not int(inode):
        raise ValueError("invalid connected socket metadata")
    return addr, int(port)


def check_nat(text, role, gateway, router, inside, ports, mappings, trace=""):
    if role not in ("oracle", "proto"):
        raise ValueError("expected oracle or proto")
    gateway, router, inside = (str(ipaddress.IPv4Address(a)) for a in (gateway, router, inside))
    first, last = (int(p) for p in ports.split("-"))
    if len({gateway, router, inside}) != 3:
        raise ValueError("expected distinct gateway, router and inside addresses")
    fields = sa_fields(text, role)

    def expect(name, *values):
        got = [v for k, v in fields if k == name]
        if got != list(values):
            raise ValueError(f"rw-{role}: expected {name} {values}, got {got}")

    expect("state", "ESTABLISHED", "INSTALLED")
    expect("version", "2")
    expect("local-host", gateway)
    expect("local-port", "4500")
    expect("remote-host", router)
    expect("remote-id", f"vpnrs-{role}@vpnrs-m3.test")
    expect("protocol", "ESP")
    expect("nat-local")
    expect("nat-fake")
    for key in ("nat-remote", "nat-any", "encap"):
        expect(key, "yes")
    seen = [v for k, v in fields if k == "remote-port"]
    if len(seen) != 1 or not seen[0].isdigit() or not first <= int(seen[0]) <= last:
        raise ValueError(f"rw-{role}: remote port {seen} is not in the translated range {ports}")
    outside_port = int(seen[0])
    if role == "proto":
        addr, inside_port = socket_markers(trace, gateway)
        if addr != inside:
            raise ValueError(f"client socket on {addr}, not its LAN address {inside}")
    else:
        inside_port = 4500
    rows = [line.split() for line in mappings.splitlines() if line.strip()]
    # The control and the client run one after the other and may reuse a LAN address.
    own = [r for r in rows if len(r) == 6 and r[:4] == [inside, str(inside_port), gateway, "4500"]]
    if len(own) != 1:
        raise ValueError(f"expected one router translation of {inside}:{inside_port} to the "
                         f"gateway, got {len(own)}")
    outside, dport = own[0][4:]
    if (outside, int(dport)) != (router, outside_port):
        raise ValueError(f"router maps {inside}:{inside_port} to {outside}:{dport}, but the "
                         f"gateway sees {router}:{outside_port}")
    return f"{inside}:{inside_port} -> {router}:{outside_port}"


def nat_selftest():
    gateway, router, inside = "198.51.100.2", "198.51.100.3", "203.0.113.5"
    R = "20000-20999"
    sa = ("list-sa event {rw-proto {state=ESTABLISHED version=2 local-host=198.51.100.2 "
          "local-port=4500 remote-host=198.51.100.3 remote-port=20017 "
          "remote-id=vpnrs-proto@vpnrs-m3.test nat-remote=yes nat-any=yes child-sas {net-1 "
          "{state=INSTALLED protocol=ESP encap=yes}}}}\nlist-sas reply {}\n")
    marker = "AUDIT ike-udp/{}/203.0.113.5:41234/198.51.100.2:4500/77\n"
    trace = marker.format("before") + marker.format("after")
    table = "203.0.113.5 41234 198.51.100.2 4500 198.51.100.3 20017\n"
    control_row = "203.0.113.5 4500 198.51.100.2 4500 198.51.100.3 20009\n"
    check_nat(sa, "proto", gateway, router, inside, R, table + control_row, trace)
    control = sa.replace("rw-proto", "rw-oracle").replace("vpnrs-proto", "vpnrs-oracle")
    control_table = "203.0.113.5 4500 198.51.100.2 4500 198.51.100.3 20017\n"
    check_nat(control, "oracle", gateway, router, inside, R, control_table)
    bad = [
        (sa.replace("remote-port=20017", "remote-port=41234"), table, trace),
        (sa.replace("remote-host=198.51.100.3", "remote-host=203.0.113.5"), table, trace),
        (sa.replace("nat-remote=yes ", ""), table, trace),
        (sa.replace("encap=yes", ""), table, trace),
        (sa.replace("nat-any=yes", "nat-any=yes nat-fake=yes"), table, trace),
        (sa, table.replace("20017", "20018"), trace),
        (sa, table.replace("41234", "41235"), trace),
        (sa, table + table, trace),
        (sa, "", trace),
        (sa, table, marker.format("before")),
        (sa, table, trace.replace("41234", "41235", 1)),
        (sa, table, trace.replace("203.0.113.5", "203.0.113.6")),
        (sa + sa, table, trace),
    ]
    for raw, mapping, client_trace in bad:
        try:
            check_nat(raw, "proto", gateway, router, inside, R, mapping, client_trace)
        except ValueError:
            continue
        raise AssertionError("accepted an invalid NAT observation")
    bad_control = [
        control_table.replace("20017", "20018"),
        control_table.replace(" 4500 198.51.100.2", " 4501 198.51.100.2"),
        "",
    ]
    for mapping in bad_control:
        try:
            check_nat(control, "oracle", gateway, router, inside, R, mapping)
        except ValueError:
            continue
        raise AssertionError("accepted an invalid control translation")
    try:
        check_nat(sa, "proto", gateway, router, inside, "30000-30999", table, trace)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted a port outside the translated range")
    print(f"NAT checker: two synthetic positives and {len(bad) + len(bad_control) + 1} rejections passed")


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
    annotation = "sendto(7<UDP:[192.0.2.3:49152->192.0.2.2:4500]>, ...)"
    marker = 'openat(AT_FDCWD, "/vpnrs-audit/ike-udp/{}/192.0.2.3:49152/192.0.2.2:4500/1234", ...)\n'
    pair = marker.format("before") + marker.format("after")
    trace = pair + annotation
    check(client, "proto", gateway, peer, pair)
    bad_traces = [
        annotation, marker.format("before"), pair + pair,
        pair.replace("before", "after"), pair.replace("1234", "5678", 1),
        pair.replace("49152", "49153", 1), pair.replace("49152", "49153"),
        pair + annotation.replace("49152", "49153"),
        pair.replace(gateway, peer), pair.replace(peer, gateway),
    ]
    for bad_trace in bad_traces:
        try:
            check(client, "proto", gateway, peer, bad_trace)
        except ValueError:
            continue
        raise AssertionError("accepted an invalid pre-NAT observation")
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
    print(f"NAT-T checker: three synthetic positives and {len(bad) + len(bad_traces)} rejections passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        selftest()
        nat_selftest()
    elif sys.argv[1:2] == ["nat"] and len(sys.argv) in (8, 9):
        role, gateway, router, inside, ports, table = sys.argv[2:8]
        trace = ""
        if len(sys.argv) == 9:
            with open(sys.argv[8], encoding="utf-8", errors="replace") as f:
                trace = f.read()
        with open(table, encoding="utf-8") as f:
            mappings = f.read()
        try:
            path = check_nat(sys.stdin.read(), role, gateway, router, inside, ports, mappings, trace)
        except ValueError as error:
            sys.exit(f"nat: {error}")
        print(f"nat: verified {role} gateway SA during echo through the router ({path})")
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
        sys.exit("usage: m3-natt-check.py selftest | <oracle|proto> <gateway-ip> <peer-ip> [client-trace]"
                 " | nat <oracle|proto> <gateway-ip> <router-ip> <inside-ip> <first-last> <mappings> [client-log]")
