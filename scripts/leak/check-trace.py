#!/usr/bin/env python3
"""Checks an strace log of one audited test for traffic that leaves the tunnel.

The trace comes from `audit.sh`:

    strace -f -e trace=socket,connect,bind,getsockname,sendto,sendmsg,sendmmsg,openat,ioctl \
           -e signal=none -s 0 -yy

The test opens marker paths that strace records (`/vpnrs-audit/session-begin`,
`/vpnrs-audit/session-end` and `/vpnrs-audit/endpoint/<ip:port>`). Between the session
markers:

- every connect/send destination is an exact printed endpoint, or a loopback port bound
  by this process (seen in a bind, getsockname or socket decoration anywhere in the trace);
- no destination uses port 53, on any address;
- no AF_UNIX connect reaches a resolver socket (systemd-resolved, nscd, varlink);
- no AF_NETLINK or AF_PACKET socket is opened;
- /dev/net/tun and the resolver configuration files are not opened, and no TUNSETIFF.

With `--one-endpoint` (the daemon audit), the trace may hold at most one endpoint
marker. The daemon marks the server each engine reports, once per server it tries on
each connect attempt, so a second marker means a second remote or a second tunnel
generation (a failover, a reconnect or a reauthentication), which this one-window check
does not judge.

Exit status 0 means the trace passed. On failure only the offending line is printed.
`--self-test` checks these rules against synthetic traces.
"""

import ipaddress
import re
import sys

MARKER = "/vpnrs-audit/"
FORBIDDEN_FILES = {
    "/dev/net/tun",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/host.conf",
}
RESOLVER_SOCKETS = re.compile(r"/run/systemd/resolve/|nscd|varlink")
SYSCALL = re.compile(r"^(?:\[pid\s+)?\d+\]?\s+(?:<\.\.\. )?(\w+)[( ]")
OPENAT_PATH = re.compile(r'openat\((?:AT_FDCWD|\d+)(?:<[^>]*>)?, "([^"]*)"')
SOCKADDR_V4 = re.compile(r'sin_port=htons\((\d+)\), sin_addr=inet_addr\("([^"]+)"\)')
SOCKADDR_V6 = re.compile(r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([^"]+)"')
SUN_PATH = re.compile(r'sun_path=(?:@)?"([^"]*)"')
DECORATION = re.compile(r"<(?:UDP|TCP|UDPv6|TCPv6|UDPLITE|UDPLITEv6):\[(.*?)\]>")
DESTINATION_CALLS = {"connect", "sendto", "sendmsg", "sendmmsg"}


class Leak(Exception):
    def __init__(self, reason, line):
        super().__init__(f"{reason}: {line.strip()}")


def split_host_port(text):
    """'127.0.0.1:80' or '[::1]:80' -> (ip_address, port)."""
    host, _, port = text.rpartition(":")
    return ipaddress.ip_address(host.strip("[]")), int(port)


def decorated_ends(line):
    """(local, remote-or-None) pairs from -yy socket decorations such as
    <UDP:[127.0.0.1:5->127.0.0.1:6]>; an inode-only decoration yields nothing."""
    ends = []
    for inner in DECORATION.findall(line):
        local, _, remote = inner.partition("->")
        try:
            ends.append((split_host_port(local), split_host_port(remote) if remote else None))
        except ValueError:
            continue
    return ends


def sockaddrs(line):
    found = [(ipaddress.ip_address(ip), int(port)) for port, ip in SOCKADDR_V4.findall(line)]
    found += [(ipaddress.ip_address(ip), int(port)) for port, ip in SOCKADDR_V6.findall(line)]
    return found


def own_addresses(lines):
    """Local addresses this process bound: from bind and getsockname results and from the
    local end of every socket decoration, anywhere in the trace."""
    own = set()
    for line in lines:
        m = SYSCALL.match(line)
        if m and m.group(1) in ("bind", "getsockname"):
            own.update((ip, port) for ip, port in sockaddrs(line) if port != 0)
        for local, _ in decorated_ends(line):
            if local[1] != 0:
                own.add(local)
    return own


def bound_addresses(lines):
    """Local addresses this process bound explicitly with bind(): its listeners."""
    bound = set()
    for line in lines:
        m = SYSCALL.match(line)
        if m and m.group(1) == "bind":
            bound.update((ip, port) for ip, port in sockaddrs(line) if port != 0)
    return bound


def answers_own_listener(line, dest, bound):
    """True for a send on a loopback connection that one of this process's own loopback
    listeners accepted: a reply to a local client (the CLI proxy), which never leaves
    the host. An outgoing loopback connection has an unbound local port and fails."""
    if not dest[0].is_loopback:
        return False
    for local, remote in decorated_ends(line):
        if remote == dest and local[0].is_loopback and is_own(local, bound):
            return True
    return False


def is_own(dest, own):
    ip, port = dest
    if not ip.is_loopback:
        return False
    for own_ip, own_port in own:
        if own_port == port and (own_ip == ip or own_ip.is_unspecified):
            return True
    return False


def check(lines, one_endpoint=False):
    """Raises Leak for the first offending line; returns the endpoints reached.
    With `one_endpoint`, more than one endpoint marker is out of scope and fails."""
    begin = [i for i, l in enumerate(lines) if f'"{MARKER}session-begin"' in l]
    end = [i for i, l in enumerate(lines) if f'"{MARKER}session-end"' in l]
    if len(begin) != 1 or len(end) != 1 or end[0] < begin[0]:
        raise Leak("expected one session-begin and one later session-end marker", "")
    endpoints = set()
    marks = 0
    for line in lines:
        m = OPENAT_PATH.search(line)
        if m and m.group(1).startswith(MARKER + "endpoint/"):
            marks += 1
            try:
                endpoints.add(split_host_port(m.group(1)[len(MARKER + "endpoint/"):]))
            except ValueError:
                # A hostname endpoint names no address; its lookup is judged below.
                pass
    own = own_addresses(lines)
    bound = bound_addresses(lines)
    reached = set()
    for line in lines[begin[0] + 1 : end[0]]:
        m = SYSCALL.match(line)
        if not m:
            continue
        call = m.group(1)
        if call == "openat":
            path = OPENAT_PATH.search(line)
            if path and path.group(1) in FORBIDDEN_FILES:
                raise Leak("forbidden file opened", line)
        elif call == "ioctl" and "TUNSETIFF" in line:
            raise Leak("TUN interface configured", line)
        elif call == "socket" and ("AF_NETLINK" in line or "AF_PACKET" in line):
            raise Leak("routing or packet socket opened", line)
        elif call in DESTINATION_CALLS:
            sun = SUN_PATH.search(line)
            if sun:
                if RESOLVER_SOCKETS.search(sun.group(1)):
                    raise Leak("resolver socket contacted", line)
                continue
            dests = sockaddrs(line)
            if call != "connect":
                # A send without an address goes to the socket's connected peer.
                dests += [remote for _, remote in decorated_ends(line) if remote]
            for dest in dests:
                ip, port = dest
                if port == 0 and ip.is_unspecified:
                    continue  # AF_UNSPEC-style disconnect
                if port == 53:
                    raise Leak("DNS port contacted", line)
                if dest in endpoints:
                    reached.add(dest)
                elif not is_own(dest, own) and not answers_own_listener(line, dest, bound):
                    raise Leak(f"destination {ip}:{port} is neither an endpoint nor own", line)
    if not endpoints:
        raise Leak("no endpoint marker", "")
    if one_endpoint and marks > 1:
        raise Leak(
            f"out of scope: {marks} endpoint markers; this audit judges one remote and "
            "one tunnel generation per trace",
            "",
        )
    if not reached:
        raise Leak("no traffic to a printed endpoint inside the session", "")
    return reached


def self_test():
    p = "100 "
    begin = p + 'openat(AT_FDCWD</w>, "/vpnrs-audit/session-begin", O_RDONLY|O_CLOEXEC) = -1 ENOENT\n'
    end = p + 'openat(AT_FDCWD</w>, "/vpnrs-audit/session-end", O_RDONLY|O_CLOEXEC) = -1 ENOENT\n'
    endpoint = p + 'openat(AT_FDCWD</w>, "/vpnrs-audit/endpoint/127.0.0.1:4000", O_RDONLY) = -1 ENOENT\n'
    own = p + 'getsockname(3<UDP:[127.0.0.1:5000]>, {sa_family=AF_INET, sin_port=htons(5000), sin_addr=inet_addr("127.0.0.1")}, [16]) = 0\n'
    to = lambda ip, port: (
        p + f'sendto(4<UDP:[127.0.0.1:6000]>, ""..., 60, 0, {{sa_family=AF_INET, sin_port=htons({port}), '
        f'sin_addr=inet_addr("{ip}")}}, 16) = 60\n'
    )
    good = [to("127.0.0.1", 4000), to("127.0.0.1", 5000),
            p + 'sendto(4<UDP:[127.0.0.1:6000->127.0.0.1:4000]>, ""..., 60, 0, NULL, 0) = 60\n']
    bad = {
        "inner address": to("10.99.0.1", 7),
        "unbound loopback port": to("127.0.0.1", 5001),
        "loopback resolver": to("127.0.0.53", 53),
        "connected to port 53": p + 'sendto(4<UDP:[10.0.0.2:6000->10.0.0.1:53]>, ""..., 60, 0, NULL, 0) = 60\n',
        "resolver socket": p + 'connect(6<UNIX-STREAM:[1]>, {sa_family=AF_UNIX, sun_path="/run/systemd/resolve/io.systemd.Resolve"}, 42) = 0\n',
        "nscd socket": p + 'connect(6<UNIX-STREAM:[1]>, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 23) = 0\n',
        "netlink": p + "socket(AF_NETLINK, SOCK_RAW|SOCK_CLOEXEC, NETLINK_ROUTE) = 7<NETLINK:[1]>\n",
        "packet": p + "socket(AF_PACKET, SOCK_RAW, 768) = 7<PACKET:[1]>\n",
        "tun": p + 'openat(AT_FDCWD</w>, "/dev/net/tun", O_RDWR) = -1 ENOENT\n',
        "resolv.conf": p + 'openat(AT_FDCWD</w>, "/etc/resolv.conf", O_RDONLY|O_CLOEXEC) = 3</etc/resolv.conf>\n',
        "hosts": p + 'openat(AT_FDCWD</w>, "/etc/hosts", O_RDONLY|O_CLOEXEC) = 3</etc/hosts>\n',
        "tunsetiff": p + "ioctl(5</dev/net/tun>, TUNSETIFF, 0x7f) = 0\n",
    }
    base = [endpoint, own, begin] + good
    check(base + [end])
    for name, line in bad.items():
        try:
            check(base + [line, end])
        except Leak:
            continue
        sys.exit(f"self-test: {name} was not caught")
    # Outside the session window nothing is checked.
    check([endpoint, own, bad["inner address"], begin] + good + [end, bad["netlink"]])
    for name, lines in {
        "missing markers": [endpoint] + good,
        "no endpoint traffic": [endpoint, own, begin, to("127.0.0.1", 5000), end],
    }.items():
        try:
            check(lines)
        except Leak:
            continue
        sys.exit(f"self-test: {name} was not caught")
    # A reply on a connection accepted by an own loopback listener is allowed; the same
    # send from an unbound (outgoing) local port is not.
    listen = p + 'bind(7<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(15017), sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n'
    reply = lambda local: (
        p + f'sendto(8<TCP:[127.0.0.1:{local}->127.0.0.1:36858]>, ""..., 13, MSG_NOSIGNAL, NULL, 0) = 13\n'
    )
    check([endpoint, own, listen, begin] + good + [reply(15017), end])
    try:
        check([endpoint, own, listen, begin] + good + [reply(41000), end])
    except Leak:
        pass
    else:
        sys.exit("self-test: an outgoing loopback connection was not caught")
    # A hostname endpoint names no address: its lookup is the violation reported.
    hostname = p + 'openat(AT_FDCWD</w>, "/vpnrs-audit/endpoint/peer.example:51820", O_RDONLY) = -1 ENOENT\n'
    try:
        check([hostname, own, begin, to("192.0.2.53", 53), end])
    except Leak as e:
        if "DNS port contacted" not in str(e):
            sys.exit(f"self-test: hostname endpoint reported {e}")
    else:
        sys.exit("self-test: hostname endpoint lookup was not caught")
    # The daemon audit's scope: one endpoint marker, so one remote and one generation.
    check([endpoint, endpoint, own, begin] + good + [end])
    check([endpoint, own, begin] + good + [end], one_endpoint=True)
    try:
        check([endpoint, endpoint, own, begin] + good + [end], one_endpoint=True)
    except Leak as e:
        if "out of scope" not in str(e):
            sys.exit(f"self-test: a second endpoint marker reported {e}")
    else:
        sys.exit("self-test: a second endpoint marker was not caught with --one-endpoint")
    print(f"check-trace self-test: PASS ({len(bad)} violations caught)")


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return
    args = sys.argv[1:]
    one_endpoint = args[:1] == ["--one-endpoint"]
    if one_endpoint:
        args = args[1:]
    if len(args) != 1:
        sys.exit("usage: check-trace.py [--one-endpoint] <trace> | --self-test")
    with open(args[0], encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    try:
        reached = check(lines, one_endpoint)
    except Leak as e:
        sys.exit(f"LEAK {e}")
    print("trace clean; endpoints reached: " + ", ".join(f"{ip}:{port}" for ip, port in sorted(reached, key=str)))


if __name__ == "__main__":
    main()
