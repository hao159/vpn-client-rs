"""One local stock ocserv session. No remote address, user or credential inputs."""

from collections import Counter
import contextlib
import ipaddress
import os
from pathlib import Path
import secrets
import signal
import socket
import socketserver
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time

LAB = Path("/run/lab")
SERVICE = "192.0.2.7"
SERVICE6 = "2001:db8:7::7"
LEASES = ipaddress.ip_network("10.217.0.0/24")
LEASES6 = ipaddress.ip_network("fd6e:217:50::/48")
DISJOINT = sys.argv[-1:] == ["--disjoint"]
DUAL = DISJOINT or sys.argv[-1:] == ["--dual"]
BLACKHOLE = sys.argv[-1:] == ["--blackhole"]
RECOVERY = BLACKHOLE or sys.argv[-1:] == ["--recovery"]
MODE = sys.argv[-1:] if DUAL or RECOVERY else []
USER = "fixture"
CASE = "stock_ocserv_dual_stack_echo" if DUAL else "stock_ocserv_ipv4_echo"
STAGES = ("configured", "connected", "policy", "dns", "tcp connected", "tcp written",
          "tcp read", "tcp", "udp bound", "udp sent", "udp", "disconnected")
if DUAL:
    STAGES = STAGES[:-1] + ("ipv6",) + STAGES[4:-1] + ("after idle",) + STAGES[-4:]
if DISJOINT:
    CASE = "stock_ocserv_disjoint_ipv6"
    STAGES = ("configured", "disjoint ipv6 refused")
if RECOVERY:
    # Data checks before the break, the reconnect, then the same checks again.
    CASE = "stock_ocserv_blackhole_recovery" if BLACKHOLE else "stock_ocserv_managed_recovery"
    STAGES = (STAGES[:-1] + ("reconnecting", "reconnected", "same policy", "old socket closed")
              + STAGES[3:-1] + STAGES[-1:])
# Gateway port the Rust client uses in recovery mode: a relay to ocserv.
RELAY_PORT = 8444
ERRORS = ("metadata", "split policy", "CONNECT refused", "TLS handshake",
          "stack closed", "stack refused or reset", "stack connect timeout", "address family",
          "address in use", "datagram truncated", "other stack error", "session unavailable",
          "connection reset", "not connected", "broken pipe", "short read", "other I/O error",
          "DNS timeout", "DNS no records", "DNS failure", "DNS mismatch", "TCP timeout",
          "driver panic", "driver exited", "invalid record", "unsupported record", "record limit",
          "transport interrupted", "peer closed", "peer silent", "other warning", "session ended",
          "RNG", "TCP payload mismatch", "short UDP send", "UDP reply mismatch", "UDP timeout",
          "policy changed", "old socket open")
COUNTERS = ("source rejected", "dns", "tcp accepted", "tcp read", "tcp", "udp",
            "peer timeout", "peer reset", "peer error")


def require(condition):
    if not condition:
        raise RuntimeError("fixture check failed")


def stage(name):
    print("ocserv lab:", name, flush=True)


def quiet(*cmd, data=b""):
    # The caller only sees a status. Do not forward raw tool diagnostics.
    sp.run(cmd, input=data, stdout=sp.DEVNULL, stderr=sp.DEVNULL, check=True, timeout=15)


def pki(path):
    # CA and leaf keys are generated after the network-isolated container starts.
    quiet("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
          "-subj", "/CN=One-use ocserv lab CA", "-keyout", path / "ca.key",
          "-out", path / "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE",
          "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    quiet("openssl", "req", "-newkey", "rsa:2048", "-nodes",
          "-subj", "/CN=ocserv.test", "-keyout", path / "server.key",
          "-out", path / "request.pem")
    (path / "extensions").write_text(
        "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:ocserv.test\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    quiet("openssl", "x509", "-req", "-in", path / "request.pem", "-days", "1",
          "-CA", path / "ca.pem", "-CAkey", path / "ca.key", "-CAcreateserial",
          "-extfile", path / "extensions", "-out", path / "server.pem")
    quiet("openssl", "verify", "-CAfile", path / "ca.pem", "-verify_hostname",
          "ocserv.test", "-purpose", "sslserver", path / "server.pem")
    quiet("openssl", "x509", "-in", path / "ca.pem", "-outform", "DER",
          "-out", path / "ca.der")
    for name in ["ca.pem", "ca.der"]:
        (path / name).chmod(0o644)


def dns_reply(data):
    # Only echo.test IN A/AAAA. No upstream resolver.
    require(len(data) >= 12 and data[4:6] == b"\0\1")
    question = b"\x04echo\x04test\0"
    end = 12 + len(question)
    require(data[12:end].lower() == question and data[end+2:end+4] == b"\0\1")
    kind = int.from_bytes(data[end:end+2], "big")
    require(kind in (1, 28))
    answer = b""
    if kind == 1 or DUAL:
        ip = ipaddress.ip_address(SERVICE if kind == 1 else SERVICE6).packed
        answer = struct.pack("!HHHIH", 0xc00c, kind, 1, 30, len(ip)) + ip
    header = data[:2] + struct.pack("!5H", 0x8180, 1, int(bool(answer)), 0, 0)
    return header + data[12:end+4] + answer


class Tcp6(socketserver.TCPServer):
    address_family = socket.AF_INET6


class Udp6(socketserver.UDPServer):
    address_family = socket.AF_INET6


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.respond()
        except TimeoutError:
            self.server.counts["peer timeout"] += 1
        except (ConnectionResetError, BrokenPipeError):
            self.server.counts["peer reset"] += 1
        except Exception:
            self.server.counts["peer error"] += 1

    def respond(self):
        # A direct kernel connection cannot pass: only VPN lease sources count.
        source = self.client_address[0]
        network = LEASES6 if self.server.address_family == socket.AF_INET6 else LEASES
        if ipaddress.ip_address(source) not in network:
            self.server.counts["source rejected"] += 1
            return
        if isinstance(self.request, tuple):
            data, sock = self.request
            if self.server.server_address[1] == 53:
                payload, label = dns_reply(data), "dns"
            else:
                require(len(data) == 32)
                payload, label = data, "udp"
            require(sock.sendto(payload, self.client_address) == len(payload))
        else:
            self.server.counts["tcp accepted"] += 1
            self.request.settimeout(5)
            # A stream read can be short even with MSG_WAITALL (in particular
            # Python timeout mode uses a nonblocking socket).
            payload = bytearray()
            while len(payload) < 32:
                part = self.request.recv(32 - len(payload))
                require(part)
                payload.extend(part)
            self.server.counts["tcp read"] += 1
            self.request.sendall(payload)
            label = "tcp"
        self.server.seen[label, source] += 1
        self.server.counts[label] += 1


def single_cookie(raw):
    cookie = raw.removesuffix(b"\n")
    require(1 <= len(cookie) <= 4096)
    require(all(33 <= b <= 126 and b not in b'",;\\' for b in cookie))
    return cookie


def login_failure(stderr):
    # Some diagnostics include secrets. Only return fixed classifications.
    text = stderr.lower()
    for category, fragments in (
        ("client option", (b"unrecognized option", b"unknown option")),
        ("certificate verification", (b"failed verification", b"certificate verify failed",
                                      b"failed to load ca", b"certificate validation failed")),
        ("TLS handshake", (b"ssl negotiation failed", b"tls handshake", b"ssl connection failure")),
        ("loopback transport", (b"connection refused", b"failed to connect", b"getaddrinfo")),
        ("login form", (b"failed to obtain", b"login failed", b"authentication failed",
                        b"failed to complete authentication", b"stdin")),
    ):
        if any(fragment in text for fragment in fragments):
            return category
    return "unclassified client error"


def verify_result(result, emit=True):
    # Retain only markers from our fixed allowlist. Never print arbitrary
    # subprocess output, Rust panic data or login diagnostics.
    allowed = {("fixture: " + s).encode(): s for s in STAGES}
    allowed.update({("fixture error: " + e).encode(): "error: " + e for e in ERRORS})
    lines = result.stderr.splitlines()
    require(all(line in allowed for line in lines if line.startswith((b"fixture:", b"fixture error:"))))
    completed = [allowed[line] for line in lines if line in allowed]
    if emit:
        for marker in completed:
            stage(marker)
    require(result.returncode == 0 and completed == list(STAGES))
    require(result.stdout.count(b"running 1 test\n") == 1)
    require(result.stdout.count(b"test result: ok. 1 passed; 0 failed; 0 ignored;") == 1)


def verify_sources(result, seen, multicast):
    # Nothing from the child except fixed markers and aggregate counts is
    # printed. Compare sources privately with the exact negotiated leases.
    lines = result.stderr.splitlines()
    leases = [line.removeprefix(b"lab-lease: ").decode("ascii") for line in lines
              if line.startswith(b"lab-lease: ")]
    require(len(leases) == (2 if DUAL else 1))
    require(ipaddress.ip_address(leases[0]) in LEASES)
    rounds = 2 if RECOVERY else 1
    expected = Counter({("tcp", leases[0]): rounds, ("udp", leases[0]): rounds,
                        ("dns", leases[-1]): 2 * rounds})
    if DUAL:
        require(ipaddress.ip_address(leases[1]) in LEASES6)
        expected.update({("tcp", leases[1]): 1, ("udp", leases[1]): 2})
    require(seen == expected)
    drops = lines.count(b"lab-inbound-drop")
    require(not drops or (DUAL and multicast is not None and drops <= multicast))
    return drops


def multicast_count():
    # Only the aggregate counter inside the one-session network namespace.
    # Never inspect individual IP packets or collect server traces.
    try:
        data = Path("/proc/net/snmp6").read_text().splitlines()
        return int(dict(line.split() for line in data)["Ip6OutMcastPkts"])
    except (OSError, KeyError, ValueError):
        return None


def cookie_frame(cookie):
    # The Rust test reads a 2-byte big-endian length, then the cookie.
    require(1 <= len(cookie) <= 4096)
    return struct.pack("!H", len(cookie)) + cookie


class Relay:
    """Loopback TCP relay to ocserv. It never reads TLS; `reset` aborts the client
    side of every open connection with a TCP reset, as a middlebox dropping the
    stream would, and `blackhole` keeps it open but silent, as a dead path
    would. Only connection counts are kept."""

    def __init__(self):
        self.listener = socket.create_server(("127.0.0.1", RELAY_PORT))
        self.lock = threading.Lock()
        self.connections = []
        self.silent = []
        self.accepted = 0
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            upstream = socket.create_connection(("127.0.0.1", 8443), timeout=5)
            upstream.settimeout(None)
            aborted, silenced = threading.Event(), threading.Event()
            reader = threading.Thread(target=self.pump,
                                      args=(client, upstream, aborted, silenced), daemon=True)
            writer = threading.Thread(target=self.pump,
                                      args=(upstream, client, aborted, silenced), daemon=True)
            with self.lock:
                self.accepted += 1
                self.connections.append((client, upstream, reader, aborted, silenced))
            reader.start()
            writer.start()

    @staticmethod
    def pump(source, sink, aborted, silenced):
        try:
            while data := source.recv(65536):
                # A silenced connection still accepts the client's bytes, so its
                # writes succeed, but nothing crosses in either direction.
                if not silenced.is_set():
                    sink.sendall(data)
        except OSError:
            pass
        finally:
            # Pass an orderly end on, except while `reset` aborts the connection
            # or after `blackhole`: a silent path signals nothing.
            if not aborted.is_set() and not silenced.is_set():
                with contextlib.suppress(OSError):
                    sink.shutdown(socket.SHUT_WR)

    def reset(self):
        with self.lock:
            connections, self.connections = self.connections, []
        for client, upstream, reader, aborted, _ in connections:
            aborted.set()
            with contextlib.suppress(OSError):
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                # SHUT_RD sends nothing but wakes the blocked reader, so the close
                # below drops the last reference and the kernel sends the reset.
                client.shutdown(socket.SHUT_RD)
            reader.join(2)
            with contextlib.suppress(OSError):
                client.close()
            with contextlib.suppress(OSError):
                upstream.shutdown(socket.SHUT_RDWR)
        return len(connections)

    def blackhole(self):
        with self.lock:
            connections, self.connections = self.connections, []
        for client, upstream, _, _, silenced in connections:
            silenced.set()
            # The client sees nothing. Only the gateway side ends, so ocserv
            # releases the session and its lease at once instead of waiting
            # for its own dead-peer timeout.
            with contextlib.suppress(OSError):
                upstream.shutdown(socket.SHUT_RDWR)
            # Held open until the fixture exits; closing it would send a FIN.
            self.silent.append(client)
        return len(connections)

    def close(self):
        self.listener.close()


def stock_login(password):
    # This fixture has exactly one auth method: a local password. Do not
    # advertise an external browser we do not have. OpenConnect 9.12 with
    # HPKE can otherwise output a private-key bundle instead of one cookie.
    login = sp.run([
        "openconnect", "--protocol=anyconnect", "--cookieonly", "--non-inter",
        "--no-external-auth",
        "--no-proxy", "--no-dtls", *([] if DUAL else ["--disable-ipv6"]), "--passwd-on-stdin",
        "--user=" + USER, "--no-system-trust", "--cafile=/run/lab/ca.pem",
        "--resolve=ocserv.test:127.0.0.1", "https://ocserv.test:8443",
    ], input=password, stdout=sp.PIPE, stderr=sp.PIPE, timeout=15)
    if login.returncode:
        stage("OpenConnect failed: " + login_failure(login.stderr))
        raise RuntimeError("login failed")
    try:
        return single_cookie(login.stdout)
    except RuntimeError:
        stage("OpenConnect succeeded but output is not one opaque cookie")
        raise


def supervise_recovery(cookie, password, relay):
    # Each cookie request gets a fresh stock login; one break is allowed. The
    # child's stderr is kept for the fixed-marker check and never printed.
    child = sp.Popen(["/fixture/live_ocserv", "--exact", "--ignored", "--nocapture", CASE],
                     stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE,
                     env={"VPNRS_OCSERV_FIXTURE": "1"})
    stdout = []
    reader = threading.Thread(target=lambda: stdout.append(child.stdout.read()), daemon=True)
    reader.start()
    timer = threading.Timer(55, child.kill)
    timer.start()
    stderr = bytearray()
    resets = logins = 0
    try:
        child.stdin.write(cookie_frame(cookie))
        child.stdin.flush()
        del cookie
        for line in child.stderr:
            stderr.extend(line)
            if line == b"lab-break-transport\n" and not resets:
                if BLACKHOLE:
                    resets = relay.blackhole()
                    stage(f"relay silenced {resets} connection(s)")
                else:
                    resets = relay.reset()
                    stage(f"relay reset {resets} connection(s)")
            elif line == b"lab-cookie-request\n" and not logins:
                logins += 1
                stage("stock OpenConnect login for a fresh cookie")
                child.stdin.write(cookie_frame(stock_login(password)))
                child.stdin.flush()
                stage("fresh cookie issued")
        child.wait()
    finally:
        timer.cancel()
        with contextlib.suppress(OSError):
            child.stdin.close()
        if child.poll() is None:
            child.kill()
            child.wait()
        reader.join(5)
    require(resets == 1 and logins == 1)
    return sp.CompletedProcess(child.args, child.returncode, b"".join(stdout), bytes(stderr))


def exercise():
    require(os.getuid() == 33 and os.getgid() == 33)
    password = sys.stdin.buffer.read(128)
    require(len(password) == 49 and password.endswith(b"\n"))
    stage("stock OpenConnect login")
    cookie = stock_login(password)
    if not RECOVERY:
        del password
    stage("one-use cookie issued")
    seen = Counter()
    counts = Counter()
    services = [(socketserver.TCPServer, SERVICE, 18080), (socketserver.UDPServer, SERVICE, 18080)]
    if DUAL:
        services.extend([(Tcp6, SERVICE6, 18080), (Udp6, SERVICE6, 18080), (Udp6, SERVICE6, 53)])
    else:
        services.append((socketserver.UDPServer, SERVICE, 53))
    with contextlib.ExitStack() as stack:
        for server, address, port in services:
            sock = stack.enter_context(server((address, port), Handler))
            sock.seen = seen
            sock.counts = counts
            thread = threading.Thread(target=sock.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            stack.callback(sock.shutdown)
        before = multicast_count()
        if RECOVERY:
            relay = Relay()
            stack.callback(relay.close)
            result = supervise_recovery(cookie, password, relay)
            del password
            stage(f"relay connections: {relay.accepted}")
            require(relay.accepted == 2)
        else:
            result = sp.run(["/fixture/live_ocserv", "--exact", "--ignored", "--nocapture", CASE],
                            input=cookie, stdout=sp.PIPE, stderr=sp.PIPE,
                            timeout=55 if DUAL else 25, env={"VPNRS_OCSERV_FIXTURE": "1"})
        del cookie
        after = multicast_count()
        if before is None or after is None:
            stage("IPv6 multicast counter unavailable")
        else:
            stage("IPv6 multicast observed" if after > before else "no IPv6 multicast observed")
        if result.returncode < 0:
            stage("Rust terminated by signal")
        elif b"panicked at" in result.stderr:
            stage("Rust panic or failed assertion")
    stage("lease-source service counts: " + ", ".join(f"{key}={counts[key]}" for key in COUNTERS))
    verify_result(result)
    require(not any(counts[key] for key in ("source rejected", "peer timeout", "peer reset", "peer error")))
    if DISJOINT:
        require(not seen and not counts.total())
        require(not any(line.startswith((b"lab-lease:", b"lab-inbound-drop"))
                        for line in result.stderr.splitlines()))
        stage("disjoint IPv6 policy refused with no application requests")
        return
    multicast = None if before is None or after is None else after - before
    drops = verify_sources(result, seen, multicast)
    stage(f"verified negotiated sources; inbound drops: {drops}")
    stage("dual IPv4/IPv6 echoes and IPv6 DNS" if DUAL else
          "IPv4 echoes and DNS before and after a silent path" if BLACKHOLE else
          "IPv4 echoes and DNS before and after recovery" if RECOVERY else
          "IPv4 echoes and IPv4 DNS")


def listening():
    return any(line.split()[1] == "0100007F:20FB" and line.split()[3] == "0A"
               for line in Path("/proc/net/tcp").read_text().splitlines()[1:])


def only_loopback():
    return {name for _, name in socket.if_nameindex()} == {"lo"}


def fixture():
    require(os.getuid() == 0 and only_loopback() and not listening())
    require(Path("/dev/net/tun").is_char_device())
    require(Path("/proc/sys/net/ipv6/conf/default/disable_ipv6").read_text().strip() == ("0" if DUAL else "1"))
    LAB.mkdir()
    LAB.chmod(0o755)
    stage("ephemeral TLS fixtures")
    pki(LAB)
    password = secrets.token_hex(24).encode() + b"\n"
    quiet("ocpasswd", "-c", LAB / "users", USER, data=password)
    quiet("ip", "addr", "add", SERVICE + "/32", "dev", "lo")
    if DUAL:
        stage("isolated dual-stack service addresses")
        quiet("ip", "-6", "addr", "add", SERVICE6 + "/128", "dev", "lo", "nodad")
    stage("stock server configuration")
    quiet("ocserv", "-t", "-c", "/fixture/ocserv.conf")
    server = sp.Popen(["ocserv", "-f", "-c", "/fixture/ocserv.conf"],
                      stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    try:
        for _ in range(100):
            require(server.poll() is None)
            if listening():
                break
            time.sleep(0.1)
        require(listening())
        # OpenConnect, echo responders and the Rust test run without privileges
        # and as a user distinct from both root and the ocserv worker.
        sp.run([sys.executable, "-I", "-B", __file__, "--exercise", *MODE], check=True,
               user=33, group=33, extra_groups=[], input=password,
               timeout=80 if DUAL or RECOVERY else 45,
               env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/tmp"})
        require(server.poll() is None)
    finally:
        stage("shutting down stock server")
        server.terminate()
        try:
            require(server.wait(timeout=10) in (0, -signal.SIGTERM))
        except sp.TimeoutExpired:
            server.kill()
            server.wait()
            raise
        require(not listening() and only_loopback())
    stage("PASS: server stopped, tunnel removed")


def preflight():
    # Local: generate and validate public PKI shape; never open a listener or
    # issue credentials. Confirm the parser refuses mixed stdout and zero tests.
    with tempfile.TemporaryDirectory() as root:
        pki(Path(root))
        require((Path(root) / "ca.der").stat().st_size > 0)
    require(single_cookie(b"fixture-token==\n") == b"fixture-token==")
    require(login_failure(b"untrusted output") == "unclassified client error")
    require(login_failure(b"failed verification: arbitrary value") == "certificate verification")
    for invalid in [b"", b"one\ntwo\n", b"login value", b"a" * 4097, b"bad;value",
                    b"openconnect_strapkey=synthetic; webvpn=synthetic\n"]:
        try:
            single_cookie(invalid)
        except RuntimeError:
            continue
        raise RuntimeError("invalid fixture output accepted")
    passed = b"running 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n"
    markers = b"".join(("fixture: " + s + "\n").encode() for s in STAGES)
    verify_result(sp.CompletedProcess([], 0, passed, markers), emit=False)
    for rc, out, err in [(0, b"running 0 tests\n", markers),
                         (0, passed, b""), (1, passed, markers),
                         (0, passed, markers.replace(("fixture: " + STAGES[-1] + "\n").encode(), b"")),
                         (0, passed, markers + b"fixture error: driver exited\n"),
                         (0, passed, markers + b"fixture error: other unrecognized marker\n"),
                         (0, passed, markers + b"fixture error: invalid record\n")]:
        try:
            verify_result(sp.CompletedProcess([], rc, out, err), emit=False)
        except RuntimeError:
            continue
        raise RuntimeError("incomplete Rust evidence accepted")
    # The TCP peer must collect segmented requests without accepting a
    # short echo, and must count only simulated lease sources.
    from types import SimpleNamespace
    from unittest.mock import Mock
    peer = SimpleNamespace(counts=Counter(), seen=Counter(), address_family=socket.AF_INET)
    stream = Mock()
    stream.recv.side_effect = [b"x" * 12, b"y" * 20]
    Handler(stream, ("10.217.0.2", 1234), peer)
    stream.sendall.assert_called_once_with(b"x" * 12 + b"y" * 20)
    require(peer.counts["tcp"] == 1)
    short = Mock()
    short.recv.side_effect = [b"x", b""]
    Handler(short, ("10.217.0.2", 1234), peer)
    short.sendall.assert_not_called()
    require(peer.counts["peer error"] == 1 and peer.counts["tcp"] == 1)
    Handler(short, ("127.0.0.1", 1234), peer)
    require(peer.counts["source rejected"] == 1 and peer.counts["tcp accepted"] == 2)
    for kind in (1, 28):
        query = b"\x12\x34\x01\x00\x00\x01" + bytes(6) + b"\x04echo\x04test\0" + struct.pack("!HH", kind, 1)
        reply = dns_reply(query)
        require(reply[:2] == query[:2] and reply[7] == int(kind == 1 or DUAL))
        if kind == 1 or DUAL:
            require(reply.endswith(ipaddress.ip_address(SERVICE if kind == 1 else SERVICE6).packed))

    require(cookie_frame(b"abc") == b"\0\3abc")
    for invalid in (b"", b"a" * 4097):
        try:
            cookie_frame(invalid)
        except RuntimeError:
            continue
        raise RuntimeError("invalid cookie frame accepted")
    v4, v6 = "10.217.0.2", "fd6e:217:50::17"
    leases = f"lab-lease: {v4}\n"
    rounds = 2 if RECOVERY else 1
    seen = Counter({("tcp", v4): rounds, ("udp", v4): rounds,
                    ("dns", v6 if DUAL else v4): 2 * rounds})
    if DUAL:
        leases += f"lab-lease: {v6}\n"
        seen.update({("tcp", v6): 1, ("udp", v6): 2})
    result = sp.CompletedProcess([], 0, passed, leases.encode())
    require(verify_sources(result, seen, 0) == 0)
    for changed, source, drops in [(leases, seen - Counter({("udp", v4): 1}), 0),
                                   (leases.replace(v4, "10.217.0.3"), seen, 0),
                                   (leases + "lab-inbound-drop\n", seen, 0)]:
        try:
            verify_sources(sp.CompletedProcess([], 0, passed, changed.encode()), source, drops)
        except RuntimeError:
            continue
        raise RuntimeError("invalid lease evidence accepted")
    stage("preflight PASS (no gateway run)")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        if sys.argv[1:] == ["--preflight", *MODE]:
            preflight()
        elif not Path("/.dockerenv").exists() or Path(__file__) != Path("/fixture/lab.py"):
            raise RuntimeError("only the isolated fixture can run live")
        elif sys.argv[1:] == ["--exercise", *MODE]:
            exercise()
        elif sys.argv[1:] == MODE:
            fixture()
        else:
            raise RuntimeError("invalid fixture context")
    except Exception:
        # Never echo the exception: external process failures can contain secrets.
        sys.exit("ocserv lab: FAILED after the last reported stage")
