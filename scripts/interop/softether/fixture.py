"""Only inside the disposable, networkless SoftEther 5.2.5192 image."""
import contextlib
import os
import secrets
import socket
import ssl
import struct
import subprocess as sp
import sys
import threading
import time
from pathlib import Path

# No argument: two one-shot clients. --recovery: a relay resets the managed
# client's connection. --blackhole: the relay goes silent without closing it.
MODE = sys.argv[1] if len(sys.argv) == 2 else ""
RELAY_PORT = 5556
# A stock per-user setting ("MAC:" in the user note) fixes the in-process
# virtual MAC, so SecureNAT's DHCP returns the same lease on reconnect.
PINNED_MAC = "CA-5E-00-00-00-01"


def stage(label):
    print(label, flush=True)


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def run(*args):
    return sp.run(args, timeout=20, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode


def listening():
    try:
        with socket.create_connection(("127.0.0.1", 5555), timeout=1):
            return True
    except OSError:
        return False


def certs():
    def openssl(*args):
        require(run("openssl", *args) == 0, "ephemeral certificate generation")

    openssl("req", "-new", "-x509", "-days", "1", "-newkey", "rsa:2048", "-noenc",
            "-subj", "/CN=Ephemeral CA", "-keyout", "issuer.key", "-out", "issuer.crt",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for serial, name in enumerate(["server", "one", "two"], 2):
        openssl("req", "-new", "-newkey", "rsa:2048", "-noenc", "-subj", f"/CN={name}.test",
                "-keyout", f"{name}.key", "-out", "tmp.csr")
        eku = "serverAuth" if name == "server" else "clientAuth"
        Path("leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                    f"extendedKeyUsage={eku}\n"
                                    f"subjectAltName=DNS:{name}.test\n")
        openssl("x509", "-req", "-in", "tmp.csr", "-CA", "issuer.crt", "-CAkey", "issuer.key",
                "-days", "1", "-set_serial", str(serial), "-extfile", "leaf.ext", "-out", f"{name}.crt")
        openssl("verify", "-x509_strict", "-purpose", "sslserver" if name == "server" else "sslclient",
                "-verify_hostname", f"{name}.test", "-CAfile", "issuer.crt", f"{name}.crt")
    Path("issuer.key").unlink()


class Relay:
    """Loopback TCP relay to the stock listener. It never reads TLS. `reset`
    aborts the client side of every open connection with a TCP reset, and
    `blackhole` keeps it open but forwards nothing. Only counts are kept."""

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
            upstream = socket.create_connection(("127.0.0.1", 5555), timeout=5)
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
                # A silenced connection still takes the client's bytes, so its
                # writes succeed, but nothing crosses in either direction.
                if not silenced.is_set():
                    sink.sendall(data)
        except OSError:
            pass
        finally:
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
                # SHUT_RD wakes the blocked reader; the close then sends the reset.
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
            # Only the gateway side ends, so the server frees the session at
            # once. The client sees nothing; its side stays open until exit.
            with contextlib.suppress(OSError):
                upstream.shutdown(socket.SHUT_RDWR)
            self.silent.append(client)
        return len(connections)

    def close(self):
        self.listener.close()
        for client in self.silent:
            with contextlib.suppress(OSError):
                client.close()


def consume(case, relay):
    """Runs one ignored test. With a relay, breaks it once on the test's marker.
    The test's output is kept only for the fixed phase markers."""
    child = sp.Popen(["/fixture/consumer", "--ignored", "--exact", case, "--nocapture"],
                     env={"VPNRS_STOCK_SSTP": "1"}, stdin=sp.DEVNULL,
                     stdout=sp.PIPE, stderr=sp.PIPE)
    out = []
    reader = threading.Thread(target=lambda: out.append(child.stdout.read()), daemon=True)
    reader.start()
    timer = threading.Timer(230 if MODE == "--blackhole" else 85, child.kill)
    timer.start()
    stderr = bytearray()
    breaks = 0
    try:
        for line in child.stderr:
            stderr.extend(line)
            if relay is not None and line == b"lab-break-transport\n" and not breaks:
                breaks = relay.blackhole() if MODE == "--blackhole" else relay.reset()
                stage(f"relay {'silenced' if MODE == '--blackhole' else 'reset'} {breaks} connection(s)")
        child.wait()
    finally:
        timer.cancel()
        if child.poll() is None:
            child.kill()
            child.wait()
        reader.join(5)
    if relay is not None:
        require(breaks == 1, "one relayed connection broken")
    return child.returncode, b"".join(out), bytes(stderr)


def exercise():
    admin = secrets.token_hex(16)
    hub_admin = secrets.token_hex(16)

    def cmd(verb, *args, hub=False, initialize=False):
        # /HUB selects hub-level authentication, not the server's password.
        password = hub_admin if hub else admin
        switches = [] if initialize else [f"/PASSWORD:{password}"]
        if hub:
            switches.append("/HUB:FIXTURE")
        rc = run("/stock/vpncmd", "127.0.0.1:5555", "/SERVER", *switches, "/CMD", verb, *args)
        require(rc == 0, "stock setup: " + verb)
        stage("configured: " + verb)

    cmd("ServerPasswordSet", admin, initialize=True)
    cmd("ServerCertSet", "/LOADCERT:/tmp/fixture/server.crt", "/LOADKEY:/tmp/fixture/server.key")
    cmd("ProtoOptionsSet", "SSTP", "/NAME:Enabled", "/VALUE:yes")
    cmd("HubCreate", "FIXTURE", "/PASSWORD:" + hub_admin)
    cmd("SecureNatEnable", hub=True)
    for name in ("one", "two"):
        note = "MAC:" + PINNED_MAC if MODE and name == "one" else "none"
        cmd("UserCreate", name, "/GROUP:none", "/REALNAME:none", "/NOTE:" + note, hub=True)
        cmd("UserCertSet", name, f"/LOADCERT:/tmp/fixture/{name}.crt", hub=True)
        # In a recovery mode user one is the managed client behind the relay.
        profile = "managed" if MODE and name == "one" else name
        port = RELAY_PORT if profile == "managed" else 5555
        Path(f"{profile}.toml").write_text(f'''protocol = "sstp"
[sstp]
endpoint = "127.0.0.1:{port}"
gateway_name = "server.test"
gateway_ca_file = "issuer.crt"
eap_identity = "{name}@FIXTURE"
eap_server_name = "server.test"
eap_ca_file = "issuer.crt"
cert_file = "{name}.crt"
key_file = "{name}.key"
routes = ["192.168.30.0/24"]
''')
    context = ssl.create_default_context(cafile="issuer.crt")
    with socket.create_connection(("127.0.0.1", 5555), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname="server.test") as conn:
            require(conn.getpeercert(True) == ssl.PEM_cert_to_DER_cert(Path("server.crt").read_text()), "TLS leaf")
    stage("verified: TLS server certificate")
    if MODE:
        case = "softether_blackhole_recovery" if MODE == "--blackhole" else "softether_managed_recovery"
        expected = ["profile", "negotiated", "managed", "echo", "reconnected", "same policy",
                    "old socket closed", "echo", "disconnected"]
        relay = Relay()
        try:
            returncode, stdout, stderr = consume(case, relay)
        finally:
            relay.close()
        stage(f"relay connections: {relay.accepted}")
        require(relay.accepted == 2, "exactly one reconnect through the relay")
    else:
        expected = ["profile", "negotiated", "profile", "negotiated", "forward", "return", "disconnected"]
        returncode, stdout, stderr = consume("softether_client_pair", None)
    lines = stderr.splitlines()
    seen = [line[len(b"phase: "):].decode() for line in lines if line.startswith(b"phase: ")]
    for phase in seen:
        stage("Rust: " + phase)
    # Event kinds and fixed warning reasons only; printed when the check fails.
    for line in lines:
        if line.startswith(b"lab-inbound-drops: "):
            stage("Rust " + line.decode("ascii", "replace"))
        if line.startswith(b"event: "):
            stage("Rust " + line.decode("ascii", "replace"))
    require(returncode == 0 and seen == expected and
            stdout.count(b"test result: ok. 1 passed; 0 failed; 0 ignored;") == 1,
            "public client test incomplete")


def main():
    os.umask(0o077)
    require(MODE in ("", "--recovery", "--blackhole") and len(sys.argv) <= 2, "usage")
    require(Path.cwd() == Path("/tmp") and os.getuid() == 65534 and not listening()
            and [n for i, n in socket.if_nameindex()] == ["lo"], "namespace")
    # Use a private profile directory; the ordinary /tmp mode is intentionally refused.
    os.mkdir("/tmp/fixture", 0o700)
    os.chdir("/tmp/fixture")
    certs()
    stage("ephemeral PKI ready")
    require(run("/stock/vpnserver", "start") == 0, "stock startup")
    try:
        for _ in range(30):
            if listening():
                break
            time.sleep(0.5)
        require(listening(), "stock listener")
        exercise()
    finally:
        require(run("/stock/vpnserver", "stop") == 0 and not listening(), "teardown")
        stage("stock listener stopped")
    if MODE == "--recovery":
        stage("PASS: SoftEther 5.2.5192 managed SSTP recovery after a reset: same lease, old socket refused, UDP echo, teardown")
    elif MODE == "--blackhole":
        stage("PASS: SoftEther 5.2.5192 managed SSTP recovery after a silent path: idle probe expiry, same lease, UDP echo, teardown")
    else:
        stage("PASS: two SoftEther 5.2.5192 SSTP clients, distinct IPv4 leases, UDP round trip and teardown")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit("Fixture stopped: " + str(exc))
    except Exception as exc:
        sys.exit("Fixture stopped: " + type(exc).__name__)
