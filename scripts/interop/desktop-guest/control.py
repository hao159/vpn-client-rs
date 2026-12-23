#!/usr/bin/env python3
"""Control service inside the disposable peer guest (see peer-setup.sh and run.py).

Listens on the guest's TCP port 9000, which QEMU forwards only from the host's loopback,
and answers requests that carry the per-run token from /opt/vpnrs/token:

  GET  /materials            tar of the client's CA, certificate, key and EAP passwords
  POST /openvpn/<variant>    (re)starts the OpenVPN server: lab, tcp, or tran-window with
                             the first server-started renegotiation dropped
  GET  /count/<log>?re=...   matching lines in openvpn or charon (regular expression)
  GET  /sas/<connection>     the number of IKE SAs of one swanctl connection
  GET  /dns/<m2|m3>          the DNS responder's query counters (JSON)
  GET  /versions             the stock peers' versions

Logs are counted, never returned: the host learns what it checks and nothing more.
"""
import hmac
import http.server
import io
import os
import re
import subprocess
import tarfile
import threading
import time
from urllib.parse import parse_qs, urlparse

TOKEN = open("/opt/vpnrs/token").read().strip()
CLIENT = "/srv/vpnrs/client"
BASE = "/etc/openvpn/vpnrs-base.conf"
LOGS = {"openvpn": "/var/log/openvpn.log", "charon": "/var/log/charon.log"}
VARIANTS = {
    "lab": "",
    # The exit notification of the base file is for UDP only.
    "tcp": "proto tcp-server\nexplicit-exit-notify 0\n",
    # As run-m2.sh tran-window: a replaced key lives 30 s after its renegotiation starts.
    "tran-window": "reneg-sec 10\nhand-window 5\ntran-window 30\n",
}
# The server's P_CONTROL_SOFT_RESET_V1 packets (m2-fixture.sh drop-soft-reset).
DROP_RULE = ["OUTPUT", "-p", "udp", "--sport", "1194", "-m", "u32",
             "--u32", "0>>22&0x3C@8>>24&0xF8=0x18", "-j", "DROP"]
lock = threading.Lock()


def count(log, pattern):
    try:
        with open(LOGS[log], errors="replace") as f:
            return sum(1 for line in f if re.search(pattern, line))
    except FileNotFoundError:
        return 0


def drop_first_renegotiation():
    """Drops the server's renegotiation until it reports the failure (run-m2.sh)."""
    def wait_for(pattern, seconds):
        deadline = time.monotonic() + seconds
        while count("openvpn", pattern) < 1 and time.monotonic() < deadline:
            time.sleep(0.2)
    wait_for(r"\[vpnrs-proto\] Peer Connection Initiated", 120)
    time.sleep(2)
    subprocess.run(["iptables", "-I", *DROP_RULE], check=True)
    wait_for(r"vpnrs-proto/\S+ TLS Error: TLS key negotiation failed", 60)
    subprocess.run(["iptables", "-D", *DROP_RULE], check=True)


def start_openvpn(variant):
    subprocess.run(["pkill", "-x", "openvpn"], check=False)
    for _ in range(50):
        if subprocess.run(["pgrep", "-x", "openvpn"], capture_output=True).returncode:
            break
        time.sleep(0.1)
    subprocess.run(["iptables", "-D", *DROP_RULE], capture_output=True, check=False)
    conf = "/etc/openvpn/vpnrs.conf"
    with open(BASE) as base, open(conf, "w") as out:
        out.write(base.read() + f"# variant: {variant}\n" + VARIANTS[variant])
    if os.path.exists(LOGS["openvpn"]):
        os.remove(LOGS["openvpn"])
    subprocess.run(["openvpn", "--config", conf, "--daemon", "vpnrs-openvpn",
                    "--log", LOGS["openvpn"]], check=True)
    deadline = time.monotonic() + 30
    while count("openvpn", "Initialization Sequence Completed") < 1:
        if time.monotonic() > deadline:
            raise RuntimeError("openvpn did not start")
        time.sleep(0.2)
    if variant == "tran-window":
        threading.Thread(target=drop_first_renegotiation, daemon=True).start()


def materials():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name in sorted(os.listdir(CLIENT)):
            tar.add(os.path.join(CLIENT, name), arcname=name)
    return buf.getvalue()


def versions():
    ovpn = subprocess.run(["openvpn", "--version"], capture_output=True, text=True).stdout
    swan = subprocess.run(["swanctl", "--version"], capture_output=True, text=True).stdout
    kernel = os.uname().release
    return f"{ovpn.splitlines()[0]}\n{swan.strip()}\nguest kernel {kernel}\n".encode()


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        token = self.headers.get("X-Vpnrs-Token", "")
        return hmac.compare_digest(token.encode(), TOKEN.encode())

    def do_GET(self):
        if not self.authorized():
            return self.reply(403)
        url = urlparse(self.path)
        parts = url.path.strip("/").split("/")
        try:
            if parts == ["materials"]:
                return self.reply(200, materials())
            if parts == ["versions"]:
                return self.reply(200, versions())
            if len(parts) == 2 and parts[0] == "count" and parts[1] in LOGS:
                pattern = parse_qs(url.query)["re"][0]
                return self.reply(200, str(count(parts[1], pattern)).encode())
            if len(parts) == 2 and parts[0] == "sas" and re.fullmatch(r"rw-[a-z-]+", parts[1]):
                out = subprocess.run(["swanctl", "--list-sas", "--ike", parts[1], "--raw"],
                                     capture_output=True, text=True, check=True).stdout
                return self.reply(200, str(out.count("list-sa event")).encode())
            if len(parts) == 2 and parts[0] == "dns" and parts[1] in ("m2", "m3"):
                with open(f"/var/log/{parts[1]}-dns-stats.json", "rb") as f:
                    return self.reply(200, f.read())
        except Exception as e:  # noqa: BLE001 - the host shows the failure
            return self.reply(500, f"{type(e).__name__}: {e}".encode())
        return self.reply(404)

    def do_POST(self):
        if not self.authorized():
            return self.reply(403)
        parts = urlparse(self.path).path.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "openvpn" and parts[1] in VARIANTS:
            with lock:
                try:
                    start_openvpn(parts[1])
                except Exception as e:  # noqa: BLE001
                    return self.reply(500, f"{type(e).__name__}: {e}".encode())
            return self.reply(200, b"started")
        return self.reply(404)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
