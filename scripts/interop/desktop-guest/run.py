#!/usr/bin/env python3
"""Runs the desktop client cases against stock OpenVPN and strongSwan in a QEMU guest.

The peers run in a disposable Debian 13 cloud guest under QEMU (TCG, so no hypervisor is
needed on a hosted macOS or Windows runner). cloud-init fetches peer-setup.sh and the
Linux lab's configurations from a seed server on the host's loopback; QEMU forwards only
the host's loopback ports to the guest's OpenVPN (UDP and TCP 1194), IKE/ESP (UDP 4500) and
control (TCP 9000) ports. The Rust client runs natively on the host, through
desktop-stock-peer.py, one exact ignored test per case.

After each case the guest's own logs and counters are checked through control.py:
the client's connection and exit notification for OpenVPN, the failed renegotiation and
the second connection for its rebind, a connection after the restart for its recovery, the established and then removed IKE SA for
IKEv2, two IKE SAs for its rebind, and the queries the DNS responders counted.

usage: run.py --disposable-loopback-fixture --work-dir DIR --cache-dir DIR [case ...]
"""
import argparse
import base64
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent
INTEROP = HERE.parent
IMAGE = "debian-13-genericcloud-amd64-20261217-2695.qcow2"
IMAGE_URL = "https://cloud.debian.org/images/cloud/trixie/20261217-2695/" + IMAGE
IMAGE_SHA512 = ("95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb"
                "82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42")
# Files copied into the guest's /opt/vpnrs, with their modes.
GUEST_FILES = [
    (HERE / "peer-setup.sh", "0700"),
    (HERE / "control.py", "0700"),
    (INTEROP / "m2-server.conf", "0644"),
    (INTEROP / "m3-swanctl.conf", "0644"),
    (INTEROP / "m3-strongswan.conf", "0644"),
    (INTEROP / "m1-dns-peer.py", "0755"),
]
CASES = ["openvpn-echo", "openvpn-dns", "openvpn-rebind", "openvpn-tcp-echo", "openvpn-tcp-recovery",
         "ikev2-echo", "ikev2-dns", "ikev2-rebind"]
# IKEv2 cases: the swanctl connection (one per EAP user) and its pool address.
IKE_USERS = {
    "ikev2-echo": ("proto", "10.209.0.2"),
    "ikev2-dns": ("dns", "10.209.0.10"),
    "ikev2-rebind": ("reauth", "10.209.0.9"),
}


def log(msg):
    print(f"desktop-guest: {msg}", flush=True)


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def private_dir(path):
    """Creates a directory only the current user (and, on Windows, SYSTEM and
    Administrators) can open; the client key and EAP passwords go below it."""
    path.mkdir(parents=True, mode=0o700)
    if os.name == "nt":
        user = os.environ["USERNAME"]
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r",
                        "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", f"{user}:(OI)(CI)F"],
                       check=True, stdout=subprocess.DEVNULL)


def fetch_image(cache):
    cache.mkdir(parents=True, exist_ok=True)
    image = cache / IMAGE

    def digest(p):
        h = hashlib.sha512()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    if image.exists() and digest(image) == IMAGE_SHA512:
        log(f"image {IMAGE} from the cache")
        return image
    part = cache / (IMAGE + ".part")
    log(f"downloading {IMAGE_URL}")
    with urllib.request.urlopen(IMAGE_URL, timeout=120) as r, open(part, "wb") as f:
        shutil.copyfileobj(r, f)
    if digest(part) != IMAGE_SHA512:
        part.unlink()
        sys.exit("desktop-guest: the image does not match its pinned SHA-512")
    part.replace(image)
    return image


def user_data(token):
    # A Windows checkout may have turned LF into CRLF; the guest's bash and charon want LF.
    files = [{"path": f"/opt/vpnrs/{src.name}", "permissions": mode, "encoding": "b64",
              "content": base64.b64encode(src.read_bytes().replace(b"\r\n", b"\n")).decode()}
             for src, mode in GUEST_FILES]
    files.append({"path": "/opt/vpnrs/token", "permissions": "0600", "content": token + "\n"})
    config = {"write_files": files, "runcmd": [["bash", "/opt/vpnrs/peer-setup.sh"]],
              "package_update": False, "package_upgrade": False, "ssh_pwauth": False}
    # JSON is YAML; cloud-init needs only the header line.
    return ("#cloud-config\n" + json.dumps(config)).encode()


def seed_server(files):
    class Seed(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = files.get(self.path.lstrip("/"))
            self.send_response(200 if body is not None else 404)
            self.send_header("Content-Length", str(len(body or b"")))
            self.end_headers()
            self.wfile.write(body or b"")

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Seed)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Guest:
    def __init__(self, work, image, qemu_dir, token):
        self.work, self.token = work, token
        self.ovpn, self.ike = free_port(socket.SOCK_DGRAM), free_port(socket.SOCK_DGRAM)
        self.ctl = free_port(socket.SOCK_STREAM)
        self.ovpn_tcp = free_port(socket.SOCK_STREAM)
        exe = "qemu-system-x86_64" + (".exe" if os.name == "nt" else "")
        img = "qemu-img" + (".exe" if os.name == "nt" else "")
        self.qemu = shutil.which(exe, path=qemu_dir) or sys.exit(f"desktop-guest: {exe} not found")
        qemu_img = shutil.which(img, path=qemu_dir) or sys.exit(f"desktop-guest: {img} not found")
        subprocess.run([qemu_img, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(image),
                        "overlay.qcow2", "8G"], cwd=work, check=True)
        meta = f"instance-id: vpnrs-{secrets.token_hex(4)}\nlocal-hostname: vpnrs-peer\n".encode()
        self.seed = seed_server({"meta-data": meta, "user-data": user_data(token),
                                 "vendor-data": b""})
        self.proc = None

    def start(self):
        seed = self.seed.server_address[1]
        fwd = (f"hostfwd=udp:127.0.0.1:{self.ovpn}-:1194,hostfwd=udp:127.0.0.1:{self.ike}-:4500,"
               f"hostfwd=tcp:127.0.0.1:{self.ctl}-:9000,"
               f"hostfwd=tcp:127.0.0.1:{self.ovpn_tcp}-:1194")
        cmd = [self.qemu, "-machine", "q35", "-accel", "tcg", "-cpu", "max", "-smp", "2",
               "-m", "2048", "-drive", "file=overlay.qcow2,if=virtio,format=qcow2",
               "-netdev", f"user,id=n0,{fwd}", "-device", "virtio-net-pci,netdev=n0",
               "-device", "virtio-rng-pci",
               "-smbios", f"type=1,serial=ds=nocloud;s=http://10.0.2.2:{seed}/",
               "-display", "none", "-serial", "file:console.log", "-monitor", "none"]
        self.proc = subprocess.Popen(cmd, cwd=self.work, stdin=subprocess.DEVNULL,
                                     stdout=open(self.work / "qemu.out", "wb"),
                                     stderr=subprocess.STDOUT)

    def console_tail(self, n=60):
        path = self.work / "console.log"
        if not path.exists():
            return ""
        text = path.read_bytes().decode("utf-8", "replace").replace("\r", "")
        return "\n".join(text.splitlines()[-n:])

    def request(self, method, path, timeout=30):
        req = urllib.request.Request(f"http://127.0.0.1:{self.ctl}{path}", method=method,
                                     headers={"X-Vpnrs-Token": self.token})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()

    def wait_ready(self, limit):
        started = time.monotonic()
        deadline, report = started + limit, started + 60
        while time.monotonic() < deadline:
            if time.monotonic() > report:
                report += 60
                size = (self.work / "console.log").stat().st_size \
                    if (self.work / "console.log").exists() else -1
                last = [l for l in self.console_tail(400).splitlines() if "vpnrs-guest:" in l]
                log(f"waiting {time.monotonic() - started:.0f} s: console {size} bytes"
                    + (f", {last[-1].strip()}" if last else ""))
            if self.proc.poll() is not None:
                raise RuntimeError(f"QEMU exited with {self.proc.returncode}")
            tail = self.console_tail(400)
            if "vpnrs-guest: SETUP FAILED" in tail:
                raise RuntimeError("the guest setup failed")
            # cloud-init could not run the setup at all.
            if "Failed to start cloud-final.service" in tail:
                raise RuntimeError("cloud-init's final stage failed in the guest")
            try:
                return self.request("GET", "/versions", timeout=5).decode()
            except OSError:
                time.sleep(5)
        raise RuntimeError(f"the guest was not ready within {limit} s")

    def count(self, log_name, pattern):
        q = urllib.parse.quote(pattern)
        return int(self.request("GET", f"/count/{log_name}?re={q}"))

    def sas(self, conn):
        return int(self.request("GET", f"/sas/{conn}"))

    def dns(self, tag):
        return json.loads(self.request("GET", f"/dns/{tag}")).get("names", {})

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.seed.shutdown()
        self.seed.server_close()


def take_materials(guest, client):
    with tarfile.open(fileobj=io.BytesIO(guest.request("GET", "/materials")), mode="r") as tar:
        for member in tar.getmembers():
            if not member.isfile() or not re.fullmatch(r"[a-z0-9.-]+", member.name):
                raise RuntimeError(f"unexpected entry in the client files: {member.name!r}")
            target = client / member.name
            with open(target, "wb") as out:
                out.write(tar.extractfile(member).read())
            os.chmod(target, 0o600)


def case_env(case, guest, client, run_id):
    env = dict(os.environ)
    for name in list(env):
        if name.startswith(("VPNRS_OVPN_", "VPNRS_IPSEC_", "VPNRS_M3_")):
            del env[name]
    if case.startswith("openvpn"):
        env.update({
            "VPNRS_OVPN_REMOTE": f"127.0.0.1:{guest.ovpn_tcp if '-tcp-' in case else guest.ovpn}",
            "VPNRS_OVPN_CA": str(client / "ca.crt"),
            "VPNRS_OVPN_CERT": str(client / "proto.crt"),
            "VPNRS_OVPN_KEY": str(client / "proto.key"),
            "VPNRS_OVPN_EXPECTED_ADDR": "10.208.0.2/24",
            "VPNRS_OVPN_MARKER": f"VPNRS-DESKTOP:{run_id}:{case}",
        })
    else:
        user, addr = IKE_USERS[case]
        env.update({
            "VPNRS_IPSEC_GATEWAY": f"127.0.0.1:{guest.ike}",
            "VPNRS_IPSEC_CA": str(client / "ca.crt"),
            "VPNRS_IPSEC_GATEWAY_ID": "vpnrs-m3-gw.test",
            "VPNRS_IPSEC_EAP_ID": f"vpnrs-{user}@vpnrs-m3.test",
            "VPNRS_IPSEC_PASSWORD_FILE": str(client / f"eap-{user}.pass"),
            "VPNRS_IPSEC_EXPECTED_ADDR": f"{addr}/32",
            "VPNRS_IPSEC_MARKER": f"VPNRS-DESKTOP:{run_id}:{case}",
            "VPNRS_IPSEC_UDP_ECHO": "10.209.0.1:7",
            "VPNRS_IPSEC_DNS_NAME": (client / "m3-dns-name").read_text().strip(),
            "VPNRS_IPSEC_DNS_A": "192.0.2.53",
            "VPNRS_IPSEC_DNS_AAAA": "2001:db8::53",
        })
    return env


def check_openvpn(case, guest):
    peer = guest.count("openvpn", r"\[vpnrs-proto\] Peer Connection Initiated")
    if case == "openvpn-rebind":
        failed = guest.count("openvpn", r"vpnrs-proto/\S+ TLS Error: TLS key negotiation failed")
        if failed < 1 or peer < 2:
            return False, f"server log: {failed} failed renegotiation(s), {peer} connection(s); want 1 and 2"
        return True, f"server log: the dropped renegotiation failed, then connection {peer} of vpnrs-proto"
    if case.startswith("openvpn-tcp"):
        # start_openvpn begins a new log, so after a restart only the new connection counts.
        if peer < 1:
            return False, "server log: no connection of vpnrs-proto"
        again = " after the restart" if case == "openvpn-tcp-recovery" else ""
        return True, f"server log: vpnrs-proto connected over TCP{again}"
    exits = guest.count("openvpn", r"OCC exit message received")
    if peer < 1 or exits < 1:
        return False, f"server log: {peer} connection(s), {exits} exit notification(s); want both"
    if case == "openvpn-dns":
        names = guest.dns("m2")
        want = ["udp:service.m2.test.:1", "udp:service.m2.test.:28", "tcp:tcp.m2.test.:1"]
        missing = [k for k in want if names.get(k, 0) < 1]
        if missing:
            return False, f"DNS responder saw no {', '.join(missing)}"
        return True, ("server log: vpnrs-proto connected and sent its exit notification; "
                      "the responder answered A, AAAA and the TCP fallback")
    return True, "server log: vpnrs-proto connected and sent its exit notification"


def restart_once_connected(guest, done):
    """Restarts the TCP server five seconds after it reports the client."""
    while not done.is_set():
        if guest.count("openvpn", r"\[vpnrs-proto\] Peer Connection Initiated"):
            if not done.wait(5):
                guest.request("POST", "/openvpn/tcp", timeout=60)
                log("server restarted")
            return
        done.wait(1)


def check_ikev2(case, guest, before):
    user, _ = IKE_USERS[case]
    conn = f"rw-{user}"
    established = guest.count("charon", rf"IKE_SA {conn}\[\d+\] established") - before
    want = 2 if case == "ikev2-rebind" else 1
    if established < want:
        return False, f"gateway log: {established} IKE SA(s) of {conn} established; want {want}"
    for _ in range(20):
        left = guest.sas(conn)
        if left == 0:
            break
        time.sleep(0.5)
    else:
        return False, f"gateway still holds {left} IKE SA(s) of {conn} after the disconnect"
    if case == "ikev2-dns":
        name = guest.dns_name
        names = guest.dns("m3")
        missing = [q for q in (1, 28) if names.get(f"udp:{name}.:{q}", 0) < 1]
        if missing:
            return False, f"DNS responder saw no query of type {missing} for the run's name"
    return True, f"gateway log: {established} IKE SA(s) of {conn} established, none left after the case"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cases", nargs="*", metavar="case", help=" ".join(CASES))
    parser.add_argument("--disposable-loopback-fixture", action="store_true", required=True,
                        help="confirm that this host is a disposable test machine")
    parser.add_argument("--work-dir", type=Path, required=True, help="a new directory")
    parser.add_argument("--cache-dir", type=Path, required=True, help="keeps the guest image")
    parser.add_argument("--qemu-dir", default=None, help="where QEMU is, if not on PATH")
    parser.add_argument("--boot-timeout", type=int, default=1800)
    args = parser.parse_args()
    cases = args.cases or CASES
    unknown = sorted(set(cases) - set(CASES))
    if unknown:
        parser.error(f"unknown case(s): {' '.join(unknown)}")

    work = args.work_dir.resolve()
    if work.exists():
        sys.exit(f"desktop-guest: {work} exists; refusing to reuse a work directory")
    private_dir(work)
    client = work / "client"
    client.mkdir(mode=0o700)
    image = fetch_image(args.cache_dir.resolve())
    run_id = secrets.token_hex(4)
    guest = Guest(work, image, args.qemu_dir, secrets.token_hex(16))
    results, failed = [], False
    try:
        started = time.monotonic()
        guest.start()
        log(f"guest booting (OpenVPN 127.0.0.1:{guest.ovpn}, IKE 127.0.0.1:{guest.ike})")
        versions = guest.wait_ready(args.boot_timeout)
        # The guest has its files; the seed (which holds the control token) goes away.
        guest.seed.shutdown()
        log(f"guest ready after {time.monotonic() - started:.0f} s")
        for line in versions.splitlines():
            log(f"peer: {line}")
        take_materials(guest, client)
        guest.dns_name = (client / "m3-dns-name").read_text().strip()
        wrapper = INTEROP / "desktop-stock-peer.py"
        for case in cases:
            before = 0
            if case.startswith("openvpn"):
                variant = {"openvpn-rebind": "tran-window", "openvpn-tcp-echo": "tcp",
                           "openvpn-tcp-recovery": "tcp"}.get(case, "lab")
                guest.request("POST", f"/openvpn/{variant}", timeout=60)
            else:
                before = guest.count("charon", rf"IKE_SA rw-{IKE_USERS[case][0]}\[\d+\] established")
            done = threading.Event()
            if case == "openvpn-tcp-recovery":
                threading.Thread(target=restart_once_connected, args=(guest, done), daemon=True).start()
            rc = subprocess.run([sys.executable, str(wrapper), case, "--disposable-loopback-fixture"],
                                env=case_env(case, guest, client, run_id)).returncode
            done.set()
            if case.startswith("openvpn"):
                peer_ok, check = check_openvpn(case, guest)
            else:
                peer_ok, check = check_ikev2(case, guest, before)
            ok = rc == 0 and peer_ok
            failed |= not ok
            results.append(f"{sys.platform} {case}: {'PASS' if ok else 'FAIL'} ({check})")
            log(results[-1])
    except Exception as e:  # noqa: BLE001 - reported with the console below
        failed = True
        results.append(f"{sys.platform}: ABORTED ({type(e).__name__}: {e})")
        log(results[-1])
        log("guest console (last lines):")
        print(guest.console_tail(), flush=True)
        qemu_out = work / "qemu.out"
        if qemu_out.exists():
            log("QEMU output:")
            print(qemu_out.read_text(errors="replace")[-4000:], flush=True)
    finally:
        guest.stop()
        shutil.rmtree(client, ignore_errors=True)
        (work / "overlay.qcow2").unlink(missing_ok=True)
        if client.exists():
            failed = True
            results.append("the client key and passwords could not be removed")
    (work / "summary.txt").write_text("\n".join(results) + "\n")
    print("\n".join(results))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
