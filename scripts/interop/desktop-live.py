#!/usr/bin/env python3
"""Checks vpn-client on a real macOS, Windows or Linux machine against your own server.

It connects a profile, fetches a file through the tunnel, asks you to change the network,
and compares the machine before and after. The client must change no interface, route or DNS
setting, need no administrator, and leave no process or listener behind.

    python3 desktop-live.py --client PATH/vpn-client --profile corp --http 10.8.0.1:80 \\
        --path /big-file [--no-questions] [--profiles-dir DIR] [--output result.json]

--http is a web server that only the tunnel reaches; --path a file of at least 1 MB there.
Use a test server. The result file holds no address, name or key.
"""
import argparse, ctypes, hashlib, http.client, json, os, platform, re, subprocess, sys, threading, time

SNAPSHOT = {
    "Darwin": {"interfaces": ["ifconfig", "-l"], "routes": ["netstat", "-rn"], "dns": ["scutil", "--dns"]},
    "Linux": {"interfaces": ["ip", "-br", "link"], "routes": ["ip", "route", "show", "table", "all"],
              "dns": ["cat", "/etc/resolv.conf"]},
    "Windows": {
        "interfaces": ["powershell", "-NoProfile", "-Command",
                       "Get-NetAdapter -IncludeHidden | Sort-Object Name | Format-Table Name,Status -Auto"],
        "routes": ["powershell", "-NoProfile", "-Command",
                   "Get-NetRoute | Sort-Object DestinationPrefix,NextHop | "
                   "Format-Table DestinationPrefix,NextHop,InterfaceAlias -Auto"],
        "dns": ["powershell", "-NoProfile", "-Command",
                "Get-DnsClientServerAddress | Sort-Object InterfaceAlias,AddressFamily | "
                "Format-Table InterfaceAlias,ServerAddresses -Auto"]},
}[platform.system()]
QUESTIONS = {
    "network_off_on": "Turn the network off (Wi-Fi or cable), wait 20 seconds, and turn it on again.",
    "other_network": "Change to another network, for example a phone hotspot that also reaches the server.",
    "sleep": "Put the machine to sleep for one minute and wake it.",
}


def snapshot():
    def read(command):
        out = subprocess.run(command, capture_output=True, text=True, timeout=60).stdout
        # Neighbour entries and lifetimes come and go by themselves.
        lines = [l for l in out.splitlines() if not re.search(r"UHLW|\bLLINFO\b|expires|^\s*$", l)]
        return sorted(re.sub(r"\s+", " ", l).strip() for l in lines)
    return {name: read(command) for name, command in SNAPSHOT.items()}


def changes(before, after):
    return {name: {"added": len(set(after[name]) - set(before[name])),
                   "removed": len(set(before[name]) - set(after[name]))}
            for name in before if before[name] != after[name]}


def administrator():
    return bool(ctypes.windll.shell32.IsUserAnAdmin()) if os.name == "nt" else os.geteuid() == 0


class Client:
    def __init__(self, args):
        self.args, self.proxy = args, None
        self.base = [args.client] + (["--profiles-dir", args.profiles_dir] if args.profiles_dir else [])

    def run(self, *words, timeout=90):
        return subprocess.run([*self.base, *words], capture_output=True, text=True, timeout=timeout)

    def session(self):
        for s in json.loads(self.run("status", "--json").stdout)["sessions"]:
            if s["profile"] == self.args.profile:
                return s
        return None

    def start_proxy(self):
        self.proxy = subprocess.Popen(
            [*self.base, "proxy", "--profile", self.args.profile, "--listen", "127.0.0.1:0",
             "--remote", self.args.http], stderr=subprocess.PIPE, text=True)
        limit = threading.Timer(60, self.proxy.kill)
        limit.start()
        for line in self.proxy.stderr:
            if m := re.match(r"listening on (127\.0\.0\.1):(\d+)", line):
                self.port = int(m[2])
                limit.cancel()
                # Read on, or a full pipe would stop the proxy.
                threading.Thread(target=self.proxy.stderr.read, daemon=True).start()
                return
        raise RuntimeError("the proxy did not start")

    def fetch(self, path, timeout=60):
        """The body's size and hash, and the seconds it took."""
        started = time.monotonic()
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            c.request("GET", path, headers={"Host": self.args.http, "Connection": "close"})
            body = c.getresponse().read()
        finally:
            c.close()
        return len(body), hashlib.sha256(body).hexdigest(), time.monotonic() - started

    def outage(self, limit=300):
        """Waits for the user's change: seconds from the first failure to the next answer."""
        lost, deadline = None, time.monotonic() + limit
        while time.monotonic() < deadline:
            try:
                self.fetch("/", timeout=3)
                if lost:
                    return time.monotonic() - lost
            except (OSError, http.client.HTTPException):
                lost = lost or time.monotonic()
            time.sleep(0.5)
        return None if lost else 0.0


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--client", required=True)
    a.add_argument("--profile", required=True)
    a.add_argument("--profiles-dir")
    a.add_argument("--http", required=True, metavar="IP:PORT")
    a.add_argument("--path", default="/")
    a.add_argument("--no-questions", action="store_true", help="skip the network changes")
    a.add_argument("--output", default="desktop-live-result.json")
    args = a.parse_args()
    client, results = Client(args), []

    def record(name, ok, **detail):
        state = {True: "PASS", False: "FAIL", None: "SKIPPED"}[ok]
        results.append({"check": name, "result": state, **detail})
        print(f"{state:8}{name}  {detail or ''}", flush=True)

    if json.loads(client.run("status", "--json").stdout)["sessions"]:
        sys.exit("vpn-client already has sessions; disconnect them first")
    before = snapshot()
    record("runs without administrator rights", True if not administrator() else None)
    host, port = args.http.rsplit(":", 1)
    try:
        http.client.HTTPConnection(host.strip("[]"), int(port), timeout=5).connect()
        reachable = True
    except OSError:
        reachable = False
    record("the web server is out of reach without the tunnel", not reachable)
    try:
        started = time.monotonic()
        up = client.run("connect", "--profile", args.profile)
        record("connect", up.returncode == 0, seconds=round(time.monotonic() - started, 2))
        if up.returncode:
            print(up.stderr, file=sys.stderr)
        else:
            client.start_proxy()
            size, digest, seconds = client.fetch(args.path)
            record("download", size >= 1_000_000, bytes=size, mbit=round(size * 8 / seconds / 1e6, 1))
            same = all(client.fetch(args.path)[1] == digest for _ in range(3))
            record("repeated downloads are identical", same)
            diff = changes(before, snapshot())
            record("interfaces, routes and DNS are unchanged while connected", not diff, changed=diff)
            for name, text in QUESTIONS.items():
                if args.no_questions or input(f"\n{text}\nEnter to begin, s to skip: ").strip() == "s":
                    record(name, None)
                    continue
                print("Do it now. This waits for the connection to fail and return, 5 minutes at most.")
                gap = client.outage()
                session = client.session()
                record(name, gap is not None and bool(session) and session["state"] == "connected",
                       outage_s=None if gap is None else round(gap, 1))
    finally:
        client.run("disconnect", "--all", "--stop")
        if client.proxy:
            client.proxy.terminate()
            client.proxy.wait(20)
    time.sleep(2)
    try:
        client.fetch("/", timeout=3)
        record("the listener is closed", False)
    except (AttributeError, OSError, http.client.HTTPException):
        record("the listener is closed", True)
    listing = ["tasklist"] if os.name == "nt" else ["ps", "-axo", "comm"]
    left = subprocess.run(listing, capture_output=True, text=True).stdout
    record("no process is left", not re.search(r"(^|/)vpn-client(\.exe)?\b", left, re.M))
    diff = changes(before, snapshot())
    # After a change of network these may differ for reasons of their own.
    moved = any(r["check"] in QUESTIONS and r["result"] != "SKIPPED" for r in results)
    record("interfaces, routes and DNS are as before", (not diff) or (None if moved else False), changed=diff)
    with open(args.output, "w") as f:
        json.dump({"system": platform.system(), "release": platform.release(),
                   "machine": platform.machine(), "client": client.run("--version").stdout.strip(),
                   "results": results}, f, indent=1)
    print(f"\nwritten: {args.output}")
    return any(r["result"] == "FAIL" for r in results)


if __name__ == "__main__":
    sys.exit(main())
