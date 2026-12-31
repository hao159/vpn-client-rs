#!/usr/bin/env python3
"""Long run of rising numbers of sessions against the Debian lab, with planned faults.

    soak.py --binary TEST_BINARY --output DIR [--stages 13:10800,16:10800,...] [--every 1200]

TEST_BINARY is the compiled test crates/vpn-client/tests/lab_soak.rs. It runs in a container
with a network namespace of its own behind path.sh, so the network faults touch no interface
of this host. The other faults restart one VPN server at a time. DIR gets the raw events
(events.jsonl, one JSON object a line) and summary.json. The exit status is 0 only if

- no tunnel was lost outside the time of a fault that explains it,
- every lost tunnel came back, and no TCP transfer failed on a tunnel that was up,
- the sessions of each stage left no file, socket or task behind,
- the memory in use did not keep growing in the longest stage, and
- no server still holds a session afterwards.
"""

import argparse
import collections
import json
import os
import pathlib
import statistics
import subprocess
import sys
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
LAB = pathlib.Path(os.environ.get("VPNRS_LAB_DIR", pathlib.Path.home() / "vpnrs-lab"))
PROFILES = os.environ.get("VPNRS_DEBIAN_PROFILES", str(LAB / "profiles-debian"))
SSH = os.environ.get("VPNRS_DEBIAN_SSH_CONFIG", str(pathlib.Path.home() / ".ssh/config.vpnrs-debian"))
IMAGE = "vpnrs-routeros-ref"

# Server, its restart, and how its sessions are named.
SERVERS = {
    "wireguard": ("systemctl restart wg-quick@wg-vpnrs", ("wg", "soak-wg")),
    "openvpn": ("systemctl restart 'openvpn-server@vpnrs-*'", ("ovpn", "soak-ovpn")),
    "strongswan": ("systemctl restart strongswan && swanctl --load-all >/dev/null", ("ike", "soak-ike")),
    "libreswan": ("systemctl restart ipsec", ("libreswan",)),
    "l2tp": ("systemctl restart strongswan xl2tpd && swanctl --load-all >/dev/null", ("l2tp",)),
    "softether": ("systemctl restart vpnrs-softether", ("softether",)),
}
# How long after the end of a fault a loss still belongs to it: the longest time in which an
# engine notices a silent server, which is OpenVPN's ping-restart of 60 s and the retries of IKE.
GRACE = 240
# Log lines of the library that report new keys on a running tunnel.
REKEYED = {
    "openvpn renegotiation completed": "OpenVPN",
    "child SA rekeyed": "CHILD SA, by the client",
    "gateway rekeyed the child SA": "CHILD SA, by the gateway",
    "IKE SA rekeyed": "IKE SA, by the client",
    "gateway rekeyed the IKE SA": "IKE SA, by the gateway",
}
# Each "ip netns exec" has mounts of its own, and Docker mounts this one read-only.
WRITABLE = "mount -o remount,rw /proc/sys"
# Prints the number of sessions a server still holds. WireGuard has no sessions to end.
LEFT = {
    "openvpn": "cat /run/openvpn-server/status-vpnrs-*.log | grep -c '^CLIENT_LIST' || true",
    "strongswan": "swanctl --list-sas | grep -c ESTABLISHED || true",
    # The times its SAs were made, one a line; see `held`.
    "libreswan": "ipsec trafficstatus | grep -o 'add_time=[0-9]*' | cut -d= -f2",
    "l2tp": "ls /sys/class/net | grep -c '^ppp' || true",
    "softether": "export LD_LIBRARY_PATH=/opt/vpnrs-softether; /opt/vpnrs-softether/vpncmd 127.0.0.1:5555 /SERVER "
                 "/ADMINHUB:VPNRS /CMD SessionList < /etc/vpnrs/softether-admin | grep -cE 'SID-VPNRS-(SSTP|OPENVPN)' || true",
}


def on(server, command, check=True):
    return subprocess.run(
        ["ssh", "-F", SSH, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", f"vpn-{server}",
         f"sudo sh -c {json.dumps(command)}" if "$" not in command else f"sudo sh -c '{command}'"],
        capture_output=True, text=True, timeout=120, check=check).stdout


class Run:
    def __init__(self, args):
        self.args = args
        self.out = pathlib.Path(args.output)
        self.out.mkdir(parents=True, exist_ok=True)
        self.name = f"vpnrs-soak-{os.getpid()}"
        self.events, self.faults, self.lock = [], [], threading.Lock()
        self.rekeys = collections.Counter()
        self.log = open(self.out / "events.jsonl", "w", buffering=1)
        self.stage_over = threading.Event()
        self.over = threading.Event()
        self.no_faults_from = float("inf")

    def add(self, event):
        with self.lock:
            self.events.append(event)
            self.log.write(json.dumps(event) + "\n")

    def inside(self, script):
        """Runs `script` between the test and the way out, in the namespace that path.sh names."""
        subprocess.run(["docker", "exec", self.name, "ip", "netns", "exec", "outside", "sh", "-c", script],
                       check=True, timeout=60)

    # Faults. Each returns after the cause is gone.
    def restart(self, server):
        on(server, SERVERS[server][0])

    def cut(self, seconds):
        self.inside("nft 'add table ip cut; "
                    "add chain ip cut f { type filter hook forward priority 0; policy drop; }'")
        self.over.wait(seconds)
        self.inside("nft delete table ip cut")

    def nat(self, seconds):
        # The translation forgets a quiet UDP flow after two seconds and then uses a new port.
        key = "/proc/sys/net/netfilter/nf_conntrack_udp_timeout"
        self.inside(f"{WRITABLE}; cat {key} > /tmp/a; cat {key}_stream > /tmp/b; echo 2 > {key}; echo 2 > {key}_stream")
        self.over.wait(seconds)
        self.inside(f"{WRITABLE}; cat /tmp/a > {key}; cat /tmp/b > {key}_stream")

    def rekey(self):
        on("strongswan", "for c in mschapv2 soak dual; do swanctl --rekey --ike vpnrs-$c; done >/dev/null 2>&1; true")

    def plan(self):
        everyone = ("",)
        return [
            *((f"restart {name}", names, lambda n=name: self.restart(n))
              for name, (_, names) in SERVERS.items()),
            ("network gone 10 s", everyone, lambda: self.cut(10)),
            ("network gone 90 s", everyone, lambda: self.cut(90)),
            ("network address translation forgets flows for 120 s", everyone, lambda: self.nat(120)),
            ("IKE rekey", (), self.rekey),
        ]

    def cause_faults(self):
        plan, turn = [p for p in self.plan() if self.args.only in p[0]], 0
        while not self.over.wait(self.args.every):
            # A tunnel lost right before the end of a stage would have no time to come back.
            while time.time() > self.no_faults_from:
                if self.over.wait(1):
                    return
            name, names, do = plan[turn % len(plan)]
            turn += 1
            fault = {"t": time.time(), "kind": "fault", "fault": name, "sessions": names, "end": None}
            with self.lock:
                self.faults.append(fault)
            try:
                do()
            except Exception as e:  # recorded, and it fails the run
                fault["error"] = str(e)[:300]
            fault["end"] = time.time()
            self.add(fault)
            print(time.strftime("%H:%M:%S"), name, fault.get("error", ""), flush=True)

    def explained(self, event):
        label = event["session"].split("-", 1)[1]
        for fault in self.faults:
            end = fault["end"] or time.time()
            if "error" in fault:
                continue
            if fault["t"] <= event["t"] <= end + GRACE and any(label.startswith(n) for n in fault["sessions"]):
                return fault["fault"]
        return None

    def run(self):
        command = ["docker", "run", "--rm", "--name", self.name, "--cap-add", "NET_ADMIN", "--cap-add", "SYS_ADMIN",
                   "--security-opt", "apparmor=unconfined", "-e", f"VPNRS_SOAK_STAGES={self.args.stages}",
                   "-e", "NO_COLOR=1", "-e", "RUST_LOG=error,vpn_openvpn::control=debug,vpn_ipsec::driver=debug",
                   "-v", f"{pathlib.Path(self.args.binary).resolve()}:/debian_lab:ro",
                   "-v", f"{PROFILES}:/p:ro", "-v", f"{HERE}:/ref:ro", IMAGE, "/ref/path.sh", "none", "soak"]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        faults = threading.Thread(target=self.cause_faults, daemon=True)
        other = collections.deque(maxlen=60)
        for line in process.stdout:
            if not line.startswith("SOAK "):
                rekeyed = next((name for text, name in REKEYED.items() if text in line), None)
                if rekeyed:
                    self.rekeys[rekeyed] += 1
                else:
                    other.append(line.rstrip()[:300])
                continue
            event = json.loads(line[5:])
            self.add(event)
            if event["kind"] == "baseline":
                # In one step: a flow that starts between the two would stay untranslated.
                self.inside("nft 'flush chain ip path out; "
                            "add rule ip path out oifname eth0 masquerade random'")
                faults.start()
            if event["kind"] == "stage_begin":
                self.no_faults_from = event["t"] + event["seconds"] - min(GRACE + 130, event["seconds"] / 3)
            if event["kind"] in ("baseline", "stage_begin", "stage_end"):
                print(time.strftime("%H:%M:%S"), json.dumps(event), flush=True)
        code = process.wait()
        self.over.set()
        if faults.ident:
            faults.join(180)
        return self.judge(code, list(other))

    def held(self, server, made):
        """Splits SAs made at the times `made` into those of a session that ended in peace and
        those the client could not delete, because it lost them while the server was out of
        reach. Libreswan does not probe an SA that the same client has replaced, and a client
        with a shared key must not claim to be the only one, so those stay until they expire."""
        lost = [e["t"] for e in self.events if e["kind"] == "lost"
                and e["session"].split("-", 1)[1].startswith(server)]
        abandoned = sum(any(t < at for at in lost) for t in made)
        return len(made) - abandoned, abandoned

    def judge(self, code, other):
        time.sleep(self.args.settle)
        left, abandoned = {}, 0
        for server, command in LEFT.items():
            answer = on(server, command, check=False).split()
            if server == "libreswan":
                left[server], abandoned = self.held(server, [int(made) for made in answer])
            else:
                left[server] = int(answer[-1]) if answer else 0
        of = lambda kind: [e for e in self.events if e["kind"] == kind]
        lost, planned, unexpected = of("lost"), collections.Counter(), []
        for event in lost:
            why = self.explained(event)
            planned[why] += 1
            if why is None:
                unexpected.append(event)
        back = of("reconnected")
        downtime = sorted(e["downtime_s"] for e in back)
        totals = of("session_total")
        add = lambda key: sum(e[key] for e in totals)
        failed = [e for e in of("tcp_failed") if not e["tunnel_lost"] and self.explained(e) is None]
        stopped = [e for e in of("stopped") if e["cause"] != "Cancelled"]
        # Growth between the second and the last tenth of the longest stage.
        begins, ends = of("stage_begin"), of("stage_end")
        spans = [(e["t"] - b["t"], b["t"], e["t"]) for b, e in zip(begins, ends)]
        growth = None
        if spans:
            length, begin, _ = max(spans)
            memory = lambda a, b: [e["heap_kib"] for e in of("sample")
                                   if begin + a * length <= e["t"] <= begin + b * length]
            early, late = memory(0.1, 0.3), memory(0.8, 1.0)
            if early and late:
                growth = statistics.median(late) - statistics.median(early)
        checks = {
            "test process ended well": code == 0,
            "no unexpected loss": not unexpected,
            "no session gave up": not stopped,
            "every tunnel came back": add("lost") == add("reconnected"),
            "no TCP failure without a fault": not failed,
            "every fault was caused": self.faults != [] and not any("error" in f for f in self.faults),
            "each stage left nothing behind": bool(ends) and all(e["clean"] for e in ends),
            # With 64 sessions the median moves by about 1 MiB between two spans on its own.
            "memory is stable": growth is not None and growth < 2048,
            "servers hold no session": not any(left.values()),
        }
        summary = {
            "passed": all(checks.values()), "checks": checks, "exit_status": code,
            "seconds": round(sum(s[0] for s in spans)), "stages": ends, "baseline": of("baseline"),
            "rekeys": {**self.rekeys, "WireGuard handshakes": add("wg_handshakes")},
            "tcp_ok": add("tcp_ok"), "tcp_failed": add("tcp_failed"), "udp": add("udp"),
            "udp_lost": add("udp_lost"), "lost": len(lost), "lost_by_fault": dict(planned),
            "unexpected": unexpected[:50], "reconnected": len(back),
            "reasons": collections.Counter(e["reason"] for e in lost).most_common(20),
            "failed_attempts": collections.Counter(e["reason"] for e in of("attempt_failed")).most_common(20),
            "stopped": stopped[:20], "tcp_failed_without_fault": failed[:20],
            "connect_failed": collections.Counter(e["reason"] for e in of("connect_failed")).most_common(20),
            "downtime_s": {"median": statistics.median(downtime), "max": downtime[-1]} if downtime else None,
            "heap_growth_kib": growth, "faults": len(self.faults), "sessions_left_on_servers": left,
            "abandoned_on_libreswan": abandoned,
            "output_tail": other[-20:] if code else [],
        }
        (self.out / "summary.json").write_text(json.dumps(summary, indent=1, default=str))
        print(json.dumps(summary, indent=1, default=str))
        return summary["passed"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--stages", default="13:10800,16:10800,32:21600,64:43500", help="SESSIONS:SECONDS,...")
    parser.add_argument("--every", type=float, default=1200, help="seconds between two faults")
    parser.add_argument("--only", default="", help="only faults with this text in the name")
    parser.add_argument("--settle", type=float, default=150, help="seconds before the servers are asked")
    run = Run(parser.parse_args())
    try:
        passed = run.run()
    finally:
        run.over.set()
        subprocess.run(["docker", "rm", "-f", run.name], capture_output=True)
    sys.exit(0 if passed else 1)


main()
