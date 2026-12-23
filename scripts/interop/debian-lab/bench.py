#!/usr/bin/env python3
"""Compares the library with the stock client of each protocol, under the same conditions.

Same server, cipher, tunnel MTU, path (one container network), traffic generator and
file. The two clients take turns, each run in a fresh container, after one unmeasured run
of each. Prints a table, and writes every single value as JSON.

    cargo test --release --all-features -p vpn-client-rs --test lab_bench --no-run
    bench.py --binary LAB_BENCH [--runs 10] [--output FILE] [PROFILE...]
    bench.py --binary LAB_BENCH --pauses SERVER:RESTART_COMMAND [--runs 10] PROFILE
"""
import argparse, json, math, os, pathlib, signal, statistics as st, subprocess, sys, time

HERE = pathlib.Path(__file__).resolve().parent
IMAGE = "vpnrs-routeros-ref"
PROFILES = ["wg-mtu1360", "ovpn-cert", "ovpn-tcp", "ike-mschapv2", "libreswan-psk", "softether-sstp"]
METRICS = ["connect_ms", "tcp_down_mbit", "tcp_up_mbit", "udp_echo_mbit", "udp_lost_pct",
           "cpu_s_per_gib", "rss_mib"]


def ssh(host, command, **kw):
    config = os.environ.get("VPNRS_DEBIAN_SSH_CONFIG", str(pathlib.Path.home() / ".ssh/config.vpnrs-debian"))
    return subprocess.run(["ssh", "-F", config, host, command], check=True, stdout=subprocess.DEVNULL, **kw)


def far_end(on):
    """Runs bench-target.py on the target as a transient unit, which leaves nothing behind."""
    stop = "systemctl stop vpnrs-bench 2>/dev/null; rm -f /tmp/vpnrs-bench.py; "
    start = ("cat > /tmp/vpnrs-bench.py; systemd-run -q --collect --unit vpnrs-bench "
             "python3 -I /tmp/vpnrs-bench.py 172.30.54.10")
    ssh("lab-target", stop + (start if on else "true"), input=(HERE / "bench-target.py").read_bytes())


def remove_container():
    subprocess.run(["docker", "rm", "-f", f"vpnrs-bench-{os.getpid()}"], capture_output=True)


def command(client, profile, test, binary, extra=()):
    lab = os.environ.get("VPNRS_DEBIAN_PROFILES", str(pathlib.Path.home() / "vpnrs-lab/profiles-debian"))
    return ["docker", "run", "--rm", "--name", f"vpnrs-bench-{os.getpid()}", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
            "--device", "/dev/ppp", *extra, "-v", f"{binary}:/lab_bench:ro", "-v", f"{lab}:/p:ro",
            "-v", f"{HERE}:/ref:ro", IMAGE, "/ref/bench.sh", client, profile, test]


def one_run(client, profile, args):
    env = ["-e", f"VPNRS_BENCH_UDP_MBIT={args.udp_mbit}"]
    for attempt in range(2):
        try:
            out = subprocess.run(command(client, profile, "one_run", args.binary, env),
                                 capture_output=True, text=True, timeout=240)
        except subprocess.TimeoutExpired:
            remove_container()
            print(f"{profile} {client}: run did not end", file=sys.stderr)
            continue
        for line in out.stdout.splitlines():
            if line.startswith("BENCH "):
                return json.loads(line[6:])
        print(f"{profile} {client}: run failed\n{out.stdout[-600:]}{out.stderr[-600:]}", file=sys.stderr)
    return None


def summary(values):
    """Median, mean, standard deviation, and P95 (nearest rank) from 20 samples on."""
    s = sorted(values)
    p95 = s[math.ceil(0.95 * len(s)) - 1] if len(s) >= 20 else None
    return {"n": len(s), "median": st.median(s), "mean": st.mean(s),
            "sd": st.stdev(s) if len(s) > 1 else 0.0, "min": s[0], "max": s[-1], "p95": p95}


def pauses(profile, client, args):
    """Interrupts the service `runs` times and returns how long the answers stopped.

    Each time with a new session: the library waits longer before it returns to a server that
    drops it soon after every connect, which is not what is measured here."""
    host, restart = args.pauses.split(":", 1)
    seen = []
    for _ in range(args.runs):
        run = subprocess.Popen(command(client, profile, "pauses", args.binary),
                               stdout=subprocess.PIPE, text=True)
        try:
            for line in run.stdout:
                if line.startswith("PAUSE "):
                    seen.append(float(line.split()[1]))
                if line.startswith("READY"):
                    time.sleep(3)  # the tunnel must have settled
                    ssh(f"vpn-{host}", restart)
        finally:
            # Ending the docker client would leave its container running, which then disturbs
            # the next one that uses the same key.
            remove_container()
            run.wait()
    return seen


def show(name, client, metric, s):
    p95 = "" if s["p95"] is None else f"{s['p95']:.2f}"
    print(f"| {name} | {client} | {metric} | {s['median']:.2f} | {s['mean']:.2f} | {s['sd']:.2f} | "
          f"{s['min']:.2f} | {s['max']:.2f} | {p95} | {s['n']} |", flush=True)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--binary", required=True)
    a.add_argument("--runs", type=int, default=10)
    a.add_argument("--udp-mbit", type=float, default=40)
    a.add_argument("--output")
    a.add_argument("--pauses", metavar="SERVER:COMMAND")
    a.add_argument("profiles", nargs="*", default=PROFILES)
    args = a.parse_args()
    args.binary = str(pathlib.Path(args.binary).resolve())
    # An interrupted run must still stop the far end.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    far_end(True)
    try:
        measure(args)
    finally:
        far_end(False)


def measure(args):
    print("| Profile | Client | Metric | Median | Mean | SD | Min | Max | P95 | Runs |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    results = {}
    for profile in args.profiles:
        samples = {"lib": [], "stock": []}
        if args.pauses:
            for client in samples:
                samples[client] = [{"pause_s": p} for p in pauses(profile, client, args)]
        else:
            for run in range(args.runs + 1):
                for client in ("lib", "stock") if run % 2 else ("stock", "lib"):
                    value = one_run(client, profile, args)
                    if run and value:  # the first of each warms up caches and routes
                        samples[client].append(value)
        results[profile] = samples
        for metric in ["pause_s"] if args.pauses else METRICS:
            for client, values in samples.items():
                if values:
                    show(profile, client, metric, summary([v[metric] for v in values]))
        if args.output:
            pathlib.Path(args.output).write_text(json.dumps(results, indent=1))
    failed = [f"{p} {c}" for p, s in results.items() for c, v in s.items() if len(v) < args.runs]
    if failed:
        sys.exit(f"incomplete: {', '.join(failed)}")


if __name__ == "__main__":
    main()
