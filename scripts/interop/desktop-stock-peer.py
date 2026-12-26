#!/usr/bin/env python3
"""Run exact public VpnClient cases against an operator-provisioned loopback peer."""
import argparse
from ipaddress import ip_address
import os
from pathlib import Path
import re
import signal
import subprocess
import sys

CASES = {
    "openvpn-echo": ("live_openvpn", "live_openvpn_echo", "VPNRS_OVPN_REMOTE", 90),
    "openvpn-dns": ("live_openvpn", "live_openvpn_udp_dns", "VPNRS_OVPN_REMOTE", 90),
    "openvpn-rebind": ("live_openvpn", "live_openvpn_key_expiry_rebind", "VPNRS_OVPN_REMOTE", 270),
    "openvpn-tcp-echo": ("live_openvpn", "live_openvpn_tcp_echo", "VPNRS_OVPN_REMOTE", 90),
    "openvpn-tcp-recovery": ("live_openvpn", "live_openvpn_tcp_recovery", "VPNRS_OVPN_REMOTE", 180),
    "ikev2-echo": ("live_ipsec", "live_ipsec_echo", "VPNRS_IPSEC_GATEWAY", 90),
    "ikev2-dns": ("live_ipsec", "live_ipsec_udp_dns", "VPNRS_IPSEC_GATEWAY", 90),
    "ikev2-rebind": ("live_ipsec", "live_reauth_rebind", "VPNRS_IPSEC_GATEWAY", 180),
}
# Each suite is built only with its protocol's feature (crates/vpn-client/Cargo.toml).
FEATURES = {"live_openvpn": "openvpn", "live_ipsec": "ipsec"}
# On failure, only these lines of the test output are shown: results, the panic
# location and the line after it (the assertion or the client's error), both sides of
# an assertion and the tests' own progress lines, never the captured engine logs.
EXCERPT = re.compile(r"^(test |thread '|assertion| *left:| *right:|failures:|state |tcp echo|"
                     r"udp echo|dns ok|resolved)")


def loopback_socket(value):
    """Only 127/8 and bracketed ::1 with nonzero numeric port are allowed."""
    match = re.fullmatch(r"(?:\[([0-9A-Fa-f:]+)\]|([0-9.]+)):([0-9]{1,5})", value)
    if match is None:
        return False
    try:
        addr = ip_address(match[1] or match[2])
    except ValueError:
        return False
    return addr.is_loopback and 0 < int(match[3]) <= 65535


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("--disposable-loopback-fixture", action="store_true",
                        help="confirm that this local fixture is isolated and authorized")
    parser.add_argument("--preflight", action="store_true", help="validate input without building or using sockets")
    args = parser.parse_args()
    suite, case, endpoint, timeout = CASES[args.case]
    if not args.disposable_loopback_fixture:
        parser.error("explicit --disposable-loopback-fixture confirmation required")
    if not loopback_socket(os.environ.get(endpoint, "")):
        parser.error(endpoint + " must be a literal loopback socket, e.g. 127.0.0.1:12345")
    if args.preflight:
        print(f"{sys.platform} {args.case}: PREFLIGHT OK (interop NOT RUN)")
        return 0

    root = Path(__file__).resolve().parents[2]
    cargo = ["cargo", "test", "--locked", "-p", "vpn-client-rs", "--features", FEATURES[suite],
             "--test", suite]
    try:
        # Building is separate from peer timeout. Never dump build/test logs
        # from this wrapper: the peer fixture credentials must remain local.
        if subprocess.run(cargo + ["--no-run", "--color", "never"], cwd=root,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=900).returncode:
            print(f"{sys.platform} {args.case}: BUILD FAILED", file=sys.stderr)
            return 1
        # Its own process group on Unix, so a timeout stops the test as well as cargo;
        # on Windows cargo's job object already ends the test with it.
        proc = subprocess.Popen(
            cargo + ["--", "--ignored", "--exact", "--test-threads=1", "--format", "pretty",
                     "--color", "never", case],
            cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", start_new_session=os.name != "nt",
        )
        try:
            stdout, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name != "nt":
                os.killpg(proc.pid, signal.SIGKILL)
            proc.kill()
            proc.communicate()
            raise
    except (OSError, subprocess.TimeoutExpired):
        print(f"{sys.platform} {args.case}: runner failed or timed out", file=sys.stderr)
        return 1
    ok = (proc.returncode == 0
          and f"test {case} ... ok" in stdout.splitlines()
          and re.search(r"^test result: ok\. 1 passed; 0 failed;", stdout, re.MULTILINE))
    print(f"{sys.platform} {args.case}: {'PASS' if ok else 'FAIL (missing exact successful case)'}")
    if not ok:
        after_panic = False
        for line in stdout.splitlines():
            if EXCERPT.match(line) or after_panic:
                print(f"  {line}")
            after_panic = line.startswith("thread '") and "panicked at" in line
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
