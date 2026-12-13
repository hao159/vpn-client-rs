#!/usr/bin/env python3
"""Exercise a real CLI listener across loss of a disposable wireguard-go peer.

POSIX only. The default is proxy --foreground. --daemon also verifies the
reconnecting state, stable session id and explicit disconnect over the local
control socket. The only host-facing listeners are on 127.0.0.1. Never uses
an existing daemon, profile, peer, credentials, VPN VM or host network config.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait_for(check_fn, seconds, message):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check_fn()
        if result:
            return result
        time.sleep(0.15)
    raise RuntimeError(message)


def stop(proc, sig):
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return proc.returncode


def echo(conn, payload):
    conn.sendall(payload)
    data = bytearray()
    while len(data) < len(payload):
        block = conn.recv(len(payload) - len(data))
        if not block:
            raise EOFError("premature EOF on the CLI listener")
        data.extend(block)
    check(data == payload, "unexpected payload from the CLI listener")


def run(args, tmp):
    profiles = tmp / "profiles"
    log = tmp / "peer.log"
    status_file = tmp / "handshake"
    proxy_log = tmp / "proxy.log"
    env = dict(os.environ, VPNRS_RUNTIME_DIR=str(tmp / "run"))
    cli = [args.cli, "--profiles-dir", profiles]
    name = "desktop"

    def command(*cmd):
        return subprocess.run([*cli, *cmd], env=env, check=True, timeout=20,
                              stdout=subprocess.PIPE, text=True).stdout

    def status():
        doc = json.loads(command("status", "--json"))
        check(doc["schema_version"] == 1, "unexpected status schema")
        return doc["sessions"]

    def session():
        sessions = status()
        check(len(sessions) == 1, "expected exactly one session")
        row = sessions[0]
        check(row["profile"] == name and row["protocol"] == "wireguard",
              "daemon is not using the fixture profile")
        return row

    def live(proc, path, regex):
        check(proc.poll() is None, f"{path.name}: child exited early")
        return re.search(regex, path.read_text(), re.MULTILINE)

    def handshakes():
        return set(re.findall(r"last_handshake_time_sec=([1-9][0-9]*)", log.read_text()))

    def exercise(peer, proxy):
        listening = wait_for(lambda: live(proxy, proxy_log, r"^listening on 127\.0\.0\.1:(\d+)$"),
                             30, "proxy did not start")
        local = ("127.0.0.1", int(listening.group(1)))
        with socket.create_connection(local, timeout=10) as old:
            echo(old, b"before-loss")
            wait_for(lambda: status_file.is_file() and status_file.read_text() == "HANDSHAKE ok\n",
                     5, "missing peer handshake")
            before = wait_for(handshakes, 15, "missing authenticated peer stats")
            if args.daemon:
                initial = session()
                check(initial["state"] == "connected", "not connected before outage")

            # Pause only the process this test spawned. Repeated writes activate
            # WireGuard's ordinary failed-rekey timer (not the 540 s idle path).
            started = time.monotonic()
            peer.send_signal(signal.SIGSTOP)
            try:
                old.settimeout(1.5)
                while time.monotonic() - started < 180:
                    check(proxy.poll() is None, "proxy terminated during outage")
                    try:
                        old.sendall(b"outage")
                        check(not old.recv(1), "unexpected echo while peer was stopped")
                        break
                    except socket.timeout:
                        continue
                    except (ConnectionResetError, BrokenPipeError):
                        break
                else:
                    raise RuntimeError("stale relay still open after 180 s")
                elapsed = time.monotonic() - started
                check(elapsed >= 90, "relay closed before WireGuard failed-rekey expiry")
                if args.daemon:
                    during = session()
                    check(during["session_id"] == initial["session_id"] and
                          during["state"] in ("connecting", "reconnecting"),
                          "daemon did not retain a reconnecting session")
            finally:
                peer.send_signal(signal.SIGCONT)

        # The existing listener must work without restarting the listener,
        # reconnecting via CLI, or reloading the profile.
        def recovered():
            check(proxy.poll() is None, "original listener exited")
            if args.daemon:
                current = session()
                check(current["session_id"] == initial["session_id"], "session id changed")
                if current["state"] != "connected":
                    return False
            try:
                with socket.create_connection(local, timeout=3) as new:
                    echo(new, b"after-recovery")
                return True
            except (ConnectionResetError, BrokenPipeError, socket.timeout, EOFError):
                return False

        wait_for(recovered, 45, "no new echo through original CLI listener")
        wait_for(lambda: handshakes() - before, 20, "no new peer handshake")
        print(f"old relay closed after {elapsed:.1f}s; new handshake and echo on original listener")

    with log.open("w") as out, proxy_log.open("w") as err:
        peer = subprocess.Popen([args.peer, "-profile-dir", profiles, "-status-file", status_file],
                                stdout=out, stderr=subprocess.STDOUT)
        try:
            wait_for(lambda: live(peer, log, "^READY$"), 20, "peer not ready")
            try:
                if args.daemon:
                    command("connect", "--profile", name)
                cmd = [*cli, "proxy", "--profile", name, "--listen", "127.0.0.1:0",
                       "--remote", "[fd99::1]:7"]
                if not args.daemon:
                    cmd.append("--foreground")
                proxy = subprocess.Popen(cmd, env=env, stderr=err, stdout=subprocess.DEVNULL)
                try:
                    exercise(peer, proxy)
                finally:
                    code = stop(proxy, signal.SIGINT)
                check(code == 0, f"proxy exit {code}")
                if args.daemon:
                    command("disconnect", "--profile", name)
                    check(not status(), "session retained after disconnect")
            finally:
                if args.daemon:
                    command("disconnect", "--all", "--stop")
        finally:
            code = stop(peer, signal.SIGTERM)
        check(code == 0, f"peer exit {code}")
    print("PASS", "daemon" if args.daemon else "foreground")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--daemon", action="store_true")
    opts = parser.parse_args()
    if os.name != "posix":
        parser.error("requires SIGSTOP/SIGCONT on a POSIX host")
    with tempfile.TemporaryDirectory(prefix="wg-cli-") as work:
        run(opts, Path(work))
