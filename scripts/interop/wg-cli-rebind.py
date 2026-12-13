#!/usr/bin/env python3
"""Exercise a real CLI listener across loss of a disposable wireguard-go peer.

POSIX only. The default is proxy --foreground. --daemon also verifies the
reconnecting state, stable session id and explicit disconnect over the local
control socket. --restart starts a fresh peer process with the same disposable
static identities rather than resuming the first. All host-facing listeners are
on 127.0.0.1. Never uses an existing daemon, profile, credentials or lab VM.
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

    # Keep the peer private key off disk and both seeds out of argv, logs
    # and the environment. Each CLI key file is private and temporary.
    seeds = os.urandom(64) if args.restart else None

    def spawn_peer(profile_dir):
        cmd = [args.peer, "-profile-dir", profile_dir, "-status-file", status_file]
        if args.restart:
            cmd.append("-restart-fixture")
        with log.open("x") as output:
            proc = subprocess.Popen(cmd, stdout=output, stderr=subprocess.STDOUT,
                                    stdin=subprocess.PIPE if args.restart else subprocess.DEVNULL)
        try:
            if args.restart:
                with proc.stdin:
                    proc.stdin.write(seeds)
            wait_for(lambda: live(proc, log, "^READY$"), 20, "peer not ready")
        except BaseException:
            stop(proc, signal.SIGTERM)
            raise
        return proc

    def exercise(proxy):
        nonlocal peer, log, status_file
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

            # Repeated writes activate WireGuard's ordinary failed-rekey timer
            # (not the 540 s idle path). Stop only our own child.
            started = time.monotonic()
            if args.restart:
                check(stop(peer, signal.SIGTERM) == 0, "old peer did not exit cleanly")
            else:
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
                if not args.restart:
                    peer.send_signal(signal.SIGCONT)

        if args.restart:
            old_pid = peer.pid
            status_file = tmp / "new-handshake"
            log = tmp / "new-peer.log"
            peer = spawn_peer(tmp / "new-profiles")
            check(peer.pid != old_pid, "expected a new peer process")
            check((profiles / "desktop.toml").read_bytes() ==
                  (tmp / "new-profiles" / "desktop.toml").read_bytes(),
                  "replacement peer changed its advertised identity or endpoint")
            print("old peer exited; replacement ready with unchanged profile")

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
        wait_for(lambda: status_file.is_file() and status_file.read_text() == "HANDSHAKE ok\n",
                 5, "missing recovered peer handshake")
        check(peer.poll() is None, "peer exited before recovery")
        print(f"old relay closed after {elapsed:.1f}s; new handshake and echo on original listener")

    with proxy_log.open("w") as err:
        peer = spawn_peer(profiles)
        try:
            try:
                if args.daemon:
                    command("connect", "--profile", name)
                cmd = [*cli, "proxy", "--profile", name, "--listen", "127.0.0.1:0",
                       "--remote", "[fd99::1]:7"]
                if not args.daemon:
                    cmd.append("--foreground")
                proxy = subprocess.Popen(cmd, env=env, stderr=err, stdout=subprocess.DEVNULL)
                try:
                    exercise(proxy)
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
    mode = "daemon" if args.daemon else "foreground"
    print("PASS", f"{mode}-restart" if args.restart else mode)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--daemon", action="store_true")
    parser.add_argument("--restart", action="store_true")
    opts = parser.parse_args()
    if os.name != "posix":
        parser.error("requires SIGSTOP/SIGCONT on a POSIX host")
    with tempfile.TemporaryDirectory(prefix="wg-cli-") as work:
        run(opts, Path(work))
