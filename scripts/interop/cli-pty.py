#!/usr/bin/env python3
"""Runs one vpn-client command on a pseudo-terminal and answers its password prompt.

    cli-pty.py <secret-file> <line> <prompt-prefix> <transcript> -- <command> [args...]

The answer is line <line> (1-based) of <secret-file>. It is typed once, after a prompt
line that starts with <prompt-prefix> (the CLI's fixed `[vpn-client <profile> → <server>]`
prefix) and ends in ": ". It is never printed. The command's terminal output goes to
<transcript> and stdout. The run fails when:

- no prompt appears, or a second one does;
- the transcript holds the secret (the terminal echoed it);
- the command runs over 180 s or exits non-zero.

The exit status is 0 on success, or 1.
"""

import os
import pty
import re
import select
import signal
import sys
import time

TIMEOUT_S = 180
PROMPT = re.compile(rb"(?:^|\n)(\[vpn-client [^\]\r\n]*\][^\r\n]*: )$")


def fail(message):
    sys.exit(f"cli-pty: {message}")


def read_secret(path, line):
    with open(path, "rb") as f:
        lines = f.read().splitlines()
    if not 1 <= line <= len(lines) or not lines[line - 1]:
        fail(f"{path} has no line {line}")
    return lines[line - 1]


def run(secret, prefix, command):
    """Runs `command` on a pty; returns (exit status, transcript, prompt lines)."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvp(command[0], command)
        finally:
            os._exit(127)
    transcript = b""
    prompts = []
    deadline = time.monotonic() + TIMEOUT_S
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                os.kill(pid, signal.SIGTERM)
                raise TimeoutError
            ready, _, _ = select.select([fd], [], [], min(left, 1.0))
            if not ready:
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError:  # EIO: the command closed the terminal
                break
            if not chunk:
                break
            transcript += chunk
            m = PROMPT.search(transcript)
            if m and len(prompts) < transcript.count(b"[vpn-client "):
                line = m.group(1)
                prompts.append(line)
                if len(prompts) > 1:
                    os.kill(pid, signal.SIGTERM)
                    break
                if not line.startswith(prefix):
                    os.kill(pid, signal.SIGTERM)
                    break
                os.write(fd, secret + b"\n")
    except TimeoutError:
        os.waitpid(pid, 0)
        return None, transcript, prompts
    finally:
        os.close(fd)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), transcript, prompts


def main():
    args = sys.argv[1:]
    if len(args) < 6 or args[4] != "--":
        fail("usage: cli-pty.py <secret-file> <line> <prompt-prefix> <transcript> -- <command> [args...]")
    secret_file, line, prefix, transcript_path, command = args[0], int(args[1]), args[2], args[3], args[5:]
    secret = read_secret(secret_file, line)
    code, transcript, prompts = run(secret, prefix.encode(), command)
    leaked = secret in transcript
    if leaked:
        transcript = transcript.replace(secret, b"[REDACTED]")
    with open(transcript_path, "wb") as f:
        f.write(transcript)
    sys.stdout.write(transcript.decode("utf-8", "replace"))
    if leaked:
        fail("the secret reached the terminal output")
    if code is None:
        fail(f"the command ran over {TIMEOUT_S} s")
    if not prompts:
        fail("no password prompt appeared")
    if len(prompts) > 1:
        fail(f"{len(prompts)} prompts appeared, expected one")
    if not prompts[0].startswith(prefix.encode()):
        fail(f"the prompt does not start with {prefix!r}: {prompts[0]!r}")
    if code != 0:
        fail(f"the command exited with {code}")
    print(f"cli-pty: answered one prompt: {prompts[0].decode('utf-8', 'replace').strip()}")


if __name__ == "__main__":
    main()
