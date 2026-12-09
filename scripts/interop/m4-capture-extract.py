#!/usr/bin/env python3
"""Extract a FortiGate gateway-authentication known answer from a strongSwan oracle log.

Run with `python3 -I`. The oracle is a stock strongSwan 6.0.1 initiator logging at
`ike 4, enc 4, net 4` (see scripts/interop/m4-capture.sh). Subcommands:

  extract <oracle-log> <gateway-id> <fortios> <unix-time> <out>
      read the first IKE_AUTH response that carries the gateway's AUTH, and write the
      IDr, the CERT payloads in wire order, the AUTH method and data, and the octets the
      oracle verified that AUTH over (RFC 7296 section 2.15), plus the measured sizes
  check <kat-file>
      validate a known-answer file against the fixed schema

The octets hold prf(SK_pr, IDr') of a torn-down session; nothing in the file
authenticates anything once the run's keys are deleted.
"""

import re
import sys

PREFIX = r"(?:.*?)\d{2}\[[A-Z]{3}\d?\](?: <[^>]*>)? "
HEADER_RE = re.compile(r"^" + PREFIX + r"(?P<label>.*?)=> (?P<len>\d+) bytes @ (?:0x[0-9a-fA-F]+|\(nil\))$")
ROW_RE = re.compile(r"^" + PREFIX + r" *\d+: (?P<hex>[0-9A-F]{2}(?: [0-9A-F]{2})*)")
VALUE_RE = re.compile(r"^" + PREFIX + r"\s+=> (?P<value>\d+)$")
RULE_RE = re.compile(r"^" + PREFIX + r"\s+parsing rule (?P<n>\d+) (?P<kind>[A-Z_0-9]+)$")
PAYLOAD_RE = re.compile(r"^" + PREFIX + r"parsing (?P<type>[A-Z_]+) payload, \d+ bytes left$")
PARSED_RE = re.compile(r"^" + PREFIX + r"parsed IKE_AUTH response (?P<id>\d+) \[ (?P<list>.*) \]$")
INIT_RE = re.compile(r"^" + PREFIX + r"parsed IKE_SA_INIT response 0 \[ (?P<list>.*) \]$")
RECEIVED_RE = re.compile(r"^" + PREFIX + r"received packet: from .* \((?P<len>\d+) bytes\)$")
OCTETS_LABEL = "octets = message + nonce + prf(Sk_px, IDx') + IntAuth "
PROPOSAL_RE = re.compile(r"^" + PREFIX + r"selected proposal: (?P<p>IKE:\S+)$")

# key -> required; "cert" repeats, every other key appears exactly once.
SCHEMA = {
    "fortios": "text",
    "captured_at": "int",
    "gateway_id": "text",
    "ike_proposal": "text",
    "init_payloads": "text",
    "auth_payloads": "text",
    "auth_response_bytes": "int",
    "idr_type": "int",
    "idr": "hex",
    "cert": "hex",
    "auth_method": "int",
    "auth_data": "hex",
    "octets": "hex",
}


def die(msg):
    sys.exit(f"m4-capture-extract: {msg}")


def parse_payloads(lines):
    """Returns [(type, {rule: int|bytes})] for the payloads parsed in `lines`."""
    payloads = []
    rule = None
    dump = None
    for line in lines:
        line = line.rstrip("\n")
        if dump is not None:
            r = ROW_RE.match(line)
            if r:
                dump[1].extend(bytes.fromhex(r.group("hex")))
                continue
            if len(dump[1]) != dump[0]:
                die(f"dump has {len(dump[1])} bytes, header says {dump[0]}")
            if payloads and rule is not None:
                payloads[-1][1][rule] = bytes(dump[1])
            dump = None
            rule = None
        p = PAYLOAD_RE.match(line)
        if p:
            payloads.append((p.group("type"), {}))
            rule = None
            continue
        m = RULE_RE.match(line)
        if m:
            rule = int(m.group("n"))
            continue
        v = VALUE_RE.match(line)
        if v and rule is not None and payloads:
            payloads[-1][1][rule] = int(v.group("value"))
            rule = None
            continue
        h = HEADER_RE.match(line)
        if h and rule is not None and h.group("label").strip() == "":
            dump = (int(h.group("len")), bytearray())
    return payloads


def dumps_labelled(lines, label):
    out = []
    current = None
    for line in lines:
        line = line.rstrip("\n")
        h = HEADER_RE.match(line)
        if h:
            current = (int(h.group("len")), bytearray()) if h.group("label") == label else None
            if current is not None:
                out.append(current)
            continue
        r = ROW_RE.match(line)
        if r and current is not None:
            current[1].extend(bytes.fromhex(r.group("hex")))
            continue
        current = None
    for length, data in out:
        if len(data) != length:
            die(f"'{label}' dump has {len(data)} bytes, header says {length}")
    return [bytes(d) for _, d in out]


def cmd_extract(log, gateway_id, fortios, captured_at, out_path):
    with open(log, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    # The response that carries the gateway's AUTH is the first parsed IKE_AUTH response
    # whose payload list holds AUTH (with EAP that is response 1).
    end = next((i for i, l in enumerate(lines) if (m := PARSED_RE.match(l.rstrip("\n"))) and "AUTH" in m.group("list").split()), None)
    if end is None:
        die("no IKE_AUTH response with an AUTH payload in the log")
    auth_list = PARSED_RE.match(lines[end].rstrip("\n")).group("list")
    starts = [i for i in range(end) if "parsing ID_RESPONDER payload," in lines[i]]
    if not starts:
        die("no IDr payload parsed before the AUTH response")
    start = starts[-1]
    size = [int(m.group("len")) for l in lines[:start] if (m := RECEIVED_RE.match(l.rstrip("\n")))]
    if not size:
        die("no received packet size before the AUTH response")
    init = [m.group("list") for l in lines[:start] if (m := INIT_RE.match(l.rstrip("\n")))]
    proposal = [m.group("p") for l in lines[:start] if (m := PROPOSAL_RE.match(l.rstrip("\n")))]
    if len(init) != 1 or len(set(proposal)) != 1:
        die("expected exactly one IKE_SA_INIT exchange before the AUTH response")
    # The "parsed" line ends the last payload's dump, so it is part of the slice.
    payloads = parse_payloads(lines[start:end + 1])
    idr = [p for t, p in payloads if t == "ID_RESPONDER"]
    certs = [p for t, p in payloads if t == "CERTIFICATE"]
    auth = [p for t, p in payloads if t == "AUTH"]
    if len(idr) != 1 or len(auth) != 1 or not certs:
        die(f"expected one IDr, one AUTH and some CERT payloads, got {[t for t, _ in payloads]}")
    for p in idr + auth + certs:
        if 10 not in p or (14 not in p and 11 not in p):
            die("a payload's type or data field was not logged")
    for c in certs:
        if c.get(10) != 4:
            die(f"CERT encoding {c.get(10)} is not X.509 signature (4)")
    octets = dumps_labelled(lines[end:], OCTETS_LABEL)
    if not octets:
        die("the oracle did not log the octets it verified")
    kat = [
        ("fortios", fortios),
        ("captured_at", str(int(captured_at))),
        ("gateway_id", gateway_id),
        ("ike_proposal", proposal[0]),
        ("init_payloads", init[0]),
        ("auth_payloads", auth_list),
        ("auth_response_bytes", str(size[-1])),
        ("idr_type", str(idr[0][10])),
        ("idr", idr[0][14].hex()),
    ]
    kat += [("cert", c[14].hex() if 14 in c else c[11].hex()) for c in certs]
    kat += [
        ("auth_method", str(auth[0][10])),
        ("auth_data", auth[0][14].hex()),
        ("octets", octets[0].hex()),
    ]
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(
            "# Gateway authentication from one FortiGate-VM lab run, as a stock strongSwan 6.0.1\n"
            "# initiator received and verified it. Throwaway certificates; the session, its keys\n"
            "# and the gateway configuration were removed after capture.\n"
            "# Written by scripts/interop/m4-capture-extract.py.\n"
        )
        for k, v in kat:
            f.write(f"{k}={v}\n")
    cmd_check(out_path)


def cmd_check(path):
    seen = {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            key, sep, value = line.partition("=")
            if not sep or key not in SCHEMA:
                die(f"{path}:{n}: unexpected field '{key}'")
            kind = SCHEMA[key]
            if kind == "hex" and not re.fullmatch(r"(?:[0-9a-f]{2})+", value):
                die(f"{path}:{n}: '{key}' is not lowercase hex")
            if kind == "int" and not value.isdigit():
                die(f"{path}:{n}: '{key}' is not a number")
            seen[key] = seen.get(key, 0) + 1
    for key in SCHEMA:
        count = seen.get(key, 0)
        if count == 0 or (key != "cert" and count != 1):
            die(f"{path}: '{key}' appears {count} times")
    print(f"m4-capture-extract: {path} ok")


def main(argv):
    if len(argv) == 7 and argv[1] == "extract":
        cmd_extract(*argv[2:])
    elif len(argv) == 3 and argv[1] == "check":
        cmd_check(argv[2])
    else:
        die(__doc__.strip().splitlines()[0] + " (see the module docstring for usage)")


if __name__ == "__main__":
    main(sys.argv)
