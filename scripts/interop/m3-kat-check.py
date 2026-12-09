#!/usr/bin/env python3
"""Log sanitizer and known-answer (KAT) extractor for the M3 strongSwan lab.

Run with `python3 -I`. Subcommands:

  sanitize <secrets-file>            stdin -> stdout: redact every strongSwan hex-dump row,
                                     every value listed in <secrets-file> (one per line) and
                                     every run of 32 or more hex digits
  extract <gw-log> <oracle-sas> <out> parse a raw `ike 4, chd 4` gateway log plus the
                                     oracle's `swanctl --list-sas` output, check that the
                                     pinned AEAD suite was negotiated, and write the KAT file
  check <kat-file>                   validate a KAT file against the fixed schema
  values <kat-file>                  print every KAT value, one per line (for leak checks)
  assert-clean <log>...              fail if a sanitized log still holds hex-dump-shaped data
  selftest                           sanitizer and parser self-test on dump lines in the
                                     strongSwan 6.0.1 format

Dump format (strongSwan 6.0.1, src/libstrongswan/utils/utils/memory.c and
src/libcharon/bus/listeners/file_logger.c): a `%B` argument prints
`=> <len> bytes @ <ptr>` and then rows `"%4d: <hex pairs>  <ascii>"`; the file logger
prefixes every line with `[<time> ]NN[GRP][ <name|id>] `.
"""

import re
import sys

# Optional time prefix, thread, group (with the level digit when log_level is set), name.
PREFIX = r"(?:.*?)\d{2}\[[A-Z]{3}\d?\](?: <[^>]*>)? "
HEADER_RE = re.compile(r"^" + PREFIX + r"(?P<label>.+?) => (?P<len>\d+) bytes @ (?:0x[0-9a-fA-F]+|\(nil\))$")
ROW_RE = re.compile(r"^(?P<prefix>" + PREFIX + r") *(?P<off>\d+): (?P<hex>[0-9A-F]{2}(?: [0-9A-F]{2})*)")
LONG_HEX_RE = re.compile(r"[0-9A-Fa-f]{32,}")
# Any dump-row shape, whatever the prefix: an offset and at least four hex pairs.
DUMP_SHAPE_RE = re.compile(r"\b\d+: [0-9A-F]{2}(?: [0-9A-F]{2}){3,}")

# KAT schema: key -> gateway log label (None: taken from elsewhere).
SCHEMA = {
    "ke_secret": "key exchange secret",
    "ni": None,
    "nr": None,
    "spi_i": None,
    "spi_r": None,
    "skeyseed": "SKEYSEED",
    "sk_d": "Sk_d secret",
    "sk_ei": "Sk_ei secret",
    "sk_er": "Sk_er secret",
    "sk_pi": "Sk_pi secret",
    "sk_pr": "Sk_pr secret",
    "child_enc_i": "encryption initiator key",
    "child_enc_r": "encryption responder key",
    "msk": None,
}
PINNED_IKE = "IKE:AES_GCM_16_256/PRF_HMAC_SHA2_256/ECP_256"
PINNED_ESP = "ESP:AES_GCM_16_256/NO_EXT_SEQ"
KEY_LINE_RE = re.compile(r"^([a-z_]+)=([0-9a-f]+)$")


def die(msg):
    sys.exit(f"m3-kat-check: {msg}")


def read_secrets(path):
    with open(path, encoding="utf-8") as f:
        return [s for s in (line.strip() for line in f) if s]


def sanitize_line(line, secrets):
    m = ROW_RE.match(line)
    if m:
        return f"{m.group('prefix')}[DUMP-ROW-REDACTED]\n"
    for s in secrets:
        line = line.replace(s, "[SECRET-REDACTED]")
    return LONG_HEX_RE.sub("[HEX-REDACTED]", line)


def cmd_sanitize(secrets_path):
    secrets = read_secrets(secrets_path)
    for line in sys.stdin:
        sys.stdout.write(sanitize_line(line, secrets))


def parse_dumps(lines):
    """Returns [(label, bytes)] for every complete %B dump in the log, in order."""
    dumps = []
    current = None
    for line in lines:
        line = line.rstrip("\n")
        h = HEADER_RE.match(line)
        if h:
            current = (h.group("label"), int(h.group("len")), bytearray())
            dumps.append(current)
            continue
        r = ROW_RE.match(line)
        if r and current is not None:
            current[2].extend(bytes.fromhex(r.group("hex")))
            continue
        current = None
    out = []
    for label, length, data in dumps:
        if len(data) != length:
            die(f"dump '{label}' has {len(data)} bytes, header says {length}")
        out.append((label, bytes(data)))
    return out


def single(dumps, label):
    found = [d for (l, d) in dumps if l == label]
    if len(found) != 1:
        die(f"expected exactly one '{label}' dump, found {len(found)}")
    return found[0]


def cmd_extract(gw_log, oracle_sas, out_path):
    with open(gw_log, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    text = "".join(lines)
    for pinned in (PINNED_IKE, PINNED_ESP):
        if f"selected proposal: {pinned}" not in text:
            die(f"gateway did not select the pinned suite {pinned}")
    dumps = parse_dumps(lines)
    kat = {}
    for key, label in SCHEMA.items():
        if label:
            kat[key] = single(dumps, label)
    nonces = single(dumps, "nonces")
    if len(nonces) != 64:
        die(f"expected 32-byte nonces (64 bytes total), got {len(nonces)}")
    kat["ni"], kat["nr"] = nonces[:32], nonces[32:]
    # keymat_v2.c get_psk_sig dumps "secret" for every AUTH it builds or verifies;
    # after EAP that secret is the MSK, so all dumps must agree.
    msks = {d for (l, d) in dumps if l == "secret"}
    if len(msks) != 1:
        die(f"expected one distinct EAP MSK ('secret' dump), found {len(msks)}")
    kat["msk"] = msks.pop()
    if len(kat["msk"]) != 64:
        die(f"EAP-MSCHAPv2 MSK should be 64 bytes, got {len(kat['msk'])}")
    with open(oracle_sas, encoding="utf-8", errors="replace") as f:
        sas = f.read()
    m = re.search(r"\b([0-9a-f]{16})_i\*? ([0-9a-f]{16})_r\b", sas)
    if not m:
        die("no IKE SPIs in the oracle's swanctl --list-sas output")
    kat["spi_i"], kat["spi_r"] = bytes.fromhex(m.group(1)), bytes.fromhex(m.group(2))
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("# Ephemeral session values from one stock strongSwan 6.0.1 lab run (gateway log at\n"
                "# ike 4, chd 4). The gateway, its keys and the session were torn down after capture;\n"
                "# no value here authenticates anything. Written by scripts/interop/m3-kat-check.py.\n")
        f.write(f"# suite: {PINNED_IKE} {PINNED_ESP}\n")
        for key in SCHEMA:
            f.write(f"{key}={kat[key].hex()}\n")
    check(out_path)
    print(f"m3-kat-check: wrote {len(SCHEMA)} KAT values to {out_path}")


def check(path):
    seen = {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            m = KEY_LINE_RE.match(line)
            if not m:
                die(f"{path}:{n}: not a 'key=lowercase-hex' line")
            key = m.group(1)
            if key not in SCHEMA:
                die(f"{path}:{n}: key '{key}' is not in the KAT schema")
            if key in seen:
                die(f"{path}:{n}: duplicate key '{key}'")
            if len(m.group(2)) % 2:
                die(f"{path}:{n}: odd-length hex")
            seen[key] = m.group(2)
    missing = [k for k in SCHEMA if k not in seen]
    if missing:
        die(f"{path}: missing keys {missing}")
    return seen


def cmd_assert_clean(paths):
    """Fails if a sanitized log still holds anything shaped like a hex dump row."""
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                if DUMP_SHAPE_RE.search(line) or LONG_HEX_RE.search(line):
                    die(f"{path}:{n}: hex dump data survived sanitizing")


def cmd_values(path):
    for value in check(path).values():
        print(value)


def cmd_selftest():
    key = bytes(range(0x30, 0x30 + 20))
    rows = [f"12[IKE] Sk_d secret => {len(key)} bytes @ 0x7f3a2c001230"]
    for off in range(0, len(key), 16):
        chunk = key[off:off + 16]
        hexpart = " ".join(f"{b:02X}" for b in chunk).ljust(16 * 3 - 1)
        ascii_part = "".join(chr(b) if 31 < b < 127 else "." for b in chunk)
        rows.append(f"12[IKE] {off:4d}: {hexpart}  {ascii_part}")
    rows.append("12[IKE] <rw-oracle|1> authentication of 'vpnrs-m3-gw.test' (myself) with ECDSA_WITH_SHA256_DER successful")
    rows.append("05[CFG] loaded EAP shared key for: 'vpnrs-oracle@vpnrs-m3.test' secret pw-not-real-123")
    dumps = parse_dumps([r + "\n" for r in rows])
    assert dumps == [("Sk_d secret", key)], dumps
    clean = "".join(sanitize_line(r + "\n", ["pw-not-real-123"]) for r in rows)
    assert key.hex().upper()[:8] not in clean.replace(" ", ""), clean
    assert "0123456789:;<=>?@C" not in clean
    assert "pw-not-real-123" not in clean, clean
    assert clean.count("[DUMP-ROW-REDACTED]") == 2, clean
    assert "authentication of 'vpnrs-m3-gw.test'" in clean
    assert not any(DUMP_SHAPE_RE.search(l) or LONG_HEX_RE.search(l) for l in clean.splitlines())

    # The same rows with a time_format prefix and log_level digits are still redacted.
    for prefix in ("Dec  8 15:05:01 12[IKE4] ", "2026-12-08T15:05:01 12[IKE4] <rw-oracle|1> "):
        variant = [prefix + r.split("] ", 1)[1] for r in rows[:3]]
        dumps = parse_dumps([r + "\n" for r in variant])
        assert dumps == [("Sk_d secret", key)], (prefix, dumps)
        redacted = "".join(sanitize_line(r + "\n", []) for r in variant)
        assert redacted.count("[DUMP-ROW-REDACTED]") == 2, redacted
        assert not any(DUMP_SHAPE_RE.search(l) for l in redacted.splitlines())

    # The independent shape check catches a row the prefix regex would miss.
    assert DUMP_SHAPE_RE.search("custom-prefix    0: 30 31 32 33 34 35 36 37  01234567")
    print("m3-kat-check: selftest passed")


def main(argv):
    if len(argv) < 2:
        die(__doc__)
    cmd = argv[1]
    if cmd == "sanitize" and len(argv) == 3:
        cmd_sanitize(argv[2])
    elif cmd == "extract" and len(argv) == 5:
        cmd_extract(argv[2], argv[3], argv[4])
    elif cmd == "check" and len(argv) == 3:
        check(argv[2])
        print(f"m3-kat-check: {argv[2]} matches the KAT schema")
    elif cmd == "assert-clean" and len(argv) >= 3:
        cmd_assert_clean(argv[2:])
    elif cmd == "values" and len(argv) == 3:
        cmd_values(argv[2])
    elif cmd == "selftest" and len(argv) == 2:
        cmd_selftest()
    else:
        die(f"bad arguments: {argv[1:]}")


if __name__ == "__main__":
    main(sys.argv)
