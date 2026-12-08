#!/usr/bin/env python3
"""Deterministic UDP + TCP DNS server bound strictly to one peer tunnel IP (port 53).

Used inside M1 WireGuard peer containers to verify:
- Distinct per-peer answers for the same `.test` domain across overlapping sessions
- Validated UDP TC=1 -> TCP fallback with fixture-side UDP/TCP query counts
- Bounded no-reply timeout behavior
"""

import argparse
import json
import socket
import struct
import threading
import time


def parse_qname(data: bytes, offset: int):
    labels = []
    pos = offset
    jumped = False
    orig_next = None
    seen = set()
    while True:
        if pos >= len(data):
            raise ValueError("truncated name")
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(data):
                raise ValueError("truncated pointer")
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            if ptr in seen or ptr >= len(data):
                raise ValueError("pointer loop")
            seen.add(ptr)
            if not jumped:
                orig_next = pos + 2
                jumped = True
            pos = ptr
        else:
            pos += 1
            if pos + length > len(data):
                raise ValueError("truncated label")
            labels.append(data[pos : pos + length].decode("ascii").lower())
            pos += length
    next_offset = orig_next if jumped else pos
    return ".".join(labels) + ".", next_offset


def parse_query(data: bytes):
    if len(data) < 12:
        raise ValueError("short header")
    txid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", data[:12])
    if qdcount != 1:
        raise ValueError("expected 1 question")
    qname, off = parse_qname(data, 12)
    if off + 4 > len(data):
        raise ValueError("truncated question")
    qtype, qclass = struct.unpack("!HH", data[off : off + 4])
    return txid, flags, qname, qtype, qclass, data[12 : off + 4]


def encode_ipv4_answer(ip_str: str) -> bytes:
    rdata = socket.inet_aton(ip_str)
    # Name pointer to question at offset 12 (0xC00C), type A (1), class IN (1), TTL 60, rdlen 4
    return struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + rdata


def encode_ipv6_answer(ip_str: str) -> bytes:
    rdata = socket.inet_pton(socket.AF_INET6, ip_str)
    return struct.pack("!HHHIH", 0xC00C, 28, 1, 60, 16) + rdata


class Stats:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.data = {"udp_queries": 0, "tcp_queries": 0, "names": {}}
        self._flush()

    def record(self, proto: str, qname: str, qtype: int):
        with self.lock:
            self.data[f"{proto}_queries"] += 1
            key = f"{proto}:{qname}:{qtype}"
            self.data["names"][key] = self.data["names"].get(key, 0) + 1
            self._flush()

    def _flush(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, sort_keys=True)
            f.write("\n")
        import os

        os.replace(tmp, self.path)


def build_response(query_bytes: bytes, proto: str, cfg: dict, stats: Stats):
    txid, flags, qname, qtype, qclass, question_wire = parse_query(query_bytes)
    stats.record(proto, qname, qtype)

    if qname == cfg["noreply_name"]:
        return None

    rd = flags & 0x0100
    # QR=1, AA=1, RA=1, preserve RD
    base_flags = 0x8480 | rd

    if qname == cfg["tcp_name"]:
        if proto == "udp":
            # Valid TC=1 truncated response with zero answers -> triggers client TCP fallback.
            hdr = struct.pack("!HHHHHH", txid, base_flags | 0x0200, 1, 0, 0, 0)
            return hdr + question_wire
        # TCP response with matching A / AAAA record.
        answers = []
        if qtype == 1:
            answers.append(encode_ipv4_answer(cfg["tcp_ipv4"]))
        elif qtype == 28 and cfg.get("tcp_ipv6"):
            answers.append(encode_ipv6_answer(cfg["tcp_ipv6"]))
        hdr = struct.pack("!HHHHHH", txid, base_flags, 1, len(answers), 0, 0)
        return hdr + question_wire + b"".join(answers)

    if qname == cfg["service_name"]:
        answers = []
        if qtype == 1:
            answers.append(encode_ipv4_answer(cfg["service_ipv4"]))
        elif qtype == 28 and cfg.get("service_ipv6"):
            answers.append(encode_ipv6_answer(cfg["service_ipv6"]))
        hdr = struct.pack("!HHHHHH", txid, base_flags, 1, len(answers), 0, 0)
        return hdr + question_wire + b"".join(answers)

    # NXDOMAIN for unknown names.
    hdr = struct.pack("!HHHHHH", txid, base_flags | 3, 1, 0, 0, 0)
    return hdr + question_wire


def serve_udp(bind_ip: str, port: int, cfg: dict, stats: Stats):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, port))
    while True:
        data, addr = sock.recvfrom(4096)
        try:
            resp = build_response(data, "udp", cfg, stats)
        except Exception:
            continue
        if resp is not None:
            sock.sendto(resp, addr)


def recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError()
        buf.extend(chunk)
    return bytes(buf)


def handle_tcp_conn(conn: socket.socket, cfg: dict, stats: Stats):
    try:
        conn.settimeout(5.0)
        raw_len = recv_exact(conn, 2)
        (msg_len,) = struct.unpack("!H", raw_len)
        body = recv_exact(conn, msg_len)
        resp = build_response(body, "tcp", cfg, stats)
        if resp is not None:
            frame = struct.pack("!H", len(resp)) + resp
            conn.sendall(frame)
    except Exception:
        pass
    finally:
        conn.close()


def serve_tcp(bind_ip: str, port: int, cfg: dict, stats: Stats):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_ip, port))
    srv.listen(32)
    while True:
        conn, _ = srv.accept()
        t = threading.Thread(target=handle_tcp_conn, args=(conn, cfg, stats), daemon=True)
        t.start()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bind", required=True)
    p.add_argument("--port", type=int, default=53)
    p.add_argument("--stats-file", required=True)
    p.add_argument("--service-name", required=True)
    p.add_argument("--service-ipv4", required=True)
    p.add_argument("--service-ipv6", default="")
    p.add_argument("--tcp-name", required=True)
    p.add_argument("--tcp-ipv4", required=True)
    p.add_argument("--tcp-ipv6", default="")
    p.add_argument("--noreply-name", required=True)
    args = p.parse_args()

    def norm(name: str) -> str:
        name = name.strip().lower()
        return name if name.endswith(".") else name + "."

    cfg = {
        "service_name": norm(args.service_name),
        "service_ipv4": args.service_ipv4,
        "service_ipv6": args.service_ipv6,
        "tcp_name": norm(args.tcp_name),
        "tcp_ipv4": args.tcp_ipv4,
        "tcp_ipv6": args.tcp_ipv6,
        "noreply_name": norm(args.noreply_name),
    }
    stats = Stats(args.stats_file)

    t_udp = threading.Thread(target=serve_udp, args=(args.bind, args.port, cfg, stats), daemon=True)
    t_tcp = threading.Thread(target=serve_tcp, args=(args.bind, args.port, cfg, stats), daemon=True)
    t_udp.start()
    t_tcp.start()
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
