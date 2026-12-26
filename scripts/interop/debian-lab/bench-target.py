"""Far end of the benchmark, on the lab target while bench.py runs: counts what a TCP
client uploads until it closes its side, and returns datagrams to their sender. socat, which
serves the functional tests, starts a process for each datagram."""
import socket, sys, threading

address = (sys.argv[1], 5001)


def count(conn):
    with conn:
        total, buf = 0, bytearray(1 << 18)
        while n := conn.recv_into(buf):
            total += n
        conn.sendall(b"%d\n" % total)


def tcp():
    with socket.create_server(address, backlog=16) as listener:
        while True:
            threading.Thread(target=count, args=(listener.accept()[0],), daemon=True).start()


threading.Thread(target=tcp, daemon=True).start()
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
udp.bind(address)
data = bytearray(2048)
while True:
    size, peer = udp.recvfrom_into(data)
    udp.sendto(memoryview(data)[:size], peer)
