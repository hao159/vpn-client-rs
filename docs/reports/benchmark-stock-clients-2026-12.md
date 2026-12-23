# Benchmark against the stock clients (2026-12-22)

**Uploads over WireGuard, OpenVPN over UDP and IPsec are slower than with the stock clients, by a factor of 1.7 to 3.4.** Downloads are in the same range, and for transports over TCP uploads are too. The library connects faster and uses less processor time and memory, with the limits named below.

Each number is the median of 10 runs after one warm-up run, with the standard deviation in brackets. Ten runs are too few for a P95. Library and stock client took turns, with the same server, profile, cipher, MTU and path. Code: commit `ed31f9a`, release build.

## Throughput

One TCP connection to a host behind the server, in Mbit/s.

| Service | Download, library | Download, stock | Upload, library | Upload, stock |
| --- | --- | --- | --- | --- |
| WireGuard, MTU 1360 | 113 (13) | 121 (7) | **74 (22)** | 125 (14) |
| OpenVPN, UDP | 89 (10) | 106 (9) | **33 (5)** | 80 (6) |
| OpenVPN, TCP | 140 (17) | 121 (16) | 141 (14) | 147 (15) |
| strongSwan, IKEv2 with EAP | 120 (12) | 119 (20) | **33 (9)** | 112 (10) |
| Libreswan, pre-shared key | 128 (12) | 115 (13) | **37 (11)** | 129 (20) |
| SoftEther SSTP | 128 (13) | 99 (11) | 153 (13) | 83 (10) |

UDP echoes at 40 Mbit/s lost 0.16 to 0.26 % in every tunnel over UDP, with either client, and none in the median over TCP.

Downloads of the library and the stock client differ by less than two standard deviations, except for SSTP. That is no ranking.

## Why uploads are slower

The path to the lab loses packets in short bursts. Stock clients leave the repair to the TCP of the kernel. The library uses the TCP of [smoltcp](https://github.com/smoltcp-rs/smoltcp), which as a sender:

- repeats one segment for each fast retransmission and does not use the selective acknowledgements it receives, so after a burst it waits for its timeout of 200 ms. In a capture of an upload of 20 s, 49 such pauses took about 10 s;
- grows its window slowly after that ([#1275](https://github.com/smoltcp-rs/smoltcp/issues/1275)).

Three observations support this. OpenVPN is slow over UDP and not over TCP, where the kernel repairs the path outside the tunnel. In a download the kernel of the other host is the sender, and the rates are alike. The processor is not the limit, since the library needs less of it. The remaining cause, encryption or the engine loop, would show in all of them.

Nothing was changed for this. A shorter timeout or another congestion control would treat the symptom. A fork with selective acknowledgements would put a TCP sender under our own maintenance; [ADR 0003](../adr/0003-smoltcp-userspace-stack.md) says why there is none. OpenVPN over TCP is an alternative where uploads matter, at the price of the known effects of TCP inside TCP.

The MTU matters too: packets of a tunnel with an MTU of 1420 do not fit the path to this lab, which carries 1420 bytes outside. They are fragmented, and the stock `wireguard-go` did not finish an upload. Hence 1360 here. That is a property of this path and no general advice.

## Connection and interruption

| Service | First answer, library | First answer, stock | Pause after a server restart, library | Pause, stock |
| --- | --- | --- | --- | --- |
| WireGuard | 12 ms (1) | 2606 ms (5872) | 14.8 s | 15.2 s |
| OpenVPN, UDP | 35 ms (1) | 56 ms (2) | 3.6 s | 3.4 s |
| OpenVPN, TCP | 96 ms (2) | 168 ms (2) | 0.6 s | 1.2 s |
| strongSwan | 38 ms (1) | 382 ms (5) | 0.6 s | 4.1 s |
| Libreswan | 21 ms (1) | 359 ms (14) | 0.6 s | 4.1 s |
| SoftEther SSTP | 1187 ms (357) | 3036 ms (1000) | see below | does not return |

- The stock figures include the start of the client and its tools, and the setup of an interface and routes, which the library does not have. They are what a user waits for, not the speed of the protocol.
- WireGuard has no message that ends a session. Both clients notice the restart only when 15 s pass without an answer.
- Each pause was measured with a new session. A session whose server drops it again soon after each connect waits longer every time, by design.
- The stock strongSwan client was set to reconnect, which it does not do by default.
- SSTP ends the session if the server closes it in order, unless the application sets `after_server_close`. With it the session was back after 1.3 s once the server answered again; after a crash in about 2 s.

The pauses were measured a few commits before `ed31f9a`; the code in between concerns revocation lists, UDP buffers and errors of refused logins.

## Processor and memory

| Service | Processor seconds per GiB, library | Stock | Memory, library | Stock |
| --- | --- | --- | --- | --- |
| WireGuard | 20 | 42 (wireguard-go) | 7 MiB | 29 MiB |
| OpenVPN, UDP | 23 | 30 | 8 MiB | 9 MiB |
| OpenVPN, TCP | 19 | 27 | 9 MiB | 9 MiB |
| strongSwan | 19 | 43 | 8 MiB | 20 MiB |
| Libreswan | 20 | 43 | 8 MiB | 19 MiB |
| SoftEther SSTP | 10 | 25 | 8 MiB | 18 MiB |

All clients ran in user space in a container. The stock IPsec and WireGuard clients can use the kernel instead, which this does not measure and which would need far less processor time.

## Limits

- One path (about 5 ms round trip, address translation, some loss) and servers with one virtual processor. The rates say little about a faster path.
- One connection at a time.

## Repeat it

`scripts/interop/debian-lab/bench.py --binary TEST_BINARY --runs 10 PROFILE...` with the compiled `lab_bench` test, and `--pauses` for the interruptions. Nothing else may use the lab meanwhile.
