"""Gaming echo lab. Addresses are fixed inside two isolated namespaces."""
import json
import math
import select
import socket
import statistics
import struct
import sys
import time

PORT = 29100
DEST = {"GRE": ("10.77.1.2", PORT), "Quinn": ("127.0.0.1", 29111),
        "RAKHSH": ("127.0.0.1", 29121)}


def listen():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", PORT))
        while True:
            packet, src = s.recvfrom(2048)
            s.sendto(packet, src)


def trial(s, name, run, n, period):
    dest = DEST[name]
    sent, replies = {}, {}
    duplicates = 0
    start = time.monotonic()
    deadline = start + (n * period) + .35
    while time.monotonic() < deadline and len(replies) < n:
        now = time.monotonic()
        idx = len(sent)
        if idx < n and now >= start + idx * period:
            payload = struct.pack("!II", run, idx) + bytes(88)
            sent[idx] = time.monotonic()
            s.sendto(payload, dest)
        due = start + len(sent) * period if len(sent) < n else deadline
        if not select.select([s], [], [], max(0, due - time.monotonic()))[0]:
            continue
        try:
            data, src = s.recvfrom(2048)
        except ConnectionRefusedError:
            continue
        end = time.monotonic()
        if src != dest or len(data) != 96 or data[8:] != bytes(88):
            raise ValueError(f"invalid response from {src}")
        generation, seq = struct.unpack("!II", data[:8])
        if generation != run:
            continue
        if seq in replies:
            duplicates += 1
        else:
            replies[seq] = (end - sent[seq]) * 1000
    if len(replies) < n // 2 or len(sent) != n or duplicates:
        raise AssertionError((name, len(sent), len(replies), duplicates))
    ordered = [replies[k] for k in sorted(replies)]
    jitter = statistics.mean(abs(a - b) for a, b in zip(ordered, ordered[1:]))
    rtt = sorted(ordered)
    return dict(path=name, sent=n, echoed=len(rtt), loss_pct=round(100 * (1 - len(rtt) / n), 2),
                p50_ms=round(statistics.median(rtt), 3),
                p95_ms=round(rtt[math.ceil(.95 * len(rtt)) - 1], 3),
                p99_ms=round(rtt[math.ceil(.99 * len(rtt)) - 1], 3),
                mean_step_ms=round(jitter, 3), duplicates=duplicates)


def measure(impairment):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 29112))
        # A separate socket follows the GRE route instead of binding loopback.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as gre:
            gre.bind(("10.77.1.1", 29112))
            for i, name in enumerate(["Quinn", "GRE", "RAKHSH"]):
                sock = gre if name == "GRE" else s
                trial(sock, name, i * 2, 64, .005)
                row = trial(sock, name, i * 2 + 1, 800, .005)
                print(json.dumps(dict(netem_per_direction=impairment, **row)), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "echo":
        listen()
    else:
        measure(sys.argv[1])
