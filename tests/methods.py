#!/usr/bin/env python3
"""Loopback A/B smoke test. Real Entry and Exit, no root or external target.

    python3 tests/methods.py target/release/peyvand
    python3 tests/methods.py target/release/peyvand --mib 16 --rounds 3

Use the numbers for local regression tracking only. CI checks integrity and
path selection, never an absolute wall-clock threshold on a shared runner.
"""
import argparse
import concurrent.futures
import contextlib
import http.client
import json
import math
import os
import pathlib
import socket
import socketserver
import statistics
import subprocess
import tempfile
import threading
import time

HOST = "127.0.0.1"


def endpoint(port):
    return f"{HOST}:{port}"


def keys(binary):
    lines = subprocess.check_output([binary, "keygen"], text=True).splitlines()
    info = dict(line.split()[:2] for line in lines if line.startswith(("public:", "private:")))
    return info["public:"], info["private:"]


@contextlib.contextmanager
def process(binary, private, args, folder):
    env = {"PEYVAND_KEY": private, "PATH": os.environ["PATH"], "TOKIO_WORKER_THREADS": "2"}
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen([binary, *args], env=env, cwd=folder,
                                stdout=subprocess.DEVNULL, stderr=log)
        try:
            yield proc
        except BaseException:
            log.seek(0)
            print(log.read().decode(errors="replace")[-1400:])
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


class EchoTCP(socketserver.BaseRequestHandler):
    def handle(self):
        # Wait for the client's FIN before replying. This exercises half-close.
        with self.request.makefile("rb") as stream:
            self.request.sendall(stream.read())


class EchoUDP(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        sock.sendto(packet, self.client_address)


def metrics(port):
    conn = http.client.HTTPConnection(HOST, port, timeout=1)
    try:
        conn.request("GET", "/metrics")
        lines = conn.getresponse().read().decode().splitlines()
        return {k: int(v) for k, v in (line.split() for line in lines
                if line.startswith("peyvand_") and "{" not in line and len(line.split()) == 2)
                if v.isdigit()}
    finally:
        conn.close()


def tcp_exchange(port, data, proxy=False):
    start = time.monotonic()
    with socket.create_connection((HOST, port), timeout=12) as sock:
        sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as stream:
            got = stream.read()
    if proxy:
        if not got.startswith(b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c"):
            raise AssertionError("missing IPv4 PROXY v2 header")
        got = got[28:]
    if got != data:
        raise AssertionError(f"TCP echo mismatch, received {len(got)} of {len(data)} bytes")
    return time.monotonic() - start


def udp_exchanges(port):
    times = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(6)
        sock.connect((HOST, port))
        for seq in range(33):
            packet = seq.to_bytes(4, "big") + bytes(92)
            start = time.monotonic()
            sock.send(packet)
            if sock.recv(2048) != packet:
                raise AssertionError("UDP data corrupted or duplicated")
            times.append((time.monotonic() - start) * 1000)
    return times


def run(binary, mode, tcp_target, udp_target, size, path="both", resume=True, bulk=False):
    # Reserve distinct ephemeral ports together, then hand them to the child processes.
    with contextlib.ExitStack() as reservations:
        ports = []
        for i in range(10):
            kind = socket.SOCK_DGRAM if i == 8 else socket.SOCK_STREAM
            s = reservations.enter_context(socket.socket(socket.AF_INET, kind))
            s.bind((HOST, 0))
            ports.append(s.getsockname()[1])
    direct, unused, reverse, socks, tcp, proxy, met, xmet, udp, dedicated = ports
    exit_pub, exit_key = keys(binary)
    entry_pub, entry_key = keys(binary)
    exit_args = ["exit", "--listen", endpoint(direct), "--allow", entry_pub,
                 "--allow-private", "--metrics", endpoint(xmet)]
    entry_args = ["entry", "--socks", endpoint(socks), "--exit-pub", exit_pub,
                  "--exit", endpoint(unused if path == "reverse" else direct),
                  "--pool", "6", "--mux-carriers", "1", "--method", mode,
                  "--no-adapt", "--metrics", endpoint(met), "--adapt-state", "off",
                  "--forward", f"{tcp}={tcp_target}@bind={HOST}",
                  "--forward", f"{dedicated}={tcp_target}@bind={HOST},lane=bulk",
                  "--forward", f"{proxy}={tcp_target}@bind={HOST},proxy=v2,quota=4M,rate=20M",
                  "--forward", f"{udp}={udp_target}/udp@bind={HOST}"]
    if not resume:
        entry_args.append("--no-session-resume")
    if mode == "yooz":
        entry_args.extend(["--listen-exit", endpoint(reverse)])
        if path != "direct":
            rev = endpoint(reverse)
            if path == "reverse":
                # Manager installs a Camo listener on Exit even when Entry
                # accepts a native reverse Noise connection on another port.
                secret = os.urandom(32).hex()
                exit_args.extend(["--camo-secret", secret])
                entry_args.extend(["--camo-secret", secret, "--camo-sni", "test.invalid"])
                rev = "noise://" + rev
            exit_args.extend(["--reverse-entry", rev, "--reverse-pool", "5"])
    with tempfile.TemporaryDirectory() as folder, \
            process(binary, entry_key, entry_args, folder) as en, \
            process(binary, exit_key, exit_args, folder) as ex:
        for _ in range(160):
            if en.poll() is not None or ex.poll() is not None:
                raise RuntimeError("Entry or Exit stopped early")
            try:
                counters = metrics(met)
                ready = (counters.get("peyvand_links_ready", 0) >= 2 and
                         counters.get("peyvand_mux_carriers_active", 0) >= 1)
                if mode == "yooz" and path != "direct":
                    ready = ready and counters.get("peyvand_reverse_exits_connected", 0) > 0
                if ready:
                    break
            except OSError:
                pass
            time.sleep(.075)
        else:
            raise TimeoutError("no warm links")
        # Warm connection outside the timed section and validate the PROXY preamble.
        tcp_exchange(proxy, b"forward-check", True)
        with concurrent.futures.ThreadPoolExecutor(2) as workers:
            transfer = workers.submit(tcp_exchange, dedicated if bulk else tcp, bytes(range(256)) * (size * 4096))
            pending = workers.submit(udp_exchanges, udp)
            small = [1000 * tcp_exchange(tcp, bytes([i]) * 64) for i in range(8)]
            elapsed, latency = transfer.result(), pending.result()
        counters = metrics(met)
        if mode != "classic":
            if counters["peyvand_tcp_bulk_forwards_total"] != int(bulk):
                raise AssertionError("incorrect dedicated lane count")
            if counters["peyvand_tizpar_tcp_forwards_total"] != 10 - int(bulk):
                raise AssertionError("TCP forwarded outside the selected mux method")
            if not metrics(xmet)["peyvand_tizpar_writes_total"]:
                raise AssertionError("Exit did not enable TIZPAR")
        if mode == "yooz":
            counts = {k: counters[f"peyvand_yooz_udp_{k}_total"] for k in ("direct", "reverse")}
            if sum(counts.values()) != 1 or (path != "both" and counts[path] != 1):
                raise AssertionError(f"unexpected UDP session path {counts}")

        return dict(method=mode, path=path if mode == "yooz" else "direct",
                              resume=resume, bulk=bulk, MiB=size,
                              roundtrip_MiB_s=round(size / elapsed, 2),
                              short_tcp_max_ms=round(max(small), 3),
                              udp_open_echo_ms=round(latency[0], 3),
                              udp_p95_ms=round(sorted(latency[1:])[math.ceil(.95 * 32) - 1], 3),
                              udp_echoes=len(latency))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("--mib", default=1, type=int, metavar="1..64", choices=range(1, 65))
    parser.add_argument("--rounds", default=1, type=int, metavar="1..10", choices=range(1, 11))
    parser.add_argument("--summary", action="store_true", help="print a human-readable report")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    comparisons = {}
    total = 0

    def check(method, size, path="both", resume=True, bulk=False):
        nonlocal total
        row = run(binary, method, tcp.server_address[1], udp.server_address[1],
                  size, path=path, resume=resume, bulk=bulk)
        total += row["udp_echoes"]
        if not args.summary:
            print(json.dumps(row), flush=True)
            return
        label = method.upper() + ("+bulk" if bulk else "")
        if path == "both" and resume:
            comparisons.setdefault(label, []).append(row)
        print(f"PASS  {label:12} {row['path']:7}  resume={resume}  UDP {row['udp_echoes']}/33",
              flush=True)
    with socketserver.ThreadingTCPServer((HOST, 0), EchoTCP) as tcp, \
            socketserver.UDPServer((HOST, 0), EchoUDP) as udp:
        tcp.daemon_threads = True
        for server in [tcp, udp]:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for i in range(args.rounds):
                modes = [("classic", False), ("tizpar", False), ("yooz", False), ("yooz", True)]
                k = i % len(modes)
                for method, bulk in modes[k:] + modes[:k]:
                    check(method, args.mib, bulk=bulk)
            check("tizpar", 1, resume=False)
            for path in ["direct", "reverse"]:
                check("yooz", 1, path=path)
        finally:
            tcp.shutdown()
            udp.shutdown()
    if args.summary:
        print(f"\nLoopback only | {args.rounds} round(s) | {args.mib} MiB per transfer")
        print("Method          UDP p95 ms   First UDP ms   TCP echo MiB/s")
        for label, rows in comparisons.items():
            med = [statistics.median(r[k] for r in rows) for k in
                   ("udp_p95_ms", "udp_open_echo_ms", "roundtrip_MiB_s")]
            print(f"{label:14} {med[0]:10.3f} {med[1]:14.3f} {med[2]:16.2f}")
        print(f"All {total} UDP echoes verified. Measure WAN performance separately.")


if __name__ == "__main__":
    main()
