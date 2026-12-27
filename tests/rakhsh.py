#!/usr/bin/env python3
"""RAKHSH loopback verification. No root, external hosts or live credentials."""
import argparse
import concurrent.futures
import contextlib
import json
import os
import pathlib
import select
import socket
import socketserver
import statistics
import subprocess
import tempfile
import threading
import time

HOST = "127.0.0.1"


def addr(port):
    return f"{HOST}:{port}"


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def reserve():
    with contextlib.ExitStack() as stack:
        ports = []
        for _ in range(3):
            while True:
                udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                tcp = stack.enter_context(socket.socket())
                udp.bind((HOST, 0))
                try:
                    tcp.bind(udp.getsockname())
                except OSError:
                    continue
                ports.append(udp.getsockname()[1])
                break
    return ports


class Switch:
    """One isolated bidirectional wire between two local UDP ports."""

    def __init__(self, a, b, enabled):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
        self.s.bind((HOST, 0))
        self.s.settimeout(.2)
        self.ends = {a: b, b: a}
        self.port = self.s.getsockname()[1]
        self.enabled = enabled
        self.stop = False
        self.drop_next_from = None
        self.lost = 0
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stop:
            try:
                data, (host, port) = self.s.recvfrom(65536)
            except socket.timeout:
                continue
            if host != HOST or port not in self.ends or not self.enabled:
                continue
            if self.drop_next_from == port and len(data) > 450:
                self.drop_next_from = None
                self.lost += 1
                continue
            self.s.sendto(data, (HOST, self.ends[port]))

    def close(self):
        self.stop = True
        self.thread.join()
        self.s.close()


class Game(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        port = self.client_address[1]
        self.server.received.append((data, port))
        sock.sendto(data, self.client_address)


class Bulk(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request.makefile("rb") as stream:
            self.request.sendall(stream.read())


@contextlib.contextmanager
def launch(cmd, folder, name):
    log = folder / (name + ".log")
    with log.open("wb") as f:
        proc = subprocess.Popen(cmd, cwd=folder, stdout=f, stderr=f,
                                env={"TOKIO_WORKER_THREADS": "2", "PATH": os.environ["PATH"]})
        try:
            yield proc, log
        except BaseException:
            print(log.read_text(errors="replace")[-2600:], flush=True)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def udp_client(stack, port):
    s = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    s.connect((HOST, port))
    return s


def wait_echo(s, tag, limit=12):
    start = time.monotonic()
    s.settimeout(.025)
    i = 0
    while time.monotonic() - start < limit:
        i += 1
        data = tag + i.to_bytes(4, "big")
        try:
            s.send(data)
            if s.recv(65536) == data:
                return round(1000 * (time.monotonic() - start), 2)
        except (socket.timeout, ConnectionRefusedError):
            pass
    raise TimeoutError(f"no echo after {tag!r}")


def exchange(s, data):
    s.settimeout(4)
    start = time.monotonic()
    s.send(data)
    require(s.recv(65536) == data, "corrupted or duplicated UDP")
    return 1000 * (time.monotonic() - start)


def game_stream(sock, transfer_task):
    # A game sends ticks independently of the preceding echo. Allow reordered
    # repairs, but require all 120 distinct payloads with no extra responses.
    sent, seen, samples = {}, set(), []
    overlapping = 0
    start = time.monotonic()
    deadline = start + 5
    while len(seen) < 120 and time.monotonic() < deadline:
        now = time.monotonic()
        if len(sent) < 120 and now >= start + len(sent) * .002:
            payload = len(sent).to_bytes(4, "big") + bytes(92)
            overlapping += int(not transfer_task.done())
            sent[payload] = time.monotonic()
            sock.send(payload)
        due = start + len(sent) * .002 if len(sent) < 120 else deadline
        if select.select([sock], [], [], max(0, due - time.monotonic()))[0]:
            payload = sock.recv(65536)
            require(payload in sent and payload not in seen, "corrupted or repeated game packet")
            samples.append(1000 * (time.monotonic() - sent[payload]))
            seen.add(payload)
    require(len(seen) == 120, f"received {len(seen)}/120 game packets under load")
    require(not select.select([sock], [], [], .025)[0], "late duplicate")
    return samples, overlapping


def transfer(port, size, ready):
    payload = bytes(range(256)) * (4096 * size)
    with socket.create_connection((HOST, port), timeout=20) as sock:
        start = time.monotonic()
        ready.set()
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as stream:
            require(stream.read() == payload, "TCP corruption or half-close failure")
    return size / (time.monotonic() - start)


def ready_both(processes, slot):
    end = time.monotonic() + 12
    while time.monotonic() < end:
        require(all(p.poll() is None for p, _ in processes), "endpoint exited early")
        if all(f"path_ready slot={slot}" in log.read_text() for _, log in processes):
            return
        time.sleep(.05)
    raise TimeoutError(f"path {slot} did not warm")


def test(binary, folder, size, profile):
    with contextlib.ExitStack() as stack:
        game = stack.enter_context(socketserver.UDPServer((HOST, 0), Game))
        game.received = []
        target = game.server_address[1]
        tcp = stack.enter_context(socketserver.ThreadingTCPServer((HOST, target), Bulk))
        tcp.daemon_threads = True
        for server in [game, tcp]:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        a, b, local = reserve()
        direct, reverse = Switch(a, b, True), Switch(a, b, False)
        stack.callback(direct.close)
        stack.callback(reverse.close)
        base = [binary, "rakhsh"]
        for tag in ["a", "b", "other"]:
            subprocess.run(base + ["keygen", "--identity", tag], cwd=folder,
                           check=True, stdout=subprocess.DEVNULL)
        private = folder / "a" / "key.der"
        key = private.read_bytes()
        require(private.stat().st_mode & 0o077 == 0, "identity is readable by others")

        def rejected(args):
            result = subprocess.run(base + args, cwd=folder, capture_output=True, timeout=4)
            require(result.returncode != 0, f"accepted invalid config {args}")
        rejected(["keygen", "--identity", "a"])
        require(private.read_bytes() == key, "keygen overwrote the identity")
        opts = ["--tcp", "--report", "--profile", profile, "--fec", "on"]
        entry = ["entry", "--identity", "a", "--peer-cert", "b/cert.der",
                 "--bind", addr(local), "--listen", addr(a), "--connect", addr(direct.port)] + opts
        exit_args = ["exit", "--identity", "b", "--peer-cert", "a/cert.der",
                     "--target", addr(target), "--listen", addr(b), "--connect", addr(reverse.port)] + opts

        rejected(exit_args)
        rejected(entry + ["--profile", "gaming"])
        rejected(entry + ["--allow-private"])
        rejected(entry + ["--target", addr(target)])
        exit_args.append("--allow-private")
        # Correct server certificate but unauthorized client certificate.
        bad = entry.copy()
        bad[bad.index("a")] = "other"
        with launch(base + exit_args, folder, "guard") as guard, launch(base + bad, folder, "bad") as rogue:
            s = udp_client(stack, local)
            for _ in range(12):
                try:
                    s.send(b"unauthorized")
                except ConnectionRefusedError:
                    pass
                time.sleep(.075)
            require(all(p.poll() is None for p, _ in (guard, rogue)), "authentication test exited early")
            require(not game.received, "unauthorized client reached target")
            require("path_ready" not in (folder / "guard.log").read_text(), "pin mismatch accepted")
        endpoints = [stack.enter_context(launch(base + args, folder, name))
                     for args, name in [(exit_args, "exit"), (entry, "entry")]]
        ready_both(endpoints, 0)
        s = udp_client(stack, local)
        wait_echo(s, b"first")
        first_port = game.received[-1][1]
        second = udp_client(stack, local)
        exchange(second, b"second")
        require(game.received[-1][1] != first_port, "two players shared one mapping")
        exchange(s, bytes(range(256)) * 24)
        # Align the next four protected packets. Drop one whole QUIC packet
        # on the wire. Send the survivors without waiting on the missing echo.
        for i in range((-len(game.received)) % 4):
            exchange(s, b"align" + bytes([i]))
        time.sleep(.1)
        direct.drop_next_from = a
        block = [bytes([i + 11]) * (810 + i) for i in range(4)]
        for data in block:
            s.send(data)
            time.sleep(.015)
        got = [s.recv(2048) for _ in block]
        require(direct.lost == 1 and sorted(got) == block, "parity did not recover the lost packet")
        require(all(sum(p == data for p, _ in game.received) == 1 for data in block), "duplicate repair")
        reverse.enabled = True
        ready_both(endpoints, 1)
        with concurrent.futures.ThreadPoolExecutor(1) as workers:
            start = threading.Event()
            future = workers.submit(transfer, local, size, start)
            require(start.wait(3), "load did not start")
            samples, concurrent_count = game_stream(s, future)
            rate = future.result()
        require(concurrent_count > 0, "no concurrent UDP samples")
        # Cut each wire in turn. Do not restart either process or UDP client.
        direct.enabled = False
        reverse_ms = wait_echo(s, b"reverse")
        require(game.received[-1][1] == first_port, "direct to reverse changed the game port")
        time.sleep(1.3)
        exchange(s, b"reverse-only")
        direct.enabled = True
        end = time.monotonic() + 15
        while time.monotonic() < end:
            if all(log.read_text().count("path_ready slot=0") >= 2 for _, log in endpoints):
                break
            time.sleep(.1)
        else:
            raise TimeoutError("direct did not reconnect")
        reverse.enabled = False
        direct_ms = wait_echo(s, b"direct")
        require(game.received[-1][1] == first_port, "reverse to direct changed the game port")
        require(all(p.poll() is None for p, _ in endpoints), "unexpected process exit")
        return dict(profile=profile, scope="loopback with two user-space relays", udp_echoes=len(samples),
                    overlapping_tcp=concurrent_count,
                    tcp_echo_MiB_s=round(rate, 2), udp_p50_ms=round(statistics.median(samples), 3),
                    udp_p95_ms=round(sorted(samples)[113], 3), udp_p99_ms=round(sorted(samples)[118], 3),
                    one_loss_recovered=True, game_port_preserved=True,
                    reverse_echo_ms=reverse_ms, direct_echo_ms=direct_ms)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("--mib", type=int, default=4, choices=range(1, 65))
    parser.add_argument("--profile", default="gaming", choices=["gaming", "adaptive", "throughput"])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(test(str(args.binary.resolve(strict=True)), pathlib.Path(folder),
                              args.mib, args.profile)), flush=True)


if __name__ == "__main__":
    main()
