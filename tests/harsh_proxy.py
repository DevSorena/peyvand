#!/usr/bin/env python3
"""Userspace impairment proxy (no root needed) between Entry and Exit.
Supports all KANI TinyNetNlp v4 harsh-network failure modes:
  --delay MS --jitter MS       latency + jitter per chunk
  --retx P --rto MS            simulated packet loss + RTO stall
  --rate BPS                   per-connection bandwidth cap (throttle)
  --rst-early F                fraction F of connections RST right after first bytes
  --freeze F --freeze-at N     fraction F stall silently after N server->client bytes
  --pmtu-drop-gt N --pmtu-p P  corrupt the stream by dropping large chunks (negative control)
  --pmtu-retry-ms MS           instead simulate a TCP retransmit after MS and a smaller path MTU
  --blackhole-every S --blackhole-for S  periodic total drop windows
  --serial-delay               old model: sleep inside the pump (caps every connection at about
                               16 KiB per delay, which also starves multiplexed carriers)

Delay model (default, "pipelined", like tc netem): latency moves a chunk's *arrival time* only.
Chunks stay in order and a stalled chunk (loss/RTO) holds back everything behind it, but a
300 ms delay does not reduce throughput. A bandwidth cap (--rate) serialises transmission time.
"""
import asyncio, argparse, random, socket, struct, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("listen"); ap.add_argument("target")
ap.add_argument("--delay", type=float, default=0); ap.add_argument("--jitter", type=float, default=0)
ap.add_argument("--retx", type=float, default=0); ap.add_argument("--rto", type=float, default=200)
ap.add_argument("--rate", type=float, default=0)
ap.add_argument("--rst-early", type=float, default=0)
ap.add_argument("--freeze", type=float, default=0); ap.add_argument("--freeze-at", type=int, default=16384)
ap.add_argument("--pmtu-drop-gt", type=int, default=0); ap.add_argument("--pmtu-p", type=float, default=0.5)
ap.add_argument("--pmtu-retry-ms", type=int)
ap.add_argument("--blackhole-every", type=float, default=0); ap.add_argument("--blackhole-for", type=float, default=0)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--serial-delay", action="store_true")
a = ap.parse_args()
if a.pmtu_retry_ms is not None and (a.pmtu_retry_ms <= 0 or a.pmtu_drop_gt <= 0):
    ap.error("--pmtu-retry-ms requires a positive delay and --pmtu-drop-gt > 0")
rnd = random.Random(a.seed)
T0 = time.monotonic()
host, port = a.target.rsplit(":", 1)
stats = {"conns": 0, "rst": 0, "frozen": 0, "pmtu_drops": 0, "blackholed": 0}

def in_blackhole():
    if not a.blackhole_every:
        return False
    return ((time.monotonic() - T0) % a.blackhole_every) >= (a.blackhole_every - a.blackhole_for)

def hard_rst(w):
    try:
        s = w.get_extra_info("socket")
        if s is not None:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except Exception:
        pass
    try:
        w.transport.abort()
    except Exception:
        pass

def delay_ms(n):
    """Latency + jitter + loss stall for one chunk (no bandwidth component)."""
    d = a.delay + (rnd.uniform(-a.jitter, a.jitter) if a.jitter else 0.0)
    if a.retx and rnd.random() < a.retx:
        d += a.rto * rnd.choice((1, 1, 2, 4))
    return max(d, 0.0)

async def impair(n):
    """Old serial model: sleep in the pump."""
    d = delay_ms(n)
    if a.rate:
        d += (n / a.rate) * 1000.0
    if d > 0:
        await asyncio.sleep(d / 1000.0)

async def chunks(r):
    """Approximate PMTU discovery per direction, above TCP, without root.

    A read is not an IP packet. Deleting a range from an established TCP
    stream corrupts all subsequent frames. In retry mode, hold later bytes
    back, retransmit the affected range in order and clamp subsequent reads.
    """
    limit = 16384
    while data := await r.read(limit):
        if 0 < a.pmtu_drop_gt < len(data) and rnd.random() < a.pmtu_p:
            stats["pmtu_drops"] += 1
            if a.pmtu_retry_ms is None:
                # Preserve the destructive case for explicit negative tests.
                await asyncio.sleep(15)
                continue
            limit = a.pmtu_drop_gt
            if stats["pmtu_drops"] == 1:
                print(f"[harsh_proxy] PMTU retry at {limit} bytes", file=sys.stderr, flush=True)
            await asyncio.sleep(a.pmtu_retry_ms / 1000)
            for offset in range(0, len(data), limit):
                yield data[offset:offset + limit]
        else:
            yield data

async def pipe(r, w, freeze_after=None, rst_first=False, peer=None):
    if a.serial_delay:
        return await pipe_serial(r, w, freeze_after, rst_first, peer)
    # Bounded in-flight data = back-pressure like a real link: when the (rate limited) path is full
    # the sender is slowed through TCP instead of buffering without limit (an unbounded queue keeps
    # delivering data for clients that already gave up, and wrecks every later test step).
    q = asyncio.Queue(maxsize=16 if a.rate else 256)
    sent = 0
    tx_free = 0.0          # when the (rate limited) link finishes sending the previous chunk
    last_release = 0.0     # arrival times never go backwards: in-order delivery

    async def writer():
        try:
            while True:
                item = await q.get()
                if item is None:
                    break
                release, data = item
                wait = release - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                w.write(data)
                await w.drain()
        except Exception:
            pass
        finally:
            try:
                w.close()
            except Exception:
                pass

    wt = asyncio.create_task(writer())
    try:
        async for data in chunks(r):
            if rst_first and sent == 0:
                stats["rst"] += 1
                hard_rst(peer)
                hard_rst(w)
                wt.cancel()
                return
            if freeze_after is not None and sent + len(data) > freeze_after:
                stats["frozen"] += 1
                await asyncio.sleep(3600)
            now = time.monotonic()
            if a.rate:
                tx_free = max(tx_free, now) + len(data) / a.rate
                base = tx_free
            else:
                base = now
            last_release = max(last_release, base + delay_ms(len(data)) / 1000.0)
            await q.put((last_release, data))
            sent += len(data)
    except Exception:
        pass
    finally:
        await q.put(None)
    try:
        await wt          # let queued chunks drain, then the writer closes the peer
    except Exception:
        pass

async def pipe_serial(r, w, freeze_after=None, rst_first=False, peer=None):
    sent = 0
    try:
        async for data in chunks(r):
            if rst_first and sent == 0:
                stats["rst"] += 1
                hard_rst(peer)
                hard_rst(w)
                return
            await impair(len(data))
            if freeze_after is not None and sent + len(data) > freeze_after:
                stats["frozen"] += 1
                await asyncio.sleep(3600)
            w.write(data)
            await w.drain()
            sent += len(data)
    except Exception:
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass

async def handle(cr, cw):
    stats["conns"] += 1
    if in_blackhole():
        stats["blackholed"] += 1
        cw.transport.abort()
        return
    try:
        sr, sw = await asyncio.wait_for(asyncio.open_connection(host, int(port)), 10)
    except Exception:
        cw.transport.abort()
        return
    rst = rnd.random() < a.rst_early
    frz = a.freeze_at if rnd.random() < a.freeze else None
    await asyncio.gather(
        pipe(cr, sw, rst_first=rst, peer=cw),
        pipe(sr, cw, freeze_after=frz),
    )

async def reporter():
    while True:
        await asyncio.sleep(10)
        print("[harsh_proxy]", stats, file=sys.stderr, flush=True)

async def main():
    lh, lp = (a.listen.rsplit(":", 1) if ":" in a.listen else ("127.0.0.1", a.listen))
    srv = await asyncio.start_server(handle, lh, int(lp), backlog=2048)
    asyncio.create_task(reporter())
    async with srv:
        await srv.serve_forever()

asyncio.run(main())
