"""Measure the stream's hostname rate and detect()'s throughput on the same real hostnames."""
import asyncio
import json
import sys
import time
from pathlib import Path

import websockets

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from detector.pipeline import detect, load_brands  # noqa: E402

URL = "ws://127.0.0.1:8080/domains-only"
SECONDS = 60


async def collect() -> list[str]:
    names: list[str] = []
    async with websockets.connect(URL, ping_interval=30) as ws:
        end = time.monotonic() + SECONDS
        while time.monotonic() < end:
            msg = json.loads(await ws.recv())
            if msg.get("message_type") == "dns_entries":
                names.extend(msg["data"])
    return names


names = asyncio.run(collect())
stream_rate = len(names) / SECONDS
print(f"stream: {len(names)} hostnames in {SECONDS}s = {stream_rate:.0f}/s")

brands = load_brands()
start = time.perf_counter()
for h in names:
    detect(h, brands)
elapsed = time.perf_counter() - start
detect_rate = len(names) / elapsed
print(f"detect: {len(names)} hostnames in {elapsed:.1f}s = {detect_rate:.0f}/s")
print(f"headroom: {detect_rate / stream_rate:.1f}x  (needs to be comfortably above 1)")