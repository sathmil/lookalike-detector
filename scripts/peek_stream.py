"""Print the first 20 raw messages from the local CT stream, to see the real format."""
import asyncio
import websockets

URL = "ws://127.0.0.1:8080/domains-only"

async def main():
    # the server drops clients that don't ping at least every 60 s; websockets pings automatically
    async with websockets.connect(URL, ping_interval=30) as ws:
        for _ in range(20):
            print(await ws.recv())

asyncio.run(main())