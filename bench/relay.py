"""UDP relay that delays and drops datagrams each way, to stand in for a slow, lossy link.

usage: relay.py LISTEN_PORT TARGET_PORT DELAY_MS_EACH_WAY [LOSS_PERCENT_EACH_WAY] [SEED]
"""
import asyncio, random, sys

listen, target = int(sys.argv[1]), int(sys.argv[2])
delay = float(sys.argv[3]) / 1000
loss = float(sys.argv[4]) / 100 if len(sys.argv) > 4 else 0.0
chance = random.Random(int(sys.argv[5]) if len(sys.argv) > 5 else 1)


def later(send, data, addr=None):
    if chance.random() >= loss:
        asyncio.get_running_loop().call_later(delay, send, data, addr)


class Route(asyncio.DatagramProtocol):
    """One socket towards the target per client, like a NAT."""

    def __init__(self, front, client):
        self.front, self.client = front, client

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        later(self.front.transport.sendto, data, self.client)


class Front(asyncio.DatagramProtocol):
    def __init__(self):
        self.routes = {}

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        route = self.routes.get(addr)
        if route is None:
            route = self.routes[addr] = asyncio.get_running_loop().create_task(self.open(addr))
        route.add_done_callback(lambda done: later(done.result().transport.sendto, data))

    async def open(self, client):
        _, route = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: Route(self, client), remote_addr=("127.0.0.1", target))
        return route


async def main():
    await asyncio.get_running_loop().create_datagram_endpoint(Front, local_addr=("127.0.0.1", listen))
    await asyncio.Event().wait()

asyncio.run(main())
