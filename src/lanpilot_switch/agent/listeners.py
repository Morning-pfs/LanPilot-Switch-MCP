"""Bound connections before TLS and between requests. All socket changes run on the server loop."""

import asyncio
import socket
import time
from collections import Counter

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

HANDSHAKE = 4.0
HEADERS = 5.0
PER_PEER = 12
TOTAL = 60


class Budget:
    def __init__(self, limit):
        self.limit = limit
        self.hits = Counter()
        self.reset = 0

    def admit(self, ip):
        now = time.monotonic()
        if now >= self.reset:
            self.hits.clear()
            self.reset = now + 1
        if self.hits[ip] >= self.limit or (ip not in self.hits and len(self.hits) >= 256):
            return False
        self.hits[ip] += 1
        return True


class TimedHTTP(H11Protocol):
    timer = None

    def connection_made(self, transport):
        super().connection_made(transport)
        self.timer = self.loop.call_later(HEADERS, transport.abort)

    def handle_events(self):
        before = self.cycle
        super().handle_events()
        if self.cycle is not before and self.timer:
            self.timer.cancel()
            self.timer = None

    def on_response_complete(self):
        if not self.transport.is_closing():
            self.timer = self.loop.call_later(HEADERS, self.transport.abort)
        super().on_response_complete()

    def connection_lost(self, exc):
        if self.timer:
            self.timer.cancel()
        super().connection_lost(exc)
        if not self.finished.done():
            self.finished.set_result(None)


def bind(address, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((address, port))
        sock.setblocking(False)
        return sock
    except BaseException:
        sock.close()
        raise


class Listener:
    def __init__(self, server, sock, link=None):
        self.server = server
        self.sock = sock
        self.link = link
        self.tasks = set()
        sock.listen(64)
        self.acceptor = asyncio.create_task(self.accept())
        self.acceptor.add_done_callback(self.check)

    def check(self, task):
        if not task.cancelled() and task.exception():
            self.server.should_exit = True

    async def accept(self):
        server = self.server
        while True:
            try:
                client, (ip, _) = await server.loop.sock_accept(self.sock)
            except ConnectionResetError:
                continue
            if (
                (self.link and self.link.peer != ip)
                or server.counts[ip] >= PER_PEER
                or server.counts.total() >= TOTAL
                or not server.arrivals.admit(ip)
            ):
                client.close()
                continue
            server.counts[ip] += 1
            task = asyncio.create_task(self.serve(client, ip))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)

    async def serve(self, client, ip):
        server = self.server
        protocol = TimedHTTP(
            config=server.config,
            server_state=server.server_state,
            app_state={"listener": self.link},
            _loop=server.loop,
        )
        protocol.finished = server.loop.create_future()
        try:
            await server.loop.connect_accepted_socket(
                lambda: protocol,
                client,
                ssl=server.config.ssl,
                ssl_handshake_timeout=HANDSHAKE if server.config.ssl else None,
            )
            await protocol.finished
        except (OSError, TimeoutError):
            pass
        finally:
            server.counts[ip] -= 1
            if not server.counts[ip]:
                del server.counts[ip]
            if protocol.transport:
                protocol.transport.abort()
            else:
                client.close()

    async def close(self):
        self.acceptor.cancel()
        self.sock.close()
        await asyncio.gather(self.acceptor, return_exceptions=True)
        tasks = tuple(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class Server(uvicorn.Server):
    overlay = None

    def __init__(self, config, state):
        super().__init__(config)
        self.state = state

    async def on_tick(self, counter):
        if counter % 10 == 0:
            self.state.check_idle()
        return await super().on_tick(counter)

    async def startup(self, sockets=None):
        await self.lifespan.startup()
        self.loop = asyncio.get_running_loop()
        self.counts = Counter()
        self.arrivals = Budget(48)
        self.servers = []
        self.lan = [Listener(self, sock) for sock in sockets]
        self.changing = asyncio.Lock()
        self.started = True

    async def switch(self, link, port):
        async with self.changing:
            if self.overlay:
                await self.overlay.close()
                self.overlay = None
            if link:
                if self.should_exit:
                    raise RuntimeError("Stopping")
                sock = bind(link.local, port)
                try:
                    self.overlay = Listener(self, sock, link)
                except BaseException:
                    sock.close()
                    raise

    async def shutdown(self, sockets=None):
        await self.switch(None, 0)
        for listener in self.lan:
            await listener.close()
        await super().shutdown(sockets)
