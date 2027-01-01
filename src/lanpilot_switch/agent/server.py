"""Explicit HTTP surface. No remote pause/resume, token, or service management routes."""

import asyncio
import ipaddress
import json
import os
import threading
import time

import psutil
import pywintypes
import regex
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from lanpilot_switch import discovery, pairing
from lanpilot_switch.agent import VERSION
from lanpilot_switch.agent.capabilities import exec_ops, fs_ops, gui_ops, sys_ops

from . import identity, listeners, pair_window

GET = ["info", "sys/processes", "sys/overview", "gui/windows", "gui/clipboard", "fs/download"]
POST = [
    "exec",
    "sys/kill_process",
    "sys/eventlog",
    "sys/diag_crash",
    *("fs/" + op for op in "list stat read write edit search mkdir move delete upload".split()),
    *(
        "gui/" + op
        for op in "screenshot ui_tree window_action mouse keyboard clipboard click_element sequence".split()
    ),
]


PAIR = {"/v1/pair/session": "GET", "/v1/pair/start": "POST", "/v1/pair/finish": "POST"}
BUSINESS = {(verb, "/v1/" + route) for verb, routes in (("GET", GET), ("POST", POST)) for route in routes}
# Match exact method/path pairs. Downloads write on A. Clipboard writes use POST.
READ_ONLY = frozenset(
    {
        ("GET", "/v1/info"),
        ("GET", "/v1/sys/overview"),
        ("GET", "/v1/sys/processes"),
        ("GET", "/v1/gui/windows"),
        ("GET", "/v1/gui/clipboard"),
        ("GET", "/v1/fs/download"),
        ("POST", "/v1/sys/eventlog"),
        ("POST", "/v1/sys/diag_crash"),
        ("POST", "/v1/fs/list"),
        ("POST", "/v1/fs/stat"),
        ("POST", "/v1/fs/read"),
        ("POST", "/v1/fs/search"),
        ("POST", "/v1/gui/screenshot"),
        ("POST", "/v1/gui/ui_tree"),
    }
)
AUDITED = set(PAIR) | {"/v1/health", "/v1/status"} | {path for _, path in BUSINESS}


class Boundary:
    """ASGI-native middleware never drains or caches the request/response stream."""

    def __init__(self, app, state):
        self.app = app
        self.state = state
        self.requests = listeners.Budget(90)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        s = self.state
        start = time.monotonic()
        ip = (scope.get("client") or ("",))[0]
        method, path = scope["method"], scope["path"]
        hs = scope["headers"]
        name = next((v for k, v in hs if k == b"x-client-name"), b"unknown").decode("utf-8", "replace")
        status = 500
        permit = None

        async def observe(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            local = (scope.get("server") or ("",))[0]
            pair = path.startswith("/v1/pair")
            health = method == "GET" and path == "/v1/health"
            status_probe = method == "GET" and path == "/v1/status"
            link = scope.get("state", {}).get("listener")
            with s.lock:
                generation = s.epoch
                source = s.source(local, ip, pair=pair)
                if (
                    not source
                    or (link is not None and (source != "overlay" or link is not s.overlay))
                    or (source == "overlay" and (link is None or scope.get("scheme") != "https"))
                ):
                    raise HTTPException(403, "来源 IP 不在白名单")
            if not self.requests.admit(ip):
                raise HTTPException(429, "Request rate limit")
            # A stale address may be reassigned after a link change. Fail closed even
            # on an existing keep-alive connection or with other broad OS rules.
            if source == "overlay":
                try:
                    link.check()
                except (ValueError, OSError):
                    raise HTTPException(403, "Tunnel unavailable") from None
            elif local != "127.0.0.1":
                adapter = s.lan[local]
                if not any(a == adapter and a.index == adapter.index for a in discovery.interfaces()):
                    raise HTTPException(403, "LAN interface changed")
            if not (pair or health):
                s.check_idle()
            # Adapter lookup can overlap a local stop, rebind or pause/resume.
            # Do not issue a fresh permit to an old request across that boundary.
            with s.lock:
                if s.closing:
                    raise HTTPException(503, "服务关闭中")
                if (link is not None and link is not s.overlay) or source != s.source(local, ip, pair=pair):
                    raise HTTPException(403, "Listener changed")
                if not (status_probe or health) and generation is not s.epoch:
                    raise HTTPException(423, "Control state changed")
                if pair:
                    name = "pair"
                    if (
                        PAIR.get(path) != method
                        or scope.get("scheme") != "https"
                        or scope.get("query_string")
                        or any(k == b"authorization" for k, _ in hs)
                    ):
                        raise HTTPException(403)
                elif not health:
                    headers = [v for k, v in hs if k == b"authorization"]
                    if status_probe:
                        s.authenticate(headers, ip)
                    else:
                        permit = s.authorize(
                            headers,
                            info=method == "GET" and path == "/v1/info",
                            peer=ip,
                            read=(method, path) in READ_ONLY,
                        )
                        scope.setdefault("state", {})["permit"] = permit
                        if (method, path) in BUSINESS:
                            s.begin(permit, name, ip, source)
            await self.app(scope, receive, observe)
        except HTTPException as e:
            await JSONResponse({"detail": e.detail}, status_code=e.status_code)(scope, receive, observe)
        except BaseException:
            status = 499 if status == 200 else 500
            raise
        finally:
            if permit is not None:
                s.finish(permit, status)
            s.audit(
                name,
                ip,
                method,
                path if path in AUDITED else "<unknown>",
                status,
                (time.monotonic() - start) * 1000,
            )


def dispatch(route, d, permit, desktop):
    permit.check()
    if route == "info":
        return sys_ops.info(permit)
    if route == "exec":
        return exec_ops.execute(d, permit)
    group, op = route.split("/")
    if group == "gui":
        return desktop.execute(op, d, permit)
    if group == "fs":
        return fs_ops.operate(op, d, permit)
    if op == "diag_crash":
        return sys_ops.diagnose(d, permit, gui_ops)
    if op == "overview":
        return sys_ops.overview(permit)
    return {"processes": sys_ops.processes, "kill_process": sys_ops.kill, "eventlog": sys_ops.eventlog}[op](
        d, permit
    )


def make_endpoint(route, desktop):
    async def endpoint(request: Request):
        permit = request.state.permit
        try:
            if route == "fs/upload":
                return await fs_ops.upload(request, permit)
            if route == "fs/download":
                return await run_in_threadpool(fs_ops.download, request.query_params["path"], permit)
            if request.method == "POST":
                buf = bytearray()
                async for block in fs_ops.chunks(request, permit):
                    if len(buf) + len(block) > 5 * 1024 * 1024:
                        raise HTTPException(413, "JSON 请求过大，请使用流式上传")
                    buf.extend(block)
                d = json.loads(buf or b"{}")
                if not isinstance(d, dict):
                    raise ValueError("请求必须是 JSON 对象")
                # A string such as "false" is truthy in Python. Never let it opt in
                # to recursive deletion, process-tree termination or bulk changes.
                for flag in (
                    "recursive",
                    "tree",
                    "replace_all",
                    "append",
                    "detached",
                    "screenshot",
                    "final_screenshot",
                ):
                    if flag in d and type(d[flag]) is not bool:
                        raise ValueError(f"{flag} 必须为布尔值")
            else:
                d = {} if route == "gui/clipboard" else dict(request.query_params)
            result = await run_in_threadpool(dispatch, route, d, permit, desktop)
            # A read-only call such as a screenshot can finish after an emergency stop.
            permit.check()
            return result
        except ClientDisconnect:
            raise HTTPException(499, "客户端已断开")
        except (FileNotFoundError, psutil.NoSuchProcess):
            raise HTTPException(404, "文件或进程不存在")
        except (PermissionError, psutil.AccessDenied):
            raise HTTPException(403, "本机权限不足")
        except (ValueError, KeyError, TypeError, OverflowError, regex.error) as e:
            raise HTTPException(400, str(e)[:240])
        except (OSError, pywintypes.error, psutil.Error) as e:
            raise HTTPException(409, str(e)[:240])

    return endpoint


def create_app(state, *, secure=False):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    app.add_middleware(Boundary, state=state)
    desktop = app.state.desktop = gui_ops.Desktop(state)

    @app.get("/v1/health")
    async def health():
        return {"ok": True, "paused": state.paused, "version": VERSION}

    @app.get("/v1/status")
    async def status():
        return JSONResponse(state.activity()[0], headers={"Cache-Control": "no-store"})

    if secure:

        async def exchange(request: Request):
            route = request.scope["path"].rsplit("/", 1)[-1]
            try:
                with state.lock:
                    window = pair_window.current(state)
                    if route != "finish":
                        window.admit(request.client.host)
                    session = window.session
                if request.scope["path"] == "/v1/pair/session":
                    result = session
                else:
                    size = 2 * pairing.SID + (0 if route == "start" else pairing.KE2)
                    if "transfer-encoding" in request.headers or request.headers.getlist(
                        "content-length"
                    ) != [str(size)]:
                        raise ValueError
                    async with asyncio.timeout(3):
                        packet = await request.body()
                    operation = pair_window.start if route == "start" else pair_window.finish
                    result = await run_in_threadpool(operation, state, packet, request.client.host)
                return Response(
                    content=result,
                    media_type="application/octet-stream",
                    headers={"Cache-Control": "no-store"},
                )
            except Exception:
                raise HTTPException(403) from None

        for path, verb in PAIR.items():
            app.add_api_route(path, exchange, methods=[verb])

    for method, routes in [("GET", GET), ("POST", POST)]:
        for route in routes:
            app.add_api_route("/v1/" + route, make_endpoint(route, desktop), methods=[method])
    return app


class Service:
    def __init__(self, state, host, port, *, tls=False):
        self.state = state
        secure = tls or host != "127.0.0.1"
        self.app = create_app(state, secure=secure)
        self.host = host
        # Default to explicit physical LAN addresses plus loopback. Never bind
        # a wildcard TCP listener on VPNs or adapters added after startup.
        ip = ipaddress.IPv4Address(host)
        adapters = [] if ip.is_loopback else discovery.interfaces()
        state.lan = {str(a.ip): a for a in adapters if ip.is_unspecified or str(a.ip) == host}
        if not ip.is_unspecified and host != "127.0.0.1" and host not in state.lan:
            raise ValueError("Select a physical LAN interface")
        self.bound_addresses = list(state.lan)
        if ip.is_unspecified or host == "127.0.0.1":
            self.bound_addresses.append("127.0.0.1")
        self.switch_lock = threading.Lock()
        self.sockets = []
        self.port = port
        try:
            for address in self.bound_addresses:
                sock = listeners.bind(address, self.port)
                self.sockets.append(sock)
                self.port = sock.getsockname()[1]
        except BaseException:
            self._close_sockets()
            raise
        config = uvicorn.Config(
            self.app,
            host=host,
            port=self.port,
            log_config=None,
            access_log=False,
            log_level="warning",
            loop="asyncio",
            http="h11",
            ws="none",
            interface="asgi3",
            proxy_headers=False,
            forwarded_allow_ips="",
            server_header=False,
            lifespan="off",
            timeout_keep_alive=3,
            timeout_graceful_shutdown=2,
            limit_concurrency=64,
        )
        try:
            self.certificate = identity.configure(config, state) if secure else None
        except BaseException:
            self._close_sockets()
            raise
        self.server = listeners.Server(config, state)
        self.thread = threading.Thread(target=self._run, name="LanPilot Switch HTTP", daemon=True)
        self.error = None
        self.shutdown_timeout = 9.0
        self.watchdog = None

    def switch_overlay(self, link):
        with self.switch_lock:
            if link:
                if not self.certificate or sys_ops.admin() or not pairing.usable(self.state.cfg["token"]):
                    raise PermissionError("Only a standard-user TLS Agent can enable overlay")
                if self.state.closing or self.state.overlay:
                    raise RuntimeError("Stop the existing listener first")
                link.check()
            # Revoke earlier permits before a socket can be reused. Closing the dedicated
            # listener cancels accepted connections and pending handshakes as one unit.
            if not link:
                self.state._transition("overlay", None)
            result = asyncio.run_coroutine_threadsafe(self.server.switch(link, self.port), self.server.loop)
            try:
                result.result(timeout=5)
                if link:
                    self.state._transition("overlay", link)
            except BaseException:
                result.cancel()
                if not link or result.cancelled() or not result.done():
                    self.server.should_exit = True
                raise

    def _close_sockets(self):
        for sock in self.sockets:
            sock.close()

    def arm_shutdown(self):
        """Standalone app only. Bound even a blocked cleanup callback or Tk shutdown."""
        if self.watchdog is None:

            def expire():
                try:
                    self._close_sockets()
                    self.app.state.desktop.uia.abort()
                finally:
                    # This is an abnormal exit. The OS closes outstanding job handles.
                    os._exit(1)

            self.watchdog = threading.Timer(self.shutdown_timeout, expire)
            self.watchdog.daemon = True
            self.watchdog.start()

    def _run(self):
        try:
            self.server.run(sockets=self.sockets)
        except BaseException as exc:
            self.error = exc
        finally:
            self._close_sockets()
            self.state.stop()
            self.app.state.desktop.uia.close()

    def start(self):
        self.thread.start()
        deadline = time.monotonic() + 8
        while not self.server.started:
            if not self.thread.is_alive() or time.monotonic() > deadline:
                self.stop()
                raise RuntimeError("HTTP 服务未就绪") from self.error
            time.sleep(0.02)

    def stop(self):
        self.state.stop()
        self.server.should_exit = True
        self.thread.join(6)
        if self.thread.is_alive():
            self.server.force_exit = True
            self._close_sockets()
            self.app.state.desktop.uia.abort()
            self.thread.join(1)
        return not self.thread.is_alive()
