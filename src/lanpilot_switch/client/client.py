"""Shared transport for the CLI and the stdio MCP server."""

import base64
import hashlib
import os
import shutil
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile

import httpx

from lanpilot_switch.storage import config_path, publish_file, restrict_to_user
from lanpilot_switch.tls import options

from .local_files import PICTURES
from .profiles import Target, resolve
from .profiles import pairing as check_pairing

GET = {"health", "status", "info", "sys/overview", "sys/processes", "gui/windows"}
CHUNK = 256 * 1024


class RemoteError(Exception):
    def __init__(self, status, detail):
        self.status = status
        self.detail = detail
        super().__init__(f"HTTP {status} {detail}")


def require_ok(r):
    if not r.is_success:
        try:
            detail = r.json().get("detail", "请求失败")
        except (ValueError, AttributeError, httpx.ResponseNotRead):
            detail = "请求失败"
        raise RemoteError(r.status_code, detail)


@contextmanager
def destination(path, *, overwrite=True):
    path = Path(path)
    replace = overwrite and path.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = NamedTemporaryFile(dir=path.parent, prefix=".lanpilot-", delete=False)
    try:
        with tmp:
            if replace or not overwrite:
                restrict_to_user(tmp)
            yield tmp
        publish_file(tmp.name, path, replace=replace)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


class Remote:
    def __init__(self, host=None, client=None, config=None, *, pairing=None):
        default_client = None
        if pairing is not None:
            _, url, token = check_pairing("setup", *pairing[:2])
            target = Target("setup", url, token, pairing[2] if len(pairing) == 3 else None)
        else:
            target, default_client = resolve(host, config or config_path("client"))
        self.host_id = target.host_id
        self.clients = []
        headers = {
            "X-Client-Name": (client or os.getenv("LANPILOT_CLIENT") or default_client or "lanpilot").encode(
                "utf-8"
            ),
            "Authorization": "Bearer " + target.token,
        }
        try:
            for url in filter(None, (target.url, target.overlay_url)):
                uri = httpx.URL(url)
                self.clients.append(
                    httpx.Client(
                        base_url=str(uri).rstrip("/") + "/v1/",
                        headers=headers,
                        **options(uri, target.certificate, external=target.external),
                        trust_env=False,
                        follow_redirects=False,
                        timeout=6 if pairing else httpx.Timeout(620, connect=2, write=60, pool=5),
                    )
                )
        except Exception:
            self.close()
            raise
        self.http = self.clients[0]

    def close(self):
        for client in self.clients:
            client.close()
        if hasattr(self, "http") and self.http not in self.clients:
            self.http.close()

    @staticmethod
    def health(client):
        request = client.build_request("GET", "health", timeout=2)
        for header in ("Authorization", "X-Client-Name"):
            request.headers.pop(header, None)
        return client.send(request)

    def select(self, route):
        # Probe only a side-effect-free route. Once a business request starts it is never replayed.
        clients = self.clients
        if len(clients) == 1:
            return
        for client in clients:
            try:
                response = self.health(client) if route == "health" else client.get("status", timeout=2)
                require_ok(response)
                self.http = client
                return response
            except (httpx.TransportError, RemoteError):
                if client is clients[-1]:
                    raise

    def call(self, route, data=None):
        d = {} if data is None else data
        if route == "fs/upload":
            return self.push(d["local"], d["remote"])
        if route == "fs/download":
            return self.pull(d["remote"], d["local"], overwrite=d.get("overwrite", True))
        probe = self.select(route)
        if route == "health":
            response = probe if probe is not None else self.health(self.http)
        elif route == "status" and probe is not None:
            response = probe
        elif route in GET or route == "gui/clipboard" and "text" not in d:
            response = self.http.get(route, params=d)
        else:
            response = self.http.post(route, json=d)
        require_ok(response)
        return response.json()

    def push(self, local, remote):
        digest = hashlib.sha256()
        self.select("fs/upload")
        with Path(local).open("rb") as f:
            expected = hashlib.file_digest(f, "sha256").hexdigest()
            f.seek(0)

            def blocks():
                while data := f.read(CHUNK):
                    digest.update(data)
                    yield data

            r = self.http.post(
                "fs/upload",
                params={"path": remote, "sha256": expected},
                content=blocks(),
                headers={
                    "Content-Length": str(os.fstat(f.fileno()).st_size),
                    "Content-Type": "application/octet-stream",
                },
            )
        require_ok(r)
        result = r.json()
        if result["sha256"] != digest.hexdigest():
            raise ValueError("上传 SHA-256 校验失败")
        return result

    def pull(self, remote, local, *, overwrite=True):
        digest = hashlib.sha256()
        self.select("fs/download")
        with self.http.stream("GET", "fs/download", params={"path": remote}) as response:
            if not response.is_success:
                response.read()
                require_ok(response)
            with destination(local, overwrite=overwrite) as f:
                if (
                    shutil.disk_usage(Path(local).parent).free
                    < int(response.headers["content-length"]) + 64 * 1024**2
                ):
                    raise OSError("Insufficient disk space")
                for block in response.iter_bytes(CHUNK):
                    digest.update(block)
                    f.write(block)
                size = f.tell()
                if size != int(response.headers["content-length"]):
                    raise ValueError("下载不完整")
                if digest.hexdigest() != response.headers.get("X-Content-SHA256"):
                    raise ValueError("下载 SHA-256 校验失败或缺少摘要，已保留原文件")
        return dict(path=str(Path(local).resolve()), bytes=size, sha256=digest.hexdigest())


def perform(route, data=None, host=None, client=None, config=None):
    remote = Remote(host, client, config)
    try:
        return remote.call(route, data)
    finally:
        remote.close()


def image_request(route, params, out):
    """Resolve capture formats before sending any actions, including a sequence."""
    if route == "sys/diag_crash" and params.get("screenshot") is not True:
        raise ValueError("out requires screenshot=True")
    fmt = PICTURES.get(Path(out).suffix.lower())
    if not fmt:  # The CLI also permits extensionless output.
        return params

    def capture(options):
        if str(options.get("format", fmt)).lower() != fmt:
            raise ValueError("Image format does not match the output filename")
        return dict(options, format=fmt)

    if route == "gui/sequence":
        params = dict(params)
        params["steps"] = [
            capture(step) if step.get("op") == "screenshot" else step for step in params["steps"]
        ]
        if params.get("final_screenshot"):
            params["screen"] = capture(params.get("screen", {}))
        return params
    return capture(params)


def images(obj, out=None, *, overwrite=True):
    """Extract native image content without duplicating base64 in tool text."""
    found = []

    def recurse(value):
        if isinstance(value, dict):
            if "image_base64" in value:
                encoded = value.pop("image_base64")
                found.append((encoded, value["mime_type"]))
                value["image_index"] = len(found)
                if out:
                    path = Path(out)
                    if len(found) > 1:
                        path = path.with_name(f"{path.stem}-{len(found)}{path.suffix}")
                    data = base64.b64decode(encoded, validate=True)
                    fmt = PICTURES.get(path.suffix.lower())
                    if fmt:
                        signature = b"\x89PNG\r\n\x1a\n" if fmt == "png" else b"\xff\xd8\xff"
                        if value["mime_type"] != "image/" + fmt or not data.startswith(signature):
                            raise ValueError("Image response does not match the output filename")
                    with destination(path, overwrite=overwrite) as f:
                        f.write(data)
                    value["saved_path"] = str(path.resolve())
            for v in value.values():
                recurse(v)
        elif isinstance(value, list):
            for v in value:
                recurse(v)

    recurse(obj)
    return found
