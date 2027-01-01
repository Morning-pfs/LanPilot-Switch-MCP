"""Pairing and strictly local MCP settings. No automatic registration on startup."""

import base64
import hashlib
import os
import secrets
import shutil
import sys
import tomllib
from pathlib import Path

import httpx
import tomlkit

from lanpilot_switch.storage import commit, config_path, parse, snapshot
from lanpilot_switch.tls import options

from .client import Remote
from .profiles import alias, from_profile, pairing, protect, unlock, validate
from .profiles import settings as settings

ARGS = ["-B", "-u", "-X", "utf8", "-m", "lanpilot_switch.client.mcp_server"]
ENV = {"LANPILOT_CONFIG", "LANPILOT_CLIENT"}
APPROVAL_MODES = ("writes", "approve", "auto")
APPROVAL_KEY = "default_tools_approval_mode"


def parse_pairing(text, *, full=False):
    data = parse(text)
    if "hosts" in data:
        name = alias(data.get("default_host", "b"))
        hosts = data["hosts"]
        if not isinstance(hosts, dict) or not isinstance(hosts.get(name), dict):
            raise ValueError("Invalid profile")
        profile = hosts[name]
    else:
        name, profile = data.get("host", "b"), data
    token = unlock(profile) if "token_dpapi" in profile else profile.get("token")
    values = pairing(name, profile.get("url"), token)
    certificate = profile.get("certificate")
    if profile.get("require_pin") and not certificate:
        raise ValueError("Missing certificate")
    options(httpx.URL(values[1]), certificate)
    if certificate and not full:
        raise ValueError("Certificate required")
    return (*values, certificate) if full else values


def save_language(path, code):
    raw, data = settings(path)
    data["language"] = code
    commit(path, data, raw)


def fingerprint(certificate):
    return hashlib.sha256(base64.b64decode(certificate, validate=True)).hexdigest()


def save_pairing(path, name, url, token, language, certificate=None, *, expected=..., confirmed=False):
    name, url, token = pairing(name, url, token)
    raw, data = settings(path)
    if expected is not ... and expected != raw:
        raise FileExistsError("Settings changed")
    profiles = data.setdefault("hosts", {})
    options(httpx.URL(url), certificate)
    previous = profiles.get(name, {})
    if (previous.get("certificate") or previous.get("require_pin")) and not certificate:
        raise ValueError("Refusing to remove certificate pin")
    if previous and previous.get("certificate") != certificate:
        if not confirmed or expected is ...:
            raise ValueError("Confirm certificate replacement locally")
        # A different installation gets a different staging area and no stale tunnel.
        previous = {}
    profile = profiles[name] = {**previous, "url": url}
    profile.setdefault("host_id", secrets.token_hex(16))
    if certificate:
        profile.update(certificate=certificate, require_pin=True)
    protect(profile, token)
    validate(profiles)
    from_profile(name, profile)
    data.update(language=language, default_host=name)
    commit(path, data, raw)


def forget(path, name, expected):
    raw, data = settings(path)
    if raw != expected:
        raise FileExistsError("Settings changed")
    del data["hosts"][name]
    if data.get("default_host") == name:
        data["default_host"] = next(iter(data["hosts"]), None)
    commit(path, data, raw)


def bind_overlay(path, name, address, expected):
    from lanpilot_switch.overlay import tunnel_ip

    raw, data = settings(path)
    if raw != expected:
        raise FileExistsError("Settings changed")
    profile = data["hosts"][name]
    if address:
        ip = tunnel_ip(address)
        port = httpx.URL(profile["url"]).port or 443
        profile["overlay_url"] = f"https://{ip}:{port}"
        target = from_profile(name, profile)
        remote = Remote(pairing=(target.overlay_url, target.token, target.certificate))
        try:
            remote.call("status")
        finally:
            remote.close()
    else:
        profile.pop("overlay_url", None)
    commit(path, data, raw)


def probe(name, url, token, certificate=None):
    name, url, token = pairing(name, url, token)
    remote = Remote(name, "lanpilot-setup", pairing=(url, token, certificate))
    try:
        if remote.call("health").get("ok") is not True:
            raise ValueError("Unexpected health response")
        info = remote.call("info")
        return dict(
            host=info["hostname"], os=info["os"], screens=len(info["monitors"]), admin=info["is_admin"]
        )
    finally:
        remote.close()


def targets(home=None, appdata=None):
    codex = Path(os.getenv("CODEX_HOME") or Path.home() / ".codex") if home is None else home / ".codex"
    home = home or Path.home()
    base = Path(appdata or os.getenv("APPDATA") or home / "AppData" / "Roaming")
    return {
        "Antigravity": home / ".gemini/config/mcp_config.json",
        "Codex": codex / "config.toml",
        "Claude Desktop": base / "Claude/claude_desktop_config.json",
        "Cursor": home / ".cursor/mcp.json",
        "Windsurf": home / ".codeium/windsurf/mcp_config.json",
    }


def _launcher():
    command = Path(sys.executable).absolute()
    args = list(ARGS)
    if getattr(sys, "frozen", False):
        command = command.with_name("lanpilot-mcp.exe")
        args = []
    elif command.name.lower() == "pythonw.exe":
        # A pip gui-script may start under pythonw. MCP requires console streams.
        command = command.with_name("python.exe")
    return command, args


def entry(config, host, client, *, approval_mode="writes"):
    command, args = _launcher()
    if not command.is_file():
        raise FileNotFoundError("MCP launcher missing")
    item = {
        "command": str(command),
        "args": args,
        "env": {
            "LANPILOT_CONFIG": str(Path(config).absolute()),
            "LANPILOT_CLIENT": client,
        },
    }
    if client == "Codex":
        if approval_mode not in APPROVAL_MODES:
            raise ValueError("Unknown Codex approval mode")
        item[APPROVAL_KEY] = approval_mode
    return item


def managed(item, config=None, *, codex=None):
    if not isinstance(item, dict):
        return False
    keys = {"command", "args", "env"}
    if APPROVAL_KEY in item:
        if codex is False or item[APPROVAL_KEY] not in APPROVAL_MODES:
            return False
        keys.add(APPROVAL_KEY)
    if set(item) != keys:
        return False
    env = item["env"]
    if (
        not isinstance(env, dict)
        or set(env) not in (ENV, ENV | {"LANPILOT_HOST"})
        or not all(isinstance(x, str) for x in env.values())
        or ((codex or APPROVAL_KEY in item) and env["LANPILOT_CLIENT"] != "Codex")
    ):
        return False
    if not isinstance(item["command"], str) or not Path(item["command"]).is_absolute():
        return False
    command, args = _launcher()
    return (
        Path(item["command"]) == command
        and item["args"] == args
        and Path(env["LANPILOT_CONFIG"]) == Path(config or config_path("client")).absolute()
    )


def _mcp(path, config):
    if Path(path).absolute() == Path(config or config_path("client")).absolute():
        raise ValueError("The MCP and pairing files must be different")
    raw = snapshot(path)
    data = {} if raw is None else parse(raw)
    servers = data.setdefault("mcpServers", {})
    if not isinstance(servers, dict) or "hosts" in data or "token" in data:
        raise ValueError("Invalid MCP configuration")
    if "lanpilot" in servers and not managed(servers["lanpilot"], config, codex=False):
        raise ValueError("Existing lanpilot entry is not managed by LanPilot Switch")
    return raw, data, servers


def _codex(path, config):
    if (
        path.name.lower() != "config.toml"
        or path.absolute() == Path(config or config_path("client")).absolute()
    ):
        raise ValueError
    raw = snapshot(path, toml=True)
    text = raw.decode("utf-8-sig") if raw is not None else ""
    plain = tomllib.loads(text)
    data = tomlkit.parse(text)
    servers = plain.get("mcp_servers", {})
    if not isinstance(servers, dict) or (
        "lanpilot" in servers and not managed(servers["lanpilot"], config, codex=True)
    ):
        raise ValueError
    return raw, data, servers


def _settings(path, config):
    if path.suffix.lower() == ".toml":
        return _codex(path, config)
    return _mcp(path, config)


def status(path, config=None, *, with_mode=False):
    """Return the existing status and, on request, the validated Codex mode."""
    mode = None
    try:
        raw, _, servers = _settings(path, config)
    except (OSError, ValueError, RecursionError, tomlkit.exceptions.TOMLKitError):
        result = "invalid"
    else:
        result = "missing" if raw is None else "installed" if "lanpilot" in servers else "exists"
        mode = servers.get("lanpilot", {}).get(APPROVAL_KEY)
    return (result, mode) if with_mode else result


def merge(path, item, *, config=None):
    """None removes our entry. No-op updates leave timestamps and backups untouched."""
    raw, data, servers = _settings(path, config)
    if item is not None and not managed(item, config, codex=path.suffix.lower() == ".toml"):
        raise ValueError("Invalid launcher")
    if servers.get("lanpilot") == item:
        return None
    if path.suffix.lower() == ".toml":
        before = tomllib.loads((raw or b"").decode("utf-8-sig"))
        expected = before.setdefault("mcp_servers", {})
        if item is None:
            del expected["lanpilot"]
            del data["mcp_servers"]["lanpilot"]
        else:
            expected["lanpilot"] = item
            if "mcp_servers" not in data:
                data["mcp_servers"] = tomlkit.table()
            data["mcp_servers"]["lanpilot"] = item
        rendered = tomlkit.dumps(data)
        after = tomllib.loads(rendered)
        after.setdefault("mcp_servers", {})
        if before != after:
            raise ValueError("Unexpected TOML change")
        return commit(path, rendered.encode("utf8"), raw, backup=True, toml=True)
    if item is None:
        del servers["lanpilot"]
    else:
        servers["lanpilot"] = item
    return commit(path, data, raw, backup=True)


def detected(paths, *, check_apps=True):
    found = {key for key, path in paths.items() if path.parent.is_dir()}
    if check_apps:
        base = Path(os.getenv("LOCALAPPDATA") or Path.home() / "AppData/Local")
        for name, app in (
            ("Antigravity", "Antigravity"),
            ("Claude Desktop", "Claude"),
            ("Cursor", "cursor"),
            ("Windsurf", "Windsurf"),
            ("Codex", "codex"),
        ):
            if name in paths and (
                shutil.which(app)
                or (base / "Programs" / app).is_dir()
                or (base / app / app).with_suffix(".exe").is_file()
            ):
                found.add(name)
    return found


def batch(paths, config, host, *, remove=False, approval_mode="writes"):
    # Each file has its own lock, snapshot checks, private backup and atomic commit.
    results = {}
    visited = set()
    for client, path in paths.items():
        try:
            if not path or (client == "custom" and path.suffix.lower() != ".json"):
                raise ValueError
            if path.absolute() in visited:
                results[client] = "skipped"
                continue
            visited.add(path.absolute())
            if (client == "Codex") != (path.suffix.lower() == ".toml"):
                raise ValueError("Codex requires config.toml")
            item = None if remove else entry(config, host, client, approval_mode=approval_mode)
            if _settings(path, config)[2].get("lanpilot") == item:
                results[client] = "skipped"
                continue
            merge(path, item, config=config)
            results[client] = "removed" if remove else "written"
        except Exception:
            results[client] = "failed"
    return results
