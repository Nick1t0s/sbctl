#!/usr/bin/env python3
"""sbctl — CLI and wofi manager for sing-box with subscriptions, ping, and systemd integration."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import copy
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONFIG_DIR = Path(os.environ.get("SBCTL_CONFIG_DIR", Path.home() / ".config" / "sbctl"))
STATE_FILE = CONFIG_DIR / "state.json"
ROUTES_FILE = CONFIG_DIR / "routes.json"
SINGBOX_CONFIG = CONFIG_DIR / "config.json"
SINGBOX_BIN = shutil.which("sing-box") or str(Path.home() / ".local" / "bin" / "sing-box")
SERVICE_NAME = "sing-box.service"

ROUTE_TARGETS = ("direct", "proxy", "block")
ROUTE_KINDS = ("domains", "cidrs", "processes")
LOG_LEVELS = ("trace", "debug", "info", "warn", "error")
ROUTE_PRESETS: dict[str, dict[str, dict[str, list[str]]]] = {
    "ru": {
        "direct": {
            "domains": [".ru", ".xn--p1ai", ".su"],
        }
    },
    "vk": {
        "direct": {
            "domains": [
                "vk.com",
                "vk.me",
                "vk.cc",
                "userapi.com",
                "vkuser.net",
                "vkuservideo.net",
                "vkuseraudio.net",
                "vk-cdn.net",
                "vk-portal.net",
                "mycdn.me",
                "mradx.net",
            ],
        }
    },
}

DEFAULT_ROUTES_CONFIG: dict[str, Any] = {
    "log_level": "info",
    "sniff": True,
    "route_default": "proxy",
    "direct": {"domains": [], "cidrs": [], "processes": []},
    "proxy": {"domains": [], "cidrs": [], "processes": []},
    "block": {"domains": [], "cidrs": [], "processes": []},
}

DEFAULT_STATE: dict[str, Any] = {
    "subscriptions": [],
    "nodes": [],
    "active_node": None,
    "inbound_mode": "mixed",
    "inbound_port": 2080,
    "inbound_listen": "127.0.0.1",
    "clash_api_port": 9090,
    "ping_url": "http://cp.cloudflare.com/",
}


def b64_decode(data: str) -> str:
    """Decode base64 string with automatic padding and URL-safe fallback."""
    s = data.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", errors="replace")


def ensure_routes(cfg: dict[str, Any]) -> dict[str, Any]:
    """Ensure routing config has valid log_level, sniff, route_default, and target buckets."""
    if cfg.get("route_default") not in {"proxy", "direct"}:
        cfg["route_default"] = "proxy"
    if cfg.get("log_level") not in LOG_LEVELS:
        cfg["log_level"] = "info"
    if "sniff" not in cfg:
        cfg["sniff"] = True
    for target in ROUTE_TARGETS:
        bucket = cfg.setdefault(target, {})
        if not isinstance(bucket, dict):
            bucket = {}
            cfg[target] = bucket
        for kind in ROUTE_KINDS:
            if not isinstance(bucket.get(kind), list):
                bucket[kind] = []
    return cfg


def load_routes() -> dict[str, Any]:
    """Load editable routing config from routes.json (with defaults if absent)."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if not ROUTES_FILE.exists():
        return copy.deepcopy(DEFAULT_ROUTES_CONFIG)
    with ROUTES_FILE.open("r", encoding="utf-8") as f:
        data = json.load(f)
    for k, v in DEFAULT_ROUTES_CONFIG.items():
        if k not in data:
            data[k] = copy.deepcopy(v)
    return ensure_routes(data)


def save_routes(routes_cfg: dict[str, Any]) -> None:
    """Persist routing config atomically to routes.json."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    ensure_routes(routes_cfg)
    tmp = ROUTES_FILE.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(routes_cfg, f, ensure_ascii=False, indent=2)
    tmp.replace(ROUTES_FILE)


def load_state() -> dict[str, Any]:
    """Load persistent state from disk, migrating legacy inline routes to routes.json."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if not STATE_FILE.exists():
        data = copy.deepcopy(DEFAULT_STATE)
    else:
        with STATE_FILE.open("r", encoding="utf-8") as f:
            data = json.load(f)

    # Migrate inline routing fields from older state.json into standalone routes.json once.
    legacy_keys = ("routes", "route_default", "log_level", "sniff")
    if any(k in data for k in legacy_keys):
        if not ROUTES_FILE.exists():
            migrated = copy.deepcopy(DEFAULT_ROUTES_CONFIG)
            for k in ("route_default", "log_level", "sniff"):
                if k in data:
                    migrated[k] = data[k]
            if isinstance(data.get("routes"), dict):
                for target in ROUTE_TARGETS:
                    if isinstance(data["routes"].get(target), dict):
                        migrated[target] = data["routes"][target]
            save_routes(migrated)
        for k in legacy_keys:
            data.pop(k, None)
        save_state(data)

    for k, v in DEFAULT_STATE.items():
        if k not in data:
            data[k] = copy.deepcopy(v)
    return data


def save_state(state: dict[str, Any]) -> None:
    """Persist state atomically to disk."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    tmp.replace(STATE_FILE)


def parse_bool(val: str | None) -> bool:
    return str(val or "").strip().lower() in {"1", "true", "yes", "on"}


def parse_tls(params: dict[str, str], server: str, default_enabled: bool = False) -> dict[str, Any] | None:
    """Build sing-box TLS/Reality block from URI query parameters."""
    security = params.get("security", "").lower()
    if not default_enabled and security not in {"tls", "reality"}:
        return None
    tls: dict[str, Any] = {
        "enabled": True,
        "server_name": params.get("sni") or params.get("peer") or server,
    }
    if parse_bool(params.get("allowInsecure")) or parse_bool(params.get("insecure")):
        tls["insecure"] = True
    alpn = params.get("alpn")
    if alpn:
        tls["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
    fp = params.get("fp")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if security == "reality" or params.get("pbk"):
        tls["reality"] = {
            "enabled": True,
            "public_key": params.get("pbk", ""),
            "short_id": params.get("sid", ""),
        }
    return tls


def parse_transport(params: dict[str, str]) -> dict[str, Any] | None:
    """Build sing-box transport block from URI query parameters."""
    net = params.get("type", "tcp").lower()
    if net == "ws":
        tr: dict[str, Any] = {"type": "ws"}
        if params.get("path"):
            tr["path"] = params["path"]
        if params.get("host"):
            tr["headers"] = {"Host": params["host"]}
        return tr
    if net == "grpc":
        tr = {"type": "grpc"}
        if params.get("serviceName"):
            tr["service_name"] = params["serviceName"]
        return tr
    if net in {"http", "h2"}:
        tr = {"type": "http"}
        if params.get("path"):
            tr["path"] = params["path"]
        if params.get("host"):
            tr["host"] = [h.strip() for h in params["host"].split(",") if h.strip()]
        return tr
    if net == "httpupgrade":
        tr = {"type": "httpupgrade"}
        if params.get("path"):
            tr["path"] = params["path"]
        if params.get("host"):
            tr["host"] = params["host"]
        return tr
    return None


def parse_uri(uri: str) -> dict[str, Any] | None:
    """Parse a proxy share URI into a sing-box outbound dict."""
    uri = uri.strip()
    if not uri or "://" not in uri:
        return None
    scheme, _ = uri.split("://", 1)
    scheme = scheme.lower()

    if scheme == "vmess":
        raw = b64_decode(uri[len("vmess://"):])
        data = json.loads(raw)
        name = data.get("ps") or f"{data.get('add')}:{data.get('port')}"
        out: dict[str, Any] = {
            "type": "vmess",
            "tag": name,
            "server": data["add"],
            "server_port": int(data["port"]),
            "uuid": data["id"],
            "security": data.get("scy") or "auto",
            "alter_id": int(data.get("aid") or 0),
        }
        if str(data.get("tls", "")).lower() == "tls":
            out["tls"] = {
                "enabled": True,
                "server_name": data.get("sni") or data.get("host") or data["add"],
            }
        net = str(data.get("net", "tcp")).lower()
        if net == "ws":
            tr: dict[str, Any] = {"type": "ws", "path": data.get("path", "/")}
            if data.get("host"):
                tr["headers"] = {"Host": data["host"]}
            out["transport"] = tr
        elif net == "grpc":
            out["transport"] = {"type": "grpc", "service_name": data.get("path", "")}
        return out

    parsed = urllib.parse.urlparse(uri)
    params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    name = urllib.parse.unquote(parsed.fragment).strip() if parsed.fragment else ""
    host = parsed.hostname or ""
    port = parsed.port or 443
    if not name:
        name = f"{scheme}-{host}:{port}"

    if scheme == "vless":
        out = {
            "type": "vless",
            "tag": name,
            "server": host,
            "server_port": port,
            "uuid": urllib.parse.unquote(parsed.username or ""),
        }
        if params.get("flow"):
            out["flow"] = params["flow"]
        tls = parse_tls(params, host, default_enabled=False)
        if tls:
            out["tls"] = tls
        tr = parse_transport(params)
        if tr:
            out["transport"] = tr
        return out

    if scheme in {"hysteria2", "hy2"}:
        password = urllib.parse.unquote(parsed.username or "")
        if not password and parsed.password:
            password = urllib.parse.unquote(parsed.password)
        out = {
            "type": "hysteria2",
            "tag": name,
            "server": host,
            "server_port": port,
            "password": password,
            "tls": parse_tls(params, host, default_enabled=True),
        }
        if params.get("mport"):
            out["server_ports"] = [p.strip().replace("-", ":") for p in params["mport"].split(",") if p.strip()]
        if params.get("obfs"):
            out["obfs"] = {
                "type": params["obfs"],
                "password": params.get("obfs-password", ""),
            }
        if params.get("upmbps") or params.get("up"):
            out["up_mbps"] = int("".join(c for c in (params.get("upmbps") or params["up"]) if c.isdigit()) or 0)
        if params.get("downmbps") or params.get("down"):
            out["down_mbps"] = int("".join(c for c in (params.get("downmbps") or params["down"]) if c.isdigit()) or 0)
        return out

    if scheme == "hysteria":
        out = {
            "type": "hysteria",
            "tag": name,
            "server": host,
            "server_port": port,
            "auth_str": params.get("auth", ""),
            "tls": parse_tls(params, host, default_enabled=True),
        }
        if params.get("obfsParam"):
            out["obfs"] = params["obfsParam"]
        if params.get("upmbps"):
            out["up_mbps"] = int(params["upmbps"])
        if params.get("downmbps"):
            out["down_mbps"] = int(params["downmbps"])
        return out

    if scheme == "trojan":
        out = {
            "type": "trojan",
            "tag": name,
            "server": host,
            "server_port": port,
            "password": urllib.parse.unquote(parsed.username or ""),
            "tls": parse_tls(params, host, default_enabled=True),
        }
        tr = parse_transport(params)
        if tr:
            out["transport"] = tr
        return out

    if scheme == "ss":
        userinfo = urllib.parse.unquote(parsed.username or "")
        if ":" not in userinfo and userinfo:
            userinfo = b64_decode(userinfo)
        if ":" not in userinfo and not parsed.hostname:
            # ss://base64(method:pass@host:port)#name
            decoded = b64_decode(uri[len("ss://"):].split("#", 1)[0])
            return parse_uri(f"ss://{decoded}#{urllib.parse.quote(name)}")
        method, password = userinfo.split(":", 1)
        return {
            "type": "shadowsocks",
            "tag": name,
            "server": host,
            "server_port": port,
            "method": method,
            "password": password,
        }

    return None


def fetch_subscription(url: str, sub_name: str) -> list[dict[str, Any]]:
    """Download and parse a subscription URL (base64 URIs, plain URIs, or sing-box JSON)."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "sing-box/1.14.8 (sbctl)"},
    )
    # Bypass local proxy when fetching subscriptions if env proxy points to our own port
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8", errors="replace").strip()

    # Check if JSON sing-box profile
    if raw.startswith("{"):
        data = json.loads(raw)
        outs = [
            o for o in data.get("outbounds", [])
            if o.get("type") not in {"selector", "urltest", "direct", "block", "dns"}
        ]
        for o in outs:
            o["_sub"] = sub_name
        return outs

    # Otherwise try base64 decode, fallback to plain lines
    text = raw
    if "://" not in raw:
        try:
            text = b64_decode(raw)
        except Exception:
            text = raw

    nodes: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        node = parse_uri(line)
        if node:
            node["_sub"] = sub_name
            nodes.append(node)
    return nodes


def deduplicate_tags(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ensure every node has a unique tag."""
    seen: dict[str, int] = {}
    cleaned: list[dict[str, Any]] = []
    for node in nodes:
        copy = {k: v for k, v in node.items() if not k.startswith("_")}
        tag = copy.get("tag") or f"{copy.get('type')}-{copy.get('server')}"
        count = seen.get(tag, 0) + 1
        seen[tag] = count
        if count > 1:
            tag = f"{tag} ({count})"
        copy["tag"] = tag
        cleaned.append(copy)
    return cleaned


def build_inbounds(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Generate sing-box inbound configuration from selected default inbound."""
    mode = state.get("inbound_mode", "mixed")
    port = int(state.get("inbound_port", 2080))
    listen = state.get("inbound_listen", "127.0.0.1")

    if mode == "tun":
        return [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": False,
                "stack": "system",
            },
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": listen,
                "listen_port": port,
            },
        ]
    return [
        {
            "type": mode,
            "tag": f"{mode}-in",
            "listen": listen,
            "listen_port": port,
        }
    ]


def _append_target_rules(rules: list[dict[str, Any]], bucket: dict[str, list[str]], outbound: str) -> None:
    """Emit separate sing-box rules per match field so fields OR rather than AND."""
    if bucket["domains"]:
        rules.append({"domain_suffix": list(bucket["domains"]), "outbound": outbound})
    if bucket["cidrs"]:
        rules.append({"ip_cidr": list(bucket["cidrs"]), "outbound": outbound})
    if bucket["processes"]:
        rules.append({"process_name": list(bucket["processes"]), "outbound": outbound})


def build_route_config(routes_cfg: dict[str, Any]) -> dict[str, Any]:
    """Build sing-box route configuration from routes.json."""
    ensure_routes(routes_cfg)
    route_default = routes_cfg["route_default"]

    rules: list[dict[str, Any]] = []
    if routes_cfg.get("sniff", True):
        rules.append({"action": "sniff"})
    rules.append({"ip_is_private": True, "outbound": "direct"})

    _append_target_rules(rules, routes_cfg["block"], "block")
    if route_default == "proxy":
        # Explicit proxy overrides go before direct exceptions so e.g. site.ru can override .ru.
        _append_target_rules(rules, routes_cfg["proxy"], "proxy")
        _append_target_rules(rules, routes_cfg["direct"], "direct")
    else:
        _append_target_rules(rules, routes_cfg["direct"], "direct")
        _append_target_rules(rules, routes_cfg["proxy"], "proxy")

    return {
        "auto_detect_interface": True,
        "rules": rules,
        "final": route_default,
    }


def validate_singbox_config(path: Path) -> None:
    if Path(SINGBOX_BIN).exists():
        res = subprocess.run([SINGBOX_BIN, "check", "-c", str(path)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"sing-box config check failed:\n{res.stderr.strip()}")


def write_singbox_config(state: dict[str, Any], routes_cfg: dict[str, Any] | None = None) -> None:
    """Generate sing-box config.json from state and routes.json, validating with `sing-box check`."""
    nodes = deduplicate_tags(state.get("nodes", []))
    if not nodes:
        raise RuntimeError("No nodes configured. Add a subscription or node URI first.")

    if routes_cfg is None:
        routes_cfg = load_routes()
    if not ROUTES_FILE.exists():
        save_routes(routes_cfg)
    ensure_routes(routes_cfg)

    tags = [n["tag"] for n in nodes]
    active = state.get("active_node")
    if active not in tags:
        active = tags[0]
        state["active_node"] = active

    config: dict[str, Any] = {
        "log": {"level": routes_cfg["log_level"], "timestamp": True},
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{int(state.get('clash_api_port', 9090))}",
            }
        },
        "inbounds": build_inbounds(state),
        "outbounds": [
            {
                "type": "selector",
                "tag": "proxy",
                "outbounds": tags,
                "default": active,
            },
            *nodes,
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
        ],
        "route": build_route_config(routes_cfg),
    }

    tmp = SINGBOX_CONFIG.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)

    try:
        validate_singbox_config(tmp)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

    tmp.replace(SINGBOX_CONFIG)


def update_active_node_in_config(state: dict[str, Any], tag: str) -> bool:
    """Update only the active selector default in existing config.json without overwriting rules."""
    if not SINGBOX_CONFIG.exists():
        return False
    try:
        config = json.loads(SINGBOX_CONFIG.read_text(encoding="utf-8"))
    except Exception:
        return False

    updated = False
    for out in config.get("outbounds", []):
        if out.get("type") == "selector" and out.get("tag") == "proxy":
            if tag not in out.get("outbounds", []):
                return False
            out["default"] = tag
            updated = True
            break
    if not updated:
        return False

    tmp = SINGBOX_CONFIG.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)
    try:
        validate_singbox_config(tmp)
    except Exception:
        tmp.unlink(missing_ok=True)
        return False
    tmp.replace(SINGBOX_CONFIG)
    return True


def sync_config_if_stale(state: dict[str, Any]) -> None:
    """Rebuild config.json if missing or if routes.json/state.json is newer than config.json."""
    if not SINGBOX_CONFIG.exists():
        write_singbox_config(state)
        return
    cfg_mtime = SINGBOX_CONFIG.stat().st_mtime
    stale = any(p.exists() and p.stat().st_mtime > cfg_mtime for p in (ROUTES_FILE, STATE_FILE))
    if stale:
        write_singbox_config(state)
    else:
        validate_singbox_config(SINGBOX_CONFIG)


def clash_api_request(state: dict[str, Any], method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 5.0) -> Any:
    """Call sing-box Clash API without going through proxy env vars."""
    port = int(state.get("clash_api_port", 9090))
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace").strip()
        return json.loads(raw) if raw else None


def service_cmd(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["systemctl", "--user", *args], capture_output=True, text=True, check=check)


def is_service_active() -> bool:
    return service_cmd("is-active", SERVICE_NAME, check=False).returncode == 0


def sync_and_restart(state: dict[str, Any], routes_cfg: dict[str, Any] | None = None) -> None:
    save_state(state)
    write_singbox_config(state, routes_cfg)
    if is_service_active():
        service_cmd("restart", SERVICE_NAME)


def apply_routes_change(routes_cfg: dict[str, Any]) -> None:
    """Save routes.json and regenerate/restart sing-box if nodes exist."""
    save_routes(routes_cfg)
    state = load_state()
    if state.get("nodes"):
        write_singbox_config(state, routes_cfg)
        if is_service_active():
            service_cmd("restart", SERVICE_NAME)


def apply_state(state: dict[str, Any]) -> None:
    """Persist state and regenerate/restart sing-box if nodes exist."""
    if state.get("nodes"):
        sync_and_restart(state)
    else:
        save_state(state)


def resolve_node(state: dict[str, Any], target: str) -> str:
    """Resolve node by 1-based index or exact/substring name."""
    nodes = deduplicate_tags(state.get("nodes", []))
    if not nodes:
        raise RuntimeError("No nodes available.")
    if target.isdigit():
        idx = int(target) - 1
        if 0 <= idx < len(nodes):
            return nodes[idx]["tag"]
        raise RuntimeError(f"Index {target} out of range (1..{len(nodes)}).")
    for n in nodes:
        if n["tag"] == target:
            return n["tag"]
    matches = [n["tag"] for n in nodes if target.lower() in n["tag"].lower()]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise RuntimeError(f"Ambiguous node '{target}': {', '.join(matches[:5])}")
    raise RuntimeError(f"Node not found: {target}")


def switch_node(state: dict[str, Any], tag: str) -> None:
    """Switch active node via Clash API and update only the active selector in config.json."""
    state["active_node"] = tag
    save_state(state)
    if not update_active_node_in_config(state, tag):
        write_singbox_config(state)
    if is_service_active():
        try:
            clash_api_request(state, "PUT", "/proxies/proxy", {"name": tag})
            return
        except Exception:
            service_cmd("restart", SERVICE_NAME)


def ping_node(state: dict[str, Any], node: dict[str, Any], via_api: bool) -> tuple[str, int | None, str | None]:
    tag = node["tag"]
    if via_api:
        q = urllib.parse.urlencode({"timeout": 5000, "url": state.get("ping_url", "http://cp.cloudflare.com/")})
        encoded_tag = urllib.parse.quote(tag, safe="")
        try:
            res = clash_api_request(state, "GET", f"/proxies/{encoded_tag}/delay?{q}", timeout=6.0)
            return tag, int(res["delay"]), None
        except urllib.error.HTTPError as e:
            return tag, None, f"HTTP {e.code}"
        except Exception as e:
            return tag, None, str(e)
    # TCP connect fallback when sing-box is not running
    t0 = time.monotonic()
    try:
        with socket.create_connection((node["server"], int(node["server_port"])), timeout=3.0):
            ms = int((time.monotonic() - t0) * 1000)
            return tag, ms, None
    except Exception as e:
        return tag, None, str(e)


def cmd_list(args: argparse.Namespace) -> None:
    state = load_state()
    nodes = deduplicate_tags(state.get("nodes", []))
    active = state.get("active_node")
    if not nodes:
        print("No nodes. Add a subscription with: sbctl sub add <name> <url>")
        return
    for i, n in enumerate(nodes, 1):
        mark = "*" if n["tag"] == active else " "
        print(f"{mark} {i:2d}. {n['tag']} [{n['type']} -> {n['server']}:{n.get('server_port', '')}]")


def cmd_select(args: argparse.Namespace) -> None:
    state = load_state()
    tag = resolve_node(state, args.node)
    switch_node(state, tag)
    print(f"Active node: {tag}")


def cmd_ping(args: argparse.Namespace) -> None:
    state = load_state()
    nodes = deduplicate_tags(state.get("nodes", []))
    if not nodes:
        raise RuntimeError("No nodes available.")
    if args.node:
        tag = resolve_node(state, args.node)
        targets = [n for n in nodes if n["tag"] == tag]
    else:
        targets = nodes

    via_api = is_service_active()
    mode_label = "proxy URL delay" if via_api else "TCP connect (service stopped)"
    print(f"Testing {len(targets)} node(s) via {mode_label}...")

    results: list[tuple[str, int | None, str | None]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(ping_node, state, n, via_api) for n in targets]
        for fut in futs:
            results.append(fut.result())

    results.sort(key=lambda x: (x[1] is None, x[1] or 999999))
    active = state.get("active_node")
    for tag, ms, err in results:
        mark = "*" if tag == active else " "
        val = f"{ms:4d} ms" if ms is not None else f"FAIL ({err})"
        print(f"{mark} {val}  {tag}")


def cmd_sub_add(args: argparse.Namespace) -> None:
    state = load_state()
    subs = [s for s in state["subscriptions"] if s["name"] != args.name]
    nodes = fetch_subscription(args.url, args.name)
    if not nodes:
        raise RuntimeError("Subscription returned 0 supported nodes.")
    subs.append({
        "name": args.name,
        "url": args.url,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    })
    state["subscriptions"] = subs
    state["nodes"] = [n for n in state["nodes"] if n.get("_sub") != args.name] + nodes
    sync_and_restart(state)
    print(f"Added subscription '{args.name}': {len(nodes)} nodes.")


def cmd_sub_update(args: argparse.Namespace) -> None:
    state = load_state()
    subs = state.get("subscriptions", [])
    if not subs:
        raise RuntimeError("No subscriptions configured.")
    targets = [s for s in subs if not args.name or s["name"] == args.name]
    if not targets:
        raise RuntimeError(f"Subscription not found: {args.name}")

    for sub in targets:
        fetched = fetch_subscription(sub["url"], sub["name"])
        if not fetched:
            print(f"Warning: '{sub['name']}' returned 0 nodes, keeping existing.", file=sys.stderr)
            continue
        state["nodes"] = [n for n in state["nodes"] if n.get("_sub") != sub["name"]] + fetched
        sub["updated_at"] = datetime.now(timezone.utc).isoformat()
        print(f"Updated '{sub['name']}': {len(fetched)} nodes.")

    sync_and_restart(state)


def cmd_sub_list(args: argparse.Namespace) -> None:
    state = load_state()
    subs = state.get("subscriptions", [])
    if not subs:
        print("No subscriptions.")
        return
    for s in subs:
        count = sum(1 for n in state.get("nodes", []) if n.get("_sub") == s["name"])
        print(f"- {s['name']}: {count} nodes (updated {s.get('updated_at', 'never')})")


def cmd_sub_rm(args: argparse.Namespace) -> None:
    state = load_state()
    before = len(state["subscriptions"])
    state["subscriptions"] = [s for s in state["subscriptions"] if s["name"] != args.name]
    if len(state["subscriptions"]) == before:
        raise RuntimeError(f"Subscription not found: {args.name}")
    state["nodes"] = [n for n in state["nodes"] if n.get("_sub") != args.name]
    save_state(state)
    if state["nodes"]:
        sync_and_restart(state)
    print(f"Removed subscription '{args.name}'.")


def cmd_add(args: argparse.Namespace) -> None:
    state = load_state()
    node = parse_uri(args.uri)
    if not node:
        raise RuntimeError("Unsupported or invalid proxy URI.")
    node["_sub"] = "manual"
    state["nodes"].append(node)
    sync_and_restart(state)
    print(f"Added node: {node['tag']}")


def cmd_inbound(args: argparse.Namespace) -> None:
    state = load_state()
    if not args.mode and not args.port and not args.listen:
        print(
            f"Inbound: {state['inbound_mode']} "
            f"({state['inbound_listen']}:{state['inbound_port']})"
        )
        return
    if args.mode:
        state["inbound_mode"] = args.mode
    if args.port:
        state["inbound_port"] = args.port
    if args.listen:
        state["inbound_listen"] = args.listen
    apply_state(state)
    print(
        f"Default inbound set to: {state['inbound_mode']} "
        f"({state['inbound_listen']}:{state['inbound_port']})"
    )


def normalize_domain(raw: str) -> str:
    """Normalize URL, wildcard, or domain string into a sing-box domain_suffix."""
    val = raw.strip().lower()
    if "://" in val:
        val = urllib.parse.urlparse(val).hostname or val
    val = val.rstrip("/")
    if val.startswith("*."):
        rest = val[2:]
        # Keep leading dot for bare TLD wildcards like *.ru -> .ru; strip for *.site.ru -> site.ru.
        val = f".{rest}" if "." not in rest else rest
    if not val:
        raise ValueError(f"Invalid domain: {raw!r}")
    return val


def classify_route_value(raw: str, rule_type: str | None = None) -> tuple[str, str]:
    """Classify a routing rule value into (kind, normalized_value)."""
    val = raw.strip()
    if not val:
        raise ValueError("Empty route value.")
    if rule_type == "process":
        return "processes", val
    if rule_type == "cidr":
        return "cidrs", str(ipaddress.ip_network(val, strict=False))
    if rule_type == "domain":
        return "domains", normalize_domain(val)
    try:
        net = ipaddress.ip_network(val, strict=False)
        return "cidrs", str(net)
    except ValueError:
        return "domains", normalize_domain(val)


def print_routes(routes_cfg: dict[str, Any]) -> None:
    ensure_routes(routes_cfg)
    print(f"Routes file: {ROUTES_FILE}")
    print(f"Sing-box config: {SINGBOX_CONFIG}")
    print(f"Default route: {routes_cfg['route_default']} (final outbound)")
    print(f"Sniff: {'on' if routes_cfg.get('sniff', True) else 'off'}")
    print("Built-in: ip_is_private -> direct")
    for target in ROUTE_TARGETS:
        bucket = routes_cfg[target]
        total = sum(len(bucket[k]) for k in ROUTE_KINDS)
        print(f"\n[{target}] ({total})")
        if not total:
            print("  (empty)")
            continue
        for kind in ROUTE_KINDS:
            if bucket[kind]:
                print(f"  {kind}: {', '.join(bucket[kind])}")


def add_route_values(routes_cfg: dict[str, Any], target: str, values: list[str], rule_type: str | None = None) -> list[str]:
    ensure_routes(routes_cfg)
    bucket = routes_cfg[target]
    added: list[str] = []
    for raw in values:
        kind, normalized = classify_route_value(raw, rule_type)
        if normalized not in bucket[kind]:
            bucket[kind].append(normalized)
            added.append(f"{kind[:-1]}:{normalized}")
    return added


def cmd_route_list(args: argparse.Namespace) -> None:
    load_state()
    print_routes(load_routes())


def cmd_route_default(args: argparse.Namespace) -> None:
    load_state()
    routes_cfg = load_routes()
    if not args.target:
        print(f"Default route: {routes_cfg['route_default']}")
        return
    routes_cfg["route_default"] = args.target
    apply_routes_change(routes_cfg)
    print(f"Default route set to: {args.target}")


def cmd_route_sniff(args: argparse.Namespace) -> None:
    load_state()
    routes_cfg = load_routes()
    if not args.mode:
        print(f"Sniff: {'on' if routes_cfg.get('sniff', True) else 'off'}")
        return
    routes_cfg["sniff"] = args.mode == "on"
    apply_routes_change(routes_cfg)
    print(f"Sniff set to: {args.mode}")


def cmd_route_add(args: argparse.Namespace) -> None:
    load_state()
    routes_cfg = load_routes()
    added = add_route_values(routes_cfg, args.target, args.values, getattr(args, "type", None))
    apply_routes_change(routes_cfg)
    if added:
        print(f"Added to [{args.target}]: {', '.join(added)}")
    else:
        print(f"No new entries added to [{args.target}] (already present).")


def cmd_route_rm(args: argparse.Namespace) -> None:
    load_state()
    routes_cfg = load_routes()
    targets = [args.from_target] if args.from_target else list(ROUTE_TARGETS)
    removed: list[str] = []

    for raw in args.values:
        candidates = {raw.strip(), raw.strip().lower()}
        try:
            candidates.add(normalize_domain(raw))
        except ValueError:
            pass
        try:
            candidates.add(str(ipaddress.ip_network(raw.strip(), strict=False)))
        except ValueError:
            pass

        for target in targets:
            bucket = routes_cfg[target]
            for kind in ROUTE_KINDS:
                kept = [item for item in bucket[kind] if item not in candidates]
                if len(kept) != len(bucket[kind]):
                    removed.extend(f"{target}:{item}" for item in bucket[kind] if item in candidates)
                    bucket[kind] = kept

    if not removed:
        raise RuntimeError("No matching route entries found.")
    apply_routes_change(routes_cfg)
    print(f"Removed: {', '.join(removed)}")


def cmd_route_clear(args: argparse.Namespace) -> None:
    load_state()
    routes_cfg = load_routes()
    targets = [args.target] if args.target else list(ROUTE_TARGETS)
    for target in targets:
        routes_cfg[target] = {kind: [] for kind in ROUTE_KINDS}
    apply_routes_change(routes_cfg)
    print(f"Cleared routes: {', '.join(targets)}")


def cmd_route_preset(args: argparse.Namespace) -> None:
    load_state()
    routes_cfg = load_routes()
    preset = ROUTE_PRESETS[args.name]
    added: list[str] = []
    for target, kinds in preset.items():
        for kind, items in kinds.items():
            for item in items:
                if item not in routes_cfg[target][kind]:
                    routes_cfg[target][kind].append(item)
                    added.append(f"{target}:{item}")
    apply_routes_change(routes_cfg)
    print(f"Applied preset '{args.name}': {', '.join(added) if added else 'already present'}")


def cmd_route_sync(args: argparse.Namespace) -> None:
    state = load_state()
    routes_cfg = load_routes()
    save_routes(routes_cfg)
    write_singbox_config(state, routes_cfg)
    if is_service_active():
        service_cmd("restart", SERVICE_NAME)
    print(f"Synced {ROUTES_FILE} -> {SINGBOX_CONFIG}")


def cmd_route_edit(args: argparse.Namespace) -> None:
    load_state()
    routes_cfg = load_routes()
    if not ROUTES_FILE.exists():
        save_routes(routes_cfg)
    editor = os.environ.get("EDITOR") or shutil.which("nano") or shutil.which("vim") or "vi"
    res = subprocess.run([editor, str(ROUTES_FILE)])
    if res.returncode != 0:
        sys.exit(res.returncode)
    updated = load_routes()
    apply_routes_change(updated)
    print(f"Applied {ROUTES_FILE}")


def cmd_loglevel(args: argparse.Namespace) -> None:
    load_state()
    routes_cfg = load_routes()
    if not args.level:
        print(f"Log level: {routes_cfg['log_level']}")
        return
    routes_cfg["log_level"] = args.level
    apply_routes_change(routes_cfg)
    print(f"Log level set to: {args.level}")


def format_bytes(num: int) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{val:.0f}{unit}" if unit == "B" else f"{val:.1f}{unit}"
        val /= 1024.0
    return f"{num}B"


def match_connection_filter(conn: dict[str, Any], mode_filter: str | None, pattern: re.Pattern[str] | None) -> bool:
    chains = conn.get("chains") or []
    is_direct = bool(chains) and chains[0] == "direct"
    is_block = bool(chains) and chains[0] == "block"
    if mode_filter == "direct" and not is_direct:
        return False
    if mode_filter == "proxy" and (is_direct or is_block or not chains):
        return False
    if pattern is not None:
        meta = conn.get("metadata") or {}
        haystack = " ".join([
            str(meta.get("host") or ""),
            str(meta.get("destinationIP") or ""),
            str(meta.get("processPath") or ""),
            " -> ".join(chains),
            str(conn.get("rule") or ""),
        ])
        if not pattern.search(haystack):
            return False
    return True


def render_connections(data: dict[str, Any], mode_filter: str | None, pattern: re.Pattern[str] | None) -> str:
    conns = [c for c in (data.get("connections") or []) if match_connection_filter(c, mode_filter, pattern)]
    lines = [
        f"Active connections: {len(conns)} "
        f"(total up {format_bytes(int(data.get('uploadTotal', 0)))}, "
        f"down {format_bytes(int(data.get('downloadTotal', 0)))})"
    ]
    if not conns:
        lines.append("(no matching active connections)")
        return "\n".join(lines)

    header = f"{'DEST':38} {'OUTBOUND':24} {'UP/DOWN':15} {'PROC':14} RULE"
    lines.append(header)
    lines.append("-" * len(header))
    for c in conns:
        meta = c.get("metadata") or {}
        host = meta.get("host") or meta.get("destinationIP") or "?"
        port = meta.get("destinationPort") or ""
        dest = f"{host}:{port}" if port else host
        if len(dest) > 38:
            dest = dest[:35] + "..."
        outbound = " -> ".join(c.get("chains") or ["?"])
        if len(outbound) > 24:
            outbound = outbound[:21] + "..."
        traffic = f"{format_bytes(int(c.get('upload', 0)))}/{format_bytes(int(c.get('download', 0)))}"
        proc_path = meta.get("processPath") or ""
        proc = Path(proc_path).name if proc_path else "-"
        if len(proc) > 14:
            proc = proc[:11] + "..."
        rule = c.get("rule") or "final"
        lines.append(f"{dest:38} {outbound:24} {traffic:15} {proc:14} {rule}")
    return "\n".join(lines)


def cmd_connections(args: argparse.Namespace) -> None:
    state = load_state()
    if not is_service_active():
        raise RuntimeError(f"{SERVICE_NAME} is not active. Start it with: sbctl start")

    mode_filter = "direct" if args.direct else ("proxy" if args.proxy else None)
    pattern = re.compile(args.grep, re.IGNORECASE) if args.grep else None

    if args.json:
        data = clash_api_request(state, "GET", "/connections")
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return

    try:
        while True:
            data = clash_api_request(state, "GET", "/connections")
            if args.watch:
                print("\033[2J\033[H", end="")
            print(render_connections(data or {}, mode_filter, pattern))
            if not args.watch:
                break
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass


def line_matches_log_filter(line: str, mode_filter: str | None, pattern: re.Pattern[str] | None) -> bool:
    if mode_filter == "direct":
        if "outbound/direct[" not in line and "=> route(direct)" not in line:
            return False
    elif mode_filter == "proxy":
        is_proxy_out = (
            "outbound/" in line
            and "outbound/direct[" not in line
            and "outbound/block[" not in line
        )
        if not is_proxy_out and "=> route(proxy)" not in line:
            return False
    if pattern is not None and not pattern.search(line):
        return False
    return True


def cmd_logs(args: argparse.Namespace) -> None:
    cmd = ["journalctl", "--user", "-u", SERVICE_NAME, "-n", str(args.lines)]
    if args.follow:
        cmd.append("-f")
    else:
        cmd.append("--no-pager")

    mode_filter = "direct" if args.direct else ("proxy" if args.proxy else None)
    pattern = re.compile(args.grep, re.IGNORECASE) if args.grep else None

    if mode_filter is None and pattern is None:
        subprocess.run(cmd)
        return

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if line_matches_log_filter(line, mode_filter, pattern):
                sys.stdout.write(line)
                sys.stdout.flush()
    except KeyboardInterrupt:
        pass
    finally:
        proc.terminate()
        proc.wait()


def cmd_status(args: argparse.Namespace) -> None:
    state = load_state()
    routes_cfg = load_routes()
    active = is_service_active()
    print(f"Service ({SERVICE_NAME}): {'active' if active else 'inactive'}")
    print(f"Active node: {state.get('active_node') or 'none'}")
    print(f"Inbound: {state['inbound_mode']} ({state['inbound_listen']}:{state['inbound_port']})")
    print(f"Log level: {routes_cfg['log_level']}, sniff: {'on' if routes_cfg.get('sniff', True) else 'off'}")
    counts = {t: sum(len(routes_cfg[t][k]) for k in ROUTE_KINDS) for t in ROUTE_TARGETS}
    print(
        f"Route default: {routes_cfg['route_default']} "
        f"(direct: {counts['direct']}, proxy: {counts['proxy']}, block: {counts['block']})"
    )
    print(f"Config files: {ROUTES_FILE}, {SINGBOX_CONFIG}")
    print(f"Total nodes: {len(state.get('nodes', []))}, subscriptions: {len(state.get('subscriptions', []))}")


def cmd_service(args: argparse.Namespace) -> None:
    action = args.action
    if action in {"start", "restart"}:
        state = load_state()
        sync_config_if_stale(state)
    res = service_cmd(action, SERVICE_NAME, check=False)
    if res.stdout:
        print(res.stdout.strip())
    if res.stderr:
        print(res.stderr.strip(), file=sys.stderr)
    if res.returncode != 0:
        sys.exit(res.returncode)


def cmd_wofi(args: argparse.Namespace) -> None:
    state = load_state()
    nodes = deduplicate_tags(state.get("nodes", []))
    if not nodes:
        subprocess.run(["notify-send", "sbctl", "No nodes configured"], check=False)
        sys.exit(1)

    active = state.get("active_node")
    lines = [f"{'● ' if n['tag'] == active else '  '}{n['tag']}" for n in nodes]
    proc = subprocess.run(
        ["wofi", "--dmenu", "--prompt", "VPN Node", "--insensitive"],
        input="\n".join(lines),
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return
    choice = proc.stdout.strip()
    if choice.startswith("● "):
        choice = choice[2:]
    elif choice.startswith("  "):
        choice = choice[2:]

    tag = resolve_node(state, choice)
    switch_node(state, tag)
    if shutil.which("notify-send"):
        subprocess.run(["notify-send", "VPN switched", tag], check=False)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sbctl", description="CLI & wofi manager for sing-box")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", aliases=["ls"], help="List nodes").set_defaults(func=cmd_list)

    sel = sub.add_parser("select", aliases=["use", "s"], help="Select active node")
    sel.add_argument("node", help="Node index or name")
    sel.set_defaults(func=cmd_select)

    png = sub.add_parser("ping", help="Test node latency")
    png.add_argument("node", nargs="?", help="Node index or name (default: all)")
    png.set_defaults(func=cmd_ping)

    sub_p = sub.add_parser("sub", help="Manage subscriptions")
    sub_sub = sub_p.add_subparsers(dest="sub_cmd", required=True)
    sa = sub_sub.add_parser("add", help="Add subscription")
    sa.add_argument("name", help="Subscription name")
    sa.add_argument("url", help="Subscription URL")
    sa.set_defaults(func=cmd_sub_add)

    su = sub_sub.add_parser("update", aliases=["up"], help="Update subscription(s)")
    su.add_argument("name", nargs="?", help="Subscription name (default: all)")
    su.set_defaults(func=cmd_sub_update)

    sub_sub.add_parser("list", aliases=["ls"], help="List subscriptions").set_defaults(func=cmd_sub_list)

    sr = sub_sub.add_parser("rm", help="Remove subscription")
    sr.add_argument("name", help="Subscription name")
    sr.set_defaults(func=cmd_sub_rm)

    add_p = sub.add_parser("add", help="Add single node URI")
    add_p.add_argument("uri", help="vless://, hy2://, hysteria2://, trojan://, ss://, vmess://")
    add_p.set_defaults(func=cmd_add)

    inb = sub.add_parser("inbound", help="View or set default inbound")
    inb.add_argument("mode", nargs="?", choices=["mixed", "socks", "http", "tun"], help="Inbound type")
    inb.add_argument("--port", type=int, help="Listen port (default: 2080)")
    inb.add_argument("--listen", help="Listen address (default: 127.0.0.1)")
    inb.set_defaults(func=cmd_inbound)

    rt = sub.add_parser("route", aliases=["r"], help="Manage split-tunneling routes")
    rt.set_defaults(func=cmd_route_list)
    rt_sub = rt.add_subparsers(dest="route_cmd")

    rt_sub.add_parser("list", aliases=["ls"], help="Show routing mode and rules").set_defaults(func=cmd_route_list)

    rt_def = rt_sub.add_parser("default", help="View or set default outbound (final)")
    rt_def.add_argument("target", nargs="?", choices=["proxy", "direct"], help="Default outbound")
    rt_def.set_defaults(func=cmd_route_default)

    rt_sn = rt_sub.add_parser("sniff", help="Toggle protocol sniffing for domain logging/routing")
    rt_sn.add_argument("mode", nargs="?", choices=["on", "off"], help="on or off")
    rt_sn.set_defaults(func=cmd_route_sniff)

    rt_add = rt_sub.add_parser("add", help="Add routing rule(s)")
    rt_add.add_argument("target", choices=ROUTE_TARGETS, help="Target outbound")
    rt_add.add_argument("values", nargs="+", help="Domain/suffix, IP/CIDR, or process name")
    rt_add.add_argument("--type", choices=["domain", "cidr", "process"], help="Force rule type")
    rt_add.set_defaults(func=cmd_route_add)

    for target_name, aliases, help_text in (
        ("direct", ["bypass"], "Route domains/CIDRs/processes directly (bypass proxy)"),
        ("proxy", [], "Force domains/CIDRs/processes through proxy"),
        ("block", [], "Block domains/CIDRs/processes"),
    ):
        rp = rt_sub.add_parser(target_name, aliases=aliases, help=help_text)
        rp.add_argument("values", nargs="+", help="Domain/suffix, IP/CIDR, or process name")
        rp.add_argument("--type", choices=["domain", "cidr", "process"], help="Force rule type")
        rp.set_defaults(func=cmd_route_add, target=target_name)

    rt_rm = rt_sub.add_parser("rm", help="Remove routing rule(s)")
    rt_rm.add_argument("values", nargs="+", help="Domain/suffix, IP/CIDR, or process name")
    rt_rm.add_argument("--from", dest="from_target", choices=ROUTE_TARGETS, help="Remove only from this target")
    rt_rm.set_defaults(func=cmd_route_rm)

    rt_clr = rt_sub.add_parser("clear", help="Clear routing rules")
    rt_clr.add_argument("target", nargs="?", choices=ROUTE_TARGETS, help="Target to clear (default: all)")
    rt_clr.set_defaults(func=cmd_route_clear)

    rt_pre = rt_sub.add_parser("preset", help="Apply built-in routing preset")
    rt_pre.add_argument("name", choices=sorted(ROUTE_PRESETS.keys()), help="Preset name")
    rt_pre.set_defaults(func=cmd_route_preset)

    rt_sub.add_parser("sync", help="Regenerate sing-box config.json from routes.json").set_defaults(func=cmd_route_sync)
    rt_sub.add_parser("edit", help="Edit routes.json in $EDITOR and apply").set_defaults(func=cmd_route_edit)

    ll = sub.add_parser("loglevel", aliases=["log-level"], help="View or set sing-box log level")
    ll.add_argument("level", nargs="?", choices=LOG_LEVELS, help="Log level")
    ll.set_defaults(func=cmd_loglevel)

    conn_p = sub.add_parser("connections", aliases=["conn", "conns", "top"], help="Show active connections via Clash API")
    conn_p.add_argument("-w", "--watch", action="store_true", help="Refresh every second")
    conn_p.add_argument("--json", action="store_true", help="Print raw Clash API JSON")
    conn_mode = conn_p.add_mutually_exclusive_group()
    conn_mode.add_argument("--direct", action="store_true", help="Show only direct connections")
    conn_mode.add_argument("--proxy", action="store_true", help="Show only proxy connections")
    conn_p.add_argument("-g", "--grep", help="Filter by host, IP, process, or rule (regex)")
    conn_p.set_defaults(func=cmd_connections)

    sub.add_parser("status", help="Show service and proxy status").set_defaults(func=cmd_status)
    sub.add_parser("wofi", help="Switch node via wofi").set_defaults(func=cmd_wofi)

    for act in ("start", "stop", "restart"):
        sp = sub.add_parser(act, help=f"{act} sing-box systemd service")
        sp.set_defaults(func=cmd_service, action=act)

    logs_p = sub.add_parser("logs", help="View or follow sing-box service logs")
    logs_p.add_argument("-n", "--lines", type=int, default=50, help="Number of lines (default: 50)")
    logs_p.add_argument("-f", "--follow", action="store_true", help="Follow log output")
    logs_mode = logs_p.add_mutually_exclusive_group()
    logs_mode.add_argument("--direct", action="store_true", help="Show only direct connections")
    logs_mode.add_argument("--proxy", action="store_true", help="Show only proxy connections")
    logs_p.add_argument("-g", "--grep", help="Filter lines by pattern (regex)")
    logs_p.set_defaults(func=cmd_logs)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
