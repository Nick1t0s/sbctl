#!/usr/bin/env python3
"""sbctl — CLI and wofi manager for sing-box with subscriptions, ping, and systemd integration."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import json
import os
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
SINGBOX_CONFIG = CONFIG_DIR / "config.json"
SINGBOX_BIN = shutil.which("sing-box") or str(Path.home() / ".local" / "bin" / "sing-box")
SERVICE_NAME = "sing-box.service"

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


def load_state() -> dict[str, Any]:
    """Load persistent state from disk, filling defaults for missing keys."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if not STATE_FILE.exists():
        return json.loads(json.dumps(DEFAULT_STATE))
    with STATE_FILE.open("r", encoding="utf-8") as f:
        data = json.load(f)
    for k, v in DEFAULT_STATE.items():
        data.setdefault(k, v)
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


def write_singbox_config(state: dict[str, Any]) -> None:
    """Generate sing-box config.json from state and validate with `sing-box check`."""
    nodes = deduplicate_tags(state.get("nodes", []))
    if not nodes:
        raise RuntimeError("No nodes configured. Add a subscription or node URI first.")

    tags = [n["tag"] for n in nodes]
    active = state.get("active_node")
    if active not in tags:
        active = tags[0]
        state["active_node"] = active

    config: dict[str, Any] = {
        "log": {"level": "info", "timestamp": True},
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
        ],
        "route": {
            "auto_detect_interface": True,
            "rules": [
                {"ip_is_private": True, "outbound": "direct"},
            ],
            "final": "proxy",
        },
    }

    tmp = SINGBOX_CONFIG.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)

    if Path(SINGBOX_BIN).exists():
        res = subprocess.run([SINGBOX_BIN, "check", "-c", str(tmp)], capture_output=True, text=True)
        if res.returncode != 0:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"sing-box config check failed:\n{res.stderr.strip()}")

    tmp.replace(SINGBOX_CONFIG)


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


def sync_and_restart(state: dict[str, Any]) -> None:
    save_state(state)
    write_singbox_config(state)
    if is_service_active():
        service_cmd("restart", SERVICE_NAME)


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
    state["active_node"] = tag
    save_state(state)
    if is_service_active():
        try:
            clash_api_request(state, "PUT", "/proxies/proxy", {"name": tag})
            write_singbox_config(state)
            return
        except Exception:
            pass
    write_singbox_config(state)
    if is_service_active():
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
    if state.get("nodes"):
        sync_and_restart(state)
    else:
        save_state(state)
    print(
        f"Default inbound set to: {state['inbound_mode']} "
        f"({state['inbound_listen']}:{state['inbound_port']})"
    )


def cmd_status(args: argparse.Namespace) -> None:
    state = load_state()
    active = is_service_active()
    print(f"Service ({SERVICE_NAME}): {'active' if active else 'inactive'}")
    print(f"Active node: {state.get('active_node') or 'none'}")
    print(f"Inbound: {state['inbound_mode']} ({state['inbound_listen']}:{state['inbound_port']})")
    print(f"Total nodes: {len(state.get('nodes', []))}, subscriptions: {len(state.get('subscriptions', []))}")


def cmd_service(args: argparse.Namespace) -> None:
    action = args.action
    if action == "logs":
        subprocess.run(["journalctl", "--user", "-u", SERVICE_NAME, "-n", "50", "--no-pager"])
        return
    if action in {"start", "restart"}:
        state = load_state()
        write_singbox_config(state)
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

    sub.add_parser("status", help="Show service and proxy status").set_defaults(func=cmd_status)
    sub.add_parser("wofi", help="Switch node via wofi").set_defaults(func=cmd_wofi)

    for act in ("start", "stop", "restart", "logs"):
        sp = sub.add_parser(act, help=f"{act} sing-box systemd service")
        sp.set_defaults(func=cmd_service, action=act)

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
