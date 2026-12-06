# sbctl

Minimalist CLI and `wofi` manager for `sing-box` with subscription support, latency testing, configurable default inbound (`mixed` SOCKS5+HTTP, `socks`, `http`, `tun`), and `systemd --user` autostart (works over SSH without a graphical session via `loginctl enable-linger`).

## Features

- **Protocols**: `vless`, `hysteria2` (`hy2`), `hysteria`, `trojan`, `shadowsocks` (`ss`), `vmess`
- **Subscriptions**: add, update (single or all), list, remove (Base64 URI lists, plain URI lists, sing-box JSON)
- **Instant switching**: switches active node via `sing-box` Clash API (`127.0.0.1:9090`) without dropping active connections
- **Ping**: tests real proxy latency via Clash API (or TCP connect fallback if service is stopped)
- **Default inbound**: `mixed` (`127.0.0.1:2080`, SOCKS5 + HTTP on one port), `socks`, `http`, or `tun`
- **Wofi**: `sbctl wofi` / `sbctl-wofi` for fast node switching in Wayland/Hyprland

## Install

```bash
./install.sh
```

## Usage

```bash
# Subscriptions
sbctl sub add myvpn "https://example.com/sub"
sbctl sub update
sbctl sub list
sbctl sub rm myvpn

# Single URI
sbctl add "hy2://pass@host:443?sni=example.com#MyNode"

# Nodes & ping
sbctl list
sbctl ping
sbctl select 1

# Default inbound (default: mixed on 127.0.0.1:2080)
sbctl inbound
sbctl inbound mixed --port 2080
sbctl inbound socks --port 10808

# Service
sbctl start
sbctl status
sbctl restart
sbctl logs

# Wofi switcher (bind in hyprland.conf)
sbctl-wofi
```

## Hyprland tray applet

`sbctl-tray` displays a status icon in Waybar/SNI tray (left click opens `wofi` node switcher; right click opens start/stop/restart/update menu).

```ini
exec-once = ~/.local/bin/sbctl-tray
```
