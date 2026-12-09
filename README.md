# sbctl

Minimalist CLI and `wofi` manager for `sing-box` with subscription support, latency testing, configurable default inbound (`mixed` SOCKS5+HTTP, `socks`, `http`, `tun`), and `systemd --user` autostart (works over SSH without a graphical session via `loginctl enable-linger`).

## Features

- **Protocols**: `vless`, `hysteria2` (`hy2`), `hysteria`, `trojan`, `shadowsocks` (`ss`), `vmess`
- **Subscriptions**: add, update (single or all), list, remove (Base64 URI lists, plain URI lists, sing-box JSON)
- **Instant switching**: switches active node via `sing-box` Clash API (`127.0.0.1:9090`) without dropping active connections
- **Ping**: tests real proxy latency via Clash API (or TCP connect fallback if service is stopped)
- **Split tunneling (`routes.json`)**: routing rules and log settings live in `~/.config/sbctl/routes.json` (compiled into `~/.config/sbctl/config.json`); switching nodes (`select`/`wofi`) only updates the active selector without overwriting custom `config.json` edits
- **Connection inspection & logs**: live connection table via Clash API (`sbctl connections`) and filtered/streaming service logs (`sbctl logs`, `sbctl loglevel`)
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

# Service & logs
sbctl start
sbctl status
sbctl restart
sbctl logs
sbctl logs -f --direct
sbctl logs -n 200 --proxy -g youtube
sbctl loglevel debug
sbctl connections -w

# Split tunneling (stored in ~/.config/sbctl/routes.json; default: all through proxy except direct list)
sbctl route
sbctl route bypass .ru yandex.ru gosuslugi.ru 192.168.0.0/16
sbctl route preset ru
sbctl route preset vk
sbctl route proxy special.ru
sbctl route direct --type process steam
sbctl route rm yandex.ru
sbctl route default proxy
sbctl route edit   # edit ~/.config/sbctl/routes.json in $EDITOR and apply
sbctl route sync   # regenerate config.json from routes.json

# Wofi switcher (bind in hyprland.conf)
sbctl-wofi
```

## Hyprland tray applet

`sbctl-tray` displays a status icon in Waybar/SNI tray (left click opens `wofi` node switcher; right click opens start/stop/restart/update menu).

```ini
exec-once = ~/.local/bin/sbctl-tray
```
