#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user" "$HOME/.config/sbctl"

chmod +x "$REPO_DIR/sbctl.py" "$REPO_DIR/sbctl-wofi" "$REPO_DIR/sbctl-tray.py"
ln -sf "$REPO_DIR/sbctl.py" "$HOME/.local/bin/sbctl"
ln -sf "$REPO_DIR/sbctl-wofi" "$HOME/.local/bin/sbctl-wofi"
ln -sf "$REPO_DIR/sbctl-tray.py" "$HOME/.local/bin/sbctl-tray"
ln -sf "$REPO_DIR/systemd/sing-box.service" "$HOME/.config/systemd/user/sing-box.service"
ln -sf "$REPO_DIR/systemd/sbctl-tray.service" "$HOME/.config/systemd/user/sbctl-tray.service"

if ! command -v sing-box >/dev/null 2>&1 && [[ ! -x "$HOME/.local/bin/sing-box" ]]; then
    echo "Installing latest sing-box to $HOME/.local/bin/sing-box..."
    TAG=$(curl -fsSL https://api.github.com/repos/SagerNet/sing-box/releases/latest | python3 -c "import sys,json; print(json.load(sys.stdin)['tag_name'])")
    VER="${TAG#v}"
    ARCH=$(uname -m)
    case "$ARCH" in
        x86_64) SB_ARCH="amd64" ;;
        aarch64|arm64) SB_ARCH="arm64" ;;
        *) echo "Unsupported arch: $ARCH"; exit 1 ;;
    esac
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/${TAG}/sing-box-${VER}-linux-${SB_ARCH}.tar.gz" -o /tmp/sing-box.tar.gz
    tar -xzf /tmp/sing-box.tar.gz -C /tmp
    cp "/tmp/sing-box-${VER}-linux-${SB_ARCH}/sing-box" "$HOME/.local/bin/sing-box"
    chmod +x "$HOME/.local/bin/sing-box"
    rm -rf /tmp/sing-box.tar.gz "/tmp/sing-box-${VER}-linux-${SB_ARCH}"
fi

loginctl enable-linger "$USER" || true
systemctl --user daemon-reload
systemctl --user enable sing-box.service

echo "Installed sbctl, sbctl-wofi, and sing-box.service."
echo "Next: sbctl sub add <name> <url> && sbctl start"
