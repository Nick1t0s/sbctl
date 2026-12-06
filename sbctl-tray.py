#!/usr/bin/env python3
"""sbctl-tray — System tray icon for sbctl / sing-box (Waybar / SNI via PyQt6)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from PyQt6.QtCore import QTimer, Qt
from PyQt6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PyQt6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

STATE_FILE = Path(os.environ.get("SBCTL_CONFIG_DIR", Path.home() / ".config" / "sbctl")) / "state.json"
SBCTL_BIN = shutil.which("sbctl") or str(Path.home() / ".local" / "bin" / "sbctl")


def make_icon(active: bool) -> QIcon:
    """Render a clean 64x64 shield/dot tray icon (green when active, gray when stopped)."""
    pix = QPixmap(64, 64)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    bg = QColor("#22c55e") if active else QColor("#6b7280")
    p.setBrush(bg)
    p.setPen(Qt.PenStyle.NoPen)
    p.drawEllipse(6, 6, 52, 52)

    p.setBrush(QColor("#ffffff"))
    p.drawEllipse(22, 22, 20, 20)
    p.end()
    return QIcon(pix)


def get_status() -> tuple[bool, str, str]:
    res = subprocess.run(
        ["systemctl", "--user", "is-active", "sing-box.service"],
        capture_output=True,
        text=True,
    )
    active = res.returncode == 0
    node = "none"
    inbound = "mixed:2080"
    if STATE_FILE.exists():
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            node = data.get("active_node") or "none"
            inbound = f"{data.get('inbound_mode', 'mixed')}:{data.get('inbound_port', 2080)}"
        except Exception:
            pass
    return active, node, inbound


def run_bg(*args: str) -> None:
    subprocess.Popen([SBCTL_BIN, *args], start_new_session=True)


class TrayApp:
    def __init__(self) -> None:
        self.app = QApplication(sys.argv)
        self.app.setQuitOnLastWindowClosed(False)

        self.icon_active = make_icon(True)
        self.icon_inactive = make_icon(False)

        self.tray = QSystemTrayIcon()
        self.menu = QMenu()

        self.info_action = QAction("Status: ...")
        self.info_action.setEnabled(False)
        self.menu.addAction(self.info_action)
        self.menu.addSeparator()

        act_wofi = QAction("Switch node (wofi)")
        act_wofi.triggered.connect(lambda: run_bg("wofi"))
        self.menu.addAction(act_wofi)

        act_sub = QAction("Update subscriptions")
        act_sub.triggered.connect(lambda: run_bg("sub", "update"))
        self.menu.addAction(act_sub)

        self.menu.addSeparator()

        self.act_start = QAction("Start")
        self.act_start.triggered.connect(lambda: self._svc("start"))
        self.menu.addAction(self.act_start)

        self.act_restart = QAction("Restart")
        self.act_restart.triggered.connect(lambda: self._svc("restart"))
        self.menu.addAction(self.act_restart)

        self.act_stop = QAction("Stop")
        self.act_stop.triggered.connect(lambda: self._svc("stop"))
        self.menu.addAction(self.act_stop)

        self.menu.addSeparator()

        act_quit = QAction("Quit tray")
        act_quit.triggered.connect(self.app.quit)
        self.menu.addAction(act_quit)

        self.tray.setContextMenu(self.menu)
        self.tray.activated.connect(self._on_activated)

        self.timer = QTimer()
        self.timer.timeout.connect(self.refresh)
        self.timer.start(5000)

        self.refresh()
        self.tray.show()

    def _svc(self, action: str) -> None:
        subprocess.run([SBCTL_BIN, action], check=False)
        self.refresh()

    def _on_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            run_bg("wofi")

    def refresh(self) -> None:
        active, node, inbound = get_status()
        self.tray.setIcon(self.icon_active if active else self.icon_inactive)
        state_str = "ON" if active else "OFF"
        self.info_action.setText(f"[{state_str}] {node} ({inbound})")
        self.tray.setToolTip(f"sing-box: {state_str}\nNode: {node}\nInbound: {inbound}")
        self.act_start.setEnabled(not active)
        self.act_stop.setEnabled(active)

    def run(self) -> int:
        return self.app.exec()


def main() -> None:
    sys.exit(TrayApp().run())


if __name__ == "__main__":
    main()
