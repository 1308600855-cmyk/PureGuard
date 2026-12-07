import json
import logging
import os
import subprocess
import sys
import uuid

from firewall_manager import OWNED_NAME, clear_all_rules
from settings import APP_DIR, atomic_write
from timezone_manager import WINDOWS_ID, restore
from windows_runtime import entry_command, instance_lock


STATE_PATH = APP_DIR / ".pureguard-state.json"
LOG = logging.getLogger(__name__)


class Journal:
    def __init__(self, path=STATE_PATH):
        self.path = path
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            data = {"rule_names": [], "original_zone": None}
        if not isinstance(data, dict):
            raise ValueError("PureGuard 恢复记录无效。")
        names = data.get("rule_names")
        zone = data.get("original_zone")
        if not isinstance(names, list) or not all(
            isinstance(name, str) and OWNED_NAME.fullmatch(name) for name in names
        ) or (zone is not None and (not isinstance(zone, str) or not WINDOWS_ID.fullmatch(zone))):
            raise ValueError("PureGuard 恢复记录无效。")
        self.rule_names = names
        self.original_zone = zone

    def update(self, **changes):
        data = {"rule_names": self.rule_names, "original_zone": self.original_zone}
        data.update(changes)
        if data["rule_names"] or data["original_zone"] is not None:
            atomic_write(self.path, json.dumps(data) + "\n")
        else:
            self.path.unlink(missing_ok=True)
        self.rule_names = data["rule_names"]
        self.original_zone = data["original_zone"]

    def cleanup(self):
        errors = []
        for action in (clear_all_rules, restore):
            try:
                action(self)
            except Exception as exc:
                LOG.exception("恢复失败")
                errors.append(str(exc))
        if errors:
            raise RuntimeError("\n".join(errors))


def start_watchdog():
    import win32event

    event_name = "Local\\PureGuard.Watchdog." + uuid.uuid4().hex
    ready = win32event.CreateEvent(None, True, False, event_name)
    env = os.environ.copy()
    if getattr(sys, "frozen", False):
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    try:
        child = subprocess.Popen(
            entry_command("--watchdog", str(os.getpid()), event_name),
            creationflags=subprocess.CREATE_NO_WINDOW, env=env,
        )
        if win32event.WaitForSingleObject(ready, 20000) != 0:
            child.terminate()
            child.wait(timeout=5)
            raise RuntimeError("无法启动独立清理进程。")
        return child
    finally:
        ready.Close()


def watchdog(pid, event_name):
    import psutil
    import win32api
    import win32event

    parent = win32api.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    try:
        event = win32event.OpenEvent(0x0002, False, event_name)  # EVENT_MODIFY_STATE
        try:
            win32event.SetEvent(event)
        finally:
            event.Close()
        if win32event.WaitForSingleObject(parent, win32event.INFINITE) != 0:
            raise RuntimeError("无法监控 PureGuard 主进程。")
        with instance_lock(120000):
            # An interrupted netsh/tzutil child may still be committing its command.
            if STATE_PATH.exists():
                for child in psutil.process_iter(["name", "ppid"]):
                    name = (child.info["name"] or "").casefold()
                    if child.info["ppid"] == pid and name in {"netsh.exe", "tzutil.exe"}:
                        try:
                            child.wait(timeout=45)
                        except psutil.TimeoutExpired:
                            raise RuntimeError("Windows 命令仍在运行，已保留恢复记录。") from None
            Journal().cleanup()
    finally:
        parent.Close()
