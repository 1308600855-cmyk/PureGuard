import ipaddress
import json
import math
import os
import sys
from dataclasses import dataclass
from pathlib import Path


APP_DIR = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)
CONFIG_PATH = APP_DIR / "config.json"


@dataclass(frozen=True)
class Proxy:
    host: str
    port: int

    @property
    def url(self):
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"socks5h://{host}:{self.port}"


@dataclass(frozen=True)
class Settings:
    proxy: Proxy
    interval: float
    kill_switch: bool
    firefox_exe: Path
    profile_dir: Path
    target_exes: tuple[Path, ...]
    ipinfo_token: str | None = None
    auto_start_monitor: bool = True
    monitor_local_network: bool = True
    alert_popup_on_change: bool = True
    auto_close_on_change: bool = True
    auto_close_exes: tuple[Path, ...] = ()


def exe_path(value, label):
    if not isinstance(value, str):
        raise ValueError(f"{label} 必须是 .exe 的绝对路径。")
    path = Path(value)
    if not path.is_absolute() or path.suffix.lower() != ".exe" or str(path).startswith("\\\\"):
        raise ValueError(f"{label} 必须是本地 .exe 的绝对路径。")
    return path.resolve()


def load_settings(path=CONFIG_PATH):
    return parse_settings(json.loads(path.read_text(encoding="utf-8-sig")), path.parent)


def parse_proxy(proxy):
    if not isinstance(proxy, dict):
        raise ValueError("配置必须包含 proxy 对象。")
    if proxy.get("type") != "socks5h":
        raise ValueError("proxy.type 必须是 socks5h。")
    try:
        addr = ipaddress.ip_address(proxy.get("host"))
    except ValueError:
        raise ValueError("proxy.host 必须是回环 IP，例如 127.0.0.1 或 ::1。") from None
    if not isinstance(proxy.get("host"), str) or not addr.is_loopback or "%" in str(addr):
        raise ValueError("proxy.host 必须是不带作用域的回环 IP。")
    port = proxy.get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("proxy.port 必须是 1–65535 的整数。")
    return Proxy(str(addr), port)


def parse_token(token):
    if token is not None and (
        not isinstance(token, str) or not token.isascii() or not token.isalnum()
    ):
        raise ValueError("IPinfo 令牌必须是非空的 ASCII 字母数字字符串。")
    return token


def parse_settings(data, base_dir=APP_DIR):
    if not isinstance(data, dict):
        raise ValueError("配置必须是 JSON 对象。")
    proxy = parse_proxy(data.get("proxy"))
    interval = data.get("monitor_interval_sec", 10)
    if type(interval) not in (int, float) or not 1 <= interval <= 86400 or not math.isfinite(interval):
        raise ValueError("monitor_interval_sec 必须介于 1 和 86400 秒。")
    kill = data.get("kill_switch_on_drop", False)
    if type(kill) is not bool:
        raise ValueError("kill_switch_on_drop 必须是布尔值。")
    targets = data.get("target_exes")
    if not isinstance(targets, list):
        raise ValueError("target_exes 必须是数组。")
    exes = {}
    for value in targets:
        exe = exe_path(value, "target_exes")
        if exe.name.casefold() in {"chrome.exe", "msedge.exe"}:
            raise ValueError(f"隔离红线禁止将日常浏览器加入规则：{exe}")
        exes[os.path.normcase(str(exe))] = exe
    profile = data.get("firefox_profile_dir")
    if not isinstance(profile, str) or not profile.strip():
        raise ValueError("firefox_profile_dir 必须是独立目录。")
    firefox = exe_path(data.get("firefox_exe"), "firefox_exe")

    def parse_bool(key, default):
        value = data.get(key, default)
        if type(value) is not bool:
            raise ValueError(f"{key} 必须是布尔值。")
        return value

    auto_start_monitor = parse_bool("auto_start_monitor", True)
    monitor_local_network = parse_bool("monitor_local_network", True)
    alert_popup_on_change = parse_bool("alert_popup_on_change", True)
    auto_close_on_change = parse_bool("auto_close_on_change", True)

    auto_close_raw = data.get("auto_close_exes")
    auto_close_map = {}
    if auto_close_raw is None:
        for exe in exes.values():
            if exe.name.casefold() == "antigravity.exe":
                auto_close_map[os.path.normcase(str(exe))] = exe
        auto_close_map[os.path.normcase(str(firefox))] = firefox
    else:
        if not isinstance(auto_close_raw, list):
            raise ValueError("auto_close_exes 必须是数组。")
        for value in auto_close_raw:
            exe = exe_path(value, "auto_close_exes")
            auto_close_map[os.path.normcase(str(exe))] = exe

    return Settings(
        proxy,
        float(interval),
        kill,
        firefox,
        (base_dir / profile).resolve(),
        tuple(exes.values()),
        parse_token(data.get("ipinfo_token")),
        auto_start_monitor=auto_start_monitor,
        monitor_local_network=monitor_local_network,
        alert_popup_on_change=alert_popup_on_change,
        auto_close_on_change=auto_close_on_change,
        auto_close_exes=tuple(auto_close_map.values()),
    )


def atomic_write(path, content):
    import tempfile

    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
