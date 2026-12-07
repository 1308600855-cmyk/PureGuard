import ipaddress
import logging
import os
import re
import socket
import time
from collections import Counter
from dataclasses import dataclass


IPINFO = "https://ipinfo.io/json"
CLOUDFLARE = "https://www.cloudflare.com/cdn-cgi/trace"
LOCAL_POLL_SEC = 1.0
LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class Exit:
    ip: str
    country: str | None
    timezone: str | None
    source: str

    @property
    def ip_version(self):
        return ipaddress.ip_address(self.ip).version

    def display(self):
        return f"{self.country or '未知地区'} | {self.ip} | {self.timezone or '时区未知'}"


@dataclass(frozen=True)
class NetworkSnapshot:
    interfaces: frozenset[tuple[str, str]]
    system_proxy: tuple[bool, str, str]


@dataclass(frozen=True)
class LocalNetworkChange:
    summary: str
    previous: NetworkSnapshot
    current: NetworkSnapshot


class ProbeError(RuntimeError):
    def __init__(self, message, *, can_terminate=False):
        super().__init__(message)
        self.can_terminate = can_terminate


def _read_exit(fields, source):
    address = ipaddress.ip_address(fields.get("ip"))
    if not address.is_global or address.is_multicast:
        raise ValueError("检测服务返回了无效的公网 IP。")
    country = fields.get("country") if source == "IPinfo" else fields.get("loc")
    if not isinstance(country, str) or not re.fullmatch("[A-Z]{2}", country) or country == "XX":
        country = None
    timezone = fields.get("timezone") if source == "IPinfo" else None
    if not isinstance(timezone, str) or not re.fullmatch(r"[A-Za-z0-9_+/-]{1,80}", timezone):
        timezone = None
    return Exit(str(address), country, timezone, source)


def _check_local_socks(proxy):
    # An unauthenticated SOCKS5 greeting can validate the local listener without DNS.
    family = socket.AF_INET6 if ":" in proxy.host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as connection:
        connection.settimeout(2)
        connection.connect((proxy.host, proxy.port))
        connection.sendall(b"\x05\x01\x00")
        with connection.makefile("rb") as reply:
            if reply.read(2) != b"\x05\x00":
                raise OSError("本机服务未接受 SOCKS5 无认证连接。")


def probe(proxy, token=None, stop=None):
    try:
        _check_local_socks(proxy)
    except OSError as exc:
        raise ProbeError(f"本地 SOCKS5 代理握手失败（{proxy.host}:{proxy.port}）",
                         can_terminate=True) from exc
    import requests

    failures = []
    transport_failures = 0
    with requests.Session() as session:
        session.trust_env = False
        session.proxies.update({"https": proxy.url, "http": proxy.url})
        for url, source in ((IPINFO, "IPinfo"), (CLOUDFLARE, "Cloudflare")):
            if stop is not None and stop.is_set():
                raise ProbeError("检测已停止。")
            headers = {"Authorization": f"Bearer {token}"} if token and source == "IPinfo" else {}
            try:
                with session.get(url, headers=headers, timeout=(3, 4), allow_redirects=False) as res:
                    if res.status_code != 200:
                        failures.append(f"{source} HTTP {res.status_code}")
                        continue
                    if source == "IPinfo":
                        fields = res.json()
                        if not isinstance(fields, dict):
                            raise ValueError("预期 JSON 对象。")
                    else:
                        fields = dict(
                            line.split("=", 1) for line in res.text.splitlines() if "=" in line
                        )
                    return _read_exit(fields, source)
            except (requests.exceptions.SSLError, requests.exceptions.InvalidSchema) as exc:
                failures.append(f"{source} {type(exc).__name__}")
            except (requests.ConnectionError, requests.Timeout) as exc:
                transport_failures += 1
                failures.append(f"{source} {type(exc).__name__}")
            except (requests.RequestException, ValueError) as exc:
                failures.append(f"{source} {type(exc).__name__}")
    raise ProbeError("无法经代理确认出口（" + "、".join(failures) + "）",
                     can_terminate=transport_failures == 2)


def _read_windows_system_proxy():
    if os.name != "nt":
        return (False, "", "")
    import winreg

    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            try:
                enabled = bool(winreg.QueryValueEx(key, "ProxyEnable")[0])
            except OSError:
                enabled = False
            try:
                server = str(winreg.QueryValueEx(key, "ProxyServer")[0] or "").strip()
            except OSError:
                server = ""
            try:
                pac = str(winreg.QueryValueEx(key, "AutoConfigURL")[0] or "").strip()
            except OSError:
                pac = ""
            return (enabled, server if enabled else "", pac)
    except OSError:
        return (False, "", "")


def snapshot_local_network():
    import psutil

    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    entries = set()
    for name, nic_addrs in addrs.items():
        nic_stat = stats.get(name)
        if nic_stat is not None and not nic_stat.isup:
            continue
        ipv4_addrs = set()
        ipv6_prefixes = set()
        for item in nic_addrs:
            if item.family not in (socket.AF_INET, socket.AF_INET6):
                continue
            raw = (item.address or "").split("%", 1)[0].strip()
            if not raw:
                continue
            try:
                addr = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
                continue
            if addr.version == 4:
                ipv4_addrs.add(str(addr))
            else:
                prefix = ipaddress.IPv6Network(f"{addr}/64", strict=False)
                ipv6_prefixes.add(str(prefix))
        # Prefer IPv4 addresses when present to avoid noisy IPv6 privacy address churn.
        for ip_text in ipv4_addrs:
            entries.add((name, ip_text))
        if not ipv4_addrs:
            for prefix_text in ipv6_prefixes:
                entries.add((name, prefix_text))
    return NetworkSnapshot(frozenset(entries), _read_windows_system_proxy())


def describe_network_diff(previous, current):
    parts = []
    removed = sorted(previous.interfaces - current.interfaces)
    added = sorted(current.interfaces - previous.interfaces)
    if removed:
        parts.append("断开/消失：" + "、".join(f"{name}({ip})" for name, ip in removed[:4]))
    if added:
        parts.append("新增/切换：" + "、".join(f"{name}({ip})" for name, ip in added[:4]))
    if previous.system_proxy != current.system_proxy:
        prev_on, prev_srv, prev_pac = previous.system_proxy
        curr_on, curr_srv, curr_pac = current.system_proxy
        old_desc = f"{'开启' if prev_on else '关闭'}" + (f"({prev_srv})" if prev_srv else "") + (f" PAC:{prev_pac}" if prev_pac else "")
        new_desc = f"{'开启' if curr_on else '关闭'}" + (f"({curr_srv})" if curr_srv else "") + (f" PAC:{curr_pac}" if curr_pac else "")
        parts.append(f"系统代理：{old_desc} → {new_desc}")
    return "；".join(parts) or "本地网络接口状态发生变化"


def format_terminated(ended):
    if not ended:
        return ""
    counts = Counter(name for name, _pid in ended)
    return "、".join(f"{name}（{count} 个进程）" for name, count in sorted(counts.items()))


def same_place(first, second):
    """判断两个出口是否指向同一地点，忽略 IPv4/IPv6 协议差异。

    只比较已知的地区信息；任一字段缺失时不参与比较，避免信息不足造成误报。
    """
    countries = {item for item in (first.country, second.country) if item}
    zones = {item for item in (first.timezone, second.timezone) if item}
    return len(countries) <= 1 and len(zones) <= 1


def exit_changed(previous, current):
    """出口是否发生了需要告警的跳转。

    同一个出口节点在 IPv4 与 IPv6 之间切换属于正常抖动，只要地点一致就不算跳转；
    相同协议栈内 IP 真的变了，或者跨协议栈但地点也对不上，才算真正的跳转。
    """
    if previous.ip == current.ip:
        return False
    if previous.ip_version != current.ip_version and same_place(previous, current):
        return False
    return True


def terminate_targets(paths, *, force_timeout=1.5):
    import psutil

    targets = set()
    for path in paths:
        text = str(path)
        targets.add(os.path.normcase(os.path.abspath(text)))
        targets.add(os.path.normcase(os.path.realpath(text)))
    if not targets:
        return []

    matched = []
    ended = []
    self_pid = os.getpid()
    for process in psutil.process_iter():
        try:
            if process.pid == self_pid:
                continue
            path = process.exe()
            if not path:
                continue
            norm_abs = os.path.normcase(os.path.abspath(path))
            norm_real = os.path.normcase(os.path.realpath(path))
            if norm_abs in targets or norm_real in targets:
                exe_name = os.path.basename(path)
                process.terminate()
                matched.append(process)
                ended.append((exe_name, process.pid))
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            LOG.debug("无法查询或结束进程 %s", process.pid, exc_info=True)

    if matched and force_timeout > 0:
        try:
            _gone, alive = psutil.wait_procs(matched, timeout=force_timeout)
            for process in alive:
                try:
                    process.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    LOG.debug("强制结束进程 %s 失败", process.pid, exc_info=True)
        except Exception:
            LOG.debug("等待目标进程退出失败", exc_info=True)
    return ended


def watch(settings, stop, on_result):
    local_baseline = None
    if getattr(settings, "monitor_local_network", True):
        try:
            local_baseline = snapshot_local_network()
        except Exception:
            LOG.exception("初始化本地网络快照失败")

    while not stop.is_set():
        try:
            sample = probe(settings.proxy, settings.ipinfo_token, stop)
        except ProbeError as exc:
            sample = exc
        except Exception:
            LOG.exception("出口监控失败")
            sample = ProbeError("出口监控遇到错误，请查看 pureguard.log。")
        if not stop.is_set():
            try:
                on_result(stop, sample)
            except Exception:
                LOG.exception("处理出口状态失败")

        deadline = time.monotonic() + settings.interval
        while not stop.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            wait_step = min(remaining, LOCAL_POLL_SEC) if getattr(settings, "monitor_local_network", True) else remaining
            if stop.wait(wait_step):
                break
            if getattr(settings, "monitor_local_network", True):
                try:
                    current_local = snapshot_local_network()
                except Exception:
                    LOG.exception("轮询本地网络快照失败")
                    continue
                if local_baseline is None:
                    local_baseline = current_local
                elif current_local != local_baseline:
                    previous_local = local_baseline
                    local_baseline = current_local
                    summary = describe_network_diff(previous_local, current_local)
                    try:
                        on_result(stop, LocalNetworkChange(summary, previous_local, current_local))
                    except Exception:
                        LOG.exception("处理本地网络变动失败")
                    # Re-probe proxy exit immediately after local network changes.
                    break
