import argparse
import ipaddress
import json
import re
import shutil
import sys
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import firewall_manager as fw
import ip_monitor
import timezone_manager as tz
from firefox_launcher import launch, write_user_js
from recovery import Journal, start_watchdog
from settings import CONFIG_PATH, Proxy, load_settings
from windows_runtime import instance_lock, is_admin, system_exe


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify_profile(temp):
    profile = temp / "Firefox profile"
    write_user_js(profile, Proxy("127.0.0.1", 7897))
    user_js = write_user_js(profile, Proxy("::1", 7899))
    prefs = {
        json.loads(key): json.loads(value)
        for key, value in re.findall(r'^user_pref\((".*?"), (.*)\);$', user_js.read_text(), re.M)
    }
    expected = {
        "network.proxy.type": 1,
        "network.proxy.socks": "::1",
        "network.proxy.socks_port": 7899,
        "network.proxy.socks_version": 5,
        "network.proxy.no_proxies_on": "localhost, 127.0.0.1",
        "network.proxy.socks_remote_dns": True,
        "network.proxy.socks5_remote_dns": True,
        "network.proxy.failover_direct": False,
        "network.trr.mode": 5,
        "media.peerconnection.enabled": False,
        "network.http.http3.enabled": False,
        "intl.accept_languages": "en-US, en",
    }
    require(all(prefs.get(key) == value for key, value in expected.items()), "user.js 首选项不符。")
    original = temp / "existing"
    original.mkdir()
    (original / "user.js").write_text("keep")
    try:
        write_user_js(original, Proxy("127.0.0.1", 7897))
    except ValueError:
        pass
    else:
        raise RuntimeError("接受了未标记的非空 Firefox 目录。")
    require((original / "user.js").read_text() == "keep", "覆盖了已有 Firefox 配置文件。")
    exe = temp / "test-firefox.exe"
    exe.touch()
    settings = SimpleNamespace(firefox_exe=exe, profile_dir=profile, proxy=Proxy("::1", 7899))
    with patch("firefox_launcher.start_desktop_app") as start:
        launch(settings)
        start.assert_called_once_with(exe, "-profile", str(profile), "-no-remote", cwd=exe.parent)


def verify_firewall_plan(temp):
    exe = temp / "PureGuard-test.exe"
    exe.touch()
    rules = fw.build_rules([exe])
    require(len(rules) == 4 and len({rule.name for rule in rules}) == 4, "规则数量或命名不符。")
    addresses = ("0.0.0.0", "126.255.255.255", "127.0.0.0", "127.255.255.255",
                 "128.0.0.0", "255.255.255.255", "::1", "::2", "2001:db8::1")
    for protocol in ("TCP", "UDP"):
        chosen = [rule for rule in rules if rule.protocol == protocol]
        require(len(chosen) == 2 and all(rule.program == str(exe) for rule in chosen), "路径或协议不符。")
        intervals = fw._address_intervals([item for rule in chosen for item in rule.remote.split(",")])
        for text in addresses:
            addr = ipaddress.ip_address(text)
            blocked = any(version == addr.version and lo <= int(addr) <= hi for version, lo, hi in intervals)
            require(blocked == (not addr.is_loopback), f"远端地址范围有误：{protocol} / {text}")

    journal = Journal(temp / "state.json")
    existing = set()
    unrelated = "Unrelated outbound rule"
    existing.add(unrelated)

    def netsh(_exe, *_args, **_kwargs):
        args = list(_args)
        name = next(arg.removeprefix("name=") for arg in args if arg.startswith("name="))
        if args[2] == "add":
            require(name in Journal(journal.path).rule_names, "添加规则前未持久化恢复信息。")
            if name == rules[2].name:
                return SimpleNamespace(returncode=1, stdout=b"", stderr=b"simulated netsh error")
            existing.add(name)
        else:
            existing.discard(name)
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    with (
        patch.object(fw, "_check_profiles"),
        patch.object(fw, "run_windows", side_effect=netsh),
        patch.object(fw, "_query", side_effect=lambda names, _: sorted(existing.intersection(names))),
    ):
        try:
            fw.apply_rules(rules, journal)
        except RuntimeError as exc:
            require("simulated netsh error" in str(exc), "未到达模拟的规则添加故障。")
        else:
            raise RuntimeError("没有报告部分添加失败。")
        Journal(journal.path).cleanup()
    require(existing == {unrelated} and not journal.path.exists(), "规则恢复不完整或触及其他规则。")


def verify_timezone_recovery(temp):
    journal = Journal(temp / "zone.json")
    changed = []

    def set_zone(zone):
        require(Journal(journal.path).original_zone == "Eastern Standard Time_dstoff", "原时区未持久化。")
        changed.append(zone)

    with (
        patch.object(tz, "current_zone", side_effect=(
            "Eastern Standard Time_dstoff", "Pacific Standard Time", "Eastern Standard Time_dstoff",
        )),
        patch.object(tz, "set_zone", side_effect=set_zone),
    ):
        require(tz.align("America/Los_Angeles", journal), "IANA 时区映射失败。")
        require(not tz.align("Unmapped/Test", journal), "未知时区应保留当前值。")
        tz.restore(Journal(journal.path))
    require(changed == ["Pacific Standard Time", "Eastern Standard Time_dstoff"], "时区切换/恢复不符。")
    require(not journal.path.exists(), "恢复成功后应移除状态文件。")


def verify_probe_offline():
    session = MagicMock()
    session.__enter__.return_value = session
    session.proxies = {}
    primary = MagicMock()
    primary.__enter__.return_value = primary
    primary.status_code = 429
    fallback = MagicMock()
    fallback.__enter__.return_value = fallback
    fallback.status_code = 200
    fallback.text = "ip=1.1.1.1\nloc=AU\ncolo=SYD\n"
    session.get.side_effect = [primary, fallback]

    class FakeRequestException(Exception):
        pass

    errors = SimpleNamespace(SSLError=FakeRequestException, InvalidSchema=FakeRequestException)
    requests = SimpleNamespace(Session=lambda: session, exceptions=errors)
    proxy = Proxy("::1", 7899)
    with patch.dict(sys.modules, requests=requests), patch.object(ip_monitor, "_check_local_socks"):
        sample = ip_monitor.probe(proxy, "fixedToken")
    require(sample == ip_monitor.Exit("1.1.1.1", "AU", None, "Cloudflare"), "备用服务结果处理有误。")
    require(session.trust_env is False, "HTTP 会话继承了系统环境。")
    require(session.proxies == {"http": "socks5h://[::1]:7899", "https": "socks5h://[::1]:7899"},
            "HTTP 会话没有强制通过 SOCKS5h。")
    first, second = session.get.call_args_list
    require(first.args == (ip_monitor.IPINFO,) and second.args == (ip_monitor.CLOUDFLARE,),
            "检测服务顺序不符。")
    require(first.kwargs["headers"] == {"Authorization": "Bearer fixedToken"}
            and second.kwargs["headers"] == {}, "备用服务收到了 IPinfo 凭据。")
    require(all(call.kwargs["allow_redirects"] is False for call in (first, second)), "跟随了检测服务跳转。")


def verify_network_change_guard(temp):
    import threading
    import main as pg_main
    from settings import parse_settings

    antigravity = temp / "Antigravity.exe"
    firefox = temp / "firefox.exe"
    codex = temp / "codex.exe"
    for exe in (antigravity, firefox, codex):
        exe.touch()

    # 1. Backward-compatible defaults in parse_settings
    legacy = parse_settings({
        "proxy": {"type": "socks5h", "host": "127.0.0.1", "port": 7890},
        "firefox_exe": str(firefox),
        "firefox_profile_dir": "./profile",
        "target_exes": [str(antigravity), str(codex)],
    }, temp)
    require(legacy.auto_start_monitor is True, "默认应开启启动自动监控。")
    require(legacy.alert_popup_on_change is True, "默认应开启变动弹窗预警。")
    require(legacy.auto_close_on_change is True, "默认应开启变动自动关闭。")
    require(set(legacy.auto_close_exes) == {antigravity.resolve(), firefox.resolve()},
            "默认自动关闭列表应包含 Antigravity 和 Firefox。")

    # 2. Local network diff description
    snap1 = ip_monitor.NetworkSnapshot(frozenset({("WLAN", "192.168.1.10")}), (True, "127.0.0.1:7890", ""))
    snap2 = ip_monitor.NetworkSnapshot(frozenset({("WLAN", "10.0.0.5")}), (False, "", ""))
    diff = ip_monitor.describe_network_diff(snap1, snap2)
    require("192.168.1.10" in diff and "10.0.0.5" in diff and "系统代理" in diff,
            f"本地网络差异描述不完整：{diff}")

    # 3. terminate_targets + format_terminated
    proc_ag = MagicMock(pid=1001)
    proc_ag.exe.return_value = str(antigravity)
    proc_ff = MagicMock(pid=1002)
    proc_ff.exe.return_value = str(firefox)
    proc_other = MagicMock(pid=1003)
    proc_other.exe.return_value = str(codex)
    fake_psutil = SimpleNamespace(
        process_iter=lambda: [proc_ag, proc_ff, proc_other],
        wait_procs=lambda procs, timeout=1.5: ([proc_ag], [proc_ff]),
        NoSuchProcess=OSError,
        AccessDenied=PermissionError,
    )
    with patch.dict(sys.modules, psutil=fake_psutil):
        ended = ip_monitor.terminate_targets([antigravity, firefox])
    require(ended == [("Antigravity.exe", 1001), ("firefox.exe", 1002)], f"结束进程结果不符：{ended}")
    proc_ag.terminate.assert_called_once()
    proc_ff.terminate.assert_called_once()
    proc_ff.kill.assert_called_once()
    proc_other.terminate.assert_not_called()
    require("Antigravity.exe" in ip_monitor.format_terminated(ended)
            and "firefox.exe" in ip_monitor.format_terminated(ended), "进程汇总文本不符。")

    # 4. Tray.on_sample closes Antigravity + Firefox and triggers popup on change / drop
    tray = object.__new__(pg_main.Tray)
    tray.settings = legacy
    tray.lock = threading.RLock()
    tray.shutting_down = False
    stop = threading.Event()
    tray.monitor = stop
    tray.auto_zone = False
    tray.zone_processed = None
    tray.baselines = {}
    tray.latest = None
    tray.consecutive_transport_failures = 0
    tray.drop_notified = False
    tray.termination_sent = False
    tray.show = MagicMock()
    tray.notify = MagicMock()
    tray.popup_warning = MagicMock()
    tray._sync_zone = MagicMock()

    with patch.object(pg_main, "terminate_targets", return_value=[("Antigravity.exe", 1001), ("firefox.exe", 1002)]) as killer:
        # Initial probe failure before baseline should NOT auto-close
        tray.on_sample(stop, ip_monitor.ProbeError("proxy down", can_terminate=True))
        killer.assert_not_called()
        tray.popup_warning.assert_not_called()

        # First valid exit establishes baseline
        tray.on_sample(stop, ip_monitor.Exit("1.1.1.1", "US", "America/Los_Angeles", "IPinfo"))
        tray.on_sample(stop, ip_monitor.Exit("2606:4700:4700::1111", "US", None, "IPinfo"))
        tray.on_sample(stop, ip_monitor.Exit("9.9.9.9", "US", None, "Cloudflare"))
        tray.on_sample(stop, ip_monitor.Exit("1.1.1.1", "US", "America/Los_Angeles", "IPinfo"))
        tray.on_sample(stop, ip_monitor.Exit("2606:4700:4700::1111", "US", None, "IPinfo"))
        killer.assert_not_called()
        tray.popup_warning.assert_not_called()

        # Exit IP jump -> auto-close + popup
        tray.on_sample(stop, ip_monitor.Exit("8.8.8.8", "JP", "Asia/Tokyo", "IPinfo"))
        require(killer.call_count == 1 and tray.popup_warning.call_count == 1, "出口跳转未触发关闭与弹窗。")

        # Local network change -> auto-close + popup
        tray.on_sample(stop, ip_monitor.LocalNetworkChange(diff, snap1, snap2))
        require(killer.call_count == 2 and tray.popup_warning.call_count == 2, "本地网络变动未触发关闭与弹窗。")

        # TLS/HTTP probe errors and a single transport failure must not close applications.
        transport = ip_monitor.ProbeError("proxy dropped", can_terminate=True)
        uncertain = ip_monitor.ProbeError("exit endpoint TLS error")
        for sample in (uncertain, uncertain, transport, uncertain, transport):
            tray.on_sample(stop, sample)
        require(killer.call_count == 2 and tray.popup_warning.call_count == 2, "单次或不明确的探测异常触发了关闭。")
        tray.on_sample(stop, transport)
        require(killer.call_count == 3 and tray.popup_warning.call_count == 3, "代理断连未触发关闭与弹窗。")
        tray.on_sample(stop, transport)
        require(killer.call_count == 3 and tray.popup_warning.call_count == 3, "同一轮断连重复触发了动作。")


def verify_timed_close(temp):
    import main as pg_main

    firefox = temp / "firefox.exe"
    antigravity = temp / "Antigravity.exe"
    unrelated = temp / "firewall-only.exe"
    tray = object.__new__(pg_main.Tray)
    tray.lock = threading.RLock()
    tray.shutting_down = False
    tray.settings = SimpleNamespace(auto_close_exes=(firefox, antigravity), target_exes=(unrelated,))
    tray.pending_settings = None
    tray.timed_close = None
    tray.timed_close_result = ""
    tray._disable = MagicMock()

    with patch.object(pg_main.threading, "Timer", side_effect=lambda *args: MagicMock()) as timer, \
         patch.object(pg_main, "terminate_targets", return_value=[]) as terminate:
        tray.start_timed_close(3 * 3600)
        require(timer.call_args.args[0] == 10800, "三小时没有正确传给定时器。")
        action = timer.call_args.args[1]
        terminate.assert_not_called()
        tray.pending_settings = SimpleNamespace(auto_close_exes=(firefox, unrelated))
        action()
        terminate.assert_called_once_with((firefox,))
        action()
        terminate.assert_called_once()
        require(tray.timed_close is None, "定时触发后没有清除状态。")

        tray.start_timed_close(60)
        scheduled = tray.timed_close[0]
        action = timer.call_args.args[1]
        tray.cancel_timed_close()
        scheduled.cancel.assert_called_once()
        action()
        terminate.assert_called_once()

        tray.start_timed_close(60)
        scheduled = tray.timed_close[0]
        action = timer.call_args.args[1]
        tray.cleanup()
        scheduled.cancel.assert_called_once()
        action()
        terminate.assert_called_once()


def verify_live_firewall():
    if not is_admin():
        raise RuntimeError("实时防火墙检查需要管理员 PowerShell。")
    with instance_lock(), tempfile.TemporaryDirectory(prefix="PureGuard-firewall-") as folder:
        journal = Journal()
        require(not journal.rule_names and journal.original_zone is None, "存在待恢复状态，请先运行 main.py --recover。")
        exe = Path(folder).resolve() / "PureGuard-verification-only.exe"
        shutil.copyfile(system_exe("whoami.exe"), exe)
        rules = fw.build_rules([exe])
        start_watchdog()
        try:
            fw.apply_rules(rules, journal)
            print("通过 · 临时程序规则已写入 Windows 有效策略且字段匹配")
        finally:
            journal.cleanup()
        require(not journal.path.exists(), "防火墙验收后的恢复记录仍然存在。")
        print("通过 · 测试规则已清理")


def main():
    parser = argparse.ArgumentParser(description="检查 PureGuard 配置和 Windows 集成。")
    parser.add_argument("--firewall", action="store_true", help="管理员权限下写入、检查并清理临时测试规则")
    parser.add_argument("--proxy", action="store_true", help="通过配置中的本地代理请求真实出口")
    parser.add_argument("--config", type=Path, default=CONFIG_PATH, help="仅用于 --proxy 的配置文件")
    args = parser.parse_args()
    checks = []
    with tempfile.TemporaryDirectory(prefix="PureGuard-check-") as folder:
        temp = Path(folder)
        checks.extend((
            ("Firefox user.js 与独立配置", lambda: verify_profile(temp)),
            ("规则地址边界与部分失败恢复", lambda: verify_firewall_plan(temp)),
            ("原时区与夏令时设置恢复", lambda: verify_timezone_recovery(temp)),
            ("代理强制路由与备用服务", verify_probe_offline),
            ("网络变动预警与自动关闭", lambda: verify_network_change_guard(temp)),
            ("定时仅关闭检测名单内的应用", lambda: verify_timed_close(temp)),
        ))
        if args.firewall:
            checks.append(("Windows 防火墙实时验收", verify_live_firewall))
        if args.proxy:
            def live_proxy():
                settings = load_settings(args.config.resolve())
                sample = ip_monitor.probe(settings.proxy, settings.ipinfo_token)
                print(f"实际出口 · {sample.display()}（{sample.source}）")

            checks.append(("本地 SOCKS5h 实时验收", live_proxy))
        passed = True
        for name, check in checks:
            try:
                check()
                print(f"通过 · {name}")
            except Exception as exc:
                passed = False
                print(f"失败 · {name} · {exc}", file=sys.stderr)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
