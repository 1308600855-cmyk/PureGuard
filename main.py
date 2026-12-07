import atexit
import ctypes
import logging
import os
import signal
import sys
import threading
import time
from logging.handlers import RotatingFileHandler

import firefox_launcher
import timezone_manager
from firewall_manager import apply_rules, build_rules
from ip_monitor import (
    Exit, LocalNetworkChange, ProbeError, exit_changed, format_terminated, terminate_targets, watch,
)
from recovery import STATE_PATH, Journal, start_watchdog, watchdog
from settings import APP_DIR, CONFIG_PATH, load_settings
from windows_runtime import (
    SETTINGS_EVENT, elevate, entry_command, instance_lock, is_admin, powershell, retire_source_tray,
    signal_settings_window, start_desktop_app, system_exe,
)


LOG = logging.getLogger("PureGuard")
DROP_CONFIRMATION_COUNT = 2
COLORS = {
    "off": "#6B7280",
    "ready": "#16803C",
    "changed": "#EAAA0C",
    "down": "#C22536",
}


def configure_logging():
    handler = RotatingFileHandler(
        APP_DIR / "pureguard.log", maxBytes=512_000, backupCount=1, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler])


def alert(message):
    ctypes.windll.user32.MessageBoxW(None, str(message), "PureGuard", 0x10)


def warning_popup(title, message):
    # MB_OK | MB_SYSTEMMODAL | MB_SETFOREGROUND | MB_TOPMOST
    # 刻意不带图标：MessageBox 的图标会触发系统提示音，用户要求弹窗保留但不要响。
    flags = 0x00000000 | 0x00001000 | 0x00010000 | 0x00040000
    ctypes.windll.user32.MessageBoxW(None, str(message), str(title), flags)


class Tray:
    def __init__(self, settings, journal):
        import pystray
        from PIL import Image, ImageDraw

        self.settings = settings
        self.pending_settings = None
        self.journal = journal
        self.lock = threading.RLock()
        self.settings_requested = threading.Event()
        self.monitor = None
        self.auto_zone = False
        self.zone_processed = None
        self.baselines = {}
        self.latest = None
        self.consecutive_transport_failures = 0
        self.drop_notified = False
        self.termination_sent = False
        self.timed_close = None
        self.timed_close_result = "尚未设置定时关闭。"
        self.status = "未开启"
        self.shutting_down = False
        self._popup_lock = threading.Lock()
        self._popup_open = False
        self.images = {}
        for state, color in COLORS.items():
            image = Image.new("RGBA", (64, 64))
            ImageDraw.Draw(image).ellipse((6, 6, 57, 57), fill=color, outline="white", width=2)
            self.images[state] = image
        menu = pystray.Menu
        item = pystray.MenuItem
        self.icon = pystray.Icon("PureGuard", self.images["off"], "PureGuard · 未开启", menu(
            item(lambda _: self.status, None, enabled=False),
            item("设置…", self.open_settings, default=True),
            item(lambda _: "关闭网络变动监控" if self.monitor is not None else "开启网络变动监控",
                 self.toggle_monitor, checked=lambda _: self.monitor is not None),
            item(lambda _: "关闭纯净防护（防火墙）" if self.journal.rule_names else "开启纯净防护（防火墙）",
                 self.toggle_protection, checked=lambda _: bool(self.journal.rule_names)),
            item("自动对齐 Windows 时区", self.toggle_zone, checked=lambda _: self.auto_zone,
                 enabled=lambda _: self.monitor is not None or self.journal.original_zone is not None),
            item("启动纯净版 Firefox", self.launch_firefox),
            item("打开配置文件 (config.json)", self.open_config),
            menu.SEPARATOR,
            item("退出并清理所有规则", self.exit),
        ))

    def show(self, state, status):
        self.status = status
        self.icon.icon = self.images[state]
        self.icon.title = f"PureGuard · {status}"[:63]
        try:
            self.icon.update_menu()
        except Exception:
            LOG.debug("托盘菜单尚未就绪，稍后刷新", exc_info=True)

    def notify(self, title, message):
        try:
            from winotify import Notification, TEMPLATE

            # winotify interpolates user-visible text into a PowerShell here-string.
            text = " ".join(message.splitlines()).replace("]]>", "］］＞")
            text = text.replace("`", "``").replace("$", "`$")
            toast = Notification(app_id="PureGuard", title=title, msg=text)
            toast.actions = ""
            toast.audio = '<audio silent="true" />'
            powershell(TEMPLATE.format(**vars(toast)), label="发送桌面通知")
        except Exception:
            LOG.exception("桌面通知发送失败")
            try:
                self.icon.notify(message, title)
            except Exception:
                LOG.exception("托盘通知发送失败")

    def _report(self, exc):
        LOG.error("操作失败", exc_info=exc)
        self.notify("PureGuard 操作失败", str(exc))

    def popup_warning(self, title, message):
        with self._popup_lock:
            if self._popup_open:
                LOG.info("已有预警弹窗处于打开状态，跳过重复弹窗：%s", title)
                return
            self._popup_open = True

        def show_dialog():
            try:
                warning_popup(title, message)
            except Exception:
                LOG.exception("弹窗预警显示失败")
            finally:
                with self._popup_lock:
                    self._popup_open = False

        threading.Thread(target=show_dialog, daemon=True, name="PureGuard alert popup").start()

    def _stop_monitor_locked(self):
        if self.monitor is not None:
            self.monitor.set()
            self.monitor = None
        self.baselines.clear()
        self.latest = None
        self.consecutive_transport_failures = 0
        self.drop_notified = self.termination_sent = False

    def _start_monitor_locked(self):
        if self.monitor is not None:
            return
        if self.settings is None:
            raise ValueError("请在设置中保存有效的配置。")
        stop = threading.Event()
        self.monitor = stop
        self.baselines.clear()
        self.latest = None
        self.consecutive_transport_failures = 0
        self.drop_notified = self.termination_sent = False
        threading.Thread(
            target=watch, args=(self.settings, stop, self.on_sample),
            daemon=True, name="PureGuard IP monitor",
        ).start()

    def _disable(self):
        self._stop_monitor_locked()
        self.auto_zone = False
        self.zone_processed = None
        self.journal.cleanup()
        if self.pending_settings is not None:
            self.settings = self.pending_settings
            self.pending_settings = None

    def set_monitor(self, enabled):
        with self.lock:
            if self.shutting_down:
                return
            if not enabled:
                if self.journal.rule_names:
                    raise RuntimeError("防火墙纯净防护运行中，请先关闭纯净防护。")
                self._stop_monitor_locked()
                if self.auto_zone or self.journal.original_zone is not None:
                    timezone_manager.restore(self.journal)
                self.auto_zone = False
                self.zone_processed = None
                self.show("off", "未开启")
                return
            if self.monitor is not None:
                return
            self._start_monitor_locked()
            self.show("off", "网络变动监控已开启，等待首次检测")

    def toggle_monitor(self, _icon, _item):
        with self.lock:
            try:
                self.set_monitor(self.monitor is None)
            except Exception as exc:
                self._report(exc)

    def set_protection(self, enabled):
        with self.lock:
            if self.shutting_down:
                return
            if not enabled:
                try:
                    self._disable()
                    self.show("off", "未开启")
                except Exception:
                    self.show("down", "清理失败，请重试")
                    raise
                return
            if self.journal.rule_names:
                return
            try:
                if self.journal.rule_names or self.journal.original_zone:
                    self._disable()
                if self.settings is None:
                    raise ValueError("请在设置中保存有效的配置。")
                apply_rules(build_rules(self.settings.target_exes), self.journal)
                self._start_monitor_locked()
                self.show("off", "防火墙规则与网络监控已启用，等待首次检测")
            except Exception as exc:
                self.show("down", "开启防护失败")
                try:
                    self._disable()
                except Exception as cleanup_error:
                    raise RuntimeError(f"{exc}\n{cleanup_error}") from exc
                raise

    def toggle_protection(self, _icon, _item):
        with self.lock:
            try:
                self.set_protection(not (self.journal.rule_names or self.journal.original_zone))
            except Exception as exc:
                self._report(exc)

    def save_config(self, settings, write):
        with self.lock:
            if self.shutting_down:
                raise RuntimeError("PureGuard 正在退出。")
            write()
            if self.journal.rule_names:
                self.pending_settings = settings
                return True
            was_monitoring = self.monitor is not None
            if was_monitoring:
                self._stop_monitor_locked()
            self.settings = settings
            self.pending_settings = None
            if was_monitoring:
                self._start_monitor_locked()
                self.show("off", "配置已更新，重新检测网络环境")
            return False

    def _sync_zone(self):
        zone = self.latest.timezone if self.latest else None
        if not self.auto_zone or not zone or zone == self.zone_processed:
            return
        try:
            mapped = timezone_manager.align(zone, self.journal)
            self.zone_processed = zone
            if not mapped:
                self.notify("时区映射缺失", f"当前出口时区 {zone} 未收录，保留 Windows 当前时区。")
        except Exception as exc:
            self.zone_processed = zone
            self._report(exc)

    def set_auto_zone(self, enabled):
        with self.lock:
            if self.shutting_down:
                return
            if enabled:
                if self.monitor is None:
                    raise RuntimeError("请先开启纯净防护。")
                self.auto_zone = True
                self._sync_zone()
            else:
                timezone_manager.restore(self.journal)
                self.auto_zone = False
                self.zone_processed = None
            self.icon.update_menu()

    def toggle_zone(self, _icon, _item):
        with self.lock:
            try:
                self.set_auto_zone(not self.auto_zone and self.monitor is not None)
            except Exception as exc:
                self._report(exc)

    def _handle_network_change(self, reason, detail, *, is_drop=False, allow_auto_close=True):
        paths_to_close = []
        auto_close = self.settings and self.settings.auto_close_on_change and allow_auto_close
        if auto_close:
            paths_to_close.extend(self.settings.auto_close_exes)
        if (
            self.settings
            and is_drop
            and self.settings.kill_switch
            and not self.termination_sent
        ):
            self.termination_sent = True
            paths_to_close.extend(self.settings.target_exes)

        ended = []
        if paths_to_close:
            ended = terminate_targets(paths_to_close)

        closed_text = format_terminated(ended)
        if ended:
            LOG.warning("网络环境变动（%s：%s），已自动关闭：%s", reason, detail, closed_text)
        else:
            LOG.warning("网络环境变动（%s：%s），未检测到需要关闭的目标进程", reason, detail)

        if auto_close:
            action_line = (
                f"已自动关闭：{closed_text}"
                if ended else "当前未检测到正在运行的 Antigravity / Firefox 等自动关闭目标进程。"
            )
        elif ended:
            action_line = f"已自动关闭：{closed_text}"
        else:
            action_line = "本次未执行自动关闭。"

        popup_text = (
            f"检测到网络环境变动！\n\n"
            f"变动类型：{reason}\n"
            f"变动详情：{detail}\n\n"
            f"{action_line}"
        )
        if self.settings and self.settings.alert_popup_on_change:
            self.popup_warning(f"PureGuard 网络变动预警 · {reason}", popup_text)
        self.notify(f"PureGuard 预警 · {reason}", f"{detail} | {action_line}")

    def on_sample(self, stop, sample):
        with self.lock:
            if self.shutting_down or self.monitor is not stop or stop.is_set():
                return
            if isinstance(sample, LocalNetworkChange):
                self.show("changed", f"本地网络变动 | {sample.summary}")
                self._handle_network_change("本地网络环境变动", sample.summary)
                return
            if isinstance(sample, ProbeError):
                self.latest = None
                self.zone_processed = None
                if not sample.can_terminate:
                    self.consecutive_transport_failures = 0
                    self.show("changed", f"暂时无法确认出口 | {sample}")
                    return
                self.consecutive_transport_failures += 1
                if self.consecutive_transport_failures < DROP_CONFIRMATION_COUNT:
                    self.show("changed", f"检测异常，等待复核 | {sample}")
                    return
                self.show("down", f"代理连续检测失败 | {sample}")
                if not self.drop_notified:
                    self.drop_notified = True
                    self._handle_network_change(
                        "代理连续检测失败",
                        str(sample),
                        is_drop=True,
                        allow_auto_close=bool(self.baselines),
                    )
                return

            self.latest = sample
            self.consecutive_transport_failures = 0
            self.drop_notified = self.termination_sent = False
            key = sample.source
            previous = self.baselines.get(key)
            changed = previous is not None and exit_changed(previous, sample)
            if previous is not None and not changed:
                # 同一出口（含 IPv4/IPv6 协议栈切换）：只补齐缺失的地区信息，不视为跳转
                self.baselines[key] = Exit(
                    sample.ip, sample.country or previous.country,
                    sample.timezone or previous.timezone, sample.source,
                )
            else:
                self.baselines[key] = sample
            self.show("changed" if changed else "ready", f"当前出口 {sample.display()}")
            if changed:
                self._handle_network_change(
                    "代理出口已跳转",
                    f"{sample.source} IPv{previous.ip_version}→IPv{sample.ip_version} | "
                    f"{previous.display()} → {sample.display()}",
                )
            self._sync_zone()

    def launch_firefox(self, _icon, _item):
        try:
            if self.settings is None:
                raise ValueError("请在设置中保存有效的配置。")
            firefox_launcher.launch(self.settings)
        except Exception as exc:
            self._report(exc)

    def open_config(self, _icon, _item):
        try:
            start_desktop_app(system_exe("notepad.exe"), str(CONFIG_PATH), cwd=APP_DIR)
        except Exception as exc:
            self._report(exc)

    def open_settings(self, _icon, _item):
        self.settings_requested.set()

    def start_timed_close(self, seconds):
        if not 0 < seconds <= threading.TIMEOUT_MAX:
            raise ValueError("请输入有效的定时时长。")
        with self.lock:
            if self.shutting_down:
                raise RuntimeError("PureGuard 正在退出。")
            if self.timed_close is not None:
                raise RuntimeError("已有倒计时，请先取消。")
            targets = self.settings.auto_close_exes if self.settings else ()
            if not targets:
                raise ValueError("请先在「变动预警与自动关闭」添加并保存检测中的程序。")
            timer = threading.Timer(seconds, lambda: self._finish_timed_close(timer, targets))
            timer.daemon = True
            self.timed_close = (timer, time.monotonic() + seconds, targets)
            try:
                timer.start()
            except RuntimeError:
                self.timed_close = None
                raise

    def cancel_timed_close(self):
        with self.lock:
            if self.timed_close is not None:
                self.timed_close[0].cancel()
                self.timed_close_result = "定时关闭已取消。"
                self.timed_close = None

    def _finish_timed_close(self, timer, targets):
        with self.lock:
            if self.shutting_down or self.timed_close is None or self.timed_close[0] is not timer:
                return
            current = (self.pending_settings or self.settings).auto_close_exes
            paths = tuple(path for path in targets if path in current)
            try:
                ended = terminate_targets(paths) if paths else []
                result = format_terminated(ended)
                self.timed_close_result = (
                    f"定时已结束，已请求关闭：{result}。" if result else "定时已结束，没有需要关闭的检测程序。"
                )
                LOG.info(self.timed_close_result)
            except Exception:
                self.timed_close_result = "定时关闭失败，请查看 PureGuard 日志。"
                LOG.exception(self.timed_close_result)
            finally:
                self.timed_close = None

    def exit(self, *_args):
        self.shutting_down = True
        self.icon.stop()

    def cleanup(self):
        with self.lock:
            self.shutting_down = True
            self.cancel_timed_close()
            self._disable()

    def run(self, open_settings=False):
        import tkinter as tk
        import win32event
        from settings_window import SettingsWindow

        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGBREAK):
            signal.signal(sig, self.exit)
        root = tk.Tk()
        root.withdraw()
        root.report_callback_exception = lambda exc_type, exc, tb: LOG.error(
            "设置窗口操作失败", exc_info=(exc_type, exc, tb),
        )
        window = None
        poll_job = None
        finished = threading.Event()
        errors = []
        show_event = win32event.CreateEvent(None, False, False, SETTINGS_EVENT)

        def run_icon():
            try:
                self.icon.run()
            except Exception as exc:
                errors.append(exc)
            finally:
                finished.set()

        def poll():
            nonlocal window, poll_job
            poll_job = None
            if self.shutting_down or finished.is_set():
                root.quit()
                return
            try:
                external_request = win32event.WaitForSingleObject(show_event, 0) == 0
                if external_request or self.settings_requested.is_set():
                    self.settings_requested.clear()
                    if window is None:
                        window = SettingsWindow(root, self)
                    window.show()
            finally:
                poll_job = root.after(150, poll)

        if open_settings or self.settings is None:
            self.settings_requested.set()
        if self.settings is not None and self.settings.auto_start_monitor:
            try:
                self.set_monitor(True)
            except Exception as exc:
                self._report(exc)
        icon_thread = threading.Thread(target=run_icon, daemon=True, name="PureGuard tray")
        atexit.register(self.cleanup)
        try:
            icon_thread.start()
            poll_job = root.after(0, poll)
            root.mainloop()
            if errors:
                raise errors[0]
        finally:
            try:
                self.exit()
                if icon_thread.ident is not None:
                    icon_thread.join(timeout=3)
                if poll_job is not None:
                    root.after_cancel(poll_job)
                root.destroy()
            finally:
                show_event.Close()
                atexit.unregister(self.cleanup)
                self.cleanup()


def main():
    if os.name != "nt":
        print("PureGuard 需要 Windows。", file=sys.stderr)
        return 1
    args = sys.argv[1:]
    is_watchdog = len(args) == 3 and args[0] == "--watchdog"
    open_settings = args in (["--settings"], ["--settings-help"])
    try:
        if args and args != ["--recover"] and not open_settings and not is_watchdog:
            raise ValueError("支持的命令行选项为 --settings 和 --recover。")
        if open_settings and signal_settings_window(SETTINGS_EVENT):
            return 0
        if not is_admin():
            if is_watchdog:
                raise RuntimeError("清理进程需要管理员权限。")
            elevate(entry_command(*args))
            return 0
        if is_watchdog:
            watchdog(int(args[1]), args[2])
            return 0
        upgrading = open_settings and getattr(sys, "frozen", False)
        if upgrading:
            retire_source_tray(APP_DIR / "main.py", STATE_PATH)
        with instance_lock(5000 if upgrading else 0):
            configure_logging()
            journal = Journal()
            journal.cleanup()
            if args == ["--recover"]:
                return 0
            try:
                settings = load_settings()
            except (OSError, ValueError):
                LOG.exception("配置读取失败，打开设置窗口")
                settings = None
            tray = Tray(settings, journal)
            start_watchdog()
            tray.run(open_settings=open_settings)
        return 0
    except Exception as exc:
        if is_watchdog and not logging.getLogger().handlers:
            try:
                configure_logging()
            except OSError:
                pass
        LOG.exception("PureGuard 已退出")
        if not is_watchdog:
            alert(exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
