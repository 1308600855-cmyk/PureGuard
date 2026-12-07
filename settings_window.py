import json
import logging
import math
import os
import queue
import re
import threading
import time
import tkinter as tk
from functools import partial
from pathlib import Path
from tkinter import filedialog, font, ttk

from ip_monitor import probe
from settings import CONFIG_PATH, atomic_write, parse_proxy, parse_settings, parse_token


LOG = logging.getLogger(__name__)


class SettingsWindow:
    def __init__(self, root, tray, path=CONFIG_PATH):
        self.tray = tray
        self.path = path
        self.source = None
        self.config = {}
        self.results = queue.Queue()
        self.on_done = None
        self.refresh_job = None
        self.busy = False
        self.window = tk.Toplevel(root)
        self.window.withdraw()
        self.window.title("PureGuard 设置")
        icon = Path(__file__).with_name("PureGuard.ico")
        if icon.is_file():
            self.window.iconbitmap(str(icon))
        self.window.minsize(700, 560)
        self.window.protocol("WM_DELETE_WINDOW", self.window.withdraw)
        self.window.bind("<Escape>", lambda _event: self.window.withdraw())
        self.window.bind("<Destroy>", self.cancel_refresh)

        self.status = tk.StringVar(self.window)
        self.feedback = tk.StringVar(self.window)
        self.monitoring = tk.BooleanVar(self.window)
        self.protected = tk.BooleanVar(self.window)
        self.zone = tk.BooleanVar(self.window)
        self.auto_start_monitor = tk.BooleanVar(self.window)
        self.monitor_local_network = tk.BooleanVar(self.window)
        self.alert_popup = tk.BooleanVar(self.window)
        self.auto_close = tk.BooleanVar(self.window)
        self.host = tk.StringVar(self.window)
        self.port = tk.StringVar(self.window)
        self.interval = tk.StringVar(self.window)
        self.token = tk.StringVar(self.window)
        self.firefox = tk.StringVar(self.window)
        self.profile = tk.StringVar(self.window)
        self.kill = tk.BooleanVar(self.window)
        self.timer_amount = tk.StringVar(self.window, value="3")
        self.timer_unit = tk.StringVar(self.window, value="小时")
        self.timer_status = tk.StringVar(self.window)
        self.timer_preview = None

        body = ttk.Frame(self.window, padding=(20, 16))
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="PureGuard 设置", font=("Microsoft YaHei UI", 17, "bold")).pack(anchor="w")
        ttk.Label(body, textvariable=self.status, wraplength=630).pack(anchor="w", pady=(5, 12))

        tabs = ttk.Notebook(body)
        tabs.pack(fill="both", expand=True)
        tabs.enable_traversal()
        runtime = ttk.Frame(tabs, padding=16)
        alerts = ttk.Frame(tabs, padding=16)
        timed = ttk.Frame(tabs, padding=16)
        proxy = ttk.Frame(tabs, padding=16)
        apps = ttk.Frame(tabs, padding=16)
        help_page = ttk.Frame(tabs, padding=12)
        tabs.add(runtime, text="防护与时区")
        tabs.add(alerts, text="变动预警与自动关闭")
        tabs.add(timed, text="定时关闭")
        tabs.add(proxy, text="代理与监控")
        tabs.add(apps, text="目标应用与 Firefox")
        tabs.add(help_page, text="帮助")
        self.build_runtime(runtime)
        self.build_alerts(alerts)
        self.build_timed_close(timed)
        self.build_proxy(proxy)
        self.build_apps(apps)
        self.build_help(help_page)

        footer = ttk.Frame(body)
        footer.pack(fill="x", pady=(12, 0))
        self.reload_button = ttk.Button(footer, text="重新读取配置", command=self.reload)
        self.reload_button.pack(side="left")
        ttk.Button(footer, text="关闭", command=self.window.withdraw).pack(side="right")
        self.save_button = ttk.Button(footer, text="保存配置", command=self.save)
        self.save_button.pack(side="right", padx=(0, 8))
        ttk.Label(body, textvariable=self.feedback, wraplength=630, justify="left").pack(
            fill="x", pady=(10, 0),
        )
        self.reload()
        self.refresh()

    def show(self):
        self.window.deiconify()
        self.window.lift()
        self.window.focus_set()

    @staticmethod
    def explain(parent, text):
        ttk.Label(parent, text=text, wraplength=590, justify="left").pack(
            anchor="w", fill="x", pady=(4, 14),
        )

    @staticmethod
    def entry(form, row, label, value, *, browse=None, secret=False):
        ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", padx=(0, 12), pady=5)
        field = ttk.Entry(form, textvariable=value, show="•" if secret else "")
        field.grid(row=row, column=1, sticky="ew", pady=5)
        if browse:
            ttk.Button(form, text="浏览…", command=browse).grid(row=row, column=2, padx=(8, 0), pady=5)

    def build_runtime(self, parent):
        self.monitor_switch = ttk.Checkbutton(
            parent, text="开启网络变动监控（不依赖 Windows 防火墙）",
            variable=self.monitoring, command=self.change_monitor,
        )
        self.monitor_switch.pack(anchor="w")
        self.explain(
            parent,
            "实时监测本地网卡/IP/系统代理变化及代理出口 IP/地区/时区跳转。发生变动时立即弹窗预警并按配置自动关闭指定应用。",
        )
        self.protection_switch = ttk.Checkbutton(
            parent, text="开启纯净防护（Windows 防火墙阻断直连）",
            variable=self.protected, command=self.change_protection,
        )
        self.protection_switch.pack(anchor="w")
        self.explain(
            parent,
            "按已保存的 EXE 列表阻断非回环 TCP/UDP，并同步开启网络监控。需要 Windows 防火墙处于启用状态。",
        )
        self.zone_switch = ttk.Checkbutton(
            parent, text="自动对齐 Windows 时区", variable=self.zone, command=self.change_zone,
        )
        self.zone_switch.pack(anchor="w")
        self.explain(
            parent,
            "监控开启后可用。代理检测取得可识别的时区时，调整整台 Windows 的时区。"
            "关闭对齐、关闭监控或退出时恢复原值。",
        )
        self.cleanup_button = ttk.Button(parent, text="重试清理", command=self.retry_cleanup)

    def build_alerts(self, parent):
        ttk.Checkbutton(
            parent, text="启动 PureGuard 时自动开启网络变动监控",
            variable=self.auto_start_monitor,
        ).pack(anchor="w")
        ttk.Checkbutton(
            parent, text="同时监测本地网络变动（网卡 / 本地 IP / 系统代理）",
            variable=self.monitor_local_network,
        ).pack(anchor="w", pady=(6, 0))
        ttk.Checkbutton(
            parent, text="检测到网络变动时立即置顶弹窗预警",
            variable=self.alert_popup,
        ).pack(anchor="w", pady=(6, 0))
        ttk.Checkbutton(
            parent, text="检测到网络变动时立即自动关闭以下应用",
            variable=self.auto_close,
        ).pack(anchor="w", pady=(6, 0))
        self.explain(
            parent,
            "本地网络切换、确认代理断连或同一检测来源的同类出口变化时，可自动结束下列进程。"
            "IPv4 和 IPv6 分开比较，单次探测异常会等待复核。",
        )
        ttk.Label(parent, text="变动时自动关闭的应用（如 Antigravity、Firefox）").pack(anchor="w")
        listing = ttk.Frame(parent)
        listing.pack(fill="x", pady=(5, 6))
        self.auto_close_targets = tk.Listbox(listing, height=5, selectmode="extended", exportselection=False)
        scroll = ttk.Scrollbar(listing, orient="vertical", command=self.auto_close_targets.yview)
        self.auto_close_targets.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.auto_close_targets.pack(side="left", fill="both", expand=True)
        buttons = ttk.Frame(parent)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="添加 EXE…", command=self.add_auto_close_exes).pack(side="left")
        ttk.Button(buttons, text="移除选中", command=self.remove_auto_close_exes).pack(side="left", padx=8)
        self.explain(parent, "修改后点击下方「保存配置」立即生效。")

    def build_timed_close(self, parent):
        self.explain(parent, "到点只结束已保存的「变动预警与自动关闭」列表中仍在运行的程序。未保存的内容可能丢失。")
        ttk.Label(parent, text="本次定时范围").pack(anchor="w")
        listing = ttk.Frame(parent)
        listing.pack(fill="x", pady=(6, 12))
        self.timer_targets = tk.Listbox(listing, height=5, exportselection=False)
        scroll_y = ttk.Scrollbar(listing, orient="vertical", command=self.timer_targets.yview)
        scroll_x = ttk.Scrollbar(listing, orient="horizontal", command=self.timer_targets.xview)
        self.timer_targets.configure(yscrollcommand=scroll_y.set, xscrollcommand=scroll_x.set)
        scroll_y.pack(side="right", fill="y")
        scroll_x.pack(side="bottom", fill="x")
        self.timer_targets.pack(side="left", fill="both", expand=True)

        row = ttk.Frame(parent)
        row.pack(fill="x", pady=(0, 8))
        ttk.Label(row, text="在").pack(side="left", padx=(0, 6))
        ttk.Entry(row, width=6, textvariable=self.timer_amount).pack(side="left")
        ttk.Combobox(row, width=6, textvariable=self.timer_unit, values=("小时", "分钟"),
                     state="readonly").pack(side="left", padx=6)
        ttk.Label(row, text="后关闭").pack(side="left", padx=(0, 12))
        self.timer_start = ttk.Button(row, text="开始倒计时", command=self.start_timer)
        self.timer_start.pack(side="left")
        self.timer_cancel = ttk.Button(row, text="取消定时", command=self.cancel_timer)
        self.timer_cancel.pack(side="left", padx=8)
        ttk.Label(parent, textvariable=self.timer_status, wraplength=590).pack(anchor="w", pady=(6, 0))
        self.explain(parent, "关闭设置窗口后倒计时继续。退出 PureGuard 会取消本次定时。")

    def start_timer(self):
        try:
            amount = int(self.timer_amount.get())
            if amount <= 0 or amount > threading.TIMEOUT_MAX:
                raise ValueError
        except ValueError:
            self.feedback.set("请输入大于 0 的整数时长。")
            return
        seconds = amount * (3600 if self.timer_unit.get() == "小时" else 60)
        self.submit("正在设置定时关闭…", partial(self.tray.start_timed_close, seconds),
                    lambda _: self.feedback.set("定时关闭已设置。"))

    def cancel_timer(self):
        self.submit("正在取消定时…", self.tray.cancel_timed_close,
                    lambda _: self.feedback.set(self.tray.timed_close_result))

    def build_proxy(self, parent):
        self.explain(parent, "使用本机 SOCKS5h。地址应是 127.0.0.1 或 ::1，域名解析由代理完成。")
        form = ttk.Frame(parent)
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)
        self.entry(form, 0, "回环 IP", self.host)
        self.entry(form, 1, "SOCKS5 端口", self.port)
        self.entry(form, 2, "检测间隔（秒）", self.interval)
        self.entry(form, 3, "IPinfo 令牌（可选）", self.token, secret=True)
        self.explain(parent, "令牌用于 IPinfo 配额，并保存在 config.json。Cloudflare 备用接口可以报告出口 IP，但无法提供时区。")
        self.test_button = ttk.Button(parent, text="测试代理", command=self.test_proxy)
        self.test_button.pack(anchor="w")
        self.explain(parent, "测试使用这里填写的值。它会通过代理请求出口信息，可以在保存或开启防护之前执行。")

    def build_apps(self, parent):
        ttk.Label(parent, text="受防护的可执行文件").pack(anchor="w")
        listing = ttk.Frame(parent)
        listing.pack(fill="x", pady=(5, 6))
        self.targets = tk.Listbox(listing, height=4, selectmode="extended", exportselection=False)
        scroll = ttk.Scrollbar(listing, orient="vertical", command=self.targets.yview)
        self.targets.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.targets.pack(side="left", fill="both", expand=True)
        buttons = ttk.Frame(parent)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="添加 EXE…", command=self.add_exes).pack(side="left")
        ttk.Button(buttons, text="移除选中", command=self.remove_exes).pack(side="left", padx=8)
        self.explain(parent, "选择实际联网的 EXE。规则按完整路径匹配。日常 Firefox 和独立 Profile 共用同一个 EXE 时，请将它留在列表之外。")
        form = ttk.Frame(parent)
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)
        self.entry(form, 0, "Firefox EXE", self.firefox, browse=self.choose_firefox)
        self.entry(form, 1, "独立 Profile 目录", self.profile, browse=self.choose_profile)
        ttk.Checkbutton(
            parent, text="代理断连时结束受防护应用", variable=self.kill,
        ).pack(anchor="w", pady=(8, 0))
        self.explain(parent, "保存后随防护配置生效。启用后，检测到传输故障时会尝试结束匹配的进程，未保存的工作可能丢失。")

    @staticmethod
    def build_help(parent):
        page = tk.Text(parent, wrap="word", width=54, height=13, padx=13, pady=10, relief="flat")
        scroll = ttk.Scrollbar(parent, orient="vertical", command=page.yview)
        page.configure(yscrollcommand=scroll.set, font="TkDefaultFont")
        scroll.pack(side="right", fill="y")
        page.pack(side="left", fill="both", expand=True)

        base = font.nametofont("TkDefaultFont", root=parent)
        family, size = base.actual("family"), base.actual("size")
        page.tag_configure("body", spacing2=3)
        page.tag_configure("title", font=(family, size + 5, "bold"), spacing3=7)
        page.tag_configure("heading", font=(family, size + 2, "bold"), spacing1=4, spacing3=4)
        page.tag_configure("bold", font=(family, size, "bold"))
        page.tag_configure("answer", lmargin1=12, lmargin2=12, spacing2=3, spacing3=8)

        try:
            readme = Path(__file__).with_name("README.md").read_text(encoding="utf-8")
            lines = readme.partition("<!-- app-help-end -->")[0].strip().splitlines()
        except (OSError, UnicodeError):
            lines = ["无法读取帮助。请检查程序文件中是否包含 README.md。"]

        def paragraph(line, tag="body"):
            # The desktop guide uses inline bold, code spans and reference links.
            line = re.sub(r"\s*\[[^\]]+\]\(https?://[^\s)]+\)", "", line)
            for segment in re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", line):
                if segment.startswith("**"):
                    page.insert("end", segment[2:-2], (tag, "bold"))
                else:
                    page.insert("end", segment.strip("`") if segment.startswith("`") else segment, tag)
            page.insert("end", "\n", tag)

        for index, line in enumerate(lines):
            if line.startswith("# "):
                page.insert("end", line[2:] + "\n", "title")
            elif line.startswith("## "):
                page.insert("end", line[3:] + "\n", "heading")
            elif line.startswith("|"):
                question, separator, answer = line.strip().strip("|").partition("|")
                if not separator or question.strip().strip(":-") == "":
                    continue
                if index + 1 < len(lines) and re.match(r"^\|\s*:?-{3}", lines[index + 1]):
                    continue
                paragraph(question.strip(), "bold")
                paragraph(answer.strip(), "answer")
            else:
                paragraph(line)
        page.configure(state="disabled")

    def add_exes(self):
        items = filedialog.askopenfilenames(parent=self.window, filetypes=[("Windows 应用", "*.exe")])
        known = {self.path_key(item) for item in self.targets.get(0, tk.END)}
        for item in items:
            key = self.path_key(item)
            if key not in known:
                self.targets.insert(tk.END, os.path.normpath(item))
                known.add(key)

    def add_auto_close_exes(self):
        items = filedialog.askopenfilenames(parent=self.window, filetypes=[("Windows 应用", "*.exe")])
        known = {self.path_key(item) for item in self.auto_close_targets.get(0, tk.END)}
        for item in items:
            key = self.path_key(item)
            if key not in known:
                self.auto_close_targets.insert(tk.END, os.path.normpath(item))
                known.add(key)

    @staticmethod
    def path_key(value):
        return os.path.normcase(os.path.normpath(value))

    def remove_exes(self):
        for index in reversed(self.targets.curselection()):
            self.targets.delete(index)

    def remove_auto_close_exes(self):
        for index in reversed(self.auto_close_targets.curselection()):
            self.auto_close_targets.delete(index)

    def choose_firefox(self):
        path = filedialog.askopenfilename(parent=self.window, filetypes=[("Windows 应用", "*.exe")])
        if path:
            self.firefox.set(os.path.normpath(path))

    def choose_profile(self):
        path = filedialog.askdirectory(parent=self.window, mustexist=False)
        if path:
            self.profile.set(os.path.normpath(path))

    def reload(self):
        try:
            source = read_source(self.path)
        except OSError as exc:
            self.feedback.set(f"无法读取配置文件。{exc}")
            return
        message = "已读取配置。"
        try:
            data = json.loads(source or b"{}")
            if not isinstance(data, dict):
                raise ValueError("预期 JSON 对象。")
        except (ValueError, UnicodeError):
            data = {}
            message = "原配置无法解析。保存将用当前表单替换原文件。"
        if source is None:
            message = "配置文件不存在。首次保存会创建它。"
        self.source, self.config = source, data
        proxy = data.get("proxy")
        if not isinstance(proxy, dict):
            proxy = {}
        self.host.set(proxy.get("host", "127.0.0.1"))
        self.port.set(proxy.get("port", 7897))
        self.interval.set(data.get("monitor_interval_sec", 10))
        self.token.set(data.get("ipinfo_token") or "")
        self.firefox.set(data.get("firefox_exe", r"C:\Program Files\Mozilla Firefox\firefox.exe"))
        self.profile.set(data.get("firefox_profile_dir", "./pure_firefox_profile"))
        self.kill.set(data.get("kill_switch_on_drop") is True)
        self.auto_start_monitor.set(data.get("auto_start_monitor", True) is True)
        self.monitor_local_network.set(data.get("monitor_local_network", True) is True)
        self.alert_popup.set(data.get("alert_popup_on_change", True) is True)
        self.auto_close.set(data.get("auto_close_on_change", True) is True)
        self.targets.delete(0, tk.END)
        if isinstance(data.get("target_exes"), list):
            for path in data["target_exes"]:
                if isinstance(path, str):
                    self.targets.insert(tk.END, path)
        self.auto_close_targets.delete(0, tk.END)
        auto_close_list = data.get("auto_close_exes")
        if isinstance(auto_close_list, list):
            for path in auto_close_list:
                if isinstance(path, str):
                    self.auto_close_targets.insert(tk.END, path)
        else:
            seen = set()
            if isinstance(data.get("target_exes"), list):
                for path in data["target_exes"]:
                    if isinstance(path, str) and Path(path).name.casefold() == "antigravity.exe":
                        key = self.path_key(path)
                        if key not in seen:
                            self.auto_close_targets.insert(tk.END, path)
                            seen.add(key)
            firefox_val = self.firefox.get().strip()
            if firefox_val and self.path_key(firefox_val) not in seen:
                self.auto_close_targets.insert(tk.END, firefox_val)
        self.feedback.set(message)

    def proxy_fields(self):
        try:
            port = int(self.port.get().strip())
        except ValueError:
            raise ValueError("代理端口请输入 1–65535 的整数。") from None
        return {"type": "socks5h", "host": self.host.get().strip(), "port": port}

    def save(self):
        try:
            try:
                interval = float(self.interval.get().strip())
            except ValueError:
                raise ValueError("检测间隔请输入 1–86400 秒。") from None
            original_proxy = self.config.get("proxy")
            data = {
                **self.config,
                "proxy": {**(original_proxy if isinstance(original_proxy, dict) else {}), **self.proxy_fields()},
                "monitor_interval_sec": interval,
                "kill_switch_on_drop": self.kill.get(),
                "auto_start_monitor": self.auto_start_monitor.get(),
                "monitor_local_network": self.monitor_local_network.get(),
                "alert_popup_on_change": self.alert_popup.get(),
                "auto_close_on_change": self.auto_close.get(),
                "auto_close_exes": list(self.auto_close_targets.get(0, tk.END)),
                "firefox_exe": self.firefox.get().strip(),
                "firefox_profile_dir": self.profile.get().strip(),
                "target_exes": list(self.targets.get(0, tk.END)),
            }
            token = self.token.get().strip()
            if token:
                data["ipinfo_token"] = token
            else:
                data.pop("ipinfo_token", None)
            settings = parse_settings(data, self.path.parent)
        except (ValueError, OSError) as exc:
            self.feedback.set(str(exc))
            return
        source = self.source
        content = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        path, tray = self.path, self.tray

        def work():
            def write():
                if read_source(path) != source:
                    raise RuntimeError("配置文件在窗口外发生变化。请重新读取后再保存。")
                atomic_write(path, content)

            return tray.save_config(settings, write)

        def done(deferred):
            self.source, self.config = content.encode("utf-8"), data
            self.feedback.set(
                "已保存。当前防护继续使用原设置，关闭后重新开启即可应用。"
                if deferred else "已保存。新设置将用于下一次操作。"
            )

        self.submit("正在保存配置…", work, done)

    def test_proxy(self):
        try:
            proxy = parse_proxy(self.proxy_fields())
            token = parse_token(self.token.get().strip() or None)
        except ValueError as exc:
            self.feedback.set(str(exc))
            return
        self.submit("正在通过本地代理检测出口…", lambda: probe(proxy, token),
                    lambda exit_: self.feedback.set(f"测试成功 · {exit_.display()}（{exit_.source}）"))

    def change_monitor(self):
        enabled = self.monitoring.get()
        self.submit("正在开启网络变动监控…" if enabled else "正在关闭网络变动监控…",
                    partial(self.tray.set_monitor, enabled),
                    lambda _: self.feedback.set(self.tray.status))

    def change_protection(self):
        enabled = self.protected.get()
        self.submit("正在开启防火墙防护…" if enabled else "正在关闭防火墙防护并恢复设置…",
                    partial(self.tray.set_protection, enabled),
                    lambda _: self.feedback.set(self.tray.status))

    def change_zone(self):
        enabled = self.zone.get()
        self.submit("正在更新时区选项…", partial(self.tray.set_auto_zone, enabled),
                    lambda _: self.feedback.set(
                        "已开启。取得可识别的代理时区后会对齐。" if enabled else "时区对齐已关闭。"
                    ))

    def retry_cleanup(self):
        self.submit("正在清理防护规则并恢复时区…", partial(self.tray.set_protection, False),
                    lambda _: self.feedback.set("已清理。"))

    def submit(self, message, work, done):
        if self.busy:
            return
        self.busy = True
        self.on_done = done
        results = self.results
        self.feedback.set(message)
        self.update_controls()

        def run():
            try:
                results.put((work(), None))
            except Exception as exc:
                LOG.info("设置操作失败：%s", exc)
                results.put((None, str(exc)))

        threading.Thread(target=run, daemon=True, name="PureGuard setting").start()

    def update_controls(self):
        monitoring = self.tray.monitor is not None
        firewall_active = bool(self.tray.journal.rule_names)
        pending = not firewall_active and not monitoring and self.tray.journal.original_zone is not None
        self.status.set(self.tray.status)
        self.monitoring.set(monitoring)
        self.protected.set(firewall_active)
        self.zone.set(self.tray.auto_zone)
        for widget in (self.reload_button, self.save_button, self.test_button):
            widget.state(["disabled" if self.busy else "!disabled"])
        self.monitor_switch.state(["disabled" if self.busy or firewall_active else "!disabled"])
        self.protection_switch.state(["disabled" if self.busy or pending else "!disabled"])
        self.zone_switch.state(["disabled" if self.busy or not monitoring else "!disabled"])
        self.cleanup_button.state(["disabled" if self.busy else "!disabled"])
        if pending:
            self.cleanup_button.pack(anchor="w")
        else:
            self.cleanup_button.pack_forget()
        scheduled = self.tray.timed_close
        settings = self.tray.settings
        paths = settings.auto_close_exes if settings else ()
        if scheduled is not None:
            saved = self.tray.pending_settings or settings
            paths = tuple(path for path in scheduled[2] if path in saved.auto_close_exes)
            hours, seconds = divmod(max(0, math.ceil(scheduled[1] - time.monotonic())), 3600)
            minutes, seconds = divmod(seconds, 60)
            self.timer_status.set(f"剩余 {hours:02d}:{minutes:02d}:{seconds:02d}")
        else:
            self.timer_status.set(self.tray.timed_close_result)
        if paths != self.timer_preview:
            self.timer_targets.delete(0, tk.END)
            for path in paths:
                self.timer_targets.insert(tk.END, str(path))
            self.timer_preview = paths
        self.timer_start.state(["disabled" if self.busy or scheduled is not None or not paths else "!disabled"])
        self.timer_cancel.state(["disabled" if self.busy or scheduled is None else "!disabled"])

    def refresh(self):
        self.refresh_job = None
        try:
            result, error = self.results.get_nowait()
        except queue.Empty:
            pass
        else:
            self.busy = False
            done, self.on_done = self.on_done, None
            if error is not None:
                self.feedback.set(error)
            else:
                done(result)
        self.update_controls()
        self.refresh_job = self.window.after(150, self.refresh)

    def cancel_refresh(self, event):
        if event.widget is self.window and self.refresh_job is not None:
            self.window.after_cancel(self.refresh_job)
            self.refresh_job = None


def read_source(path):
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
