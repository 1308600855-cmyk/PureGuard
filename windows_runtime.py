import base64
import ctypes
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path


MUTEX_NAME = r"Global\PureGuard.Settings.v1"
SETTINGS_EVENT = r"Local\PureGuard.ShowSettings.v2"


def system_exe(name):
    return str(Path(system_directory()) / name)


def system_directory():
    path = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetSystemDirectoryW(path, len(path))
    if not 0 < length < len(path):
        raise OSError("无法取得 Windows System32 路径。")
    return path.value


def run_windows(name, *arguments, timeout=40):
    return subprocess.run(
        [system_exe(name), *arguments],
        capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
        timeout=timeout,
        check=False,
    )


def command_text(result, label, encoding="oem"):
    stdout = result.stdout.decode(encoding, errors="replace").strip()
    stderr = result.stderr.decode(encoding, errors="replace").strip()
    if result.returncode:
        if stderr.startswith("#< CLIXML"):
            try:
                root = ET.fromstring(stderr.split("\n", 1)[1])
                errors = [node.text for node in root if node.get("S") == "Error" and node.text]
                if errors:
                    stderr = "\n".join(line.removesuffix("_x000D__x000A_") for line in errors)
            except (ET.ParseError, IndexError):
                pass
        raise RuntimeError(f"{label} 失败（{result.returncode}）：{stderr or stdout}")
    return stdout


def powershell(script, label="Windows 防火墙策略查询"):
    script = (
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); " + script
    )
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    result = run_windows(
        r"WindowsPowerShell\v1.0\powershell.exe",
        "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded,
    )
    return command_text(result, label, "utf-8-sig")


def is_admin():
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def signal_settings_window(name=SETTINGS_EVENT):
    import pywintypes
    import win32event

    try:
        event = win32event.OpenEvent(0x0002, False, name)  # EVENT_MODIFY_STATE
    except pywintypes.error as exc:
        if exc.winerror in (2, 5):  # Missing or inaccessible before UAC elevation.
            return False
        raise
    try:
        win32event.SetEvent(event)
        return True
    finally:
        event.Close()


def retire_source_tray(source_file, recovery_file):
    """Let a same-directory source installation exit before the packaged tray starts."""
    import psutil
    import pywintypes
    import win32api
    import win32con
    import win32gui
    import win32process

    candidates = {}

    def inspect_window(hwnd, _extra):
        try:
            if not re.fullmatch(r"PureGuard[0-9]+SystemTrayIcon", win32gui.GetClassName(hwnd)):
                return True
            thread_id, pid = win32process.GetWindowThreadProcessId(hwnd)
            if pid in candidates or pid == os.getpid():
                return True
            process = psutil.Process(pid)
            args = process.cmdline()
            if (
                len(args) >= 2
                and Path(process.exe()).name.lower() in {"python.exe", "pythonw.exe"}
                and Path(args[1]).resolve() == source_file
                and args[2:] in ([], ["--settings"], ["--settings-help"])
            ):
                candidates[pid] = (process, thread_id)
        except (OSError, psutil.Error, pywintypes.error):
            pass  # A different tray may disappear or be inaccessible during enumeration.
        return True

    win32gui.EnumWindows(inspect_window, None)
    if not candidates:
        return
    if len(candidates) != 1 or recovery_file.exists():
        raise RuntimeError("旧版 PureGuard 仍在使用。请在其托盘菜单退出并清理，再打开新版本。")
    process, thread_id = next(iter(candidates.values()))
    try:
        if process.is_running():
            win32api.PostThreadMessage(thread_id, win32con.WM_QUIT, 0, 0)
            process.wait(timeout=12)
    except psutil.NoSuchProcess:
        pass
    except (psutil.TimeoutExpired, pywintypes.error) as exc:
        raise RuntimeError("旧版 PureGuard 未能退出。请从托盘退出旧版后重新打开。") from exc



def entry_command(*args):
    if getattr(sys, "frozen", False):
        return [sys.executable, *args]
    return [sys.executable, str(Path(__file__).with_name("main.py")), *args]


def elevate(command):
    shell_execute = ctypes.windll.shell32.ShellExecuteW
    shell_execute.restype = ctypes.c_void_p
    result = shell_execute(
        None, "runas", command[0], subprocess.list2cmdline(command[1:]),
        str(Path(command[0]).parent), 1,
    )
    if int(result or 0) <= 32:
        raise RuntimeError(f"未取得管理员权限（UAC 返回 {result or 0}）。")


@contextmanager
def instance_lock(timeout_ms=0):
    import win32event

    handle = win32event.CreateMutex(None, False, MUTEX_NAME)
    try:
        result = win32event.WaitForSingleObject(handle, timeout_ms)
        if result not in (0, 0x80):
            raise RuntimeError("另一个 PureGuard 或防火墙验收进程正在运行。")
        try:
            yield
        finally:
            win32event.ReleaseMutex(handle)
    finally:
        handle.Close()


class StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        *((name, wintypes.DWORD) for name in (
            "dwX", "dwY", "dwXSize", "dwYSize", "dwXCountChars", "dwYCountChars",
            "dwFillAttribute", "dwFlags",
        )),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class ProcessInfo(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD),
    ]


def start_desktop_app(exe, *arguments, cwd):
    """Start a GUI process with the interactive Explorer user's primary token."""
    import win32api
    import win32con
    import win32process
    import win32security

    get_shell = ctypes.windll.user32.GetShellWindow
    get_shell.restype = wintypes.HWND
    shell = get_shell()
    if not shell:
        raise RuntimeError("找不到交互式 Windows 桌面。")
    _, pid = win32process.GetWindowThreadProcessId(shell)
    process = win32api.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    try:
        access = win32con.TOKEN_QUERY | win32con.TOKEN_DUPLICATE
        token = win32security.OpenProcessToken(process, access)
        try:
            if win32security.GetTokenInformation(token, win32security.TokenElevation):
                raise RuntimeError("Windows 桌面已提权，无法以普通用户权限启动。")
            primary = win32security.DuplicateTokenEx(
                token, win32security.SecurityImpersonation, win32con.MAXIMUM_ALLOWED,
                win32security.TokenPrimary, None,
            )
            try:
                startup = StartupInfo(cb=ctypes.sizeof(StartupInfo), lpDesktop=r"winsta0\default")
                info = ProcessInfo()
                command = ctypes.create_unicode_buffer(subprocess.list2cmdline([str(exe), *arguments]))
                create = ctypes.WinDLL("advapi32", use_last_error=True).CreateProcessWithTokenW
                create.argtypes = [
                    wintypes.HANDLE, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPWSTR,
                    wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
                    ctypes.POINTER(StartupInfo), ctypes.POINTER(ProcessInfo),
                ]
                create.restype = wintypes.BOOL
                if not create(
                    int(primary), 1, str(exe), command, 0, None, str(cwd),
                    ctypes.byref(startup), ctypes.byref(info),
                ):
                    raise ctypes.WinError(ctypes.get_last_error())
                win32api.CloseHandle(info.hThread)
                win32api.CloseHandle(info.hProcess)
            finally:
                primary.Close()
        finally:
            token.Close()
    finally:
        process.Close()
