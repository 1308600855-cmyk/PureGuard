import ctypes
import re
from ctypes import wintypes

from windows_runtime import command_text, run_windows


# Windows IDs and IANA examples from Unicode CLDR windowsZones.xml.
WINDOWS_ZONES = {
    "America/Adak": "Aleutian Standard Time",
    "Pacific/Honolulu": "Hawaiian Standard Time",
    "America/Anchorage": "Alaskan Standard Time",
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "America/Denver": "Mountain Standard Time",
    "America/Phoenix": "US Mountain Standard Time",
    "America/Chicago": "Central Standard Time",
    "America/Mexico_City": "Central Standard Time (Mexico)",
    "America/New_York": "Eastern Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Bogota": "SA Pacific Standard Time",
    "America/Halifax": "Atlantic Standard Time",
    "America/Sao_Paulo": "E. South America Standard Time",
    "America/Argentina/Buenos_Aires": "Argentina Standard Time",
    "America/Santiago": "Pacific SA Standard Time",
    "Europe/London": "GMT Standard Time",
    "Europe/Dublin": "GMT Standard Time",
    "Europe/Lisbon": "GMT Standard Time",
    "Europe/Paris": "Romance Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Berlin": "W. Europe Standard Time",
    "Europe/Madrid": "Romance Standard Time",
    "Europe/Rome": "W. Europe Standard Time",
    "Europe/Warsaw": "Central European Standard Time",
    "Europe/Zurich": "W. Europe Standard Time",
    "Europe/Helsinki": "FLE Standard Time",
    "Europe/Athens": "GTB Standard Time",
    "Europe/Istanbul": "Turkey Standard Time",
    "Europe/Moscow": "Russian Standard Time",
    "Africa/Cairo": "Egypt Standard Time",
    "Africa/Johannesburg": "South Africa Standard Time",
    "Asia/Dubai": "Arabian Standard Time",
    "Asia/Kolkata": "India Standard Time",
    "Asia/Calcutta": "India Standard Time",
    "Asia/Bangkok": "SE Asia Standard Time",
    "Asia/Jakarta": "SE Asia Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Asia/Kuala_Lumpur": "Singapore Standard Time",
    "Asia/Manila": "Singapore Standard Time",
    "Asia/Shanghai": "China Standard Time",
    "Asia/Hong_Kong": "China Standard Time",
    "Asia/Taipei": "Taipei Standard Time",
    "Asia/Seoul": "Korea Standard Time",
    "Asia/Tokyo": "Tokyo Standard Time",
    "Australia/Perth": "W. Australia Standard Time",
    "Australia/Adelaide": "Cen. Australia Standard Time",
    "Australia/Brisbane": "E. Australia Standard Time",
    "Australia/Sydney": "AUS Eastern Standard Time",
    "Australia/Melbourne": "AUS Eastern Standard Time",
    "Pacific/Auckland": "New Zealand Standard Time",
    "Etc/UTC": "UTC",
    "UTC": "UTC",
}

WINDOWS_ID = re.compile(r"[A-Za-z0-9() ._+\-]{1,128}")


class SystemTime(ctypes.Structure):
    _fields_ = [(name, wintypes.WORD) for name in (
        "year", "month", "day_of_week", "day", "hour", "minute", "second", "milliseconds",
    )]


class DynamicZone(ctypes.Structure):
    _fields_ = [
        ("bias", wintypes.LONG),
        ("standard_name", wintypes.WCHAR * 32),
        ("standard_date", SystemTime),
        ("standard_bias", wintypes.LONG),
        ("daylight_name", wintypes.WCHAR * 32),
        ("daylight_date", SystemTime),
        ("daylight_bias", wintypes.LONG),
        ("key", wintypes.WCHAR * 128),
        ("dst_disabled", ctypes.c_ubyte),
    ]


def current_zone():
    zone_id = command_text(run_windows("tzutil.exe", "/g"), "读取系统时区")
    info = DynamicZone()
    get_zone = ctypes.WinDLL("kernel32", use_last_error=True).GetDynamicTimeZoneInformation
    get_zone.argtypes = [ctypes.POINTER(DynamicZone)]
    get_zone.restype = wintypes.DWORD
    if get_zone(ctypes.byref(info)) == 0xFFFFFFFF:
        raise ctypes.WinError(ctypes.get_last_error())
    if not WINDOWS_ID.fullmatch(zone_id):
        raise RuntimeError("Windows 返回了不受支持的时区 ID。")
    if info.dst_disabled and not zone_id.casefold().endswith("_dstoff"):
        return zone_id + "_dstoff"
    return zone_id


def set_zone(zone):
    if not isinstance(zone, str) or not WINDOWS_ID.fullmatch(zone):
        raise ValueError("无效的 Windows 时区 ID。")
    command_text(run_windows("tzutil.exe", "/s", zone), "设置系统时区")


def align(iana_zone, journal):
    target = WINDOWS_ZONES.get(iana_zone)
    if target is None:
        return False
    current = current_zone()
    if current.casefold() != target.casefold():
        if journal.original_zone is None:
            journal.update(original_zone=current)
        set_zone(target)
    return True


def restore(journal):
    if journal.original_zone is not None:
        if current_zone().casefold() != journal.original_zone.casefold():
            set_zone(journal.original_zone)
            if current_zone().casefold() != journal.original_zone.casefold():
                raise RuntimeError("Windows 时区恢复后与备份不符。恢复记录已保留。")
        journal.update(original_zone=None)
