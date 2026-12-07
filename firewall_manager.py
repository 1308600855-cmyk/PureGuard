import ipaddress
import json
import os
import re
import uuid
from dataclasses import dataclass

from windows_runtime import command_text, powershell, run_windows


PREFIX = "PureGuard_"
OWNED_NAME = re.compile(r"PureGuard_[0-9a-f]{32}_(4|6)_(TCP|UDP)_[0-9]+")
RANGES = {
    4: "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255",
    6: "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
}


@dataclass(frozen=True)
class Rule:
    name: str
    program: str
    protocol: str
    remote: str


def build_rules(exes):
    session = uuid.uuid4().hex
    return [
        Rule(f"{PREFIX}{session}_{family}_{protocol}_{index}", str(exe), protocol, remote)
        for index, exe in enumerate(exes)
        for family, remote in RANGES.items()
        for protocol in ("TCP", "UDP")
    ]


def _query(names, store):
    if not names:
        return []
    if not all(isinstance(name, str) and OWNED_NAME.fullmatch(name) for name in names):
        raise ValueError("清理记录包含无效的 PureGuard 规则名称。")
    literals = ",".join(f"'{name}'" for name in names)
    script = (
        f"$store='{store}'; $names=@({literals}); "
        "$matches=@(Get-NetFirewallRule -PolicyStore $store | "
        "Where-Object { $names -ccontains $_.DisplayName }); "
    )
    if store == "ActiveStore":
        script += (
            "$result=@(foreach ($rule in $matches) { "
            "$app=Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule; "
            "$addr=Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule; "
            "$port=Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule; "
            "[pscustomobject]@{ name=$rule.DisplayName; enabled=[string]$rule.Enabled; "
            "direction=[string]$rule.Direction; action=[string]$rule.Action; "
            "profile=[string]$rule.Profile; program=$app.Program; "
            "protocol=[string]$port.Protocol; remote=@($addr.RemoteAddress) } }); "
        )
    else:
        script += "$result=@($matches | ForEach-Object { $_.DisplayName }); "
    return json.loads(powershell(script + "ConvertTo-Json -InputObject $result -Depth 4 -Compress"))


def _address_intervals(items):
    intervals = []
    for item in (value.strip() for group in items for value in group.split(",")):
        if "-" in item:
            first, last = map(ipaddress.ip_address, item.split("-", 1))
        else:
            network = ipaddress.ip_network(item, strict=False)
            first, last = network.network_address, network.broadcast_address
        intervals.append((first.version, int(first), int(last)))
    merged = []
    for version, first, last in sorted(intervals):
        if merged and merged[-1][0] == version and merged[-1][2] + 1 >= first:
            _, start, end = merged.pop()
            merged.append((version, start, max(end, last)))
        else:
            merged.append((version, first, last))
    return merged


def _check_profiles():
    raw = powershell(
        "$profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { "
        "[pscustomobject]@{ name=$_.Name; enabled=[string]$_.Enabled } }); "
        "ConvertTo-Json -InputObject $profiles -Compress"
    )
    profiles = {item["name"]: item["enabled"] for item in json.loads(raw)}
    disabled = [name for name in ("Domain", "Private", "Public") if profiles.get(name) != "True"]
    if disabled:
        raise RuntimeError(f"Windows 防火墙配置文件未启用或不可读：{', '.join(disabled)}")


def verify_active(rules):
    observed = _query([rule.name for rule in rules], "ActiveStore")
    if len(observed) != len(rules):
        raise RuntimeError("Windows 当前有效策略中的 PureGuard 规则数量不符。")
    by_name = {item["name"]: item for item in observed}
    for rule in rules:
        item = by_name.get(rule.name)
        protocols = {"TCP": {"TCP", "6"}, "UDP": {"UDP", "17"}}
        if (
            not item
            or item["enabled"] != "True"
            or item["direction"] != "Outbound"
            or item["action"] != "Block"
            or (item["profile"] != "Any"
                and {part.strip() for part in item["profile"].split(",")} != {"Domain", "Private", "Public"})
            or not item["program"]
            or os.path.normcase(item["program"]) != os.path.normcase(rule.program)
            or item["protocol"].upper() not in protocols[rule.protocol]
            or _address_intervals(item["remote"]) != _address_intervals(rule.remote.split(","))
        ):
            raise RuntimeError(f"Windows 当前有效策略中的规则内容不符：{rule.name}")


def apply_rules(rules, journal):
    if not rules:
        raise ValueError("请先在 target_exes 中填写需要保护的程序。")
    missing = sorted({rule.program for rule in rules if not os.path.isfile(rule.program)})
    if missing:
        raise ValueError("找不到目标程序：" + "、".join(missing))
    if journal.rule_names:
        raise RuntimeError("请先清理上一次的防火墙规则。")
    _check_profiles()
    journal.update(rule_names=[rule.name for rule in rules])
    for rule in rules:
        result = run_windows(
            "netsh.exe", "advfirewall", "firewall", "add", "rule",
            f"name={rule.name}", "dir=out", "action=block", "enable=yes", "profile=any",
            f"program={rule.program}", f"protocol={rule.protocol}", f"remoteip={rule.remote}",
        )
        command_text(result, f"添加 {rule.name}")
    verify_active(rules)


def clear_all_rules(journal):
    """Remove the exact PureGuard rules recorded before the first rule was created."""
    names = journal.rule_names
    if not names:
        return
    for name in set(_query(names, "PersistentStore")):
        run_windows("netsh.exe", "advfirewall", "firewall", "delete", "rule",
                    f"name={name}", "dir=out")
    if _query(names, "PersistentStore") or _query(names, "ActiveStore"):
        raise RuntimeError("部分 PureGuard 防火墙规则仍然存在。恢复记录已保留。")
    journal.update(rule_names=[])
