# PureGuard

**给 各种Agent 加一道网络波动保护**

PureGuard 在 Windows 本机运行，无需虚拟机。一键开启监测，发现断连或出口变化时可提醒并按名单关闭指定程序。也可以用 Windows 防火墙限制指定应用的直连流量。

适合在 Windows 上使用 Gemini、Antigravity、Codex 等工具的用户。使用网页版 Gemini 时，可以将承载它的浏览器加入名单；自动关闭按 EXE 匹配，会影响该浏览器的其他窗口。联网监控和防火墙防护可以单独使用。

## 能做什么

| 功能 | 行为 |
| --- | --- |
| 代理监测 | 通过指定的本机 SOCKS5h 端口检测出口 IP、国家和时区。IPv4 和 IPv6 各自比较，正常交替不触发跳转警报。 |
| 应用级防护 | 按完整 EXE 路径创建 Windows 防火墙出站规则，阻断这些程序的非回环 TCP/UDP。其他程序继续使用自己的网络设置。 |
| 断连提醒 | 单次探测异常先显示状态。连续两次连接检测失败后，按设置提醒或执行自动关闭。 |
| 定时关闭 | 只处理已保存的自动关闭名单。可设置小时或分钟、查看剩余时间、随时取消。 |
| 独立 Firefox | 用单独的 Firefox 配置目录启动，使用本机 SOCKS5 代理和远程 DNS。 |
| 时区对齐 | 按已识别的出口时区调整 Windows 时区，关闭功能或退出时恢复。 |

## 快速开始

1. 打开已有代理客户端，找到它的本地 SOCKS5 或混合代理端口。示例配置使用 `127.0.0.1:7890`，请以实际端口为准。
2. 启动 PureGuard，在托盘右击图标并选择「设置…」。「代理与监控」可以先测试代理，再保存配置。
3. 要使用应用级防护，在「目标应用与 Firefox」选中需要防护的 EXE。先确认这些应用各自已经配置代理，再开启「纯净防护（Windows 防火墙阻断直连）」。
4. 要定时关闭程序，在「变动预警与自动关闭」保存目标名单，再到「定时关闭」输入时长并点击「开始倒计时」。例如，设为 **3 小时**。到点只结束名单里仍在运行的进程。
5. 可以关闭设置窗口并保留托盘运行。需要结束 PureGuard 时，从托盘选择「退出并清理所有规则」。

定时关闭按完整可执行文件路径匹配进程。未保存的内容可能随进程结束而丢失。关闭设置窗口后定时继续，退出 PureGuard 会取消定时。

## 需要了解的范围

- PureGuard 使用已有代理，系统代理设置保持原样。出口探测结果来自探测请求。同一代理如果按域名或应用分流，其他程序实际看到的出口可能不同。
- 开启防火墙防护需要管理员权限、启用 Windows 防火墙并允许本地规则生效。规则只匹配配置的 EXE，辅助进程或通过本地转发程序发出的流量取决于对应的进程和规则。
- 自动时区对齐会改变整台 Windows 的时区，可按需开启。
- 从托盘正常退出会清理 PureGuard 创建的规则并恢复时区。若启动时发现恢复记录，程序会先尝试清理。请保留 `.pureguard-state.json`，直到恢复完成。

<!-- app-help-end -->

## 从源码运行

使用 Windows、Python 3.10 或更新版本以及 PowerShell。

```powershell
Copy-Item config.example.json config.json
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py --settings
```

配置也可以在设置窗口编辑。模板里的程序名单为空，添加你实际需要监控或防护的 EXE。

## 验证与打包

```powershell
.\.venv\Scripts\python.exe verify_setup.py
.\.venv\Scripts\python.exe verify_setup.py --proxy
```

离线验证覆盖规则范围与恢复、代理备用路径、独立 Firefox 配置、网络变化处理和定时名单。实时防火墙验证需要先退出正在运行的 PureGuard，再从管理员 PowerShell 执行 `verify_setup.py --firewall`。

```powershell
.\.venv\Scripts\python.exe -m pip install "pyinstaller>=6.9,<7"
.\.venv\Scripts\python.exe -m PyInstaller --clean --onefile --noconsole --uac-admin --name PureGuard --icon PureGuard.ico --add-data "PureGuard.ico:." --add-data "README.md:." --hidden-import pystray._win32 main.py
Copy-Item config.example.json dist/config.json
```

打包后从 `dist\PureGuard.exe --settings` 打开设置。需要单独尝试恢复时，可运行 `PureGuard.exe --recover`。
