# netwhere

**Windows 本机流量走向工具**：按程序记录流量从哪里出去、去了哪个节点、用了多少；没走代理时说明可能的原因。

**[下载 Windows x64 免编译版（ZIP）](https://github.com/shop1111/netwhere/releases/latest/download/netwhere-windows-x64.zip)** · [发布说明](https://github.com/shop1111/netwhere/releases/latest) · [SHA-256](https://github.com/shop1111/netwhere/releases/latest/download/netwhere-windows-x64.zip.sha256)

全部解压后双击 `demo.cmd` 即可离线体验。无需安装 MoonBit、Visual Studio 或 Node.js，也不需要管理员权限或代理软件。

- 通过 ETW 记录网络、DNS 和进程事件，包括短连接。只观测，不拦截、不抓包。
- 没有 Clash API 也能识别承载外网路由的 TUN。默认[自动发现 sing-box、Xray 和 Mihomo 的本地日志](#无-clash-api-时判断出口)，有匹配记录时区分内核直连、代理转发和绕过。
- 内核关闭 API 和文件日志时，自动[比对应用与内核的 TCP 连接](#没有-api-也没有日志时)，将可能直连和可能经代理分开展示。
- 每个结论标明可信程度（见[可信边界](#可信边界)）。
- 托盘图标和图形界面：今日流量、趋势、按应用 / 域名 / 节点逐级展开、待归类、规则和设置。
- MoonBit（native）编写，C 只用于调用 Windows API；界面是手写的 HTML/CSS/JS，跑在 WebView2 里。

## 快速开始

### 下载后直接体验

1. 下载上方 `netwhere-windows-x64.zip`，右键选择“全部解压”。保留文件夹内的四个程序、`builtin-rules.txt` 和 `testdata`。
2. 双击 `demo.cmd`。两个程序访问同一目标，`normal.exe` 显示 `tun/?`，表示已进入隧道、出口未知。`bound.exe` 显示 `bypass/-`，诊断为 `bound-off-tun`，表示源地址与隧道路由不符。
3. 按 `1` 查看三种代理内核的日志判定，按 `2` 查看缺少 API 和日志时的 TCP 推断，按 `3` 查询本机路由，按 `Q` 退出。前两项使用脱敏录制，第三项只读取本机路由表。整个演示不会安装采集器或向测试地址发包。

也可以在解压目录打开 PowerShell，逐条运行示例。可选的完整性校验使用 `Get-FileHash .\netwhere-windows-x64.zip -Algorithm SHA256`，在 ZIP 所在目录执行，结果应与上方 SHA-256 文件一致。

```powershell
$nw = (Resolve-Path .\netwhere.exe).Path
& $nw verify testdata\scenarios\no-api.manifest.json
& $nw replay testdata\scenarios\auto-logs.ndjson
& $nw path 1.1.1.1 --no-controller
```

### 查看本机实时流量（可选）

在解压目录的 PowerShell 中运行以下命令，确认一次 Windows 管理员授权。安装会注册采集任务并启动托盘，`--no-autostart` 会关闭登录自启。

```powershell
.\netwhere.exe install --no-autostart
.\netwhere.exe status
```

从开始菜单打开 **netwhere**，或右键托盘图标选择“打开 netwhere”。在浏览器访问一个网页，等待约 10 秒后查看“概览”和“明细”。界面使用 [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)，系统缺少时可安装 Evergreen 运行时。离线演示和命令行不依赖 WebView2。

退出托盘会停止采集。请保留解压目录，命令行不会加入 PATH。升级时从新版解压目录重新运行安装命令。卸载执行 `.\netwhere.exe uninstall`，默认保留账本。只运行离线演示时，删除解压目录即可。

### 从源码构建

Windows x64，需要 [MoonBit](https://www.moonbitlang.com/download/)（moonc ≥ 1.0.0-rc3）、Visual Studio Build Tools 的 C++ 桌面工作负载、Windows SDK 和 Node.js。首次构建需要联网下载依赖和 WebView2 SDK。

在 PowerShell 中运行以下命令。前两个示例无需安装采集器、管理员权限或代理软件。

```powershell
git clone https://github.com/shop1111/netwhere.git
Set-Location netwhere
moon update
moon build --target native --release
$nw = (Resolve-Path .\_build\native\release\build\shop1111\netwhere\cmd\netwhere\netwhere.exe).Path
& $nw verify testdata\scenarios\no-api.manifest.json
& $nw path 1.1.1.1 --no-controller
```

第一个示例回放[合成数据](testdata/scenarios/no-api.ndjson)。两条连接都去 `203.0.113.7:443`，目标路由相同。`normal.exe` 使用 TUN 地址，`bound.exe` 使用物理网卡地址。没有控制器记录，节点保持未知。

```text
PASS tun-source: normal.exe tun/? 4.0 KB
PASS physical-source: bound.exe bypass/- 4.0 KB

bypass causes:
  physical-source: bound.exe tcp 203.0.113.7:443 bound-off-tun (certain)
```

第二个示例只查本机路由，不向目标发送数据。`path` 显示网卡、源地址和预测入口。`--no-controller` 跳过控制器。想在自己的 TUN 环境做对照，可从 `Get-NetIPAddress -AddressFamily IPv4` 选取物理网卡的实际地址，替换下方的 `192.168.1.9`。

```powershell
& $nw path 1.1.1.1 --no-controller --local 192.168.1.9
& $nw install --no-autostart
& $nw trace -- curl.exe -4 --noproxy "*" --interface 192.168.1.9 --max-time 10 https://example.com/
```

`path` 预测给定源地址下的分类，不验证连通性。`trace` 观察实际进程，命令会发出请求。仅当目标路由指向 TUN 且源地址与已知 TUN 地址不符时才应出现 `bound-off-tun`。安装会弹 UAC，注册后台任务并启动托盘。升级时用新构建的程序重新运行 `install`。卸载可用 `& $nw uninstall`，默认保留账本。

## 使用

下文用 `netwhere` 简写 `& $nw`。安装不会修改 PATH。

```powershell
netwhere install                 # 安装采集进程、托盘和界面（弹一次 UAC），并打开"登录时启动"
netwhere status                  # 采集进程、代理内核、运行模式
netwhere start                   # 停止用 netwhere stop
netwhere pause                   # 暂停记账，恢复用 netwhere resume
netwhere autostart on            # 登录时启动托盘，关闭用 off
netwhere trace -- git push       # 在当前终端运行命令，报告其进程树的流量走向
netwhere report --7d --by node   # 按节点汇总，估算套餐消耗
netwhere unknown                 # 未归类的流量；用 classify 归类
netwhere export --csv --30d --out usage.csv
netwhere uninstall               # 另加 --purge 会清除数据
```

`trace` 示例（`testdata/scenarios/tun` 录制，TUN 模式下 `curl -6 --noproxy *`）：

```
process   destination                   entry   exit  up     down    conns  rule
curl.exe  tcp speed.cloudflare.com:443  bypass  -     697 B  4.8 MB  1

why it bypassed the core (candidate causes; "likely" depends on what the program does internally):
  tun-no-ipv6 (certain): TUN carries only IPv4; IPv6 traffic leaves through the physical adapter
      - destination tcp speed.cloudflare.com:443 ([2606:4700:7::da]) is IPv6
      - the TUN adapter has no global IPv6 address
```

出口列标记：`?` 进了内核但没关联到记录；`~` 多条记录出口不一致；`!` 长连接期间看到了内核快照但未关联到记录。

**托盘和界面**：托盘显示今日流量和采集状态，菜单里可以打开界面、暂停或恢复、切换"登录时启动"、退出。像普通应用一样：打开托盘就开始采集，从托盘退出就停止采集；"登录时启动"关掉后，登录时什么都不运行。界面窗口只在打开时运行，关掉后连同 WebView2 进程一起退出。

| 页面 | 内容 |
|---|---|
| 概览 | 总流量、套餐估算区间、五类走向（经节点 / 内核直连 / 出口未知 / 绕过 / 局域网）、TCP 出口推断、趋势图、应用排行、覆盖缺口 |
| 明细 | 按应用、域名、进程、节点、入口分组，点一行继续细分 |
| 节点与套餐 | 各节点流量、倍率（可改）、套餐消耗 |
| 待归类 | 未归类的进程和域名，一键归类为规则 |
| 规则 / 设置 | 用户规则；采集状态与启停、登录时启动、本地日志自动发现、Clash API 地址和密钥、保留天数、导出 CSV |

界面和命令行用同一套查询代码（`query` 包），数字一致。

## 统计口径

| 层 | 取值 | 依据 |
|---|---|---|
| 入口 | `proxy-port` / `tun` / `bypass`（有已知内核或活动 TUN，但走直连）/ `direct`（两者都未检测到）/ `lan` | 回环端口的监听者；本地地址是否为 TUN 单播地址；`GetBestRoute2` |
| 出口 | 节点 / `DIRECT` / `REJECT` / `?` / `~` | API 快照和日志，或带时间戳的本地内核决策 |
| 推断 | `DIRECT (inferred)` / `PROXY (inferred)` | Windows TCP 连接、收发长度和时间，不计作已确认出站 |

- 只记应用一侧的 socket；内核在回环和 TUN 上的流量是镜像，不重复计。字节数含 TLS 和 HTTP 开销。
- 域名：内核报告的 host > 本进程 DNS 应答 > 全机 DNS 应答。
- 歧义：多条记录出口一致时正常记账，不一致时标 `~`，不计入任何已知节点。
- 套餐估算：节点流量 × 倍率（`config.json` 或节点名里的 `2x` 等）；有 `?`/`~` 流量时给出上下限。
- 覆盖：按分钟记录采集进程是否在运行、内核连接是否断开、是否丢事件；`report` 末尾列出缺口。
- sing-box：默认不报告进程，只靠源端口和时间窗口关联；多行日志按连接 id 拼接，并从日志学到每个出站标签的类型；`/configs` 不报告 TUN 时使用 Windows 路由证据。

## 没有 API 也没有日志时

0.9.0 起，完整采集器默认尝试从 Windows ETW 推断已结束的短 TCP 连接。无需输入节点列表。工具只看连接元数据和长度，不读取请求正文或解密流量。优先采用内核决策，遇到互相冲突的决策不以推断覆盖。

打开 **概览 → TCP 出口推断**，查看按进程和中转地址汇总的前 10 项。有推断才显示此表。命令行 `netwhere report` 展示同类汇总，`trace` 显示单次请求的内核 PID、对端和收发轮次。若要排除控制器和日志输入，可在独立管理员终端运行第一条命令，其余在同一账户的普通 PowerShell 中运行。

```powershell
.\netwhered.exe run --no-controller --no-auto-logs --data-dir "$env:TEMP\nw-etw"

.\netwhere.exe trace --data-dir "$env:TEMP\nw-etw" -- curl.exe -4 --noproxy "*" -o NUL https://www.baidu.com/robots.txt
.\netwhere.exe report --data-dir "$env:TEMP\nw-etw" --today
.\netwhere.exe stop --data-dir "$env:TEMP\nw-etw"
```

| 显示 | 依据 |
|---|---|
| `DIRECT (inferred)` | 找到唯一的内核接收和出站连接，应用与外连双向收发序列一致。TUN 另要求目标 IP 和端口一致。SOCKS 入口没有原始目标，依据去掉握手后的流量推断，可信度较低 |
| `PROXY (inferred) 127.0.0.1:31521` | 观察到另一个本地代理内核接收了中转连接，并经独立出站连接转发了匹配的请求与响应。远端非回环连接只在出现可识别的 SOCKS5 握手长度序列并且后续数据吻合时推断 |
| `?` | 缺少完整证据、候选冲突或协议不支持。进入 TUN 本身不能证明用了代理 |
| `bypass / -` | 应用绕过内核。若绑定物理地址且默认路由指向 TUN，另显示 `bound-off-tun` |

**推断的边界。** 字节长度可能碰巧相同，观察到的中转地址也不等于订阅中的节点名或最终公网出口。当前只覆盖能观察到内核 Accept 的 TUN 栈或握手形状可识别的 SOCKS5 入口。需要两端完整的 TCP 开始和结束事件，至少 4 段交替收发，双向各至少 64 B，最多 64 段、30 秒。长连接在此前可能已有流量按未知写入，不回填历史。复用隧道、远程加密代理、UDP、纯用户态无镜像的 TUN 和密集并发可能保持未知。推断的字节仍归入“出口未知”，只影响套餐估计上限，不计入已确认节点。

[实机报告与配置](testdata/scenarios/tcp-evidence.md)包含三内核对照和复测方法。无需管理员权限即可重放 20 条脱敏实录。

```powershell
.\netwhere.exe verify testdata\scenarios\tcp-evidence.manifest.json
```

## 无 Clash API 时判断出口

同一个 TUN 能把部分请求直连，把另一些请求交给代理。netwhere 先用 Windows 事件判断连接有没有进入内核，再用内核的真实出站记录判断 DIRECT 或节点。

### 在图形界面查看

1. 使用同一 Windows 账户启动内核和采集器。打开 **设置 → 本地日志与出口识别**，保持默认的“自动发现”开启。已有兼容日志时，无需在 netwhere 填路径。只想用本地证据时，将 Clash API 地址清空并保存。
2. 发起新请求，在设置页查看内核、PID、文件名和决策条数。后台约每 2 秒检查进程，界面每 5 秒更新。命令行可用 `netwhere status`。一条请求可能产生多跳决策，条数不等于应用连接数。
3. 若显示未关联，展开“未关联时如何处理”。工具不会替你开启日志、改写代理配置或扫描整块硬盘。只把输出发到控制台或前端内存的内核需要先启用文件日志。修改配置后重启内核，再发起请求。

| 实测内核 | 自动发现的文件 | 判定方式 |
|---|---|---|
| sing-box | 启动 JSON 的 `log.output`，UTF-8，`level: info`、`timestamp: true`，关闭彩色输出 | 按连接 ID 拼接入站和出站，读取 `outbound/direct`、`outbound/socks` 等协议类型 |
| Xray | 启动 JSON 的 `log.access`，配置有带标签的出站 | 将 `accepted` 行的出站标签对应到 `outbounds[].protocol`。`freedom` 是直连，`socks` 等是代理 |
| Mihomo | 在启动目录参数、程序或配置目录中检查 `mihomo.log`、`clash.log`、`logs\latest.log` 和 `logs\mihomo.log` | 解析带时间戳的 `time="…" level=info msg="[TCP] … using …"` 文本，读取 DIRECT、REJECT 或节点名 |

只检查同一用户的已知内核进程。sing-box 和 Xray 需要单份本地标准 JSON（最多 8 MiB），推荐以绝对路径启动。相对路径按启动参数指定的目录或程序目录解析。合并配置、配置在启动后改变、日志文件由其他程序代写等情况可能无法关联。兼容进程名和相同日志格式的其他版本仍需在各自环境验证。

### 手动指定或停用

设置页可以随时关闭自动发现，也可在 `config.json` 写入 `"auto_logs": false`。独立的 `record` 默认也自动发现，不读取后台任务的开关。`run` 和 `record` 均支持 `--no-auto-logs` 强制禁用。`--no-controller` 只关闭 Clash API。

如需使用非标准路径，先确保日志文件已创建，再在管理员 PowerShell 中启动独立采集器。以下参数可组合使用，显式路径优先于同类内核的自动发现，只对本次启动有效。

```powershell
.\netwhered.exe run --data-dir "$env:TEMP\netwhere-lab" --no-controller --sing-box-log "D:\lab\sing.log"
.\netwhered.exe run --data-dir "$env:TEMP\netwhere-lab" --no-controller --xray-access "D:\lab\access.log" --xray-config "D:\lab\xray.json"
```

在同一用户的普通 PowerShell 中发起实际请求，结束后停止独立采集器。

```powershell
$dir = "$env:TEMP\netwhere-lab"
.\netwhere.exe status --data-dir $dir
.\netwhere.exe trace --data-dir $dir -- curl.exe -4 --noproxy "*" -o NUL https://www.baidu.com/robots.txt
# 如果 Xray 只开放 SOCKS 端口，请用实际端口替换 1080
.\netwhere.exe trace --data-dir $dir -- curl.exe -4 --noproxy invalid.local --proxy socks5://127.0.0.1:1080 -o NUL https://www.baidu.com/robots.txt
.\netwhere.exe stop --data-dir $dir
```

- `tun / DIRECT (core)` 表示内核收到连接后选择直连。`tun / via-x` 配合 `sing-box/socks` 表示选择名为 `via-x` 的 SOCKS 出站。`bypass / -` 表示应用绕过内核。`path` 只做路由预测，无法给出未来请求的出站决策。
- 本地日志与 ETW 按传输协议、源 IP、源端口和连接开始时间关联。允许日志比首个事件早 1 秒或晚 2 秒，以容纳整秒时间戳。TUN 还要求原始目标 IP 和端口一致。回环代理端口核对监听进程名，实时自动关联还要求监听 PID 与日志来源一致。同一标签可在不同内核对应不同协议。
- 只有可信日志才能作为证据。没有匹配证据、格式不支持、目标已改写且无法匹配时保留 `?`。冲突标 `~`，不计入已知节点。无日志和 API 时仍可检测 TUN 与物理网卡绕过，无法仅凭路由确定内核出站。
- 出口指接收应用连接的内核所选出站。它不能证明远端代理的公网 IP、后续多跳路径或请求成功。暂不解析 Xray 链式出站、动态配置或分片配置。手动指定配置后如有修改，需用实际生效的配置重启采集器。
- 自动发现时核对 PID、进程创建时间及进程是否持有日志文件。首次关联最多回看末尾 256 KiB，并按启动时间和匹配窗口过滤。手动指定时从文件末尾开始。只解析完整行，跳过大于 16 KiB 的行，轮转或截断重置解析状态。
- 来源状态只展示内核、PID、文件名和计数等摘要。`record` 保存结构化 `exit` 事件，不写入原始配置。录制可能包含域名、IP 和标签，请勿公开原始录制。

[三内核自动发现实测](testdata/scenarios/auto-logs.md)覆盖 8 条内核直连、8 条真实 SOCKS 转发和 2 条绑定 WLAN 绕过。[双内核手动路径实测](testdata/scenarios/local-exits.md)提供另一组对照。无需提权即可回放。

```powershell
.\netwhere.exe verify testdata\scenarios\auto-logs.manifest.json
.\netwhere.exe verify testdata\scenarios\local-exits.manifest.json
```

## 无 Clash API 的实机验证

Windows 管理员 ETW 采集和独立录制同时运行，sing-box 1.14.4 只给一个公网地址添加 /32 路由。普通权限下交错发起 8 次 HTTPS 请求。4 次默认连接匹配 sing-box 入站日志，4 次绑定 WLAN 都诊断为 `bound-off-tun`。每次实时账本与录制的上下行字节分别相等。见[测试过程和逐条结果](testdata/scenarios/singbox-tun-no-api.md)。

```powershell
& $nw verify testdata\scenarios\singbox-tun-no-api.manifest.json
```

要彻底关闭 Clash API，在界面的设置里清空地址并保存，或在配置文件中设置 `"controller": ""`。省略该字段仍会尝试 `127.0.0.1:9090`。禁用后不请求 `/configs` 或订阅 WebSocket，不把主动禁用计为连接中断。若没有完整采集器，禁用 API 后 `trace` 会在启动命令前报错。独立录制可使用 `netwhered record --no-controller --out FILE`。

## TUN 识别与复用

- 控制器明确报告 TUN 时，按设备名或地址匹配已启用的网卡。明确关闭时尊重该配置。
- 控制器不可达、超时或未描述 TUN 时，从 Windows 网卡类型、驱动和设备名筛选候选。用 [GetBestRoute2](https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-getbestroute2) 查询多个 IPv4、IPv6 地址，并从 [GetIpForwardTable2](https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-getipforwardtable2) 获取分流前缀，复查候选网卡是否真的被选中。单有虚拟网卡或低优先级路由不算。
- 采集器每 15 秒更新网卡和地址，清空目标路由缓存。同一目标的不同 socket 单独检查源地址。地址未知或缺少同地址族的 TUN 地址时，按路由判断，不推断绑定。已记录的连接保留首次判定。

MoonBit 应用可用 `moon add shop1111/netwhere`，在 `moon.pkg` 导入 `"shop1111/netwhere/route"`，用 `@route.detect_tun(None)` 获取活动网卡。集成记账时，把 `if_index`、`name`、`prefixes` 转为 `@ledger.TunInfo`，每次刷新调用 `engine.set_tun_adapters`。`engine.classify_path(source, peer)` 返回入口和是否偏离 TUN，目标路由由引擎的 `via_tun` 回调提供。传入的 CIDR 应保留主机位，如 `172.19.0.1/30`。

## 为什么没走代理

只给候选原因，并列出依据和确定程度：`certain` 由事实直接推出；`likely` 取决于程序内部行为；`undetermined` 只列事实。

| 原因 | 条件 | 程度 |
|---|---|---|
| `bound-off-tun` | 路由指向 TUN，但具体源地址与已知同地址族 TUN 地址均不匹配 | certain |
| `tun-no-ipv6` | TUN 开启，目的是 IPv6，TUN 无 IPv6 地址 | certain |
| `route-excluded` | TUN 开启，但路由不经 TUN | likely |
| `udp-not-proxied` | 只开系统代理，连接是 UDP | certain |
| `proxy-not-configured` | TUN、系统代理、代理变量都没有 | certain |
| `no-proxy-match` | 命中 `NO_PROXY` 或系统代理例外 | likely |
| `mixed-in-process` | 同进程其他连接走了代理 | likely |
| `no-proxy-config` | 开着系统代理，但程序环境里没有代理变量 | likely |
| `no-core` | 没有代理内核 | certain |

依据都在普通权限下读取：命令的环境变量、系统代理设置、git 配置、内核 `/configs` 与网卡表、路由。看不到命令行参数和程序自己的配置。

## 可信边界

| 层 | 内容 | 已验证 / 已知误差 |
|---|---|---|
| 测量 | socket 字节数、进程 | TDH 逐字段对照 103,671 个字段无差异；20 MB 下载与内核计数差约 1 KB |
| 判定 | 入口 | 5 份实录中 31 项通过，1 项下载超时，另测其重连事件；连接建立后的路由变化不追踪 |
| 关联 | 出口 | 每条连接标关联方式（快照 / 日志 / TCP 推断 / 歧义 / 未匹配）；`?`、`~` 单列 |
| 推断 | 绕过原因 | 只给候选和依据 |
| 估算 | 套餐消耗 | 给上下限；不含代理协议开销；倍率可能与机场计费不同 |
| 覆盖 | 缺口 | 有缺口时字节数是下限 |

看不到：采集进程启动前已有连接的早期字节（`trace` 不受影响）；WSL2 和虚拟机里的具体程序；DoH 下直连流量的域名。

## 架构

```
netwhered.exe（管理员，按需运行的计划任务）
  ETW → 记账引擎 → %ProgramData%\netwhere\ledger.db（每 10 秒）
  Clash API /connections + /logs（WebSocket）
        ▲ 读 ledger.db          │ 写 requests\*.json（trace / 暂停 / 恢复 / 停止）、config.json
netwhere.exe       命令行（普通权限）
netwhere-tray.exe  托盘（普通权限，常驻；HKCU\...\Run 里的"登录时启动"）
netwhere-ui.exe    界面（普通权限，打开时才运行；页面走 netwhere:// 自定义协议，不开端口）
```

只有采集进程提权；用户能写的只有请求 JSON 和 `config.json`，由 MoonBit 代码逐项校验；账本对用户只读。计划任务属于安装用户、不带触发器，所以普通权限的 `schtasks /Run` 就能启动它，不弹 UAC；"登录时启动"是托盘在 HKCU 下的 Run 值，开关也不用提权。停止走信箱请求，采集进程自己退出并清理 ETW 会话（返回 0，任务不会重启）。`trace` 的命令先挂起启动，采集进程确认后才恢复。没装采集进程时降级，只用 DNS 和内核数据。

## 包

| 包 | 后端 | 内容 |
|---|---|---|
| `netaddr`、`ledger`、`mihomo`、`rules`、`diagnose` | 全后端 | 地址规范化；记账引擎与回放；Clash API 解码（Mihomo、sing-box）；分类规则；绕过诊断 |
| `mailbox`、`config`、`report`、`installer`、`scenario` | 全后端 | 信箱协议、配置、输出、安装计划、场景校验 |
| `etw`、`route`、`sys`、`store`、`mihomo/client` | native | ETW、IP Helper、进程、SQLite、WebSocket |
| `control`、`query` | native | 采集进程的启停与状态、自启开关、配置读写；报表聚合（命令行和界面共用） |

安装后开始菜单里有 netwhere：托盘没在运行时打开它会启动托盘、开始采集并打开窗口；托盘在运行时打开它只打开窗口。登录时自启只出现托盘图标。界面的运行记录在 `%LOCALAPPDATA%\netwhere\ui.log`。

托盘和界面在 workspace 里的另一个模块 `gui/`（`shop1111/netwhere-gui`，不发布），依赖 [`justjavac/tray`](https://mooncakes.io/docs/justjavac/tray) 和 [`Nanaloveyuki/moonview`](https://mooncakes.io/docs/Nanaloveyuki/moonview)；发布到 Mooncakes 的库本身不带这些依赖。

Mooncakes：[`shop1111/netwhere`](https://mooncakes.io/docs/shop1111/netwhere)。

## 开发

```powershell
moon test --target native
moon build --target native --release
python -I scripts\package_windows.py
```

最后一条命令将程序、规则、离线样例和许可证打包到 `_build\dist\netwhere-windows-x64.zip`，解压到临时目录验证演示及 5 组共 62 条场景，并生成同名 `.sha256` 文件。

需要 moonc ≥ 1.0.0-rc3 和 MSVC；构建界面还需要 Node.js（moonview 的 prebuild 从 nuget.org 下载并校验 WebView2 SDK），并且 PATH 里 Windows 自带的 `tar.exe` 要排在 Git 的 tar 前面。

改了 `gui/netwhere-ui/web/` 下的页面后运行 `python -I scripts\embed_web.py` 重新内嵌；调试时 `netwhere-ui.exe --web gui\netwhere-ui\web` 直接读这个目录，不用重新编译。

录制回放样例（每次弹一次 UAC，命令在当前终端环境里运行）：

```powershell
.\scripts\record-scenarios.ps1 -Mode system-proxy   # 或 tun；sing-box 用 -Mode singbox -Controller -ProxyPort
netwhere verify testdata\raw\tun.manifest.json
python -I scripts\sanitize_recording.py testdata\raw\tun.manifest.json testdata\scenarios
```

内置规则由 `cmd/rules-import` 从 v2fly/domain-list-community@777d056 生成（52 个应用、8,967 条）。

## 状态

- Windows CI 跑 fmt、check、test、info、release 构建、离线示例、ZIP 解压运行及内嵌页面校验。
- 实机录制（脱敏后在 `testdata/scenarios/`，`moon test` 回放）：FlClash 系统代理两份、TUN 一份，sing-box 1.14.4 代理端口和 TUN 各一份，ETW 丢事件均为 0。`tun` 中 `curl-bound-physical` 当时退出码为 28，`verify` 跳过下载量检查。`cmd/netwhered/tun_wbtest.mbt` 用这份录制的重连事件和网卡信息测试实时分类代码，另有两项无控制器合成样例。
- 常驻开销（2 小时）：私有内存 6.6–8.6 MB，CPU 平均 0.52% 单核，31 万事件零丢失。
- 托盘常驻私有内存约 2 MB；界面打开时整组进程（窗口加 WebView2）私有内存约 170 MB，关闭后 0.2 秒内全部退出。
- 还没做：24 小时连续运行。

## 已知限制

- 只支持 Windows。Xray 可结合带出站标签的访问日志和对应配置识别出口。没有匹配日志时，部分短 TCP 连接仍可给出推断。V2Ray 仅提供入口信息。
- Windows 路由只能确定隧道入口，无法证明归属哪个内核。多个 VPN 并存、仅有私网分流、设备类型无法识别、网卡刚切换或多个网卡地址相同时可能漏判或误判。`bound-off-tun` 描述源地址与路由的矛盾，无法证明程序调用过哪个绑定 API。
- 降级 `trace` 按进程名筛选内核记录，sing-box 不查进程时看不到。
- 降级模式看不到直连流量。

## 许可

项目采用 [Apache-2.0](LICENSE)。内置规则数据来自 [v2fly/domain-list-community@777d056](https://github.com/v2fly/domain-list-community/tree/777d056)，保留[原 MIT 许可和版权声明](rules/LICENSE.v2fly)。
