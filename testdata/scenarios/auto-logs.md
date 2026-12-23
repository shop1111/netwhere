# 无 Clash API 的三内核自动发现实测

Windows x64，netwhere 0.8.0，sing-box 1.14.4、Xray 26.12.22、Mihomo 1.19.35。同一账户下用管理员权限启动三个内核和两个 ETW 采集进程，普通权限运行 curl、trace 和 WebView2 界面。三个内核均未开启 Clash API。内核自身已输出文件日志，**两个采集进程都没有传入日志或内核配置路径**。测试仅给固定的 HTTPS 目标添加 /32 TUN 路由，现有代理软件和 WLAN 默认路由保持原样。

## 验证结果

逐条交错发起 18 次请求，时间不重叠，均返回 HTTP 200 和 2,814 B 正文。实际 SOCKS5 节点在本机，接收转发的内核再经 WLAN 连接网站。验证的是接收应用连接的内核所选出站，以及中转是否发生。没有验证异地公网 IP、任意多跳、UDP 或 IPv6。

| 组 | 实际路径 | 预期 |
|---|---|---|
| D | sing-box TUN → 网站 | DIRECT |
| P | sing-box TUN → Xray 31321 → 网站 | via-x |
| X | Xray 31321 → 网站 | DIRECT |
| Y | Xray 31322 → sing-box 31323 → 网站 | relay-s |
| M | Mihomo 31327 → 网站 | DIRECT |
| N | Mihomo 31328 → Xray 31321 → 网站 | hop-x |
| B | curl 绑定 WLAN → 网站 | bypass，bound-off-tun |

先用 curl 源端口核对入站日志，再单独检查测试进程的 TCP Connect 事件。直连组只有内核到网站 443 的连接。转发组先由首个内核连接另一个内核的监听端口，接收端入站日志匹配这一跳的源端口，随后由接收端连接网站 443。绑定组没有相关内核连接。下表为实时 SQLite 记录，含 TLS 和 SOCKS 开销，各行分别和另一 ETW 会话的应用 TCP Send / Recv 字节和一致。两个会话共享 Windows 事件提供程序。

| 请求 | 源端口 | 入口 | 出口 | 上行 B | 下行 B |
|---|---:|---|---|---:|---:|
| D1 | 58426 | tun | DIRECT (core) | 733 | 8613 |
| P1 | 31324 | tun | via-x | 733 | 8584 |
| X1 | 53269 | proxy-port | DIRECT (core) | 747 | 8596 |
| B1 | 53271 | bypass | - | 733 | 8584 |
| Y1 | 53275 | proxy-port | relay-s | 747 | 8625 |
| M1 | 53278 | proxy-port | DIRECT (core) | 747 | 8625 |
| N1 | 53280 | proxy-port | hop-x | 747 | 8625 |
| P2 | 31325 | tun | via-x | 733 | 8613 |
| P3 | 31326 | tun | via-x | 733 | 8613 |
| Y2 | 53289 | proxy-port | relay-s | 747 | 8625 |
| B2 | 53297 | bypass | - | 733 | 8613 |
| X2 | 53299 | proxy-port | DIRECT (core) | 747 | 8596 |
| X3 | 53301 | proxy-port | DIRECT (core) | 747 | 8596 |
| Y3 | 53305 | proxy-port | relay-s | 747 | 8625 |
| D2 | 53313 | tun | DIRECT (core) | 733 | 8613 |
| D3 | 53325 | tun | DIRECT (core) | 733 | 8613 |
| N2 | 53327 | proxy-port | hop-x | 747 | 8596 |
| M2 | 53336 | proxy-port | DIRECT (core) | 747 | 8625 |

- 界面和采集器状态显示 Xray 11 条、sing-box 9 条、Mihomo 4 条决策。合计 24 条，包含 16 条应用连接和 8 条中转。另用普通权限的 WebView2 实例操作自动发现开关，核对设置保存和后台状态更新。
- 实时采集 18,874 个事件，独立录制 14,283 个事件，均无队列丢弃或 ETW 丢失。Shadow 解码比对 77,745 个字段，差异为 0。录制期间另有 2 次其他目标的路由查询失败。
- 停止 sing-box 后其日志来源消失，另外两项保持关联。16 秒后活动 TUN 为 0，第 19 次请求走 WLAN 成功，无绑定误报。三个内核和两个采集进程均正常退出，临时网卡和路由已清理。

## 离线复核

```powershell
netwhere verify testdata\scenarios\auto-logs.manifest.json
```

[实录节选](auto-logs.ndjson)仅保留 18 次应用连接、测试内核的 Connect 事件、路由和结构化决策。PID 和真实主机地址已替换。`scenario` 测试还移除所有日志决策再次重放，检查经过内核的连接是否恢复为未知，绑定绕过是否仍能识别。离线回放只验证归因和计量，进程发现和文件归属需在实机上验证。

## 管理员复测

1. 使用[双内核复测配置](local-exits.md#实机复测)，依次将 29911 至 29916 映射到 31321 至 31326，替换目标、网卡和物理地址。把 `log.output` 和 `log.access` 改为实验目录下 `sing.log` 和 `access.log` 的绝对路径。确认端口和地址段空闲。额外保存以下 `config.yaml`，JSON 格式可作为 YAML 读取。

```json
{
  "allow-lan": false,
  "bind-address": "127.0.0.1",
  "mode": "rule",
  "log-level": "info",
  "find-process-mode": "off",
  "listeners": [
    {
      "type": "socks",
      "name": "MD",
      "listen": "127.0.0.1",
      "port": 31327
    },
    {
      "type": "socks",
      "name": "MP",
      "listen": "127.0.0.1",
      "port": 31328
    }
  ],
  "proxies": [
    {
      "name": "hop-x",
      "type": "socks5",
      "server": "127.0.0.1",
      "port": 31321
    }
  ],
  "rules": [
    "IN-NAME,MP,hop-x",
    "MATCH,DIRECT"
  ],
  "interface-name": "WLAN"
}
```

2. 在实验目录分别用管理员终端启动三个内核。Mihomo 这一行在 cmd 中执行，使用原生文件重定向，按实际目录替换 `D:\lab`。由另一个程序读管道再代写文件无法通过文件归属校验。

```powershell
xray run -c "$PWD\xr.json"
sing-box run --disable-color -c "$PWD\sb.json"
```

```bat
mihomo.exe -d D:\lab > D:\lab\mihomo.log 2>&1
```

3. 新建 `data` 目录，`data\config.json` 写入 `{"controller":""}`。在两个管理员终端分别启动实时采集器和录制器。原始录制包含本机其他应用的数据，请留在本机。

```powershell
netwhered run --data-dir "$PWD\data"
netwhered record --no-controller --secs 120 --out raw.ndjson
```

4. 普通权限打开 `netwhere-ui.exe --data-dir "$PWD\data"` 和 `netwhere status --data-dir "$PWD\data"`。检查 API 已禁用，设置页出现三个来源。沿用[双内核示例](local-exits.md#实机复测)的 `$common`、`$url`、`$dir` 和 D/P/X/Y/B 命令，使用新端口。按上表顺序执行，P 组使用 31324、31325、31326。额外的 M 和 N 两组如下。

```powershell
netwhere trace --data-dir $dir -- curl.exe @common --noproxy invalid.local --proxy socks5://127.0.0.1:31327 $url
netwhere trace --data-dir $dir -- curl.exe @common --noproxy invalid.local --proxy socks5://127.0.0.1:31328 $url
```

5. 停止实验 sing-box，等待网卡刷新后重复一次 D。检查设置页来源、路由和诊断，执行 `netwhere stop --data-dir $dir`，结束另外两个测试内核，等待录制退出并核对临时路由已清理。
