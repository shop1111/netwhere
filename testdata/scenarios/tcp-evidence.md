# 关闭 API 和内核日志的管理员实测

2026-12-24，Windows x64，netwhere 0.9.0。管理员权限运行 sing-box 1.14.4、Xray 26.12.22、Mihomo 1.19.35 和两个 ETW 会话。普通用户运行 curl、trace 和 WebView2 界面。三个实验内核不配置控制器，关闭连接日志并丢弃控制台输出。两个 netwhered 进程均指定 `--no-controller --no-auto-logs`，未传任何日志路径。来源状态为空，独立录制没有控制器、日志或 `exit` 决策事件。

## 核对方法

- sing-box mixed TUN 只接管一个 HTTPS 目标的 /32 路由。WLAN 仍是默认网卡。对同一 IP、同一 URL 交错发起请求，各请求不重叠。用内核启动规则预先指定走向，再按 curl 源端口、应用 PID 和时间范围检查独立录制中的真实 TCP Connect 及两端字节。
- D 组是 TUN 直连。P 组通过源端口规则交给 Xray。X 和 Y 分别由 Xray 直连、转发到 sing-box。M、N 和 E 分别由 Mihomo 直连、经 SOCKS5 到 Xray、经 Shadowsocks 到 sing-box。B 组显式绑定物理 WLAN 地址，未观察到对应的内核外连。
- 直连组只有接收请求的内核到网站 443 的连接。中转组先有首个内核到中转地址的连接，再由接收端连接目标 443。中转节点均运行在本机，最终走同一 WLAN。E 组可以看到加密两端的套接字，不能据此推断只有一端可见的远程加密节点。
- 对照的两个会话共享 Windows 事件提供程序。20 条请求均返回 HTTP 200，正文 2,814 B。实时 SQLite `trace_flows` 的每行收发字节等于另一会话对应应用的 Send 和 Recv 之和，含协议开销。按进程、推断出口和地址汇总的 usage 与 trace 也一致。

## 最终结果

8 条内核直连，8 条 SOCKS5 转发，2 条 Shadowsocks 转发，2 条绑定 WLAN 绕过。下表中标记 inferred 的结果始终是推断。样本量和流量形态有限，不能将本组命中率外推到其他网络。

| 请求 | 源端口 | 入口 | 出口 | 上行 B | 下行 B |
|---|---:|---|---|---:|---:|
| D1 | 55729 | tun | DIRECT (inferred) | 733 | 8584 |
| P1 | 31524 | tun | PROXY (inferred) 127.0.0.1:31521 | 733 | 8613 |
| X1 | 55738 | proxy-port | DIRECT (inferred) | 747 | 8625 |
| B1 | 55770 | bypass | - | 733 | 8584 |
| Y1 | 55847 | proxy-port | PROXY (inferred) 127.0.0.1:31523 | 747 | 8625 |
| M1 | 55851 | proxy-port | DIRECT (inferred) | 747 | 8625 |
| N1 | 55855 | proxy-port | PROXY (inferred) 127.0.0.1:31521 | 747 | 8625 |
| E1 | 55858 | proxy-port | PROXY (inferred) 127.0.0.1:31529 | 747 | 8625 |
| P2 | 31525 | tun | PROXY (inferred) 127.0.0.1:31521 | 733 | 8584 |
| P3 | 31526 | tun | PROXY (inferred) 127.0.0.1:31521 | 733 | 8584 |
| Y2 | 55871 | proxy-port | PROXY (inferred) 127.0.0.1:31523 | 747 | 8625 |
| B2 | 55875 | bypass | - | 733 | 8613 |
| X2 | 54816 | proxy-port | DIRECT (inferred) | 747 | 8625 |
| X3 | 54826 | proxy-port | DIRECT (inferred) | 747 | 8625 |
| Y3 | 54832 | proxy-port | PROXY (inferred) 127.0.0.1:31523 | 747 | 8596 |
| D2 | 54839 | tun | DIRECT (inferred) | 733 | 8584 |
| D3 | 54846 | tun | DIRECT (inferred) | 733 | 8613 |
| N2 | 54850 | proxy-port | PROXY (inferred) 127.0.0.1:31521 | 747 | 8625 |
| M2 | 57803 | proxy-port | DIRECT (inferred) | 747 | 8625 |
| E2 | 57805 | proxy-port | PROXY (inferred) 127.0.0.1:31529 | 747 | 8625 |

实时采集 20,522 个事件，录制 15,710 个事件，均无 ETW 丢失和队列丢弃。录制的 Shadow 解码比对 87,231 个字段，无差异。另有 2 次其他目标路由查询失败。停止 sing-box 并等待 16 秒后，活动 TUN 为 0，第 21 次请求走 WLAN 成功，未报绑定绕过。三个内核和两个采集器退出码均为 0。检查完毕后无实验网卡、进程和 ETW 会话残留。

第一轮 18 条中，Xray 的一条直连在 trace 返回时仍显示未知，稍后的 usage 和完整录制回放均显示直连。原等待条件只检查了应用进程。现对未决的双向 TCP 连接额外刷新 ETW，并在命令结束 3.5 秒内继续等待推断证据，仍受原有 5 秒收尾上限限制。上表为修复后的第二轮结果。

## 离线回放

```powershell
netwhere verify testdata\scenarios\tcp-evidence.manifest.json
```

[实录节选](tcp-evidence.ndjson)包含 994 条 TCP 事件、目标路由和进程 / 监听器映射。仅保留测试应用和测试内核，替换 PID、物理网卡地址和网站地址。测试另外删除中转后的出站事件或全部内核事件，检查证据不足时出口保持未知。重放不会变更本机代理或路由。

## 实机复测

1. 参考[三内核搭建方法](auto-logs.md#管理员复测)，把 31321 至 31328 依次换成 31521 至 31528。使用可直连的当前 IPv4 和本机物理接口，核对实验网段和端口 31521 至 31530 无冲突。测试监听只绑定回环地址。以下新增的两处 `LAB_PASSWORD` 换成同一临时值。
2. sing-box 的 `log` 替换为 `{"disabled":true}`，Xray 的 `log` 替换为 `{"access":"none","error":"none","loglevel":"none"}`，Mihomo 使用 `"log-level":"silent"`。在 sing-box 的 `inbounds` 追加以下对象。

```json
{"type":"shadowsocks","tag":"ss","listen":"127.0.0.1","listen_port":31529,"method":"aes-128-gcm","password":"LAB_PASSWORD","network":"tcp"}
```

3. 将以下对象分别追加到 Mihomo 的 `listeners` 和 `proxies`。在 `rules` 首位插入 `"IN-NAME,ME,ss-hop"`。

```json
{"type":"socks","name":"ME","listen":"127.0.0.1","port":31530}
```

```json
{"name":"ss-hop","type":"ss","server":"127.0.0.1","port":31529,"cipher":"aes-128-gcm","password":"LAB_PASSWORD"}
```

4. 管理员终端分别启动三个内核，Mihomo 使用 `mihomo.exe -d "$PWD"`，不重定向到日志文件。在新的 `data\config.json` 写入 `{"controller":"","auto_logs":false}`。以下两个管理员终端与内核使用同一 Windows 账户。原始 ETW 录制可能包含本机其他进程的网络信息，请只留在本机。

```powershell
netwhered run --no-controller --no-auto-logs --data-dir "$PWD\data"
netwhered record --no-controller --no-auto-logs --secs 122 --out raw.ndjson
```

5. 使用上一组示例的 `$common`、`$url`、`$dir` 和普通权限 trace 命令，按表格顺序请求。P 组依次用 31524、31525、31526。E 组用以下命令。

```powershell
netwhere trace --data-dir $dir -- curl.exe @common --noproxy invalid.local --proxy socks5://127.0.0.1:31530 $url
netwhere report --data-dir $dir --today
```

6. 在图形界面概览查看 TCP 出口推断，核对应用与中转地址。结束实验 sing-box，等待网卡刷新后重复 D，确认没有绑定误报。执行 `netwhere stop --data-dir $dir` 并停止其他实验内核，等待录制器退出，检查分流路由与实验网卡已清理。
