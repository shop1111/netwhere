# sing-box TUN 无控制器实测

2026-12-22 在 Windows x64 上使用 [sing-box 1.14.4](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4)、curl 8.23.0、moonc 1.0.0-rc1。sing-box、netwhered run、netwhered record 在管理员权限下运行，trace 和 curl 在普通权限终端运行。机器上的 FlClash 保持运行，默认出口为 WLAN，原来未开 TUN。

sing-box 没有配置 Clash API。实时采集器使用独立配置 `{"controller":""}`，录制器指定 `--no-controller`。无连接快照或内核日志输入，sing-box 的本地日志只用于事后对照。

## 可复查的结果

测试网卡 nwlab0 的类型为 53，描述为 sing-tun Tunnel。目标只有一条 /32 分流路由，系统默认路由仍在 WLAN。`netwhere path` 识别 1 个活动 TUN。A 组不绑定源地址，B 组使用 `curl.exe --interface` 指定 WLAN 的实际 IPv4 地址。每次访问固定 IP 的同一个 HTTPS 目标，均返回 200 和 2814 字节正文。

| 次序 | curl 源端口 | sing-box 入站连接 ID | 实时入口 | bound_off_tun | 上行 B | 下行 B |
|---|---:|---|---|---:|---:|---:|
| A1 | 55231 | 1407937737 | tun | 0 | 733 | 8584 |
| B1 | 55233 | 无 | bypass | 1 | 733 | 8613 |
| B2 | 55236 | 无 | bypass | 1 | 733 | 8584 |
| A2 | 60790 | 3334009220 | tun | 0 | 733 | 8584 |
| B3 | 59093 | 无 | bypass | 1 | 733 | 8584 |
| A3 | 62688 | 765223415 | tun | 0 | 733 | 8613 |
| A4 | 49963 | 110313699 | tun | 0 | 733 | 8584 |
| B4 | 53684 | 无 | bypass | 1 | 733 | 8613 |

- 每条连接按 PID、源地址、端口、目标匹配 ETW 录制。表内是实时 SQLite `trace_flows` 数据，逐条与独立录制中的 TCP Send / Recv 字节和一致。包含 TLS 等开销。两条采集路径共用 Windows ETW 提供程序。
- A 组源地址是 TUN 的 `172.29.197.1`，四个源端口均可在 sing-box 的入站记录中找到，同一连接 ID 有对应的 direct 出站。netwhere 只看到入口，出口保持 `?`。B 组使用 WLAN 源地址，均未在 sing-box 中出现，仅此组报告 `bound-off-tun`。
- 采集器共观察 20195 个事件。独立录制器在较短时段内观察 14817 个事件，Shadow 解码对照 85683 个字段，没有差异。两边 ETW 丢失和队列丢弃均为零。录制器有 3 次其他目标路由查询失败，测试目标的路由查询成功。
- 停止 sing-box 后等待一次网卡刷新。活动 TUN 变为 0，同一目标重新走 WLAN，未绑定的第九次请求成功，`bound_off_tun=0`。由于仍有其他已识别的代理内核进程，trace 入口为 `bypass`。采集器、录制器和 sing-box 均以 0 退出。
- 早期轮次发现 PID 复用导致父进程误判，以及短连接尾部事件晚到导致追踪结果不全。修复后用上表的 8 次请求复测。最终样本未再次观察到这 8 个 curl PID 在录制窗口内重复启动。PID 复用另由单元测试覆盖。

## 离线回放

```powershell
moon run cmd/netwhere --target native -- verify testdata/scenarios/singbox-tun-no-api.manifest.json
moon test scenario --target native
```

[录制节选](singbox-tun-no-api.ndjson)只保留这 8 条 curl 连接及目标路由。保留相对时间、源端口、事件类型和大小，替换 PID、物理地址及目的地址，精简进程表。`203.0.113.7` 是脱敏后的文档地址。回放使用记录的路由事实，不会在当前机器创建 TUN。单元测试还断言每条连接的字节数和诊断。

## 实机复测步骤

1. 选择物理网络能直连的 HTTPS 站点，固定一个 IPv4 地址。取得实际物理网卡名和 IPv4 地址。确保测试 TUN 地址段与本机其他网络不冲突。此次使用 `www.baidu.com/robots.txt`。
2. 将下方示例的 `TARGET` 和 `WLAN` 替换为真实目标 IPv4 和网卡名。用管理员终端运行 `sing-box check -c sb.json` 和 `sing-box run -c sb.json`。仅测试目标应走 TUN。可参考 [sing-box TUN 配置](https://sing-box.sagernet.org/configuration/inbound/tun/)。
3. 新建独立目录，写入前述 config.json。管理员运行 `netwhered run --data-dir DIR --secs 180`。另开管理员终端运行 `netwhered record --no-controller --decoder shadow --out DIR\raw.ndjson --secs 120`。录制包含本机其他流量和进程，原始文件请留在本机。
4. 普通终端用 `netwhere status --data-dir DIR` 确认 full 和 disabled。用 `netwhere path TARGET --no-controller` 及附加 `--local PHYSICAL_IP` 的命令检查路由预测。按表中顺序执行下方 A、B 两条命令，每次使用同一目标。将输出的源端口与 sing-box 日志比对。
5. 用 Ctrl+C 停止 sing-box。至少等 15 秒，再测一次 A。普通终端用 `netwhere stop --data-dir DIR` 停止采集器，等待录制完成，检查网卡、路由和 ETW 会话已清理。

```json
{
  "log":{"level":"debug","timestamp":true},
  "inbounds":[{"type":"tun","tag":"lab-in","interface_name":"nwlab0","address":["172.29.197.1/30"],"auto_route":true,"route_address":["TARGET/32"],"strict_route":false,"stack":"mixed","dns_mode":"disabled"}],
  "outbounds":[{"type":"direct","tag":"lab-out","bind_interface":"WLAN"}],
  "route":{"final":"lab-out","auto_detect_interface":true}
}
```

```powershell
netwhere trace --data-dir DIR -- curl.exe -4 --noproxy "*" --resolve www.baidu.com:443:TARGET --max-time 9 -sS -o NUL -w "%{http_code},%{local_ip},%{local_port},%{size_download}" https://www.baidu.com/robots.txt
netwhere trace --data-dir DIR -- curl.exe -4 --noproxy "*" --resolve www.baidu.com:443:TARGET --max-time 9 -sS -o NUL -w "%{http_code},%{local_ip},%{local_port},%{size_download}" --interface PHYSICAL_IP https://www.baidu.com/robots.txt
```
