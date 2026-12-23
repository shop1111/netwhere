# 没有 Clash API 时验证内核直连和代理转发

2026-12-23，Windows x64，使用 [sing-box 1.14.4](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4)、[Xray 26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) 和 netwhere 0.7.0。两个内核、实时采集器和独立录制器以管理员权限启动，curl 和 trace 以普通用户权限启动。两个测试内核都没有开启 Clash API，两个采集进程都指定了 `--no-controller`。现有 FlClash 保持运行，未读取它的连接或配置。

## 如何知道判对了

对同一个固定 IPv4 的 HTTPS 目标，交错执行下列五组请求。各请求时间不重叠。测试只接管目标的 /32 路由，默认出口仍为 WLAN。为避免使用外部付费节点，两个内核互为本机 SOCKS5 中转，最终从同一 WLAN 访问网站。

| 组 | 实际路径 | 预期结果 |
|---|---|---|
| D | curl → sing-box TUN → 网站 | 内核直连 |
| P | curl → sing-box TUN → Xray 29911 → 网站 | SOCKS 节点 via-x |
| X | curl → Xray 29911 → 网站 | 内核直连 |
| Y | curl → Xray 29912 → sing-box 29913 → 网站 | SOCKS 节点 relay-s |
| B | curl 显式绑定 WLAN → 网站 | bypass，bound-off-tun |

每次都返回 HTTP 200，正文 2,814 B。实时 SQLite `trace_flows` 记录如下，流量包含 TLS 和 SOCKS 握手。每行上下行字节分别等于另一个 ETW 会话的 TCP Send 和 Recv 之和。两者共用 Windows 事件提供程序。

| 请求 | 源端口 | 入口 | 出口 | 上行 B | 下行 B |
|---|---:|---|---|---:|---:|
| D1 | 63409 | tun | DIRECT (core) | 733 | 8584 |
| P1 | 29914 | tun | via-x | 733 | 8613 |
| X1 | 60337 | proxy-port | DIRECT (core) | 747 | 8625 |
| B1 | 61854 | bypass | - | 733 | 8613 |
| Y1 | 59660 | proxy-port | relay-s | 747 | 8596 |
| P2 | 29915 | tun | via-x | 733 | 8613 |
| P3 | 29916 | tun | via-x | 733 | 8584 |
| Y2 | 62256 | proxy-port | relay-s | 747 | 8625 |
| B2 | 62263 | bypass | - | 733 | 8613 |
| X2 | 62269 | proxy-port | DIRECT (core) | 747 | 8596 |
| X3 | 62273 | proxy-port | DIRECT (core) | 747 | 8625 |
| Y3 | 62279 | proxy-port | relay-s | 747 | 8625 |
| D2 | 62294 | tun | DIRECT (core) | 733 | 8584 |
| D3 | 62301 | tun | DIRECT (core) | 733 | 8584 |

- 用 curl 的源端口核对两个内核的日志。再查各请求时间内两个内核进程的 TCP Connect 事件。直连组只有一次到目标 443 的连接。中转组先出现到另一个内核监听端口的连接，该源端口能在接收端入站日志中找到，随后由接收端连接目标 443。绑定组没有内核连接。
- `local-log` 表示已关联本地决策，`via-x` 和 `relay-s` 是接收应用请求的内核选择的出站。此处验证了实际代理转发和内核直连的区别，不代表已测试远程节点 IP、复杂多跳、UDP 或所有 TUN 驱动。
- 此次实时采集器观察到 15,803 个事件，录制器观察到 11,143 个事件，均无 ETW 事件丢失或队列丢弃。录制器的 Shadow 解码对照了 62,229 个字段，无差异。另有 2 次其他目标的路由查询失败。停止 sing-box 后等待网卡刷新，活动 TUN 为 0，第 15 个请求通过 WLAN 成功且无绑定误报。两个测试内核和两个采集进程都以 0 退出。
- 前两轮各有一条短连接在 trace 返回时未收齐尾部字节。第二轮观察到 ProcessStop 后仍有 31 B 接收和 Disconnect。现在在原有 2 秒等待后检查进程退出、已观察 TCP 连接的关闭事件及最后一次交付时间，必要时再刷新缓冲。最多等 5 秒，超时明确标注可能不完整。上表为修复后的第三轮，14/14 对账通过。

## 离线重放

[录制节选](local-exits.ndjson)只保留应用 TCP、测试内核 Connect、目标路由和关联所需的结构化决策。PID 已映射，物理网卡和网站地址换成文档地址。原始日志、机器进程列表和用户配置不在录制中。测试同时删除所有决策再回放一次，确认没有证据时出口保持未知。

```powershell
moon run cmd/netwhere --target native -- verify testdata/scenarios/local-exits.manifest.json
moon test scenario --target native
```

## 实机复测

在独立目录中保存下列配置。将 `TARGET` 替换成可直连的 `www.baidu.com` 当前 IPv4，`PHYSICAL_IP` 替换为 WLAN 实际 IPv4。核对网卡名、TUN 地址段和端口没有冲突。测试时仅开启本机回环监听。以下版本的 Xray 使用平铺的 SOCKS settings。

`sb.json`

```json
{
  "log": {"level": "info", "timestamp": true, "output": "sing.log"},
  "inbounds": [{"type": "tun", "tag": "lab-in", "interface_name": "nwlab0", "address": ["172.29.197.1/30"], "auto_route": true, "route_address": ["TARGET/32"], "strict_route": false, "stack": "mixed", "dns_mode": "disabled"}, {"type": "socks", "tag": "relay", "listen": "127.0.0.1", "listen_port": 29913}],
  "outbounds": [{"type": "direct", "tag": "lab-out", "bind_interface": "WLAN"}, {"type": "socks", "tag": "via-x", "server": "127.0.0.1", "server_port": 29911}],
  "route": {"final": "lab-out", "auto_detect_interface": true, "rules": [{"source_port": [29914, 29915, 29916], "action": "route", "outbound": "via-x"}]}
}
```

`xr.json`

```json
{
  "log": {"access": "access.log", "loglevel": "warning"},
  "inbounds": [{"tag": "in1", "listen": "127.0.0.1", "port": 29911, "protocol": "socks", "settings": {"auth": "noauth"}}, {"tag": "in2", "listen": "127.0.0.1", "port": 29912, "protocol": "socks", "settings": {"auth": "noauth"}}],
  "outbounds": [{"tag": "local-f", "protocol": "freedom", "sendThrough": "PHYSICAL_IP"}, {"tag": "relay-s", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 29913}}],
  "routing": {"rules": [{"type": "field", "inboundTag": ["in2"], "outboundTag": "relay-s"}]}
}
```

在三个管理员终端中，从相同目录分别运行以下三条命令。程序需在 PATH 中。要独立录制，在第四个管理员终端运行最后一条。使用新的数据目录，写入 `data\config.json` 内容 `{"controller":""}`。录制包含其他应用数据，留在本机。

```powershell
xray run -c xr.json
sing-box run --disable-color -c sb.json
netwhered run --data-dir "$PWD\data" --no-controller --sing-box-log "$PWD\sing.log" --xray-access "$PWD\access.log" --xray-config "$PWD\xr.json"
netwhered record --secs 120 --out raw.ndjson --no-controller --sing-box-log "$PWD\sing.log" --xray-access "$PWD\access.log" --xray-config "$PWD\xr.json"
```

在普通用户 PowerShell 中确认 status 显示 full 和 disabled。按上表顺序调用每一组，P 组依次使用 29914、29915、29916，避开 TIME_WAIT。下列 `TARGET` 和 `PHYSICAL_IP` 同样需要替换。

```powershell
$dir = "$PWD\data"
netwhere status --data-dir $dir
$common = @('-4','--resolve','www.baidu.com:443:TARGET','--max-time','8','-sS','-o','NUL','-w','%{http_code},%{local_ip},%{local_port},%{size_download}')
$url = 'https://www.baidu.com/robots.txt'
netwhere trace --data-dir $dir -- curl.exe @common --noproxy '*' $url
netwhere trace --data-dir $dir -- curl.exe @common --noproxy '*' --local-port 29914 $url
netwhere trace --data-dir $dir -- curl.exe @common --noproxy invalid.local --proxy socks5://127.0.0.1:29911 $url
netwhere trace --data-dir $dir -- curl.exe @common --noproxy invalid.local --proxy socks5://127.0.0.1:29912 $url
netwhere trace --data-dir $dir -- curl.exe @common --noproxy '*' --interface PHYSICAL_IP $url
```

停止 sing-box 后至少等 15 秒，使用 `netwhere path TARGET --no-controller` 核对路由并再执行一次 D。用 `netwhere stop --data-dir $dir` 停止采集器，停止 Xray，等待录制器退出，检查临时网卡和分流路由已清理。
