///|
test "sing-box timestamped file joins interleaved IDs and trusts type, not tag" {
  let logs = @mihomo.ConnLogParser::new()
  let h = "+0800 2026-12-23 23:43:23 INFO "
  for
    s in [
      "[1 0ms] inbound/tun[t]: inbound connection from 172.29.197.1:54375", "[2 0ms] inbound/tun[t]: inbound connection from 172.29.197.1:54376",
      "[2 0ms] inbound/tun[t]: inbound connection to 203.0.113.7:443", "[1 0ms] inbound/tun[t]: inbound connection to 203.0.113.7:80",
    ] {
    assert_true(logs.feed_singbox_file(h + s) is None)
  }
  let (t, d) = logs
    .feed_singbox_file(
      h +
      "[1 0ms] outbound/direct[proxy]: outbound connection to 203.0.113.7:80",
    )
    .unwrap()
  assert_eq(t, @mihomo.parse_rfc3339("2026-12-23T15:43:23Z").unwrap())
  assert_eq(
    (d.source_port, d.port, d.protocol, d.tag),
    (54375, 80, "direct", "proxy"),
  )
  let (_, p) = logs
    .feed_singbox_file(
      h +
      "[2 1ms] outbound/socks[DIRECT]: outbound connection to 203.0.113.7:443",
    )
    .unwrap()
  assert_eq(
    (p.source_port, p.port, p.protocol, p.tag),
    (54376, 443, "socks", "DIRECT"),
  )
  assert_true(
    logs.feed_singbox_file(
      h + "[1 3ms] outbound/direct[bad]: outbound connection to 203.0.113.7:443",
    )
    is None,
  )
}

///|
test "Xray logged tags map to configured protocols, not names or arrows" {
  let m = @mihomo.xray_protocols(
    (
      #|{"outbounds":[{"tag":"proxy","protocol":"freedom"},{"tag":"DIRECT","protocol":"socks"},{"tag":"skip","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"DIRECT"}}},{"tag":"other","protocol":"loopback"}]}
    ),
  )
  let h = "2026/12/23 23:43:26.061010 from tcp:127.0.0.1:54384 accepted tcp:203.0.113.7:443 "
  let (t, d) = @mihomo.parse_xray_access(h + "[in1 >> proxy]", m, 480).unwrap()
  assert_eq(t, @mihomo.parse_rfc3339("2026-12-23T15:43:26.061010Z").unwrap())
  assert_eq(
    (d.protocol, d.source_port, d.host),
    ("direct", 54384, "203.0.113.7"),
  )
  let (_, p) = @mihomo.parse_xray_access(
    h + "[in2 -> DIRECT] email: ignored",
    m,
    480,
  ).unwrap()
  assert_eq(p.protocol, "socks")
  for tag in ["skip", "unknown", "other"] {
    assert_true(
      @mihomo.parse_xray_access(h + "[in2 -> " + tag + "]", m, 480) is None,
    )
  }
  assert_true(
    @mihomo.parse_xray_access(
      "2026/12/23 23:43:26 from [::1]:1000 accepted udp:[2001:db8::1]:53 [udp -> proxy]",
      m, 480,
    )
    is Some(_),
  )
  assert_true(@mihomo.parse_xray_access("invalid", m, 480) is None)
}

///|
test "reject duplicate Xray protocols" {
  let ok = (@mihomo.xray_protocols(
    (
      #|{"outbounds":[{"protocol":"freedom","tag":"a"},{"protocol":"socks","tag":"a"}]}
    ),
  ).length() >
  0) catch {
    _ => false
  }
  assert_false(ok)
}

///|
test "Mihomo file logs distinguish DIRECT, node and rejected/unsupported lines" {
  let prefix = "time=\"2026-12-24T00:04:31.923303500+08:00\" level=info msg=\"[TCP] 127.0.0.1:59600 --> 203.0.113.7:443 match Match using "
  for
    (name, kind) in [
      ("DIRECT", "direct"),
      ("REJECT", "block"),
      ("hop-x", "proxy"),
      ("Work[DIRECT]", "direct"),
    ] {
    let (t, l) = @mihomo.parse_mihomo_file(prefix + name + "\"").unwrap()
    assert_eq(t, @mihomo.parse_rfc3339("2026-12-23T16:04:31.9233035Z").unwrap())
    assert_eq((l.source_port, l.host, l.protocol), (59600, "203.0.113.7", kind))
  }
  for s in ["unrelated", prefix + "DIRECT", prefix + "PASS\""] {
    assert_true(@mihomo.parse_mihomo_file(s) is None)
  }
}
