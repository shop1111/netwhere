///|
/// Model bidirectional streams without any application data or API events.
fn tcp_sample(mode : String) -> @ledger.Engine {
  let h = header(tun=true)
  let events = [curl_start(0L)]
  let target = "203.0.113.7"
  let tun = "198.18.0.1"
  let app = fn(t, id, len) {
    events.push(net(t, id, curl_pid, tun, 61001, target, 443, len))
  }
  let inbound = fn(t, id, len) {
    events.push(net(t, id, core_pid, tun, 9000, "198.18.0.2", 9010, len))
  }
  let socks = mode == "socks" || mode == "invalid-handshake"
  let other = if socks || mode == "wrong-target" {
    "192.0.2.55"
  } else {
    target
  }
  let outbound = fn(t, id, len) {
    events.push(net(t, id, core_pid, "192.0.2.3", 61002, other, 443, len))
  }
  app(1L, 12, 0)
  inbound(2L, 15, 0)
  outbound(3L, 12, 0)
  if mode == "reuse" {
    outbound(4L, 12, 0)
  }
  if mode == "retransmit" {
    outbound(4L, 14, 10)
  }
  if mode == "concurrent" {
    events.push(net(4L, 12, core_pid, "192.0.2.3", 61003, target, 443, 0))
  }
  if mode == "competing-client" {
    events.push(net(4L, 12, 99, tun, 62004, target, 443, 0))
  }
  if socks {
    outbound(5L, 10, 3)
    outbound(6L, 11, 2)
    outbound(7L, 10, 10)
    outbound(8L, 11, if mode == "socks" { 10 } else { 9 })
  }
  for i, n in [100, 200, 60, 125] {
    let t = 20L + i.to_int64() * 10L
    let id = if i % 2 == 0 { 10 } else { 11 }
    app(t, id, n)
    inbound(t + 1L, 21 - id, n)
    if i == 0 {
      outbound(t + 2L, id, 42)
      outbound(t + 3L, id, 58)
    } else {
      // Same byte totals, different order/lengths must not match.
      outbound(
        t + 2L,
        id,
        if mode == "different" && i % 2 == 1 {
          325 - n
        } else {
          n
        },
      )
    }
  }
  app(70L, 13, 0)
  inbound(71L, 13, 0)
  if mode != "pending" {
    outbound(72L, 13, 0)
  }
  run({ ..h, controller: "", }, events)
}

///|
test "TCP matching coalesces segments, waits for FIN and defers to explicit evidence" {
  let e = tcp_sample("pending")
  assert_eq(e.flows()[0].exit, Unknown)
  e.on_net(
    @ledger.net_event(
      t0 + 72L,
      13,
      core_pid,
      0,
      ipa("192.0.2.3"),
      61002,
      ipa("203.0.113.7"),
      443,
    ).unwrap(),
  )
  assert_eq(e.flows()[0].exit, LikelyDirect)
  assert_eq(e.flows()[0].match_kind, TcpEvidence)
  assert_eq(@ledger.MatchKind::parse("tcp-evidence"), TcpEvidence)
  assert_eq((e.flows()[0].up, e.flows()[0].down), (160L, 325L))
  e.on_local_decision(t0, {
    core: "sing-box",
    network: "tcp",
    source: ipa("198.18.0.1"),
    source_port: 61001,
    host: "203.0.113.7",
    port: 443,
    protocol: "socks",
    tag: "real-tag",
  })
  assert_eq(e.flows()[0].match_kind, LocalLog)
  assert_eq(e.flows()[0].exit, Node("real-tag"))
}

///|
test "TCP evidence abstains on changed endpoints, reused sockets, ambiguity and byte mismatch" {
  assert_eq(tcp_sample("socks").flows()[0].exit, LikelyProxy("192.0.2.55:443"))
  for
    reason in [
      "concurrent", "competing-client", "different", "wrong-target", "reuse", "retransmit",
      "invalid-handshake",
    ] {
    let f = tcp_sample(reason).flows()[0]
    assert_eq(f.exit, Unknown, msg=reason)
    assert_eq(f.match_kind, NoMatch)
  }
}
