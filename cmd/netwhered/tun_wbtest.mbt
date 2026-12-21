///|
fn test_ip(s : String) -> @netaddr.IpAddr {
  @netaddr.IpAddr::parse(s).unwrap()
}

///|
fn test_tun(prefix : String) -> @route.Interface {
  {
    if_index: 42,
    if_type: 53,
    up: true,
    name: "vpn0",
    description: "Wintun",
    prefixes: [@netaddr.Cidr::parse(prefix).unwrap()],
  }
}

///|
async test "live: controller absent, one cached route, physical and TUN sockets, SQLite trace" {
  let calls = Ref(0)
  let routes = TunRoutes::new(_ => {
    calls.val += 1
    Some(42)
  })
  let engine = @ledger.Engine::new({
    via_tun: ip => routes.via_tun(ip),
    listener_pid: (_, _) => None,
  })
  let tun = test_tun("10.0.0.1/8")
  assert_true(routes.refresh(engine, @route.find_tun(None, [tun], Some(42))))
  assert_false(engine.core_present())
  assert_true(engine.proxy_present())
  let peer = test_ip("203.0.113.10")
  // The physical address overlaps the TUN subnet; only the adapter's
  // actual unicast address is a TUN source.
  for i, addr in ["192.168.1.9", "10.0.0.1", "10.1.1.7", "0.0.0.0"] {
    engine.on_net(
      @ledger.net_event(0L, 10, 17, 123, test_ip(addr), 41000 + i, peer, 443).unwrap(),
    )
  }
  engine.on_net(
    @ledger.net_event(
      50000000L,
      11,
      17,
      20,
      test_ip("10.0.0.1"),
      41001,
      peer,
      443,
    ).unwrap(),
  )
  let flows = engine.flows()
  assert_eq(flows.map(f => f.entry), [Direct, Tun, Direct, Tun])
  assert_eq(flows.map(f => f.bound_off_tun), [true, false, true, false])
  assert_eq(flows[1].exit, Unknown)
  assert_false(flows[1].inconsistent)
  assert_eq(calls.val, 1)
  // The adapter disappears before the command finishes.
  assert_true(routes.refresh(engine, []))
  assert_false(engine.proxy_present())
  let path = "\{@sys.getenv("TEMP").unwrap()}\\netwhere-tun-\{@sys.current_pid()}-\{@sys.now()}.db"
  let db = @store.Db::open_writer(path)
  db.put_trace(
    "test",
    [(17, 1, "app.exe")],
    engine.flows(),
    engine.proxy_present(),
  )
  let saved = db.trace_flows("test")
  db.close()
  for suffix in ["", "-wal", "-shm"] {
    @fs.remove(path + suffix, allow_missing=true)
  }
  assert_true(saved.iter().any(f => f.entry == "bypass" && f.bound_off_tun))
  assert_true(
    saved.iter().any(f => f.entry == "tun" && f.down == 20L && !f.bound_off_tun),
  )
}

///|
test "live: refresh replaces addresses and cached routes even on the same index" {
  let winner = Ref(Some(42))
  let routes = TunRoutes::new(_ => winner.val)
  let e = @ledger.Engine::new({
    via_tun: ip => routes.via_tun(ip),
    listener_pid: (_, _) => None,
  })
  let first = test_tun("172.19.0.1/30")
  let second = test_tun("172.20.0.1/30")
  let src = test_ip("172.19.0.1")
  let peer = test_ip("198.51.100.2")
  let feed = fn(port) {
    e.on_net(@ledger.net_event(1L, 10, 17, 20, src, port, peer, 80).unwrap())
  }
  ignore(routes.refresh(e, [first]))
  feed(5000)
  assert_true(routes.refresh(e, [second]))
  feed(5000)
  feed(5001)
  winner.val = Some(2)
  assert_false(routes.refresh(e, [second]))
  feed(5002)
  assert_eq(e.flows().map(f => f.entry), [Tun, Direct, Direct])
  assert_eq(e.flows().map(f => f.bound_off_tun), [false, true, false])
  assert_eq(e.flows()[0].up, 40L)
  ignore(routes.refresh(e, []))
  assert_eq(e.classify_path(test_ip("172.20.0.1"), peer), (Direct, false))
}

///|
test "live: IPv6 UDP receive direction, unknown source family and mirror accounting" {
  let routes = TunRoutes::new(_ => Some(42))
  let e = @ledger.Engine::new({
    via_tun: ip => routes.via_tun(ip),
    listener_pid: (_, _) => None,
  })
  let v4 = test_tun("198.18.0.1/30")
  let peer = test_ip("2001:db8::42")
  let src = test_ip("2001:db8::7")
  ignore(routes.refresh(e, [v4]))
  assert_eq(e.classify_path(src, peer), (Tun, false))
  ignore(routes.refresh(e, [v4, { ..test_tun("fd00::1/64"), if_index: 51, }]))
  for i, addr in [src, test_ip("fd00::1")] {
    e.on_net(
      @ledger.net_event(1L, 59, 17, 50, peer, 443, addr, 51000 + i).unwrap(),
    )
  }
  assert_eq(e.flows().map(f => f.bound_off_tun), [true, false])
  assert_eq(e.flows()[0].down, 50L)
  e.seed_process(55, "xray.exe")
  e.on_net(
    @ledger.net_event(
      1L,
      10,
      55,
      99,
      test_ip("198.18.0.1"),
      7890,
      test_ip("198.18.0.2"),
      5555,
    ).unwrap(),
  )
  assert_eq(e.dropped_mirror, 99L)
  assert_eq(e.core_out_up, 0L)
}

///|
/// The physical curl timed out (exit 28). Its reconnect events still
/// describe the attempted path, independently of any download assertion.
async test "live classifier on captured ETW reconnects without controller data" {
  let file = "testdata/scenarios/tun.ndjson"
  let path = if @fs.exists(file) { file } else { "../../" + file }
  let rec = @ledger.parse_recording(@fs.read_file(path).text())
  let indices = Map([])
  for r in rec.records {
    if r is Route(f) {
      indices[f.dst] = f.if_index
    }
  }
  let routes = TunRoutes::new(ip => indices.get(ip))
  let e = @ledger.Engine::new({
    via_tun: ip => routes.via_tun(ip),
    listener_pid: (_, _) => None,
  })
  let adapters = rec.header.tun.map(t => @route.Interface::{
    if_index: t.if_index,
    name: t.if_name,
    prefixes: t.prefixes,
    up: true,
    if_type: @route.if_type_prop_virtual,
    description: "",
  })
  let peer = test_ip("198.18.0.15")
  ignore(routes.refresh(e, @route.find_tun(None, adapters, indices.get(peer))))
  for r in rec.records {
    if r is Net(raw) &&
      @ledger.normalize_net(raw) is Some(event) &&
      event.peer.addr == peer &&
      (event.pid == 24020 || event.pid == 15352) {
      e.on_net(event)
    }
  }
  let bound = e.flows_of([24020])
  assert_eq(bound.length(), 1)
  assert_eq(bound[0].entry, Direct)
  assert_true(bound[0].bound_off_tun)
  assert_eq(bound[0].up + bound[0].down, 0L)
  assert_true(
    e
    .flows_of([15352])
    .iter()
    .any(f => f.entry == Tun && !f.bound_off_tun && f.up > 0L),
  )
}
