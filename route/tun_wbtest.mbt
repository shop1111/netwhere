///|
test "read Windows forwarding rows through the native buffer" {
  let rows = forward_routes()
  let lo = @netaddr.IpAddr::v4(127, 0, 0, 1)
  let idx = best_route(lo).if_index
  assert_true(rows.iter().any(row => row.0 == idx && row.1.contains(lo)))
  assert_true(detect_tun(None).iter().all(tunnel_candidate))
}

///|
test "split route must win, skip connected subnets, probe IPv6 independently" {
  let tun : Interface = {
    if_index: 42,
    name: "A",
    up: true,
    if_type: 53,
    description: "",
    prefixes: [@netaddr.Cidr::parse("198.18.0.1/30").unwrap()],
  }
  let v6 = {
    ..tun,
    if_index: 77,
    prefixes: [@netaddr.Cidr::parse("fd00::1/64").unwrap()],
  }
  let rows = [
    (42, @netaddr.Cidr::parse("198.18.0.0/30").unwrap()),
    (42, @netaddr.Cidr::parse("fe80::/64").unwrap()),
    (42, @netaddr.Cidr::parse("224.0.0.0/4").unwrap()),
    (42, @netaddr.Cidr::parse("203.0.113.0/24").unwrap()),
  ]
  let split = @netaddr.IpAddr::parse("203.0.113.0").unwrap()
  let v6_probe = @netaddr.IpAddr::parse("2606:4700:4700::1111").unwrap()
  let candidates = [tun, v6]
  let chosen = routed_tun(candidates, rows, ip => {
    if ip == v6_probe {
      Some(77)
    } else if ip == split {
      Some(42)
    } else {
      Some(2)
    }
  })
  assert_eq(chosen, candidates)
  // Neither a dormant route nor the interface's own prefix suffices.
  assert_eq(
    routed_tun(candidates, rows, ip => {
      if ip.is_link_local() || ip.is_multicast() || tun.prefixes[0].contains(ip) {
        Some(42)
      } else {
        Some(2)
      }
    }),
    [],
  )
  assert_eq(routed_tun(candidates, [], _ => None), [])
}
