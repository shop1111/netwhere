// Which adapters are the proxy core's TUN.

///|
/// IF_TYPE_PROP_VIRTUAL: what Wintun adapters (Mihomo, sing-box, WireGuard)
/// report as their interface type.
pub let if_type_prop_virtual : Int32 = 53

///|
/// A name substring alone is weak evidence ("Fortune WiFi", for example).
/// An explicit Wintun/WireGuard driver can also report an Ethernet type.
fn tunnel_candidate(i : Interface) -> Bool {
  let driver = i.description.to_lower()
  let adapter_name = i.name.to_lower()
  let tun_adapter_name = adapter_name == "tun" ||
    adapter_name.has_suffix("-tun") ||
    adapter_name.has_suffix("_tun") ||
    (
      adapter_name.has_prefix("tun") &&
      adapter_name[3:].iter().all(c => c >= '0' && c <= '9')
    )
  i.up &&
  i.if_type != 24 &&
  (
    i.if_type == if_type_prop_virtual ||
    (i.if_type == 6 && tun_adapter_name) ||
    driver.contains("wintun") ||
    driver.contains("wireguard tunnel") ||
    driver.contains("tap-windows") ||
    driver.contains("ovpn-dco") ||
    (
      i.if_type == 131 &&
      !driver.contains("teredo") &&
      !driver.contains("isatap") &&
      !driver.contains("6to4")
    )
  )
}

///|
/// Select up TUN adapters. A known configuration (including explicit off)
/// takes precedence. With no controller, use the same OS evidence as for
/// controllers that omit TUN. This does not identify the owning program.
pub fn find_tun(
  config : @mihomo.CoreConfig?,
  ifs : Array[Interface],
  internet_if : Int32?,
) -> Array[Interface] {
  if config is Some(c) && c.tun_known {
    guard c.tun_enabled else { return [] }
    return ifs.filter(i => {
      let by_name = c.tun_device != "" &&
        i.name.to_lower() == c.tun_device.to_lower()
      let by_prefix = i.prefixes
        .iter()
        .any(p => {
          c.tun_prefixes
          .iter()
          .any(t => {
            t.len > 0 &&
            (t.addr == p.addr || (tunnel_candidate(i) && t.contains(p.addr)))
          })
        })
      i.up && i.if_type != 24 && (by_name || by_prefix)
    })
  }
  guard internet_if is Some(idx) else { return [] }
  ifs.filter(i => i.if_index == idx && tunnel_candidate(i))
}

///|
#borrow(out)
extern "c" fn nw_forward_routes(out : FixedArray[Byte], cap : Int32) -> Int32 = "nw_forward_routes"

///|
/// A split tunnel may own only a few destinations. Check the OS winner,
/// not just the presence of a route (a lower metric route may mask it).
fn forward_routes() -> Array[(Int32, @netaddr.Cidr)] raise RouteError {
  let (buf, _) = call_filling("GetIpForwardTable2", 65536, nw_forward_routes)
  let r : Reader = { buf, pos: 0, }
  let count = r.u32()
  let rows = []
  for _ in 0..<count {
    let index = r.u32()
    let addr = r.addr()
    let len = r.u8()
    if addr is Some(a) {
      rows.push((index, @netaddr.Cidr::{ addr: a, len, }))
    }
  }
  rows
}

///|
fn routed_tun(
  candidates : Array[Interface],
  rows : Array[(Int32, @netaddr.Cidr)],
  lookup : (@netaddr.IpAddr) -> Int32?,
) -> Array[Interface] {
  let active : Map[Int32, Bool] = Map([])
  // Check both halves of IPv4 and both families. A DNS server can itself
  // be excluded. These are route lookups only, never network requests.
  for
    addr in [
      "1.1.1.1", "8.8.8.8", "208.67.222.222", "2606:4700:4700::1111", "2001:4860:4860::8888",
    ] {
    if lookup(@netaddr.IpAddr::parse(addr).unwrap()) is Some(idx) {
      active[idx] = true
    }
  }
  candidates.filter(i => {
    if active.contains(i.if_index) {
      return true
    }
    for (idx, prefix) in rows {
      let ip = prefix.addr
      if idx != i.if_index ||
        prefix.len == 0 ||
        ip.is_unspecified() ||
        ip.is_loopback() ||
        ip.is_link_local() ||
        ip.is_multicast() ||
        ip.is_private() ||
        ip == @netaddr.IpAddr::V4(0xffffffff) ||
        i.prefixes.iter().any(p => p.contains(ip)) {
        continue
      }
      if lookup(ip) == Some(idx) {
        return true
      }
    }
    false
  })
}

///|
/// Discover active TUN adapters from a fresh Windows snapshot. Missing
/// controller data, including an unreachable API, is a supported input.
pub fn detect_tun(
  config : @mihomo.CoreConfig?,
) -> Array[Interface] raise RouteError {
  if config is Some(c) && c.tun_known && !c.tun_enabled {
    return []
  }
  let ifs = interfaces()
  if config is Some(c) && c.tun_known {
    return find_tun(config, ifs, None)
  }
  let candidates = ifs.filter(tunnel_candidate)
  if candidates.is_empty() {
    return []
  }
  let rows = forward_routes() catch { _ => [] }
  routed_tun(candidates, rows, ip => {
    let r = best_route(ip) catch { _ => return None }
    Some(r.if_index)
  })
}

///|
/// The adapter the route to a public address goes through (1.1.1.1, then
/// 8.8.8.8), if a route can be looked up.
pub fn internet_route_if() -> Int32? {
  for a in ["1.1.1.1", "8.8.8.8"] {
    match @netaddr.IpAddr::parse(a) {
      Some(ip) => {
        let r = best_route(ip) catch { _ => continue }
        return Some(r.if_index)
      }
      None => ()
    }
  }
  None
}
