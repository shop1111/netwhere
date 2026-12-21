///|
/// Replace all TUN evidence for subsequent flows, including after a change
/// of addresses on the same interface. Each CIDR retains its assigned host
/// address. Existing flows keep the classification made at first sight.
pub fn Engine::set_tun_adapters(self : Engine, tun : Array[TunInfo]) -> Unit {
  let prefixes = []
  for i in tun {
    for p in i.prefixes {
      if !p.addr.is_unspecified() &&
        !p.addr.is_loopback() &&
        !p.addr.is_link_local() {
        prefixes.push(p)
      }
    }
  }
  self.tun_prefixes = prefixes
  self.tun_snapshot = true
  self.tun_active = !tun.is_empty()
}

///|
/// An observed TUN is a proxy path even if the executable is unknown.
/// core_present() separately reports known core processes for API coverage.
pub fn Engine::proxy_present(self : Engine) -> Bool {
  self.tun_active || self.core_present()
}

///|
/// Classify a non-loopback socket and report whether its local address
/// contradicts a TUN route. Use an unspecified local IP for a route-only
/// prediction. Loopback proxy listeners require the port, handled by on_net.
pub fn Engine::classify_path(
  self : Engine,
  source : @netaddr.IpAddr,
  peer : @netaddr.IpAddr,
) -> (Entry, Bool) {
  let src = source.unmap()
  let dst = peer.unmap()
  let mut known = false
  if !src.is_unspecified() && !src.is_link_local() && src.is_v4() == dst.is_v4() {
    for p in self.tun_prefixes {
      if p.addr.is_v4() != src.is_v4() {
        continue
      }
      known = true
      // Adapter snapshots have unicast addresses. A subnet alone may
      // overlap Wi-Fi or Ethernet. Preserve range semantics for callers
      // supplying just tun_prefixes to the original constructor.
      if (if self.tun_snapshot { p.addr == src } else { p.contains(src) }) {
        return (Tun, false)
      }
    }
  }
  if (self.env.via_tun)(dst) {
    if known {
      (Direct, true)
    } else {
      (Tun, false)
    }
  } else if dst.is_private() || dst.is_link_local() || dst.is_multicast() {
    (Lan, false)
  } else {
    (Direct, false)
  }
}
