///|
/// Only cache the destination route. Two sockets to the same peer can
/// use different local adapters. The ledger decides per socket.
priv struct TunRoutes {
  lookup : (@netaddr.IpAddr) -> Int32?
  mut adapters : Array[@ledger.TunInfo]
  cache : Map[@netaddr.IpAddr, Bool]
}

///|
fn TunRoutes::new(lookup : (@netaddr.IpAddr) -> Int32?) -> TunRoutes {
  { lookup, adapters: [], cache: Map([]), }
}

///|
/// Refresh even if Windows reused the index or only changed the address.
/// Route exclusions can also change independently of interface addresses.
fn TunRoutes::refresh(
  self : TunRoutes,
  engine : @ledger.Engine,
  interfaces : Array[@route.Interface],
) -> Bool {
  let next = interfaces.map(tun_info)
  let changed = self.adapters != next
  self.cache.clear()
  self.adapters = next
  engine.set_tun_adapters(next)
  changed
}

///|
fn TunRoutes::via_tun(self : TunRoutes, ip : @netaddr.IpAddr) -> Bool {
  if self.adapters.is_empty() {
    return false
  }
  if self.cache.get(ip) is Some(v) {
    return v
  }
  guard (self.lookup)(ip) is Some(idx) else { return false }
  let via = self.adapters.iter().any(i => i.if_index == idx)
  if self.cache.length() >= 50000 {
    self.cache.clear()
  }
  self.cache[ip] = via
  via
}
