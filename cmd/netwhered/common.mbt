// Helpers shared by `record` and `run`.

///|
/// Pids listening on the core's configured inbound ports.
fn core_listener_pids(
  config : @mihomo.CoreConfig?,
  ls : Array[@route.TcpListener],
) -> Array[Int32] {
  guard config is Some(c) else { return [] }
  let out = []
  for l in ls {
    if (l.addr.is_loopback() || l.addr.is_unspecified()) &&
      c.ports.contains(l.port) &&
      !out.contains(l.pid) {
      out.push(l.pid)
    }
  }
  out
}

///|
/// Default data directory: %ProgramData%\netwhere.
fn default_data_dir() -> String {
  match @sys.getenv("ProgramData") {
    Some(p) => p + "\\netwhere"
    None => "C:\\ProgramData\\netwhere"
  }
}

///|
/// The recording header and the live engine need the same unicast addresses.
fn tun_info(i : @route.Interface) -> @ledger.TunInfo {
  { if_index: i.if_index, if_name: i.name, prefixes: i.prefixes, }
}
