// Accounting engine (PLAN.md §4). Pure: everything it needs from the OS
// comes in as events or through the two lookup functions in EngineEnv, so
// the same code runs live and in replay tests.
//
//  1. Owner = the event's PID property (done in normalize.mbt).
//  2. Address direction (normalize.mbt).
//  3. Only the application side counts: proxy-core traffic on loopback/TUN
//     mirrors apps and is dropped; core traffic elsewhere goes to a separate
//     "core outbound" total; other loopback traffic is dropped.
//  4. Entry: loopback peer whose listener is a core -> ProxyPort; otherwise
//     the local address decides when it is telling (a TUN address ->
//     Tun; outside while the route points at TUN -> Direct, the socket was
//     bound off TUN), then the route: TUN adapter -> Tun; private/link-local
//     -> Lan; else Direct (reported as "bypassed the core" with a core).
//  5. Exit: local decisions match source IP, port, transport, time and
//     listener or target. Join optional Clash API records by
//     (source port, process, time window); snapshots
//     first, routed-connection log lines second. Without a decision, try
//     a separately labelled TCP inference for completed flows. A long
//     TUN flow without any match is flagged inconsistent. How the join was
//     made is kept (MatchKind): candidates with different outbounds make it
//     Ambiguous instead of silently taking the closest.
//  6. Domain: Mihomo host > this process's DNS answer > any DNS answer.

///|
#derive(Eq, Hash, Debug)
pub(all) enum Entry {
  ProxyPort
  Tun
  Direct
  Lan
}

///|
pub impl Show for Entry with fn output(self, logger) {
  logger.write_string(
    match self {
      ProxyPort => "proxy-port"
      Tun => "tun"
      Direct => "direct"
      Lan => "lan"
    },
  )
}

///|
pub extend Entry with Show::{to_string}

///|
#derive(Eq, Hash, Debug)
pub(all) enum Exit {
  /// A proxy node (the outbound that carried the connection).
  Node(String)
  /// The core sent it out directly (DIRECT outbound).
  CoreDirect
  /// The core refused it (REJECT, REJECT-DROP).
  CoreReject
  /// ETW correlation only. Never treated as a reported decision or billed node.
  LikelyDirect
  LikelyProxy(String)
  /// Entered the core but the exit is unresolved.
  Unknown
  /// Never entered a core (Direct and Lan entries).
  NotProxied
}

///|
pub impl Show for Exit with fn output(self, logger) {
  logger.write_string(
    match self {
      Node(n) => "node:" + n
      CoreDirect => "core-direct"
      CoreReject => "core-reject"
      LikelyDirect => "likely-direct"
      LikelyProxy(peer) => "likely-proxy:" + peer
      Unknown => "unknown"
      NotProxied => "-"
    },
  )
}

///|
pub extend Exit with Show::{to_string}

///|
/// How a flow's exit was found.
#derive(Eq, Hash, Debug)
pub(all) enum MatchKind {
  /// A /connections snapshot listed the connection.
  Snapshot
  /// Only a routed-connection log line matched.
  LogLine
  LocalLog
  TcpEvidence
  /// Several records matched and they disagree on the outbound; the closest
  /// one is shown, but the exit is not trusted.
  Ambiguous
  /// No core record matched (exit Unknown), or the flow never entered a
  /// core (exit NotProxied).
  NoMatch
}

///|
pub impl Show for MatchKind with fn output(self, logger) {
  logger.write_string(
    match self {
      Snapshot => "snapshot"
      LogLine => "log"
      LocalLog => "local-log"
      TcpEvidence => "tcp-evidence"
      Ambiguous => "ambiguous"
      NoMatch => "none"
    },
  )
}

///|
pub extend MatchKind with Show::{to_string}

///|
pub fn MatchKind::parse(s : String) -> MatchKind {
  match s {
    "snapshot" => Snapshot
    "log" => LogLine
    "local-log" => LocalLog
    "tcp-evidence" => TcpEvidence
    "ambiguous" => Ambiguous
    _ => NoMatch
  }
}

///|
#derive(Eq, Hash, Debug)
pub(all) enum DomainSource {
  FromCore
  FromProcessDns
  FromAnyDns
  NoDomain
}

///|
/// Lookups the engine cannot do itself.
pub(all) struct EngineEnv {
  /// Does traffic to this address leave through a TUN adapter?
  via_tun : (@netaddr.IpAddr) -> Bool
  /// Pid of the process listening on (addr, port), if any.
  listener_pid : (@netaddr.IpAddr, Int32) -> Int32?
}

///|
/// Executable names treated as proxy cores even when not configured.
pub let known_core_names : Array[String] = [
  "mihomo.exe", "mihomo-windows-amd64.exe", "clash.exe", "clash-meta.exe", "verge-mihomo.exe",
  "verge-mihomo-alpha.exe", "flclashcore.exe", "sing-box.exe", "xray.exe", "v2ray.exe",
]

///|
/// Time window for joining a flow with a core record: 5 seconds.
pub let join_window : Int64 = 50_000_000L

///|
/// A TUN flow lasting longer than this without any core record is flagged.
pub let inconsistent_after : Int64 = 30_000_000L

///|
#derive(Eq, Hash)
priv struct FlowKey {
  pid : Int32
  created : Ticks
  proto : Proto
  sock : Endpoint
  peer : Endpoint
}

///|
priv struct Flow {
  key : FlowKey
  listener_pid : Int32
  listener : String
  image : String?
  entry : Entry
  /// The local address contradicts the default TUN route.
  bound_off_tun : Bool
  first : Ticks
  mut observed_snapshot : Bool
  mut last : Ticks
  mut up : Int64
  mut down : Int64
  /// minute index -> (up, down), whole lifetime (replay, usage_rows)
  minutes : Map[Int64, (Int64, Int64)]
  /// minute index -> (up, down) not yet handed out by take_usage
  pending : Map[Int64, (Int64, Int64)]
}

///|
/// What the core said about one connection.
priv struct CoreInfo {
  t : Ticks
  network : String
  process : String
  host : String
  /// Destination port the application asked the core for.
  port : Int32
  outbound : String
  group : String
  rule : String
  log_owner : Int32
  file_decision : @mihomo.LocalDecision?
  from_snapshot : Bool
  /// Last snapshot that still listed the connection (snapshots only).
  mut seen_until : Ticks
}

///|
pub struct Engine {
  priv env : EngineEnv
  priv core_pids : Map[Int32, String]
  priv mut tun_prefixes : Array[@netaddr.Cidr]
  priv mut tun_snapshot : Bool
  priv mut tun_active : Bool
  priv mut last_snapshot : Ticks?
  priv tcp : TcpIndex
  priv flows : Map[FlowKey, Flow]
  priv order : Array[FlowKey]
  priv images : Map[Int32, String]
  priv created : Map[Int32, Ticks]
  priv parents : Map[Int32, Int32]
  priv dns_by_proc : Map[(Int32, Ticks, @netaddr.IpAddr), String]
  priv dns_any : Map[@netaddr.IpAddr, String]
  priv core_by_port : Map[Int32, Array[CoreInfo]]
  priv seen_core_ids : Map[String, CoreInfo]
  /// Outbound tag -> exit, learned from logs that name the outbound's
  /// protocol (sing-box: "outbound/direct[my-direct]"). Snapshots carry only
  /// the tag, which is a free-form name there.
  priv outbound_kinds : Map[String, Exit]
  /// Core-owned loopback ports that are APIs, not proxy inbounds (the
  /// external controller): traffic to them is not counted.
  priv api_ports : Array[Int32]
  mut core_out_up : Int64
  mut core_out_down : Int64
  mut dropped_mirror : Int64
  mut dropped_loopback : Int64
}

///|
pub fn Engine::new(
  env : EngineEnv,
  cores~ : Array[(Int32, String)] = [],
  tun_prefixes~ : Array[@netaddr.Cidr] = [],
  api_ports~ : Array[Int32] = [],
) -> Engine {
  let core_pids = Map([])
  for c in cores {
    core_pids[c.0] = c.1
  }
  {
    env,
    core_pids,
    tun_prefixes,
    tun_snapshot: false,
    tun_active: !tun_prefixes.is_empty(),
    last_snapshot: None,
    tcp: TcpIndex::new(),
    flows: Map([]),
    order: [],
    images: Map([]),
    created: Map([]),
    parents: Map([]),
    dns_by_proc: Map([]),
    dns_any: Map([]),
    core_by_port: Map([]),
    seen_core_ids: Map([]),
    outbound_kinds: Map([]),
    api_ports,
    core_out_up: 0L,
    core_out_down: 0L,
    dropped_mirror: 0L,
    dropped_loopback: 0L,
  }
}

///|
/// Records the image of a process that started before observation began.
pub fn Engine::seed_process(self : Engine, pid : Int32, image : String) -> Unit {
  self.images[pid] = image
  if known_core_names.contains(base_name(image).to_lower()) {
    self.core_pids[pid] = base_name(image)
  }
}

///|
/// Records a parent link for a process that started before observation.
pub fn Engine::seed_parent(self : Engine, pid : Int32, ppid : Int32) -> Unit {
  self.parents[pid] = ppid
}

///|
/// Marks a process as a proxy core (for example the owner of the inbound
/// ports reported by /configs).
pub fn Engine::set_core(self : Engine, pid : Int32, name : String) -> Unit {
  self.core_pids[pid] = name
}

///|
/// Replaces the core API ports (see Engine::new).
pub fn Engine::set_api_ports(self : Engine, ports : Array[Int32]) -> Unit {
  self.api_ports.clear()
  for p in ports {
    self.api_ports.push(p)
  }
}

///|
/// Per-entry totals and unknown-exit bytes of the given flows only.
pub fn totals_of(flows : Array[FlowSummary]) -> Totals {
  let by_entry = Map([])
  let mut unknown_exit = 0L
  let mut ambiguous_exit = 0L
  for f in flows {
    let (u, d) = by_entry.get(f.entry).unwrap_or((0L, 0L))
    by_entry[f.entry] = (u + f.up, d + f.down)
    if f.exit == Unknown {
      unknown_exit += f.up + f.down
    }
    if f.match_kind == Ambiguous {
      ambiguous_exit += f.up + f.down
    }
  }
  {
    by_entry,
    unknown_exit,
    ambiguous_exit,
    core_outbound_up: 0L,
    core_outbound_down: 0L,
    dropped_mirror: 0L,
    dropped_loopback: 0L,
  }
}

///|
pub fn Engine::is_core(self : Engine, pid : Int32) -> Bool {
  self.core_pids.contains(pid)
}

///|
pub fn Engine::core_present(self : Engine) -> Bool {
  self.core_pids.length() > 0
}

///|
/// Retire core ownership when a process exits. Keep the image and parent
/// history so that completed child processes still appear in a trace.
pub fn Engine::on_proc_stop(self : Engine, pid : Int32) -> Unit {
  self.core_pids.remove(pid)
}

///|
pub fn Engine::on_proc_start(self : Engine, p : ProcStart) -> Unit {
  self.created[p.pid] = p.create_time
  self.parents[p.pid] = p.ppid
  self.seed_process(p.pid, p.image)
}

///|
pub fn Engine::on_dns(self : Engine, a : DnsAnswer) -> Unit {
  for ip in a.addrs {
    self.dns_by_proc[(a.pid, self.created.get_or_default(a.pid, 0L), ip)] = a.name
    self.dns_any[ip] = a.name
  }
}

///|
fn Engine::in_tun_net(self : Engine, ip : @netaddr.IpAddr) -> Bool {
  self.tun_prefixes.iter().any(p => p.contains(ip))
}

///|
pub fn Engine::on_net(self : Engine, e : NetEvent) -> Unit {
  let bytes = match e.kind {
    Send | Recv => e.size.to_int64()
    _ => 0L
  }
  let key : FlowKey = {
    pid: e.pid,
    created: self.created.get_or_default(e.pid, 0L),
    proto: e.proto,
    sock: e.sock,
    peer: e.peer,
  }
  if self.is_core(e.pid) {
    if e.proto == Tcp {
      self.tcp.observe(
        key,
        e,
        if self.in_tun_net(e.sock.addr) && self.in_tun_net(e.peer.addr) {
          Mirror
        } else {
          Core
        },
      )
    }
    let local_side = e.peer.addr.is_loopback() ||
      e.sock.addr.is_loopback() ||
      (self.in_tun_net(e.peer.addr) && self.in_tun_net(e.sock.addr))
    if local_side {
      // Mirror of an application's traffic: never counted twice.
      self.dropped_mirror += bytes
    } else if e.kind == Send {
      self.core_out_up += bytes
    } else if e.kind == Recv {
      self.core_out_down += bytes
    }
    return
  }
  let flow = match self.flows.get(key) {
    Some(f) => f
    None => {
      let mut listener_pid = 0
      let mut listener = ""
      let (entry, bound_off_tun) = if e.peer.addr.is_loopback() {
        match (self.env.listener_pid)(e.peer.addr, e.peer.port) {
          Some(owner) if self.is_core(owner) &&
            !self.api_ports.contains(e.peer.port) => {
            listener_pid = owner
            listener = base_name(self.core_pids[owner]).to_lower()
            (Some(ProxyPort), false)
          }
          _ => (None, false)
        }
      } else {
        let (entry, bound) = self.classify_path(e.sock.addr, e.peer.addr)
        (Some(entry), bound)
      }
      guard entry is Some(entry) else {
        // Loopback traffic between ordinary processes.
        self.dropped_loopback += bytes
        return
      }
      let f : Flow = {
        key,
        listener_pid,
        listener,
        image: self.image_of(e.pid),
        entry,
        bound_off_tun,
        first: e.t,
        observed_snapshot: false,
        last: e.t,
        up: 0L,
        down: 0L,
        minutes: Map([]),
        pending: Map([]),
      }
      self.flows[key] = f
      self.order.push(key)
      f
    }
  }
  if e.proto == Tcp && (flow.entry == Tun || flow.entry == ProxyPort) {
    self.tcp.observe(key, e, App)
  }
  if e.t > flow.last {
    flow.last = e.t
  }
  if flow.entry == Tun &&
    self.last_snapshot is Some(at) &&
    at >= flow.first &&
    at <= flow.last {
    flow.observed_snapshot = true
  }
  if bytes == 0L {
    return
  }
  let minute = e.t / (60L * ticks_per_second)
  let (u, d) = match flow.minutes.get(minute) {
    Some(v) => v
    None => (0L, 0L)
  }
  let (pu, pd) = match flow.pending.get(minute) {
    Some(v) => v
    None => (0L, 0L)
  }
  if e.kind == Send {
    flow.up += bytes
    flow.minutes[minute] = (u + bytes, d)
    flow.pending[minute] = (pu + bytes, pd)
  } else {
    flow.down += bytes
    flow.minutes[minute] = (u, d + bytes)
    flow.pending[minute] = (pu, pd + bytes)
  }
}

///|
fn Engine::add_core_info(self : Engine, port : Int32, info : CoreInfo) -> Unit {
  match self.core_by_port.get(port) {
    Some(xs) => xs.push(info)
    None => self.core_by_port[port] = [info]
  }
}

///|
/// Adds the connections of one /connections snapshot taken at time t.
pub fn Engine::on_core_snapshot(
  self : Engine,
  t : Ticks,
  snap : @mihomo.Snapshot,
) -> Unit {
  self.last_snapshot = Some(t)
  for c in snap.conns {
    if self.seen_core_ids.get(c.id) is Some(known) {
      // Still alive at t: extends the time it can be joined with.
      if t > known.seen_until {
        known.seen_until = t
      }
      continue
    }
    let group = match c.chains {
      [] => ""
      xs => xs[xs.length() - 1]
    }
    let info : CoreInfo = {
      t: match c.start {
        Some(s) => s
        None => t
      },
      network: c.network,
      process: c.process,
      host: c.host,
      port: c.dest_port,
      outbound: c.outbound(),
      group,
      rule: if c.rule_payload == "" {
        c.rule
      } else {
        "\{c.rule}(\{c.rule_payload})"
      },
      log_owner: 0,
      file_decision: None,
      from_snapshot: true,
      seen_until: t,
    }
    self.seen_core_ids[c.id] = info
    self.add_core_info(c.source_port, info)
  }
}

///|
/// Adds one routed-connection log line received at time t.
pub fn Engine::on_core_log(
  self : Engine,
  t : Ticks,
  l : @mihomo.ConnLog,
) -> Unit {
  match l.outbound_type {
    "" => ()
    "direct" => self.outbound_kinds[l.outbound] = CoreDirect
    "block" => self.outbound_kinds[l.outbound] = CoreReject
    _ => self.outbound_kinds[l.outbound] = Node(l.outbound)
  }
  self.add_core_info(l.source_port, {
    t,
    network: l.network,
    process: l.process,
    host: if @netaddr.IpAddr::parse(l.dest_host) is Some(_) {
      ""
    } else {
      l.dest_host
    },
    port: l.dest_port,
    outbound: l.outbound,
    group: l.group,
    rule: if l.rule_payload == "" {
      l.rule
    } else {
      "\{l.rule}(\{l.rule_payload})"
    },
    log_owner: 0,
    file_decision: None,
    from_snapshot: false,
    seen_until: t,
  })
}

///|
/// File evidence belongs to a single decision. Do not put its tag into
/// the API-wide cache: two cores can use the same tag for different actions.
pub fn Engine::on_local_decision(
  self : Engine,
  t : Ticks,
  d : @mihomo.LocalDecision,
  owner~ : Int32 = 0,
) -> Unit {
  self.add_core_info(d.source_port, {
    t,
    network: d.network,
    process: "",
    host: if @netaddr.IpAddr::parse(d.host) is Some(_) {
      ""
    } else {
      d.host
    },
    port: d.port,
    outbound: d.tag,
    group: "",
    rule: "\{d.core}/\{d.protocol}",
    log_owner: owner,
    file_decision: Some(d),
    from_snapshot: false,
    seen_until: t,
  })
}

///|
fn local_matches(f : Flow, d : @mihomo.LocalDecision, t : Int64) -> Bool {
  // File timestamps may be truncated to whole seconds. Reject stale copies,
  // other adapters, and reused source ports to other TUN destinations.
  if t < f.first - ticks_per_second ||
    t > f.first + 2L * ticks_per_second ||
    d.source.unmap() != f.key.sock.addr.unmap() {
    return false
  }
  if f.entry == ProxyPort {
    return f.listener == d.core + ".exe"
  }
  d.port == f.key.peer.port &&
  @netaddr.IpAddr::parse(d.host) is Some(ip) &&
  ip.unmap() == f.key.peer.addr.unmap()
}

///|
fn abs64(x : Int64) -> Int64 {
  if x < 0L {
    -x
  } else {
    x
  }
}

///|
fn Engine::flow_image(self : Engine, f : Flow) -> String {
  let pid = f.key.pid
  if f.image is Some(name) {
    return name
  }
  if self.created.get_or_default(pid, 0L) != f.key.created {
    return "pid:\{pid}"
  }
  match self.images.get(pid) {
    Some(img) => img
    None => "pid:\{pid}"
  }
}

///|
fn Engine::core_match(self : Engine, f : Flow) -> (CoreInfo?, MatchKind, Int64) {
  guard self.core_by_port.get(f.key.sock.port) is Some(candidates) else {
    return (None, NoMatch, 0L)
  }
  let network = match f.key.proto {
    Tcp => "tcp"
    Udp => "udp"
  }
  let proc = base_name(self.flow_image(f)).to_lower()
  let mut best : CoreInfo? = None
  let mut best_score = 0L
  let outbounds : Array[(String, Exit)] = []
  for c in candidates {
    if c.network != "" && c.network != network {
      continue
    }
    if c.process != "" &&
      !proc.has_prefix("pid:") &&
      c.process.to_lower() != proc {
      continue
    }
    // A snapshot proves the connection was alive from its start until it
    // was last listed; while alive, its source port cannot belong to
    // another socket, so any overlap with the flow is the same connection
    // (this joins connections opened before observation began). A log
    // line only marks the start, so it must be close to the flow's start.
    let dt = abs64(c.t - f.first)
    let overlaps = c.t - join_window <= f.last &&
      c.seen_until + join_window >= f.first
    if (c.from_snapshot && !overlaps) || (!c.from_snapshot && dt > join_window) {
      continue
    }
    if f.entry == ProxyPort && c.log_owner != 0 && f.listener_pid != c.log_owner {
      continue
    }
    if c.file_decision is Some(d) && !local_matches(f, d, c.t) {
      continue
    }
    let action = (c.outbound, self.decision_exit(c))
    if !outbounds.contains(action) {
      outbounds.push(action)
    }
    // Snapshots carry the full chain: prefer them, then the closest time.
    let penalty = if c.from_snapshot { 0L } else { join_window + 1L }
    let score = dt + penalty
    if best is None || score < best_score {
      best = Some(c)
      best_score = score
    }
  }
  match best {
    None => (None, NoMatch, 0L)
    // The same connection is usually seen twice (log line and snapshot):
    // that agrees with itself. Only disagreeing outbounds are ambiguous.
    Some(c) if outbounds.length() > 1 =>
      (Some(c), Ambiguous, abs64(c.t - f.first))
    Some(c) if c.from_snapshot => (Some(c), Snapshot, abs64(c.t - f.first))
    Some(c) if c.file_decision is Some(_) =>
      (Some(c), LocalLog, abs64(c.t - f.first))
    Some(c) => (Some(c), LogLine, abs64(c.t - f.first))
  }
}

///|
fn Engine::decision_exit(self : Engine, c : CoreInfo) -> Exit {
  match c.file_decision {
    None => self.exit_of(c.outbound)
    Some(d) =>
      match d.protocol {
        "direct" => CoreDirect
        "block" => CoreReject
        _ => Node(d.tag)
      }
  }
}

///|
/// The exit an outbound name stands for: what a log said about the tag, or
/// Mihomo's fixed names (sing-box's default tags "direct" and "block" read
/// the same way); any other name is a node.
fn Engine::exit_of(self : Engine, outbound : String) -> Exit {
  match self.outbound_kinds.get(outbound) {
    Some(x) => return x
    None => ()
  }
  match outbound.to_upper() {
    "DIRECT" => CoreDirect
    "REJECT" | "REJECT-DROP" | "BLOCK" => CoreReject
    _ => Node(outbound)
  }
}

///|
/// A flow with everything resolved, as reported by trace and stored rows.
#derive(Eq, Debug)
pub(all) struct FlowSummary {
  pid : Int32
  process : String
  proto : Proto
  sock : Endpoint
  peer : Endpoint
  entry : Entry
  exit : Exit
  group : String
  rule : String
  domain : String
  domain_source : DomainSource
  /// Port the application meant to reach: the peer port, or for flows
  /// through a proxy port the target port reported by the core.
  target_port : Int32
  first : Ticks
  last : Ticks
  up : Int64
  down : Int64
  /// Entered TUN, lasted long, and the core never reported it.
  inconsistent : Bool
  /// How the exit was found.
  match_kind : MatchKind
  /// Distance between the flow's start and the matched core record.
  match_dt : Int64
  /// Route pointed at TUN, but the socket was bound to another adapter.
  bound_off_tun : Bool
}

///|
fn Engine::summarize(self : Engine, f : Flow) -> FlowSummary {
  let (core, original_kind, original_dt) = match f.entry {
    ProxyPort | Tun => self.core_match(f)
    Direct | Lan => (None, NoMatch, 0L)
  }
  let hint = if core is None &&
    (f.entry == Tun || f.entry == ProxyPort) &&
    f.key.proto == Tcp &&
    !f.observed_snapshot {
    self.tcp.infer(f)
  } else {
    None
  }
  let (match_kind, match_dt) = match hint {
    Some((_, dt, _)) => (TcpEvidence, dt)
    None => (original_kind, original_dt)
  }
  let exit = match (f.entry, core) {
    (Direct, _) | (Lan, _) => NotProxied
    (_, Some(c)) => self.decision_exit(c)
    (_, None) =>
      match hint {
        Some((x, _, _)) => x
        None => Unknown
      }
  }
  let (domain, domain_source) = match (f.entry, core) {
    (_, Some(c)) if c.host != "" => (c.host, FromCore)
    // The peer of a proxy-port flow is the proxy itself: a name that
    // resolves to it (say "localhost") says nothing about the target.
    (ProxyPort, _) => ("", NoDomain)
    _ =>
      match self.dns_by_proc.get((f.key.pid, f.key.created, f.key.peer.addr)) {
        Some(n) => (n, FromProcessDns)
        None =>
          match self.dns_any.get(f.key.peer.addr) {
            Some(n) => (n, FromAnyDns)
            None => ("", NoDomain)
          }
      }
  }
  {
    pid: f.key.pid,
    process: self.flow_image(f),
    proto: f.key.proto,
    sock: f.key.sock,
    peer: f.key.peer,
    entry: f.entry,
    exit,
    group: match core {
      Some(c) => c.group
      None => ""
    },
    rule: match core {
      Some(c) => c.rule
      None =>
        match hint {
          Some((_, _, why)) => why
          None => ""
        }
    },
    domain,
    domain_source,
    target_port: match core {
      Some(c) if c.port > 0 => c.port
      _ => f.key.peer.port
    },
    first: f.first,
    last: f.last,
    up: f.up,
    down: f.down,
    inconsistent: f.entry == Tun &&
    core is None &&
    // No API coverage means unknown exit, not contradictory evidence.
    f.observed_snapshot &&
    // DNS hijacked by TUN is answered inside the core without a
    // connection record, so it is not an inconsistency.
    f.key.peer.port != 53 &&
    f.last - f.first > inconsistent_after,
    match_kind,
    match_dt,
    bound_off_tun: f.bound_off_tun,
  }
}

///|
/// All flows in first-seen order.
pub fn Engine::flows(self : Engine) -> Array[FlowSummary] {
  self.order.map(k => self.summarize(self.flows[k]))
}

///|
/// The pid and all its descendants seen through ProcStart events.
pub fn Engine::process_tree(self : Engine, root : Int32) -> Array[Int32] {
  let out = [root]
  let mut i = 0
  while i < out.length() {
    let parent = out[i]
    for pid, ppid in self.parents {
      if ppid == parent && !out.contains(pid) && pid != parent {
        out.push(pid)
      }
    }
    i += 1
  }
  out
}

///|
/// One aggregated ledger row (PLAN.md §3, table usage).
#derive(Eq, Debug)
pub(all) struct UsageRow {
  minute : Int64
  app : String
  process : String
  domain : String
  entry : Entry
  exit : Exit
  /// The exit came from disagreeing core records (MatchKind::Ambiguous).
  ambiguous : Bool
  rule : String
  up : Int64
  down : Int64
}

///|
/// Aggregates flows into per-minute rows keyed by (minute, app, process,
/// domain, entry, exit, ambiguous, rule). Rows are sorted by minute, then by first
/// appearance.
pub fn Engine::usage_rows(
  self : Engine,
  rules : @rules.RuleSet,
) -> Array[UsageRow] {
  let rows : Map[
    (Int64, String, String, String, Entry, Exit, Bool, String),
    (Int64, Int64),
  ] = Map([])
  let keys = []
  for key in self.order {
    let flow = self.flows[key]
    let f = self.summarize(flow)
    let domain = if f.domain == "" { None } else { Some(f.domain) }
    let app = match rules.classify(f.process, domain) {
      Some(c) => c.app
      None => "Unknown"
    }
    for minute, v in flow.minutes {
      let k = (
        minute,
        app,
        base_name(f.process),
        f.domain,
        f.entry,
        f.exit,
        f.match_kind == Ambiguous,
        f.rule,
      )
      match rows.get(k) {
        Some((u, d)) => rows[k] = (u + v.0, d + v.1)
        None => {
          rows[k] = v
          keys.push(k)
        }
      }
    }
  }
  keys.sort_by((a, b) => a.0.compare(b.0))
  keys.map(k => {
    let (u, d) = rows[k]
    {
      minute: k.0,
      app: k.1,
      process: k.2,
      domain: k.3,
      entry: k.4,
      exit: k.5,
      ambiguous: k.6,
      rule: k.7,
      up: u,
      down: d,
    }
  })
}

///|
#derive(Eq, Debug)
pub(all) struct Totals {
  by_entry : Map[Entry, (Int64, Int64)]
  /// Bytes that entered a core but matched no core record.
  unknown_exit : Int64
  /// Bytes whose core records disagree on the outbound (MatchKind::Ambiguous).
  ambiguous_exit : Int64
  core_outbound_up : Int64
  core_outbound_down : Int64
  dropped_mirror : Int64
  dropped_loopback : Int64
}

///|
pub fn Engine::totals(self : Engine) -> Totals {
  let by_entry = Map([])
  let mut unknown_exit = 0L
  let mut ambiguous_exit = 0L
  for f in self.flows() {
    let (u, d) = match by_entry.get(f.entry) {
      Some(v) => v
      None => (0L, 0L)
    }
    by_entry[f.entry] = (u + f.up, d + f.down)
    if f.exit == Unknown {
      unknown_exit += f.up + f.down
    }
    if f.match_kind == Ambiguous {
      ambiguous_exit += f.up + f.down
    }
  }
  {
    by_entry,
    unknown_exit,
    ambiguous_exit,
    core_outbound_up: self.core_out_up,
    core_outbound_down: self.core_out_down,
    dropped_mirror: self.dropped_mirror,
    dropped_loopback: self.dropped_loopback,
  }
}

///|
/// Hands out the bytes counted since the previous call, as usage rows, for
/// flows whose first event is older than `settle` (default: the join
/// window), so that their exit has had time to resolve. Later bytes of the
/// same flow come out on later calls with the same resolution.
pub fn Engine::take_usage(
  self : Engine,
  rules : @rules.RuleSet,
  now : Ticks,
  settle~ : Int64 = join_window,
) -> Array[UsageRow] {
  let rows : Map[
    (Int64, String, String, String, Entry, Exit, Bool, String),
    (Int64, Int64),
  ] = Map([])
  let keys = []
  for k in self.order {
    let flow = self.flows[k]
    if flow.pending.length() == 0 || flow.first > now - settle {
      continue
    }
    let f = self.summarize(flow)
    let domain = if f.domain == "" { None } else { Some(f.domain) }
    let app = match rules.classify(f.process, domain) {
      Some(c) => c.app
      None => "Unknown"
    }
    for minute, v in flow.pending {
      let rk = (
        minute,
        app,
        base_name(f.process),
        f.domain,
        f.entry,
        f.exit,
        f.match_kind == Ambiguous,
        f.rule,
      )
      match rows.get(rk) {
        Some((u, d)) => rows[rk] = (u + v.0, d + v.1)
        None => {
          rows[rk] = v
          keys.push(rk)
        }
      }
    }
    flow.pending.clear()
  }
  keys.map(k => {
    let (u, d) = rows[k]
    {
      minute: k.0,
      app: k.1,
      process: k.2,
      domain: k.3,
      entry: k.4,
      exit: k.5,
      ambiguous: k.6,
      rule: k.7,
      up: u,
      down: d,
    }
  })
}

///|
/// Forgets flows idle for longer than `idle` whose bytes were all handed
/// out, and core records older than `idle`. Returns how many flows went.
/// Keeps memory bounded in the long-running collector.
pub fn Engine::evict_idle(
  self : Engine,
  now : Ticks,
  idle : Int64,
  protect~ : (Int32) -> Bool = _ => false,
) -> Int32 {
  self.tcp.prune(now - idle)
  let keep = []
  let mut gone = 0
  for k in self.order {
    let f = self.flows[k]
    if f.last < now - idle && f.pending.length() == 0 && !protect(k.pid) {
      self.flows.remove(k)
      gone += 1
    } else {
      keep.push(k)
    }
  }
  self.order.clear()
  for k in keep {
    self.order.push(k)
  }
  // A core record stays while its connection was seen recently: a
  // long-lived connection is relisted by every snapshot, which moves
  // seen_until, however long ago it started.
  let ports = self.core_by_port.keys().collect()
  for port in ports {
    let fresh = self.core_by_port[port].filter(c => c.seen_until >= now - idle)
    if fresh.length() == 0 {
      self.core_by_port.remove(port)
    } else {
      self.core_by_port[port] = fresh
    }
  }
  // Forgotten ids are re-added if a later snapshot lists them again.
  let ids = self.seen_core_ids.keys().collect()
  for id in ids {
    if self.seen_core_ids[id].seen_until < now - idle {
      self.seen_core_ids.remove(id)
    }
  }
  gone
}

///|
pub fn Engine::flow_count(self : Engine) -> Int32 {
  self.order.length()
}

///|
/// Summaries of the flows owned by the given processes.
pub fn Engine::flows_of(
  self : Engine,
  pids : Array[Int32],
) -> Array[FlowSummary] {
  self.order
  .filter(k => pids.contains(k.pid))
  .map(k => self.summarize(self.flows[k]))
}

///|
pub fn Engine::parent_of(self : Engine, pid : Int32) -> Int32? {
  self.parents.get(pid)
}

///|
pub fn Engine::image_of(self : Engine, pid : Int32) -> String? {
  self.images.get(pid)
}
