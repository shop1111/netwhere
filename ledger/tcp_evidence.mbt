// A second, deliberately weaker source of evidence. No packet contents,
// command lines, static proxy lists or log files. Only completed TCP pairs.
// Lengths are NOT unique identifiers; overlapping candidates must abstain.

///|
#derive(Eq)
priv enum TcpSide {
  App
  Mirror
  Core
}

///|
priv struct TcpTrail {
  key : FlowKey
  side : TcpSide
  kind : NetKind
  start : Ticks
  mut last : Ticks
  mut closed : Bool
  mut invalid : Bool
  // Positive = sent, negative = received. Merge adjacent same-direction
  // fragments to tolerate different TCP segmentation across the relay.
  runs : Array[Int64]
  times : Array[Ticks]
}

///|
priv struct TcpIndex {
  trails : Map[FlowKey, TcpTrail]
  buckets : Map[Int64, Array[TcpTrail]]
  mut lost_until : Ticks
}

///|
fn TcpIndex::new() -> TcpIndex {
  { trails: Map([]), buckets: Map([]), lost_until: -1L, }
}

///|
fn TcpIndex::observe(
  self : TcpIndex,
  key : FlowKey,
  e : NetEvent,
  side : TcpSide,
) -> Unit {
  guard self.trails.get(key) is Some(t) else {
    if e.kind != Connect && e.kind != Accept {
      return
    }
    if self.trails.length() >= 8192 {
      self.lost_until = e.t + ticks_per_second
      return
    }
    let t : TcpTrail = {
      key,
      side,
      kind: e.kind,
      start: e.t,
      last: e.t,
      closed: false,
      invalid: false,
      runs: [],
      times: [],
    }
    self.trails[key] = t
    let bucket = e.t / ticks_per_second
    if !self.buckets.contains(bucket) {
      self.buckets[bucket] = []
    }
    self.buckets[bucket].push(t)
    return
  }
  if e.t < t.last || t.closed || t.side != side {
    t.invalid = true
  }
  t.last = e.t
  if t.invalid {
    return
  }
  match e.kind {
    Disconnect => t.closed = true
    Send | Recv => {
      if e.size <= 0 {
        return
      }
      let n = t.runs.length()
      let len = if e.kind == Send {
        e.size.to_int64()
      } else {
        -e.size.to_int64()
      }
      if n > 0 && (t.runs[n - 1] > 0L) == (len > 0L) {
        t.runs[n - 1] += len
      } else if n < 64 {
        t.runs.push(len)
        t.times.push(e.t)
      } else {
        t.invalid = true
      }
    }
    // Retransmission, tuple reuse or incomplete sequence.
    _ => t.invalid = true
  }
}

///|
fn TcpIndex::prune(self : TcpIndex, before : Ticks) -> Unit {
  for bucket in self.buckets.keys().collect() {
    if (bucket + 1L) * ticks_per_second > before {
      continue
    }
    for t in self.buckets[bucket] {
      self.trails.remove(t.key)
    }
    self.buckets.remove(bucket)
  }
}

///|
// Lengths consistent with a SOCKS5 greeting, method choice, IPv4/IPv6
// CONNECT and reply. Never assume a protocol from a well-known port.
fn TcpTrail::socks(self : TcpTrail) -> Bool {
  self.runs is [3L | 4L, -2L, 10L | 22L, -10L | -22L, ..]
}

///|
fn TcpTrail::complete(self : TcpTrail) -> Bool {
  self.closed &&
  !self.invalid &&
  self.runs.length() >= 4 &&
  self.last - self.start <= 30L * ticks_per_second
}

///|
// A forwarding socket's final half-close can omit the last return burst.
// Allow that only on the internal mirror, never on the actual egress.
fn TcpTrail::mirrors(self : TcpTrail, client : TcpTrail) -> Bool {
  let n = self.runs.length()
  guard self.complete() &&
    self.kind == Accept &&
    abs64(self.start - client.start) <= ticks_per_second / 10L &&
    abs64(self.last - client.last) <= ticks_per_second &&
    n >= client.runs.length() - 1 &&
    n <= client.runs.length() else {
    return false
  }
  for i, len in self.runs {
    if len != -client.runs[i] {
      return false
    }
  }
  true
}

///|
fn TcpTrail::same_stream(
  self : TcpTrail,
  client : TcpTrail,
  skip : Int32,
  head : Int32,
) -> Bool {
  guard self.complete() &&
    self.kind == Connect &&
    self.runs.length() - skip == client.runs.length() - head &&
    abs64(self.last - client.last) <= ticks_per_second else {
    return false
  }
  let mut up = 0L
  let mut down = 0L
  for i in skip..<self.runs.length() {
    let j = i - skip + head
    let len = self.runs[i]
    // Windows may report Send only after the relay's matching Send.
    // Require a short absolute gap, not a causal order between two PIDs.
    if len != client.runs[j] ||
      abs64(self.times[i] - client.times[j]) > ticks_per_second {
      return false
    }
    if len > 0L {
      up += len
    } else {
      down -= len
    }
  }
  up >= 64L && down >= 64L
}

///|
fn TcpIndex::infer(self : TcpIndex, f : Flow) -> (Exit, Int64, String)? {
  guard f.first > self.lost_until &&
    self.trails.get(f.key) is Some(app) &&
    app.side == App &&
    app.kind == Connect &&
    app.start == f.first &&
    app.complete() &&
    app.last == f.last else {
    return None
  }
  let head = if f.entry == ProxyPort { 4 } else { 0 }
  guard (head == 0 || app.socks()) &&
    app.runs.length() >= head + 4 &&
    app.runs[head] > 0L else {
    return None
  }
  let nearby = []
  let second = app.start / ticks_per_second
  for bucket in (second - 1L)..<(second + 2L) {
    guard self.buckets.get(bucket) is Some(items) else { continue }
    for t in items {
      if abs64(t.start - app.start) <= ticks_per_second &&
        t.start <= app.last &&
        t.last >= app.start {
        nearby.push(t)
      }
    }
  }
  // A TUN kernel stack emits an Accept on the adapter's own subnet.
  // A loopback proxy must accept the precise reverse socket in its PID.
  let inbound = nearby.filter(t => {
    if f.entry == Tun {
      t.side == Mirror && t.key.sock.addr == f.key.sock.addr && t.mirrors(app)
    } else {
      t.side == Core &&
      t.key.pid == f.listener_pid &&
      t.key.sock == f.key.peer &&
      t.key.peer == f.key.sock &&
      t.mirrors(app)
    }
  })
  guard inbound is [accepted] else { return None }
  let owner = accepted.key
  let mut egress : TcpTrail? = None
  for t in nearby {
    if t.side == App {
      // A second TUN client may have an indistinguishable mirror.
      if head == 0 && t.key != app.key && t.key.sock.addr == app.key.sock.addr {
        return None
      }
      continue
    }
    if t.key.pid != owner.pid ||
      t.key.created != owner.created ||
      t.key == owner {
      continue
    }
    if t.kind == Accept || egress is Some(_) {
      return None
    }
    egress = Some(t)
  }
  guard egress is Some(out) &&
    out.start >= accepted.start - 100_000L &&
    out.start >= app.start - 100_000L &&
    out.side == Core else {
    return None
  }
  let peer = out.key.peer
  let dt = abs64(out.start - app.start)
  let why = "ETW TCP pid=\{owner.pid} peer=\{peer} turns=\{app.runs.length()-head}"
  if peer.addr.is_loopback() {
    // A second local core can terminate an opaque transport. Observe
    // the exact reversed socket AND the recovered stream on its egress.
    // No inference about the cipher or the remote public IP.
    guard out.complete() && peer != f.key.peer else { return None }
    let relays = nearby.filter(t => {
      t.side == Core &&
      t.key.pid != owner.pid &&
      t.key.sock == peer &&
      t.key.peer == out.key.sock &&
      t.mirrors(out)
    })
    guard relays is [relay] else { return None }
    let next = nearby.filter(t => {
      t.key.pid == relay.key.pid &&
      t.key.created == relay.key.created &&
      t.key != relay.key
    })
    guard next is [last] &&
      last.side == Core &&
      last.start >= relay.start - 100_000L &&
      !last.key.peer.addr.is_loopback() &&
      (head > 0 || last.key.peer == f.key.peer) &&
      last.same_stream(app, 0, head) else {
      return None
    }
    return Some(
      (LikelyProxy(peer.to_string()), dt, why + " relay-pid=\{relay.key.pid}"),
    )
  }
  if out.socks() {
    guard peer != f.key.peer && out.same_stream(app, 4, head) else {
      return None
    }
    return Some((LikelyProxy(peer.to_string()), dt, why + " SOCKS-like"))
  }
  guard !peer.addr.is_unspecified() &&
    (head > 0 || peer == f.key.peer) &&
    out.same_stream(app, 0, head) else {
    return None
  }
  Some((LikelyDirect, dt, why + " unchanged"))
}
