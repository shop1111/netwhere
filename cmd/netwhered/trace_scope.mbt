///|
/// Windows can reuse a PID while a trace is waiting for the ETW tail.
/// Keep the command's membership and time bounds separate from the
/// collector-wide image/parent cache.
priv struct Member {
  pid : Int32
  parent : Int32
  image : String
  first : Int64
  mut last : Int64?
}

///|
priv struct TraceScope {
  members : Array[Member]
  pending_tcp : Map[(Int32, @ledger.Endpoint, @ledger.Endpoint), Bool]
  mut last_delivery : Int64
  mut retried : Bool
}

///|
fn TraceScope::new(
  root : Int32,
  parent : Int32,
  image : String,
  since : Int64,
) -> TraceScope {
  {
    pending_tcp: Map([]),
    last_delivery: 0L,
    retried: false,
    members: [{ pid: root, parent, image, first: since, last: None, }],
  }
}

///|
fn TraceScope::contains(self : TraceScope, pid : Int32, t : Int64) -> Bool {
  self.members
  .iter()
  .any(m => {
    m.pid == pid && t >= m.first && (m.last is None || t <= m.last.unwrap())
  })
}

///|
fn TraceScope::start(self : TraceScope, p : @ledger.ProcStart) -> Unit {
  if p.t < self.members[0].first {
    return
  }
  if p.pid == self.members[0].pid &&
    p.ppid == self.members[0].parent &&
    self.members[0].last is None {
    self.members[0] = {
      pid: p.pid,
      parent: p.ppid,
      image: p.image,
      first: p.create_time,
      last: None,
    }
    return
  }
  self.stop(p.pid, p.t)
  if self.contains(p.ppid, p.t) {
    self.members.push({
      pid: p.pid,
      parent: p.ppid,
      image: p.image,
      first: p.create_time,
      last: None,
    })
  }
}

///|
fn TraceScope::stop(self : TraceScope, pid : Int32, t : Int64) -> Unit {
  for m in self.members {
    if m.pid == pid && m.last is None && t >= m.first {
      m.last = Some(t)
    }
  }
}

///|
fn TraceScope::pids(self : TraceScope) -> Array[Int32] {
  self.members.map(m => m.pid)
}

///|
fn TraceScope::processes(self : TraceScope) -> Array[(Int32, Int32, String)] {
  self.members.map(m => (m.pid, m.parent, m.image))
}

///|
/// TCP close-notify and Disconnect can occur *after* ProcessStop. Only
/// wait for sockets already observed during this command, never another
/// process reusing its PID. A missing close is bounded by the inbox timeout.
fn TraceScope::network(
  self : TraceScope,
  e : @ledger.NetEvent,
  delivered : Int64,
) -> Unit {
  let key = (e.pid, e.sock, e.peer)
  if e.proto == Tcp && self.pending_tcp.contains(key) {
    if e.kind == Disconnect {
      self.pending_tcp.remove(key)
    }
  } else if self.contains(e.pid, e.t) {
    if e.proto == Tcp && e.kind != Disconnect {
      self.pending_tcp[key] = true
    }
  } else {
    return
  }
  self.last_delivery = delivered
}

///|
/// ProcessStop and TCP events arrive on different ETW buffers. Allow two
/// more polling intervals after the last relevant delivery, even if the
/// normal two-second finishing delay has already elapsed.
fn TraceScope::tail_ready(self : TraceScope, now : Int64) -> Bool {
  self.pending_tcp.is_empty() &&
  self.members[0].last is Some(_) &&
  now - self.last_delivery >= 4_000_000L
}
