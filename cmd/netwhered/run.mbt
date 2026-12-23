// `netwhered run`: the background collector (PLAN.md section 3).
//
// Every 200 ms: drain ETW into the engine, read the mailbox, advance
// requests. Every 5 s: heartbeat, config reload check. Every 10 s: write
// settled usage and evict idle flows. Every 15 s: refresh what the core is
// (pids, TUN adapters). Hourly: retention.

///|
priv struct RunOptions {
  inputs : FileInputs
  no_controller : Bool
  data_dir : String
  secs : Int32
  decoder : @etw.Decoder
}

///|
priv struct Live {
  no_controller : Bool
  dir : String
  db : @store.Db
  engine : @ledger.Engine
  mut rules : @rules.RuleSet
  mut config : @config.Config
  mut config_mtime : (Int64, Int32)
  inbox : @mailbox.Inbox
  /// Confirmed command trees, scoped to this trace only.
  traces : Map[String, TraceScope]
  mut paused : Bool
  /// A stop request arrived: leave the main loop and shut down cleanly.
  mut stopping : Bool
  mut core_link : String
  mut last_error : String
  degraded : Bool
  started : Int64
  owner_sid : String
  routes : TunRoutes
  listeners : Map[(@netaddr.IpAddr, Int32), Int32]
  mut listeners_at : Int64
  log : StringBuilder
  /// minute -> (collector, core, link) ticks not yet written (coverage).
  cov : Map[Int64, (Int64, Int64, Int64)]
  mut cov_at : Int64
  mut cov_lost : Int64
  mut cov_dropped : Int64
}

///|
let sec : Int64 = 10_000_000L

///|
fn Live::note(self : Live, msg : String) -> Unit {
  self.log.write_string("\{@sys.now()} \{msg}\n")
}

///|
async fn Live::flush_log(self : Live) -> Unit {
  let text = self.log.to_string()
  if text.length() == 0 {
    return
  }
  self.log.reset()
  let path = self.dir + "\\netwhered.log"
  // Keep the log small: rotate once at 5 MB.
  let size = @fs.file_size(path) catch { _ => 0L }
  if size > 5_000_000L {
    @fs.rename(path, path + ".old", replace=true) catch {
      _ => ()
    }
  }
  @fs.write_file(path, text, append=true, create_mode=OpenOrCreate) catch {
    _ => ()
  }
}

///|
fn Live::refresh_listeners(self : Live, now : Int64) -> Unit {
  let ls = @route.tcp_listeners() catch { _ => return }
  self.listeners.clear()
  for l in ls {
    self.listeners[(l.addr, l.port)] = l.pid
  }
  self.listeners_at = now
}

///|
fn Live::listener_pid(
  self : Live,
  ip : @netaddr.IpAddr,
  port : Int32,
) -> Int32? {
  let wildcard = if ip.is_v4() {
    @netaddr.IpAddr::v4(0, 0, 0, 0)
  } else {
    @netaddr.IpAddr::V6(0, 0)
  }
  let find = fn() {
    match self.listeners.get((ip, port)) {
      Some(p) => Some(p)
      None => self.listeners.get((wildcard, port))
    }
  }
  match find() {
    Some(p) => Some(p)
    None => {
      // A listener that appeared since the last refresh: refresh at most
      // once a second.
      let now = @sys.now()
      if now - self.listeners_at > sec {
        self.refresh_listeners(now)
        find()
      } else {
        None
      }
    }
  }
}

///|
async fn read_text(path : String) -> String? {
  if !@fs.exists(path) {
    return None
  }
  Some(@fs.read_file(path).text()) catch {
    _ => None
  }
}

///|
/// Built-in rules ship as builtin-rules.txt in the data directory.
async fn load_rules(
  dir : String,
  config : @config.Config,
) -> (@rules.RuleSet, Int32) {
  let set = @rules.RuleSet::new()
  let n = match read_text(dir + "\\builtin-rules.txt") {
    Some(text) => @rules.load_builtin(set, text) catch { _ => 0 }
    None => 0
  }
  config.apply_rules(set)
  (set, n)
}

///|
/// Reloads config.json when its modification time changed.
async fn Live::check_config(self : Live) -> Unit {
  let path = self.dir + "\\config.json"
  let mtime = if @fs.exists(path) {
    @fs.mtime(path) catch {
      _ => (0L, 0)
    }
  } else {
    (0L, 0)
  }
  if mtime == self.config_mtime {
    return
  }
  self.config_mtime = mtime
  let text = read_text(path).unwrap_or("")
  match (Ok(@config.parse(text)) catch { e => Err(e) }) {
    Ok(c) => {
      let c = if self.no_controller { { ..c, controller: "", } } else { c }
      self.config = c
      // The controller port is the core's API, not a proxy inbound.
      self.engine.set_api_ports(
        match @ledger.controller_port(c.controller) {
          Some(p) => [p]
          None => []
        },
      )
      let (set, n) = load_rules(self.dir, c)
      self.rules = set
      self.note(
        "config loaded: \{c.rules.length()} user rules, \{n} built-in patterns",
      )
    }
    Err(e) => {
      // Keep the previous configuration.
      self.last_error = e.to_string()
      self.note(e.to_string())
    }
  }
}

///|
fn Live::checks(self : Live) -> @mailbox.Checks {
  {
    client_problem: pid => {
      match @sys.process_user_sid(pid) {
        None => Some("client process not found")
        Some(sid) if sid != self.owner_sid =>
          Some("client belongs to another user")
        Some(_) =>
          match @sys.process_elevated(pid) {
            Some(false) => None
            Some(true) => Some("client process is elevated")
            None => Some("client process cannot be inspected")
          }
      }
    },
    // The command is suspended until confirmation. ETW may still describe
    // a previous process with the same PID. Never authorize from that cache.
    parent_of: pid => {
      @sys.process_list().iter().find_first(e => e.pid == pid).map(e => e.ppid)
    },
  }
}

///|
fn Live::trace_pids(self : Live) -> Array[Int32] {
  let out = []
  for _, scope in self.traces {
    for p in scope.pids() {
      out.push(p)
    }
  }
  out
}

///|
fn Live::request_row(self : Live, id : String) -> @store.RequestRow? {
  guard self.inbox.requests.get(id) is Some(r) else { return None }
  Some({
    id: r.id,
    kind: match r.kind {
      Trace => "trace"
      Pause => "pause"
      Resume => "resume"
      Stop => "stop"
    },
    client_pid: r.client_pid,
    root_pid: r.root_pid,
    state: @mailbox.state_name(r.state),
    reason: r.reason,
    created: r.created,
    updated: r.updated,
  })
}

///|
fn Live::apply_effects(self : Live, fx : Array[@mailbox.Effect]) -> Unit {
  // Results first, then states: a client that sees "complete" can read them.
  for e in fx {
    match e {
      Track(_, _) => () // no command traffic before the suspended root is confirmed
      Narrow(id, root) => {
        let r = self.inbox.requests[id]
        let image = @sys.process_name(root).unwrap_or("")
        self.traces[id] = TraceScope::new(root, r.client_pid, image, r.created)
        if image != "" {
          self.engine.seed_process(root, image)
        }
      }
      Finish(id) => {
        let req = self.inbox.requests.get(id)
        match (self.traces.get(id), req) {
          (Some(scope), Some(r)) if r.state == Complete && r.root_pid > 0 => {
            let procs = scope.processes()
            let flows = self.engine
              .flows_of(scope.pids())
              .filter(f => scope.contains(f.pid, f.first))
            self.db.put_trace(id, procs, flows, self.engine.proxy_present()) catch {
              err => self.note("trace \{id}: \{err}")
            }
          }
          _ => ()
        }
        self.traces.remove(id)
      }
      Pause => {
        self.paused = true
        self.note("paused")
      }
      Resume => {
        self.paused = false
        self.note("resumed")
      }
      Stop => {
        self.stopping = true
        self.note("stop requested")
      }
      Changed(id) =>
        // Flush once when the command exits. The normal finishing interval
        // still lets the asynchronous consumer deliver its buffered events.
        if self.inbox.requests.get(id) is Some(r) && r.state == Finishing {
          let code = @etw.flush()
          if code != 0 {
            self.note("ETW flush failed: Win32 error \{code}")
          }
        }
    }
  }
  for e in fx {
    if e is Changed(id) && self.request_row(id) is Some(row) {
      self.db.put_request(row) catch {
        err => self.note("request \{id}: \{err}")
      }
    }
  }
}

///|
/// Reads and deletes every message file, oldest name first.
async fn Live::read_mailbox(self : Live) -> Unit {
  let dir = self.dir + "\\requests"
  let names = @fs.readdir(dir, sort=true) catch { _ => return }
  let now = @sys.now()
  for name in names {
    guard name.has_suffix(".json") else { continue }
    let path = dir + "\\" + name
    let size = @fs.file_size(path) catch { _ => 0L }
    let text = if size > @mailbox.max_message_bytes.to_int64() {
      ""
    } else {
      read_text(path).unwrap_or("")
    }
    @fs.remove(path, allow_missing=true) catch {
      _ => ()
    }
    match (Ok(@mailbox.parse_message(text)) catch { e => Err(e) }) {
      Ok(m) => self.apply_effects(self.inbox.apply(m, now, self.checks()))
      Err(@mailbox.MessageError(why)) =>
        self.note("mailbox: ignored \{name}: \{why}")
    }
  }
  let effects = self.inbox.tick(now, self.checks(), tail_ready=r => {
    if self.degraded {
      return true
    }
    guard self.traces.get(r.id) is Some(scope) else { return true }
    if scope.tail_ready(now) {
      // The core is not part of the command tree. Its outbound Disconnect
      // can still be in another ETW buffer after curl has completely exited.
      if now - r.done_at >= @mailbox.finish_delay + 15_000_000L ||
        !self.engine
        .flows_of(scope.pids())
        .iter()
        .any(f => {
          scope.contains(f.pid, f.first) &&
          f.proto == Tcp &&
          f.exit == Unknown &&
          f.up > 0L &&
          f.down > 0L
        }) {
        return true
      }
    }
    if !scope.retried {
      scope.retried = true
      let code = @etw.flush()
      self.note("trace \{r.id}: waiting for delayed events, flush=\{code}")
    }
    false
  })
  self.apply_effects(effects)
}

///|
fn Live::feed(
  self : Live,
  events : Array[@etw.LiveEvent],
  devices : @ledger.DeviceMap,
) -> Unit {
  let delivered = @sys.now()
  for ev in events {
    match ev {
      NetE(e) =>
        if !self.paused {
          self.engine.on_net(e)
          for _, scope in self.traces {
            scope.network(e, delivered)
          }
        }
      OtherE(Dns(raw)) =>
        if @ledger.normalize_dns(raw) is Some(a) {
          self.engine.on_dns(a)
        }
      OtherE(ProcStart(raw)) => {
        let p = @ledger.normalize_proc_start(raw, devices)
        self.engine.on_proc_start(p)
        for _, scope in self.traces {
          scope.start(p)
        }
      }
      OtherE(ProcStop(p)) => {
        self.engine.on_proc_stop(p.pid)
        for _, scope in self.traces {
          if scope.contains(p.pid, p.t) {
            scope.last_delivery = delivered
          }
          scope.stop(p.pid, p.t)
        }
      }
      _ => ()
    }
  }
}

///|
fn Live::write_usage(self : Live, now : Int64, settle : Int64) -> Unit {
  let rows = self.engine.take_usage(self.rules, now, settle~)
  self.db.add_usage(rows, self.engine.proxy_present()) catch {
    e => {
      self.last_error = e.to_string()
      self.note(e.to_string())
    }
  }
}

///|
/// Counts the time since the previous call as covered (or not). A long gap
/// (sleep, hibernation) counts as at most 5 s.
fn Live::tick_coverage(self : Live, now : Int64) -> Unit {
  let dt = now - self.cov_at
  self.cov_at = now
  if dt <= 0L || self.paused || self.degraded {
    return
  }
  let dt = if dt > 5L * sec { 5L * sec } else { dt }
  let minute = now / @store.ticks_per_minute
  let (c, k, l) = self.cov.get(minute).unwrap_or((0L, 0L, 0L))
  let core = self.engine.core_present() && self.config.controller != ""
  self.cov[minute] = (
    c + dt,
    k + (if core { dt } else { 0L }),
    l + (if core && self.core_link == "connected" { dt } else { 0L }),
  )
}

///|
/// Writes the coverage gathered since the previous call; event losses go
/// to the current minute.
fn Live::write_coverage(self : Live, now : Int64) -> Unit {
  let s = @etw.stats()
  let lost = match @etw.session_loss() {
    Some(l) => l.events_lost + l.realtime_buffers_lost
    None => 0L
  }
  let d_lost = if lost >= self.cov_lost { lost - self.cov_lost } else { lost }
  let d_dropped = if s.dropped >= self.cov_dropped {
    s.dropped - self.cov_dropped
  } else {
    s.dropped
  }
  self.cov_lost = lost
  self.cov_dropped = s.dropped
  let minute = now / @store.ticks_per_minute
  if (d_lost > 0L || d_dropped > 0L) && !self.cov.contains(minute) {
    self.cov[minute] = (0L, 0L, 0L)
  }
  let rows = self.cov
    .iter()
    .map(kv => {
      let (c, k, l) = kv.1
      let here = kv.0 == minute
      @report.Coverage::{
        minute: kv.0,
        collector_ticks: c,
        core_ticks: k,
        link_ticks: l,
        etw_lost: if here {
          d_lost
        } else {
          0L
        },
        dropped: if here {
          d_dropped
        } else {
          0L
        },
      }
    })
    .collect()
  self.cov.clear()
  self.db.add_coverage(rows) catch {
    e => {
      self.last_error = e.to_string()
      self.note(e.to_string())
    }
  }
}

///|
fn Live::heartbeat(self : Live, state : String) -> Unit {
  let s = @etw.stats()
  let usage = @sys.self_usage()
  self.db.write_heartbeat({
    pid: @sys.current_pid(),
    started: self.started,
    updated: @sys.now(),
    state,
    degraded: self.degraded,
    core_link: self.core_link,
    last_error: self.last_error,
    events: s.events,
    dropped: s.dropped,
    flows: self.engine.flow_count(),
    private_bytes: usage.private_bytes,
    cpu_ms: usage.cpu_ms,
    callback_ns: s.callback_ns,
    events_lost: match @etw.session_loss() {
      Some(l) => l.events_lost + l.realtime_buffers_lost
      None => 0L
    },
  }) catch {
    e => self.note(e.to_string())
  }
}

///|
/// Refreshes which processes are cores and which adapters are TUN.
async fn Live::refresh_core(self : Live, ctl : @client.Controller) -> Unit {
  let config = @async.with_timeout_opt(2000, () => ctl.configs()) catch {
    _ => None
  }
  let now = @sys.now()
  self.refresh_listeners(now)
  let ls = self.listeners
    .iter()
    .map(kv => @route.TcpListener::{ addr: kv.0.0, port: kv.0.1, pid: kv.1, })
    .collect()
  for pid in core_listener_pids(config, ls) {
    if !self.engine.is_core(pid) {
      let name = match @sys.process_name(pid) {
        Some(n) => @ledger.base_name(n)
        None => "pid:\{pid}"
      }
      self.engine.set_core(pid, name)
      self.note("core: \{name} (\{pid})")
    }
  }
  let tun = @route.detect_tun(config) catch {
    e => {
      self.note("TUN refresh failed, retaining last snapshot: \{e}")
      return
    }
  }
  if self.routes.refresh(self.engine, tun) {
    self.note(
      "tun adapters: " + tun.map(i => i.if_index.to_string()).join(", "),
    )
  }
}

///|
/// ETW session name: "netwhere" for the installed data directory; any
/// other directory (tests, a second instance) gets its own name, because
/// starting a session stops a running one of the same name.
fn session_name(dir : String) -> String {
  if dir.to_lower() == default_data_dir().to_lower() {
    return "netwhere"
  }
  // FNV-1a over the lower-cased path.
  let mut h : UInt32 = 2166136261
  for c in dir.to_lower() {
    h = (h ^ c.to_int().reinterpret_as_uint()) * 16777619
  }
  "netwhere-" + h.to_string(radix=16)
}

///|
async fn run_collector(opts : RunOptions) -> Int32 {
  let dir = opts.data_dir
  @fs.mkdir(dir + "\\requests", recursive=true, allow_exist=true) catch {
    e => {
      println("run: cannot create \{dir}: \{e}")
      return 2
    }
  }
  let db_path = dir + "\\ledger.db"
  // One collector at a time: a fresh heartbeat from another live process
  // means it is running, and starting would stop its ETW session.
  if @fs.exists(db_path) {
    let peek = Ok(@store.Db::open_reader(db_path)) catch { e => Err(e) }
    if peek is Ok(r) {
      let hb = r.heartbeat() catch { _ => None }
      r.close()
      match hb {
        Some(h) if h.state != "stopped" &&
          @sys.now() - h.updated < 15L * sec &&
          h.pid != @sys.current_pid() &&
          // A process snapshot, not OpenProcess: a collector just ended by
          // `schtasks /End` can still be opened for a moment, but it is no
          // longer in the snapshot.
          @sys.process_list()
          .iter()
          .any(p => p.pid == h.pid && p.exe.to_lower() == "netwhered.exe") => {
          println("run: a collector is already running (pid \{h.pid})")
          return 3
        }
        _ => ()
      }
    }
  }
  let db = @store.Db::open_writer(db_path) catch {
    e => {
      println("run: \{e}")
      return 2
    }
  }
  let elevated = @sys.is_elevated()
  let providers = if elevated {
    @etw.all_providers
  } else {
    @etw.unelevated_providers
  }
  let owner_sid = match read_text(dir + "\\owner.sid") {
    Some(s) if s.trim().length() > 0 => s.trim().to_owned()
    _ => @sys.current_user_sid()
  }
  let routes = TunRoutes::new(ip => {
    let r = @route.best_route(ip) catch { _ => return None }
    Some(r.if_index)
  })
  let listeners = Map([])
  // The engine's lookups go through the caches in `live`, which is created
  // right after; the cell breaks the cycle.
  let cell : Ref[Live?] = Ref(None)
  let engine = @ledger.Engine::new({
    via_tun: ip => routes.via_tun(ip),
    listener_pid: (ip, port) => {
      match cell.val {
        Some(l) => l.listener_pid(ip, port)
        None => None
      }
    },
  })
  let live : Live = {
    dir,
    db,
    engine,
    rules: @rules.RuleSet::new(),
    no_controller: opts.no_controller,
    config: if opts.no_controller {
      { ..@config.default(), controller: "", }
    } else {
      @config.default()
    },
    config_mtime: (-1L, 0),
    inbox: @mailbox.Inbox::new(),
    traces: Map([]),
    paused: false,
    stopping: false,
    core_link: "not connected",
    last_error: "",
    degraded: !elevated,
    started: @sys.now(),
    owner_sid,
    routes,
    listeners,
    listeners_at: 0L,
    log: StringBuilder(),
    cov: Map([]),
    cov_at: @sys.now(),
    cov_lost: 0L,
    cov_dropped: 0L,
  }
  cell.val = Some(live)
  live.note(
    "netwhered starting (pid \{@sys.current_pid()}, elevated \{elevated}, data \{dir})",
  )
  // Processes already running: names and parents.
  for e in @sys.process_list() {
    engine.seed_parent(e.pid, e.ppid)
    engine.seed_process(e.pid, @sys.image_path(e.pid).unwrap_or(e.exe))
  }
  live.check_config()
  let devices = @ledger.DeviceMap::new(@route.dos_devices() catch { _ => [] })
  @etw.start(session_name(dir), providers~, decoder=opts.decoder) catch {
    e => {
      live.note("etw: \{e}")
      live.last_error = e.to_string()
      println("run: \{e}")
      live.heartbeat("stopped")
      live.flush_log()
      db.close()
      return 2
    }
  }
  if !elevated {
    live.note("degraded: not elevated, kernel network events unavailable")
  }
  let auto_logs = fn() {
    opts.inputs.discovery.tick(
      live.config.auto_logs && !live.paused,
      owner_sid,
      (t, d, pid) => engine.on_local_decision(t, d, owner=pid),
    )
  }
  auto_logs()
  opts.inputs.discovery.publish(dir, live.started)
  let reader = @etw.Reader::new()
  let begun = @sys.now()
  let body = async fn() {
    let mut last_usage = begun
    let mut last_prune = 0L
    // Each subscription pair belongs to one controller configuration.
    // Leaving the group cancels both before a new address or key is used.
    for ;; {
      let ctl = @client.Controller::new(
        addr=live.config.controller,
        secret=live.config.secret,
      )
      live.core_link = if ctl.addr == "" { "disabled" } else { "not connected" }
      live.refresh_core(ctl)
      let reload = @async.with_task_group(group => {
        group.spawn_bg(no_wait=true, () => {
          ctl.watch_connections(
            1000,
            text => {
              match (Ok(@mihomo.parse_snapshot(text)) catch { e => Err(e) }) {
                Ok(s) => engine.on_core_snapshot(@sys.now(), s)
                Err(_) => ()
              }
            },
            on_state=s => {
              live.core_link = match s {
                Connected => "connected"
                Disconnected(m) => "disconnected: " + m
              }
            },
          )
        })
        group.spawn_bg(no_wait=true, () => {
          let logs = @mihomo.ConnLogParser::new()
          ctl.watch_logs(text => {
            match (Ok(@mihomo.parse_log_message(text)) catch { e => Err(e) }) {
              Ok(m) =>
                if logs.feed(m.payload) is Some(l) {
                  engine.on_core_log(@sys.now(), l)
                }
              Err(_) => ()
            }
          })
        })
        let mut last_hb = 0L
        let mut last_core = @sys.now()
        live.heartbeat("running")
        for ;; {
          @async.sleep(200)
          live.feed(reader.drain_live(), devices)
          opts.inputs.drain((t, d) => {
            if !live.paused {
              engine.on_local_decision(t, d)
            }
          })
          auto_logs()
          live.read_mailbox()
          if live.stopping {
            break false
          }
          let now = @sys.now()
          live.tick_coverage(now)
          if now - last_usage >= 10L * sec {
            live.write_usage(now, @ledger.join_window)
            live.write_coverage(now)
            let protect = live.trace_pids()
            ignore(
              engine.evict_idle(now, 120L * sec, protect=p => {
                protect.contains(p)
              }),
            )
            last_usage = now
          }
          if now - last_hb >= 5L * sec {
            if opts.inputs.warning != "" {
              live.last_error = opts.inputs.warning
            }
            live.heartbeat(if live.paused { "paused" } else { "running" })
            live.check_config()
            auto_logs()
            opts.inputs.discovery.publish(dir, live.started)
            if live.config.controller != ctl.addr ||
              live.config.secret != ctl.secret {
              break true
            }
            live.flush_log()
            last_hb = now
          }
          if now - last_core >= 15L * sec {
            live.refresh_core(ctl)
            last_core = now
          }
          if now - last_prune >= 3600L * sec {
            let keep_minutes = live.config.retention_days.to_int64() * 24L * 60L
            let minute_now = now / @store.ticks_per_minute
            try {
              db.prune_usage(minute_now - keep_minutes)
              db.prune_requests(now - 24L * 3600L * sec)
            } catch {
              e => live.note(e.to_string())
            }
            live.inbox.forget(now, 3600L * sec)
            last_prune = now
          }
          if opts.secs > 0 && now - begun > opts.secs.to_int64() * sec {
            break false
          }
        }
      })
      if !reload {
        break
      }
    }
  }
  let finished = @async.handle_cancellation(body)
  // Shutdown: deliver the ETW tail, write everything still pending.
  @async.sleep(1200)
  live.feed(reader.drain_live(), devices)
  @etw.stop()
  live.feed(reader.drain_live(), devices)
  opts.inputs.drain((t, d) => if !live.paused { engine.on_local_decision(t, d) })
  auto_logs()
  opts.inputs.discovery.publish(dir, live.started)
  live.write_usage(9_000_000_000_000_000_000L, 0L)
  live.tick_coverage(@sys.now())
  live.write_coverage(@sys.now())
  live.heartbeat("stopped")
  live.note(if finished is None { "stopped (signal)" } else { "stopped" })
  live.flush_log()
  db.close()
  0
}
