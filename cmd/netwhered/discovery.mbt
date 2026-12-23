// Auto inputs are scoped to a running core, unlike explicit operator paths.
// Keep one parser and cursor per process instance. A candidate file alone
// never authorizes attribution: the native cursor checks the open file's PID.

///|
priv struct Candidate {
  path : String
  tail : @sys.LogTail
  mut parser : @mihomo.ConnLogParser
}

///|
priv struct Source {
  core : String
  pid : Int32
  birth : Int64
  config_path : String
  config_stamp : Int64
  protocols : Map[String, String]
  candidates : Array[Candidate]
  mut state : String
  mut file : String
  mut decisions : Int32
}

///|
priv struct Discovery {
  allowed : Bool
  manual_sing : Bool
  manual_xray : Bool
  mut sources : Map[Int32, Source]
  mut scanned : Int64
  mut since : Int64
  mut enabled : Bool
  mut published : String
}

///|
fn Discovery::new(allowed : Bool, sing : Bool, xray : Bool) -> Discovery {
  {
    allowed,
    manual_sing: sing,
    manual_xray: xray,
    sources: Map([]),
    scanned: 0L,
    since: @sys.now(),
    enabled: false,
    published: "",
  }
}

///|
fn local_file(base : String, raw : String) -> String? {
  let mut p = raw.replace_all(old="/", new="\\")
  while p.has_prefix(".\\") {
    p = p[2:].to_owned()
  }
  guard p != "" &&
    !p.has_prefix("\\") &&
    !p.contains("\u{0}") &&
    !p.contains("\n") &&
    !p.contains("\r") else {
    return None
  }
  let path = if p.contains(":") { p } else { base + "\\" + p }
  guard path.length() > 3 &&
    path.code_unit_at(1) == 58 &&
    path.code_unit_at(2) == 92 &&
    !path[2:].contains(":") else {
    return None
  }
  for part in path[3:].split("\\") {
    if part == ".." ||
      part == "." ||
      part == "" ||
      part.has_suffix(" ") ||
      part.has_suffix(".") {
      return None
    }
  }
  Some(path)
}

///|
/// Resolve only explicit launch roots and the executable's own directory.
/// Ambiguous merged configs cannot prove an outbound type, so skip them.
fn launch_paths(image : String, flags : String) -> (String, String)? {
  let mut base = parent_dir(image)
  let mut config = ""
  for option in flags.split("\n") {
    guard option.find("=") is Some(i) else { continue }
    let value = option[i + 1:].to_owned()
    match option[:i].to_owned() {
      "-D" | "--directory" | "-d" => {
        guard local_file(base, value.trim_end(chars="/\\").to_owned())
          is Some(dir) else {
          return None
        }
        base = dir
      }
      "-c" | "--config" | "-config" | "-f" => {
        guard config == "" else { return None }
        config = value
      }
      "-C" | "--config-directory" | "-confdir" => return None
      _ => ()
    }
  }
  if config == "" {
    config = "config.json"
  }
  guard local_file(base, config) is Some(path) else { return None }
  Some((base, path))
}

///|
fn output_path(text : String, xray : Bool) -> String? {
  let doc = @json.parse(text) catch { _ => return None }
  guard doc is Object(m) && m.get("log") is Some(Object(log)) else {
    return None
  }
  if log.get("disabled") is Some(True) {
    return None
  }
  let key = if xray { "access" } else { "output" }
  guard log.get(key) is Some(String(path)) && path != "" && path != "none" else {
    return None
  }
  Some(path)
}

///|
fn discover_source(
  image : String,
  pid : Int32,
  birth : Int64,
  core : String,
) -> Source {
  let initial : Source = {
    core,
    pid,
    birth,
    config_path: "",
    config_stamp: 0L,
    protocols: Map([]),
    candidates: [],
    state: "config",
    file: "",
    decisions: 0,
  }
  guard launch_paths(image, @sys.core_flags(pid)) is Some((base, path)) else {
    return initial
  }
  let xray = core == "xray" || core == "v2ray"
  let sing = core == "sing-box"
  let mut result = initial
  let paths = []
  let add = fn(file : String) {
    for dir in [base, parent_dir(path)] {
      if local_file(dir, file) is Some(p) && !paths.contains(p) {
        paths.push(p)
      }
    }
  }
  if xray || sing {
    guard @sys.core_document(path) is Some((stamp, text)) else {
      return initial
    }
    if stamp > birth {
      return { ..initial, state: "changed", }
    }
    guard output_path(text, xray) is Some(log) else {
      return { ..initial, state: "no-log", }
    }
    let protocols = if xray {
      @mihomo.xray_protocols(text) catch {
        _ => return initial
      }
    } else {
      Map([])
    }
    result = { ..initial, config_path: path, config_stamp: stamp, protocols, }
    add(log)
  } else {
    // Redirected Mihomo output and conventional filenames, no recursive scan.
    for
      file in [
        "mihomo.log", "clash.log", "logs\\latest.log", "logs\\mihomo.log",
      ] {
      add(file)
    }
  }
  for file in paths {
    if @sys.LogTail::for_core(file, pid, birth) is Some(tail) {
      result.candidates.push({
        path: file,
        tail,
        parser: @mihomo.ConnLogParser::new(),
      })
    }
  }
  result.state = if result.candidates.is_empty() { "no-log" } else { "waiting" }
  result
}

///|
fn Discovery::rescan(self : Discovery, sid : String) -> Unit {
  let next = Map([])
  for p in @sys.process_list() {
    let exe = p.exe.to_lower()
    if !@ledger.known_core_names.contains(exe) || next.length() >= 32 {
      continue
    }
    let core = exe[:exe.length() - 4].to_owned()
    if (core == "sing-box" && self.manual_sing) ||
      (core == "xray" && self.manual_xray) {
      continue
    }
    guard @sys.process_user_sid(p.pid) == Some(sid) &&
      @sys.process_create_time(p.pid) is Some(birth) &&
      @sys.image_path(p.pid) is Some(image) else {
      continue
    }
    if self.sources.get(p.pid) is Some(old) && old.birth == birth {
      if old.config_path != "" &&
        @sys.core_stamp(old.config_path) != old.config_stamp {
        old.state = "changed"
      }
      next[p.pid] = old
    } else {
      next[p.pid] = discover_source(image, p.pid, birth, core)
    }
  }
  self.sources = next
}

///|
fn Source::poll(
  self : Source,
  since : Int64,
  now : Int64,
  offset : Int32,
  emit : (Int64, @mihomo.LocalDecision, Int32) -> Unit,
) -> Unit {
  if self.candidates.is_empty() || self.state == "changed" {
    return
  }
  let mut found = false
  for c in self.candidates {
    match c.tail.poll() {
      Err(_) => continue
      Ok((reset, lines)) => {
        if reset {
          c.parser = @mihomo.ConnLogParser::new()
        }
        if !lines.is_empty() && self.config_path != "" {
          guard @sys.core_stamp(self.config_path) == self.config_stamp else {
            self.state = "changed"
            return
          }
        }
        found = true
        self.file = @ledger.base_name(c.path)
        self.state = "attached"
        for line in lines {
          let parsed = match self.core {
            "sing-box" => c.parser.feed_singbox_file(line)
            "xray" | "v2ray" =>
              @mihomo.parse_xray_access(line, self.protocols, offset)
            _ => @mihomo.parse_mihomo_file(line)
          }
          if parsed is Some((t, d)) &&
            t >= since - sec &&
            t >= self.birth - sec &&
            t <= now + sec &&
            t >= now - @ledger.join_window {
            emit(t, { ..d, core: self.core, }, self.pid)
            self.decisions += 1
          }
        }
        break
      }
    }
  }
  if !found {
    self.state = "waiting"
    self.file = ""
  }
}

///|
fn Discovery::tick(
  self : Discovery,
  enabled : Bool,
  sid : String,
  emit : (Int64, @mihomo.LocalDecision, Int32) -> Unit,
) -> Unit {
  let now = @sys.now()
  if !self.allowed || !enabled || sid == "" {
    self.sources.clear()
    self.enabled = false
    self.since = now
    self.scanned = 0L
    return
  }
  self.enabled = true
  if now - self.scanned >= 2L * sec {
    self.rescan(sid)
    self.scanned = now
  }
  if self.sources.is_empty() {
    return
  }
  let offset = @sys.utc_offset_minutes()
  for _, source in self.sources {
    source.poll(self.since, now, offset, emit)
  }
}

///|
fn Discovery::summary(self : Discovery, started : Int64) -> String {
  let rows = []
  let row = fn(
    core : String,
    pid : Int32,
    state : String,
    file : String,
    n : Int32,
  ) {
    rows.push(
      Json::object(
        Map([
          ("core", Json::string(core)),
          ("pid", Json::number(pid.to_double())),
          ("state", Json::string(state)),
          ("file", Json::string(file)),
          ("decisions", Json::number(n.to_double())),
        ]),
      ),
    )
  }
  if self.manual_sing {
    row("sing-box", 0, "manual", "", 0)
  }
  if self.manual_xray {
    row("xray", 0, "manual", "", 0)
  }
  for _, s in self.sources {
    row(s.core, s.pid, s.state, s.file, s.decisions)
  }
  Json::object(
    Map([
      ("started", Json::string(started.to_string())),
      ("enabled", Json::boolean(self.enabled)),
      ("allowed", Json::boolean(self.allowed)),
      ("sources", Json::array(rows)),
    ]),
  ).stringify()
}

///|
fn Discovery::publish(self : Discovery, dir : String, started : Int64) -> Unit {
  let text = self.summary(started)
  if text != self.published &&
    @sys.write_file_atomic(dir + "\\log-sources.json", @utf8.encode(text[:])) ==
    0 {
    self.published = text
  }
}
