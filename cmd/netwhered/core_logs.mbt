// Paths are supplied only by the operator starting the collector. Do not
// turn user-writable config.json into an elevated arbitrary file reader.

///|
priv struct FileInputs {
  discovery : Discovery
  sing : @sys.LogTail?
  access : @sys.LogTail?
  protocols : Map[String, String]
  config_path : String
  config_stamp : (Int64, Int32)
  mut parser : @mihomo.ConnLogParser
  mut warning : String
}

///|
fn attach_log(path : String) -> @sys.LogTail? raise {
  if path == "" {
    return None
  }
  match @sys.LogTail::attach(path) {
    Ok(cursor) => Some(cursor)
    Err(e) => fail("cannot attach to existing log \{path} (Windows error \{e})")
  }
}

///|
async fn open_inputs(a : @cli.Args) -> FileInputs {
  for flag in ["--sing-box-log", "--xray-access", "--xray-config"] {
    if a.options.get(flag) is Some(s) && s.trim().is_empty() {
      fail("\{flag} needs a file path")
    }
  }
  let config_path = a.get("--xray-config", "")
  let log = a.get("--xray-access", "")
  if (config_path == "") != (log == "") {
    fail("--xray-access and --xray-config are required together")
  }
  let (protocols, config_stamp) = if config_path != "" {
    let stamp = @fs.mtime(config_path)
    if @fs.file_size(config_path) > 8_388_608L {
      fail("Xray configuration exceeds 8 MiB")
    }
    let m = @mihomo.xray_protocols(@fs.read_file(config_path).text())
    (m, stamp)
  } else {
    (Map([]), (0L, 0))
  }
  let sing = attach_log(a.get("--sing-box-log", ""))
  let access = attach_log(log)
  if sing is Some(_) {
    println("following sing-box file decisions")
  }
  if access is Some(_) {
    println("following Xray access decisions")
  }
  {
    discovery: Discovery::new(
      !a.has("--no-auto-logs"),
      sing is Some(_),
      access is Some(_),
    ),
    sing,
    access,
    protocols,
    config_path,
    config_stamp,
    parser: @mihomo.ConnLogParser::new(),
    warning: "",
  }
}

///|
async fn FileInputs::drain(
  self : FileInputs,
  emit : (Int64, @mihomo.LocalDecision) -> Unit,
) -> Unit {
  if self.sing is None && self.access is None {
    return
  }
  let now = @sys.now()
  let mut warning = ""
  let offset = if self.access is Some(_) {
    @sys.utc_offset_minutes()
  } else {
    0
  }
  for kind, tail in [self.sing, self.access] {
    guard tail is Some(cursor) else { continue }
    if kind == 1 {
      let stamp = @fs.mtime(self.config_path) catch { _ => (-1L, 0) }
      if stamp != self.config_stamp {
        warning = "Xray configuration changed or unavailable; restart with the active configuration"
        continue
      }
    }
    match cursor.poll() {
      Err(code) =>
        warning = "cannot read local core log (Windows error \{code})"
      Ok((reset, lines)) => {
        if reset && kind == 0 {
          self.parser = @mihomo.ConnLogParser::new()
        }
        for line in lines {
          let item = if kind == 0 {
            self.parser.feed_singbox_file(line)
          } else {
            @mihomo.parse_xray_access(line, self.protocols, offset)
          }
          if item is Some((t, d)) &&
            t <= now + sec &&
            t >= now - @ledger.join_window {
            emit(t, d)
          }
        }
      }
    }
  }
  if warning != self.warning {
    self.warning = warning
    if warning != "" {
      println(warning)
    }
  }
}
