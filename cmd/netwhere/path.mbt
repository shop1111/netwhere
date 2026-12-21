///|
/// A read-only route prediction for users without a collector. The optional
/// source is checked against live unicast assignments, never sent on a wire.
async fn cmd_path(args : ArrayView[String]) -> Int32 {
  let a = @cli.parse(args, with_value=["--local", "--data-dir"], switches=[
    "--no-controller",
  ]) catch {
    e => {
      println("path: \{e}")
      return 2
    }
  }
  guard a.positional is [text] && a.rest.is_empty() else {
    println("usage: netwhere path IP [--local IP] [--no-controller]")
    return 2
  }
  guard @netaddr.IpAddr::parse(text) is Some(ip) &&
    !ip.is_loopback() &&
    !ip.is_unspecified() &&
    !ip.is_multicast() else {
    println("path: supply a non-loopback unicast destination IP")
    return 2
  }
  let dst = ip.unmap()
  let r = @route.best_route(dst) catch {
    e => {
      println("path: \{e}")
      return 1
    }
  }
  let source = if a.options.contains("--local") {
    guard @netaddr.IpAddr::parse(a.get("--local", "")) is Some(addr) &&
      addr.unmap().is_v4() == dst.is_v4() &&
      !addr.is_loopback() &&
      !addr.is_unspecified() else {
      println("path: --local requires a source IP of the same family")
      return 2
    }
    let ifs = @route.interfaces() catch {
      e => {
        println("path: \{e}")
        return 1
      }
    }
    guard ifs
      .iter()
      .any(i => i.up && i.prefixes.iter().any(p => p.addr == addr.unmap())) else {
      println("path: --local address is not assigned to an active adapter")
      return 2
    }
    addr.unmap()
  } else {
    r.source.unwrap_or(if dst.is_v4() { V4(0) } else { V6(0, 0) })
  }
  let config = if a.has("--no-controller") {
    None
  } else {
    let c = load_config(data_dir_of(a)) catch { _ => @config.default() }
    let ctl = @client.Controller::new(addr=c.controller, secret=c.secret)
    @async.with_timeout_opt(2000, () => ctl.configs()) catch {
      _ => None
    }
  }
  let tun = @route.detect_tun(config) catch {
    e => {
      println("path: \{e}")
      return 1
    }
  }
  let mode = if config is Some(c) && c.tun_known {
    "controller + Windows"
  } else {
    "Windows routes"
  }
  println("TUN detection: \{mode} (\{tun.length()} active)")
  for i in tun {
    println(
      "  #\{i.if_index} \{i.name} \{i.prefixes.map(p => p.to_string()).join(", ")}",
    )
  }
  let engine = @ledger.Engine::new({
    via_tun: _ => tun.iter().any(i => i.if_index == r.if_index),
    listener_pid: (_, _) => None,
  })
  engine.set_tun_adapters(
    tun.map(i => {
      if_index: i.if_index,
      if_name: i.name,
      prefixes: i.prefixes,
    }),
  )
  let (entry, bound) = engine.classify_path(source, dst)
  let selected = if a.options.contains("--local") {
    "supplied"
  } else {
    "OS-selected"
  }
  println(
    "unbound route: \{dst} -> #\{r.if_index} \{r.if_name} /\{r.prefix_len}",
  )
  println("source (\{selected}): \{source}")
  let label = @report.entry_label(entry, engine.proxy_present())
  let why = if bound { " (bound-off-tun)" } else { "" }
  println("predicted entry: \{label}\{why}")
  println("Route prediction only. Use trace to observe a command.")
  0
}
