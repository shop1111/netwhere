// Controller-free evidence. Never infer the protocol from a tag or an
// Xray routing arrow. Only connection decisions leave the parser.

///|
#derive(Eq, Debug)
pub(all) struct LocalDecision {
  core : String
  network : String
  source : @netaddr.IpAddr
  source_port : Int32
  host : String
  port : Int32
  tag : String
  protocol : String
}

///|
/// Single-hop outbounds for which the protocol determines the routing action.
fn protocol_kind(s : String) -> String? {
  match s {
    "freedom" | "direct" => Some("direct")
    "blackhole" | "block" => Some("block")
    "socks"
    | "http"
    | "shadowsocks"
    | "shadowsocks2022"
    | "vmess"
    | "vless"
    | "trojan"
    | "wireguard"
    | "hysteria"
    | "hysteria2"
    | "tuic"
    | "anytls"
    | "ssh"
    | "shadowtls"
    | "naive" => Some(s)
    _ => None
  }
}

///|
/// Read just the tag-to-protocol mapping. Chains and duplicate or missing
/// tags are not a trustworthy mapping. Never copy the server or credentials.
pub fn xray_protocols(text : String) -> Map[String, String] raise DecodeError {
  let doc = @json.parse(text.trim_start(chars="\u{feff}")) catch {
    _ => raise DecodeError("expected a single Xray JSON configuration")
  }
  guard doc is Object(m) && m.get("outbounds") is Some(Array(xs)) else {
    raise DecodeError("missing Xray outbounds")
  }
  let seen = Map([])
  let result = Map([])
  for x in xs {
    guard x is Object(o) && o.get("tag") is Some(String(tag)) && tag != "" else {
      continue
    }
    if seen.contains(tag) {
      raise DecodeError("duplicate Xray outbound tag")
    }
    seen[tag] = true
    if o.contains("proxySettings") ||
      (
        o.get("streamSettings") is Some(Object(stream)) &&
        stream.get("sockopt") is Some(Object(sock)) &&
        sock.contains("dialerProxy")
      ) {
      continue
    }
    if o.get("protocol") is Some(String(p)) &&
      protocol_kind(p.to_lower()) is Some(k) {
      result[tag] = k
    }
  }
  if result.is_empty() {
    raise DecodeError("no supported tagged Xray outbounds")
  }
  result
}

///|
fn valid_endpoint(host : StringView, port : Int32) -> Bool {
  host.length() > 0 && host.length() <= 253 && port > 0 && port <= 65535
}

///|
/// Xray access.log times are local. Both routing arrows merely identify
/// the selected tag. Ignore trailing account data.
pub fn parse_xray_access(
  line : StringView,
  protocols : Map[String, String],
  offset_minutes : Int32,
) -> (Int64, LocalDecision)? {
  guard line.find(" from ") is Some(i) && i >= 19 && i <= 29 else {
    return None
  }
  let stamp = line[:i].to_owned().replace_all(old="/", new="-") + "Z"
  guard parse_rfc3339(stamp) is Some(t) else { return None }
  let rest = line[i + 6:]
  guard rest.find(" accepted ") is Some(a) else { return None }
  let dest = rest[a + 10:]
  guard dest.find(" [") is Some(b) &&
    dest.rev_find("]") is Some(end) &&
    end > b + 2 else {
    return None
  }
  let pair = dest[b + 2:end]
  let arrow = match pair.find(" -> ") {
    Some(k) => k
    None =>
      match pair.find(" >> ") {
        Some(k) => k
        None => return None
      }
  }
  let tag = pair[arrow + 4:].to_owned()
  guard protocols.get(tag) is Some(protocol) else { return None }
  guard dest.has_prefix("tcp:") || dest.has_prefix("udp:") else { return None }
  guard b > 4 else { return None }
  let network = dest[:3].to_owned()
  let src = rest[:a]
  let addr = if src.has_prefix("tcp:") || src.has_prefix("udp:") {
    if src[:3] != network[:] {
      return None
    }
    src[4:]
  } else {
    src
  }
  guard split_host_port(addr) is Some((h, sp)) &&
    valid_endpoint(h, sp) &&
    @netaddr.IpAddr::parse(h) is Some(ip) &&
    split_host_port(dest[4:b]) is Some((host, port)) &&
    valid_endpoint(host, port) else {
    return None
  }
  Some(
    (
      t - offset_minutes.to_int64() * 600_000_000L,
      {
        core: "xray",
        network,
        source: ip.unmap(),
        source_port: sp,
        host: host.to_lower().to_owned(),
        port,
        tag,
        protocol,
      },
    ),
  )
}

///|
/// File output with log.timestamp=true and no ANSI color. The timestamp
/// is the core's, not the time at which a buffered append was observed.
pub fn ConnLogParser::feed_singbox_file(
  self : ConnLogParser,
  line : StringView,
) -> (Int64, LocalDecision)? {
  guard line.length() > 32 &&
    (line[0] == '+' || line[0] == '-') &&
    line.code_unit_at(25) == 32 else {
    return None
  }
  for i in 0..<31 {
    if line.code_unit_at(i).to_int() >= 128 {
      return None
    }
  }
  guard line[25:].has_prefix(" INFO [") else { return None }
  let stamp = "\{line[6:25]}\{line[:3]}:\{line[3:5]}"
  guard parse_rfc3339(stamp) is Some(t) else { return None }
  guard self.feed_singbox(line[31:]) is Some(l) &&
    valid_endpoint(l.dest_host, l.dest_port) &&
    l.source_port <= 65535 &&
    l.outbound != "" &&
    protocol_kind(l.outbound_type) is Some(protocol) else {
    return None
  }
  Some(
    (
      t,
      {
        core: "sing-box",
        network: l.network,
        source: l.source,
        source_port: l.source_port,
        host: l.dest_host,
        port: l.dest_port,
        tag: l.outbound,
        protocol,
      },
    ),
  )
}

///|
/// Mihomo logrus text output, including stdout redirected to a local file.
pub fn parse_mihomo_file(line : StringView) -> (Int64, LocalDecision)? {
  guard line.strip_prefix("time=\"") is Some(rest) &&
    rest.find("\" level=info msg=") is Some(at) &&
    parse_rfc3339(rest[:at]) is Some(t) else {
    return None
  }
  let body = rest[at + 17:]
  guard body.has_prefix("\"[TCP] ") || body.has_prefix("\"[UDP] ") else {
    return None
  }
  let msg = @json.parse(body) catch { _ => return None }
  guard msg is String(text) &&
    parse_conn_log(text) is Some(l) &&
    valid_endpoint(l.dest_host, l.dest_port) &&
    l.source_port > 0 &&
    l.source_port <= 65535 else {
    return None
  }
  let protocol = match l.outbound {
    "DIRECT" => "direct"
    "REJECT" | "REJECT-DROP" => "block"
    "" | "PASS" | "COMPATIBLE" | "GLOBAL" => return None
    _ => "proxy"
  }
  Some(
    (
      t,
      {
        core: "mihomo",
        network: l.network,
        source: l.source,
        source_port: l.source_port,
        host: l.dest_host,
        port: l.dest_port,
        tag: l.outbound,
        protocol,
      },
    ),
  )
}
