///|
let synthetic_recording : String =
  #|{"k":"hdr","v":1,"t0":"134389774848293434","note":"synthetic","devices":[],"cores":[{"pid":14948,"name":"FlClashCore.exe"}],"tun":[],"listeners":[{"addr":"127.0.0.1","port":7890,"pid":14948}],"procs":[[17716,20008,"C:\\Windows\\System32\\curl.exe"],[17800,20008,"C:\\Windows\\System32\\curl.exe"]]}
  #|{"k":"net","t":1,"id":10,"pid":17716,"size":950,"sa":"127.0.0.1","sp":64607,"da":"127.0.0.1","dp":7890}
  #|{"k":"net","t":2,"id":11,"pid":17716,"size":5003000,"sa":"127.0.0.1","sp":64607,"da":"127.0.0.1","dp":7890}
  #|{"k":"mlog","t":5,"line":"[TCP] 127.0.0.1:64607(curl.exe) --> speed.cloudflare.com:443 match Match using Group 1[Node A]"}
  #|{"k":"net","t":9,"id":11,"pid":17800,"size":5003000,"sa":"10.0.0.6","sp":50001,"da":"104.16.1.1","dp":443}

///|
let synthetic_manifest : String =
  #|﻿{"mode":"syn","recording":"syn.ndjson","scenarios":[
  #| {"name":"curl-proxy-port","pid":17716,"exit_code":0,
  #|  "expect":{"process":"curl.exe","entry":"proxy-port","exit":"core","down_min":5000000,"only":true}},
  #| {"name":"curl-noproxy-v4","pid":17800,"exit_code":0,
  #|  "expect":[{"process":"curl.exe","entry":"proxy-port","exit":"core","down_min":5000000,"only":true}]},
  #| {"name":"curl-noproxy-v6","pid":1,"exit_code":6,"expect":[]}]}

///|
test "check reports pass, fail with the actual flows, and skip" {
  let m = @scenario.parse_manifest(synthetic_manifest)
  let rec = @ledger.parse_recording(synthetic_recording)
  inspect(
    @scenario.outcome_text(@scenario.check(m, rec)),
    content=(
      #|PASS curl-proxy-port: curl.exe proxy-port/core 4.8 MB
      #|FAIL curl-noproxy-v4:
      #|  curl.exe: proxy-port/core received 0 B, expected at least 5000000 B; flows: tcp 104.16.1.1:443 bypass/- down=5003000
      #|SKIP curl-noproxy-v6: command exited with 6
    ),
  )
}

///|
/// Finds testdata/scenarios whatever directory the test runs in.
async fn scenario_dir() -> String? {
  for
    d in [
      "testdata/scenarios", "../testdata/scenarios", "../../testdata/scenarios",
    ] {
    if @fs.exists(d) {
      return Some(d)
    }
  }
  None
}

///|
async test "recorded scenarios replay to their known outcomes" {
  guard scenario_dir() is Some(dir) else { return }
  for name in @fs.readdir(dir) {
    guard name.has_suffix(".manifest.json") else { continue }
    let m = @scenario.parse_manifest(@fs.read_file("\{dir}/\{name}").text())
    let rec = @ledger.parse_recording(
      @fs.read_file("\{dir}/\{m.recording}").text(),
    )
    let results = @scenario.check(m, rec)
    let failed = results.filter(r => r.1 is Fail(_))
    if failed.length() > 0 {
      fail("\{name}:\n" + @scenario.outcome_text(failed))
    }
  }
}

///|
async test "built-in rules classify well-known domains" {
  let path = for
    p in [
      "rules/builtin.txt", "../rules/builtin.txt", "../../rules/builtin.txt",
    ] {
    if @fs.exists(p) {
      break Some(p)
    }
  } nobreak {
    None
  }
  guard path is Some(path) else { return }
  let set = @rules.RuleSet::new()
  let n = @rules.load_builtin(set, @fs.read_file(path).text())
  assert_true(n > 5000, msg="only \{n} patterns")
  let app = fn(d : String) {
    match set.classify("x.exe", Some(d)) {
      Some(c) => c.app
      None => "Unknown"
    }
  }
  inspect(
    [
      "www.youtube.com", "i.ytimg.com", "www.google.com", "api.github.com", "github.githubassets.com",
      "login.microsoftonline.com", "www.bilibili.com", "chatgpt.com", "api.anthropic.com",
      "www.tiktok.com", "www.douyin.com", "speed.cloudflare.com", "example.org",
    ]
    .map(d => d + "=" + app(d))
    .join("\n"),
    content=(
      #|www.youtube.com=YouTube
      #|i.ytimg.com=YouTube
      #|www.google.com=Google
      #|api.github.com=GitHub
      #|github.githubassets.com=GitHub
      #|login.microsoftonline.com=Microsoft
      #|www.bilibili.com=Bilibili
      #|chatgpt.com=OpenAI
      #|api.anthropic.com=Anthropic
      #|www.tiktok.com=TikTok
      #|www.douyin.com=ByteDance
      #|speed.cloudflare.com=Cloudflare
      #|example.org=Unknown
    ),
  )
}

///|
async test "recorded bypasses get their causes" {
  guard scenario_dir() is Some(dir) else { return }
  let out = StringBuilder()
  // system-proxy-noenv: recorded in a terminal without proxy variables;
  // system-proxy and tun: with HTTPS_PROXY set in the terminal.
  for
    name in [
      "system-proxy-noenv.manifest.json", "system-proxy.manifest.json", "tun.manifest.json",
    ] {
    let m = @scenario.parse_manifest(@fs.read_file("\{dir}/\{name}").text())
    let rec = @ledger.parse_recording(
      @fs.read_file("\{dir}/\{m.recording}").text(),
    )
    let stem = name.strip_suffix(".manifest.json").unwrap().to_owned()
    for d in @scenario.diagnoses(m, rec) {
      for line in d.1 {
        out.write_string("\{stem} \{d.0}: \{line}\n")
      }
    }
  }
  inspect(
    out.to_string(),
    content=(
      #|system-proxy-noenv curl-noproxy-v4: curl.exe tcp 172.66.0.218:443 no-proxy-config (likely)
      #|system-proxy-noenv curl-noproxy-v6: curl.exe tcp [2606:4700:7::da]:443 no-proxy-config (likely)
      #|system-proxy-noenv git-ls-remote: git-remote-https.exe tcp 20.205.243.166:443 no-proxy-config (likely)
      #|system-proxy curl-noproxy-v4: curl.exe tcp 172.66.0.218:443 undetermined (undetermined)
      #|system-proxy curl-noproxy-v6: curl.exe tcp [2606:4700:7::da]:443 undetermined (undetermined)
      #|system-proxy nslookup-udp: nslookup.exe udp 1.1.1.1:53 udp-not-proxied (certain)
      #|tun curl-noproxy-v6: curl.exe tcp [2606:4700:7::da]:443 tun-no-ipv6 (certain)
      #|tun curl-bound-physical: curl.exe tcp 198.18.0.15:443 bound-off-tun (certain)
      #|
    ),
  )
}

///|
async test "no controller: two sockets, same peer, only physical source diagnosed" {
  guard scenario_dir() is Some(dir) else { fail("missing testdata/scenarios") }
  let m = @scenario.parse_manifest(
    @fs.read_file("\{dir}/no-api.manifest.json").text(),
  )
  let rec = @ledger.parse_recording(
    @fs.read_file("\{dir}/\{m.recording}").text(),
  )
  assert_eq(@scenario.diagnoses(m, rec), [
    ("tun-source", []),
    (
      "physical-source",
      ["bound.exe tcp 203.0.113.7:443 bound-off-tun (certain)"],
    ),
  ])
  let (engine, _) = @ledger.replay(rec)
  assert_false(engine.core_present())
  assert_true(engine.proxy_present())
  assert_false(engine.flows()[0].inconsistent)
}

///|
async test "sing-box TUN without API: captured sockets match live trace bytes and binding flags" {
  guard scenario_dir() is Some(dir) else { fail("missing testdata/scenarios") }
  let m = @scenario.parse_manifest(
    @fs.read_file("\{dir}/singbox-tun-no-api.manifest.json").text(),
  )
  let rec = @ledger.parse_recording(
    @fs.read_file("\{dir}/\{m.recording}").text(),
  )
  assert_eq(rec.header.controller, "")
  assert_true(rec.records.iter().all(r => r is Net(_) || r is Route(_)))
  let (engine, _) = @ledger.replay(rec)
  let fs = engine.flows()
  let causes = @scenario.diagnoses(m, rec)
  // Order and lengths from the independent live SQLite trace.
  let expected = [
    (false, 8584L),
    (true, 8613L),
    (true, 8584L),
    (false, 8584L),
    (true, 8584L),
    (false, 8613L),
    (false, 8584L),
    (true, 8613L),
  ]
  assert_eq(fs.length(), expected.length())
  assert_eq(causes.length(), expected.length())
  for i, f in fs {
    let (bound, down) = expected[i]
    assert_eq(f.up, 733L)
    assert_eq(f.down, down)
    assert_eq(f.bound_off_tun, bound)
    assert_false(f.inconsistent)
    if bound {
      assert_eq(f.entry, Direct)
      assert_eq(f.exit, NotProxied)
      assert_eq(causes[i].1, [
        "curl.exe tcp 203.0.113.7:443 bound-off-tun (certain)",
      ])
    } else {
      assert_eq(f.entry, Tun)
      assert_eq(f.exit, Unknown)
      assert_eq(causes[i].1, [])
    }
  }
}

///|
async test "no controller: verify manual and auto logs against real bytes and relay connects" {
  guard scenario_dir() is Some(dir) else { fail("missing testdata/scenarios") }
  for
    (name, expected) in [
      (
        "local-exits",
        [
          8584L, 8613L, 8625L, 8613L, 8596L, 8613L, 8584L, 8625L, 8613L, 8596L, 8625L,
          8625L, 8584L, 8584L,
        ],
      ),
      (
        "auto-logs",
        [
          8613L, 8584L, 8596L, 8584L, 8625L, 8625L, 8625L, 8613L, 8613L, 8625L, 8613L,
          8596L, 8596L, 8625L, 8613L, 8613L, 8596L, 8625L,
        ],
      ),
    ] {
    let rec = @ledger.parse_recording(
      @fs.read_file("\{dir}/\{name}.ndjson").text(),
    )
    assert_eq(rec.header.controller, "")
    assert_true(
      rec.records
      .iter()
      .all(r => r is Net(_) || r is LocalExit(_, _) || r is Route(_)),
    )
    let (e, _) = @ledger.replay(@ledger.parse_recording(rec.to_text()))
    let (blind, _) = @ledger.replay({
      ..rec,
      records: rec.records.filter(r => !(r is LocalExit(_, _))),
    })
    let fs = e.flows()
    let unobserved = blind.flows()
    assert_eq(fs.length(), expected.length())
    assert_eq(unobserved.length(), fs.length())
    for i, f in fs {
      let hops = []
      for r in rec.records {
        if r is Net(n) &&
          n.id == 12 &&
          n.pid < 1000 &&
          n.t >= f.first &&
          n.t <= f.last {
          hops.push((n.pid, n.dport))
        }
      }
      assert_eq(f.down, expected[i])
      assert_eq(f.up, if f.entry == ProxyPort { 747L } else { 733L })
      assert_eq(f.bound_off_tun, hops.is_empty())
      assert_eq(
        unobserved[i].exit,
        if hops.is_empty() {
          NotProxied
        } else {
          Unknown
        },
      )
      assert_eq(f.match_kind, if hops.is_empty() { NoMatch } else { LocalLog })
      // PID 201 is Xray, 202 sing-box, 203 Mihomo. Interleaved but non-overlapping
      // requests allow us to verify the relay independently of its log.
      match hops {
        [(202, 443)] => assert_eq((f.entry, f.exit), (Tun, CoreDirect))
        [(202, 29911 | 31321), (201, 443)] =>
          assert_eq((f.entry, f.exit), (Tun, Node("via-x")))
        [(201, 443)] => assert_eq((f.entry, f.exit), (ProxyPort, CoreDirect))
        [(201, 29913 | 31323), (202, 443)] =>
          assert_eq((f.entry, f.exit), (ProxyPort, Node("relay-s")))
        [(203, 443)] => assert_eq((f.entry, f.exit), (ProxyPort, CoreDirect))
        [(203, 31321), (201, 443)] =>
          assert_eq((f.entry, f.exit), (ProxyPort, Node("hop-x")))
        [] => assert_eq((f.entry, f.exit), (Direct, NotProxied))
        _ => fail("unexpected core connect sequence")
      }
    }
  }
}

///|
async test "no controller or logs: independent TCP evidence, no double count, fail closed on missing legs" {
  guard scenario_dir() is Some(dir) else { fail("missing testdata/scenarios") }
  let rec = @ledger.parse_recording(
    @fs.read_file("\{dir}/tcp-evidence.ndjson").text(),
  )
  assert_eq(rec.header.controller, "")
  assert_true(rec.records.iter().all(r => r is Net(_) || r is Route(_)))
  let (e, _) = @ledger.replay(@ledger.parse_recording(rec.to_text()))
  let fs = e.flows()
  assert_eq(fs.length(), 20)
  let direct = fs.filter(f => f.exit == LikelyDirect)
  let proxy = fs.filter(f => f.exit is LikelyProxy(_))
  assert_eq(direct.length(), 8)
  assert_eq(proxy.length(), 10)
  assert_eq(fs.filter(f => f.bound_off_tun && f.exit == NotProxied).length(), 2)
  assert_true(
    fs
    .iter()
    .all(f => {
      f.match_kind == (if f.bound_off_tun { NoMatch } else { TcpEvidence })
    }),
  )
  assert_eq(direct.fold(init=0L, (n, f) => n + f.up + f.down), 74840L)
  assert_eq(proxy.fold(init=0L, (n, f) => n + f.up + f.down), 93555L)
  // Remove the receiving core's final egress from the two encrypted relays.
  // The local port alone cannot attest forwarding.
  let (missing, _) = @ledger.replay({
    ..rec,
    records: rec.records.filter(r => {
      !(r is Net(n) && n.pid == 202 && n.dport == 443)
    }),
  })
  for pid in [1008, 1020] {
    assert_eq(e.flows_of([pid])[0].exit, LikelyProxy("127.0.0.1:31529"))
    assert_eq(missing.flows_of([pid])[0].exit, Unknown)
  }
  let (blind, _) = @ledger.replay({
    ..rec,
    records: rec.records.filter(r => !(r is Net(n) && n.pid < 1000)),
  })
  assert_eq(blind.flows().filter(f => f.exit == Unknown).length(), 18)
}
