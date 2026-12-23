///|
test "PID reuse before confirmation and while draining the trace tail" {
  let scope = TraceScope::new(42, 17, "curl.exe", 100L)
  let start = fn(pid, ppid, image, t) {
    scope.start({ pid, ppid, image, t, create_time: t, })
  }
  start(42, 99, "old.exe", 80L)
  scope.stop(42, 98L)
  start(42, 17, "curl.exe", 110L)
  start(45, 42, "child.exe", 111L)
  start(46, 45, "grandchild.exe", 112L)
  scope.stop(42, 120L)
  start(42, 76, "unrelated.exe", 130L)
  start(43, 42, "not-ours.exe", 131L)
  assert_eq(scope.pids(), [42, 45, 46])
  assert_false(scope.contains(42, 95L))
  assert_true(scope.contains(42, 115L))
  assert_false(scope.contains(42, 132L))
  assert_true(scope.contains(46, 132L))
  assert_eq(scope.processes()[0], (42, 17, "curl.exe"))
}

///|
test "late ProcessStop or TCP data postpones trace publication" {
  let s = TraceScope::new(9, 1, "short.exe", 0L)
  assert_false(s.tail_ready(25_000_000L))
  s.stop(9, 1000L)
  s.last_delivery = 21_500_000L
  assert_false(s.tail_ready(25_000_000L))
  assert_true(s.tail_ready(25_500_000L))
}

///|
test "Xray loopback close arrives after process exit and the first flush" {
  let scope = TraceScope::new(42, 17, "curl.exe", 0L)
  let event = fn(id, t, size) {
    @ledger.net_event(
      t,
      id,
      42,
      size,
      test_ip("127.0.0.1"),
      54000,
      test_ip("127.0.0.1"),
      29881,
    ).unwrap()
  }
  scope.network(event(12, 10L, 0), 20L)
  scope.stop(42, 100L)
  assert_false(scope.tail_ready(22_000_000L))
  scope.network(event(11, 120L, 31), 23_000_000L)
  scope.network(event(13, 121L, 0), 23_000_000L)
  assert_false(scope.tail_ready(24_000_000L))
  assert_true(scope.tail_ready(27_000_000L))
  scope.network(event(12, 150L, 0), 29_000_000L)
  assert_true(scope.tail_ready(29_000_000L))
}
