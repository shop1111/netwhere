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
