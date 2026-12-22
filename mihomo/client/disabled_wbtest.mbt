///|
async test "empty endpoint skips HTTP and both WebSocket subscriptions" {
  let ctl = Controller::new(addr="")
  let disabled = try {
    ignore(ctl.configs())
    false
  } catch {
    @mihomo.DecodeError(msg) => msg == "Clash API disabled"
    _ => false
  }
  assert_true(disabled)
  let mut calls = 0
  let done = @async.with_timeout_opt(1000, () => {
    ctl.watch_connections(100, _ => calls += 1, on_state=_ => calls += 1)
    ctl.watch_logs(_ => calls += 1, on_state=_ => calls += 1)
    true
  })
  assert_eq(done, Some(true))
  assert_eq(calls, 0)
}
