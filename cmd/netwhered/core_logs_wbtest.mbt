///|
async test "log tail skips history, waits for complete UTF-8 lines, follows rotation" {
  let file = "netwhere-test-\{@sys.current_pid()}-\{@sys.now()}.log"
  @fs.write_file(file, "history\n")
  let cursor = @sys.LogTail::attach(file).unwrap()
  assert_eq(cursor.poll().unwrap(), (false, []))
  @fs.write_file(file, "first\npartial", append=true, create_mode=OpenOrCreate)
  assert_eq(cursor.poll().unwrap(), (false, ["first"]))
  @fs.write_file(file, " data\r\nold", append=true, create_mode=OpenOrCreate)
  assert_eq(cursor.poll().unwrap(), (false, ["partial data"]))
  @fs.rename(file, file + ".old")
  assert_true(cursor.poll() is Err(_))
  @fs.write_file(file, "new\n")
  assert_eq(cursor.poll().unwrap(), (true, ["new"]))
  @fs.write_file(file, "x\n")
  assert_eq(cursor.poll().unwrap(), (true, ["x"]))
  @fs.remove(file)
  @fs.remove(file + ".old")
}
