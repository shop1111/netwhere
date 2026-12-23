///|
test "resolve only unique local launch configurations and preserve spaces" {
  let image = "D:\\Apps\\sing-box.exe"
  assert_eq(
    launch_paths(image, ""),
    Some(("D:\\Apps", "D:\\Apps\\config.json")),
  )
  assert_eq(
    launch_paths(image, "-D=D:\\My Box\\\n--config=run.json"),
    Some(("D:\\My Box", "D:\\My Box\\run.json")),
  )
  assert_eq(
    launch_paths(image, "-c=D:/config/a=b.json"),
    Some(("D:\\Apps", "D:\\config\\a=b.json")),
  )
  assert_eq(
    launch_paths(image, "-c=.\\run.json"),
    Some(("D:\\Apps", "D:\\Apps\\run.json")),
  )
  assert_eq(local_file("D:\\Apps", "./../unsafe.log"), None)
  for
    bad in [
      "-c=x.json\n-c=y.json", "-C=D:\\folder", "-confdir=C:\\profiles", "-c=https://a.test/config.json",
    ] {
    assert_true(launch_paths(image, bad) is None)
  }
  for
    p in [
      "\\\\server\\share\\log.txt", "..\\private.json", "C:\\x.log:ads", "C:relative.log",
      "\\\\?\\C:\\x.log", "/etc/file", "q\u{0}name",
    ] {
    assert_true(local_file("D:\\Apps", p) is None)
  }
}

///|
test "read only the configured log destination, ignoring unrelated fields" {
  let doc = "{\"log\":{\"output\":\"sb.log\",\"access\":\"access.log\"},\"secret\":\"unused\"}"
  assert_eq(output_path(doc, false), Some("sb.log"))
  assert_eq(output_path(doc, true), Some("access.log"))
  assert_eq(
    output_path("{\"log\":{\"disabled\":true,\"output\":\"sb.log\"}}", false),
    None,
  )
  assert_eq(output_path("{\"log\":{\"access\":\"none\"}}", true), None)
  assert_eq(output_path("invalid", false), None)
}

///|
test "an existing file without the expected core process is never evidence" {
  let path = @sys.image_path(@sys.current_pid()).unwrap()
  let cursor = @sys.LogTail::for_core(path, @sys.current_pid(), 1L).unwrap()
  assert_true(cursor.poll() is Err(_))
  assert_eq(@sys.core_flags(@sys.current_pid()), "")
  assert_true(@sys.LogTail::for_core(path, 0, 1L) is None)
}

///|
test "manual sources are distinct from automatic discovery" {
  let d = Discovery::new(false, true, true)
  d.tick(true, "owner", (_, _, _) => ())
  assert_false(d.enabled)
  assert_eq(d.sources.length(), 0)
  let status = d.summary(12L)
  assert_true(status.contains("manual"))
  assert_false(status.contains("secret"))
}
