///|
#borrow(path, state)
extern "c" fn nw_tail_chunk(path : String, state : FixedArray[Int64]) -> Bytes = "nw_tail_chunk"

///|
/// A read-only append cursor. Keeps incomplete UTF-8 lines across polls.
/// A replaced / truncated file starts at zero and discards any fragments.
pub struct LogTail {
  priv path : String
  priv state : FixedArray[Int64]
  priv line : Array[Byte]
  priv mut dropping : Bool
}

///|
pub fn LogTail::attach(path : String) -> Result[LogTail, Int32] {
  let state : FixedArray[Int64] = [-1L, 0L, 0L, 0L, 0L, 0L]
  ignore(nw_tail_chunk(path, state))
  if state[4] != 0L {
    return Err(state[4].to_int())
  }
  Ok({ path, state, line: [], dropping: false, })
}

///|
pub fn LogTail::poll(self : LogTail) -> Result[(Bool, Array[String]), Int32] {
  let data = nw_tail_chunk(self.path, self.state)
  let reset = self.state[3] != 0L
  if reset {
    self.line.clear()
    self.dropping = false
  }
  if self.state[4] != 0L {
    return Err(self.state[4].to_int())
  }
  let lines = []
  for b in data {
    if b == 10 {
      if !self.dropping && !self.line.is_empty() {
        let line = @utf8.decode(Bytes::from_array(self.line)) catch { _ => "" }
        if line != "" {
          lines.push(line.trim_end().to_owned())
        }
      }
      self.dropping = false
      self.line.clear()
    } else if self.line.length() >= 16384 {
      self.dropping = true
    } else if !self.dropping {
      self.line.push(b)
    }
  }
  Ok((reset, lines))
}
