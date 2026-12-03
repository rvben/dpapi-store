//! Length-prefixed little-endian encoding shared by bindings, envelopes and
//! wire frames. Every reader is strict: a short buffer, an over-limit length or
//! a trailing byte is an error, never a default.

pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// A writer that does not reallocate, and so leaves no stray copy of
    /// what it holds, while its contents fit `capacity`.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    pub(crate) fn u8(&mut self, value: u8) -> &mut Self {
        self.buf.push(value);
        self
    }

    pub(crate) fn u16(&mut self, value: u16) -> &mut Self {
        self.buf.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub(crate) fn u32(&mut self, value: u32) -> &mut Self {
        self.buf.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub(crate) fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    /// A `u32` length followed by the bytes. Callers check limits before
    /// encoding, so every length fits.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        let len = u32::try_from(bytes.len()).expect("length checked against a limit below 4 GiB");
        self.u32(len).raw(bytes)
    }

    pub(crate) fn str(&mut self, value: &str) -> &mut Self {
        self.bytes(value.as_bytes())
    }

    pub(crate) fn opt_str(&mut self, value: Option<&str>) -> &mut Self {
        match value {
            None => self.u8(0),
            Some(v) => self.u8(1).str(v),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }

    #[cfg(any(windows, test, feature = "test-support"))]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.buf
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed(pub(crate) &'static str);

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], Malformed> {
        let end = self.pos.checked_add(n).ok_or(Malformed(what))?;
        let slice = self.buf.get(self.pos..end).ok_or(Malformed(what))?;
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn u8(&mut self, what: &'static str) -> Result<u8, Malformed> {
        Ok(self.take(1, what)?[0])
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn u16(&mut self, what: &'static str) -> Result<u16, Malformed> {
        let b = self.take(2, what)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub(crate) fn u32(&mut self, what: &'static str) -> Result<u32, Malformed> {
        let b = self.take(4, what)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn bytes(&mut self, max: usize, what: &'static str) -> Result<&'a [u8], Malformed> {
        let len = self.u32(what)? as usize;
        if len > max {
            return Err(Malformed(what));
        }
        self.take(len, what)
    }

    #[cfg(any(unix, test, feature = "test-support"))]
    pub(crate) fn str(&mut self, max: usize, what: &'static str) -> Result<&'a str, Malformed> {
        std::str::from_utf8(self.bytes(max, what)?).map_err(|_| Malformed(what))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn opt_str(
        &mut self,
        max: usize,
        what: &'static str,
    ) -> Result<Option<&'a str>, Malformed> {
        match self.u8(what)? {
            0 => Ok(None),
            1 => Ok(Some(self.str(max, what)?)),
            _ => Err(Malformed(what)),
        }
    }

    pub(crate) fn finish(&self, what: &'static str) -> Result<(), Malformed> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(Malformed(what))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_trailing_bytes() {
        let mut w = Writer::new();
        w.u8(7)
            .u16(513)
            .u32(70000)
            .str("hé")
            .opt_str(None)
            .opt_str(Some("x"));
        let bytes = w.finish();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8("a"), Ok(7));
        assert_eq!(r.u16("b"), Ok(513));
        assert_eq!(r.u32("c"), Ok(70000));
        assert_eq!(r.str(10, "d"), Ok("hé"));
        assert_eq!(r.opt_str(10, "e"), Ok(None));
        assert_eq!(r.opt_str(10, "f"), Ok(Some("x")));
        assert_eq!(r.finish("end"), Ok(()));

        let mut longer = bytes.clone();
        longer.push(0);
        let mut r = Reader::new(&longer);
        r.take(bytes.len(), "all").unwrap();
        assert_eq!(r.finish("end"), Err(Malformed("end")));
    }

    #[test]
    fn rejects_lengths_over_the_limit_and_short_input() {
        let mut w = Writer::new();
        w.str("abcdef");
        let bytes = w.finish();
        assert_eq!(Reader::new(&bytes).str(5, "s"), Err(Malformed("s")));
        assert_eq!(Reader::new(&bytes).str(6, "s"), Ok("abcdef"));
        assert_eq!(
            Reader::new(&bytes[..bytes.len() - 1]).str(6, "s"),
            Err(Malformed("s"))
        );
        assert_eq!(Reader::new(&[2]).opt_str(6, "o"), Err(Malformed("o")));
        let huge = u32::MAX.to_le_bytes();
        assert_eq!(
            Reader::new(&huge).bytes(usize::MAX, "h"),
            Err(Malformed("h"))
        );
    }
}
