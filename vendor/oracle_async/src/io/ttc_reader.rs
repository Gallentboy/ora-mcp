use bytes::{Buf, BytesMut};
use crate::error::{Error, Result};

pub struct TtcReader<'a> {
    pub buf: &'a mut BytesMut,
    pub use_big_clr_chunks: bool,
}

impl<'a> TtcReader<'a> {
    #[inline]
    pub fn new(buf: &'a mut BytesMut) -> Self {
        Self {
            buf,
            use_big_clr_chunks: false,
        }
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.remaining()
    }

    #[inline]
    pub fn get_byte(&mut self) -> Result<u8> {
        if self.buf.remaining() < 1 {
            return Err(Error::Decode("unexpected EOF reading byte".into()));
        }
        Ok(self.buf.get_u8())
    }

    pub fn get_bytes(&mut self, length: usize) -> Result<Vec<u8>> {
        if self.buf.remaining() < length {
            return Err(Error::Decode(format!(
                "unexpected EOF: need {length} bytes, have {}",
                self.buf.remaining()
            )));
        }
        let mut out = Vec::with_capacity(length);
        out.extend_from_slice(&self.buf[..length]);
        self.buf.advance(length);
        Ok(out)
    }

    pub fn get_int64(&mut self, size: usize, compress: bool, big_endian: bool) -> Result<i64> {
        let mut actual_size = size;
        let mut neg_flag = false;
        let mut is_big_endian = big_endian;

        if compress {
            let b = self.get_byte()? as usize;
            if b & 0x80 != 0 {
                neg_flag = true;
                actual_size = b & 0x7F;
            } else {
                actual_size = b;
            }
            is_big_endian = true;
        }

        if actual_size == 0 {
            return Ok(0);
        }
        if actual_size > 8 {
            return Err(Error::Decode(format!("invalid int size: {actual_size}")));
        }

        if self.buf.remaining() < actual_size {
            return Err(Error::Decode(format!(
                "unexpected EOF: need {actual_size} bytes, have {}",
                self.buf.remaining()
            )));
        }
        let mut temp = [0u8; 8];

        let mut ret = if is_big_endian {
            self.buf.copy_to_slice(&mut temp[8 - actual_size..]);
            i64::from_be_bytes(temp)
        } else {
            self.buf.copy_to_slice(&mut temp[..actual_size]);
            i64::from_le_bytes(temp)
        };

        if neg_flag {
            ret = -ret;
        }
        Ok(ret)
    }

    #[inline]
    pub fn get_int(&mut self, size: usize, compress: bool, big_endian: bool) -> Result<i32> {
        let val = self.get_int64(size, compress, big_endian)?;
        Ok(val as i32)
    }

    pub fn get_null_term_string(&mut self, max_len: usize) -> Result<String> {
        let limit = self.buf.remaining().min(max_len);
        let slice = &self.buf[..limit];
        let (copy_len, advance_len) = match slice.iter().position(|&b| b == 0) {
            Some(pos) => (pos, pos + 1),
            None => (limit, limit),
        };
        let mut bytes = Vec::with_capacity(copy_len);
        bytes.extend_from_slice(&slice[..copy_len]);
        self.buf.advance(advance_len);
        Ok(bytes_to_string_lossy(bytes))
    }

    pub fn get_clr(&mut self) -> Result<Option<Vec<u8>>> {
        let nb = self.get_byte()?;
        if nb == 0 || nb == 0xFF || nb == 0xFD {
            return Ok(None);
        }

        let mut chunk_size = nb as usize;

        if chunk_size == 0xFE {
            let mut temp = Vec::new();
            loop {
                chunk_size = if self.use_big_clr_chunks {
                    self.get_int(4, true, true)? as usize
                } else {
                    self.get_byte()? as usize
                };
                if chunk_size == 0 {
                    break;
                }
                if self.buf.remaining() < chunk_size {
                    return Err(Error::Decode(format!(
                        "unexpected EOF: need {chunk_size} bytes, have {}",
                        self.buf.remaining()
                    )));
                }
                temp.extend_from_slice(&self.buf[..chunk_size]);
                self.buf.advance(chunk_size);
            }
            Ok(Some(temp))
        } else {
            self.get_bytes(chunk_size).map(Some)
        }
    }

    pub fn get_dlc(&mut self) -> Result<Option<Vec<u8>>> {
        let length = self.get_int(4, true, true)? as usize;
        if length > 0 {
            if let Some(mut bytes) = self.get_clr()? {
                if bytes.len() > length {
                    bytes.truncate(length);
                }
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    pub fn get_key_val(&mut self) -> Result<(String, String, i32)> {
        let key_bytes = self.get_dlc()?.unwrap_or_default();
        let val_bytes = self.get_dlc()?.unwrap_or_default();
        let num = self.get_int(4, true, true)?;
        Ok((
            bytes_to_string_lossy(key_bytes),
            bytes_to_string_lossy(val_bytes),
            num,
        ))
    }
}

#[inline]
fn bytes_to_string_lossy(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(&e.into_bytes()).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::ttc_writer::TtcWriter;

    #[test]
    fn test_get_clr_single_multi_and_null() {
        let mut w = TtcWriter::new();
        w.put_byte(0);
        w.put_byte(0xFF);
        w.put_byte(0xFD);
        w.put_clr(b"short");
        let long_payload: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        w.put_clr(&long_payload);
        let mut buf = w.freeze();
        let mut r = TtcReader::new(&mut buf);

        assert_eq!(r.get_clr().unwrap(), None);
        assert_eq!(r.get_clr().unwrap(), None);
        assert_eq!(r.get_clr().unwrap(), None);
        assert_eq!(r.get_clr().unwrap().as_deref(), Some(&b"short"[..]));
        assert_eq!(r.get_clr().unwrap().as_deref(), Some(long_payload.as_slice()));
    }

    #[test]
    fn test_get_null_term_string_utf8_and_invalid() {
        let mut buf = BytesMut::from(&b"hello\0\xFF\xFE\0toolong"[..]);
        let mut r = TtcReader::new(&mut buf);
        assert_eq!(r.get_null_term_string(32).unwrap(), "hello");
        assert_eq!(r.get_null_term_string(32).unwrap(), "\u{FFFD}\u{FFFD}");
        assert_eq!(r.get_null_term_string(3).unwrap(), "too");
    }

    #[test]
    fn test_get_int64_variants_and_eof() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]); // BE 4
        buf.extend_from_slice(&[0x04, 0x03, 0x02, 0x01]); // LE 4
        buf.extend_from_slice(&[0x82, 0x01, 0x00]); // compressed negative -256
        buf.extend_from_slice(&[0x00]); // compressed 0
        let mut r = TtcReader::new(&mut buf);
        assert_eq!(r.get_int64(4, false, true).unwrap(), 0x0102_0304);
        assert_eq!(r.get_int64(4, false, false).unwrap(), 0x0102_0304);
        assert_eq!(r.get_int64(4, true, true).unwrap(), -256);
        assert_eq!(r.get_int64(4, true, true).unwrap(), 0);
        assert!(r.get_int64(2, false, true).is_err());
    }

    #[test]
    fn test_get_clr_big_chunks_and_boundaries() {
        let mut buf = BytesMut::new();
        // small multi-chunk: 254 bytes + 1 byte + terminator 0
        buf.extend_from_slice(&[0xFE, 254]);
        buf.extend_from_slice(&vec![0xAB; 254]);
        buf.extend_from_slice(&[1, 0xCD, 0]);
        let mut r = TtcReader::new(&mut buf);
        let out = r.get_clr().unwrap().unwrap();
        assert_eq!(out.len(), 255);
        assert!(out[..254].iter().all(|&b| b == 0xAB));
        assert_eq!(out[254], 0xCD);

        // big multi-chunk (use_big_clr_chunks = true): 256 bytes + 1024 bytes + terminator 0
        let mut buf2 = BytesMut::new();
        buf2.extend_from_slice(&[0xFE]);
        // compressed BE 256 = [0x02, 0x01, 0x00]
        buf2.extend_from_slice(&[0x02, 0x01, 0x00]);
        buf2.extend_from_slice(&vec![0x11; 256]);
        // compressed BE 1024 = [0x02, 0x04, 0x00]
        buf2.extend_from_slice(&[0x02, 0x04, 0x00]);
        buf2.extend_from_slice(&vec![0x22; 1024]);
        buf2.extend_from_slice(&[0x00]);
        let mut r2 = TtcReader::new(&mut buf2);
        r2.use_big_clr_chunks = true;
        let out2 = r2.get_clr().unwrap().unwrap();
        assert_eq!(out2.len(), 1280);
        assert!(out2[..256].iter().all(|&b| b == 0x11));
        assert!(out2[256..].iter().all(|&b| b == 0x22));
    }
}
