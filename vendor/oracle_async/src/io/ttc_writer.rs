use bytes::{BufMut, BytesMut};

pub struct TtcWriter {
    pub buf: BytesMut,
    pub clr_chunk_size: usize,
    pub use_big_clr_chunks: bool,
}

impl Default for TtcWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl TtcWriter {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(1024),
            clr_chunk_size: 64,
            use_big_clr_chunks: false,
        }
    }

    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(capacity),
            clr_chunk_size: 64,
            use_big_clr_chunks: false,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub fn put_byte(&mut self, b: u8) {
        self.buf.put_u8(b);
    }

    #[inline]
    pub fn put_bytes(&mut self, data: &[u8]) {
        self.buf.put_slice(data);
    }

    #[inline]
    fn put_compressed_u64(&mut self, num: u64, size: u8) {
        let be_bytes = num.to_be_bytes();
        let start = (num.leading_zeros() / 8) as usize;
        let valid = &be_bytes[start..];
        let actual_size = (size as usize).min(valid.len());

        if actual_size == 0 {
            self.buf.put_u8(0);
        } else {
            self.buf.put_u8(actual_size as u8);
            self.buf.put_slice(&valid[..actual_size]);
        }
    }

    pub fn put_uint(&mut self, num: u64, size: u8, big_endian: bool, compress: bool) {
        if size == 1 {
            self.buf.put_u8(num as u8);
            return;
        }

        if compress {
            self.put_compressed_u64(num, size);
        } else {
            match size {
                2 => {
                    if big_endian {
                        self.buf.put_u16(num as u16);
                    } else {
                        self.buf.put_u16_le(num as u16);
                    }
                }
                4 => {
                    if big_endian {
                        self.buf.put_u32(num as u32);
                    } else {
                        self.buf.put_u32_le(num as u32);
                    }
                }
                8 => {
                    if big_endian {
                        self.buf.put_u64(num);
                    } else {
                        self.buf.put_u64_le(num);
                    }
                }
                _ => self.buf.put_u8(num as u8),
            }
        }
    }

    pub fn put_int(&mut self, num: i64, size: u8, big_endian: bool, compress: bool) {
        if compress {
            self.put_compressed_u64(num as u64, size);
        } else {
            self.put_uint(num as u64, size, big_endian, false);
        }
    }

    pub fn put_clr(&mut self, data: &[u8]) {
        let len = data.len();
        if len > 0xFC {
            self.buf.put_u8(0xFE);
            let mut start = 0;
            while start < len {
                let end = (start + self.clr_chunk_size).min(len);
                let chunk = &data[start..end];
                if self.use_big_clr_chunks {
                    self.put_int(chunk.len() as i64, 4, true, true);
                } else {
                    self.buf.put_u8(chunk.len() as u8);
                }
                self.buf.put_slice(chunk);
                start += self.clr_chunk_size;
            }
            self.buf.put_u8(0);
        } else if len == 0 {
            self.buf.put_u8(0);
        } else {
            self.buf.put_u8(len as u8);
            self.buf.put_slice(data);
        }
    }

    pub fn put_key_val(&mut self, key: &[u8], val: &[u8], num: u8) {
        if key.is_empty() {
            self.buf.put_u8(0);
        } else {
            self.put_uint(key.len() as u64, 4, true, true);
            self.put_clr(key);
        }

        if val.is_empty() {
            self.buf.put_u8(0);
        } else {
            self.put_uint(val.len() as u64, 4, true, true);
            self.put_clr(val);
        }

        self.put_int(num as i64, 4, true, true);
    }

    #[inline]
    pub fn put_key_val_string(&mut self, key: &str, val: &str, num: u8) {
        self.put_key_val(key.as_bytes(), val.as_bytes(), num);
    }

    #[inline]
    pub fn freeze(self) -> BytesMut {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::ttc_reader::TtcReader;

    #[test]
    fn test_clr_roundtrip() {
        let mut writer = TtcWriter::new();
        writer.put_clr(b"test string clr");
        let mut bytes = writer.freeze();

        let mut reader = TtcReader::new(&mut bytes);
        let decoded = reader.get_clr().unwrap().unwrap();
        assert_eq!(&decoded[..], b"test string clr");
    }

    #[test]
    fn test_compressed_int_roundtrip() {
        let mut writer = TtcWriter::new();
        writer.put_int(1234567, 4, true, true);
        let mut bytes = writer.freeze();

        let mut reader = TtcReader::new(&mut bytes);
        let val = reader.get_int(4, true, true).unwrap();
        assert_eq!(val, 1234567);
    }

    #[test]
    fn test_put_compressed_u64_matches_legacy_loop() {
        let cases: &[u64] = &[
            0,
            1,
            0x7F,
            0x80,
            0xFF,
            0x0100,
            0xFFFF,
            0x0102_0304,
            u32::MAX as u64,
            0x0000_FFFF_FFFF_FFFF,
            0x0123_4567_89AB_CDEF,
            u64::MAX,
            (-1i64) as u64,
            i64::MIN as u64,
        ];
        for &num in cases {
            for size in [2u8, 4, 8] {
                let mut w_new = TtcWriter::new();
                w_new.put_uint(num, size, true, true);

                let mut w_ref = TtcWriter::new();
                let be_bytes = num.to_be_bytes();
                let mut start = 0;
                while start < 8 && be_bytes[start] == 0 {
                    start += 1;
                }
                let valid = &be_bytes[start..];
                let actual_size = (size as usize).min(valid.len());
                if actual_size == 0 {
                    w_ref.buf.put_u8(0);
                } else {
                    w_ref.buf.put_u8(actual_size as u8);
                    w_ref.buf.put_slice(&valid[..actual_size]);
                }
                assert_eq!(
                    w_new.freeze(),
                    w_ref.freeze(),
                    "mismatch for num={num:#x} size={size}"
                );
            }
        }
    }
}
