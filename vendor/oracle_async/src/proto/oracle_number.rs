use rust_decimal::Decimal;
use std::str::FromStr;
use crate::error::{Error, Result};

#[inline]
pub fn is_zero(b: &[u8]) -> bool {
    b.len() == 1 && b[0] == 128
}

#[inline]
pub fn is_positive(b: &[u8]) -> bool {
    !b.is_empty() && (b[0] & 128) != 0
}

#[inline]
fn push_two_digits(out: &mut String, v: i8) {
    let n = v as u8;
    out.push((b'0' + n / 10) as char);
    out.push((b'0' + n % 10) as char);
}

#[inline]
fn push_i8_digits(out: &mut String, v: i8) {
    use std::fmt::Write as _;
    if (0..100).contains(&v) {
        let n = v as u8;
        if n >= 10 {
            out.push((b'0' + n / 10) as char);
        }
        out.push((b'0' + n % 10) as char);
    } else {
        let _ = write!(out, "{v}");
    }
}

#[inline]
fn decode_raw_digits(b: &[u8], positive: bool, out: &mut [i8]) -> usize {
    if positive {
        out[0] = (b[0] & 0x7F).wrapping_sub(65) as i8;
        for (dst, &byte) in out[1..].iter_mut().zip(&b[1..]) {
            *dst = byte.wrapping_sub(1) as i8;
        }
        b.len()
    } else {
        let actual_len = if b.len() == 21 && *b.last().unwrap() != 102 {
            b.len()
        } else {
            b.len().saturating_sub(1)
        };
        if actual_len == 0 {
            return 0;
        }
        out[0] = (((b[0] ^ 0xFF) & 0x7F).wrapping_sub(65)) as i8;
        for (dst, &byte) in out[1..].iter_mut().zip(&b[1..actual_len]) {
            *dst = (101u8.wrapping_sub(byte)) as i8;
        }
        actual_len
    }
}

/// Convert Oracle internal NUMBER bytes into a standard ASCII numeric string.
pub fn decode_number(b: &[u8]) -> Result<String> {
    if b.is_empty() {
        return Err(Error::Decode("empty Oracle number bytes".into()));
    }
    if is_zero(b) {
        return Ok("0".into());
    }
    if b == [255, 101] {
        return Ok("Infinity".into());
    }
    if b == [0] {
        return Ok("-Infinity".into());
    }

    let positive = is_positive(b);
    let mut stack_data = [0i8; 22];
    let mut heap_data: Vec<i8>;
    let data: &[i8] = if b.len() <= stack_data.len() {
        let len = decode_raw_digits(b, positive, &mut stack_data);
        &stack_data[..len]
    } else {
        heap_data = vec![0i8; b.len()];
        let len = decode_raw_digits(b, positive, &mut heap_data);
        &heap_data[..len]
    };

    if data.len() < 2 {
        return Err(Error::Decode("truncated Oracle number bytes".into()));
    }
    let mut exponent = data[0] as i32;
    let real_data_len = data.len() - 1;
    let k = exponent - (real_data_len as i32 - 1);

    let mut result = String::with_capacity(64);
    if !positive {
        result.push('-');
    }

    if k >= 0 {
        push_i8_digits(&mut result, data[1]);
        let mut b1 = 2;
        while b1 <= real_data_len {
            if (0..100).contains(&data[b1]) {
                push_two_digits(&mut result, data[b1]);
            } else {
                push_i8_digits(&mut result, data[b1]);
            }
            b1 += 1;
            exponent -= 1;
        }
        while exponent > 0 {
            result.push_str("00");
            exponent -= 1;
        }
    } else {
        let n = real_data_len as i32 + k;
        if n > 0 {
            push_i8_digits(&mut result, data[1]);
            if n == 1 {
                result.push('.');
            }
            let mut b1 = 2;
            while b1 < real_data_len {
                if (0..100).contains(&data[b1]) {
                    push_two_digits(&mut result, data[b1]);
                } else {
                    push_i8_digits(&mut result, data[b1]);
                }
                if n == b1 as i32 {
                    result.push('.');
                }
                b1 += 1;
            }
            if b1 <= real_data_len {
                if data[b1] % 10 == 0 {
                    push_i8_digits(&mut result, data[b1] / 10);
                } else if (0..100).contains(&data[b1]) {
                    push_two_digits(&mut result, data[b1]);
                } else {
                    push_i8_digits(&mut result, data[b1]);
                }
            }
        } else {
            result.push_str("0.");
            let mut padding = n;
            while padding < 0 {
                result.push_str("00");
                padding += 1;
            }
            for &val in data.iter().take(real_data_len).skip(1) {
                if (0..100).contains(&val) {
                    push_two_digits(&mut result, val);
                } else {
                    push_i8_digits(&mut result, val);
                }
            }
            if real_data_len >= 1 {
                let last = data[real_data_len];
                if last % 10 == 0 {
                    push_i8_digits(&mut result, last / 10);
                } else if (0..100).contains(&last) {
                    push_two_digits(&mut result, last);
                } else {
                    push_i8_digits(&mut result, last);
                }
            }
        }
    }

    Ok(result)
}

/// NUMBER 字节 → i64（逐单元格调用的热点包装，内联收益明确）
#[inline]
pub fn decode_number_to_i64(b: &[u8]) -> Result<i64> {
    let s = decode_number(b)?;
    s.parse::<i64>().map_err(|e| Error::Decode(format!("failed to parse i64 from '{s}': {e}")))
}

/// NUMBER 字节 → f64（同上，逐单元格热点）
#[inline]
pub fn decode_number_to_f64(b: &[u8]) -> Result<f64> {
    let s = decode_number(b)?;
    s.parse::<f64>().map_err(|e| Error::Decode(format!("failed to parse f64 from '{s}': {e}")))
}

/// NUMBER 字节 → Decimal（零分配快路径 + 极端值回落字符串解析）
#[inline]
pub fn decode_number_to_decimal(b: &[u8]) -> Result<Decimal> {
    if is_zero(b) {
        return Ok(Decimal::ZERO);
    }
    if let Some(dec) = try_decode_number_to_decimal_fast(b) {
        return Ok(dec);
    }
    let s = decode_number(b)?;
    Decimal::from_str(&s).map_err(|e| Error::Decode(format!("failed to parse Decimal from '{s}': {e}")))
}

fn try_decode_number_to_decimal_fast(b: &[u8]) -> Option<Decimal> {
    if b.len() < 2 || b == [255, 101] || b == [0] {
        return None;
    }
    let positive = is_positive(b);
    let (exp, digits_slice): (i32, &[u8]) = if positive {
        ((b[0] & 0x7F).wrapping_sub(65) as i8 as i32, &b[1..])
    } else {
        let actual_len = if b.len() == 21 && *b.last()? != 102 {
            b.len()
        } else {
            b.len().saturating_sub(1)
        };
        if actual_len < 2 {
            return None;
        }
        (
            (((b[0] ^ 0xFF) & 0x7F).wrapping_sub(65)) as i8 as i32,
            &b[1..actual_len],
        )
    };
    if digits_slice.is_empty() {
        return None;
    }

    let mut mantissa: i128 = 0;
    for &byte in digits_slice {
        let d = if positive {
            byte.wrapping_sub(1)
        } else {
            101u8.wrapping_sub(byte)
        };
        if d >= 100 {
            return None;
        }
        mantissa = mantissa.checked_mul(100)?.checked_add(d as i128)?;
    }

    // 数值 = mantissa * 100^(exp - (digits_slice.len() - 1))
    const POW10: [i128; 29] = [
        1,
        10,
        100,
        1_000,
        10_000,
        100_000,
        1_000_000,
        10_000_000,
        100_000_000,
        1_000_000_000,
        10_000_000_000,
        100_000_000_000,
        1_000_000_000_000,
        10_000_000_000_000,
        100_000_000_000_000,
        1_000_000_000_000_000,
        10_000_000_000_000_000,
        100_000_000_000_000_000,
        1_000_000_000_000_000_000,
        10_000_000_000_000_000_000,
        100_000_000_000_000_000_000,
        1_000_000_000_000_000_000_000,
        10_000_000_000_000_000_000_000,
        100_000_000_000_000_000_000_000,
        1_000_000_000_000_000_000_000_000,
        10_000_000_000_000_000_000_000_000,
        100_000_000_000_000_000_000_000_000,
        1_000_000_000_000_000_000_000_000_000,
        10_000_000_000_000_000_000_000_000_000,
    ];
    let pow100 = exp - (digits_slice.len() as i32 - 1);
    let mut scale = if pow100 >= 0 {
        let zeros = pow100.checked_mul(2)?;
        if zeros > 28 {
            return None;
        }
        mantissa = mantissa.checked_mul(POW10[zeros as usize])?;
        0u32
    } else {
        let s = (-pow100).checked_mul(2)?;
        if s > 28 {
            return None;
        }
        s as u32
    };
    if scale > 0 && mantissa <= u64::MAX as i128 {
        let mut m = mantissa as u64;
        while scale > 0 && m % 10 == 0 {
            m /= 10;
            scale -= 1;
        }
        mantissa = m as i128;
    } else {
        while scale > 0 && mantissa % 10 == 0 {
            mantissa /= 10;
            scale -= 1;
        }
    }

    if !positive {
        mantissa = mantissa.checked_neg()?;
    }
    Decimal::try_from_i128_with_scale(mantissa, scale).ok()
}

/// 栈缓冲版 Oracle NUMBER 编码（调用方传入长度至少 22 的缓冲，返回写入字节数）。
fn encode_mantissa_into(
    mantissa: &[u8],
    mut exp: i32,
    negative: bool,
    out: &mut [u8; 22],
) -> Option<usize> {
    let mut m = mantissa;
    // 去尾零
    while m.len() > 1 && m[m.len() - 1] == b'0' {
        m = &m[..m.len() - 1];
    }
    if m.is_empty() || m.iter().all(|&b| b == b'0') {
        out[0] = 0x80;
        return Some(1);
    }
    let prepend_zero = exp % 2 == 0;
    let mantissa_len = m.len() + usize::from(prepend_zero);
    let mut size = 1 + mantissa_len.div_ceil(2);
    let append_neg_term = negative && size < 21;
    if append_neg_term {
        size += 1;
    }
    if size > out.len() {
        return None;
    }

    let header_exp = {
        if exp < 0 {
            exp = exp.checked_sub(1)?;
        }
        (exp / 2) + 1
    };
    let mut pos = 0usize;
    out[pos] = if negative {
        (header_exp + 64) as u8 ^ 0x7f
    } else {
        (header_exp + 64) as u8 | 0x80
    };
    pos += 1;

    let digit_at = |idx: usize| -> u8 {
        if prepend_zero {
            if idx == 0 {
                0
            } else {
                m[idx - 1] - b'0'
            }
        } else {
            m[idx] - b'0'
        }
    };
    let mut i = 0;
    while i < mantissa_len {
        let mut b = 10 * digit_at(i);
        if i + 1 < mantissa_len {
            b += digit_at(i + 1);
        }
        if negative {
            b = 100 - b;
        }
        out[pos] = b + 1;
        pos += 1;
        i += 2;
    }

    if append_neg_term {
        out[pos] = 0x66;
        pos += 1;
    }
    Some(pos)
}

/// Oracle NUMBER 编码核心——go-ora `(*Number).encode` 逐字节复刻。
///
/// mantissa 是十进制数字串（无符号无小数点），exp 是十进制指数（科学计数
/// 法口径：值 = 0.<mantissa> × 10^(exp+1)），negative 为符号。
/// 算法：去尾零 → 指数为偶数时左补一个 '0' 使长度成偶数 → 每两位合成一个
/// base-100 位（负数取 100-b 补数）→ 首字节写指数（正 = exp/2+1|0x80、
/// 负 = ^(exp/2+1+64)）→ 负数且编码长度 <21 字节时尾部补 0x66 终止标记。
fn encode_mantissa(mantissa: &str, mut exp: i32, negative: bool) -> Vec<u8> {
    let mut buf = [0u8; 22];
    if let Some(len) = encode_mantissa_into(mantissa.as_bytes(), exp, negative, &mut buf) {
        return buf[..len].to_vec();
    }
    let mut m = mantissa.as_bytes();
    while m.len() > 1 && m[m.len() - 1] == b'0' {
        m = &m[..m.len() - 1];
    }
    if m.is_empty() || m.iter().all(|&b| b == b'0') {
        return vec![0x80];
    }
    let prepend_zero = exp % 2 == 0;
    let mantissa_len = m.len() + usize::from(prepend_zero);
    let mut size = 1 + mantissa_len.div_ceil(2);
    let append_neg_term = negative && size < 21;
    if append_neg_term {
        size += 1;
    }
    let mut data = Vec::with_capacity(size);

    let header_exp = {
        if exp < 0 {
            exp = exp.saturating_sub(1);
        }
        (exp / 2) + 1
    };
    data.push(if negative {
        (header_exp + 64) as u8 ^ 0x7f
    } else {
        (header_exp + 64) as u8 | 0x80
    });

    let digit_at = |idx: usize| -> u8 {
        if prepend_zero {
            if idx == 0 {
                0
            } else {
                m[idx - 1] - b'0'
            }
        } else {
            m[idx] - b'0'
        }
    };
    let mut i = 0;
    while i < mantissa_len {
        let mut b = 10 * digit_at(i);
        if i + 1 < mantissa_len {
            b += digit_at(i + 1);
        }
        if negative {
            b = 100 - b;
        }
        data.push(b + 1);
        i += 2;
    }

    if append_neg_term {
        data.push(0x66);
    }
    data
}

/// 零分配 `i64` → Oracle NUMBER 栈缓冲编码（返回写入字节数，恒 ≤ 22）。
#[inline]
pub fn encode_i64_to_number_into(val: i64, out: &mut [u8; 22]) -> usize {
    if val == 0 {
        out[0] = 0x80;
        return 1;
    }
    let mut n = val.unsigned_abs();
    let mut digits = [0u8; 20];
    let mut start = digits.len();
    while n > 0 {
        start -= 1;
        digits[start] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    let m = &digits[start..];
    let exp = m.len() as i32 - 1;
    encode_mantissa_into(m, exp, val < 0, out).unwrap_or(1)
}

/// i64 → Oracle NUMBER 字节（go-ora NewNumberFromInt64 → encode）
pub fn encode_i64_to_number(val: i64) -> Vec<u8> {
    let mut buf = [0u8; 22];
    let len = encode_i64_to_number_into(val, &mut buf);
    buf[..len].to_vec()
}

/// u64 → Oracle NUMBER 写入栈缓冲 `out`（长度至少 22 字节），返回写入字节数。
#[inline]
pub fn encode_u64_to_number_into(mut val: u64, out: &mut [u8; 22]) -> usize {
    if val == 0 {
        out[0] = 0x80;
        return 1;
    }
    let mut digits = [0u8; 20];
    let mut start = digits.len();
    while val > 0 {
        start -= 1;
        digits[start] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    let m = &digits[start..];
    let exp = m.len() as i32 - 1;
    encode_mantissa_into(m, exp, false, out).unwrap_or(1)
}

/// u64 → Oracle NUMBER 字节（go-ora NewNumberFromUint64）
pub fn encode_u64_to_number(val: u64) -> Vec<u8> {
    let mut buf = [0u8; 22];
    let len = encode_u64_to_number_into(val, &mut buf);
    buf[..len].to_vec()
}

/// 十进制字符串 → Oracle NUMBER（go-ora NewNumberFromString：支持小数与
/// 科学计数法 e/E）
pub fn encode_decimal_str_to_number(val: &str) -> Result<Vec<u8>> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(Error::Decode("empty number string".into()));
    }
    let negative = trimmed.starts_with('-');
    let rest = if negative || trimmed.starts_with('+') {
        &trimmed[1..]
    } else {
        trimmed
    };

    let mut exp: i32 = 0;
    let body = if let Some(i) = rest.find(['e', 'E']) {
        let exp_str = &rest[i + 1..];
        exp = exp_str
            .parse::<i32>()
            .map_err(|e| Error::Decode(format!("invalid exponent '{exp_str}': {e}")))?;
        &rest[..i]
    } else {
        rest
    };

    fn finalize_exp(exp: i32, raw_exp: usize, val: &str) -> Result<i32> {
        let delta = i32::try_from(raw_exp)
            .map_err(|_| Error::Decode(format!("exponent overflow in number string: {val}")))?
            .checked_sub(1)
            .ok_or_else(|| Error::Decode(format!("exponent overflow in number string: {val}")))?;
        exp.checked_add(delta)
            .ok_or_else(|| Error::Decode(format!("exponent overflow in number string: {val}")))
    }

    fn strip_leading_zeros<'a>(digits: &'a [u8], exp: i32, val: &str) -> Result<(&'a [u8], i32)> {
        let mut lead = 0usize;
        while lead + 1 < digits.len() && digits[lead] == b'0' {
            lead += 1;
        }
        let lead_i32 = i32::try_from(lead)
            .map_err(|_| Error::Decode(format!("exponent overflow in number string: {val}")))?;
        let adj_exp = exp
            .checked_sub(lead_i32)
            .ok_or_else(|| Error::Decode(format!("exponent overflow in number string: {val}")))?;
        Ok((&digits[lead..], adj_exp))
    }

    let (digits_bytes, owned_digits): (&[u8], Option<Vec<u8>>) = if body.len() <= 64 {
        let mut stack = [0u8; 64];
        let mut len = 0usize;
        let mut dot_pos = None;
        for (idx, &b) in body.as_bytes().iter().enumerate() {
            if b == b'.' && dot_pos.is_none() {
                dot_pos = Some(idx);
            } else {
                stack[len] = b;
                len += 1;
            }
        }
        let raw_exp = dot_pos.unwrap_or(len);
        exp = finalize_exp(exp, raw_exp, val)?;
        let slice = &stack[..len];
        if slice.is_empty() || !slice.iter().all(u8::is_ascii_digit) {
            return Err(Error::Decode(format!("invalid number string: {val}")));
        }
        let (trimmed_digits, adj_exp) = strip_leading_zeros(slice, exp, val)?;
        exp = adj_exp;
        if !trimmed_digits.iter().all(|&b| b == b'0') && !(-130..=125).contains(&exp) {
            return Err(Error::Decode(format!(
                "exponent out of Oracle NUMBER range (-130..=125): {val}"
            )));
        }
        let mut out = [0u8; 22];
        if let Some(n) = encode_mantissa_into(trimmed_digits, exp, negative, &mut out) {
            return Ok(out[..n].to_vec());
        }
        (b"", Some(trimmed_digits.to_vec()))
    } else {
        let mut mantissa = Vec::with_capacity(body.len());
        let mut dot_pos = None;
        for (idx, &b) in body.as_bytes().iter().enumerate() {
            if b == b'.' && dot_pos.is_none() {
                dot_pos = Some(idx);
            } else {
                mantissa.push(b);
            }
        }
        let raw_exp = dot_pos.unwrap_or(mantissa.len());
        exp = finalize_exp(exp, raw_exp, val)?;
        if mantissa.is_empty() || !mantissa.iter().all(u8::is_ascii_digit) {
            return Err(Error::Decode(format!("invalid number string: {val}")));
        }
        let (trimmed_digits, adj_exp) = strip_leading_zeros(&mantissa, exp, val)?;
        exp = adj_exp;
        if !trimmed_digits.iter().all(|&b| b == b'0') && !(-130..=125).contains(&exp) {
            return Err(Error::Decode(format!(
                "exponent out of Oracle NUMBER range (-130..=125): {val}"
            )));
        }
        let trimmed_vec = trimmed_digits.to_vec();
        (b"", Some(trimmed_vec))
    };
    let m = owned_digits.as_deref().unwrap_or(digits_bytes);
    let m_str = std::str::from_utf8(m).unwrap_or("");
    Ok(encode_mantissa(m_str, exp, negative))
}

/// f64 → Oracle NUMBER（go-ora NewNumberFromFloat：先格式化 'e' 形态）
pub fn encode_f64_to_number(val: f64) -> Result<Vec<u8>> {
    if val == 0.0 {
        return Ok(vec![0x80]);
    }
    if val.is_nan() {
        return Err(Error::Decode("NaN cannot be encoded as Oracle NUMBER".into()));
    }
    if val.is_infinite() {
        return Ok(if val > 0.0 { vec![255, 101] } else { vec![0] });
    }
    // Rust 的 {:e} 与 Go 的 'e' 格式同为「d.dddde±N」形态
    let formatted = format!("{val:e}");
    encode_decimal_str_to_number(&formatted)
}

/// Decimal → Oracle NUMBER（走字符串，保持精度）
pub fn encode_decimal_to_number(val: &Decimal) -> Result<Vec<u8>> {
    encode_decimal_str_to_number(&val.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero() {
        assert_eq!(decode_number(&[128]).unwrap(), "0");
        assert_eq!(encode_i64_to_number(0), vec![128]);
    }

    #[test]
    fn test_positive_integers() {
        let b = encode_i64_to_number(1);
        assert_eq!(decode_number(&b).unwrap(), "1");

        let b = encode_i64_to_number(100);
        assert_eq!(decode_number(&b).unwrap(), "100");

        let b = encode_i64_to_number(123456);
        assert_eq!(decode_number(&b).unwrap(), "123456");
    }

    #[test]
    fn test_negative_integers() {
        let b = encode_i64_to_number(-1);
        assert_eq!(decode_number(&b).unwrap(), "-1");

        let b = encode_i64_to_number(-100);
        assert_eq!(decode_number(&b).unwrap(), "-100");

        let b = encode_i64_to_number(-123456);
        assert_eq!(decode_number(&b).unwrap(), "-123456");
    }
}

#[cfg(test)]
mod encode_tests {
    use super::*;

    /// 编码→解码往返（go-ora encode 算法的正确性锚点）
    #[test]
    fn roundtrip_integers() {
        for v in [0i64, 1, -1, 9, -9, 42, -42, 100, -100, 101, 9999,
                  123456789, -123456789, i64::MAX, i64::MIN + 1] {
            let enc = encode_i64_to_number(v);
            let dec = decode_number_to_i64(&enc).unwrap();
            assert_eq!(dec, v, "roundtrip failed for {v} (bytes {enc:02x?})");
        }
    }

    #[test]
    fn roundtrip_u64() {
        for v in [0u64, 1, 255, 65535, u32::MAX as u64, u64::MAX] {
            let enc = encode_u64_to_number(v);
            let dec = decode_number_to_decimal(&enc).unwrap();
            assert_eq!(dec, Decimal::from(v), "roundtrip failed for {v}");
        }
    }

    /// 小数/科学计数法（go-ora NewNumberFromString 同口径）
    #[test]
    fn roundtrip_decimals() {
        for (s, expect) in [
            ("1.5", "1.5"),
            ("-1.5", "-1.5"),
            ("0.01", "0.01"),
            ("-0.01", "-0.01"),
            ("123.456", "123.456"),
            ("-123.456", "-123.456"),
            ("1e10", "10000000000"),
            ("1.23e-5", "0.0000123"),
            ("3.14159265358979", "3.14159265358979"),
        ] {
            let enc = encode_decimal_str_to_number(s).unwrap();
            let dec = decode_number(&enc).unwrap();
            // 数值等价比较（尾零/格式差异不算错）
            let a: Decimal = dec.parse().unwrap();
            let b: Decimal = expect.parse().unwrap();
            assert_eq!(a, b, "roundtrip failed for {s}: got {dec}");
        }
    }

    #[test]
    fn roundtrip_f64() {
        // 3.14159 是测试用的任意小数（非 PI 常量语义），clippy 会误报
        #[allow(clippy::approx_constant)]
        let values = [0.0f64, 1.0, -1.0, 0.5, -0.5, 3.14159, 1e20, -1e-20, 1234.5678];
        for v in values {
            let enc = encode_f64_to_number(v).unwrap();
            let dec = decode_number_to_f64(&enc).unwrap();
            assert!((dec - v).abs() < v.abs().max(1.0) * 1e-12, "f64 {v} -> {dec}");
        }
    }

    /// 已知向量：go-ora 对 1 与 -1 的编码（与旧实现一致，锁住字节级兼容）
    #[test]
    fn known_vectors() {
        assert_eq!(encode_i64_to_number(1), vec![193, 2]);
        assert_eq!(encode_i64_to_number(-1), vec![62, 100, 102]);
        assert_eq!(encode_i64_to_number(0), vec![128]);
    }

    #[test]
    fn decode_number_stack_and_heap_equivalence() {
        let mut long_pos_exp22 = vec![193 + 22]; // exponent 22, 22 base-100 digits -> trailing "00"
        long_pos_exp22.extend(std::iter::repeat_n(12u8, 22)); // 23 bytes total -> hits heap fallback
        let expected_exp22 = format!("{}00", "11".repeat(22));
        assert_eq!(decode_number(&long_pos_exp22).unwrap(), expected_exp22);

        let mut long_pos_exp21 = vec![193 + 21]; // exponent 21, 22 base-100 digits -> no trailing "00"
        long_pos_exp21.extend(std::iter::repeat_n(12u8, 22));
        assert_eq!(decode_number(&long_pos_exp21).unwrap(), "11".repeat(22));

        // 21-byte negative without 102 sentinel (edge case in original code)
        let mut neg21 = vec![62];
        neg21.extend(std::iter::repeat_n(100u8, 20)); // last byte 100 != 102
        let out = decode_number(&neg21).unwrap();
        assert!(out.starts_with('-'));
        assert_eq!(decode_number(&[255, 101]).unwrap(), "Infinity");
        assert_eq!(decode_number(&[0]).unwrap(), "-Infinity");
        assert_eq!(decode_number(&[128]).unwrap(), "0");
    }

    #[test]
    fn decode_number_rejects_truncated_one_byte() {
        assert!(decode_number(&[129]).is_err());
        assert!(decode_number(&[1]).is_err());
    }

    #[test]
    fn decode_number_to_decimal_fast_matches_legacy() {
        let ints = [0i64, 1, -1, 42, -42, 12300, -12300, i64::MAX, i64::MIN];
        for v in ints {
            let bytes = encode_i64_to_number(v);
            let fast = decode_number_to_decimal(&bytes).unwrap();
            let legacy = Decimal::from_str(&decode_number(&bytes).unwrap()).unwrap();
            assert_eq!(fast, legacy, "mismatch for int {v}");
            assert_eq!(fast.to_string(), legacy.to_string(), "str mismatch for int {v}");
        }
        let decs = [
            "0",
            "0.1",
            "-0.1",
            "0.000123",
            "-0.000123",
            "1.5",
            "-1.5",
            "123.4",
            "123.45",
            "12345678901234567890.1",
            "-12345678901234567890.1",
            "-98765.4321",
            "0.000000000000000000000000001",
            "9999999999999999999999999999",
            "-9999999999999999999999999999",
        ];
        for s in decs {
            let d = Decimal::from_str(s).unwrap();
            let bytes = encode_decimal_to_number(&d).unwrap();
            let fast = decode_number_to_decimal(&bytes).unwrap();
            let legacy = Decimal::from_str(&decode_number(&bytes).unwrap()).unwrap();
            assert_eq!(fast, legacy, "mismatch for decimal {s}");
            assert_eq!(
                fast.to_string(),
                legacy.to_string(),
                "str mismatch for decimal {s}"
            );
        }
        assert!(decode_number_to_decimal(&[129]).is_err());
        assert!(decode_number_to_decimal(&[1]).is_err());
    }

    #[test]
    fn encode_decimal_str_canonical_and_overflow() {
        assert_eq!(encode_decimal_str_to_number("0.5").unwrap(), vec![192, 51]);
        assert_eq!(
            encode_decimal_str_to_number("-0.5").unwrap(),
            vec![63, 51, 102]
        );
        assert_eq!(encode_decimal_str_to_number("0.005").unwrap(), vec![191, 51]);
        assert_eq!(
            encode_decimal_str_to_number("000123").unwrap(),
            encode_decimal_str_to_number("123").unwrap()
        );
        assert_eq!(encode_decimal_str_to_number("0.0").unwrap(), vec![0x80]);
        assert_eq!(encode_decimal_str_to_number("-0.0").unwrap(), vec![0x80]);
        assert_eq!(
            decode_number(&encode_decimal_str_to_number(".5").unwrap()).unwrap(),
            "0.5"
        );
        assert!(encode_decimal_str_to_number("12.5e2147483647").is_err());
        assert!(encode_decimal_str_to_number("1e-2147483648").is_err());
        assert!(encode_decimal_str_to_number("1e200").is_err());
        // Negative 21..38-digit NUMBER must include 0x66 terminator so trailing digits survive decode.
        let neg21 = "-123456789012345678901";
        let neg21_bytes = encode_decimal_str_to_number(neg21).unwrap();
        assert_eq!(neg21_bytes.last(), Some(&0x66), "bytes: {neg21_bytes:?}");
        assert_eq!(decode_number(&neg21_bytes).unwrap(), neg21);
        let neg28 = "-1234567890123456789012345678";
        let neg28_bytes = encode_decimal_str_to_number(neg28).unwrap();
        assert_eq!(neg28_bytes.last(), Some(&0x66), "bytes: {neg28_bytes:?}");
        assert_eq!(decode_number(&neg28_bytes).unwrap(), neg28);
    }
}
