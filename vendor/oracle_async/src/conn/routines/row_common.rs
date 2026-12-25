//! TTCOEXEC / Fetch 共享的响应解析件：Msg 16 列描述、Msg 6 行块头、
//! Msg 21 列位图、单元格类型解码、Msg 27 隐式游标（RefCursor.load）、
//! Msg 15 服务端 Warning、语句类型判定。exec 与 fetch 两条路径必须同构——
//! exeOp=0x8021 下服务器会把 describe+行数据推迟到首个 [3,5,0] fetch 包
//! 返回（真机 11g 实测），fetch 循环不认 Msg 16 即字节错位。

use bytes::Buf;
use std::sync::Arc;
use log::{trace, warn};
use crate::conn::Conn;
use crate::error::{Error, Result};
use crate::io::TtcReader;
use crate::proto::tns_types::TnsType;
use crate::proto::decode_ext;
use crate::proto::{
    oracle_date::{decode_date, decode_datetime, decode_datetime_tz},
    oracle_number::decode_number_to_decimal,
};
use crate::queryable::row::ColumnMeta;
use crate::queryable::values::OracleValue;
use crate::proto::charset;

/// 语句类型（go-ora StmtType 同口径，由 refineSqlText 前缀判定）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StmtType {
    Select,
    Dml,
    PlSql,
    Others,
}

/// go-ora refineSqlText 的零分配前缀版：与原 refineSqlText 状态机逐字节等价，
/// 但只收集前 `out.len()` 个非空白有效字节（跳过前导空白与注释），避免为大 SQL
/// 分配整个 Vec<u8>。保留 `\` 绕过语义以与现有实现完全一致。
fn refine_sql_prefix(text: &str, out: &mut [u8]) -> usize {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut block_comment = false;
    let mut line_comment = false;
    let mut started = false;
    let mut len = 0;
    let mut i = 0;

    let mut push = |ch: u8| -> bool {
        if !started {
            if ch.is_ascii_whitespace() {
                return false;
            }
            started = true;
        }
        if len < out.len() {
            out[len] = ch;
            len += 1;
        }
        len >= out.len()
    };

    while i < bytes.len() {
        let ch = bytes[i];
        match ch {
            b'\\' => {
                i += 1; // bypass next character（保持与原 refineSqlText 完全一致）
            }
            b'/' if !in_double && !in_single && !line_comment => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    block_comment = true;
                    i += 1;
                }
            }
            b'*' if !in_double && !in_single && !line_comment => {
                if block_comment && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    block_comment = false;
                    i += 1;
                }
            }
            b'\'' if !block_comment && !line_comment && !in_double => {
                in_single = !in_single;
            }
            b'"' if !block_comment && !line_comment && !in_single => {
                in_double = !in_double;
            }
            b'-' if !block_comment && i + 1 < bytes.len() && bytes[i + 1] == b'-' && !in_single && !in_double => {
                line_comment = true;
                i += 1;
            }
            b'\n' => {
                line_comment = false;
                if push(ch) {
                    return len;
                }
            }
            _ => {
                if !block_comment && !line_comment && !in_single && !in_double && push(ch) {
                    return len;
                }
            }
        }
        i += 1;
    }
    len
}

/// go-ora NewStmt 同式判定：剥前导 '(' 后按大写前缀分派（零堆分配）
pub fn detect_stmt_type(sql: &str) -> StmtType {
    let mut buf = [0u8; 8];
    let n = refine_sql_prefix(sql, &mut buf);
    let mut s = &buf[..n];
    if let Some(rest) = s.strip_prefix(b"(") {
        s = rest;
    }
    let starts = |kw: &[u8]| s.len() >= kw.len() && s[..kw.len()].eq_ignore_ascii_case(kw);
    if starts(b"SELECT") || starts(b"WITH") {
        StmtType::Select
    } else if starts(b"INSERT")
        || starts(b"MERGE")
        || starts(b"UPDATE")
        || starts(b"DELETE")
    {
        StmtType::Dml
    } else if starts(b"DECLARE") || starts(b"BEGIN") {
        StmtType::PlSql
    } else {
        StmtType::Others
    }
}

/// 跳过前导空白、`--` 行注释、`/* ... */` 块注释以及 PL/SQL `<<label>>` 标签。
pub fn skip_leading_sql_trivia(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("--") {
            s = rest.split_once('\n').map(|(_, tail)| tail).unwrap_or("");
        } else if let Some(rest) = s.strip_prefix("/*") {
            s = rest.split_once("*/").map(|(_, tail)| tail).unwrap_or("");
        } else if let Some(rest) = s.strip_prefix("<<") {
            let Some((_, tail)) = rest.split_once(">>") else {
                break;
            };
            s = tail;
        } else {
            break;
        }
    }
    s
}

/// 迭代跳过空白、注释与 `<<label>>` 的前缀词（零堆分配）。
fn sql_words(mut rem: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        rem = skip_leading_sql_trivia(rem);
        if rem.is_empty() {
            return None;
        }
        let bytes = rem.as_bytes();
        let mut end = rem.len();
        for (i, ch) in rem.char_indices() {
            if ch.is_whitespace()
                || (ch == '/' && bytes.get(i + 1) == Some(&b'*'))
                || (ch == '-' && bytes.get(i + 1) == Some(&b'-'))
            {
                end = i;
                break;
            }
        }
        let word = &rem[..end];
        rem = &rem[end..];
        Some(word)
    })
}

/// 判断一段 SQL 是否属于 PL/SQL 结构（其末尾分号不可剥除；零堆分配，跳过注释与 `<<label>>`）。
pub fn is_plsql_text(sql: &str) -> bool {
    let mut words = sql_words(sql);
    let Some(first) = words.next() else {
        return false;
    };

    if first.eq_ignore_ascii_case("DECLARE") || first.eq_ignore_ascii_case("BEGIN") {
        return true;
    }

    if first.eq_ignore_ascii_case("CREATE") {
        let Some(mut second) = words.next() else {
            return false;
        };
        let mut had_or_replace = false;
        if second.eq_ignore_ascii_case("OR") {
            if !words.next().is_some_and(|w| w.eq_ignore_ascii_case("REPLACE")) {
                return false;
            }
            let Some(next) = words.next() else {
                return false;
            };
            had_or_replace = true;
            second = next;
        }
        if second.eq_ignore_ascii_case("EDITIONABLE")
            || second.eq_ignore_ascii_case("NONEDITIONABLE")
        {
            let Some(next) = words.next() else {
                return false;
            };
            if !had_or_replace && next.eq_ignore_ascii_case("OR") {
                if !words.next().is_some_and(|w| w.eq_ignore_ascii_case("REPLACE")) {
                    return false;
                }
                let Some(after) = words.next() else {
                    return false;
                };
                second = after;
            } else {
                second = next;
            }
        }

        return second.eq_ignore_ascii_case("PROCEDURE")
            || second.eq_ignore_ascii_case("FUNCTION")
            || second.eq_ignore_ascii_case("PACKAGE")
            || second.eq_ignore_ascii_case("TRIGGER")
            || second.eq_ignore_ascii_case("TYPE");
    }

    false
}

/// 规范化发往服务端的 SQL 文本（零堆分配）：
/// 1. 若末尾带客户端特有的独立行 `/`（如存储过程结束符），剥除它（不会误删 `/* ... */`）
/// 2. 若是非 PL/SQL 语句且末尾带 `;`，剥除末尾分号（防止 ORA-00911 字符无效）
pub fn sanitize_sql_for_wire(sql: &str) -> &str {
    let mut s = sql.trim();
    if s == "/" {
        s = "";
    } else if let Some(idx) = s.rfind('\n')
        && s[idx + 1..].trim() == "/"
    {
        s = s[..idx].trim();
    }
    if !is_plsql_text(s) && s.ends_with(';') {
        s = s[..s.len() - 1].trim();
    }
    s
}

/// Msg 15：服务端 Warning（go-ora NewWarningObject）
pub async fn read_warning(conn: &mut Conn) -> Result<()> {
    let ret_code = conn.read_ci(2).await? as i32;
    let length = conn.read_ci(2).await? as usize;
    let _flag = conn.read_ci(2).await?;
    if ret_code != 0 && length > 0 {
        if let Some(msg) = conn.read_clr().await? {
            warn!(
                "Oracle warning ORA-{:05}: {}",
                ret_code,
                charset::decode(&msg, conn.server_charset as u32)
            );
        }
    }
    Ok(())
}

/// Msg 27：隐式结果集项（go-ora RefCursor.load 逐字段）——返回列集与
/// 服务端游标 ID（后续行数据经 [3,5,0] 续取）
pub async fn read_ref_cursor(conn: &mut Conn) -> Result<(Arc<Vec<ColumnMeta>>, u16)> {
    let _len = conn.get_byte().await?;
    let _max_row_size = conn.read_ci(4).await?;
    let col_count = conn.read_ci(4).await? as usize;
    let mut columns = Vec::with_capacity(col_count);
    if col_count > 0 {
        let _ = conn.get_byte().await?;
        let mut name_buf = Vec::new();
        for _ in 0..col_count {
            columns.push(read_column_meta_with_buf(conn, &mut name_buf).await?);
        }
    }
    conn.skip_dlc().await?;
    if conn.ttc_version >= 3 {
        let _ = conn.read_ci(4).await?;
        let _ = conn.read_ci(4).await?;
    }
    if conn.ttc_version >= 4 {
        let _ = conn.read_ci(4).await?;
        let _ = conn.read_ci(4).await?;
    }
    if conn.ttc_version >= 5 {
        conn.skip_dlc().await?;
    }
    let cursor_id = conn.read_ci(4).await? as u16;
    if cursor_id == 0 {
        return Err(Error::Protocol("implicit cursor id = 0".into()));
    }
    Ok((Arc::new(columns), cursor_id))
}

/// Msg 16：列描述（go-ora command.go case 16 + ParameterInfo.load 的
/// TTC v6 形态逐字段移植），含段尾 DLC/int 段。列名按服务器字符集解码
///（中文列名在 852=ZHS16GBK 库上是 GBK 字节）。
pub async fn read_describe(conn: &mut Conn) -> Result<Vec<ColumnMeta>> {
    conn.ensure_in_buffer(2).await?;
    let (_prefix_len, _max_row_size, col_count) = {
        let mut reader = TtcReader::new(&mut conn.in_buffer);
        let prefix_len = reader.get_byte()? as usize;
        if reader.remaining() < prefix_len {
            return Err(Error::Decode(format!(
                "unexpected EOF: need {prefix_len} bytes, have {}",
                reader.remaining()
            )));
        }
        reader.buf.advance(prefix_len);
        let max_row_size = reader.get_int(4, true, true)?;
        let col_count = reader.get_int(4, true, true)? as usize;
        if col_count > 0 {
            let _ = reader.get_byte()?;
        }
        (prefix_len, max_row_size, col_count)
    };

    let mut columns = Vec::with_capacity(col_count);
    let mut name_buf = Vec::new();
    for _ in 0..col_count {
        columns.push(read_column_meta_with_buf(conn, &mut name_buf).await?);
    }

    // 尾段：一个 DLC + TTC>=3 两个 int(4) + TTC>=4 两个 int(4) + TTC>=5 一个 DLC
    conn.skip_dlc().await?;
    if conn.ttc_version >= 3 {
        let _ = conn.read_ci(4).await?;
        let _ = conn.read_ci(4).await?;
    }
    if conn.ttc_version >= 4 {
        let _ = conn.read_ci(4).await?;
        let _ = conn.read_ci(4).await?;
    }
    if conn.ttc_version >= 5 {
        conn.skip_dlc().await?;
    }
    Ok(columns)
}

/// 单列元数据（go-ora ParameterInfo.load 的 TTC v6 形态逐字段）。
/// describe（Msg 16）与隐式游标（Msg 27）共用。
pub async fn read_column_meta(conn: &mut Conn) -> Result<ColumnMeta> {
    let mut name_buf = Vec::new();
    read_column_meta_with_buf(conn, &mut name_buf).await
}

async fn read_column_meta_with_buf(conn: &mut Conn, name_buf: &mut Vec<u8>) -> Result<ColumnMeta> {
    conn.ensure_in_buffer(3).await?;
    let (data_type_byte, tns, mut precision) = {
        let mut r = TtcReader::new(&mut conn.in_buffer);
        let data_type_byte = r.get_byte()?;
        let tns = TnsType::from(data_type_byte);
        let _flag = r.get_byte()?;
        let precision = r.get_byte()?;
        (data_type_byte, tns, precision)
    };
    // 时间/数值族的 scale 是压缩 BE int(2)，其余为裸字节
    let scale: u8 = match tns {
        TnsType::Number
        | TnsType::TimeStampDty
        | TnsType::TimeStampTzDty
        | TnsType::IntervalDsDty
        | TnsType::Timestamp
        | TnsType::TimestampTz
        | TnsType::IntervalDs => conn.read_ci(2).await? as u8,
        _ => conn.get_byte().await?,
    };
    let _max_len = conn.read_ci(4).await?;
    let _max_no_of_array = conn.read_ci(4).await?;
    let _cont_flag = conn.read_ci(4).await?; // TTC<10 压缩 int(4)
    conn.skip_dlc().await?;
    let _version = conn.read_ci(2).await?;
    let _charset_id = conn.read_ci(2).await?;
    let _charset_form = conn.get_byte().await?;
    let _max_char_len = conn.read_ci(4).await?;
    // TTC<8 无 oaccollid
    let _allow_null = conn.get_byte().await?;
    let _v7_name_len = conn.get_byte().await?; // v7 名称长度（弃）
    let col_name = if conn.read_dlc_into(name_buf).await? {
        charset::decode(name_buf, conn.server_charset as u32)
    } else {
        String::new()
    };
    conn.skip_dlc().await?;
    conn.skip_dlc().await?;
    // TTC>=3：一个压缩 int(2)；TTC>=6：uds_flags 压缩 int(4)
    if conn.ttc_version >= 3 {
        let _ = conn.read_ci(2).await?;
        if conn.ttc_version >= 6 {
            let _uds = conn.read_ci(4).await?;
        }
    }

    // NUMBER 无精度即 FLOAT（go-ora 口径：38 位、scale=0xFF）
    if tns == TnsType::Number && precision == 0 && (scale == 0 || scale == 0xFF) {
        precision = 38;
    }

    trace!(
        "describe col '{}' type={:?}({data_type_byte}) maxlen={_max_len} mcl={_max_char_len}",
        col_name,
        tns,
    );

    Ok(ColumnMeta {
        name: col_name,
        data_type: tns,
        max_len: _max_len as usize,
        precision,
        scale,
        allow_null: _allow_null > 0,
        charset_id: _charset_id as u32,
        charset_form: _charset_form,
    })
}

/// Msg 6：行块头（go-ora resultSet.load）
pub async fn read_row_header(conn: &mut Conn, column_count: usize) -> Result<Vec<bool>> {
    conn.ensure_in_buffer(2).await?;
    let bv = {
        let mut r = TtcReader::new(&mut conn.in_buffer);
        let _ = r.get_byte()?;
        let _col_count = r.get_int(2, true, true)?;
        let _ = r.get_int(4, true, true)?;
        let _ = r.get_int(4, true, true)?;
        let _ = r.get_int(2, true, true)?;
        r.get_dlc()?
    };
    conn.skip_dlc().await?;
    match bv {
        Some(bytes) if !bytes.is_empty() => {
            Ok((0..column_count)
                .map(|i| {
                    bytes
                        .get(i / 8)
                        .map(|byte| byte & (1 << (i % 8)) != 0)
                        .unwrap_or(false)
                })
                .collect())
        }
        // go-ora resultSet.setBitVector：当 bitVector 为空时，所有列必须从服务端读取 (getDataFromServer = true)
        _ => Ok(vec![true; column_count]),
    }
}

/// Msg 21：列存在位图（true = 本行该列有数据）
pub async fn read_bitvector(conn: &mut Conn, column_count: usize) -> Result<Vec<bool>> {
    use bytes::Buf as _;
    conn.ensure_in_buffer(2).await?;
    let mut reader = TtcReader::new(&mut conn.in_buffer);
    let _cols_sent = reader.get_int(2, true, true)?;
    let bv_len = column_count.div_ceil(8);
    if reader.remaining() < bv_len {
        return Err(Error::Decode(format!(
            "unexpected EOF: need {bv_len} bytes, have {}",
            reader.remaining()
        )));
    }
    let out = (0..column_count)
        .map(|i| reader.buf[i / 8] & (1 << (i % 8)) != 0)
        .collect();
    reader.buf.advance(bv_len);
    Ok(out)
}

/// 单元格 CLR 字节 → 强类型值（文本按列字符集解码：852=GBK 等）。
pub fn decode_cell(tns: &TnsType, b: &[u8], charset_id: u32) -> OracleValue {
    match tns {
        TnsType::Number => match decode_number_to_decimal(b) {
            Ok(dec) => OracleValue::Number(dec),
            Err(_) => OracleValue::Text(charset::decode(b, charset_id)),
        },
        TnsType::Varchar | TnsType::Char | TnsType::Long | TnsType::LongVarChar | TnsType::NChar => {
            OracleValue::Text(charset::decode(b, charset_id))
        }
        TnsType::Date => match decode_date(b) {
            Ok(d) => OracleValue::Date(d),
            Err(_) => OracleValue::Binary(b.to_vec()),
        },
        TnsType::Timestamp | TnsType::TimeStampDty => match decode_datetime(b) {
            Ok(dt) => OracleValue::Timestamp(dt),
            Err(_) => OracleValue::Binary(b.to_vec()),
        },
        TnsType::TimestampTz | TnsType::TimeStampTzDty => match decode_datetime_tz(b) {
            Ok(tz) => OracleValue::TimestampTz(tz),
            Err(_) => OracleValue::Binary(b.to_vec()),
        },
        TnsType::Raw | TnsType::LongRaw => OracleValue::Binary(b.to_vec()),
        // 扩展类型（proto/decode_ext 的 go-ora 逐字节复刻）
        TnsType::Boolean => match decode_ext::decode_boolean(b) {
            Some(v) => OracleValue::Boolean(v),
            None => OracleValue::Binary(b.to_vec()),
        },
        TnsType::IntervalYm | TnsType::IntervalYmDty => match decode_ext::decode_interval_ym(b) {
            Some(s) => OracleValue::Text(s),
            None => OracleValue::Binary(b.to_vec()),
        },
        TnsType::IntervalDs | TnsType::IntervalDsDty => match decode_ext::decode_interval_ds(b) {
            Some(s) => OracleValue::Text(s),
            None => OracleValue::Binary(b.to_vec()),
        },
        TnsType::BFloat | TnsType::IBFloat => match decode_ext::decode_binary_float(b) {
            Some(v) => OracleValue::Float(v as f64),
            None => OracleValue::Binary(b.to_vec()),
        },
        TnsType::BDouble | TnsType::IBDouble => match decode_ext::decode_binary_double(b) {
            Some(v) => OracleValue::Float(v),
            None => OracleValue::Binary(b.to_vec()),
        },
        TnsType::Vector => match decode_ext::decode_vector(b) {
            Some(s) => OracleValue::Text(s),
            None => OracleValue::Binary(b.to_vec()),
        },
        TnsType::URowid => OracleValue::Text(decode_ext::decode_urowid_hex(b)),
        TnsType::Json => OracleValue::Text(charset::decode(b, charset_id)),
        TnsType::XmlType | TnsType::OciXmlType => OracleValue::Text(charset::decode(b, charset_id)),
        _ => OracleValue::Text(charset::decode(b, charset_id)),
    }
}

/// LOB（CLOB/BLOB）内联单元格——go-ora decodeColumnValue 的 INLINE 分支：
/// maxSize(comp4) + size(comp8) + chunkSize(comp4) + [CLOB：flag 字节 + 可选
/// charsetId(comp2) + charsetForm 字节] + 内容 CLR + 定位符 CLR。
/// maxSize==0 即 NULL。DBMS_METADATA.GET_DDL 等 CLOB 结果全走此形态。
async fn read_lob_inline(
    conn: &mut Conn,
    clob: bool,
    cell_buf: &mut Vec<u8>,
) -> Result<OracleValue> {
    let max_size = conn.read_ci(4).await? as usize;
    if max_size == 0 {
        return Ok(OracleValue::Null);
    }
    let _size = conn.read_ci(8).await?;
    let _chunk_size = conn.read_ci(4).await?;
    let mut csid = 0u32;
    if clob {
        let flag = conn.get_byte().await?;
        if flag == 1 {
            csid = conn.read_ci(2).await? as u32;
        }
        let form = conn.get_byte().await?;
        // charsetId==0 时按 form 选服务器/国家字符集（go-ora 同式）
        if csid == 0 {
            csid = if form == 1 {
                conn.server_charset as u32
            } else {
                conn.server_ncharset as u32
            };
        }
    }
    let val = if clob {
        let has_content = conn.read_clr_into(cell_buf).await?;
        let v = if has_content {
            OracleValue::Text(charset::decode(cell_buf, csid))
        } else {
            OracleValue::Null
        };
        conn.skip_clr().await?; // 定位符（临时 LOB 由服务端回收）
        v
    } else {
        let content = conn.read_clr().await?;
        conn.skip_clr().await?; // 定位符（临时 LOB 由服务端回收）
        match content {
            Some(b) => OracleValue::Binary(b),
            None => OracleValue::Null,
        }
    };
    Ok(val)
}

/// 读一行（Msg 7 体）：按位图逐列分派（LOB 列走内联形态，其余 CLR）；
/// 位图为 false 的列复用 prev_row 中的历史值（Oracle 传输去重 RLE 压缩特性）。
/// 位图缺省视为全存在。调用方传入复用缓冲 `cell_buf` 避免逐行堆分配。
pub async fn read_row(
    conn: &mut Conn,
    columns: &Arc<Vec<ColumnMeta>>,
    bit_vector: &[bool],
    prev_row: Option<&[OracleValue]>,
    cell_buf: &mut Vec<u8>,
) -> Result<crate::queryable::Row> {
    let mut row_values = Vec::with_capacity(columns.len());
    for (i, col) in columns.iter().enumerate() {
        let present = bit_vector.get(i).copied().unwrap_or(true);
        if !present {
            // 列被服务端重复值去重（RLE 压缩）：仅在此分支克隆上一行对应列的值
            let val = prev_row
                .and_then(|prev| prev.get(i))
                .cloned()
                .unwrap_or(OracleValue::Null);
            row_values.push(val);
            continue;
        }
        let val = match col.data_type {
            TnsType::Clob => read_lob_inline(conn, true, cell_buf).await?,
            TnsType::Blob | TnsType::BFile => read_lob_inline(conn, false, cell_buf).await?,
            // Oracle 对 `SELECT NULL AS col FROM dual` 等无类型字面量列描述 max_len == 0，
            // 且 Msg 7 行流中不发送该列的 CLR 字节；若强行 read_clr 会吞掉后续 MsgCode 导致流错位
            TnsType::NChar | TnsType::Varchar | TnsType::Char | TnsType::NullStr
                if col.max_len == 0 =>
            {
                OracleValue::Null
            }
            _ => {
                if conn.read_clr_into(cell_buf).await? {
                    decode_cell(&col.data_type, cell_buf, col.charset_id)
                } else {
                    OracleValue::Null
                }
            }
        };
        // LONG 族（8/24/94）单元格后跟两个压缩 int4（go-ora case 7 尾段）
        if matches!(
            col.data_type,
            TnsType::Long | TnsType::LongRaw | TnsType::LongVarChar
        ) {
            let _ = conn.read_ci(4).await?;
            let _ = conn.read_ci(4).await?;
        }
        row_values.push(val);
    }
    trace!("row decoded: {} cell(s)", row_values.len());
    Ok(crate::queryable::Row::new(columns.clone(), row_values))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_refine_sql_text(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut in_single = false;
        let mut in_double = false;
        let mut block_comment = false;
        let mut line_comment = false;
        let mut i = 0;
        while i < bytes.len() {
            let ch = bytes[i];
            match ch {
                b'\\' => i += 1,
                b'/' if !in_double && !in_single && !line_comment => {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                        block_comment = true;
                        i += 1;
                    }
                }
                b'*' if !in_double && !in_single && !line_comment => {
                    if block_comment && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                        block_comment = false;
                        i += 1;
                    }
                }
                b'\'' if !block_comment && !line_comment && !in_double => in_single = !in_single,
                b'"' if !block_comment && !line_comment && !in_single => in_double = !in_double,
                b'-' if !block_comment
                    && i + 1 < bytes.len()
                    && bytes[i + 1] == b'-'
                    && !in_single
                    && !in_double =>
                {
                    line_comment = true;
                    i += 1;
                }
                b'\n' => {
                    line_comment = false;
                    out.push(ch);
                }
                _ => {
                    if !block_comment && !line_comment && !in_single && !in_double {
                        out.push(ch);
                    }
                }
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).trim().to_string()
    }

    fn legacy_detect_stmt_type(sql: &str) -> StmtType {
        let mut refined = legacy_refine_sql_text(sql);
        if refined.starts_with('(') {
            refined.remove(0);
        }
        let u = refined.to_uppercase();
        if u.starts_with("SELECT") || u.starts_with("WITH") {
            StmtType::Select
        } else if u.starts_with("INSERT")
            || u.starts_with("MERGE")
            || u.starts_with("UPDATE")
            || u.starts_with("DELETE")
        {
            StmtType::Dml
        } else if u.starts_with("DECLARE") || u.starts_with("BEGIN") {
            StmtType::PlSql
        } else {
            StmtType::Others
        }
    }

    #[test]
    fn detect_stmt_type_matches_legacy() {
        let big_insert = format!("INSERT INTO t VALUES ('{}')", "x".repeat(4096));
        let cases = [
            "",
            "   \t\n  ",
            "SELECT 1 FROM dual",
            "  (select * from emp)",
            "/* hint */ WITH cte AS (SELECT 1 FROM dual) SELECT * FROM cte",
            "-- line comment\n\n  -- second\nSeLeCt 1 FROM dual",
            "INSERT INTO t VALUES (1)",
            "update t set a = 1",
            "DELETE FROM t",
            "MERGE INTO t USING s ON (1=1) WHEN MATCHED THEN DELETE",
            "DECLARE x NUMBER; BEGIN NULL; END;",
            "  BEGIN NULL; END;",
            "CREATE TABLE t (id NUMBER)",
            "ALTER TABLE t ADD c NUMBER",
            "SELECT 'C:\\' FROM dual",
            "/* comment with SELECT */ UPDATE t SET x = 1",
            big_insert.as_str(),
        ];
        for sql in cases {
            assert_eq!(
                detect_stmt_type(sql),
                legacy_detect_stmt_type(sql),
                "mismatch for sql: {sql:?}"
            );
        }
    }

    #[test]
    fn is_plsql_text_and_sanitize_handle_comments_and_labels() {
        assert!(is_plsql_text("/* c */ BEGIN NULL; END;"));
        assert!(is_plsql_text("<<lbl>> BEGIN NULL; END;"));
        assert!(is_plsql_text("CREATE OR REPLACE EDITIONABLE PROCEDURE p IS BEGIN NULL; END;"));
        assert!(!is_plsql_text("CREATE OR REPLACE EDITIONABLE OR REPLACE PROCEDURE p IS"));
        assert!(!is_plsql_text("CREATE OR FOO PROCEDURE p IS BEGIN NULL; END;"));
        assert_eq!(
            sanitize_sql_for_wire("<<lbl>> BEGIN NULL; END;"),
            "<<lbl>> BEGIN NULL; END;"
        );
        assert_eq!(
            sanitize_sql_for_wire("/* c */ BEGIN NULL; END;"),
            "/* c */ BEGIN NULL; END;"
        );
        assert_eq!(
            sanitize_sql_for_wire("SELECT 1 FROM dual;"),
            "SELECT 1 FROM dual"
        );
        assert_eq!(
            sanitize_sql_for_wire("SELECT 1 FROM dual /* note */"),
            "SELECT 1 FROM dual /* note */"
        );
        assert_eq!(
            sanitize_sql_for_wire("BEGIN NULL; END;\n/"),
            "BEGIN NULL; END;"
        );
    }
}
