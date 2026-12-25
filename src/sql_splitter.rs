//! 专为 Oracle 脚本设计的 SQL 语句解析切分器。
//!
//! 支持真实世界中复杂的混合 Oracle SQL 脚本：
//! 1. 普通 DDL/DML 语句以分号 `;` 结尾
//! 2. PL/SQL 存储过程、函数、包、触发器、匿名块（`CREATE ... PROCEDURE` / `DECLARE` / `BEGIN` 等）
//!    以独立一行的 `/` 结尾，内部包含的业务分号不切断
//! 3. 严格跳过单引号字符串 `'...'`、双引号标识符 `"..."`、单行注释 `--` 和块注释 `/* ... */`
//! 4. 自动去除普通语句末尾的分号（避免 Oracle TTC 报 ORA-00911: 无效字符）

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptStatement {
    pub sql: String,
}

pub fn split_oracle_script(script: &str) -> Vec<ScriptStatement> {
    let mut stmts = Vec::new();
    let mut current = String::with_capacity(1024);

    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut in_block_comment = false;
    let mut in_line_comment = false;

    // 是否当前正在收集一个 PL/SQL 块（必须由独立行的 / 结束）
    let mut collecting_plsql = false;
    // 是否已确定当前语句不是 PL/SQL（避免对长语句每字符 O(L^2) 重扫缓冲）
    let mut non_plsql_decided = false;

    for line in script.lines() {
        let trimmed_line = line.trim();

        // 当在非引号、非块注释状态下，如果遇到了独立行的 /
        if !in_single_quote && !in_double_quote && !in_block_comment && trimmed_line == "/" {
            let stmt = current.trim();
            if !stmt.is_empty() {
                stmts.push(ScriptStatement {
                    sql: stmt.to_string(),
                });
                current.clear();
            }
            collecting_plsql = false;
            non_plsql_decided = false;
            continue;
        }

        // 所有分隔符（; / ' " - *）均为 ASCII 字节 (< 0x80)，按字节扫描可避免逐行 Vec<char> 分配
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0;
        let mut span_start = 0;

        let flush_span = |cur: &mut String, start: usize, end: usize| {
            if end > start {
                cur.push_str(&line[start..end]);
            }
        };

        while i < len {
            let b = bytes[i];
            let next = bytes.get(i + 1).copied();

            if in_line_comment {
                i += 1;
                span_start = i;
                continue;
            }

            if in_block_comment {
                if b == b'*' && next == Some(b'/') {
                    in_block_comment = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }

            if in_single_quote {
                if b == b'\'' {
                    if next == Some(b'\'') {
                        i += 2;
                        continue;
                    } else {
                        in_single_quote = false;
                    }
                }
                i += 1;
                continue;
            }

            if in_double_quote {
                if b == b'"' {
                    in_double_quote = false;
                }
                i += 1;
                continue;
            }

            // 检查进入注释或引号
            if b == b'-' && next == Some(b'-') {
                flush_span(&mut current, span_start, i);
                in_line_comment = true;
                i += 2;
                span_start = i;
                continue;
            }
            if b == b'/' && next == Some(b'*') {
                in_block_comment = true;
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single_quote = true;
                i += 1;
                continue;
            }
            if b == b'"' {
                in_double_quote = true;
                i += 1;
                continue;
            }

            // 遇到分号
            if b == b';' {
                flush_span(&mut current, span_start, i);
                // 仅在必要时判定一次是否为 PL/SQL 前缀
                if !collecting_plsql && !non_plsql_decided {
                    if is_plsql_prefix(&current) {
                        collecting_plsql = true;
                    } else if has_decided_non_plsql(&current) {
                        non_plsql_decided = true;
                    }
                }
                if collecting_plsql {
                    // PL/SQL 块内部的分号不切断
                    current.push(';');
                } else {
                    // 普通 SQL 分隔符
                    let stmt = current.trim();
                    if !stmt.is_empty() {
                        stmts.push(ScriptStatement {
                            sql: clean_sql_stmt(stmt),
                        });
                        current.clear();
                    }
                    non_plsql_decided = false;
                }
                i += 1;
                span_start = i;
                continue;
            }

            i += 1;
        }

        flush_span(&mut current, span_start, len);
        // 行结束，单行注释重置
        in_line_comment = false;
        current.push('\n');

        // 行尾检查一次是否触发 PL/SQL 或已确定为普通 SQL
        if !collecting_plsql && !non_plsql_decided {
            if is_plsql_prefix(&current) {
                collecting_plsql = true;
            } else if has_decided_non_plsql(&current) {
                non_plsql_decided = true;
            }
        }
    }

    // 处理文件末尾残留语句
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        if collecting_plsql {
            stmts.push(ScriptStatement {
                sql: trimmed.to_string(),
            });
        } else {
            let s = clean_sql_stmt(trimmed);
            if !s.is_empty() {
                stmts.push(ScriptStatement { sql: s });
            }
        }
    }

    stmts
}

/// 剥掉末尾的分号（Oracle 执行普通 SQL / DDL 时末尾带分号会报 ORA-00911）
fn clean_sql_stmt(sql: &str) -> String {
    let mut s = sql.trim();
    if s.ends_with(';') {
        s = s[..s.len() - 1].trim();
    }
    s.to_string()
}

/// 检查缓冲区里的 SQL 前缀是否是 PL/SQL 声明（零堆分配）
fn is_plsql_prefix(sql: &str) -> bool {
    let mut words = sql_prefix_words(sql);
    let Some(first) = words.next() else {
        return false;
    };

    if first.eq_ignore_ascii_case("DECLARE") || first.eq_ignore_ascii_case("BEGIN") {
        return true;
    }

    if first.eq_ignore_ascii_case("CREATE") {
        let mut second = words.next();
        if second.is_some_and(|w| w.eq_ignore_ascii_case("OR")) {
            let _ = words.next(); // "REPLACE"
            second = words.next();
        } else if second.is_some_and(|w| {
            w.eq_ignore_ascii_case("EDITIONABLE") || w.eq_ignore_ascii_case("NONEDITIONABLE")
        }) {
            let next_word = words.next();
            if next_word.is_some_and(|w| w.eq_ignore_ascii_case("OR")) {
                let _ = words.next(); // "REPLACE"
                second = words.next();
            } else {
                second = next_word;
            }
        }

        if let Some(sec) = second {
            return sec.eq_ignore_ascii_case("PROCEDURE")
                || sec.eq_ignore_ascii_case("FUNCTION")
                || sec.eq_ignore_ascii_case("PACKAGE")
                || sec.eq_ignore_ascii_case("TRIGGER")
                || sec.eq_ignore_ascii_case("TYPE");
        }
    }

    false
}

/// 当缓冲区前缀已经足够判定**不可能**是 PL/SQL 块时返回 true，
/// 之后无需再为当前语句重复扫描前缀。
fn has_decided_non_plsql(sql: &str) -> bool {
    let mut words = sql_prefix_words(sql);
    let Some(first) = words.next() else {
        return false;
    };
    if first.eq_ignore_ascii_case("DECLARE") || first.eq_ignore_ascii_case("BEGIN") {
        return false;
    }
    if !first.eq_ignore_ascii_case("CREATE") {
        return true;
    }
    let Some(second) = words.next() else {
        return false;
    };
    if second.eq_ignore_ascii_case("OR") {
        let Some(_replace) = words.next() else {
            return false;
        };
        words.next().is_some()
    } else if second.eq_ignore_ascii_case("EDITIONABLE")
        || second.eq_ignore_ascii_case("NONEDITIONABLE")
    {
        let Some(next_word) = words.next() else {
            return false;
        };
        if next_word.eq_ignore_ascii_case("OR") {
            let Some(_replace) = words.next() else {
                return false;
            };
            words.next().is_some()
        } else {
            true
        }
    } else {
        true
    }
}

#[inline]
fn sql_prefix_words(sql: &str) -> impl Iterator<Item = &str> {
    sql.lines()
        .map(|l| {
            let line = l.trim();
            if let Some(idx) = line.find("--") {
                &line[..idx]
            } else {
                line
            }
        })
        .flat_map(|l| l.split_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mixed_script_splitting() {
        let script = r#"
            -- 创建表
            CREATE TABLE demo_tab (
                id NUMBER,
                name VARCHAR2(100)
            );

            INSERT INTO demo_tab VALUES (1, 'Hello; World');
            INSERT INTO demo_tab VALUES (2, 'Foo /* bar */ baz');

            -- 创建存储过程
            CREATE OR REPLACE PROCEDURE my_proc IS
            BEGIN
                NULL;
            END;
            /

            -- 匿名块
            BEGIN
                UPDATE demo_tab SET name = 'Updated' WHERE id = 1;
            END;
            /

            SELECT * FROM demo_tab;
        "#;

        let stmts = split_oracle_script(script);
        assert_eq!(stmts.len(), 6);

        assert!(stmts[0].sql.starts_with("CREATE TABLE demo_tab"));
        assert!(!stmts[0].sql.ends_with(';'));

        assert!(stmts[1].sql.contains("'Hello; World'"));
        assert!(!stmts[1].sql.ends_with(';'));

        assert!(stmts[2].sql.contains("'Foo /* bar */ baz'"));
        assert!(!stmts[2].sql.ends_with(';'));

        // 存储过程保留完整体与内部的分号
        assert!(stmts[3].sql.starts_with("CREATE OR REPLACE PROCEDURE my_proc"));
        assert!(stmts[3].sql.ends_with("END;"));

        // 匿名块
        assert!(stmts[4].sql.starts_with("BEGIN"));
        assert!(stmts[4].sql.ends_with("END;"));

        // 最后的 select
        assert!(stmts[5].sql.starts_with("SELECT * FROM demo_tab"));
        assert!(!stmts[5].sql.ends_with(';'));
    }
}
