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
                // 单遍三态判定是否为 PL/SQL 前缀
                if !collecting_plsql && !non_plsql_decided {
                    match classify_plsql_prefix(&current) {
                        PrefixKind::PlSql => collecting_plsql = true,
                        PrefixKind::NonPlSql => non_plsql_decided = true,
                        PrefixKind::Undecided => {}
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

        // 行尾单遍判定是否触发 PL/SQL 或已确定为普通 SQL
        if !collecting_plsql && !non_plsql_decided {
            match classify_plsql_prefix(&current) {
                PrefixKind::PlSql => collecting_plsql = true,
                PrefixKind::NonPlSql => non_plsql_decided = true,
                PrefixKind::Undecided => {}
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixKind {
    PlSql,
    NonPlSql,
    Undecided,
}

/// 单遍三态判定 SQL 缓冲区前缀是否为 PL/SQL 声明（零堆分配，跳过 `--` 与 `/* ... */` 注释）。
fn classify_plsql_prefix(sql: &str) -> PrefixKind {
    let mut words = sql_prefix_words(sql);
    let Some(first) = words.next() else {
        return PrefixKind::Undecided;
    };

    if first.eq_ignore_ascii_case("DECLARE") || first.eq_ignore_ascii_case("BEGIN") {
        return PrefixKind::PlSql;
    }
    if !first.eq_ignore_ascii_case("CREATE") {
        return PrefixKind::NonPlSql;
    }

    let Some(mut obj_kw) = words.next() else {
        return PrefixKind::Undecided;
    };
    let mut had_or_replace = false;
    if obj_kw.eq_ignore_ascii_case("OR") {
        let Some(_replace) = words.next() else {
            return PrefixKind::Undecided;
        };
        let Some(next) = words.next() else {
            return PrefixKind::Undecided;
        };
        had_or_replace = true;
        obj_kw = next;
    }
    if obj_kw.eq_ignore_ascii_case("EDITIONABLE")
        || obj_kw.eq_ignore_ascii_case("NONEDITIONABLE")
    {
        let Some(next) = words.next() else {
            return PrefixKind::Undecided;
        };
        if !had_or_replace && next.eq_ignore_ascii_case("OR") {
            let Some(_replace) = words.next() else {
                return PrefixKind::Undecided;
            };
            let Some(after) = words.next() else {
                return PrefixKind::Undecided;
            };
            obj_kw = after;
        } else {
            obj_kw = next;
        }
    }

    if obj_kw.eq_ignore_ascii_case("PROCEDURE")
        || obj_kw.eq_ignore_ascii_case("FUNCTION")
        || obj_kw.eq_ignore_ascii_case("PACKAGE")
        || obj_kw.eq_ignore_ascii_case("TRIGGER")
        || obj_kw.eq_ignore_ascii_case("TYPE")
    {
        PrefixKind::PlSql
    } else {
        PrefixKind::NonPlSql
    }
}

/// 迭代 SQL 前缀词（零堆分配，跳过空白、`--` 行注释与 `/* ... */` 块注释）。
fn sql_prefix_words(sql: &str) -> impl Iterator<Item = &str> {
    let mut rem = sql;
    std::iter::from_fn(move || {
        loop {
            rem = rem.trim_start();
            if let Some(rest) = rem.strip_prefix("--") {
                rem = rest.split_once('\n').map(|(_, tail)| tail).unwrap_or("");
            } else if let Some(rest) = rem.strip_prefix("/*") {
                rem = rest.split_once("*/").map(|(_, tail)| tail).unwrap_or("");
            } else {
                break;
            }
        }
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

    #[test]
    fn test_classify_plsql_prefix_and_block_comments() {
        assert_eq!(classify_plsql_prefix("  "), PrefixKind::Undecided);
        assert_eq!(classify_plsql_prefix("CREATE"), PrefixKind::Undecided);
        assert_eq!(classify_plsql_prefix("CREATE OR REPLACE"), PrefixKind::Undecided);
        assert_eq!(classify_plsql_prefix("DECLARE x NUMBER;"), PrefixKind::PlSql);
        assert_eq!(classify_plsql_prefix("BEGIN NULL; END;"), PrefixKind::PlSql);
        assert_eq!(
            classify_plsql_prefix("/* header */ CREATE OR REPLACE PROCEDURE p IS"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("CREATE EDITIONABLE OR REPLACE FUNCTION f RETURN NUMBER"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("CREATE NONEDITIONABLE PACKAGE pkg IS"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("CREATE TABLE t (id NUMBER)"),
            PrefixKind::NonPlSql
        );
        assert_eq!(classify_plsql_prefix("SELECT 1 FROM dual"), PrefixKind::NonPlSql);
        assert_eq!(
            classify_plsql_prefix("CREATE/*c*/PROCEDURE p IS BEGIN NULL; END;"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("CREATE OR REPLACE/*c*/PROCEDURE p IS BEGIN NULL; END;"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("BEGIN--c\nNULL; END;"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("DECLARE/*c*/\nx NUMBER; BEGIN NULL; END;"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("CREATE\u{00A0}PROCEDURE p IS BEGIN NULL; END;"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("CREATE\u{3000}OR\u{3000}REPLACE\u{3000}FUNCTION f RETURN NUMBER"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("CREATE OR REPLACE EDITIONABLE PROCEDURE p IS BEGIN NULL; END;"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("CREATE OR REPLACE NONEDITIONABLE PACKAGE pkg IS END;"),
            PrefixKind::PlSql
        );
        assert_eq!(
            classify_plsql_prefix("CREATE OR REPLACE EDITIONABLE OR REPLACE PROCEDURE p IS"),
            PrefixKind::NonPlSql
        );
    }
}
