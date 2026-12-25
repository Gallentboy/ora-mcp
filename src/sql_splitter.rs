//! 专为 Oracle 脚本设计的 SQL 语句解析切分器。
//!
//! 采用「Oracle 词法扫描器（Lexer） + 栈式块结构状态机（Stack State Machine）」：
//! 1. 普通 DDL/DML 语句以分号 `;` 结尾，并自动剥除末尾分号（避免 Oracle TTC 报 ORA-00911）
//! 2. PL/SQL 匿名块（`DECLARE` / `BEGIN`，含前导 `/* ... */` 注释与 `<<label>>` 标签、嵌套子块、
//!    `DECLARE` 区内嵌套 `PROCEDURE`/`FUNCTION`、`EXCEPTION` 段）支持按结构自动闭合，也支持独立行 `/`
//! 3. PL/SQL 命名单元（`CREATE [OR REPLACE] [EDITIONABLE|NONEDITIONABLE] PROCEDURE/FUNCTION/PACKAGE [BODY]/TRIGGER/TYPE [BODY]`）
//!    支持独立行 `/` 结束，也支持无 `/` 时按 `END [name];` 自动闭合
//! 4. Oracle 12c+ `WITH FUNCTION ... SELECT ...;` 内联 PL/SQL 查询不误切
//! 5. 严格跳过 `'...'`（含 `''`）、`q'...'` / `Q'...'`（含 `nq'...'`）自定义定界符字符串、
//!    `"..."` 双引号标识符、`--` 单行注释和 `/* ... */` 块注释
//! 6. 忽略成员访问（`rec.end`）与绑定变量（`:end`）后的伪关键字

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptStatement {
    pub sql: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Word,
    QuotedIdent,
    StringLit,
    LineComment,
    BlockComment,
    SlashLine,
    LabelOpen,  // <<
    LabelClose, // >>
    Semicolon,  // ;
    Dot,        // .
    Colon,      // :
    LParen,     // (
    RParen,     // )
    Other,
}

#[derive(Debug, Clone, Copy)]
struct Token {
    kind: TokenKind,
    start: usize,
    end: usize,
}

impl Token {
    #[inline]
    fn is_trivia(self) -> bool {
        matches!(
            self.kind,
            TokenKind::LineComment | TokenKind::BlockComment
        )
    }

    #[inline]
    fn text(self, src: &str) -> &str {
        &src[self.start..self.end]
    }
}

/// 将 Oracle SQL/PLSQL 脚本文本切分为词法 Token 序列（保留精确字节偏移）。
fn tokenize(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::with_capacity(len / 8 + 16);
    let mut i = 0;
    let mut at_line_start = true;

    while i < len {
        let b = bytes[i];

        // 换行重置行首标记
        if b == b'\n' {
            i += 1;
            at_line_start = true;
            continue;
        }
        if b == b'\r' || b == b' ' || b == b'\t' {
            i += 1;
            continue;
        }

        // 独立行 `/`：行首（前面只有水平空白）出现 `/` 且该行后续只有水平空白
        if at_line_start && b == b'/' && !(i + 1 < len && bytes[i + 1] == b'*') {
            let mut j = i + 1;
            while j < len && matches!(bytes[j], b' ' | b'\t' | b'\r') {
                j += 1;
            }
            if j == len || bytes[j] == b'\n' {
                tokens.push(Token {
                    kind: TokenKind::SlashLine,
                    start: i,
                    end: i + 1,
                });
                i = j;
                at_line_start = false;
                continue;
            }
        }

        // SQL*Plus 行级注释/提示指令：`REM` / `REMARK` / `PROMPT`（整行吞掉，避免其中的英文撇号如 Don't 破坏引号状态）
        if at_line_start && is_line_directive_prefix(bytes, i) {
            let start = i;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::LineComment,
                start,
                end: i,
            });
            at_line_start = false;
            continue;
        }

        at_line_start = false;

        // 单行注释 `-- ...`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::LineComment,
                start,
                end: i,
            });
            continue;
        }

        // 块注释 `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = if i + 1 < len { i + 2 } else { len };
            tokens.push(Token {
                kind: TokenKind::BlockComment,
                start,
                end: i,
            });
            continue;
        }

        // Oracle q-quote: q'...' / Q'...' / nq'...' / NQ'...'
        if let Some(q_quote_start) = match_q_quote_prefix(bytes, i) {
            let start = i;
            i = scan_q_quote(src, q_quote_start);
            tokens.push(Token {
                kind: TokenKind::StringLit,
                start,
                end: i,
            });
            continue;
        }

        // National string literal: n'...' / N'...'
        if (b == b'n' || b == b'N') && i + 1 < len && bytes[i + 1] == b'\'' {
            let start = i;
            i = scan_single_quote(bytes, i + 1);
            tokens.push(Token {
                kind: TokenKind::StringLit,
                start,
                end: i,
            });
            continue;
        }

        // 标准单引号字符串 `'...'`
        if b == b'\'' {
            let start = i;
            i = scan_single_quote(bytes, i);
            tokens.push(Token {
                kind: TokenKind::StringLit,
                start,
                end: i,
            });
            continue;
        }

        // 双引号标识符 `"..."`
        if b == b'"' {
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::QuotedIdent,
                start,
                end: i,
            });
            continue;
        }

        // 标签界定符 `<<` / `>>`
        if b == b'<' && i + 1 < len && bytes[i + 1] == b'<' {
            tokens.push(Token {
                kind: TokenKind::LabelOpen,
                start: i,
                end: i + 2,
            });
            i += 2;
            continue;
        }
        if b == b'>' && i + 1 < len && bytes[i + 1] == b'>' {
            tokens.push(Token {
                kind: TokenKind::LabelClose,
                start: i,
                end: i + 2,
            });
            i += 2;
            continue;
        }

        // 单字符标点
        let single_kind = match b {
            b';' => Some(TokenKind::Semicolon),
            b'.' => Some(TokenKind::Dot),
            b':' => Some(TokenKind::Colon),
            b'(' => Some(TokenKind::LParen),
            b')' => Some(TokenKind::RParen),
            _ => None,
        };
        if let Some(kind) = single_kind {
            tokens.push(Token {
                kind,
                start: i,
                end: i + 1,
            });
            i += 1;
            continue;
        }

        // 标识符 / 关键字（支持 ASCII 与 UTF-8 字母开头，后续可含数字/_/$ /#）
        if let Some(ch) = src[i..].chars().next() {
            if is_word_start(ch) {
                let start = i;
                i += ch.len_utf8();
                while i < len {
                    if let Some(next_ch) = src[i..].chars().next() {
                        if is_word_continue(next_ch) {
                            i += next_ch.len_utf8();
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                tokens.push(Token {
                    kind: TokenKind::Word,
                    start,
                    end: i,
                });
                continue;
            }
            // 其他字符（数字、运算符等）
            tokens.push(Token {
                kind: TokenKind::Other,
                start: i,
                end: i + ch.len_utf8(),
            });
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    tokens
}

#[inline]
fn is_word_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}

#[inline]
fn is_word_continue(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$' || c == '#'
}

/// 行首是否为 SQL*Plus 行级注释/提示指令（`REM` / `REMARK` / `PROMPT`）
fn is_line_directive_prefix(bytes: &[u8], i: usize) -> bool {
    for kw in [b"REMARK".as_slice(), b"PROMPT".as_slice(), b"REM".as_slice()] {
        let end = i + kw.len();
        if end <= bytes.len()
            && bytes[i..end].eq_ignore_ascii_case(kw)
            && (end == bytes.len() || matches!(bytes[end], b' ' | b'\t' | b'\r' | b'\n'))
        {
            return true;
        }
    }
    false
}

/// 判断是否为 `q'` / `Q'` / `nq'` / `NQ'` 前缀，若是则返回开引号 `'` 的字节偏移。
fn match_q_quote_prefix(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    if i + 2 < len && (bytes[i] == b'q' || bytes[i] == b'Q') && bytes[i + 1] == b'\'' {
        return Some(i + 1);
    }
    if i + 3 < len
        && (bytes[i] == b'n' || bytes[i] == b'N')
        && (bytes[i + 1] == b'q' || bytes[i + 1] == b'Q')
        && bytes[i + 2] == b'\''
    {
        return Some(i + 2);
    }
    None
}

/// 扫描 `q'<delim>...<close_delim>'`，`quote_idx` 为开引号 `'` 的位置。
fn scan_q_quote(src: &str, quote_idx: usize) -> usize {
    let after_quote = quote_idx + 1;
    let Some(open_delim) = src[after_quote..].chars().next() else {
        return src.len();
    };
    let close_delim = match open_delim {
        '[' => ']',
        '{' => '}',
        '(' => ')',
        '<' => '>',
        other => other,
    };

    let mut idx = after_quote + open_delim.len_utf8();
    while idx < src.len() {
        let Some(ch) = src[idx..].chars().next() else {
            break;
        };
        let next_idx = idx + ch.len_utf8();
        if ch == close_delim && src.as_bytes().get(next_idx) == Some(&b'\'') {
            return next_idx + 1;
        }
        idx = next_idx;
    }
    src.len()
}

/// 扫描 `'...'`（支持 `''` 转义），`quote_idx` 为开引号 `'` 的位置。
fn scan_single_quote(bytes: &[u8], quote_idx: usize) -> usize {
    let len = bytes.len();
    let mut i = quote_idx + 1;
    while i < len {
        if bytes[i] == b'\'' {
            if i + 1 < len && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            return i + 1;
        }
        i += 1;
    }
    len
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatementMode {
    PlainSql,
    Plsql,
    WithClause,
    WithPlsql,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockFrame {
    /// `DECLARE` 段，等待对应的 `BEGIN`（内部可有变量声明及嵌套 `PROCEDURE`/`FUNCTION`）
    DeclareHeader,
    /// `PROCEDURE` / `FUNCTION` 头（在 `DECLARE`、`CREATE PACKAGE` 或 `WITH` 内）
    SubprogramHeader { seen_is_as: bool, paren_depth: i32 },
    /// `CREATE [OR REPLACE] PROCEDURE/FUNCTION/PACKAGE/TRIGGER/TYPE`
    CreateUnit { is_compound_trigger: bool, paren_depth: i32 },
    /// `BEGIN ... END`
    BeginBlock,
    /// `IF ... END IF`
    If,
    /// `LOOP ... END LOOP`
    Loop,
    /// `CASE ... END [CASE]`
    Case,
}

pub fn split_oracle_script(script: &str) -> Vec<ScriptStatement> {
    let tokens = tokenize(script);
    let mut stmts = Vec::new();

    let mut idx = 0;
    let n = tokens.len();

    while idx < n {
        // 跳过语句间前导空白/注释/空分号/空斜杠
        while idx < n
            && (tokens[idx].is_trivia()
                || matches!(tokens[idx].kind, TokenKind::Semicolon | TokenKind::SlashLine))
        {
            idx += 1;
        }
        if idx >= n {
            break;
        }

        if let Some(next_idx) = try_handle_sqlplus_directive(&tokens, idx, script, &mut stmts) {
            idx = next_idx;
            continue;
        }

        let stmt_start = tokens[idx].start;
        let (mode, mut stack) = classify_statement(&tokens, idx, script);

        // 对非 PlainSql 语句推进状态机，直到语句结束
        let mut paren_depth = 0i32;
        let mut prev_sig: Option<TokenKind> = None;
        let mut stmt_end_without_slash: Option<usize> = None;
        let mut cur_mode = mode;

        // 跳过前置 `<<label>>`，避免重复触发；对于已由 classify_statement 压栈的首关键字，
        // 让主循环从首关键字之后或当前位置按状态机统一推进会更清晰。
        // 这里我们采用“首部只做分类，循环从首关键字之后推进”的策略：
        let mut cursor = advance_past_header_for_initial_push(&tokens, idx, script, cur_mode, &stack);
        if cursor > idx {
            prev_sig = Some(tokens[cursor - 1].kind);
            stmt_end_without_slash = Some(tokens[cursor - 1].end);
        }

        let mut finished = false;
        while cursor < n {
            let tok = tokens[cursor];

            if tok.is_trivia() {
                cursor += 1;
                continue;
            }

            // 独立行 `/`：立即结束当前语句（不含 `/` 本身）
            if tok.kind == TokenKind::SlashLine {
                let end = stmt_end_without_slash.unwrap_or(tok.start);
                let slice = script[stmt_start..end].trim();
                if !slice.is_empty() {
                    stmts.push(ScriptStatement {
                        sql: if cur_mode == StatementMode::Plsql {
                            slice.to_string()
                        } else {
                            clean_sql_stmt(slice)
                        },
                    });
                }
                idx = cursor + 1;
                finished = true;
                break;
            }

            // 更新括号深度（供 SubprogramHeader / CreateUnit / WithClause 判断）
            match tok.kind {
                TokenKind::LParen => {
                    paren_depth += 1;
                    if let Some(
                        BlockFrame::SubprogramHeader { paren_depth: pd, .. }
                        | BlockFrame::CreateUnit { paren_depth: pd, .. },
                    ) = stack.last_mut()
                    {
                        *pd += 1;
                    }
                }
                TokenKind::RParen => {
                    if paren_depth > 0 {
                        paren_depth -= 1;
                    }
                    if let Some(
                        BlockFrame::SubprogramHeader { paren_depth: pd, .. }
                        | BlockFrame::CreateUnit { paren_depth: pd, .. },
                    ) = stack.last_mut()
                        && *pd > 0
                    {
                        *pd -= 1;
                    }
                }
                _ => {}
            }

            // 遇到分号
            if tok.kind == TokenKind::Semicolon {
                // 前向声明 `PROCEDURE p;` / `FUNCTION f RETURN T;`（无 IS/AS）遇到 `;` 时弹栈
                if let Some(BlockFrame::SubprogramHeader {
                    seen_is_as: false,
                    paren_depth: 0,
                }) = stack.last()
                {
                    stack.pop();
                }

                let should_split = match cur_mode {
                    StatementMode::PlainSql => true,
                    StatementMode::Plsql => stack.is_empty(),
                    StatementMode::WithClause => true,
                    StatementMode::WithPlsql => false,
                };

                if should_split {
                    let raw = script[stmt_start..tok.end].trim();
                    if !raw.is_empty() {
                        let sql = if cur_mode == StatementMode::Plsql {
                            raw.to_string()
                        } else {
                            clean_sql_stmt(raw)
                        };
                        if !sql.is_empty() {
                            stmts.push(ScriptStatement { sql });
                        }
                    }
                    idx = cursor + 1;
                    finished = true;
                    break;
                }

                stmt_end_without_slash = Some(tok.end);
                prev_sig = Some(tok.kind);
                cursor += 1;
                continue;
            }

            // 仅在 PL/SQL 或 WITH 子句模式下跟踪关键字
            if tok.kind == TokenKind::Word
                && !matches!(prev_sig, Some(TokenKind::Dot | TokenKind::Colon))
            {
                let word = tok.text(script);

                if cur_mode == StatementMode::WithClause && paren_depth == 0 {
                    if word.eq_ignore_ascii_case("FUNCTION")
                        || word.eq_ignore_ascii_case("PROCEDURE")
                    {
                        cur_mode = StatementMode::WithPlsql;
                        stack.push(BlockFrame::SubprogramHeader {
                            seen_is_as: false,
                            paren_depth: 0,
                        });
                    } else if word.eq_ignore_ascii_case("SELECT")
                        || word.eq_ignore_ascii_case("INSERT")
                        || word.eq_ignore_ascii_case("UPDATE")
                        || word.eq_ignore_ascii_case("DELETE")
                        || word.eq_ignore_ascii_case("MERGE")
                    {
                        cur_mode = StatementMode::PlainSql;
                    }
                } else if matches!(cur_mode, StatementMode::Plsql | StatementMode::WithPlsql) {
                    if cur_mode == StatementMode::WithPlsql
                        && stack.is_empty()
                        && paren_depth == 0
                        && (word.eq_ignore_ascii_case("SELECT")
                            || word.eq_ignore_ascii_case("INSERT")
                            || word.eq_ignore_ascii_case("UPDATE")
                            || word.eq_ignore_ascii_case("DELETE")
                            || word.eq_ignore_ascii_case("MERGE"))
                    {
                        cur_mode = StatementMode::PlainSql;
                    } else if word.eq_ignore_ascii_case("DECLARE") {
                        // 在 BeginBlock 内遇到 DECLARE 是嵌套匿名块；
                        // 在 CreateUnit（如 Trigger）内遇到 DECLARE 不额外压栈，共享后续 BEGIN
                        if !matches!(stack.last(), Some(BlockFrame::CreateUnit { .. })) {
                            stack.push(BlockFrame::DeclareHeader);
                        }
                    } else if word.eq_ignore_ascii_case("BEGIN") {
                        match stack.last() {
                            Some(BlockFrame::DeclareHeader)
                            | Some(BlockFrame::SubprogramHeader { .. }) => {
                                stack.pop();
                                stack.push(BlockFrame::BeginBlock);
                            }
                            Some(BlockFrame::CreateUnit {
                                is_compound_trigger: true,
                                ..
                            }) => {
                                stack.push(BlockFrame::BeginBlock);
                            }
                            Some(BlockFrame::CreateUnit {
                                is_compound_trigger: false,
                                ..
                            }) => {
                                stack.pop();
                                stack.push(BlockFrame::BeginBlock);
                            }
                            _ => {
                                stack.push(BlockFrame::BeginBlock);
                            }
                        }
                    } else if word.eq_ignore_ascii_case("PROCEDURE")
                        || word.eq_ignore_ascii_case("FUNCTION")
                    {
                        if matches!(
                            stack.last(),
                            Some(
                                BlockFrame::DeclareHeader
                                    | BlockFrame::SubprogramHeader { .. }
                                    | BlockFrame::CreateUnit { .. }
                            )
                        ) || (cur_mode == StatementMode::WithPlsql && stack.is_empty())
                        {
                            stack.push(BlockFrame::SubprogramHeader {
                                seen_is_as: false,
                                paren_depth: 0,
                            });
                        }
                    } else if word.eq_ignore_ascii_case("IS") || word.eq_ignore_ascii_case("AS") {
                        if let Some(BlockFrame::SubprogramHeader {
                            seen_is_as,
                            paren_depth: 0,
                        }) = stack.last_mut()
                        {
                            *seen_is_as = true;
                        }
                    } else if word.eq_ignore_ascii_case("COMPOUND") {
                        if let Some(BlockFrame::CreateUnit {
                            is_compound_trigger,
                            ..
                        }) = stack.last_mut()
                        {
                            *is_compound_trigger = true;
                        }
                    } else if word.eq_ignore_ascii_case("LANGUAGE")
                        || word.eq_ignore_ascii_case("EXTERNAL")
                        || word.eq_ignore_ascii_case("CALL")
                    {
                        // 外部语言过程（AS LANGUAGE JAVA / EXTERNAL）或单行 CALL 触发器没有 BEGIN...END
                        if matches!(
                            stack.last(),
                            Some(BlockFrame::CreateUnit { paren_depth: 0, .. })
                        ) {
                            stack.pop();
                        }
                    } else if word.eq_ignore_ascii_case("IF") {
                        stack.push(BlockFrame::If);
                    } else if word.eq_ignore_ascii_case("LOOP") {
                        stack.push(BlockFrame::Loop);
                    } else if word.eq_ignore_ascii_case("CASE") {
                        stack.push(BlockFrame::Case);
                    } else if word.eq_ignore_ascii_case("END") {
                        let next_sig = next_significant_token(&tokens, cursor + 1);
                        let next_word = next_sig
                            .filter(|t| t.kind == TokenKind::Word)
                            .map(|t| t.text(script));

                        if next_word.is_some_and(|w| w.eq_ignore_ascii_case("IF")) {
                            if let Some(pos) = stack.iter().rposition(|f| *f == BlockFrame::If) {
                                stack.truncate(pos);
                            }
                            cursor = advance_to_next_sig(&tokens, cursor + 1);
                            stmt_end_without_slash = Some(tokens[cursor].end);
                            prev_sig = Some(tokens[cursor].kind);
                            cursor += 1;
                            continue;
                        } else if next_word.is_some_and(|w| w.eq_ignore_ascii_case("LOOP")) {
                            if let Some(pos) = stack.iter().rposition(|f| *f == BlockFrame::Loop) {
                                stack.truncate(pos);
                            }
                            cursor = advance_to_next_sig(&tokens, cursor + 1);
                            stmt_end_without_slash = Some(tokens[cursor].end);
                            prev_sig = Some(tokens[cursor].kind);
                            cursor += 1;
                            continue;
                        } else if next_word.is_some_and(|w| w.eq_ignore_ascii_case("CASE")) {
                            if let Some(pos) = stack.iter().rposition(|f| *f == BlockFrame::Case) {
                                stack.truncate(pos);
                            }
                            cursor = advance_to_next_sig(&tokens, cursor + 1);
                            stmt_end_without_slash = Some(tokens[cursor].end);
                            prev_sig = Some(tokens[cursor].kind);
                            cursor += 1;
                            continue;
                        } else {
                            // 裸 END / END <label> / END <name> / END BEFORE STATEMENT
                            match stack.last() {
                                Some(BlockFrame::Case) => {
                                    stack.pop();
                                }
                                Some(BlockFrame::BeginBlock) | Some(BlockFrame::CreateUnit { .. }) => {
                                    stack.pop();
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }

            stmt_end_without_slash = Some(tok.end);
            prev_sig = Some(tok.kind);
            cursor += 1;
        }

        if !finished {
            // 文件末尾残留语句
            let end = stmt_end_without_slash.unwrap_or(script.len());
            if end > stmt_start {
                let raw = script[stmt_start..end].trim();
                if !raw.is_empty() {
                    let sql = if cur_mode == StatementMode::Plsql {
                        raw.to_string()
                    } else {
                        clean_sql_stmt(raw)
                    };
                    if !sql.is_empty() {
                        stmts.push(ScriptStatement { sql });
                    }
                }
            }
            break;
        }
    }

    stmts
}

fn has_newline_between(src: &str, prev_end: usize, next_start: usize) -> bool {
    prev_end < next_start && src.as_bytes()[prev_end..next_start].contains(&b'\n')
}

/// 识别并过滤/转译 SQL*Plus 专有客户端指令：
/// - `SET <非 SQL 选项>`、`SPOOL`、`WHENEVER`、`SHOW`、`DEFINE`、`UNDEFINE`、`COLUMN`/`COL`、
///   `BREAK`、`COMPUTE`、`TTITLE`/`BTITLE`、`CLEAR`、`PAUSE`、`TIMING`、`ACCEPT`、`VARIABLE`/`VAR`、
///   `PRINT`、`EXIT`/`QUIT`、`DISCONNECT`、`HOST`：整行跳过（避免发往 Oracle 报 ORA-00900）
/// - `EXEC` / `EXECUTE <stmt>`：转译为匿名 PL/SQL 块 `BEGIN <stmt>; END;`
///
/// 若命中则返回处理后应继续扫描的 Token 下标；否则返回 `None`。
fn try_handle_sqlplus_directive(
    tokens: &[Token],
    idx: usize,
    src: &str,
    stmts: &mut Vec<ScriptStatement>,
) -> Option<usize> {
    if tokens[idx].kind != TokenKind::Word {
        return None;
    }
    let kw = tokens[idx].text(src);

    // 1. `EXEC` / `EXECUTE` 转译为 `BEGIN ...; END;`
    if kw.eq_ignore_ascii_case("EXEC") || kw.eq_ignore_ascii_case("EXECUTE") {
        let mut cursor = idx + 1;
        let body_start = tokens.get(cursor).map(|t| t.start);
        let mut body_end = tokens[idx].end;

        while cursor < tokens.len() {
            let tok = tokens[cursor];
            if has_newline_between(src, tokens[cursor - 1].end, tok.start) {
                break;
            }
            if tok.kind == TokenKind::Semicolon {
                cursor += 1;
                break;
            }
            body_end = tok.end;
            cursor += 1;
        }

        if let Some(bs) = body_start
            && bs <= body_end
        {
            let body = src[bs..body_end].trim().trim_end_matches(';').trim();
            if !body.is_empty() {
                stmts.push(ScriptStatement {
                    sql: format!("BEGIN {body}; END;"),
                });
            }
        }
        return Some(cursor);
    }

    // 2. `SET` 需要区分标准 SQL (`SET TRANSACTION / CONSTRAINT(S) / ROLE`) 与 SQL*Plus `SET`
    let is_sqlplus_set = if kw.eq_ignore_ascii_case("SET") {
        let next = next_significant_token(tokens, idx + 1);
        match next {
            Some(t)
                if !has_newline_between(src, tokens[idx].end, t.start)
                    && t.kind == TokenKind::Word =>
            {
                let next_w = t.text(src);
                !(next_w.eq_ignore_ascii_case("TRANSACTION")
                    || next_w.eq_ignore_ascii_case("CONSTRAINT")
                    || next_w.eq_ignore_ascii_case("CONSTRAINTS")
                    || next_w.eq_ignore_ascii_case("ROLE"))
            }
            _ => true,
        }
    } else {
        false
    };

    let is_skip_directive = is_sqlplus_set
        || [
            "SPOOL",
            "WHENEVER",
            "SHOW",
            "DEFINE",
            "UNDEFINE",
            "COLUMN",
            "COL",
            "BREAK",
            "COMPUTE",
            "TTITLE",
            "BTITLE",
            "CLEAR",
            "PAUSE",
            "TIMING",
            "ACCEPT",
            "VARIABLE",
            "VAR",
            "PRINT",
            "EXIT",
            "QUIT",
            "DISCONNECT",
            "HOST",
        ]
        .iter()
        .any(|d| kw.eq_ignore_ascii_case(d));

    if !is_skip_directive {
        return None;
    }

    let mut cursor = idx + 1;
    while cursor < tokens.len() {
        let tok = tokens[cursor];
        if has_newline_between(src, tokens[cursor - 1].end, tok.start) {
            break;
        }
        cursor += 1;
        if tok.kind == TokenKind::Semicolon {
            break;
        }
    }
    Some(cursor)
}

fn next_significant_token(tokens: &[Token], mut idx: usize) -> Option<Token> {
    while idx < tokens.len() {
        if !tokens[idx].is_trivia() {
            return Some(tokens[idx]);
        }
        idx += 1;
    }
    None
}

fn advance_to_next_sig(tokens: &[Token], mut idx: usize) -> usize {
    while idx < tokens.len() && tokens[idx].is_trivia() {
        idx += 1;
    }
    idx
}

/// 跳过开头的 `<<label>>` 标签序列，返回标签之后的第一个有效 Token 下标。
fn skip_leading_labels(tokens: &[Token], mut idx: usize) -> usize {
    loop {
        idx = advance_to_next_sig(tokens, idx);
        if idx < tokens.len() && tokens[idx].kind == TokenKind::LabelOpen {
            idx += 1;
            while idx < tokens.len() && tokens[idx].kind != TokenKind::LabelClose {
                idx += 1;
            }
            if idx < tokens.len() {
                idx += 1; // skip `>>`
                continue;
            }
        }
        return idx;
    }
}

/// 根据语句头部词法判定语句模式与初始栈帧。
fn classify_statement(
    tokens: &[Token],
    start_idx: usize,
    src: &str,
) -> (StatementMode, Vec<BlockFrame>) {
    let idx = skip_leading_labels(tokens, start_idx);
    if idx >= tokens.len() || tokens[idx].kind != TokenKind::Word {
        return (StatementMode::PlainSql, Vec::new());
    }

    let first = tokens[idx].text(src);
    if first.eq_ignore_ascii_case("DECLARE") {
        return (StatementMode::Plsql, vec![BlockFrame::DeclareHeader]);
    }
    if first.eq_ignore_ascii_case("BEGIN") {
        return (StatementMode::Plsql, vec![BlockFrame::BeginBlock]);
    }
    if first.eq_ignore_ascii_case("WITH") {
        return (StatementMode::WithClause, Vec::new());
    }

    if first.eq_ignore_ascii_case("CREATE")
        && let Some(unit_kind) = detect_create_plsql_unit(tokens, idx + 1, src)
    {
        match unit_kind {
            CreateUnitKind::PlsqlBody => {
                return (
                    StatementMode::Plsql,
                    vec![BlockFrame::CreateUnit {
                        is_compound_trigger: false,
                        paren_depth: 0,
                    }],
                );
            }
            CreateUnitKind::TypeSpec => {
                // `CREATE TYPE t AS OBJECT (...)` 无 BEGIN...END，但保留末尾分号/斜杠行为由 PlainSql 结束
                return (StatementMode::PlainSql, Vec::new());
            }
        }
    }

    (StatementMode::PlainSql, Vec::new())
}

enum CreateUnitKind {
    PlsqlBody,
    TypeSpec,
}

fn detect_create_plsql_unit(tokens: &[Token], mut idx: usize, src: &str) -> Option<CreateUnitKind> {
    // 跳过 OR REPLACE / EDITIONABLE / NONEDITIONABLE（不允许重复出现）
    let mut had_or_replace = false;
    let mut had_edition = false;
    for _ in 0..3 {
        idx = advance_to_next_sig(tokens, idx);
        if idx >= tokens.len() || tokens[idx].kind != TokenKind::Word {
            return None;
        }
        let w = tokens[idx].text(src);
        if w.eq_ignore_ascii_case("OR") {
            if had_or_replace {
                return None;
            }
            idx = advance_to_next_sig(tokens, idx + 1);
            if idx < tokens.len()
                && tokens[idx].kind == TokenKind::Word
                && tokens[idx].text(src).eq_ignore_ascii_case("REPLACE")
            {
                had_or_replace = true;
                idx += 1;
                continue;
            }
            return None;
        } else if w.eq_ignore_ascii_case("EDITIONABLE")
            || w.eq_ignore_ascii_case("NONEDITIONABLE")
        {
            if had_edition {
                return None;
            }
            had_edition = true;
            idx += 1;
            continue;
        }
        break;
    }

    idx = advance_to_next_sig(tokens, idx);
    if idx >= tokens.len() || tokens[idx].kind != TokenKind::Word {
        return None;
    }
    let obj = tokens[idx].text(src);
    if obj.eq_ignore_ascii_case("PROCEDURE")
        || obj.eq_ignore_ascii_case("FUNCTION")
        || obj.eq_ignore_ascii_case("PACKAGE")
        || obj.eq_ignore_ascii_case("TRIGGER")
    {
        return Some(CreateUnitKind::PlsqlBody);
    }

    if obj.eq_ignore_ascii_case("TYPE") {
        let next = next_significant_token(tokens, idx + 1)
            .filter(|t| t.kind == TokenKind::Word)
            .map(|t| t.text(src));
        if next.is_some_and(|w| w.eq_ignore_ascii_case("BODY")) {
            return Some(CreateUnitKind::PlsqlBody);
        }
        return Some(CreateUnitKind::TypeSpec);
    }

    None
}

/// 计算跳过头部初始压栈关键字后的游标，避免首关键字被主循环重复压栈。
fn advance_past_header_for_initial_push(
    tokens: &[Token],
    start_idx: usize,
    _src: &str,
    mode: StatementMode,
    stack: &[BlockFrame],
) -> usize {
    if mode != StatementMode::Plsql || stack.is_empty() {
        return start_idx;
    }
    let after_labels = skip_leading_labels(tokens, start_idx);
    // 跳过触发词本身（DECLARE / BEGIN / CREATE），后续由主循环处理
    if after_labels < tokens.len() {
        after_labels + 1
    } else {
        start_idx
    }
}

/// 剥掉末尾的分号（Oracle 执行普通 SQL / DDL 时末尾带分号会报 ORA-00911）
pub(crate) fn clean_sql_stmt(sql: &str) -> String {
    let mut s = sql.trim();
    if s.ends_with(';') {
        s = s[..s.len() - 1].trim();
    }
    s.to_string()
}

/// 检查缓冲区里的 SQL 前缀是否是 PL/SQL 声明（跳过前导注释与 `<<label>>`）
#[cfg(test)]
pub(crate) fn is_plsql_prefix(sql: &str) -> bool {
    let tokens = tokenize(sql);
    let idx = skip_leading_labels(&tokens, 0);
    if idx >= tokens.len() || tokens[idx].kind != TokenKind::Word {
        return false;
    }
    let first = tokens[idx].text(sql);
    if first.eq_ignore_ascii_case("DECLARE") || first.eq_ignore_ascii_case("BEGIN") {
        return true;
    }
    if first.eq_ignore_ascii_case("CREATE") {
        return detect_create_plsql_unit(&tokens, idx + 1, sql).is_some();
    }
    false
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
    fn test_single_stmt_trailing_semicolon() {
        let sql = "CREATE TABLE t1 (id NUMBER);";
        let stmts = split_oracle_script(sql);
        assert_eq!(stmts.len(), 1);
        assert_eq!(stmts[0].sql, "CREATE TABLE t1 (id NUMBER)");
    }

    #[test]
    fn test_multiple_ddl_statements() {
        let sql = "CREATE TABLE t1 (id NUMBER);\nCREATE TABLE t2 (id NUMBER);";
        let stmts = split_oracle_script(sql);
        assert_eq!(stmts.len(), 2);
        assert_eq!(stmts[0].sql, "CREATE TABLE t1 (id NUMBER)");
        assert_eq!(stmts[1].sql, "CREATE TABLE t2 (id NUMBER)");
    }

    #[test]
    fn test_nested_blocks_and_exception_section() {
        // 嵌套 DECLARE 子块 + EXCEPTION 段：内层 END; 不得提前闭合外层块
        let script = r#"BEGIN
  DBMS_OUTPUT.PUT_LINE('准备');
  DECLARE
    v NUMBER := 1;
  BEGIN
    v := v + 1;
  END;
  IF TRUE THEN
    DBMS_OUTPUT.PUT_LINE('IF 内');
  END IF;
  FOR i IN 1..2 LOOP
    NULL;
  END LOOP;
EXCEPTION WHEN OTHERS THEN
  RAISE;
END;
DROP TABLE t_after_block;"#;
        let stmts = split_oracle_script(script);
        assert_eq!(stmts.len(), 2, "切分结果: {stmts:?}");
        assert!(stmts[0].sql.starts_with("BEGIN"));
        assert!(stmts[0].sql.trim_end().ends_with("END;"));
        assert_eq!(stmts[1].sql, "DROP TABLE t_after_block");
    }

    #[test]
    fn test_anonymous_block_no_slash() {
        let sql = "BEGIN\n  NULL;\nEND;";
        let stmts = split_oracle_script(sql);
        assert_eq!(stmts.len(), 1);
        assert_eq!(stmts[0].sql.trim(), "BEGIN\n  NULL;\nEND;");
    }

    #[test]
    fn test_declare_block_with_declarations() {
        // 核心回归：DECLARE 声明区的分号不得提前切断块
        let sql = r#"DECLARE
  v_cnt NUMBER;
  v_msg VARCHAR2(100) := 'hello; world';
BEGIN
  SELECT COUNT(*) INTO v_cnt FROM dual;
  IF v_cnt > 0 THEN
    v_msg := 'ok';
  END IF;
END;
SELECT 1 FROM dual;"#;
        let stmts = split_oracle_script(sql);
        assert_eq!(stmts.len(), 2, "切分结果: {stmts:?}");
        assert!(stmts[0].sql.starts_with("DECLARE"));
        assert!(stmts[0].sql.ends_with("END;"));
        assert_eq!(stmts[1].sql, "SELECT 1 FROM dual");
    }

    #[test]
    fn test_declare_with_nested_subprograms() {
        // DECLARE 区内嵌 PROCEDURE / FUNCTION 及前向声明
        let sql = r#"DECLARE
  PROCEDURE forward_p(x NUMBER);
  FUNCTION add_one(x NUMBER) RETURN NUMBER IS
    v_res NUMBER;
  BEGIN
    v_res := x + 1;
    RETURN v_res;
  END add_one;
  PROCEDURE forward_p(x NUMBER) IS
  BEGIN
    NULL;
  END forward_p;
BEGIN
  forward_p(add_one(1));
END;"#;
        let stmts = split_oracle_script(sql);
        assert_eq!(stmts.len(), 1, "切分结果: {stmts:?}");
        assert!(stmts[0].sql.starts_with("DECLARE"));
        assert!(stmts[0].sql.ends_with("END;"));
    }

    #[test]
    fn test_q_quotes_and_member_end() {
        // q'...' 自定义定界符字符串 + rec.end 字段名 + 块注释前导 + <<label>>
        let sql = r#"/* leading comment */
<<outer_blk>>
DECLARE
  v_sql VARCHAR2(200) := q'[BEGIN NULL; END; ;;;]';
  v_alt VARCHAR2(200) := nq'!foo; END; bar!';
  v_val NUMBER;
BEGIN
  v_val := rec.end + :end;
  v_val := CASE WHEN v_val > 0 THEN 1 ELSE 2 END;
END outer_blk;
SELECT q'{a;b}' FROM dual;"#;
        let stmts = split_oracle_script(sql);
        assert_eq!(stmts.len(), 2, "切分结果: {stmts:?}");
        assert!(stmts[0].sql.starts_with("<<outer_blk>>"));
        assert!(stmts[0].sql.ends_with("END outer_blk;"));
        assert_eq!(stmts[1].sql, "SELECT q'{a;b}' FROM dual");
    }

    #[test]
    fn test_package_spec_and_body_without_slash() {
        let sql = r#"
CREATE OR REPLACE PACKAGE my_pkg IS
  PROCEDURE do_work(p_id NUMBER);
  FUNCTION get_val RETURN NUMBER;
END my_pkg;

CREATE OR REPLACE PACKAGE BODY my_pkg IS
  PROCEDURE do_work(p_id NUMBER) IS
  BEGIN
    NULL;
  END do_work;
  FUNCTION get_val RETURN NUMBER IS
  BEGIN
    RETURN 42;
  END get_val;
BEGIN
  do_work(1);
END my_pkg;
"#;
        let stmts = split_oracle_script(sql);
        assert_eq!(stmts.len(), 2, "切分结果: {stmts:?}");
        assert!(stmts[0].sql.starts_with("CREATE OR REPLACE PACKAGE my_pkg"));
        assert!(stmts[0].sql.ends_with("END my_pkg;"));
        assert!(stmts[1].sql.starts_with("CREATE OR REPLACE PACKAGE BODY my_pkg"));
        assert!(stmts[1].sql.ends_with("END my_pkg;"));
    }

    #[test]
    fn test_with_function_inline_plsql() {
        let sql = r#"WITH
  FUNCTION f_double(x NUMBER) RETURN NUMBER IS
  BEGIN
    RETURN x * 2;
  END;
SELECT f_double(21) FROM dual;
SELECT 2 FROM dual;"#;
        let stmts = split_oracle_script(sql);
        assert_eq!(stmts.len(), 2, "切分结果: {stmts:?}");
        assert!(stmts[0].sql.starts_with("WITH"));
        assert!(stmts[0].sql.ends_with("FROM dual"));
        assert_eq!(stmts[1].sql, "SELECT 2 FROM dual");
    }

    #[test]
    fn test_create_type_spec_and_body() {
        let sql = r#"CREATE OR REPLACE TYPE t_point AS OBJECT (
  x NUMBER,
  y NUMBER
);
CREATE OR REPLACE TYPE BODY t_point IS
  MEMBER FUNCTION norm RETURN NUMBER IS
  BEGIN
    RETURN x + y;
  END;
END;"#;
        let stmts = split_oracle_script(sql);
        assert_eq!(stmts.len(), 2, "切分结果: {stmts:?}");
        assert!(stmts[0].sql.starts_with("CREATE OR REPLACE TYPE t_point"));
        assert!(stmts[1].sql.starts_with("CREATE OR REPLACE TYPE BODY t_point"));
        assert!(stmts[1].sql.ends_with("END;"));
    }

    #[test]
    fn test_is_plsql_prefix_variants() {
        assert!(is_plsql_prefix("/* c */ DECLARE v NUMBER; BEGIN NULL; END;"));
        assert!(is_plsql_prefix("<<lbl>> BEGIN NULL; END;"));
        assert!(is_plsql_prefix("CREATE OR REPLACE EDITIONABLE PROCEDURE p IS BEGIN NULL; END;"));
        assert!(!is_plsql_prefix("SELECT * FROM dual"));
    }

    #[test]
    fn test_sqlplus_directives_filter_and_exec_translate() {
        let script = r#"
            REM Legacy DBA init script (It's safe even with apostrophe!)
            PROMPT Creating table demo_t... Don't abort
            SET DEFINE OFF
            SET SERVEROUTPUT ON SIZE UNLIMITED
            WHENEVER SQLERROR EXIT SQL.SQLCODE
            SPOOL /tmp/init.log

            CREATE TABLE demo_t (id NUMBER);
            SET TRANSACTION READ ONLY;

            EXEC dbms_output.put_line('hello');
            EXECUTE my_pkg.init(1, 'ok')

            SHOW ERRORS
            DEFINE my_var = 'ignored'
            EXIT;
        "#;

        let stmts = split_oracle_script(script);
        assert_eq!(stmts.len(), 4, "切分结果: {stmts:?}");
        assert_eq!(stmts[0].sql, "CREATE TABLE demo_t (id NUMBER)");
        assert_eq!(stmts[1].sql, "SET TRANSACTION READ ONLY");
        assert_eq!(stmts[2].sql, "BEGIN dbms_output.put_line('hello'); END;");
        assert_eq!(stmts[3].sql, "BEGIN my_pkg.init(1, 'ok'); END;");
    }
}
