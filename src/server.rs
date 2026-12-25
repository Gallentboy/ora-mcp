//! MCP 工具层：25 个工具 + ServerHandler 装配。
//!
//! - 连接/多会话：connections_list / add_connection / update_connection / remove_connection / test_connection / connect / disconnect / sessions_list / connection_stats
//! - 查询/LOB/导出：query / export_csv / read_lob_chunk
//! - 执行/事务：execute_sql / execute_sql_file / begin_tx / commit / rollback
//! - 元数据/诊断：list_objects / describe_table / get_indexes / get_relationships / search_source / get_ddl / explain_plan / db_health_check

use rmcp::{
    ErrorData as McpError,
    handler::server::wrapper::Parameters,
    model::CallToolResult,
    schemars,
    tool, tool_handler, tool_router,
};
use serde::Deserialize;
use serde_json::json;

use crate::config::ConnectionDef;
use crate::db::ExecOutcome;
use crate::error::DbError;
use crate::state::AppState;

/// 本服务器支持的对象类型。
const OBJECT_TYPES: [&str; 12] = [
    "TABLE",
    "VIEW",
    "PROCEDURE",
    "FUNCTION",
    "SEQUENCE",
    "PACKAGE",
    "PACKAGE BODY",
    "TRIGGER",
    "INDEX",
    "TYPE",
    "SYNONYM",
    "MATERIALIZED VIEW",
];

pub struct OraMcp {
    state: AppState,
}

#[tool_router]
impl OraMcp {
    pub fn new(state: AppState) -> Self {
        Self { state }
    }

    // ------------------------------------------------------------------
    // 连接管理
    // ------------------------------------------------------------------

    /// List the saved named database connections defined in the server config.
    /// Optionally filter by a case-insensitive substring of the connection name.
    /// Passwords are never returned.
    #[tool(description = "List the saved named database connections. Use this tool when the connection name is not already known.")]
    async fn connections_list(
        &self,
        Parameters(args): Parameters<ConnectionsListArgs>,
    ) -> Result<CallToolResult, McpError> {
        let items = self.state.list_connections(args.name.as_deref());
        Ok(text_result(json!({
            "count": items.len(),
            "connections": items,
        })))
    }

    /// Register a new named connection at runtime and persist it to the config file,
    /// then connect to it immediately. Use when the user provides a connection string
    /// (e.g. `hr/hr@dbhost.example.com:1521/ORCLPDB1` or `user/password@host:port/service`).
    /// Derive a short kebab-case name from host/service if the user did not give one.
    /// Duplicates are REJECTED: an error is returned if the name already exists, or if
    /// another connection already targets the same user/host/port/service — call
    /// `connections_list` first and reuse existing connections via `connect`.
    /// The password is stored locally in an obfuscated `.connections` file (ORAMCP2 + chmod 600).
    /// If the database is unreachable the connection is still saved — report the
    /// `connect_error` to the user and suggest retrying `connect` later.
    #[tool(description = "Register and save a new database connection (user/password/dsn), then connect to it. Use when the user provides a connection string like hr/hr@host:1521/service. Duplicates are rejected: same name, or same user/host/port/service under another name, both error out — call connections_list first and reuse via `connect`.")]
    async fn add_connection(
        &self,
        Parameters(args): Parameters<AddConnectionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let name = args.connection_name.trim().to_string();
        if name.is_empty() {
            return Err(McpError::invalid_params("connection_name must not be empty", None));
        }
        crate::db::validate_dsn(&args.dsn).map_err(DbError::into_mcp)?;

        let def = ConnectionDef {
            user: args.user.trim().to_string(),
            password: Some(args.password.clone()),
            dsn: args.dsn.trim().to_string(),
        };
        // 同名 / 同目标重复在锁内原子拒绝；返回的错误消息面向 LLM 可自解释
        let outcome = self
            .state
            .try_add_connection(&name, def.clone())
            .map_err(|msg| McpError::invalid_params(msg, None))?;
        let (saved, save_error) = (outcome.saved, outcome.save_error);
        tracing::info!(
            "add_connection: {name} as {} @ {} (saved={saved})",
            def.user,
            def.dsn
        );

        // 立即连接验证；失败不回滚——连接已登记，库恢复后可重试 connect
        match crate::db::Db::connect(&def.user, args.password.as_str(), &def.dsn).await {
            Ok((db, banner)) => {
                let info = db.session_info().await.map_err(DbError::into_mcp)?;
                self.state.set_session(&name, db, banner.clone()).await;
                Ok(text_result(json!({
                    "saved": saved,
                    "save_error": save_error,
                    "connected": true,
                    "connection_name": name,
                    "user": info.username,
                    "schema": info.schema,
                    "database": info.database,
                    "dsn": def.dsn,
                    "database_banner": banner,
                })))
            }
            Err(e) => {
                tracing::warn!("add_connection `{name}` connect check failed: {e}");
                Ok(text_result(json!({
                    "saved": saved,
                    "save_error": save_error,
                    "connected": false,
                    "connect_error": e.to_string(),
                    "note": "connection registered; the database is unreachable right now — retry `connect` later",
                })))
            }
        }
    }

    /// Connect to a database using a saved named connection.
    /// On success returns the session context including the database banner/version,
    /// which should be used to write version-compatible SQL.
    #[tool(description = "Connect to a saved named Oracle database connection. Call this tool before any database query.")]
    async fn connect(
        &self,
        Parameters(args): Parameters<ConnectArgs>,
    ) -> Result<CallToolResult, McpError> {
        let name = args.connection_name.trim();
        // 幂等复用检查：如果当前会话已经是该连接，且池测活（ping）健康，直接复用，不重建连接池
        if let Some((banner, info)) = self.state.check_reusable_session(name).await {
            tracing::info!(
                "connect: reusing active session for `{}` (pool healthy)",
                name
            );
            return Ok(text_result(json!({
                "connected": true,
                "connection_name": name,
                "reused_existing_session": true,
                "user": info.username,
                "schema": info.schema,
                "database": info.database,
                "database_banner": banner,
            })));
        }

        let (_, def) = self.state.get_connection(name).ok_or_else(|| {
            McpError::invalid_params(
                format!(
                    "connection `{name}` not found; call `connections_list` to see available ones"
                ),
                None,
            )
        })?;
        let password = def.effective_password(name).ok_or_else(|| {
            McpError::invalid_params(
                format!(
                    "no password for connection `{name}`: set `password` in the config file \
                     or the ORA_MCP_PASSWORD_{} (or legacy SQLCL_MCP_PASSWORD_{}) environment variable",
                    env_suffix(name),
                    env_suffix(name)
                ),
                None,
            )
        })?;

        tracing::info!(
            "connect: {} as {} @ {}",
            name,
            def.user,
            def.dsn
        );
        let (db, banner) = crate::db::Db::connect(&def.user, &password, &def.dsn)
            .await
            .map_err(DbError::into_mcp)?;
        let info = db.session_info().await.map_err(DbError::into_mcp)?;
        self.state.set_session(name, db, banner.clone()).await;

        Ok(text_result(json!({
            "connected": true,
            "connection_name": name,
            "user": info.username,
            "schema": info.schema,
            "database": info.database,
            "dsn": def.dsn,
            "database_banner": banner,
        })))
    }

    /// Disconnect the active database session, or a specific open session by name.
    /// Safe to call when already disconnected.
    #[tool(description = "Disconnect the active database session (or a named open session).")]
    async fn disconnect(
        &self,
        Parameters(args): Parameters<ConnectionStatsArgs>,
    ) -> Result<CallToolResult, McpError> {
        let taken = match args
            .connection_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(name) => self.state.take_session_by_name(name).await,
            None => self.state.take_session().await,
        };
        match taken {
            Some(session) => {
                let name = session.name.clone();
                let since = session.connected_at;
                session.db.close();
                tracing::info!("disconnect: {name}");
                Ok(text_result(json!({
                    "disconnected": true,
                    "connection_name": name,
                    "connected_since": since.to_rfc3339(),
                })))
            }
            None => Ok(text_result(
                json!({ "disconnected": false, "note": "no matching open session" }),
            )),
        }
    }

    /// List all currently open database sessions, active flag, transaction state, and pool stats.
    #[tool(description = "List all currently open database sessions (multi-session view), showing which is active and whether a transaction is open.")]
    async fn sessions_list(
        &self,
        Parameters(_): Parameters<DisconnectArgs>,
    ) -> Result<CallToolResult, McpError> {
        let sessions = self.state.list_active_sessions().await;
        Ok(text_result(json!({
            "count": sessions.len(),
            "sessions": sessions,
        })))
    }

    /// Remove a saved named connection from the config file.
    /// If it has an open session (active or background), closes it too.
    #[tool(description = "Delete a saved named database connection from the config file.")]
    async fn remove_connection(
        &self,
        Parameters(args): Parameters<ConnectArgs>,
    ) -> Result<CallToolResult, McpError> {
        let name = args.connection_name.trim();
        let outcome = self
            .state
            .try_remove_connection(name)
            .map_err(|msg| McpError::invalid_params(msg, None))?;
        let disconnected = if let Some(session) = self.state.take_session_by_name(name).await {
            session.db.close();
            true
        } else {
            false
        };
        Ok(text_result(json!({
            "removed": true,
            "connection_name": name,
            "disconnected_session": disconnected,
            "saved": outcome.saved,
            "save_error": outcome.save_error,
        })))
    }

    /// Update an existing saved named connection (user/password/dsn) and persist it.
    #[tool(description = "Update an existing saved named database connection (user, password, dsn).")]
    async fn update_connection(
        &self,
        Parameters(args): Parameters<AddConnectionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let name = args.connection_name.trim().to_string();
        if name.is_empty() {
            return Err(McpError::invalid_params("connection_name must not be empty", None));
        }
        crate::db::validate_dsn(&args.dsn).map_err(DbError::into_mcp)?;
        let def = ConnectionDef {
            user: args.user.trim().to_string(),
            password: Some(args.password.clone()),
            dsn: args.dsn.trim().to_string(),
        };
        let outcome = self
            .state
            .try_update_connection(&name, def.clone())
            .map_err(|msg| McpError::invalid_params(msg, None))?;
        let invalidated_session = if let Some(session) = self.state.take_session_by_name(&name).await {
            session.db.close();
            true
        } else {
            false
        };
        Ok(text_result(json!({
            "updated": true,
            "connection_name": name,
            "user": def.user,
            "dsn": def.dsn,
            "invalidated_open_session": invalidated_session,
            "saved": outcome.saved,
            "save_error": outcome.save_error,
        })))
    }

    /// Test connectivity to a saved named connection without switching the active session.
    #[tool(description = "Test connectivity to a saved named connection without changing the active session.")]
    async fn test_connection(
        &self,
        Parameters(args): Parameters<ConnectArgs>,
    ) -> Result<CallToolResult, McpError> {
        let name = args.connection_name.trim();
        let (_, def) = self.state.get_connection(name).ok_or_else(|| {
            McpError::invalid_params(
                format!(
                    "connection `{name}` not found; call `connections_list` to see available ones"
                ),
                None,
            )
        })?;
        let password = def.effective_password(name).ok_or_else(|| {
            McpError::invalid_params(
                format!(
                    "no password for connection `{name}`: set `password`, ORA_MCP_PASSWORD_{}, or SQLCL_MCP_PASSWORD_{}",
                    env_suffix(name),
                    env_suffix(name)
                ),
                None,
            )
        })?;
        let start = std::time::Instant::now();
        match crate::db::Db::connect(&def.user, &password, &def.dsn).await {
            Ok((db, banner)) => {
                let elapsed_ms = start.elapsed().as_millis();
                db.close();
                Ok(text_result(json!({
                    "ok": true,
                    "connection_name": name,
                    "dsn": def.dsn,
                    "elapsed_ms": elapsed_ms,
                    "database_banner": banner,
                })))
            }
            Err(e) => Ok(text_result(json!({
                "ok": false,
                "connection_name": name,
                "dsn": def.dsn,
                "elapsed_ms": start.elapsed().as_millis(),
                "error": e.to_string(),
            }))),
        }
    }

    /// Query connection and pool statistics for the active database session or a specified connection name.
    /// Returns local pool metrics (max_size, allocated, idle available, in-use, waiting)
    /// and Oracle server-side session metrics (current user sessions, active sessions, total sessions).
    #[tool(description = "Query connection pool and server session statistics (idle, in-use, waiting, total server sessions).")]
    async fn connection_stats(
        &self,
        Parameters(args): Parameters<ConnectionStatsArgs>,
    ) -> Result<CallToolResult, McpError> {
        let requested_name = args
            .connection_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(name) = requested_name {
            if let Some((db, is_active)) = self.state.session_db_by_name(name).await {
                let pool_stats = db.pool_stats();
                let user_name = db.session_info().await.map(|i| i.username).unwrap_or_default();
                let server_stats = db.server_stats(&user_name).await;

                return Ok(text_result(json!({
                    "connection_name": name,
                    "is_active_session": is_active,
                    "pool": pool_stats,
                    "server_sessions": server_stats,
                })));
            }
            if let Some((_, def)) = self.state.get_connection(name) {
                return Ok(text_result(json!({
                    "connection_name": name,
                    "is_active_session": false,
                    "dsn": def.dsn,
                    "user": def.user,
                    "note": "Connection is registered in config but not currently open. Call `connect` first to inspect pool metrics.",
                })));
            } else {
                return Err(McpError::invalid_params(
                    format!("connection `{name}` not found in saved connections"),
                    None,
                ));
            }
        }

        // 未指定连接名：查询当前活跃会话
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        let pool_stats = session.db().pool_stats();
        let user_name = session
            .db()
            .session_info()
            .await
            .map(|i| i.username)
            .unwrap_or_default();
        let server_stats = session.db().server_stats(&user_name).await;

        Ok(text_result(json!({
            "connection_name": session.name(),
            "is_active_session": true,
            "pool": pool_stats,
            "server_sessions": server_stats,
        })))
    }

    // ------------------------------------------------------------------
    // 查询 / 执行
    // ------------------------------------------------------------------

    /// Execute a read-only SQL statement (SELECT or WITH).
    /// Returns columns, rows as JSON values, and a truncated flag.
    /// The result is capped at max_rows rows; narrow the query when truncated.
    #[tool(description = "Execute a read-only SQL query (SELECT / WITH) and return rows. Supports optional positional bind `params` (:1, :2, ...) and `timeout_secs`. DDL, DML and PLSQL must use `execute_sql`.")]
    async fn query(
        &self,
        Parameters(args): Parameters<QueryArgs>,
    ) -> Result<CallToolResult, McpError> {
        let max_rows = args.effective_max_rows();
        let params = args.params.as_deref().unwrap_or(&[]);
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        tracing::info!("query ({}): {}", session.name(), OneLine(&args.sql, 120));
        let result = session
            .db()
            .query_with_options(&args.sql, max_rows, params, args.timeout_secs)
            .await
            .map_err(DbError::into_mcp)?;
        Ok(query_result_json(&result))
    }

    /// Stream the result of a read-only SQL query (SELECT or WITH) directly to a CSV file.
    /// `file_path` is required and must be explicitly provided by the caller.
    /// Refuses to overwrite existing files by default (`overwrite: false`).
    #[tool(description = "Stream a read-only SQL query (SELECT / WITH) directly to a CSV file at the caller-specified `file_path` (required; refuses to overwrite unless `overwrite: true`). Returns summary metadata without row contents. Default max_rows 100000, hard cap 1000000.")]
    async fn export_csv(
        &self,
        Parameters(args): Parameters<ExportCsvArgs>,
    ) -> Result<CallToolResult, McpError> {
        let delimiter = args.effective_delimiter()?;
        let opts = crate::db::CsvExportOptions {
            file_path: &args.file_path,
            max_rows: args.effective_max_rows(),
            header: args.header.unwrap_or(true),
            delimiter,
            overwrite: args.overwrite.unwrap_or(false),
            utf8_bom: args.utf8_bom.unwrap_or(false),
            timeout_secs: args.timeout_secs,
        };
        let params = args.params.as_deref().unwrap_or(&[]);
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        tracing::info!(
            "export_csv ({}): {} -> {}",
            session.name(),
            OneLine(&args.sql, 120),
            args.file_path
        );
        let result = session
            .db()
            .export_csv(&args.sql, params, &opts)
            .await
            .map_err(DbError::into_mcp)?;
        Ok(text_result(serde_json::to_value(result).unwrap_or_default()))
    }

    /// Execute a write statement: DDL (CREATE/ALTER/DROP), DML (INSERT/UPDATE/DELETE/MERGE)
    /// or an anonymous PLSQL block (BEGIN...END;). Successful DML and PLSQL blocks are
    /// committed automatically. For stored program units (procedure/function/package/
    /// trigger/view) compiler errors from USER_ERRORS are reported. Set `capture_output: true`
    /// to capture `DBMS_OUTPUT` lines.
    #[tool(description = "Execute DDL, DML, or an anonymous PLSQL block against the connected database (auto-committed when no explicit transaction is active; compiler errors reported). Set `capture_output: true` to read DBMS_OUTPUT lines.")]
    async fn execute_sql(
        &self,
        Parameters(args): Parameters<ExecuteSqlArgs>,
    ) -> Result<CallToolResult, McpError> {
        if self.state.is_read_only() {
            return Err(McpError::invalid_params(
                "server is running in READ-ONLY mode (--read-only / ORA_MCP_READ_ONLY); writes are disabled",
                None,
            ));
        }
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        tracing::info!(
            "execute_sql ({}): {}",
            session.name(),
            OneLine(&args.sql, 120)
        );
        let capture_output = args.capture_output.unwrap_or(false);
        let (outcome, committed) = session
            .db()
            .execute_with_options(&args.sql, capture_output)
            .await
            .map_err(DbError::into_mcp)?;
        Ok(text_result(match outcome {
            ExecOutcome::DdlOk => json!({ "status": "ok", "kind": "ddl" }),
            ExecOutcome::RowsAffected { count } => {
                json!({ "status": "ok", "kind": "dml", "rows_affected": count, "committed": committed })
            }
            ExecOutcome::Plsql {
                dbms_output,
                implicit_rows,
            } => {
                if implicit_rows.is_empty() {
                    json!({ "status": "ok", "kind": "plsql", "dbms_output": dbms_output, "committed": committed })
                } else {
                    json!({ "status": "ok", "kind": "plsql", "dbms_output": dbms_output, "implicit_rows": implicit_rows, "committed": committed })
                }
            }
        }))
    }

    /// Begin an explicit transaction on the active session.
    /// While active, `execute_sql` does not auto-commit and `query` sees uncommitted writes.
    #[tool(description = "Begin an explicit transaction on the active session (disables auto-commit until `commit` or `rollback`).")]
    async fn begin_tx(
        &self,
        Parameters(_): Parameters<DisconnectArgs>,
    ) -> Result<CallToolResult, McpError> {
        if self.state.is_read_only() {
            return Err(McpError::invalid_params(
                "server is running in READ-ONLY mode (--read-only / ORA_MCP_READ_ONLY); transactions disabled",
                None,
            ));
        }
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        session.db().begin_tx().await.map_err(DbError::into_mcp)?;
        Ok(text_result(json!({
            "in_transaction": true,
            "connection_name": session.name(),
        })))
    }

    /// Commit the active explicit transaction and return its connection to the pool.
    #[tool(description = "Commit the active explicit transaction started with `begin_tx`.")]
    async fn commit(
        &self,
        Parameters(_): Parameters<DisconnectArgs>,
    ) -> Result<CallToolResult, McpError> {
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        session.db().commit_tx().await.map_err(DbError::into_mcp)?;
        Ok(text_result(json!({
            "committed": true,
            "in_transaction": false,
            "connection_name": session.name(),
        })))
    }

    /// Roll back the active explicit transaction and return its connection to the pool.
    #[tool(description = "Roll back the active explicit transaction started with `begin_tx`.")]
    async fn rollback(
        &self,
        Parameters(_): Parameters<DisconnectArgs>,
    ) -> Result<CallToolResult, McpError> {
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        session.db().rollback_tx().await.map_err(DbError::into_mcp)?;
        Ok(text_result(json!({
            "rolled_back": true,
            "in_transaction": false,
            "connection_name": session.name(),
        })))
    }

    /// Execute an entire SQL script file (equivalent to CLI `@file.sql`).
    /// Automatically splits statements by `;` and `/` (for PL/SQL blocks and procedures),
    /// commits each statement on success (unless an explicit transaction is active), and supports both UTF-8 and GBK/GB18030 encodings.
    /// Set `dry_run: true` to parse and preview statement boundaries without executing.
    #[tool(description = "Execute an entire SQL script file (equivalent to CLI `@file.sql`). Automatically handles statement boundaries, PL/SQL blocks, auto-commits outside explicit transactions, and supports dry_run preview.")]
    async fn execute_sql_file(
        &self,
        Parameters(args): Parameters<ExecuteSqlFileArgs>,
    ) -> Result<CallToolResult, McpError> {
        let dry_run = args.dry_run.unwrap_or(false);
        if !dry_run && self.state.is_read_only() {
            return Err(McpError::invalid_params(
                "server is running in READ-ONLY mode (--read-only / ORA_MCP_READ_ONLY); use dry_run=true to preview only",
                None,
            ));
        }
        let path = std::path::Path::new(&args.file_path);
        if !path.is_file() {
            return Err(McpError::invalid_params(
                format!("SQL file not found or not a regular file: {}", args.file_path),
                None,
            ));
        }

        let bytes = std::fs::read(path).map_err(|e| {
            McpError::invalid_params(format!("failed to read file {}: {e}", args.file_path), None)
        })?;

        // 优先尝试 UTF-8 解码；若包含非法字符，自动回退到 GB18030（Oracle 中文脚本经典编码）
        let script_text = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => {
                let raw = e.into_bytes();
                let (cow, _, had_errors) = encoding_rs::GB18030.decode(&raw);
                if had_errors {
                    tracing::warn!("file {} had decode errors under both UTF-8 and GB18030", args.file_path);
                }
                cow.into_owned()
            }
        };

        let stmts = crate::sql_splitter::split_oracle_script(&script_text);
        if stmts.is_empty() {
            return Ok(text_result(json!({
                "file_path": args.file_path,
                "total_statements": 0,
                "dry_run": dry_run,
                "message": "file is empty or contains only comments",
            })));
        }

        if dry_run {
            let previews: Vec<_> = stmts
                .iter()
                .enumerate()
                .map(|(idx, s)| {
                    json!({
                        "statement_index": idx + 1,
                        "readonly": crate::db::is_readonly_stmt(&s.sql),
                        "sql_preview": OneLine(&s.sql, 120).to_string(),
                    })
                })
                .collect();
            return Ok(text_result(json!({
                "file_path": args.file_path,
                "dry_run": true,
                "total_statements": stmts.len(),
                "statements": previews,
            })));
        }

        let stop_on_error = args.stop_on_error.unwrap_or(true);
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        tracing::info!(
            "execute_sql_file ({}): executing {} statements from {}",
            session.name(),
            stmts.len(),
            args.file_path
        );

        let mut executed_count = 0;
        let mut succeeded_count = 0;
        let mut failed_count = 0;
        let mut errors = Vec::new();

        for (idx, stmt) in stmts.iter().enumerate() {
            executed_count += 1;
            let res = if crate::db::is_readonly_stmt(&stmt.sql) {
                session.db().query(&stmt.sql, 1).await.map(|_| ExecOutcome::DdlOk)
            } else {
                session.db().execute(&stmt.sql).await
            };

            match res {
                Ok(_) => {
                    succeeded_count += 1;
                }
                Err(e) => {
                    failed_count += 1;
                    let err_str = e.to_string();
                    tracing::warn!(
                        "statement #{} in {} failed: {}",
                        idx + 1,
                        args.file_path,
                        err_str
                    );
                    errors.push(json!({
                        "statement_index": idx + 1,
                        "sql_preview": OneLine(&stmt.sql, 100).to_string(),
                        "error": err_str,
                    }));
                    if stop_on_error {
                        break;
                    }
                }
            }
        }

        Ok(text_result(json!({
            "file_path": args.file_path,
            "total_statements": stmts.len(),
            "executed_count": executed_count,
            "succeeded_count": succeeded_count,
            "failed_count": failed_count,
            "stop_on_error": stop_on_error,
            "stopped_early": stop_on_error && failed_count > 0 && executed_count < stmts.len(),
            "errors": errors,
        })))
    }

    // ------------------------------------------------------------------
    // 元数据
    // ------------------------------------------------------------------

    /// List schema objects (tables, views, procedures, functions, sequences, packages,
    /// package bodies, triggers, indexes, types, synonyms, materialized views).
    /// `filter` is a SQL LIKE pattern on the object name (default matches everything).
    /// Specify `owner` to query `ALL_OBJECTS` across schemas.
    #[tool(description = "List schema objects (TABLE, VIEW, PROCEDURE, FUNCTION, SEQUENCE, PACKAGE, PACKAGE BODY, TRIGGER, INDEX, TYPE, SYNONYM, MATERIALIZED VIEW) with name, type and status.")]
    async fn list_objects(
        &self,
        Parameters(args): Parameters<ListObjectsArgs>,
    ) -> Result<CallToolResult, McpError> {
        let types: Vec<&'static str> = match &args.object_type {
            Some(t) => {
                let normalized = t.trim().to_ascii_uppercase().replace('_', " ");
                let Some(&matched) = OBJECT_TYPES.iter().find(|&&k| k == normalized) else {
                    return Err(McpError::invalid_params(
                        format!("object_type must be one of {OBJECT_TYPES:?}"),
                        None,
                    ));
                };
                vec![matched]
            }
            None => OBJECT_TYPES.to_vec(),
        };
        let filter = args.filter.clone().unwrap_or_else(|| "%".to_string());

        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        tracing::info!("list_objects ({}): types={:?} owner={:?}", session.name(), types, args.owner);
        let result = session
            .db()
            .list_objects(&types, &filter, args.owner.as_deref())
            .await
            .map_err(DbError::into_mcp)?;
        Ok(query_result_json(&result))
    }

    /// Describe a table or view with structured columns, comments, constraints,
    /// and estimated row count. Much more compact than `get_ddl`.
    #[tool(description = "Describe a table or view: columns, data types, nullability, defaults, comments, constraints (PK/UK/FK/CHK), and estimated row count.")]
    async fn describe_table(
        &self,
        Parameters(args): Parameters<DescribeTableArgs>,
    ) -> Result<CallToolResult, McpError> {
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        tracing::info!(
            "describe_table ({}): {} owner={:?}",
            session.name(),
            args.table_name,
            args.owner
        );
        let info = session
            .db()
            .describe_table(&args.table_name, args.owner.as_deref())
            .await
            .map_err(DbError::into_mcp)?;
        Ok(text_result(info))
    }

    /// Get the CREATE DDL of any supported object type in `OBJECT_TYPES`
    /// (via DBMS_METADATA.GET_DDL; accepts both `PACKAGE BODY` and `PACKAGE_BODY`).
    #[tool(description = "Get the CREATE DDL statement of a schema object (TABLE, VIEW, PROCEDURE, FUNCTION, SEQUENCE, PACKAGE, PACKAGE BODY, TRIGGER, INDEX, TYPE, SYNONYM, MATERIALIZED VIEW; also accepts PACKAGE_BODY / MATERIALIZED_VIEW).")]
    async fn get_ddl(
        &self,
        Parameters(args): Parameters<GetDdlArgs>,
    ) -> Result<CallToolResult, McpError> {
        let object_type = args
            .object_type
            .trim()
            .to_ascii_uppercase()
            .replace('_', " ");
        if !OBJECT_TYPES.contains(&object_type.as_str()) {
            return Err(McpError::invalid_params(
                format!("object_type must be one of {OBJECT_TYPES:?}"),
                None,
            ));
        }
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        tracing::info!(
            "get_ddl ({}): {} {}",
            session.name(),
            object_type,
            args.object_name
        );
        let ddl = session
            .db()
            .get_ddl(&object_type, &args.object_name, args.owner.as_deref())
            .await
            .map_err(DbError::into_mcp)?;
        Ok(CallToolResult::success(vec![rmcp::model::ContentBlock::text(
            ddl,
        )]))
    }

    // ------------------------------------------------------------------
    // 执行计划
    // ------------------------------------------------------------------

    /// Generate the execution plan of a SQL statement using
    /// EXPLAIN PLAN FOR + DBMS_XPLAN.DISPLAY, or inspect an actual cursor plan
    /// via DBMS_XPLAN.DISPLAY_CURSOR when `sql_id` is provided.
    #[tool(description = "Show the Oracle execution plan of a SQL statement (`sql` via EXPLAIN PLAN) or actual runtime plan (`sql_id` via DISPLAY_CURSOR).")]
    async fn explain_plan(
        &self,
        Parameters(args): Parameters<ExplainPlanArgs>,
    ) -> Result<CallToolResult, McpError> {
        let format = args.effective_format();
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        let plan = if let Some(sql_id) = args.sql_id.as_deref() {
            tracing::info!("explain_plan cursor ({}): sql_id={sql_id}", session.name());
            let mut p = session
                .db()
                .explain_cursor(sql_id, &format)
                .await
                .map_err(DbError::into_mcp)?;
            if args.sql.is_some() {
                tracing::warn!("explain_plan: both sql_id and sql provided; using sql_id and ignoring sql");
                p = format!("[note: both `sql_id` and `sql` were provided; used `sql_id` ({sql_id}) and ignored `sql`]\n{p}");
            }
            p
        } else {
            if self.state.is_read_only() {
                return Err(McpError::invalid_params(
                    "server is running in READ-ONLY mode (--read-only / ORA_MCP_READ_ONLY); `EXPLAIN PLAN` writes to PLAN_TABLE — use `sql_id` (DISPLAY_CURSOR) instead",
                    None,
                ));
            }
            let Some(sql) = args.sql.as_deref() else {
                return Err(McpError::invalid_params(
                    "provide either `sql` (EXPLAIN PLAN) or `sql_id` (DISPLAY_CURSOR)",
                    None,
                ));
            };
            tracing::info!("explain_plan ({}): {}", session.name(), OneLine(sql, 120));
            session
                .db()
                .explain_plan(sql, &format)
                .await
                .map_err(DbError::into_mcp)?
        };
        Ok(CallToolResult::success(vec![rmcp::model::ContentBlock::text(
            plan,
        )]))
    }

    /// List indexes and their ordered columns (optionally filtered by table_name/owner).
    #[tool(description = "List indexes and ordered index columns for a table or schema.")]
    async fn get_indexes(
        &self,
        Parameters(args): Parameters<TableScopeArgs>,
    ) -> Result<CallToolResult, McpError> {
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        let result = session
            .db()
            .get_indexes(args.table_name.as_deref(), args.owner.as_deref())
            .await
            .map_err(DbError::into_mcp)?;
        Ok(query_result_json(&result))
    }

    /// List foreign-key relationships referencing or referenced by a table or schema.
    #[tool(description = "List foreign-key relationships (child -> parent) for a table or schema.")]
    async fn get_relationships(
        &self,
        Parameters(args): Parameters<TableScopeArgs>,
    ) -> Result<CallToolResult, McpError> {
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        let result = session
            .db()
            .get_relationships(args.table_name.as_deref(), args.owner.as_deref())
            .await
            .map_err(DbError::into_mcp)?;
        Ok(query_result_json(&result))
    }

    /// Search PL/SQL source code (`USER_SOURCE` / `ALL_SOURCE`) by case-insensitive substring.
    #[tool(description = "Search PL/SQL source code (USER_SOURCE/ALL_SOURCE) for a keyword.")]
    async fn search_source(
        &self,
        Parameters(args): Parameters<SearchSourceArgs>,
    ) -> Result<CallToolResult, McpError> {
        if args.keyword.trim().is_empty() {
            return Err(McpError::invalid_params("keyword must not be empty", None));
        }
        let max_rows = args.max_rows.unwrap_or(100).clamp(1, HARD_MAX_ROWS);
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        let result = session
            .db()
            .search_source(
                args.keyword.trim(),
                args.owner.as_deref(),
                args.object_name.as_deref(),
                max_rows,
            )
            .await
            .map_err(DbError::into_mcp)?;
        Ok(query_result_json(&result))
    }

    /// Run a database health diagnostic: invalid objects, compiler errors,
    /// and (when privileged) locked object count and blocking sessions.
    #[tool(description = "Run a health check: INVALID objects, USER_ERRORS, and (if privileged) locked objects & blocking sessions.")]
    async fn db_health_check(
        &self,
        Parameters(_): Parameters<DisconnectArgs>,
    ) -> Result<CallToolResult, McpError> {
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        let report = session
            .db()
            .db_health_check()
            .await
            .map_err(DbError::into_mcp)?;
        Ok(text_result(report))
    }

    /// Read a chunk of a large CLOB or BLOB column using `DBMS_LOB.GETLENGTH` and `DBMS_LOB.SUBSTR`.
    /// `offset` is 1-based; CLOB chunks are capped at 1000 chars (UTF-8 safe) and BLOB chunks at 512 bytes (hex).
    #[tool(description = "Read a chunk of a large CLOB/BLOB column (paginated via 1-based `offset` and `length`).")]
    async fn read_lob_chunk(
        &self,
        Parameters(args): Parameters<ReadLobChunkArgs>,
    ) -> Result<CallToolResult, McpError> {
        let is_blob = match args.kind.as_deref().map(str::trim) {
            None | Some("") => false,
            Some(k) if k.eq_ignore_ascii_case("CLOB") => false,
            Some(k) if k.eq_ignore_ascii_case("BLOB") => true,
            Some(other) => {
                return Err(McpError::invalid_params(
                    format!("kind must be `CLOB` or `BLOB`, got `{other}`"),
                    None,
                ));
            }
        };
        let default_len = if is_blob { 512 } else { 1000 };
        let session = self.state.session().await.map_err(DbError::into_mcp)?;
        let res = session
            .db()
            .read_lob_chunk(
                args.owner.as_deref(),
                &args.table_name,
                &args.column_name,
                &args.where_clause,
                args.params.as_deref().unwrap_or(&[]),
                args.offset.unwrap_or(1),
                args.length.unwrap_or(default_len),
                is_blob,
            )
            .await
            .map_err(DbError::into_mcp)?;
        Ok(text_result(res))
    }
}

#[tool_handler(name = "ora-mcp", version = "1.2.0")]
impl rmcp::ServerHandler for OraMcp {}

// ----------------------------------------------------------------------
// 参数类型（schemars 文档注释 = 参数描述，会进 JSON Schema）
// ----------------------------------------------------------------------

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ConnectionsListArgs {
    /// Case-insensitive substring filter on the connection name. Optional.
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ConnectArgs {
    /// The saved connection name to connect with.
    pub connection_name: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct AddConnectionArgs {
    /// A short unique name for the connection (kebab-case recommended).
    /// Derive from host/service when the user did not provide one.
    pub connection_name: String,
    /// Database username.
    pub user: String,
    /// Database password.
    pub password: String,
    /// Easy connect string: host[:port][/service] or host[:port]/sid:<SID>, e.g. dbhost.example.com:1521/ORCLPDB1.
    pub dsn: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DisconnectArgs {}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ConnectionStatsArgs {
    /// Optional connection name. If omitted, returns stats for the currently active database session.
    pub connection_name: Option<String>,
}

/// 单条查询返回行数上限。默认 200，上限 2000（保护 LLM 上下文窗口）。
const DEFAULT_MAX_ROWS: usize = 200;
const HARD_MAX_ROWS: usize = 2000;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct QueryArgs {
    /// The read-only SQL statement (SELECT or WITH).
    pub sql: String,
    /// Maximum number of rows to return (default 200, capped at 2000).
    pub max_rows: Option<usize>,
    /// Optional positional bind parameters (`:1`, `:2`, ...). Supports null, bool, number, string.
    pub params: Option<Vec<serde_json::Value>>,
    /// Optional query timeout in seconds (clamped to 1..=300).
    pub timeout_secs: Option<u64>,
}

impl QueryArgs {
    fn effective_max_rows(&self) -> usize {
        self.max_rows.unwrap_or(DEFAULT_MAX_ROWS).clamp(1, HARD_MAX_ROWS)
    }
}

/// CSV 导出行数上限：默认 100,000，硬上限 1,000,000。
const DEFAULT_EXPORT_MAX_ROWS: usize = 100_000;
const HARD_EXPORT_MAX_ROWS: usize = 1_000_000;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ExportCsvArgs {
    /// The read-only SQL statement (SELECT or WITH).
    pub sql: String,
    /// Required destination CSV file path explicitly chosen by the caller.
    pub file_path: String,
    /// Optional positional bind parameters (`:1`, `:2`, ...). Supports null, bool, number, string.
    pub params: Option<Vec<serde_json::Value>>,
    /// Maximum number of rows to export (default 100000, capped at 1000000).
    pub max_rows: Option<usize>,
    /// Whether to write a header row with column names (default true).
    pub header: Option<bool>,
    /// Single-byte ASCII field delimiter (default ","). Supports e.g. "\t", ";", "|".
    pub delimiter: Option<String>,
    /// Whether to overwrite an existing file (default false; returns an error if the file exists).
    pub overwrite: Option<bool>,
    /// Whether to prepend a UTF-8 BOM for Excel compatibility (default false).
    pub utf8_bom: Option<bool>,
    /// Optional query timeout in seconds (clamped to 1..=300).
    pub timeout_secs: Option<u64>,
}

impl ExportCsvArgs {
    fn effective_max_rows(&self) -> usize {
        self.max_rows
            .unwrap_or(DEFAULT_EXPORT_MAX_ROWS)
            .clamp(1, HARD_EXPORT_MAX_ROWS)
    }

    fn effective_delimiter(&self) -> Result<u8, McpError> {
        let Some(raw) = self.delimiter.as_deref() else {
            return Ok(b',');
        };
        let bytes = raw.as_bytes();
        if bytes.len() != 1 || !bytes[0].is_ascii() || matches!(bytes[0], b'\r' | b'\n' | b'"' | 0) {
            return Err(McpError::invalid_params(
                format!("invalid CSV delimiter `{raw}`: must be a single ASCII character other than quote, newline, or NUL"),
                None,
            ));
        }
        Ok(bytes[0])
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ExecuteSqlArgs {
    /// The statement to execute: DDL, DML, or an anonymous PLSQL block.
    pub sql: String,
    /// If true and executing a PL/SQL block, enable and drain `DBMS_OUTPUT` lines (default false).
    pub capture_output: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ExecuteSqlFileArgs {
    /// Absolute or relative path to the .sql file to execute.
    pub file_path: String,
    /// Whether to stop execution immediately when a statement fails (default true).
    pub stop_on_error: Option<bool>,
    /// If true, only parse and preview statements without executing them (default false).
    pub dry_run: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ListObjectsArgs {
    /// One of TABLE, VIEW, PROCEDURE, FUNCTION, SEQUENCE, PACKAGE, PACKAGE BODY, TRIGGER, INDEX, TYPE, SYNONYM, MATERIALIZED VIEW. Optional (all types).
    pub object_type: Option<String>,
    /// SQL LIKE pattern on the object name, e.g. `EMP%`. Default matches everything.
    pub filter: Option<String>,
    /// Optional owner schema. When provided, queries `ALL_OBJECTS` instead of `USER_OBJECTS`.
    pub owner: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DescribeTableArgs {
    /// The table or view name to describe.
    pub table_name: String,
    /// Optional owner schema; defaults to the current user.
    pub owner: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct TableScopeArgs {
    /// Optional table name filter.
    pub table_name: Option<String>,
    /// Optional owner schema; defaults to the current user.
    pub owner: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SearchSourceArgs {
    /// Case-insensitive substring to search for in PL/SQL source lines.
    pub keyword: String,
    /// Optional owner schema; defaults to the current user (`USER_SOURCE`).
    pub owner: Option<String>,
    /// Optional object name filter (exact match, uppercased).
    pub object_name: Option<String>,
    /// Maximum matching lines to return (default 100, capped at 2000).
    pub max_rows: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ReadLobChunkArgs {
    /// Table name containing the LOB column (unqualified identifier).
    pub table_name: String,
    /// LOB column name to read.
    pub column_name: String,
    /// Required SQL WHERE condition selecting the target row (e.g. `id = :1`). Must not contain `;`.
    pub where_clause: String,
    /// Optional positional bind parameters (`:1`, `:2`, ...) for `where_clause`.
    pub params: Option<Vec<serde_json::Value>>,
    /// Optional owner schema; defaults to the current user.
    pub owner: Option<String>,
    /// 1-based start offset in chars (CLOB) or bytes (BLOB). Default 1.
    pub offset: Option<usize>,
    /// Chunk length: default/max 1000 chars for CLOB, 512 bytes for BLOB.
    pub length: Option<usize>,
    /// LOB type: `CLOB` (default) or `BLOB`.
    pub kind: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GetDdlArgs {
    /// One of TABLE, VIEW, PROCEDURE, FUNCTION, SEQUENCE, PACKAGE, PACKAGE BODY, TRIGGER, INDEX, TYPE, SYNONYM, MATERIALIZED VIEW.
    pub object_type: String,
    /// The object name.
    pub object_name: String,
    /// Owner schema; defaults to the current user.
    pub owner: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ExplainPlanArgs {
    /// The SQL statement to explain (used with EXPLAIN PLAN when `sql_id` is omitted).
    pub sql: Option<String>,
    /// Optional Oracle SQL_ID to inspect actual runtime plan via `DBMS_XPLAN.DISPLAY_CURSOR`.
    pub sql_id: Option<String>,
    /// DBMS_XPLAN display format: BASIC, TYPICAL, ALL or SERIAL. Default ALL.
    pub format: Option<String>,
}

impl ExplainPlanArgs {
    fn effective_format(&self) -> String {
        let f = self
            .format
            .clone()
            .unwrap_or_else(|| "ALL".to_string())
            .to_ascii_uppercase();
        if matches!(f.as_str(), "BASIC" | "TYPICAL" | "ALL" | "SERIAL") {
            f
        } else {
            "ALL".to_string()
        }
    }
}

// ----------------------------------------------------------------------
// 小工具函数
// ----------------------------------------------------------------------

/// 统一以 JSON 文本内容返回（对 LLM 最易读、也带结构）。
fn text_result(v: serde_json::Value) -> CallToolResult {
    CallToolResult::success(vec![rmcp::model::ContentBlock::text(v.to_string())])
}

fn query_result_json(r: &crate::db::QueryResult) -> CallToolResult {
    let text = serde_json::to_string(r).unwrap_or_else(|e| {
        json!({ "error": format!("serialize query result: {e}") }).to_string()
    });
    CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)])
}

/// 惰性单行流式格式化包装器（零堆分配，避免在非目标日志级别下提前分配 String）：
/// 1. 只有当 tracing 真正需要将该字段格式化输出时，Display::fmt 才会执行；
/// 2. 格式化过程零堆分配（直接向 Formatter 流式写入，无中间 Vec 或 String 分配）；
/// 3. 若当前日志级别被过滤，本包装器仅为栈上两个指针，开销为 0。
#[derive(Clone, Copy)]
pub struct OneLine<'a>(pub &'a str, pub usize);

impl<'a> std::fmt::Display for OneLine<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (s, max) = (self.0, self.1);
        let mut written = 0;
        let mut has_pending_space = false;

        for c in s.trim().chars() {
            if c.is_whitespace() {
                if written > 0 {
                    has_pending_space = true;
                }
            } else {
                if has_pending_space {
                    if written + 1 > max {
                        return f.write_str("...");
                    }
                    f.write_str(" ")?;
                    written += 1;
                    has_pending_space = false;
                }
                if written + c.len_utf8() > max {
                    return f.write_str("...");
                }
                write!(f, "{c}")?;
                written += c.len_utf8();
            }
        }
        Ok(())
    }
}

use crate::config::env_suffix;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_one_line_formatting() {
        let sql = "   SELECT   *   \n  FROM \t  dual   WHERE 1=1  ";
        let formatted = format!("{}", OneLine(sql, 50));
        assert_eq!(formatted, "SELECT * FROM dual WHERE 1=1");

        let truncated = format!("{}", OneLine(sql, 15));
        assert_eq!(truncated, "SELECT * FROM d...");
    }
}
