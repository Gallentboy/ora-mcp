//! 数据库访问层：对 `ora_async` 驱动的 deadpool 连接池封装。
//!
//! 这是全项目唯一 import 驱动的模块；工具层只依赖本模块的类型。
//!
//! 池化语义（deadpool managed）：
//! - `create` = `Conn::connect(opts)`；`recycle` = `conn.ping()` 健康检查
//! - 每次工具调用从池里借一条连接（`pool.get()`），用完自动归还
//! - 断掉的连接在归还时被 ping 拒绝、丢弃，下次 get 自动重建——单条坏连接不再废掉整个会话
//! - 并发工具调用各借各的连接，不再互相阻塞（TTC 单连接串行的时代过去了）
//!
//! 驱动约束（源自适配报告，以 vendor 源码为准）：
//! - 连接串仅支持 easy connect（host[:port]/service），不支持 TNS 别名
//! - `QueryResult` 排他借用连接；截断/出错路径必须显式 `close()`，防 ORA-01000
//! - 自动提交默认关：DML/PLSQL 无显式事务时在**借出的那条连接上**显式 `commit()`
//! - OUT 参数经 `exec_with_outputs_ref` 回读（支持 `DBMS_OUTPUT` 捕获）

use deadpool::managed::{Manager, Metrics, Pool, RecycleError, RecycleResult};
use ora_async::Queryable as _;
use serde::Serialize;
use serde_json::{Value, json};

use crate::error::DbError;

/// 每个数据源的池大小上限。
const POOL_MAX_SIZE: usize = 8;

/// 断线自动重连的最大尝试次数（含首次；池里可能积压多条死连接）。
const WIRE_RETRY_ATTEMPTS: usize = 3;

/// 心跳默认间隔（秒）。防火墙/服务器空闲超时通常在分钟级，60s 一拍足够保活，
/// 开销为一次协议往返。可用环境变量 ORA_MCP_HEARTBEAT_SECS 覆盖（下限 5s）。
const HEARTBEAT_INTERVAL_SECS: u64 = 60;

fn heartbeat_interval() -> std::time::Duration {
    let secs = std::env::var("ORA_MCP_HEARTBEAT_SECS")
        .or_else(|_| std::env::var("SQLCL_MCP_HEARTBEAT_SECS"))
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|s| *s >= 5)
        .unwrap_or(HEARTBEAT_INTERVAL_SECS);
    std::time::Duration::from_secs(secs)
}

/// 事务连接借用守卫：除非调用方显式取出并放回 `tx_conn`，
/// 否则在 drop（超时/断线/取消/panic）时销毁连接并将 `in_tx_flag` 置 `false`。
struct TxConnDropGuard<'a> {
    conn: Option<deadpool::managed::Object<ConnManager>>,
    in_tx_flag: &'a std::sync::atomic::AtomicBool,
}

impl Drop for TxConnDropGuard<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let _raw = deadpool::managed::Object::take(conn);
            self.in_tx_flag
                .store(false, std::sync::atomic::Ordering::Release);
        }
    }
}

/// deadpool 管理器：建连 + ping 回收。
struct ConnManager {
    opts: ora_async::Opts,
}

impl Manager for ConnManager {
    type Type = ora_async::Conn;
    type Error = ora_async::Error;

    async fn create(&self) -> Result<Self::Type, Self::Error> {
        ora_async::Conn::connect(self.opts.clone()).await
    }

    async fn recycle(
        &self,
        conn: &mut Self::Type,
        _metrics: &Metrics,
    ) -> RecycleResult<Self::Error> {
        conn.ping().await.map_err(RecycleError::Backend)
    }
}

/// 查询结果：列元数据 + 行数据（已转为 JSON 值）。
#[derive(Debug, Serialize)]
pub struct QueryResult {
    pub columns: Vec<ColumnInfo>,
    pub rows: Vec<Vec<Value>>,
    pub row_count: usize,
    /// 达到 max_rows 上限被截断时为 true，提示 LLM 加过滤条件或分页。
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct ColumnInfo {
    pub name: String,
    /// Oracle 线缆类型名（Number/Varchar2/...，来自 TnsType Debug）。
    pub type_name: String,
}

/// 写操作（DDL/DML/PLSQL）执行结果。
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecOutcome {
    /// CREATE/DROP/ALTER 等 DDL。
    DdlOk,
    /// INSERT/UPDATE/DELETE/MERGE（无显式事务时已提交）。
    RowsAffected { count: u64 },
    /// 匿名 PLSQL 块（无显式事务时已提交）。
    /// `capture_output: true` 时尝试经 `DBMS_OUTPUT.GET_LINE` 读取缓冲（最多 500 行）。
    Plsql {
        dbms_output: Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        implicit_rows: Vec<Value>,
    },
}

/// 单元格文本/二进制的截断上限（保护 LLM 上下文窗口）。
const CELL_TEXT_MAX: usize = 4000;
const CELL_BINARY_MAX: usize = 512;

/// 一个数据源的连接池。
///
/// `Clone` 是廉价的（Pool 内部是 Arc）；借还并发安全。
#[derive(Clone)]
pub struct Db {
    pool: Pool<ConnManager>,
    /// 显式事务占用的专属连接；为 Some 时 execute 不自动提交，query 也在此连接上读取未提交变更。
    tx_conn: std::sync::Arc<tokio::sync::Mutex<Option<deadpool::managed::Object<ConnManager>>>>,
    /// 无锁事务状态镜像，供 `sessions_list` 等只读路径读取而不阻塞于 `tx_conn` 锁。
    in_tx_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// 目标库是否支持 SQL BOOLEAN 绑定（Oracle 23c+ 为 true；11g–21c 回退为 1/0 整数）。
    supports_sql_bool: bool,
}

impl Db {
    /// 建立连接池并探测数据库 banner。
    ///
    /// 立即借出一条连接完成真实建连（凭据/网络错误在此暴露），
    /// 借出的对象 drop 后自动归还池中复用。
    pub async fn connect(
        user: &str,
        password: &str,
        dsn: &str,
    ) -> Result<(Self, String), DbError> {
        let (host, port, target) = parse_dsn(dsn)?;
        let client_info = ora_async::ClientInfo {
            program_name: "ora-mcp".to_string(),
            driver_name: format!("ora-mcp/{}", env!("CARGO_PKG_VERSION")),
            ..Default::default()
        };
        let mut builder = ora_async::Opts::builder()
            .host(host)
            .port(port)
            .username(user)
            .password(password)
            .client_info(client_info)
            .connect_timeout(std::time::Duration::from_secs(15));
        match target {
            Some(DsnTarget::Service(svc)) => builder = builder.service_name(svc),
            Some(DsnTarget::Sid(sid)) => builder = builder.sid(sid),
            None => {}
        }
        let pool = Pool::builder(ConnManager {
            opts: builder.build(),
        })
        .max_size(POOL_MAX_SIZE)
        .build()
        .map_err(|e| DbError::Connect(format!("connection pool build failed: {e}")))?;

        let mut db = Self {
            pool,
            tx_conn: std::sync::Arc::new(tokio::sync::Mutex::new(None)),
            in_tx_flag: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            supports_sql_bool: false,
        };
        let (banner, major) = db.fetch_banner_and_major().await?;
        db.supports_sql_bool = if major > 0 {
            major >= 23
        } else {
            banner_supports_sql_bool(&banner)
        };
        spawn_heartbeat(db.pool.clone());
        Ok((db, banner))
    }

    /// 开启显式事务（独占一条连接，直到 commit/rollback 或断开连接）。
    pub async fn begin_tx(&self) -> Result<(), DbError> {
        let mut guard = self.tx_conn.lock().await;
        if guard.is_some() {
            return Err(DbError::Sql(
                "a transaction is already active; call `commit` or `rollback` first".into(),
            ));
        }
        let conn = self.checkout_raw().await.map_err(db_error_from)?;
        *guard = Some(conn);
        self.in_tx_flag
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// 提交当前显式事务并归还连接至池；若提交失败或取消则直接销毁连接，避免脏事务回池。
    pub async fn commit_tx(&self) -> Result<(), DbError> {
        let mut guard = self.tx_conn.lock().await;
        let Some(conn) = guard.take() else {
            self.in_tx_flag
                .store(false, std::sync::atomic::Ordering::Release);
            return Err(DbError::Sql(
                "no active transaction; call `begin_tx` first".into(),
            ));
        };
        let mut tx_guard = TxConnDropGuard {
            conn: Some(conn),
            in_tx_flag: &self.in_tx_flag,
        };
        let res = if let Some(conn_ref) = tx_guard.conn.as_mut() {
            conn_ref.commit().await.map_err(db_error_from)
        } else {
            Ok(())
        };
        if res.is_ok() {
            let _ok_conn = tx_guard.conn.take();
        }
        drop(tx_guard);
        self.in_tx_flag
            .store(false, std::sync::atomic::Ordering::Release);
        res
    }

    /// 回滚当前显式事务并归还连接至池；若回滚失败或取消则直接销毁连接，避免脏事务回池。
    pub async fn rollback_tx(&self) -> Result<(), DbError> {
        let mut guard = self.tx_conn.lock().await;
        let Some(conn) = guard.take() else {
            self.in_tx_flag
                .store(false, std::sync::atomic::Ordering::Release);
            return Err(DbError::Sql(
                "no active transaction; call `begin_tx` first".into(),
            ));
        };
        let mut tx_guard = TxConnDropGuard {
            conn: Some(conn),
            in_tx_flag: &self.in_tx_flag,
        };
        let res = if let Some(conn_ref) = tx_guard.conn.as_mut() {
            conn_ref.rollback().await.map_err(db_error_from)
        } else {
            Ok(())
        };
        if res.is_ok() {
            let _ok_conn = tx_guard.conn.take();
        }
        drop(tx_guard);
        self.in_tx_flag
            .store(false, std::sync::atomic::Ordering::Release);
        res
    }

    /// 当前会话是否处于显式事务中（无锁读取）。
    #[inline]
    pub fn in_tx(&self) -> bool {
        self.in_tx_flag.load(std::sync::atomic::Ordering::Acquire)
    }

    /// 对连接池借出一条连接进行协议级 ping 测活。
    pub async fn ping(&self) -> Result<(), DbError> {
        let mut conn = self.checkout_raw().await.map_err(db_error_from)?;
        conn.ping().await.map_err(db_error_from)
    }

    async fn fetch_banner_and_major(&self) -> Result<(String, u32), DbError> {
        // 优先复用驱动建连阶段已探测到的 banner 与二进制版本号，banner 为空时再回退查询 v$version
        let (banner, major) = self
            .retry_on_wire(|| {
                Box::pin(async {
                    let mut conn = self.checkout_raw().await?;
                    let major = conn.db_version_major();
                    let cached = conn.db_version_banner();
                    if !cached.is_empty() {
                        return Ok((Some(cached.to_string()), major));
                    }
                    let queried = conn
                        .query_first("SELECT banner FROM v$version WHERE ROWNUM = 1")
                        .await
                        .ok()
                        .flatten()
                        .and_then(|row| row.get::<String>(0).ok());
                    Ok((queried, major))
                })
            })
            .await?;
        Ok((
            banner.unwrap_or_else(|| "unknown (no v$ privileges or non-CDB)".to_string()),
            major,
        ))
    }

    /// 从池里借一条连接（deadpool Object，drop 归还 + ping 回收）。
    /// 错误类型对齐驱动（包成 Io），让 retry_on_wire 与终态分类统一处理。
    async fn checkout_raw(
        &self,
    ) -> Result<deadpool::managed::Object<ConnManager>, ora_async::Error> {
        self.pool.get().await.map_err(|e| {
            ora_async::Error::Io(std::io::Error::other(format!(
                "connection pool: {e} (database unreachable or credentials rejected)"
            )))
        })
    }

    /// 断线自动重连：每次尝试各自借连接执行；传输层断线（Io/Protocol）
    /// 丢弃换新连接重试，最多 [WIRE_RETRY_ATTEMPTS] 次（池中可能积压多条
    /// 被闲置掐死的连接，一次重试未必清完），重试仍失败才把错误抛给 LLM。
    /// 服务器错误（ORA-xxx）/认证错误是确定性失败，不重试。
    // needless_lifetimes 在此为误报：'a 承载闭包返回 future 对捕获的借用，
    // 省略后 impl-trait 参数位置的 '_ 无处绑定（E0106）
    #[allow(clippy::needless_lifetimes)]
    async fn retry_on_wire<'a, T>(
        &'a self,
        mut attempt: impl FnMut() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T, ora_async::Error>> + Send + 'a>,
        >,
    ) -> Result<T, DbError> {
        for i in 1..=WIRE_RETRY_ATTEMPTS {
            match attempt().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    if is_broken_wire(&e) && i < WIRE_RETRY_ATTEMPTS {
                        tracing::warn!(
                            "连接中断（{e}），丢弃换新连接重试 {}/{}",
                            i,
                            WIRE_RETRY_ATTEMPTS - 1
                        );
                        continue;
                    }
                    return Err(db_error_from(e));
                }
            }
        }
        // 逻辑不可达：最后一次尝试必走 return 分支
        Err(DbError::Sql("retry loop exhausted".into()))
    }

    /// 执行只读查询（SELECT/WITH，双保险再查一次首词）。
    pub async fn query(&self, sql: &str, max_rows: usize) -> Result<QueryResult, DbError> {
        self.query_with_options(sql, max_rows, &[], None).await
    }

    /// 执行只读查询，支持可选位置绑定参数（`:1`, `:2`, ...）与超时保护（秒）。
    /// 超时取消时会丢弃可能处于半截协议状态的连接，防止脏连接回池或留在 `tx_conn` 中。
    pub async fn query_with_options(
        &self,
        sql: &str,
        max_rows: usize,
        params: &[Value],
        timeout_secs: Option<u64>,
    ) -> Result<QueryResult, DbError> {
        require_readonly(sql)?;
        let bind_params: Vec<ora_async::BindParam> = params
            .iter()
            .map(|v| json_to_bind_param(v, self.supports_sql_bool))
            .collect::<Result<_, _>>()?;

        if let Some(secs) = timeout_secs {
            let clamped = secs.clamp(1, 300);
            let dur = std::time::Duration::from_secs(clamped);
            // 事务路径：与 run_query 一致直接加锁判态，超时销毁 tx_conn 并重置 in_tx_flag
            {
                let mut guard = self.tx_conn.lock().await;
                if let Some(conn) = guard.take() {
                    let mut tx_guard = TxConnDropGuard {
                        conn: Some(conn),
                        in_tx_flag: &self.in_tx_flag,
                    };
                    let res = if let Some(conn_ref) = tx_guard.conn.as_mut() {
                        tokio::time::timeout(
                            dur,
                            run_query_on_conn(conn_ref, sql, &bind_params, max_rows),
                        )
                        .await
                    } else {
                        return Err(DbError::Sql("transaction connection unavailable".into()));
                    };
                    match res {
                        Ok(Ok(qr)) => {
                            *guard = tx_guard.conn.take();
                            return Ok(qr);
                        }
                        Ok(Err(e)) => {
                            if !is_broken_wire(&e) {
                                *guard = tx_guard.conn.take();
                            }
                            return Err(db_error_from(e));
                        }
                        Err(_) => {
                            return Err(DbError::Sql(format!(
                                "query timed out after {clamped}s (transaction connection reset)"
                            )));
                        }
                    }
                }
            }

            // 非事务路径：借出连接后用 timeout 包裹；超时则 Object::take 销毁连接不归还池
            let mut conn = self.checkout_raw().await.map_err(db_error_from)?;
            match tokio::time::timeout(dur, run_query_on_conn(&mut conn, sql, &bind_params, max_rows))
                .await
            {
                Ok(res) => res.map_err(db_error_from),
                Err(_) => {
                    let _raw = deadpool::managed::Object::take(conn);
                    Err(DbError::Sql(format!(
                        "query timed out after {clamped}s (connection discarded)"
                    )))
                }
            }
        } else {
            self.run_query(sql, bind_params, max_rows).await
        }
    }

    /// 执行写操作：DDL / DML / 匿名 PLSQL 块（成功后提交）。
    ///
    /// 断线重试只覆盖**语句阶段**——未提交事务会随断线被服务器回滚，重发安全。
    /// **提交阶段**断线不自动重试：提交可能已生效，盲目重发会重复执行；
    /// 此时返回"提交状态未知"错误，让 LLM/用户重新查询确认。
    pub async fn execute(&self, sql: &str) -> Result<ExecOutcome, DbError> {
        self.execute_with_options(sql, false).await.map(|(o, _)| o)
    }

    /// 执行写操作并原子返回 `(ExecOutcome, committed)`；
    /// `capture_output = true` 且为 PL/SQL 块时自动开启并读取 `DBMS_OUTPUT` 缓冲。
    pub async fn execute_with_options(
        &self,
        sql: &str,
        capture_output: bool,
    ) -> Result<(ExecOutcome, bool), DbError> {
        if is_readonly_stmt(sql) {
            return Err(DbError::Sql(
                "read-only statement: use the `query` tool for SELECT/WITH".into(),
            ));
        }

        let is_plsql = {
            let w = first_word(sql);
            w.eq_ignore_ascii_case("BEGIN") || w.eq_ignore_ascii_case("DECLARE")
        };
        let want_output = capture_output && is_plsql;

        // 若处于显式事务中：在事务专属连接上执行且不自动提交，也不做断线重试；
        // 若遇传输层断线、取消或 panic，由 TxConnDropGuard 销毁连接并重置 in_tx_flag。
        {
            let mut guard = self.tx_conn.lock().await;
            if let Some(conn) = guard.take() {
                let mut tx_guard = TxConnDropGuard {
                    conn: Some(conn),
                    in_tx_flag: &self.in_tx_flag,
                };
                let Some(conn_ref) = tx_guard.conn.as_mut() else {
                    return Err(DbError::Sql("transaction connection unavailable".into()));
                };
                if want_output {
                    let _ = conn_ref.exec("BEGIN DBMS_OUTPUT.ENABLE(NULL); END;").await;
                }
                let mut rs = match conn_ref.query(sql).await {
                    Ok(rs) => rs,
                    Err(e) => {
                        if !is_broken_wire(&e) {
                            *guard = tx_guard.conn.take();
                        }
                        return Err(db_error_from(e));
                    }
                };
                let affected = rs.rows_affected();
                let implicit_rows = if rs.has_implicit() {
                    drain_implicit_results(&mut rs, 200).await
                } else {
                    Vec::new()
                };
                let _ = rs.close().await;
                let dbms_output = if want_output {
                    drain_dbms_output(conn_ref, 500).await
                } else {
                    Vec::new()
                };
                *guard = tx_guard.conn.take();
                drop(guard);
                if let Some(unit) = extract_program_unit_name(sql) {
                    let errors = self.fetch_object_errors(&unit).await?;
                    if !errors.is_empty() {
                        return Err(DbError::Compile(errors));
                    }
                }
                return Ok((
                    classify_exec_with_outputs(sql, affected, dbms_output, implicit_rows),
                    false,
                ));
            }
        }

        // Ok(Ok((n, out, implicit))) = 语句+提交成功；Ok(Err(msg)) = 提交阶段失败（终态，不重试）；
        // Err(e) = 语句阶段失败（断线则换连接重试）
        let outcome = self
            .retry_on_wire(|| {
                Box::pin(async {
                    let mut conn = self.checkout_raw().await?;
                    if want_output {
                        let _ = conn.exec("BEGIN DBMS_OUTPUT.ENABLE(NULL); END;").await;
                    }
                    // query() 当万能入口：列空 = 非查询语句，rows_affected() 有效
                    let mut rs = conn.query(sql).await?;
                    let affected = rs.rows_affected();
                    let implicit_rows = if rs.has_implicit() {
                        drain_implicit_results(&mut rs, 200).await
                    } else {
                        Vec::new()
                    };
                    let _ = rs.close().await;
                    let dbms_output = if want_output {
                        drain_dbms_output(&mut conn, 500).await
                    } else {
                        Vec::new()
                    };
                    // 驱动默认不自动提交：DML/PLSQL 显式提交，DDL 隐式提交、再 commit 无害
                    match conn.commit().await {
                        Ok(()) => Ok(Ok((affected, dbms_output, implicit_rows))),
                        Err(e) => Ok(Err(e.to_string())),
                    }
                })
            })
            .await?;

        let (affected, dbms_output, implicit_rows) = match outcome {
            Ok(tuple) => tuple,
            Err(commit_err) => {
                return Err(DbError::Sql(format!(
                    "语句已执行，但提交阶段连接中断（{commit_err}）。\
                     提交状态未知：请重新查询确认数据，必要时手动重做"
                )))
            }
        };

        // CREATE OR REPLACE 程序单元：精准检查当前编译对象的 USER_ERRORS/ALL_ERRORS 状态
        if let Some(unit) = extract_program_unit_name(sql) {
            let errors = self.fetch_object_errors(&unit).await?;
            if !errors.is_empty() {
                return Err(DbError::Compile(errors));
            }
        }

        Ok((
            classify_exec_with_outputs(sql, affected, dbms_output, implicit_rows),
            true,
        ))
    }

    /// 列出 schema 对象（user_objects / all_objects），filter 为 LIKE 模式（绑定参数防注入）。
    pub async fn list_objects(
        &self,
        types: &[&str],
        filter: &str,
        owner: Option<&str>,
    ) -> Result<QueryResult, DbError> {
        let owner_upper = owner
            .map(|o| o.trim().to_ascii_uppercase())
            .filter(|o| !o.is_empty());
        let mut sql = String::with_capacity(160 + types.len() * 20);
        if owner_upper.is_some() {
            sql.push_str(
                "SELECT object_name, object_type, status FROM all_objects WHERE owner = :1 AND object_type IN (",
            );
        } else {
            sql.push_str(
                "SELECT object_name, object_type, status FROM user_objects WHERE object_type IN (",
            );
        }
        for (i, t) in types.iter().enumerate() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push('\'');
            sql.push_str(t);
            sql.push('\'');
        }
        let params = if let Some(o) = owner_upper {
            sql.push_str(") AND object_name LIKE :2 ORDER BY object_type, object_name");
            vec![
                ora_async::BindParam::input(ora_async::BindValue::Text(o)),
                ora_async::BindParam::input(ora_async::BindValue::Text(filter.to_string())),
            ]
        } else {
            sql.push_str(") AND object_name LIKE :1 ORDER BY object_type, object_name");
            vec![ora_async::BindParam::input(ora_async::BindValue::Text(
                filter.to_string(),
            ))]
        };
        self.run_query(&sql, params, 500).await
    }

    /// 结构化描述表/视图（列定义、注释、约束、估算行数）。
    pub async fn describe_table(
        &self,
        table_name: &str,
        owner: Option<&str>,
    ) -> Result<serde_json::Value, DbError> {
        use ora_async::{BindParam, BindValue};
        let tbl = table_name.trim().to_ascii_uppercase();
        let owner_upper = owner
            .map(|o| o.trim().to_ascii_uppercase())
            .filter(|o| !o.is_empty());

        let (cols_sql, cols_params) = if let Some(ref o) = owner_upper {
            (
                "SELECT c.column_id, c.column_name, c.data_type, c.data_length, \
                        c.data_precision, c.data_scale, c.nullable, c.data_default, \
                        cm.comments \
                 FROM all_tab_columns c \
                 LEFT JOIN all_col_comments cm \
                   ON cm.owner = c.owner AND cm.table_name = c.table_name AND cm.column_name = c.column_name \
                 WHERE c.owner = :1 AND c.table_name = :2 \
                 ORDER BY c.column_id",
                vec![
                    BindParam::input(BindValue::Text(o.clone())),
                    BindParam::input(BindValue::Text(tbl.clone())),
                ],
            )
        } else {
            (
                "SELECT c.column_id, c.column_name, c.data_type, c.data_length, \
                        c.data_precision, c.data_scale, c.nullable, c.data_default, \
                        cm.comments \
                 FROM user_tab_columns c \
                 LEFT JOIN user_col_comments cm \
                   ON cm.table_name = c.table_name AND cm.column_name = c.column_name \
                 WHERE c.table_name = :1 \
                 ORDER BY c.column_id",
                vec![BindParam::input(BindValue::Text(tbl.clone()))],
            )
        };
        let (cons_sql, cons_params) = if let Some(ref o) = owner_upper {
            (
                "SELECT con.constraint_name, con.constraint_type, cc.column_name, \
                        cc.position, con.r_owner, con.r_constraint_name, con.status \
                 FROM all_constraints con \
                 JOIN all_cons_columns cc \
                   ON cc.owner = con.owner AND cc.constraint_name = con.constraint_name \
                 WHERE con.owner = :1 AND con.table_name = :2 \
                   AND con.constraint_type IN ('P', 'U', 'R', 'C') \
                 ORDER BY con.constraint_type, con.constraint_name, cc.position",
                vec![
                    BindParam::input(BindValue::Text(o.clone())),
                    BindParam::input(BindValue::Text(tbl.clone())),
                ],
            )
        } else {
            (
                "SELECT con.constraint_name, con.constraint_type, cc.column_name, \
                        cc.position, con.r_owner, con.r_constraint_name, con.status \
                 FROM user_constraints con \
                 JOIN user_cons_columns cc \
                   ON cc.constraint_name = con.constraint_name \
                 WHERE con.table_name = :1 \
                   AND con.constraint_type IN ('P', 'U', 'R', 'C') \
                 ORDER BY con.constraint_type, con.constraint_name, cc.position",
                vec![BindParam::input(BindValue::Text(tbl.clone()))],
            )
        };

        let (stats_sql, stats_params) = if let Some(ref o) = owner_upper {
            (
                "SELECT num_rows, last_analyzed FROM all_tables WHERE owner = :1 AND table_name = :2",
                vec![
                    BindParam::input(BindValue::Text(o.clone())),
                    BindParam::input(BindValue::Text(tbl.clone())),
                ],
            )
        } else {
            (
                "SELECT num_rows, last_analyzed FROM user_tables WHERE table_name = :1",
                vec![BindParam::input(BindValue::Text(tbl.clone()))],
            )
        };

        let (columns_res, constraints_res, stats_res) = if self.in_tx() {
            let c = self.run_query(cols_sql, cols_params, 1000).await;
            let k = self.run_query(cons_sql, cons_params, 500).await;
            let s = self.run_query(stats_sql, stats_params, 1).await;
            (c, k, s)
        } else {
            tokio::join!(
                self.run_query(cols_sql, cols_params, 1000),
                self.run_query(cons_sql, cons_params, 500),
                self.run_query(stats_sql, stats_params, 1),
            )
        };
        let columns = columns_res?;
        let constraints = constraints_res?;
        let table_stats = stats_res.ok();

        Ok(json!({
            "table_name": tbl,
            "owner": owner_upper,
            "columns": columns,
            "constraints": constraints,
            "stats": table_stats.and_then(|s| s.rows.into_iter().next()).map(|r| json!({
                "num_rows_estimate": r.first().cloned().unwrap_or(Value::Null),
                "last_analyzed": r.get(1).cloned().unwrap_or(Value::Null),
            })),
        }))
    }

    /// 取对象 DDL（DBMS_METADATA.GET_DDL，CLOB 会被驱动内联为 Text）。
    pub async fn get_ddl(
        &self,
        object_type: &str,
        object_name: &str,
        owner: Option<&str>,
    ) -> Result<String, DbError> {
        use ora_async::{BindParam, BindValue, OracleValue};
        let ddl_type = match object_type {
            "PACKAGE BODY" => "PACKAGE_BODY",
            "MATERIALIZED VIEW" => "MATERIALIZED_VIEW",
            other => other,
        };
        let obj_upper = object_name.trim().to_ascii_uppercase();
        let owner_upper = owner
            .map(|o| o.trim().to_ascii_uppercase())
            .filter(|o| !o.is_empty());
        let (sql, params) = match owner_upper {
            Some(o) => (
                "SELECT DBMS_METADATA.GET_DDL(:1, :2, :3) AS ddl FROM dual".to_string(),
                vec![
                    BindParam::input(BindValue::Text(ddl_type.to_string())),
                    BindParam::input(BindValue::Text(obj_upper)),
                    BindParam::input(BindValue::Text(o)),
                ],
            ),
            None => (
                "SELECT DBMS_METADATA.GET_DDL(:1, :2) AS ddl FROM dual".to_string(),
                vec![
                    BindParam::input(BindValue::Text(ddl_type.to_string())),
                    BindParam::input(BindValue::Text(obj_upper)),
                ],
            ),
        };
        // 只读查询：断线自动换连接重试（借用参数切片，零克隆）
        let ddl = self
            .retry_on_wire(|| {
                Box::pin(async {
                    let mut conn = self.checkout_raw().await?;
                    let mut rs = conn.query_with_params_ref(&sql, &params).await?;
                    let ddl = rs
                        .next_row()
                        .await?
                        .and_then(|row| row.take_values().into_iter().next())
                        .and_then(|v| match v {
                            OracleValue::Text(s) => Some(s),
                            OracleValue::Null => None,
                            other => Some(other.to_string()),
                        })
                        .unwrap_or_default();
                    let _ = rs.close().await;
                    Ok(ddl)
                })
            })
            .await?;
        Ok(ddl)
    }

    /// EXPLAIN PLAN FOR + DBMS_XPLAN.DISPLAY，返回格式化计划文本。
    /// format 已由 server 层校验（BASIC/TYPICAL/ALL/SERIAL）。
    pub async fn explain_plan(&self, sql: &str, format: &str) -> Result<String, DbError> {
        use ora_async::OracleValue;
        require_readonly(sql)?;

        let explain_sql = format!("EXPLAIN PLAN FOR {sql}");
        let display_sql =
            format!("SELECT * FROM TABLE(DBMS_XPLAN.DISPLAY(NULL, NULL, '{format}'))");
        // 整体断线重试安全：EXPLAIN PLAN 只写 PLAN_TABLE，重复执行无业务副作用
        let plan = self
            .retry_on_wire(|| {
                Box::pin(async {
                    let mut conn = self.checkout_raw().await?;
                    // EXPLAIN PLAN 是写 PLAN_TABLE 的 DML，语句本身可能很长，直接拼接
                    conn.exec(&explain_sql).await?;
                    conn.commit().await?;

                    let mut rs = conn.query(&display_sql).await?;
                    let mut lines = Vec::new();
                    while let Some(row) = rs.next_row().await? {
                        // 首列 PLAN_TABLE_OUTPUT
                        if let Some(v) = row.take_values().into_iter().next() {
                            match v {
                                OracleValue::Text(s) => lines.push(s),
                                OracleValue::Null => {}
                                other => lines.push(other.to_string()),
                            }
                        }
                    }
                    let _ = rs.close().await;
                    Ok(lines.join("\n"))
                })
            })
            .await?;
        Ok(plan)
    }

    /// 按 `sql_id` 通过 `DBMS_XPLAN.DISPLAY_CURSOR` 获取真实执行计划。
    pub async fn explain_cursor(&self, sql_id: &str, format: &str) -> Result<String, DbError> {
        use ora_async::{BindParam, BindValue, OracleValue};
        let id = sql_id.trim();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(DbError::Sql(format!("invalid sql_id `{sql_id}`")));
        }
        let params = vec![
            BindParam::input(BindValue::Text(id.to_string())),
            BindParam::input(BindValue::Text(format.to_string())),
        ];
        let plan = self
            .retry_on_wire(|| {
                Box::pin(async {
                    let mut conn = self.checkout_raw().await?;
                    let mut rs = conn
                        .query_with_params_ref(
                            "SELECT * FROM TABLE(DBMS_XPLAN.DISPLAY_CURSOR(:1, NULL, :2))",
                            &params,
                        )
                        .await?;
                    let mut lines = Vec::new();
                    while let Some(row) = rs.next_row().await? {
                        if let Some(v) = row.take_values().into_iter().next() {
                            match v {
                                OracleValue::Text(s) => lines.push(s),
                                OracleValue::Null => {}
                                other => lines.push(other.to_string()),
                            }
                        }
                    }
                    let _ = rs.close().await;
                    Ok(lines.join("\n"))
                })
            })
            .await?;
        Ok(plan)
    }

    /// 查询索引及有序索引列（支持按 `table_name` / `owner` 过滤）。
    pub async fn get_indexes(
        &self,
        table_name: Option<&str>,
        owner: Option<&str>,
    ) -> Result<QueryResult, DbError> {
        use ora_async::{BindParam, BindValue};
        let tbl = table_name
            .map(|t| t.trim().to_ascii_uppercase())
            .filter(|t| !t.is_empty());
        let own = owner
            .map(|o| o.trim().to_ascii_uppercase())
            .filter(|o| !o.is_empty());

        let (sql, params) = match (own, tbl) {
            (Some(o), Some(t)) => (
                "SELECT i.table_name, i.index_name, i.index_type, i.uniqueness, i.status, \
                        ic.column_position, ic.column_name, ic.descend \
                 FROM all_indexes i \
                 JOIN all_ind_columns ic \
                   ON ic.index_owner = i.owner AND ic.index_name = i.index_name \
                 WHERE i.owner = :1 AND i.table_name = :2 \
                 ORDER BY i.table_name, i.index_name, ic.column_position",
                vec![
                    BindParam::input(BindValue::Text(o)),
                    BindParam::input(BindValue::Text(t)),
                ],
            ),
            (Some(o), None) => (
                "SELECT i.table_name, i.index_name, i.index_type, i.uniqueness, i.status, \
                        ic.column_position, ic.column_name, ic.descend \
                 FROM all_indexes i \
                 JOIN all_ind_columns ic \
                   ON ic.index_owner = i.owner AND ic.index_name = i.index_name \
                 WHERE i.owner = :1 \
                 ORDER BY i.table_name, i.index_name, ic.column_position",
                vec![BindParam::input(BindValue::Text(o))],
            ),
            (None, Some(t)) => (
                "SELECT i.table_name, i.index_name, i.index_type, i.uniqueness, i.status, \
                        ic.column_position, ic.column_name, ic.descend \
                 FROM user_indexes i \
                 JOIN user_ind_columns ic ON ic.index_name = i.index_name \
                 WHERE i.table_name = :1 \
                 ORDER BY i.table_name, i.index_name, ic.column_position",
                vec![BindParam::input(BindValue::Text(t))],
            ),
            (None, None) => (
                "SELECT i.table_name, i.index_name, i.index_type, i.uniqueness, i.status, \
                        ic.column_position, ic.column_name, ic.descend \
                 FROM user_indexes i \
                 JOIN user_ind_columns ic ON ic.index_name = i.index_name \
                 ORDER BY i.table_name, i.index_name, ic.column_position",
                Vec::new(),
            ),
        };
        self.run_query(sql, params, 500).await
    }

    /// 查询外键引用关系（子表→父表）。
    pub async fn get_relationships(
        &self,
        table_name: Option<&str>,
        owner: Option<&str>,
    ) -> Result<QueryResult, DbError> {
        use ora_async::{BindParam, BindValue};
        let tbl = table_name
            .map(|t| t.trim().to_ascii_uppercase())
            .filter(|t| !t.is_empty());
        let own = owner
            .map(|o| o.trim().to_ascii_uppercase())
            .filter(|o| !o.is_empty());

        let (sql, params) = match (own, tbl) {
            (Some(o), Some(t)) => (
                "SELECT fk.owner, fk.table_name, fk.constraint_name, fkc.column_name, \
                        pk.owner AS ref_owner, pk.table_name AS ref_table, \
                        pk.constraint_name AS ref_constraint, pkc.column_name AS ref_column \
                 FROM all_constraints fk \
                 JOIN all_cons_columns fkc \
                   ON fkc.owner = fk.owner AND fkc.constraint_name = fk.constraint_name \
                 JOIN all_constraints pk \
                   ON pk.owner = fk.r_owner AND pk.constraint_name = fk.r_constraint_name \
                 JOIN all_cons_columns pkc \
                   ON pkc.owner = pk.owner AND pkc.constraint_name = pk.constraint_name \
                  AND pkc.position = fkc.position \
                 WHERE fk.constraint_type = 'R' \
                   AND ((fk.owner = :1 AND fk.table_name = :2) OR (pk.owner = :3 AND pk.table_name = :4)) \
                 ORDER BY fk.table_name, fk.constraint_name, fkc.position",
                vec![
                    BindParam::input(BindValue::Text(o.clone())),
                    BindParam::input(BindValue::Text(t.clone())),
                    BindParam::input(BindValue::Text(o)),
                    BindParam::input(BindValue::Text(t)),
                ],
            ),
            (Some(o), None) => (
                "SELECT fk.owner, fk.table_name, fk.constraint_name, fkc.column_name, \
                        pk.owner AS ref_owner, pk.table_name AS ref_table, \
                        pk.constraint_name AS ref_constraint, pkc.column_name AS ref_column \
                 FROM all_constraints fk \
                 JOIN all_cons_columns fkc \
                   ON fkc.owner = fk.owner AND fkc.constraint_name = fk.constraint_name \
                 JOIN all_constraints pk \
                   ON pk.owner = fk.r_owner AND pk.constraint_name = fk.r_constraint_name \
                 JOIN all_cons_columns pkc \
                   ON pkc.owner = pk.owner AND pkc.constraint_name = pk.constraint_name \
                  AND pkc.position = fkc.position \
                 WHERE fk.constraint_type = 'R' AND fk.owner = :1 \
                 ORDER BY fk.table_name, fk.constraint_name, fkc.position",
                vec![BindParam::input(BindValue::Text(o))],
            ),
            (None, Some(t)) => (
                "SELECT fk.table_name, fk.constraint_name, fkc.column_name, \
                        pk.table_name AS ref_table, pk.constraint_name AS ref_constraint, \
                        pkc.column_name AS ref_column \
                 FROM user_constraints fk \
                 JOIN user_cons_columns fkc ON fkc.constraint_name = fk.constraint_name \
                 JOIN user_constraints pk ON pk.constraint_name = fk.r_constraint_name \
                 JOIN user_cons_columns pkc \
                   ON pkc.constraint_name = pk.constraint_name AND pkc.position = fkc.position \
                 WHERE fk.constraint_type = 'R' \
                   AND (fk.table_name = :1 OR pk.table_name = :2) \
                 ORDER BY fk.table_name, fk.constraint_name, fkc.position",
                vec![
                    BindParam::input(BindValue::Text(t.clone())),
                    BindParam::input(BindValue::Text(t)),
                ],
            ),
            (None, None) => (
                "SELECT fk.table_name, fk.constraint_name, fkc.column_name, \
                        pk.table_name AS ref_table, pk.constraint_name AS ref_constraint, \
                        pkc.column_name AS ref_column \
                 FROM user_constraints fk \
                 JOIN user_cons_columns fkc ON fkc.constraint_name = fk.constraint_name \
                 JOIN user_constraints pk ON pk.constraint_name = fk.r_constraint_name \
                 JOIN user_cons_columns pkc \
                   ON pkc.constraint_name = pk.constraint_name AND pkc.position = fkc.position \
                 WHERE fk.constraint_type = 'R' \
                 ORDER BY fk.table_name, fk.constraint_name, fkc.position",
                Vec::new(),
            ),
        };
        self.run_query(sql, params, 500).await
    }

    /// 在 `USER_SOURCE` / `ALL_SOURCE` 中按关键字检索 PL/SQL 源码。
    pub async fn search_source(
        &self,
        keyword: &str,
        owner: Option<&str>,
        object_name: Option<&str>,
        max_rows: usize,
    ) -> Result<QueryResult, DbError> {
        use ora_async::{BindParam, BindValue};
        let pattern = format!("%{}%", keyword.to_uppercase());
        let own = owner
            .map(|o| o.trim().to_ascii_uppercase())
            .filter(|o| !o.is_empty());
        let obj = object_name
            .map(|n| n.trim().to_ascii_uppercase())
            .filter(|n| !n.is_empty());

        let (sql, params) = match (own, obj) {
            (Some(o), Some(n)) => (
                "SELECT owner, name, type, line, text FROM all_source \
                 WHERE owner = :1 AND name = :2 AND UPPER(text) LIKE :3 \
                 ORDER BY owner, name, type, line",
                vec![
                    BindParam::input(BindValue::Text(o)),
                    BindParam::input(BindValue::Text(n)),
                    BindParam::input(BindValue::Text(pattern)),
                ],
            ),
            (Some(o), None) => (
                "SELECT owner, name, type, line, text FROM all_source \
                 WHERE owner = :1 AND UPPER(text) LIKE :2 \
                 ORDER BY owner, name, type, line",
                vec![
                    BindParam::input(BindValue::Text(o)),
                    BindParam::input(BindValue::Text(pattern)),
                ],
            ),
            (None, Some(n)) => (
                "SELECT name, type, line, text FROM user_source \
                 WHERE name = :1 AND UPPER(text) LIKE :2 \
                 ORDER BY name, type, line",
                vec![
                    BindParam::input(BindValue::Text(n)),
                    BindParam::input(BindValue::Text(pattern)),
                ],
            ),
            (None, None) => (
                "SELECT name, type, line, text FROM user_source \
                 WHERE UPPER(text) LIKE :1 \
                 ORDER BY name, type, line",
                vec![BindParam::input(BindValue::Text(pattern))],
            ),
        };
        self.run_query(sql, params, max_rows).await
    }

    /// 数据库健康诊断：汇总无效对象、编译错误，以及（有权限时）锁等待与阻塞会话。
    pub async fn db_health_check(&self) -> Result<Value, DbError> {
        let invalid_sql = "SELECT object_name, object_type, last_ddl_time \
             FROM user_objects WHERE status = 'INVALID' \
             ORDER BY object_type, object_name";
        let err_sql = "SELECT name, type, line, position, text \
             FROM user_errors ORDER BY name, sequence";
        let lock_sql = "SELECT COUNT(*) FROM v$locked_object";
        let blk_sql = "SELECT sid, serial#, username, blocking_session, event, seconds_in_wait \
             FROM v$session WHERE blocking_session IS NOT NULL \
             ORDER BY seconds_in_wait DESC";

        let (inv_res, err_res, lock_res, blk_res) = if self.in_tx() {
            let a = self.run_query(invalid_sql, Vec::new(), 200).await;
            let b = self.run_query(err_sql, Vec::new(), 100).await;
            let c = self.run_query(lock_sql, Vec::new(), 1).await;
            let d = self.run_query(blk_sql, Vec::new(), 50).await;
            (a, b, c, d)
        } else {
            tokio::join!(
                self.run_query(invalid_sql, Vec::new(), 200),
                self.run_query(err_sql, Vec::new(), 100),
                self.run_query(lock_sql, Vec::new(), 1),
                self.run_query(blk_sql, Vec::new(), 50),
            )
        };

        let invalid_objects = inv_res?;
        let compile_errors = err_res?;
        let locked_objects = lock_res
            .ok()
            .and_then(|q| q.rows.into_iter().next())
            .and_then(|r| r.into_iter().next());
        let blocking_sessions = blk_res.ok();

        Ok(json!({
            "invalid_objects": invalid_objects,
            "compile_errors": compile_errors,
            "locked_object_count": locked_objects,
            "blocking_sessions": blocking_sessions,
        }))
    }

    /// 分页读取超长 CLOB/BLOB 字段（基于 `DBMS_LOB.GETLENGTH` + `DBMS_LOB.SUBSTR`）。
    /// `offset` 从 1 开始；CLOB 单次最多 1000 字符（UTF-8 四字节安全，避免 SQL `VARCHAR2` 4000 字节报 ORA-06502），
    /// BLOB 单次最多 512 字节（避免被 JSON 预览层再次截断）。
    #[allow(clippy::too_many_arguments)]
    pub async fn read_lob_chunk(
        &self,
        owner: Option<&str>,
        table_name: &str,
        column_name: &str,
        where_clause: &str,
        params: &[Value],
        offset: usize,
        length: usize,
        is_blob: bool,
    ) -> Result<Value, DbError> {
        let tbl = table_name.trim();
        let col = column_name.trim();
        if !is_valid_ident(tbl) {
            return Err(DbError::Sql(format!("invalid table_name `{table_name}`")));
        }
        if !is_valid_ident(col) {
            return Err(DbError::Sql(format!("invalid column_name `{column_name}`")));
        }
        let target_table = if let Some(o) = owner.map(str::trim).filter(|s| !s.is_empty()) {
            if !is_valid_ident(o) {
                return Err(DbError::Sql(format!("invalid owner `{o}`")));
            }
            format!("{o}.{tbl}")
        } else {
            tbl.to_string()
        };
        let cond = where_clause.trim();
        validate_lob_where_clause(cond)?;

        let eff_offset = offset.max(1);
        let max_len = if is_blob { CELL_BINARY_MAX } else { 1000 };
        let eff_len = length.clamp(1, max_len);

        let sql = format!(
            "SELECT DBMS_LOB.GETLENGTH({col}), DBMS_LOB.SUBSTR({col}, {eff_len}, {eff_offset}) \
             FROM {target_table} WHERE ({cond}) AND ROWNUM = 1"
        );
        let bind_params: Vec<ora_async::BindParam> = params
            .iter()
            .map(|v| json_to_bind_param(v, self.supports_sql_bool))
            .collect::<Result<_, _>>()?;
        let qr = self.run_query(&sql, bind_params, 1).await?;

        let Some(row) = qr.rows.into_iter().next() else {
            return Ok(json!({
                "found": false,
                "kind": if is_blob { "BLOB" } else { "CLOB" },
                "offset": eff_offset,
                "length": eff_len,
            }));
        };

        let total_length = row
            .first()
            .and_then(|v| match v {
                Value::Number(n) => n.as_u64(),
                Value::String(s) => s.parse::<u64>().ok(),
                _ => None,
            })
            .unwrap_or(0);
        let chunk_val = row.get(1).cloned().unwrap_or(Value::Null);
        let chunk_len = match &chunk_val {
            Value::String(s) if is_blob => (s.len() / 2) as u64,
            Value::String(s) => s.chars().count() as u64,
            _ => 0,
        };
        let consumed = (eff_offset as u64).saturating_sub(1).saturating_add(chunk_len);
        let has_more = chunk_len > 0 && consumed < total_length;

        Ok(json!({
            "found": true,
            "kind": if is_blob { "BLOB" } else { "CLOB" },
            "total_length": total_length,
            "offset": eff_offset,
            "returned_length": chunk_len,
            "has_more": has_more,
            "next_offset": has_more.then_some(eff_offset as u64 + chunk_len),
            "chunk": chunk_val,
        }))
    }

    /// 会话环境上下文。
    pub async fn session_info(&self) -> Result<SessionInfo, DbError> {
        let row = self
            .run_query(
                "SELECT USER, \
                        SYS_CONTEXT('USERENV','CURRENT_SCHEMA'), \
                        SYS_CONTEXT('USERENV','DB_NAME') \
                 FROM dual",
                Vec::new(),
                1,
            )
            .await?;
        let extract = |i: usize| -> String {
            row.rows
                .first()
                .and_then(|r| r.get(i))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        Ok(SessionInfo {
            username: extract(0),
            schema: extract(1),
            database: extract(2),
        })
    }

    /// 关闭整个池（活跃连接用完后丢弃，不再新建）。
    pub fn close(&self) {
        self.pool.close();
    }

    /// 通用查询执行（只读）：若处于显式事务中则在事务连接上执行（可见未提交变更），
    /// 否则借池连接并支持断线自动换新重试。
    async fn run_query(
        &self,
        sql: &str,
        params: Vec<ora_async::BindParam>,
        max_rows: usize,
    ) -> Result<QueryResult, DbError> {
        {
            let mut guard = self.tx_conn.lock().await;
            if let Some(conn) = guard.take() {
                let mut tx_guard = TxConnDropGuard {
                    conn: Some(conn),
                    in_tx_flag: &self.in_tx_flag,
                };
                let Some(conn_ref) = tx_guard.conn.as_mut() else {
                    return Err(DbError::Sql("transaction connection unavailable".into()));
                };
                let res = run_query_on_conn(conn_ref, sql, &params, max_rows).await;
                match res {
                    Ok(qr) => {
                        *guard = tx_guard.conn.take();
                        return Ok(qr);
                    }
                    Err(e) => {
                        if !is_broken_wire(&e) {
                            *guard = tx_guard.conn.take();
                        }
                        return Err(db_error_from(e));
                    }
                }
            }
        }
        let params_ref = &params;
        self.retry_on_wire(|| {
            Box::pin(async move {
                let mut conn = self.checkout_raw().await?;
                run_query_on_conn(&mut conn, sql, params_ref, max_rows).await
            })
        })
        .await
    }
}

async fn run_query_on_conn(
    conn: &mut ora_async::Conn,
    sql: &str,
    params: &[ora_async::BindParam],
    max_rows: usize,
) -> Result<QueryResult, ora_async::Error> {
    let mut rs = if params.is_empty() {
        conn.query(sql).await?
    } else {
        conn.query_with_params_ref(sql, params).await?
    };

    let columns = rs
        .columns()
        .iter()
        .map(|c| ColumnInfo {
            name: c.name.clone(),
            type_name: format!("{:?}", c.data_type),
        })
        .collect();

    let mut rows = Vec::with_capacity(max_rows.min(64));
    let mut truncated = false;
    loop {
        match rs.next_row().await {
            Ok(Some(row)) => {
                rows.push(
                    row.take_values()
                        .into_iter()
                        .map(value_to_json)
                        .collect::<Vec<_>>(),
                );
                if rows.len() >= max_rows {
                    truncated = true;
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                let _ = rs.close().await;
                return Err(e);
            }
        }
    }
    let _ = rs.close().await;

    Ok(QueryResult {
        row_count: rows.len(),
        columns,
        rows,
        truncated,
    })
}

/// CSV 导出选项（路径必须由调用方显式指定，不提供默认路径）。
pub struct CsvExportOptions<'a> {
    pub file_path: &'a str,
    pub max_rows: usize,
    pub header: bool,
    pub delimiter: u8,
    pub overwrite: bool,
    pub utf8_bom: bool,
    pub timeout_secs: Option<u64>,
}

/// CSV 导出结果摘要（不回传行数据，保护 LLM 上下文窗口）。
#[derive(Debug, Serialize)]
pub struct CsvExportResult {
    pub exported: bool,
    pub file_path: String,
    pub column_count: usize,
    pub columns: Vec<String>,
    pub row_count: usize,
    pub bytes_written: u64,
    pub truncated: bool,
    pub encoding: &'static str,
    pub utf8_bom: bool,
    pub delimiter: String,
    pub elapsed_ms: u128,
}

/// 临时文件守卫：除非显式 `disarm()`（rename 成功后），否则在 drop 时删除未完成的 `.part` 文件。
struct TempFileGuard {
    path: Option<std::path::PathBuf>,
}

impl TempFileGuard {
    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

static CSV_TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// RFC 4180 单字段写入：含分隔符、`"`、`\r`、`\n` 时以双引号包裹并将 `"` 转义为 `""`。
fn write_csv_field(out: &mut String, field: &str, delimiter: u8) {
    let needs_quote = field
        .bytes()
        .any(|b| b == delimiter || b == b'"' || b == b'\r' || b == b'\n');
    if !needs_quote {
        out.push_str(field);
        return;
    }
    out.push('"');
    for ch in field.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
}

/// 将 `OracleValue` 按完整精度/内容写入 CSV 行缓冲（不做 4000 字符截断）。
fn write_csv_value(out: &mut String, v: &ora_async::OracleValue, delimiter: u8) {
    use ora_async::OracleValue;
    use std::fmt::Write as _;
    match v {
        OracleValue::Null | OracleValue::Cursor(_) => {}
        OracleValue::Int(i) => {
            let _ = write!(out, "{i}");
        }
        OracleValue::Float(f) => {
            let _ = write!(out, "{f}");
        }
        OracleValue::Number(d) => {
            let _ = write!(out, "{d}");
        }
        OracleValue::Boolean(b) => {
            out.push_str(if *b { "true" } else { "false" });
        }
        OracleValue::Text(s) => write_csv_field(out, s, delimiter),
        OracleValue::Binary(b) => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.reserve(b.len() * 2);
            for &byte in b {
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
        OracleValue::Date(d) => {
            let _ = write!(out, "{d}");
        }
        OracleValue::Timestamp(t) => {
            let _ = write!(out, "{t}");
        }
        OracleValue::TimestampTz(t) => {
            let s = t.to_rfc3339();
            write_csv_field(out, &s, delimiter);
        }
    }
}

/// 校验输出路径并创建同目录唯一临时文件（默认不覆盖已存在文件）。
fn prepare_csv_temp_file(raw_path: &str, overwrite: bool) -> Result<(std::path::PathBuf, std::path::PathBuf, std::fs::File), DbError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(DbError::Sql("`file_path` must not be empty".into()));
    }
    if trimmed.contains('\0') {
        return Err(DbError::Sql("`file_path` must not contain null bytes".into()));
    }
    let target = std::path::PathBuf::from(trimmed);
    if target.is_dir() {
        return Err(DbError::Sql(format!(
            "`file_path` points to a directory: {trimmed}"
        )));
    }
    if target.exists() && !overwrite {
        return Err(DbError::Sql(format!(
            "output file already exists: {trimmed}. Pass a different `file_path` or set `overwrite: true`."
        )));
    }
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Err(DbError::Sql(format!(
            "parent directory does not exist: {}",
            parent.display()
        )));
    }
    let seq = CSV_TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut tmp_os = target.as_os_str().to_os_string();
    tmp_os.push(format!(".part.{}.{seq}", std::process::id()));
    let tmp_path = std::path::PathBuf::from(tmp_os);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| DbError::Sql(format!("failed to create temp file {}: {e}", tmp_path.display())))?;
    Ok((target, tmp_path, file))
}

async fn export_csv_on_conn(
    conn: &mut ora_async::Conn,
    sql: &str,
    params: &[ora_async::BindParam],
    writer: &mut std::io::BufWriter<std::fs::File>,
    opts: &CsvExportOptions<'_>,
) -> Result<(Vec<String>, usize, u64, bool), DbError> {
    use std::io::Write as _;

    let mut rs = if params.is_empty() {
        conn.query(sql).await.map_err(db_error_from)?
    } else {
        conn.query_with_params_ref(sql, params)
            .await
            .map_err(db_error_from)?
    };

    let columns: Vec<String> = rs.columns().iter().map(|c| c.name.clone()).collect();
    let mut bytes_written: u64 = 0;

    if opts.utf8_bom {
        const BOM: &[u8] = &[0xEF, 0xBB, 0xBF];
        if let Err(e) = writer.write_all(BOM) {
            let _ = rs.close().await;
            return Err(DbError::Sql(format!("failed to write CSV BOM: {e}")));
        }
        bytes_written += BOM.len() as u64;
    }

    let mut line_buf = String::with_capacity(256);
    if opts.header {
        for (idx, col) in columns.iter().enumerate() {
            if idx > 0 {
                line_buf.push(opts.delimiter as char);
            }
            write_csv_field(&mut line_buf, col, opts.delimiter);
        }
        line_buf.push('\n');
        if let Err(e) = writer.write_all(line_buf.as_bytes()) {
            let _ = rs.close().await;
            return Err(DbError::Sql(format!("failed to write CSV header: {e}")));
        }
        bytes_written += line_buf.len() as u64;
    }

    let mut row_count = 0usize;
    let mut truncated = false;
    loop {
        match rs.next_row().await {
            Ok(Some(row)) => {
                line_buf.clear();
                for (idx, val) in row.values().iter().enumerate() {
                    if idx > 0 {
                        line_buf.push(opts.delimiter as char);
                    }
                    write_csv_value(&mut line_buf, val, opts.delimiter);
                }
                line_buf.push('\n');
                if let Err(e) = writer.write_all(line_buf.as_bytes()) {
                    let _ = rs.close().await;
                    return Err(DbError::Sql(format!("failed to write CSV row: {e}")));
                }
                bytes_written += line_buf.len() as u64;
                row_count += 1;
                if row_count >= opts.max_rows {
                    truncated = true;
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                let _ = rs.close().await;
                return Err(db_error_from(e));
            }
        }
    }
    let _ = rs.close().await;
    Ok((columns, row_count, bytes_written, truncated))
}

impl Db {
    /// 流式执行只读查询并原子写入指定路径的 CSV 文件（O(1) 内存占用）。
    pub async fn export_csv(
        &self,
        sql: &str,
        params: &[Value],
        opts: &CsvExportOptions<'_>,
    ) -> Result<CsvExportResult, DbError> {
        use std::io::Write as _;

        require_readonly(sql)?;
        let bind_params: Vec<ora_async::BindParam> = params
            .iter()
            .map(|v| json_to_bind_param(v, self.supports_sql_bool))
            .collect::<Result<_, _>>()?;

        let (target_path, tmp_path, file) = prepare_csv_temp_file(opts.file_path, opts.overwrite)?;
        let mut tmp_guard = TempFileGuard {
            path: Some(tmp_path.clone()),
        };
        let mut writer = std::io::BufWriter::with_capacity(64 * 1024, file);
        let start = std::time::Instant::now();

        let timeout_dur = opts
            .timeout_secs
            .map(|s| std::time::Duration::from_secs(s.clamp(1, 300)));

        let (columns, row_count, bytes_written, truncated) = {
            let mut guard = self.tx_conn.lock().await;
            if let Some(conn) = guard.take() {
                let mut tx_guard = TxConnDropGuard {
                    conn: Some(conn),
                    in_tx_flag: &self.in_tx_flag,
                };
                let conn_ref = tx_guard
                    .conn
                    .as_mut()
                    .ok_or_else(|| DbError::Sql("transaction connection unavailable".into()))?;
                let fut = export_csv_on_conn(conn_ref, sql, &bind_params, &mut writer, opts);
                let res = match timeout_dur {
                    Some(dur) => match tokio::time::timeout(dur, fut).await {
                        Ok(r) => r,
                        Err(_) => {
                            return Err(DbError::Sql(format!(
                                "export_csv timed out after {}s (transaction connection reset)",
                                dur.as_secs()
                            )));
                        }
                    },
                    None => fut.await,
                };
                match res {
                    Ok(ok) => {
                        *guard = tx_guard.conn.take();
                        ok
                    }
                    Err(e) => {
                        if !matches!(&e, DbError::Connect(_)) {
                            *guard = tx_guard.conn.take();
                        }
                        return Err(e);
                    }
                }
            } else {
                drop(guard);
                let mut conn = self.checkout_raw().await.map_err(db_error_from)?;
                let fut = export_csv_on_conn(&mut conn, sql, &bind_params, &mut writer, opts);
                match timeout_dur {
                    Some(dur) => match tokio::time::timeout(dur, fut).await {
                        Ok(r) => r?,
                        Err(_) => {
                            let _raw = deadpool::managed::Object::take(conn);
                            return Err(DbError::Sql(format!(
                                "export_csv timed out after {}s (connection discarded)",
                                dur.as_secs()
                            )));
                        }
                    },
                    None => fut.await?,
                }
            }
        };

        writer
            .flush()
            .map_err(|e| DbError::Sql(format!("failed to flush CSV file: {e}")))?;
        drop(writer);

        std::fs::rename(&tmp_path, &target_path).map_err(|e| {
            DbError::Sql(format!(
                "failed to finalize CSV file {}: {e}",
                target_path.display()
            ))
        })?;
        tmp_guard.disarm();

        let delimiter_str = String::from(opts.delimiter as char);
        Ok(CsvExportResult {
            exported: true,
            file_path: target_path.to_string_lossy().into_owned(),
            column_count: columns.len(),
            columns,
            row_count,
            bytes_written,
            truncated,
            encoding: "utf-8",
            utf8_bom: opts.utf8_bom,
            delimiter: delimiter_str,
            elapsed_ms: start.elapsed().as_millis(),
        })
    }
}

impl Db {

    /// 获取当前本地连接池的状态（死锁无争用，原子读取内存计数）
    pub fn pool_stats(&self) -> PoolStats {
        let status = self.pool.status();
        let in_use = status.size.saturating_sub(status.available);
        PoolStats {
            pool_max_size: status.max_size,
            pool_allocated: status.size,
            pool_idle: status.available,
            pool_in_use: in_use,
            pool_waiting: status.waiting,
        }
    }

    /// 查询数据库服务器全局会话统计（自动查询 v$session，若账号无权限自动降级为 None）
    pub async fn server_stats(&self, username: &str) -> ServerStats {
        let user_upper = username.trim().to_ascii_uppercase();
        let sql = "SELECT \
                COUNT(*), \
                SUM(CASE WHEN username = :1 THEN 1 ELSE 0 END), \
                SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END) \
             FROM v$session";
        let params = vec![ora_async::BindParam::input(ora_async::BindValue::Text(
            user_upper,
        ))];
        match self.run_query(sql, params, 1).await {
            Ok(qr) => {
                let parse_col = |idx: usize| -> Option<u64> {
                    qr.rows.first()?.get(idx)?.as_str()?.parse::<u64>().ok()
                };
                ServerStats {
                    server_total_sessions: parse_col(0),
                    server_current_user_sessions: parse_col(1),
                    server_active_sessions: parse_col(2),
                }
            }
            Err(_) => ServerStats {
                server_current_user_sessions: None,
                server_active_sessions: None,
                server_total_sessions: None,
            },
        }
    }
}

/// 数据库会话身份信息。
#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    pub username: String,
    pub schema: String,
    pub database: String,
}

/// 本地连接池指标
#[derive(Debug, Clone, Serialize)]
pub struct PoolStats {
    pub pool_max_size: usize,
    pub pool_allocated: usize,
    pub pool_idle: usize,
    pub pool_in_use: usize,
    pub pool_waiting: usize,
}

/// 数据库服务器端会话指标
#[derive(Debug, Clone, Serialize)]
pub struct ServerStats {
    pub server_current_user_sessions: Option<u64>,
    pub server_active_sessions: Option<u64>,
    pub server_total_sessions: Option<u64>,
}

/// 校验连接串格式（add_connection 提前报错用）。
pub fn validate_dsn(dsn: &str) -> Result<(), DbError> {
    parse_dsn(dsn).map(|_| ())
}

/// DSN 目标类型：Service Name（默认）或 SID（`host[:port]/sid:<SID>`）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum DsnTarget {
    Service(String),
    Sid(String),
}

/// 连接目标四元组（host, port, target, user），全部归一化到小写、去空白，
/// 用于 add_connection 的重复检测：域名/service 名/Oracle 用户名实际均不区分大小写。
/// host 额外做 `localhost` → `127.0.0.1` 归一（最常见的等价写法）；
/// DNS 别名（如 db01.example.com 与别名解析）不做外部网络解析判定，属已知边界。
pub fn target_key(
    user: &str,
    dsn: &str,
) -> Result<(String, u16, Option<String>, String), DbError> {
    let (host, port, target) = parse_dsn(dsn)?;
    let lower_host = host.trim().to_ascii_lowercase();
    let host = if lower_host == "localhost" {
        "127.0.0.1".to_string()
    } else {
        lower_host
    };
    let target_norm = target.map(|t| match t {
        DsnTarget::Service(s) => s.trim().to_ascii_lowercase(),
        DsnTarget::Sid(s) => format!("sid:{}", s.trim().to_ascii_lowercase()),
    });
    Ok((host, port, target_norm, user.trim().to_ascii_lowercase()))
}

/// 解析 easy connect 串：`host[:port][/service]` 或 `host[:port]/sid:<SID>`（`sid:` 大小写不敏感）。
/// 驱动不支持 TNS 别名/描述串，这里是最小子集（不支持 IPv6 字面量）。
fn parse_dsn(dsn: &str) -> Result<(String, u16, Option<DsnTarget>), DbError> {
    let dsn = dsn.trim();
    if dsn.is_empty() {
        return Err(DbError::Connect("empty dsn".into()));
    }
    let (host_port, target) = match dsn.split_once('/') {
        Some((hp, raw)) => {
            if let Some((prefix, sid)) = raw.split_once(':')
                && prefix.eq_ignore_ascii_case("sid")
            {
                (hp, Some(DsnTarget::Sid(sid.to_string())))
            } else {
                (hp, Some(DsnTarget::Service(raw.to_string())))
            }
        }
        None => (dsn, None),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => {
            let port = p
                .parse::<u16>()
                .map_err(|_| DbError::Connect(format!("invalid port in dsn `{dsn}`")))?;
            (h.to_string(), port)
        }
        None => (host_port.to_string(), 1521),
    };
    if host.is_empty() {
        return Err(DbError::Connect(format!("missing host in dsn `{dsn}`")));
    }
    if !is_host_like(&host) {
        return Err(DbError::Connect(format!(
            "invalid host `{host}` in dsn `{dsn}` (expected hostname or IP)"
        )));
    }
    match &target {
        Some(DsnTarget::Service(svc)) if !is_host_like(svc) => {
            return Err(DbError::Connect(format!(
                "invalid service name `{svc}` in dsn `{dsn}`"
            )));
        }
        Some(DsnTarget::Sid(sid)) if !is_host_like(sid) => {
            return Err(DbError::Connect(format!(
                "invalid SID `{sid}` in dsn `{dsn}`"
            )));
        }
        _ => {}
    }
    Ok((host, port, target))
}

/// host/service 名仅允许字母数字与 . - _（拒绝空格、感叹号等垃圾输入）。
fn is_host_like(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// 校验非引号 Oracle 标识符（字母开头，允许字母/数字/`_`/`$`/`#`）。
#[inline]
fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_alphabetic()
        && chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '#'))
}

/// 校验 `read_lob_chunk` 的 `where_clause`，在单遍扫描中跳过单引号字符串字面量，
/// 阻止引号外的分号、注释、括号逃逸与 `UNION`/`SELECT`/`INTERSECT`/`MINUS` 注入。
fn validate_lob_where_clause(cond: &str) -> Result<(), DbError> {
    if cond.is_empty() {
        return Err(DbError::Sql("where_clause must not be empty".into()));
    }
    let mut depth = 0i32;
    let mut in_quote = false;
    let mut tok_start: Option<usize> = None;
    let bytes = cond.as_bytes();
    let mut i = 0;

    let check_tok = |start: usize, end: usize| -> Result<(), DbError> {
        let tok = &bytes[start..end];
        for kw in ["UNION", "SELECT", "INTERSECT", "MINUS"] {
            if tok.eq_ignore_ascii_case(kw.as_bytes()) {
                return Err(DbError::Sql(format!(
                    "where_clause must not contain `{kw}` keyword"
                )));
            }
        }
        Ok(())
    };

    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_quote = false;
                }
            }
            i += 1;
            continue;
        }

        if b.is_ascii_alphanumeric() || b == b'_' {
            if tok_start.is_none() {
                tok_start = Some(i);
            }
            i += 1;
            continue;
        }
        if let Some(start) = tok_start.take() {
            check_tok(start, i)?;
        }

        match b {
            b'\'' => in_quote = true,
            b';' => {
                return Err(DbError::Sql(
                    "where_clause must not contain `;` or SQL comments".into(),
                ));
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                return Err(DbError::Sql(
                    "where_clause must not contain `;` or SQL comments".into(),
                ));
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                return Err(DbError::Sql(
                    "where_clause must not contain `;` or SQL comments".into(),
                ));
            }
            b'*' if bytes.get(i + 1) == Some(&b'/') => {
                return Err(DbError::Sql(
                    "where_clause must not contain `;` or SQL comments".into(),
                ));
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(DbError::Sql(
                        "where_clause has unbalanced closing parenthesis".into(),
                    ));
                }
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(start) = tok_start {
        check_tok(start, bytes.len())?;
    }
    if in_quote || depth != 0 {
        return Err(DbError::Sql(
            "where_clause has unbalanced quotes or parentheses".into(),
        ));
    }
    Ok(())
}

/// 驱动错误 → 用户可读文本。
/// 服务器错误走中文码表（19c 全量译文，缺消息文件形态重组为可读文案）；
/// 其余（网络/协议/监听器拒绝串）嗅探 ORA-xxxxx 接码表，无码原样透传。
fn driver_err_text(e: ora_async::Error) -> String {
    match e {
        ora_async::Error::Server(oe) => crate::ora_errors::server_text(oe.code, &oe.message),
        other => crate::ora_errors::sniff(&other.to_string()),
    }
}

/// 只读守卫：拒绝非 SELECT/WITH 开头的语句。
fn require_readonly(sql: &str) -> Result<(), DbError> {
    if is_readonly_stmt(sql) {
        Ok(())
    } else {
        let first = first_word(sql);
        Err(DbError::Sql(format!(
            "read-only tool: statement starts with `{first}`; \
             use the `execute_sql` tool for DDL/DML/PLSQL"
        )))
    }
}

#[inline]
pub(crate) fn is_readonly_stmt(sql: &str) -> bool {
    let w = first_word(sql);
    w.eq_ignore_ascii_case("SELECT") || w.eq_ignore_ascii_case("WITH")
}

/// 跳过前导空白、`--` 行注释、`/* ... */` 块注释、`<<label>>` 及 `(`，返回首个关键词切片（零分配）。
/// 同时在紧邻关键词的 `/*` 或 `--` 处截断，兼容 `SELECT/*+ HINT */1`。
fn first_word(sql: &str) -> &str {
    let mut s = sql;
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
        } else if let Some(rest) = s.strip_prefix('(') {
            s = rest;
        } else {
            break;
        }
    }
    let bytes = s.as_bytes();
    let mut end = 0;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_whitespace() || b == b'(' {
            break;
        }
        if (b == b'/' && bytes.get(end + 1) == Some(&b'*'))
            || (b == b'-' && bytes.get(end + 1) == Some(&b'-'))
        {
            break;
        }
        end += 1;
    }
    &s[..end]
}

/// 迭代跳过空白、注释与 `<<label>>` 的 SQL 词切片（零分配，感知双引号标识符）。
fn sql_header_words(mut rem: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        loop {
            rem = rem.trim_start();
            if let Some(rest) = rem.strip_prefix("--") {
                rem = rest.split_once('\n').map(|(_, tail)| tail).unwrap_or("");
            } else if let Some(rest) = rem.strip_prefix("/*") {
                rem = rest.split_once("*/").map(|(_, tail)| tail).unwrap_or("");
            } else if let Some(rest) = rem.strip_prefix("<<") {
                let Some((_, tail)) = rest.split_once(">>") else {
                    break;
                };
                rem = tail;
            } else if let Some(rest) = rem.strip_prefix('(') {
                rem = rest;
            } else {
                break;
            }
        }
        if rem.is_empty() {
            return None;
        }
        let bytes = rem.as_bytes();
        let mut i = 0usize;
        let mut in_double = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_double {
                if b == b'"' {
                    if bytes.get(i + 1) == Some(&b'"') {
                        i += 2;
                        continue;
                    }
                    in_double = false;
                }
                i += 1;
                continue;
            }
            if b == b'"' {
                in_double = true;
                i += 1;
                continue;
            }
            let ch = rem[i..].chars().next()?;
            if ch.is_whitespace()
                || ch == '('
                || (b == b'/' && bytes.get(i + 1) == Some(&b'*'))
                || (b == b'-' && bytes.get(i + 1) == Some(&b'-'))
            {
                break;
            }
            i += ch.len_utf8();
        }
        let word = &rem[..i];
        rem = &rem[i..];
        Some(word)
    })
}

/// 正在 CREATE/ALTER 的程序单元定位信息。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProgramUnit {
    owner: Option<String>,
    name: String,
    object_type: &'static str,
}

/// 归一化单个 SQL 标识符：双引号包裹则保留原大小写（还原 `""`），否则转大写（Unicode）。
fn normalize_sql_ident(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.starts_with('"') {
        let inner = s.strip_prefix('"').and_then(|r| r.strip_suffix('"'))?;
        if inner.is_empty() {
            None
        } else if inner.contains("\"\"") {
            Some(inner.replace("\"\"", "\""))
        } else {
            Some(inner.to_string())
        }
    } else {
        let clean = s.trim_matches('\'');
        if clean.is_empty() {
            None
        } else {
            Some(clean.to_uppercase())
        }
    }
}

/// 按引号边界拆分可选的 `owner.name`。
fn split_owner_and_name(raw: &str) -> (Option<&str>, &str) {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_double = false;
    let mut last_dot = None;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'.' {
            last_dot = Some(i);
        }
        i += 1;
    }
    match last_dot {
        Some(pos) => (Some(&raw[..pos]), &raw[pos + 1..]),
        None => (None, raw),
    }
}

/// 提取正在 CREATE/ALTER 的存储程序单元（可选 schema 前缀 + 名称 + 对象类型；保留双引号标识符大小写）。
/// 仅针对 PROCEDURE, FUNCTION, PACKAGE, PACKAGE BODY, TRIGGER, VIEW, TYPE, TYPE BODY。
fn extract_program_unit_name(sql: &str) -> Option<ProgramUnit> {
    let head = first_word(sql);
    if !head.eq_ignore_ascii_case("CREATE") && !head.eq_ignore_ascii_case("ALTER") {
        return None;
    }
    let mut words = sql_header_words(sql);

    let first = words.next()?;
    if !first.eq_ignore_ascii_case("CREATE") && !first.eq_ignore_ascii_case("ALTER") {
        return None;
    }

    let mut kw = words.next()?;
    let mut had_or_replace = false;
    let mut had_edition = false;
    loop {
        if !had_or_replace && kw.eq_ignore_ascii_case("OR") {
            if !words.next()?.eq_ignore_ascii_case("REPLACE") {
                return None;
            }
            had_or_replace = true;
            kw = words.next()?;
        } else if !had_edition
            && (kw.eq_ignore_ascii_case("EDITIONABLE")
                || kw.eq_ignore_ascii_case("NONEDITIONABLE"))
        {
            had_edition = true;
            kw = words.next()?;
        } else {
            break;
        }
    }

    let (object_type, target_name) = if kw.eq_ignore_ascii_case("PROCEDURE") {
        ("PROCEDURE", words.next()?)
    } else if kw.eq_ignore_ascii_case("FUNCTION") {
        ("FUNCTION", words.next()?)
    } else if kw.eq_ignore_ascii_case("PACKAGE") {
        let next = words.next()?;
        if next.eq_ignore_ascii_case("BODY") {
            ("PACKAGE BODY", words.next()?)
        } else {
            ("PACKAGE", next)
        }
    } else if kw.eq_ignore_ascii_case("TRIGGER") {
        ("TRIGGER", words.next()?)
    } else if kw.eq_ignore_ascii_case("VIEW") {
        ("VIEW", words.next()?)
    } else if kw.eq_ignore_ascii_case("TYPE") {
        let next = words.next()?;
        if next.eq_ignore_ascii_case("BODY") {
            ("TYPE BODY", words.next()?)
        } else {
            ("TYPE", next)
        }
    } else {
        return None;
    };

    let (raw_owner, raw_name) = split_owner_and_name(target_name.trim());
    let owner = raw_owner.and_then(normalize_sql_ident);
    let name = normalize_sql_ident(raw_name)?;
    Some(ProgramUnit {
        owner,
        name,
        object_type,
    })
}

impl Db {
    /// 取 ALL_ERRORS（指定 schema 时）或 USER_ERRORS 针对特定程序单元的编译错误明细（只读路径，自带断线重试）。
    async fn fetch_object_errors(&self, unit: &ProgramUnit) -> Result<String, DbError> {
        let r = if let Some(owner) = &unit.owner {
            self.run_query(
                "SELECT type, name, line, position, text FROM all_errors WHERE owner = :1 AND name = :2 AND type = :3 ORDER BY sequence",
                vec![
                    ora_async::BindParam::input(ora_async::BindValue::Text(owner.clone())),
                    ora_async::BindParam::input(ora_async::BindValue::Text(unit.name.clone())),
                    ora_async::BindParam::input(ora_async::BindValue::Text(unit.object_type.to_string())),
                ],
                100,
            )
            .await?
        } else {
            self.run_query(
                "SELECT type, name, line, position, text FROM user_errors WHERE name = :1 AND type = :2 ORDER BY sequence",
                vec![
                    ora_async::BindParam::input(ora_async::BindValue::Text(unit.name.clone())),
                    ora_async::BindParam::input(ora_async::BindValue::Text(unit.object_type.to_string())),
                ],
                100,
            )
            .await?
        };
        fn cell(row: &[Value], i: usize) -> &str {
            row.get(i).and_then(Value::as_str).unwrap_or("")
        }
        use std::fmt::Write as _;
        let mut out = String::new();
        for row in &r.rows {
            let _ = writeln!(
                out,
                "{} {} line {}:{} {}",
                cell(row, 0),
                cell(row, 1),
                cell(row, 2),
                cell(row, 3),
                cell(row, 4)
            );
        }
        Ok(out)
    }
}

/// 池保活心跳：周期性借出一条连接 ping 后归还。
///
/// - 保活对象是"池里的一条"：多数场景只有一条热连接被反复刷新即够用
///   （MCP 工具调用基本串行）；偶有多条闲置连接错过心跳被掐，
///   由 retry_on_wire 的断线重试兜底——两机制互补
/// - 池关闭（disconnect/切换数据源）→ get 返回 Closed → 任务自愈退出，无泄漏
/// - 借出失败（库不可达）只 warn 不退出，下拍重试——库恢复后自动续上
fn spawn_heartbeat(pool: Pool<ConnManager>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(heartbeat_interval());
        ticker.tick().await; // tokio 首拍立即到点，跳过
        loop {
            ticker.tick().await;
            match pool.get().await {
                Ok(mut conn) => {
                    if let Err(e) = conn.ping().await {
                        tracing::warn!("心跳 ping 失败（该连接归还时将被丢弃）：{e}");
                    } else {
                        tracing::debug!("心跳 ping 成功");
                    }
                }
                Err(deadpool::managed::PoolError::Closed) => {
                    tracing::debug!("连接池已关闭，心跳任务退出");
                    break;
                }
                Err(e) => {
                    tracing::warn!("心跳借连接失败（库不可达？下拍重试）：{e}");
                }
            }
        }
    });
}

/// 传输层断线判定：这类失败换新连接重试是安全的；
/// 服务器错误（ORA-xxx）/认证错误是确定性失败，不重试。
#[inline]
fn is_broken_wire(e: &ora_async::Error) -> bool {
    matches!(
        e,
        ora_async::Error::Io(_) | ora_async::Error::Protocol(_)
    )
}

/// 驱动错误终态分类：借连接失败（池无法建新连接）是连接类错误，
/// 其余按 SQL 执行错误走中文码表。
fn db_error_from(e: ora_async::Error) -> DbError {
    if let ora_async::Error::Io(io) = &e {
        let msg = io.to_string();
        if msg.contains("connection pool:") {
            return DbError::Connect(msg);
        }
    }
    DbError::Sql(driver_err_text(e))
}

/// 按首关键词分类写操作结果，并携带 PL/SQL 输出与隐式结果集。
fn classify_exec_with_outputs(
    sql: &str,
    affected: u64,
    dbms_output: Vec<String>,
    implicit_rows: Vec<Value>,
) -> ExecOutcome {
    let w = first_word(sql);
    if w.eq_ignore_ascii_case("INSERT")
        || w.eq_ignore_ascii_case("UPDATE")
        || w.eq_ignore_ascii_case("DELETE")
        || w.eq_ignore_ascii_case("MERGE")
    {
        ExecOutcome::RowsAffected { count: affected }
    } else if w.eq_ignore_ascii_case("BEGIN") || w.eq_ignore_ascii_case("DECLARE") {
        ExecOutcome::Plsql {
            dbms_output,
            implicit_rows,
        }
    } else {
        ExecOutcome::DdlOk
    }
}

/// 排空 PL/SQL 隐式结果集（`DBMS_SQL.RETURN_RESULT`），最多收集 `max_rows` 行。
async fn drain_implicit_results(
    rs: &mut ora_async::QueryResult<'_>,
    max_rows: usize,
) -> Vec<Value> {
    let mut rows = Vec::new();
    while rows.len() < max_rows {
        match rs.next_row().await {
            Ok(Some(row)) => {
                let vals: Vec<Value> = row.take_values().into_iter().map(value_to_json).collect();
                rows.push(Value::Array(vals));
            }
            _ => break,
        }
    }
    rows
}

fn parse_dbms_output_line(outputs: Vec<ora_async::OracleValue>) -> Option<String> {
    use ora_async::OracleValue;
    let status = match outputs.get(1) {
        Some(OracleValue::Int(i)) => *i,
        Some(OracleValue::Number(d)) if d.is_zero() => 0,
        _ => 1,
    };
    if status != 0 {
        return None;
    }
    Some(match outputs.into_iter().next() {
        Some(OracleValue::Text(s)) => s,
        Some(OracleValue::Null) | None => String::new(),
        Some(other) => other.to_string(),
    })
}

/// 循环调用 `DBMS_OUTPUT.GET_LINE(:1, :2)` 读取缓冲行，出错优雅停止不阻断主语句结果。
async fn drain_dbms_output(conn: &mut ora_async::Conn, max_lines: usize) -> Vec<String> {
    use ora_async::{BindParam, TnsType};
    let params = [
        BindParam::output(TnsType::Varchar, 4000),
        BindParam::output(TnsType::Number, 22),
    ];
    let mut lines = Vec::new();
    for _ in 0..max_lines {
        let Ok((_, outputs)) = conn
            .exec_with_outputs_ref("BEGIN DBMS_OUTPUT.GET_LINE(:1, :2); END;", &params)
            .await
        else {
            break;
        };
        let Some(line) = parse_dbms_output_line(outputs) else {
            break;
        };
        lines.push(line);
    }
    lines
}

/// OracleValue → JSON 值（对 LLM 上下文友好：NUMBER 保精度转字符串、大文本截断）。
fn value_to_json(v: ora_async::OracleValue) -> Value {
    use ora_async::OracleValue;
    match v {
        OracleValue::Null => Value::Null,
        OracleValue::Int(i) => Value::Number(i.into()),
        OracleValue::Float(f) => json!(f),
        // NUMBER 以字符串返回：rust_decimal 精度无损，JSON number 会丢尾数
        OracleValue::Number(d) => Value::String(d.to_string()),
        OracleValue::Text(s) => Value::String(truncate_text(s)),
        OracleValue::Binary(b) => Value::String(binary_preview(&b)),
        OracleValue::Date(d) => Value::String(d.to_string()),
        OracleValue::Timestamp(t) => Value::String(t.to_string()),
        OracleValue::TimestampTz(t) => Value::String(t.to_rfc3339()),
        OracleValue::Boolean(b) => Value::Bool(b),
        // 游标值不该出现在平铺行里；驱动会展开隐式结果集
        OracleValue::Cursor(_) => Value::Null,
    }
}

#[inline]
fn truncate_text(mut s: String) -> String {
    if s.len() <= CELL_TEXT_MAX {
        return s;
    }
    if let Some((byte_idx, _)) = s.char_indices().nth(CELL_TEXT_MAX) {
        s.truncate(byte_idx);
        s.push_str("...[truncated]");
    }
    s
}

#[inline]
fn binary_preview(b: &[u8]) -> String {
    if b.len() <= CELL_BINARY_MAX {
        hex::encode(b)
    } else {
        use std::fmt::Write as _;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(CELL_BINARY_MAX * 2 + 32);
        for &byte in &b[..CELL_BINARY_MAX] {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        let _ = write!(out, "...[{} bytes total]", b.len());
        out
    }
}

/// 解析 Oracle 版本 banner，判定是否支持 SQL BOOLEAN 绑定（Oracle 23c+）。
fn banner_supports_sql_bool(banner: &str) -> bool {
    let Some((_, rest)) = banner.split_once("Release ") else {
        return false;
    };
    let major_str = rest.split('.').next().unwrap_or("");
    major_str.parse::<u32>().is_ok_and(|major| major >= 23)
}

/// JSON 绑定值 → `ora_async::BindParam`（位置参数 `:1`, `:2`, ...）。
/// Oracle 23c 以前不支持 SQL `BOOLEAN` 绑定（会报 ORA-03115），自动回退为 `1` / `0`。
fn json_to_bind_param(
    v: &Value,
    supports_sql_bool: bool,
) -> Result<ora_async::BindParam, DbError> {
    use ora_async::{BindParam, BindValue};
    let bv = match v {
        Value::Null => BindValue::Null,
        Value::Bool(b) if supports_sql_bool => BindValue::Bool(*b),
        Value::Bool(b) => BindValue::Int(i64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                BindValue::Int(i)
            } else if let Some(f) = n.as_f64() {
                BindValue::Float(f)
            } else {
                BindValue::Text(n.to_string())
            }
        }
        Value::String(s) => BindValue::Text(s.clone()),
        other => {
            return Err(DbError::Sql(format!(
                "unsupported bind parameter type (expected null/bool/number/string): {other}"
            )));
        }
    };
    Ok(BindParam::input(bv))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_vs_server_error_classification() {
        let io_err = ora_async::Error::Io(std::io::Error::other("peer closed"));
        let proto_err = ora_async::Error::Protocol("desync".into());
        let ora_err = ora_async::Error::Server(ora_async::OracleError {
            code: 942,
            message: "table or view does not exist".into(),
        });
        assert!(is_broken_wire(&io_err));
        assert!(is_broken_wire(&proto_err));
        // ORA 错误是确定性失败，绝不重试
        assert!(!is_broken_wire(&ora_err));
    }

    #[test]
    fn pool_failure_maps_to_connect_error() {
        let e = ora_async::Error::Io(std::io::Error::other(
            "connection pool: backend (database unreachable)",
        ));
        assert!(matches!(db_error_from(e), DbError::Connect(_)));
        let e = ora_async::Error::Server(ora_async::OracleError {
            code: 1017,
            message: "invalid username/password".into(),
        });
        assert!(matches!(db_error_from(e), DbError::Sql(_)));
    }

    #[test]
    fn truncate_text_matches_legacy() {
        let legacy = |s: String| {
            if s.chars().count() <= CELL_TEXT_MAX {
                return s;
            }
            let head: String = s.chars().take(CELL_TEXT_MAX).collect();
            format!("{head}...[truncated]")
        };
        let cases = [
            String::new(),
            "a".repeat(CELL_TEXT_MAX - 1),
            "a".repeat(CELL_TEXT_MAX),
            "a".repeat(CELL_TEXT_MAX + 1),
            "中".repeat(CELL_TEXT_MAX),
            "中".repeat(CELL_TEXT_MAX + 5),
            "🚀".repeat(CELL_TEXT_MAX + 2),
        ];
        for c in cases {
            assert_eq!(truncate_text(c.clone()), legacy(c));
        }
    }

    #[test]
    fn binary_preview_matches_legacy() {
        let legacy = |b: &[u8]| {
            if b.len() <= CELL_BINARY_MAX {
                hex::encode(b)
            } else {
                format!(
                    "{}...[{} bytes total]",
                    hex::encode(&b[..CELL_BINARY_MAX]),
                    b.len()
                )
            }
        };
        let empty = Vec::new();
        let exact: Vec<u8> = (0..CELL_BINARY_MAX).map(|i| (i % 256) as u8).collect();
        let over: Vec<u8> = (0..CELL_BINARY_MAX + 17).map(|i| (i % 256) as u8).collect();
        for b in [empty.as_slice(), exact.as_slice(), over.as_slice()] {
            assert_eq!(binary_preview(b), legacy(b));
        }
    }

    #[test]
    fn extract_program_unit_name_cases() {
        assert_eq!(
            extract_program_unit_name("create or replace procedure hr.my_proc(a int) is begin null; end;"),
            Some(ProgramUnit {
                owner: Some("HR".to_string()),
                name: "MY_PROC".to_string(),
                object_type: "PROCEDURE",
            })
        );
        assert_eq!(
            extract_program_unit_name("-- comment\nALTER PACKAGE BODY \"PkgName\" COMPILE"),
            Some(ProgramUnit {
                owner: None,
                name: "PkgName".to_string(),
                object_type: "PACKAGE BODY",
            })
        );
        assert_eq!(
            extract_program_unit_name("CREATE PROCEDURE \"my.proc\" IS BEGIN NULL; END;"),
            Some(ProgramUnit {
                owner: None,
                name: "my.proc".to_string(),
                object_type: "PROCEDURE",
            })
        );
        assert_eq!(
            extract_program_unit_name("CREATE PROCEDURE \"my(proc\"(a INT) IS BEGIN NULL; END;"),
            Some(ProgramUnit {
                owner: None,
                name: "my(proc".to_string(),
                object_type: "PROCEDURE",
            })
        );
        assert_eq!(
            extract_program_unit_name("CREATE PROCEDURE \"my proc\" IS BEGIN NULL; END;"),
            Some(ProgramUnit {
                owner: None,
                name: "my proc".to_string(),
                object_type: "PROCEDURE",
            })
        );
        assert_eq!(
            extract_program_unit_name("CREATE PROCEDURE hr.\"my.proc\" IS BEGIN NULL; END;"),
            Some(ProgramUnit {
                owner: Some("HR".to_string()),
                name: "my.proc".to_string(),
                object_type: "PROCEDURE",
            })
        );
        // Leading '(' must terminate cleanly instead of looping forever.
        assert_eq!(
            sql_header_words("CREATE PROCEDURE (x)").collect::<Vec<_>>(),
            vec!["CREATE", "PROCEDURE", "x)"]
        );
        assert_eq!(extract_program_unit_name("SELECT 1 FROM dual"), None);
    }

    #[test]
    fn parse_dsn_service_and_sid() {
        assert_eq!(
            parse_dsn("db.local:1522/ORCLPDB1").unwrap(),
            ("db.local".to_string(), 1522, Some(DsnTarget::Service("ORCLPDB1".to_string())))
        );
        assert_eq!(
            parse_dsn("db.local/sid:ORCL").unwrap(),
            ("db.local".to_string(), 1521, Some(DsnTarget::Sid("ORCL".to_string())))
        );
        assert_eq!(
            parse_dsn("db.local:1521/SID:XE").unwrap(),
            ("db.local".to_string(), 1521, Some(DsnTarget::Sid("XE".to_string())))
        );
        assert_ne!(
            target_key("hr", "localhost/ORCL").unwrap(),
            target_key("hr", "127.0.0.1/sid:ORCL").unwrap()
        );
        assert_eq!(
            target_key("HR", "localhost/orcl").unwrap(),
            target_key("hr", "127.0.0.1:1521/ORCL").unwrap()
        );
    }

    #[test]
    fn is_readonly_stmt_skips_leading_comments() {
        assert!(is_readonly_stmt("-- header\nSELECT 1 FROM dual"));
        assert!(is_readonly_stmt("/* hint */ WITH cte AS (SELECT 1 FROM dual) SELECT * FROM cte"));
        assert!(is_readonly_stmt("  -- c1\n/* c2 */ (select 1 from dual)"));
        assert!(!is_readonly_stmt("-- header\nDELETE FROM emp"));
        assert!(!is_readonly_stmt("/* comment */ UPDATE emp SET a = 1"));
    }

    #[test]
    fn json_to_bind_param_variants() {
        use ora_async::BindValue;
        assert!(matches!(json_to_bind_param(&Value::Null, true).unwrap().value, BindValue::Null));
        assert!(matches!(json_to_bind_param(&json!(true), true).unwrap().value, BindValue::Bool(true)));
        assert!(matches!(json_to_bind_param(&json!(true), false).unwrap().value, BindValue::Int(1)));
        assert!(matches!(json_to_bind_param(&json!(false), false).unwrap().value, BindValue::Int(0)));
        assert!(matches!(json_to_bind_param(&json!(42), false).unwrap().value, BindValue::Int(42)));
        assert!(matches!(json_to_bind_param(&json!(3.5), false).unwrap().value, BindValue::Float(f) if (f - 3.5).abs() < f64::EPSILON));
        assert!(matches!(json_to_bind_param(&json!("abc"), false).unwrap().value, BindValue::Text(s) if s == "abc"));
        assert!(json_to_bind_param(&json!([1, 2]), false).is_err());
        assert!(json_to_bind_param(&json!({"a": 1}), false).is_err());
    }

    #[test]
    fn banner_supports_sql_bool_cases() {
        assert!(!banner_supports_sql_bool(
            "Oracle Database 11g Enterprise Edition Release 11.2.0.4.0 - 64bit Production"
        ));
        assert!(!banner_supports_sql_bool(
            "Oracle Database 19c Enterprise Edition Release 19.0.0.0.0 - Production"
        ));
        assert!(!banner_supports_sql_bool("unknown banner"));
        assert!(banner_supports_sql_bool(
            "Oracle Database 23ai Free Release 23.4.0.0.0 - Develop, Learn, and Run for Free"
        ));
        assert!(banner_supports_sql_bool(
            "Oracle Database 26c Enterprise Edition Release 26.1.0.0.0"
        ));
    }

    #[test]
    fn is_valid_ident_cases() {
        assert!(is_valid_ident("EMP"));
        assert!(is_valid_ident("MY_TABLE$1#"));
        assert!(!is_valid_ident(""));
        assert!(!is_valid_ident("1TABLE"));
        assert!(!is_valid_ident("EMP; DROP TABLE X"));
        assert!(!is_valid_ident("HR.EMP"));
    }

    #[test]
    fn parse_dsn_sid_case_insensitive() {
        assert_eq!(
            parse_dsn("db.local:1521/Sid:ORCL").unwrap(),
            ("db.local".to_string(), 1521, Some(DsnTarget::Sid("ORCL".to_string())))
        );
        assert_eq!(
            parse_dsn("db.local/sId:XE").unwrap(),
            ("db.local".to_string(), 1521, Some(DsnTarget::Sid("XE".to_string())))
        );
    }

    #[test]
    fn is_readonly_stmt_handles_adjacent_comments() {
        assert!(is_readonly_stmt("SELECT/*+ INDEX(t) */1 FROM dual"));
        assert!(is_readonly_stmt("WITH/*c*/cte AS (SELECT 1 FROM dual) SELECT * FROM cte"));
        assert!(is_readonly_stmt("SELECT--inline\n1 FROM dual"));
        assert!(!is_readonly_stmt("DELETE/*+ HINT */FROM emp"));
    }

    #[test]
    fn validate_lob_where_clause_cases() {
        assert!(validate_lob_where_clause("id = :1").is_ok());
        assert!(validate_lob_where_clause("id = :1 AND code = 'O''Brien'").is_ok());
        assert!(validate_lob_where_clause("(id = :1 OR id = :2)").is_ok());
        assert!(validate_lob_where_clause("status = 'SELECT'").is_ok());
        assert!(validate_lob_where_clause("key = 'a;b' AND tag = 'foo--bar'").is_ok());
        assert!(validate_lob_where_clause("MY_UNION_COL = 1").is_ok());
        assert!(validate_lob_where_clause("").is_err());
        assert!(validate_lob_where_clause("id = 1; DROP TABLE x").is_err());
        assert!(validate_lob_where_clause("id = 1 -- comment").is_err());
        assert!(validate_lob_where_clause("id = 1 /* comment */").is_err());
        assert!(validate_lob_where_clause("1=1) uNiOn Select x FROM y WHERE (1=1").is_err());
        assert!(validate_lob_where_clause("id = 1 AND a = 1 intersect b = 2").is_err());
        assert!(validate_lob_where_clause("id = 1 MINUS id = 2").is_err());
        assert!(validate_lob_where_clause("id = 1)").is_err());
        assert!(validate_lob_where_clause("name = 'unclosed").is_err());
    }

    #[test]
    fn parse_dbms_output_line_cases() {
        use ora_async::OracleValue;
        assert_eq!(
            parse_dbms_output_line(vec![
                OracleValue::Text("hello".into()),
                OracleValue::Int(0),
            ]),
            Some("hello".into())
        );
        assert_eq!(
            parse_dbms_output_line(vec![
                OracleValue::Null,
                OracleValue::Number(Default::default()),
            ]),
            Some(String::new())
        );
        assert_eq!(
            parse_dbms_output_line(vec![
                OracleValue::Text("ignored".into()),
                OracleValue::Int(1),
            ]),
            None
        );
    }

    #[test]
    fn header_parsing_handles_labels_and_block_comments() {
        assert!(first_word("<<lbl>> BEGIN NULL; END;").eq_ignore_ascii_case("BEGIN"));
        assert_eq!(
            extract_program_unit_name("/* header */ CREATE OR REPLACE PROCEDURE my_proc IS BEGIN NULL; END;"),
            Some(ProgramUnit {
                owner: None,
                name: "MY_PROC".to_string(),
                object_type: "PROCEDURE",
            })
        );
        assert_eq!(
            extract_program_unit_name("/* header */ CREATE OR REPLACE PACKAGE BODY hr.my_pkg IS END;"),
            Some(ProgramUnit {
                owner: Some("HR".to_string()),
                name: "MY_PKG".to_string(),
                object_type: "PACKAGE BODY",
            })
        );
        assert_eq!(
            extract_program_unit_name("CREATE TABLE t (id INT, type VARCHAR2(20))"),
            None
        );
        assert_eq!(
            extract_program_unit_name("ALTER TABLE t ADD (type VARCHAR2(20))"),
            None
        );
    }

    #[test]
    fn csv_field_and_value_formatting() {
        let mut buf = String::new();
        write_csv_field(&mut buf, "plain", b',');
        assert_eq!(buf, "plain");

        buf.clear();
        write_csv_field(&mut buf, "a,b", b',');
        assert_eq!(buf, "\"a,b\"");

        buf.clear();
        write_csv_field(&mut buf, "say \"hi\"\nline2", b',');
        assert_eq!(buf, "\"say \"\"hi\"\"\nline2\"");

        // Tab delimiter does not quote commas, does quote tabs.
        buf.clear();
        write_csv_field(&mut buf, "a,b", b'\t');
        assert_eq!(buf, "a,b");
        buf.clear();
        write_csv_field(&mut buf, "a\tb", b'\t');
        assert_eq!(buf, "\"a\tb\"");

        // Text > CELL_TEXT_MAX is NOT truncated in CSV export.
        let long_text = "x".repeat(CELL_TEXT_MAX + 50);
        buf.clear();
        write_csv_value(&mut buf, &ora_async::OracleValue::Text(long_text.clone()), b',');
        assert_eq!(buf.len(), long_text.len());

        // Null is empty; Binary is lowercase hex.
        buf.clear();
        write_csv_value(&mut buf, &ora_async::OracleValue::Null, b',');
        assert_eq!(buf, "");
        buf.clear();
        write_csv_value(&mut buf, &ora_async::OracleValue::Binary(vec![0x0a, 0xff]), b',');
        assert_eq!(buf, "0aff");
    }

    #[test]
    fn prepare_csv_temp_file_validation() {
        assert!(prepare_csv_temp_file("", false).is_err());
        assert!(prepare_csv_temp_file("   ", false).is_err());
        assert!(prepare_csv_temp_file("a\0b.csv", false).is_err());

        let base = std::env::temp_dir().join(format!(
            "ora_mcp_csv_test_{}_{}",
            std::process::id(),
            CSV_TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&base).unwrap();

        // Directory rejected
        assert!(prepare_csv_temp_file(&base.to_string_lossy(), true).is_err());

        // Missing parent directory rejected
        let missing_parent = base.join("no_such_dir").join("out.csv");
        assert!(prepare_csv_temp_file(&missing_parent.to_string_lossy(), false).is_err());

        // Existing file refused when overwrite=false, allowed when overwrite=true
        let existing = base.join("exists.csv");
        std::fs::write(&existing, "old").unwrap();
        let err = prepare_csv_temp_file(&existing.to_string_lossy(), false).unwrap_err();
        assert!(err.to_string().contains("already exists"), "got: {err}");

        let (_, tmp_path, file) = prepare_csv_temp_file(&existing.to_string_lossy(), true).unwrap();
        drop(file);
        assert!(tmp_path.exists());
        let _ = std::fs::remove_file(&tmp_path);
        let _ = std::fs::remove_dir_all(&base);
    }
}
