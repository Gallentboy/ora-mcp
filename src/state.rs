//! 服务器共享状态：连接簿 + 当前会话。
//!
//! - 连接簿：`std::sync::RwLock`（临界区内无 await）；add_connection 运行时可写
//! - 会话：tokio RwLock 多会话（`BTreeMap<String, Session>` + 活跃指针）
//! - Db 是 deadpool 池的廉价 Clone 包装：并发工具调用各借各的连接

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::RwLock;

use crate::config::{BookLock, ConnectionBook, ConnectionDef, ConnectionSummary};
use crate::db::Db;
use crate::error::DbError;

/// add_connection 的落盘结果（server 层透传给 LLM）。
pub struct AddOutcome {
    pub saved: bool,
    pub save_error: Option<String>,
}

/// 活跃会话：连接名 + 建立时间 + 连接池 + 数据库版本 banner。
pub struct Session {
    pub name: String,
    pub connected_at: DateTime<Utc>,
    pub db: Db,
    pub banner: String,
}

/// `sessions_list` 返回的会话摘要。
#[derive(Debug, Clone, Serialize)]
pub struct ActiveSessionSummary {
    pub connection_name: String,
    pub is_active: bool,
    pub in_transaction: bool,
    pub connected_since: String,
    pub database_banner: String,
    pub pool: crate::db::PoolStats,
}

#[derive(Default)]
struct SessionManager {
    active: Option<String>,
    sessions: BTreeMap<String, Session>,
}

#[derive(Clone)]
pub struct AppState {
    book: Arc<std::sync::RwLock<ConnectionBook>>,
    sessions: Arc<RwLock<SessionManager>>,
    read_only: bool,
}

impl AppState {
    #[allow(dead_code)]
    pub fn new(book: ConnectionBook) -> Self {
        Self::new_with_mode(book, false)
    }

    pub fn new_with_mode(book: ConnectionBook, read_only: bool) -> Self {
        Self {
            book: Arc::new(std::sync::RwLock::new(book)),
            sessions: Arc::new(RwLock::new(SessionManager::default())),
            read_only,
        }
    }

    #[inline]
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn list_connections(&self, filter: Option<&str>) -> Vec<ConnectionSummary> {
        self.book.read().unwrap_or_else(|e| e.into_inner()).list(filter)
    }

    pub fn get_connection(&self, name: &str) -> Option<(String, ConnectionDef)> {
        let book = self.book.read().unwrap_or_else(|e| e.into_inner());
        book.get(name)
            .map(|(n, def)| (n.clone(), def.clone()))
    }

    /// 新增连接。多进程安全：文件锁（`.connections.lock`）内完成
    /// 重读最新 → 同名/目标查重 → 插入 → 落盘，整个临界区不被其他进程插入。
    ///
    /// 拒绝两种重复：
    /// 1. 同名（精确匹配，替换已禁用）
    /// 2. 相同 host/port/service/user 的既有连接（换名字混入也算重复）；
    ///    比较大小写不敏感——域名、service 名、Oracle 用户名实际均不区分大小写
    pub fn try_add_connection(
        &self,
        name: &str,
        def: ConnectionDef,
    ) -> Result<AddOutcome, String> {
        let mut book = self.book.write().unwrap_or_else(|e| e.into_inner());

        // 跨进程互斥；锁失败降级为无锁（原子 rename 仍保证文件不损坏，但可能丢并发更新）
        let lock = book.path.as_ref().and_then(|p| BookLock::acquire_exclusive(p));

        // 锁内重读磁盘最新视图：避免基于启动时的旧快照覆盖掉其他进程新增的连接
        if let Some(path) = book.path.clone()
            && path.is_file()
        {
            match ConnectionBook::read_from(&path) {
                Ok(mut fresh) => {
                    fresh.path = Some(path);
                    *book = fresh;
                }
                Err(e) => {
                    tracing::warn!("reload connections before add failed: {e}; 基于内存视图继续")
                }
            }
        }

        if book.entries().contains_key(name) {
            return Err(format!(
                "connection name `{name}` already exists (replacing is disabled); \
                 call `connections_list` and pick a different name"
            ));
        }

        let new_key = crate::db::target_key(&def.user, &def.dsn).map_err(|e| e.to_string())?;
        for (existing_name, existing) in book.entries() {
            match crate::db::target_key(&existing.user, &existing.dsn) {
                Ok(key) if key == new_key => {
                    return Err(format!(
                        "an existing connection `{existing_name}` already targets the same \
                         database (user/host/port/service); use `connect {existing_name}` \
                         instead, or choose a genuinely different target"
                    ));
                }
                Ok(_) => {}
                // 手写配置里可能混入解析不了的 dsn，跳过它不阻塞新增
                Err(e) => tracing::warn!(
                    "skip duplicate check for legacy connection `{existing_name}`: {e}"
                ),
            }
        }

        if !book.insert_new(name, def) {
            return Err(format!("connection name `{name}` already exists"));
        }

        // 保存也在锁内：查重/插入/落盘对其他进程原子可见
        let (saved, save_error) = match book.save() {
            Ok(_) => (true, None),
            Err(e) => {
                tracing::error!("persist connection `{name}` failed: {e}");
                (false, Some(e))
            }
        };
        drop(lock);
        Ok(AddOutcome {
            saved,
            save_error,
        })
    }

    /// 删除已存连接（文件锁内重读 → 删除 → 落盘）。
    pub fn try_remove_connection(&self, name: &str) -> Result<AddOutcome, String> {
        let mut book = self.book.write().unwrap_or_else(|e| e.into_inner());
        let lock = book.path.as_ref().and_then(|p| BookLock::acquire_exclusive(p));

        if let Some(path) = book.path.clone()
            && path.is_file()
        {
            match ConnectionBook::read_from(&path) {
                Ok(mut fresh) => {
                    fresh.path = Some(path);
                    *book = fresh;
                }
                Err(e) => {
                    tracing::warn!("reload connections before remove failed: {e}; 基于内存视图继续")
                }
            }
        }

        if !book.remove(name) {
            return Err(format!(
                "connection `{name}` not found; call `connections_list` to see available ones"
            ));
        }

        let (saved, save_error) = match book.save() {
            Ok(_) => (true, None),
            Err(e) => {
                tracing::error!("persist removal of `{name}` failed: {e}");
                (false, Some(e))
            }
        };
        drop(lock);
        Ok(AddOutcome {
            saved,
            save_error,
        })
    }

    /// 更新已存连接（文件锁内重读 → 校验存在与目标查重 → 更新 → 落盘）。
    pub fn try_update_connection(
        &self,
        name: &str,
        def: ConnectionDef,
    ) -> Result<AddOutcome, String> {
        let mut book = self.book.write().unwrap_or_else(|e| e.into_inner());
        let lock = book.path.as_ref().and_then(|p| BookLock::acquire_exclusive(p));

        if let Some(path) = book.path.clone()
            && path.is_file()
        {
            match ConnectionBook::read_from(&path) {
                Ok(mut fresh) => {
                    fresh.path = Some(path);
                    *book = fresh;
                }
                Err(e) => {
                    tracing::warn!("reload connections before update failed: {e}; 基于内存视图继续")
                }
            }
        }

        if !book.entries().contains_key(name) {
            return Err(format!(
                "connection `{name}` not found; call `connections_list` or `add_connection`"
            ));
        }

        let new_key = crate::db::target_key(&def.user, &def.dsn).map_err(|e| e.to_string())?;
        for (existing_name, existing) in book.entries() {
            if existing_name == name {
                continue;
            }
            if let Ok(key) = crate::db::target_key(&existing.user, &existing.dsn)
                && key == new_key
            {
                return Err(format!(
                    "another connection `{existing_name}` already targets the same \
                     database (user/host/port/service)"
                ));
            }
        }

        book.update(name, def);

        let (saved, save_error) = match book.save() {
            Ok(_) => (true, None),
            Err(e) => {
                tracing::error!("persist update of `{name}` failed: {e}");
                (false, Some(e))
            }
        };
        drop(lock);
        Ok(AddOutcome {
            saved,
            save_error,
        })
    }

    /// 幂等复用检查：若目标连接已在多会话表中打开且 ping 健康，将其设为活跃会话并直接复用。
    /// 锁内仅克隆廉价的 `Db`（内部 `Arc`）与 `banner`，网络 IO 在锁外执行，避免阻塞写锁。
    pub async fn check_reusable_session(&self, name: &str) -> Option<(String, crate::db::SessionInfo)> {
        let (db, banner) = {
            let guard = self.sessions.read().await;
            let session = guard.sessions.get(name)?;
            (session.db.clone(), session.banner.clone())
        };
        if db.ping().await.is_err() {
            return None;
        }
        let info = db.session_info().await.ok()?;
        let mut mgr = self.sessions.write().await;
        if mgr.sessions.contains_key(name) {
            mgr.active = Some(name.to_string());
            Some((banner, info))
        } else {
            None
        }
    }

    /// 取当前活跃会话的只读句柄；未连接返回 NotConnected。
    pub async fn session(&self) -> Result<SessionRef<'_>, DbError> {
        let guard = self.sessions.read().await;
        let Some(active_name) = guard.active.clone() else {
            return Err(DbError::NotConnected);
        };
        if !guard.sessions.contains_key(&active_name) {
            return Err(DbError::NotConnected);
        }
        Ok(SessionRef {
            _guard: guard,
            active_name,
        })
    }

    /// 按名称获取已打开会话的廉价 `Db` 克隆及是否为当前活跃会话。
    pub async fn session_db_by_name(&self, name: &str) -> Option<(Db, bool)> {
        let guard = self.sessions.read().await;
        let session = guard.sessions.get(name)?;
        let is_active = guard.active.as_deref() == Some(name);
        Some((session.db.clone(), is_active))
    }

    /// 建立会话并设为活跃（仅替换同名旧池，其余已打开会话保持存活）。
    pub async fn set_session(&self, name: &str, db: Db, banner: String) {
        let old = {
            let mut mgr = self.sessions.write().await;
            mgr.active = Some(name.to_string());
            mgr.sessions.insert(
                name.to_string(),
                Session {
                    name: name.to_string(),
                    connected_at: Utc::now(),
                    db,
                    banner,
                },
            )
        };
        if let Some(old) = old {
            old.db.close();
        }
    }

    /// 关闭并取走当前活跃会话；若仍有其他打开会话，则自动切换活跃指针到第一个剩余会话。
    pub async fn take_session(&self) -> Option<Session> {
        let mut mgr = self.sessions.write().await;
        let active = mgr.active.take()?;
        let removed = mgr.sessions.remove(&active);
        mgr.active = mgr.sessions.keys().next().cloned();
        removed
    }

    /// 关闭并取走指定名称的会话；若移除的正好是当前活跃会话，则切换到第一个剩余会话。
    pub async fn take_session_by_name(&self, name: &str) -> Option<Session> {
        let mut mgr = self.sessions.write().await;
        let removed = mgr.sessions.remove(name)?;
        if mgr.active.as_deref() == Some(name) {
            mgr.active = mgr.sessions.keys().next().cloned();
        }
        Some(removed)
    }

    /// 列出全部已打开的会话（按连接名有序）。
    pub async fn list_active_sessions(&self) -> Vec<ActiveSessionSummary> {
        let guard = self.sessions.read().await;
        let mut out = Vec::with_capacity(guard.sessions.len());
        for (name, s) in &guard.sessions {
            out.push(ActiveSessionSummary {
                connection_name: name.clone(),
                is_active: guard.active.as_deref() == Some(name.as_str()),
                in_transaction: s.db.in_tx(),
                connected_since: s.connected_at.to_rfc3339(),
                database_banner: s.banner.clone(),
                pool: s.db.pool_stats(),
            });
        }
        out
    }
}

/// 会话只读借用守卫：持有 RwLock 读锁期间可安全并发查询。
pub struct SessionRef<'a> {
    _guard: tokio::sync::RwLockReadGuard<'a, SessionManager>,
    active_name: String,
}

impl SessionRef<'_> {
    #[inline]
    pub fn name(&self) -> &str {
        &self.active_name
    }

    pub fn db(&self) -> &Db {
        match self._guard.sessions.get(&self.active_name) {
            Some(s) => &s.db,
            None => unreachable!("SessionRef 只在会话存在时构造"),
        }
    }
}
