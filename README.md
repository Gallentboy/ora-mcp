# ora-mcp

纯 Rust 编写的 Oracle 数据库 MCP 服务器（Model Context Protocol），为大模型（Claude Desktop、Cursor、Cline、ZCode 等）提供轻量、快速、开箱即用的 Oracle 数据库操作能力。

- **零依赖与单二进制**：纯 Rust（Edition 2024）原生实现 TNS/TTC 协议，默认使用 `mimalloc` 全局分配器，**无需安装 Java 运行时，无需安装 Oracle Instant Client（无 C 动态库依赖）**，编译产物仅一个独立二进制文件。
- **协议层**：基于官方 [rmcp](https://crates.io/crates/rmcp) 3.8 规范（stdio 传输）。
- **连接池与高可用**：基于 [deadpool](https://crates.io/crates/deadpool) 0.13 managed 连接池，自带**断线自动换新重试**（最多 3 次）、**60 秒心跳保活**、以及 `connect` 工具的**幂等测活复用**。
- **只读安全模式**：支持启动参数 `--read-only` 或环境变量 `ORA_MCP_READ_ONLY=1/true/yes/on`，阻断所有写操作。
- **ORA 中文智能翻译**：内置 19c 全量 20362 条错误译文 + 87 条精简兜底；当服务器未安装消息文件报 `Message NNN not found` 时，自动重组为中文三段式（消息/原因/建议）并将服务器真实参数按占位符注入还原。

---

## 工具清单（25 个）

| 工具 | 说明 |
|---|---|
| `connections_list` | 列出已保存的命名连接（密码永不返回），支持名称子串过滤 |
| `add_connection` | **运行时新增连接并落盘**：支持 `host[:port]/service` 与 `host[:port]/sid:<SID>`，自动测活并拒绝重复（同名或相同目标） |
| `update_connection` | 更新已保存连接的 `user` / `password` / `dsn` 并原子落盘 |
| `remove_connection` | 删除已保存连接（同步关闭同名活跃或后台会话） |
| `test_connection` | 不切换当前会话，独立测活并返回耗时 `elapsed_ms` 与版本 banner |
| `connect` | 按名称连接数据库（多会话保留其他已开池），返回版本 banner 上下文；自带**幂等测活复用** |
| `disconnect` | 断开当前活跃会话（或指定 `connection_name` 的已开会话） |
| `sessions_list` | 列出全部已打开的多连接会话、活跃标记、事务状态与连接池指标 |
| `connection_stats` | **查询连接与池状态**：同时汇报客户端池指标与 Oracle 服务端会话指标 |
| `query` | 只读查询（SELECT/WITH，自动跳过前导注释），支持位置绑定参数 `params`（`:1`, `:2`, ...）与 `timeout_secs` 超时保护 |
| `export_csv` | **流式导出只读查询结果到指定 CSV 文件**（路径必填，默认不覆盖，原子落盘，O(1) 内存，默认上限 100,000 / 硬上限 1,000,000 行，支持 `delimiter` / `utf8_bom` / `header` / `params` / `timeout_secs`） |
| `read_lob_chunk` | 分页读取超长 CLOB/BLOB 字段（`DBMS_LOB.GETLENGTH` + `DBMS_LOB.SUBSTR`，支持 1-based `offset`/`length` 与 `params`） |
| `execute_sql` | 执行 DDL、DML、匿名 PL/SQL 块（无显式事务时自动提交，事务内返回 `committed: false`）；支持 `capture_output: true` 读取 `DBMS_OUTPUT` 与返回隐式结果集 `implicit_rows`；程序单元编译自动定位 `USER_ERRORS`（只读模式下拒绝） |
| `begin_tx` | 开启显式事务（独占一条连接禁用自动提交，直到 `commit` 或 `rollback`） |
| `commit` | 提交当前显式事务并归还连接至池 |
| `rollback` | 回滚当前显式事务并归还连接至池 |
| `execute_sql_file` | **执行 SQL 脚本文件**（等价于 `@file.sql`）：支持 `dry_run` 预演、自动识别 `;` 与 PL/SQL 独立行 `/`、UTF-8/GB18030 自动回退 |
| `list_objects` | 列出 schema 对象（TABLE/VIEW/PROCEDURE/FUNCTION/SEQUENCE/PACKAGE/PACKAGE BODY/TRIGGER/INDEX/TYPE/SYNONYM/MATERIALIZED VIEW），支持 LIKE 与跨 schema `owner` 过滤 |
| `describe_table` | 结构化描述表/视图（列定义、类型/精度、可空、默认值、列注释、PK/UK/FK/CHK 约束与 `num_rows` 估算行数） |
| `get_indexes` | 查询索引及有序索引列（支持按 `table_name` / `owner` 过滤） |
| `get_relationships` | 查询外键引用拓扑（子表 → 父表，支持按 `table_name` / `owner` 过滤） |
| `search_source` | 在 `USER_SOURCE` / `ALL_SOURCE` 中大小写不敏感检索 PL/SQL 源码 |
| `get_ddl` | 通过 `DBMS_METADATA.GET_DDL` 提取对象的完整 CREATE DDL（自动规范化 `PACKAGE_BODY` / `MATERIALIZED_VIEW`） |
| `explain_plan` | 支持 `sql`（`EXPLAIN PLAN` + `DBMS_XPLAN.DISPLAY`）和 `sql_id`（`DBMS_XPLAN.DISPLAY_CURSOR` 真实计划） |
| `db_health_check` | 一键健康诊断：汇总 `INVALID` 对象、`USER_ERRORS`，有权限时附带 `v$locked_object` 数量与阻塞会话 |

---

## 配置与持久化

连接配置默认存储在二进制同级目录的混淆文件中：`<二进制所在目录>/.connections`。
- 采用魔数 `ORAMCP2` + 16 字节随机盐 + SHA-256 密钥流 XOR 混淆（`chmod 600` 仅当前 OS 用户可读），避免密码直接明文可见。
- **多进程并发安全**：写入由 `.connections.lock` 文件锁（flock）保护，锁内重读磁盘最新数据，保证多个并发客户端会话不覆盖更新。
- 密码也可不在文件中存储：由环境变量 `ORA_MCP_PASSWORD_<连接名大写>`（或兼容的 `SQLCL_MCP_PASSWORD_<连接名大写>`）提供。
- DSN 格式：默认 `host[:port]/service`，老旧 11g 实例可使用 `host[:port]/sid:<SID>`。

---

## 客户端接入示例（stdio）

在任何支持 MCP 协议的客户端中添加：

```json
{
  "mcpServers": {
    "ora-mcp": {
      "command": "/path/to/ora-mcp",
      "args": ["--read-only"],
      "env": {
        "RUST_LOG": "info"
      }
    }
  }
}
```

> **提示**：需要允许写操作时去掉 `"args": ["--read-only"]`（也可通过环境变量 `ORA_MCP_READ_ONLY=1` 控制）。
> **使用技巧**：无需手动编辑配置文件！在对话中直接告诉 AI：“帮我连上 `scott/tiger@dbhost.example.com:1521/ORCLPDB1`”，AI 会调用 `add_connection` 自动完成注册、测活与持久化。

---

## 构建与运行

```sh
# 调试构建
cargo build

# 优化发布构建
cargo build --release

# 静态代码检查（严格强制禁用 stdout print 宏，保护 JSON-RPC 协议通道）
cargo clippy
```

**macOS ARM64 部署注意**：如果复制二进制到 `/usr/local/bin` 等目录，受 macOS AMFI 签名机制影响需要重新签名：
```sh
cp target/release/ora-mcp /usr/local/bin/ && codesign --force --sign - /usr/local/bin/ora-mcp
```

---

## 日志

采用 `tracing` 双通道输出：
- **stderr**：终端调试与客户端实时捕获；
- **滚动文件**：自动在 `<二进制所在目录>/mcp.log.YYYY-MM-DD` 按天非阻塞滚动落盘，每行附带进程 `[PID]`，方便多进程会话排查；
- 日志级别由 `RUST_LOG` 环境变量控制（默认 `info`）。

---

## 致谢（Credits）

- 本项目的底层网络通信与密码加解密握手实现，参考并启发自优秀的开源项目 **[go-ora](https://github.com/sijms/go-ora)**（MIT License），向原作者 Sijms 致敬！
- 协议层基于官方 **[rmcp](https://crates.io/crates/rmcp)** SDK。

---

## 免责声明（Disclaimer）

- 本项目为一个独立开发的纯 Rust 开源项目，**非 Oracle Corporation 官方产品**，亦与 Oracle 官方没有任何隶属、认可或商业合作关系。
- Oracle 及相关产品标识均为其各自商标持有人的注册商标。
- 本项目按 MIT 或 Apache-2.0 协议开源，仅供学习、测试与工程集成使用。
