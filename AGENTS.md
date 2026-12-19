# AGENTS.md — syslog（TPLink 上网行为审计）

> 项目契约，≤100 行。全局纪律见全局记忆，本文件不重复。
> 详细架构/运维/坑位：`docs/架构与运维_v3.3_2026-12-18.md`（本文件只放摘要+链接）。

## 1. 意图与边界
- 做什么：TP-Link 路由器 syslog 采集（UDP 514）+ Web 审计后台（TCP 8080），生产机为 Windows 虚机（主机名不入仓库）。
- **不做什么**：不换数据库（SQLite 在此量级够用，迁移 PG/MySQL 已被否决）；不做通用日志平台；
  不引入外网运行时依赖（PSL 离线、图标代理走 settings）。
- 运行环境：Windows，Python 3.11.9（官方安装版，路径见本机环境），
  SQLite 3.45.1（**不支持 DELETE...LIMIT**）；git 在 `C:\Program Files\Git\cmd\git.exe`（不在 PATH）。

## 2. 技术契约
| 项 | 选型 | 版本 | 备注 |
|---|---|---|---|
| 语言 | Python | 3.11.9 | 禁止嵌入/便携版 |
| Web | Flask | requirements.txt 锁定 | 开发服务器直跑，无 WSGI |
| 存储 | SQLite WAL | 3.45.1 | 单写者串行（_WRITE_LOCK） |
| 前端 | 原生 JS + ECharts | 本地 static | 无构建链 |
禁止引入上表之外的库；新依赖先征得同意。

## 3. 架构决策（被否决方案不得复活）
| 决策 | 选择 | 被否决方案 |
|---|---|---|
| 进程模型 | receiver/ingestd/web 三进程 + spool 持久队列，单 watchdog 托管 | 单进程继续打补丁（已到天花板）；多个计划任务各管一进程 |
| 统计 | hourly/min10 预聚合家族，入库增量维护 | 直查 logs 大表聚合（慢写根因） |
| 索引 | 聚合 SQL 永久 `INDEXED BY idx_ts`；4 个冗余单列索引已删（v3.3-C） | ANALYZE 修误选（实测无效） |
| WAL | commit 不做 checkpoint；独立线程 10s PASSIVE + prune 后 TRUNCATE | commit 内联 checkpoint |
| 自启 | 唯一入口 `\SyslogWatchdog`（SYSTEM/PT0S）+ tools/setup_autostart.ps1（本机独有，不入仓库） | bat/vbs 多套启停（已退役） |
| 分页 | logs 键集分页（before_id 游标栈）+ COUNT 60s TTL；sys_logs 小表保留 OFFSET（v3.4-P3） | 深 OFFSET 翻页 |
| 停机维护 | data/MAINTENANCE 维护门：web/ingest 启动阶段 idle 不连库，外部独占 VACUUM；auto_vacuum=INCREMENTAL + prune 增量回收（v3.4-P9） | 杀进程停机（watchdog 5s 拉回） |

## 4. 目录约定
- 数据层 `db/` 包（schema/core/ingest/query/lookup/admin/settings/maint/backfill），对外 `db.X` 不变。
- Web：`app.py` 薄入口 + `webctx.py` 公共上下文 + `routes_*.py`；端点函数名即 url_for 名，不得改名。
- 前端：`static/js/common.js` 公共 + 按页 js（dashboard/logs/syslog/export/hosts/devices），base.html 挂 common + `{% block scripts %}`；无构建链，全局作用域共享。
- `data/` 运行时（库/spool/日志，gitignore）；`tmp/` 临时脚本，完成后送回收站。
- `config.py` **skip-worktree**：本机监听地址不入仓库，禁止提交本机版、禁止解除该标记。
  `git update-index --cacheinfo` 会清掉 skip-worktree 位，用后必须 `--skip-worktree` 补回。

## 5. 规范
- 提交：中文信息，版本前缀（如 v3.3-C）；源码必须与文档同提交（hook 拦截）。
- 路由/模块拆分验收：test_client + session_transaction 实跑全部端点，路由表对照不够。
- 版本号：`VERSION.txt` 顶部追加段 + `修改记录.md` 顶部摘要 + `config.APP_VERSION`。
- public 仓库脱敏：内网 IP 写 192.168.x.x，token 只存 settings 表，绝不入代码/文档；
  主机名写"生产机"、用户目录路径写 `<prod-root>`/`~/` 占位符，示例 IP 避开真实网段。

## 6. 禁止事项与坑（一行一条）
- `git rm` 在本机挂起（原因未明）：暂存删除用 `git add <已删文件>`。
- `taskkill` 在本机挂起（连无效 PID 也挂）：结束进程用 `Stop-Process`，SYSTEM 进程走 RunAs 提权脚本。
- pwsh 内联 `python -c` 含双引号会被破坏：复杂检查写 `tmp\*.py` 再执行。
- 回收站操作用 `powershell.exe`（5.1）的 VisualBasic FileIO；pwsh 7 无此 API。
- `db._ro_conn()` 线程局部缓存连接，调用方不得 close。
- `insert_many`：named 绑定字段必须齐全；module 为 behavior_ctl/web_usage 进 logs，其余进 sys_logs。
- WAL 文件大小只是水位，欠账看 PASSIVE 帧数；只读连接跑 wal_checkpoint 报 disk I/O 属预期。
- sitename 888 宕机不自愈：进程可能活着但不 LISTEN（会话派生孤儿）；须 `sitename\deploy.ps1` 注册 SiteNameService，恢复后重启 ingestd 才解解析熔断（架构文档坑 12）。
- 守卫三态：持锁者 prune/backfill/import 放宽 900s；跨进程持锁登记不共享，外部脚本长持锁会触发 ingestd 自杀重启（spool 兜底不丢）。
- 大库 VACUUM 会留下等量 WAL：收官必须 `wal_checkpoint(TRUNCATE)`；若 WAL 待恢复又遇
  ingestd 卡死守卫自杀重启，恢复会永远重来（app.py 报 locked 重启风暴）→ 重挂 `data/MAINTENANCE`
  挡住在库写入方，独占归档完再删标志（详见架构文档 §5 坑11）。
- 服务必须由 SYSTEM 计划任务派生，禁止由豆包进程派生（全局偏好）。
- 维护门标志用完必须删除，否则 web/ingest 永久 idle；VACUUM 前确认无其他库连接（含只读）。

## 7. 源码地图
- `receiver.py` UDP 收包→spool，零 DB；capture 分流在此。
- `ingestd.py` 消费 spool 入库 + prune/backfill/checkpoint/域名解析 + 卡死守卫。
- `spool.py` 分钟滚动 append-only 队列 + 原子位点（at-least-once）。
- `watchdog.py` 托管三子进程，各自拉起。
- `app.py` Web 入口；`webctx.py` app 对象/装饰器/TTL 缓存。
- `routes_pages.py` `routes_stats.py` `routes_logs.py` `routes_admin.py` `routes_icons.py` 路由。
- `db/schema.py` DDL；`db/core.py` 连接/写锁/WAL；`db/ingest.py` 批量入库+聚合增量。
- `db/query.py` 统计只读+流式导出+keyset 分页；`db/lookup.py` 页面 lookup；`db/admin.py` 管理写。
- `db/settings.py` settings/图标/域名缓存；`db/maint.py` 迁移/删除/prune/维护门；`db/backfill.py` 回填族。
- `static/js/` 按页前端（common 公共）；`templates/` 按页挂 scripts 块。
- `parser.py` 报文解析；`metrics.py` 主机指标；`domain_resolver.py` 网站名解析（token 在 settings）。
- `config.py` 本机配置（skip-worktree）；自启注册脚本 tools/setup_autostart.ps1（gitignore，本机独有，不入仓库）。

## 8. 路由表
| 任务类型 | 必读 | 禁止 |
|---|---|---|
| 新会话接手 | `docs/架构与运维_v3.3_2026-12-18.md` | 全量加载 docs |
| 查约束/坑 | 本文件 §6 + 架构文档 §5 | 假设未记录功能存在 |
| 查决策/历史 | `修改记录.md`、`VERSION.txt` | 引用 2026-12-18 前的旧 commit 哈希（已重写，映射见架构文档 §4） |
| 环境/部署 | `部署说明.md`、`README.md` | 引用已退役 bat/vbs |

## 9. 待定（未确认不得实施）
- 无（stop.bat 与 hosts_note 三份 CSV 已于 2026-12-18 送回收站；P9/P3/D5 与超行数拆分已在 v3.4 落地）。