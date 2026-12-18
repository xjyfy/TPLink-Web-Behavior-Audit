# -*- coding: utf-8 -*-
"""db.schema: 建表 DDL（纯数据）。"""


_SCHEMA = """
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  device_name TEXT,
  device_ip TEXT,
  module TEXT,
  level TEXT,
  raw TEXT,
  usergroup TEXT,
  host_ip TEXT,
  mac TEXT,
  assigned_ip TEXT,
  event_type TEXT,
  web_group TEXT,
  url TEXT,
  domain TEXT,
  app_category TEXT,
  app_name TEXT,
  dns_query TEXT
);
CREATE INDEX IF NOT EXISTS idx_ts ON logs(ts);
CREATE INDEX IF NOT EXISTS idx_host ON logs(host_ip);
-- v3.3-C：删除 4 个冗余单列索引（与复合索引高度重复，入库写放大 + 优化器误选源头）。
-- DROP IF EXISTS 幂等：新库无操作，老库初始化时一次性清理。
DROP INDEX IF EXISTS idx_event;
DROP INDEX IF EXISTS idx_domain;
DROP INDEX IF EXISTS idx_appcat;
DROP INDEX IF EXISTS idx_appname;
-- 复合索引：时间过滤 + 聚合列（覆盖最常见的查询模式）
CREATE INDEX IF NOT EXISTS idx_ts_domain ON logs(ts, domain);
CREATE INDEX IF NOT EXISTS idx_ts_appname ON logs(ts, app_name);
CREATE INDEX IF NOT EXISTS idx_ts_host ON logs(ts, host_ip);
CREATE INDEX IF NOT EXISTS idx_ts_event ON logs(ts, event_type);
CREATE INDEX IF NOT EXISTS idx_ts_appcat ON logs(ts, app_category);

-- 设备管理日志（设备系统日志）独立表：
-- logs 只保留行为审计(behavior_ctl)与上网行为(web_usage)两类，
-- 其余（DHCP、Portal 模板下载、Web 登录、重启等）全部落这张小表，
-- 查询只需扫几十到几千行，避免在千万级的 logs 上做 NOT IN 全表过滤。
CREATE TABLE IF NOT EXISTS sys_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  device_name TEXT,
  device_ip TEXT,
  module TEXT,
  level TEXT,
  event_type TEXT,
  host_ip TEXT,
  mac TEXT,
  assigned_ip TEXT,
  url TEXT,
  domain TEXT,
  raw TEXT
);
CREATE INDEX IF NOT EXISTS idx_sys_ts ON sys_logs(ts);
CREATE INDEX IF NOT EXISTS idx_sys_module ON sys_logs(module);
CREATE INDEX IF NOT EXISTS idx_sys_event ON sys_logs(ts, event_type);

CREATE TABLE IF NOT EXISTS admin (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE,
  pw_hash TEXT,
  role TEXT DEFAULT 'admin',
  created_at TEXT
);

CREATE TABLE IF NOT EXISTS hosts (
  mac TEXT PRIMARY KEY,
  ip TEXT,
  hostname TEXT DEFAULT '',
  first_seen TEXT,
  last_seen TEXT,
  note TEXT DEFAULT ''
);
-- 按 IP 反查终端记录（入库时按 host_ip 批量刷新 last_seen 需要）
CREATE INDEX IF NOT EXISTS idx_hosts_ip ON hosts(ip);

CREATE TABLE IF NOT EXISTS devices (
  device_ip TEXT PRIMARY KEY,
  device_name TEXT,
  custom_name TEXT DEFAULT '',
  enabled INTEGER DEFAULT 1
);

-- 排除 IP 列表：命中该列表的访问日志直接丢弃（不入库、不调网站名查询）
CREATE TABLE IF NOT EXISTS excluded_ips (
  ip TEXT PRIMARY KEY,
  note TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now','localtime'))
);

-- 应用类别统计表：所有在日志中出现过的 app_category，收到新类别自动累加（供日志查询类别下拉等使用）
CREATE TABLE IF NOT EXISTS app_categories (
  name TEXT PRIMARY KEY,
  n INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT,
  last_seen TEXT
);

-- 每小时预聚合汇总表：收到日志时增量累加，趋势查询读此表（O(小时数)），避免对 logs 大表全表聚合。
-- hourly_total: 每小时日志总数（ts 截取到小时）
CREATE TABLE IF NOT EXISTS hourly_total (
  hour TEXT PRIMARY KEY,
  total INTEGER NOT NULL DEFAULT 0
);
-- hourly_hosts: 每小时出现过的去重 host_ip（用于每小时在线终端数）
CREATE TABLE IF NOT EXISTS hourly_hosts (
  hour TEXT NOT NULL,
  host_ip TEXT NOT NULL,
  PRIMARY KEY (hour, host_ip)
);
CREATE INDEX IF NOT EXISTS idx_hh_hour ON hourly_hosts(hour);
-- hourly_host: 每小时各终端(host_ip)的日志条数（供终端 TOP 排行，v3.3-C 新增）。
-- 与 hourly_hosts（去重存在性，供在线判定）分工不同，互不影响。
CREATE TABLE IF NOT EXISTS hourly_host (
  hour TEXT NOT NULL,
  host_ip TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, host_ip)
);
CREATE INDEX IF NOT EXISTS idx_hhost_hour ON hourly_host(hour);
-- 每10分钟预聚合表：供趋势图按10分钟一个点显示（避免扫描 logs 大表）。
-- min10_total: 每10分钟日志总数；min10_hosts: 每10分钟出现的去重 host_ip。
-- 桶键格式 'YYYY-MM-DD HH:MM'（分钟为10的倍数）。
CREATE TABLE IF NOT EXISTS min10_total (
  min10 TEXT PRIMARY KEY,
  total INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS min10_hosts (
  min10 TEXT NOT NULL,
  host_ip TEXT NOT NULL,
  PRIMARY KEY (min10, host_ip)
);
-- hourly_app: 每小时应用聚合（热门应用 / 应用类别 / 网络协议）
CREATE TABLE IF NOT EXISTS hourly_app (
  hour TEXT NOT NULL,
  app_category TEXT NOT NULL DEFAULT '',
  app_name TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, app_category, app_name)
);
-- hourly_domain: 每小时域名聚合（热门网站）
CREATE TABLE IF NOT EXISTS hourly_domain (
  hour TEXT NOT NULL,
  domain TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, domain)
);
-- hourly_device: 每小时设备聚合（设备列表：数量 + 最近时间）
CREATE TABLE IF NOT EXISTS hourly_device (
  hour TEXT NOT NULL,
  device_ip TEXT NOT NULL,
  device_name TEXT,
  n INTEGER NOT NULL DEFAULT 0,
  last_ts TEXT,
  PRIMARY KEY (hour, device_ip)
);
-- hourly_host_cat: 每小时各终端(host_ip)各应用类别的使用次数（供按终端统计的应用排行，如娱乐应用TOP）
CREATE TABLE IF NOT EXISTS hourly_host_cat (
  hour TEXT NOT NULL,
  host_ip TEXT NOT NULL,
  app_category TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, host_ip, app_category)
);
CREATE INDEX IF NOT EXISTS idx_hhc_cat ON hourly_host_cat(app_category, hour);

-- 域名/IP ↔ 网站名 长期数据表（对接 site-name-service，仅用于系统数据显示查询；域名/IP 唯一）
CREATE TABLE IF NOT EXISTS domain_site (
  domain TEXT PRIMARY KEY,
  site_name TEXT DEFAULT '',
  geo_tag TEXT DEFAULT '',
  updated_at TEXT
);
-- 域名/IP ↔ 网站名 24 小时缓存表（入库异步解析时先查此表，命中跳过；到期清理回写 domain_site）
CREATE TABLE IF NOT EXISTS domain_cache (
  domain TEXT PRIMARY KEY,
  site_name TEXT DEFAULT '',
  geo_tag TEXT DEFAULT '',
  expire_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_dc_expire ON domain_cache(expire_at);
"""
