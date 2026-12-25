//! 进程级共享状态：配置 + 指标 + 缓存 + 后端池 + 认证 + 存储。
//!
//! 网关面与管理面都持有同一个 `Arc<AppState>`，因此 WebUI 改完配置，
//! 正在处理中的连接和新连接都会立刻看到新值，无需重启。
//!
//! 覆盖语义（行为契约，别改）：
//! 1. 启动参数只影响本次进程的生效值，永不写回文件；
//! 2. 文件被外部改动后重新加载，覆盖继续生效；
//! 3. 管理面显式提交等于"用户此刻的明确意图"，解除行为类覆盖；
//!    监听地址已 bind，只能重启换端口。

use crate::auth::AuthState;
use crate::backends::BackendRegistry;
use crate::cache::{CacheStats, ResponseCache};
use crate::config::{Config, Overrides, ResolvedPaths, MAX_SAMPLE_MS, MIN_SAMPLE_MS};
use crate::storage::{AuditEntry, AuditLog, ConfigHistory, SnapshotMeta};
use crate::waf::BolaTracker;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

/// 计数器上限，防止被扫描器刷爆内存
const MAX_TRACKED_KEYS: usize = 2048;

/// 统计分片数。每请求的 UA/IP/状态码/排行榜聚合以前全挤在一把全局 Mutex 上，
/// 8 核压测时这把锁把吞吐卡在 ~18 万 req/s（再多核也只是排队）。
/// 按工作线程固定分片后各核写各自的分片，锁基本不再跨核争用。
/// 必须是 2 的幂（取模用位与）。
const STATS_SHARDS: usize = 16;
const MAX_TRACKED_KEYS_PER_SHARD: usize = {
    let n = MAX_TRACKED_KEYS / STATS_SHARDS;
    if n == 0 { 1 } else { n }
};

static NEXT_STATS_SHARD: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// 当前线程固定落入的统计分片：线程首次访问时领一个编号。
    /// 数据面每核一个常驻 worker 线程，8 核刚好各拿一个独立分片，天然零争用。
    static STATS_SHARD: usize =
        (NEXT_STATS_SHARD.fetch_add(1, Ordering::Relaxed) as usize) & (STATS_SHARDS - 1);
}

#[inline]
fn shard_index() -> usize {
    STATS_SHARD.with(|v| *v)
}

/// 按工作线程分片的计数器，接口与 `AtomicU64` 的热路径子集一致
/// （fetch_add / load / store），调用点不用改。
/// 8 核下 `requests` / `bytes_in` 每请求各写一次同一条缓存行，跨核 RMW
/// 会把整行来回抢；分片后各核只写自己的槽，读的时候求和。
pub struct Counter {
    shards: [AtomicU64; STATS_SHARDS],
}

impl Default for Counter {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl std::fmt::Debug for Counter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Counter").field(&self.load(Ordering::Relaxed)).finish()
    }
}

impl Counter {
    #[inline]
    pub fn fetch_add(&self, n: u64, _order: Ordering) -> u64 {
        self.shards[shard_index()].fetch_add(n, Ordering::Relaxed)
    }

    #[inline]
    pub fn fetch_sub(&self, n: u64, _order: Ordering) -> u64 {
        self.shards[shard_index()].fetch_sub(n, Ordering::Relaxed)
    }

    pub fn load(&self, _order: Ordering) -> u64 {
        let mut sum = 0u64;
        for s in &self.shards {
            sum = sum.wrapping_add(s.load(Ordering::Relaxed));
        }
        sum
    }

    /// 测试/恢复用：把值放到 0 号槽并清空其它槽。
    pub fn store(&self, v: u64, _order: Ordering) {
        for (i, s) in self.shards.iter().enumerate() {
            s.store(if i == 0 { v } else { 0 }, Ordering::Relaxed);
        }
    }
}

/// 单个统计分片：画像计数（UA/IP/状态码/规则）+ 排行榜聚合。
/// 放在同一把锁里——record_hit 每请求只加一次锁。
#[derive(Default)]
struct ShardStats {
    ua: HashMap<String, u64>,
    ip: HashMap<String, u64>,
    rules: HashMap<String, u64>,
    status: HashMap<u16, u64>,
    store: crate::stats::StatsStore,
}

/// 每请求都会写的原子计数器隔到独立缓存行：8 核下 requests / bytes_in / bytes_out
/// 原本挤在一条 64B 线上，各核写各自的字段也会互相把整行打回共享态再抢独占。
/// 热字段后补 7 个 u64（56B），下一个字段正好落在下一条缓存行。
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct Metrics {
    pub requests: Counter,
    _pad_requests: [u64; 7],
    pub errors: Counter,
    _pad_errors: [u64; 7],
    pub upstream_ms: Counter,
    _pad_upstream: [u64; 7],
    pub reloads: Counter,
    _pad_reloads: [u64; 7],
    pub bytes_in: Counter,
    _pad_bytes_in: [u64; 7],
    pub bytes_out: Counter,
    _pad_bytes_out: [u64; 7],
    _pad_after_out: [u64; 7],
    pub cache_hit: Counter,
    _pad_cache_hit: [u64; 7],
    pub cache_miss: Counter,
    _pad_cache_miss: [u64; 7],
    pub waf_hits: Counter,
    _pad_waf_hits: [u64; 7],
    pub waf_blocks: Counter,
    pub waf_skipped: Counter,
    /// 被 IP 名单挡掉的请求数（与 WAF 拦截分开算，混在一起就说不清查的是什么）
    pub ip_blocks: Counter,
    /// 被背压拒掉的请求数（在途上限）。和 WAF 拦截分开：
    /// 这个数是"资源不够"而不是"请求可疑"，处理方式完全不同。
    pub backpressure_rejects: Counter,
    /// 被规则限速拒掉的请求数（QPS 令牌桶）
    pub rate_limited: Counter,
    pub ws_upgrades: Counter,
    /// 当前管理面 WebSocket 连接数（0 = 前端已回退到轮询）
    pub ws_clients: Counter,
    pub tls_handshakes: Counter,
    /// 压缩省下的字节数（原长 - 压缩后），用来回答"这功能到底值不值得开"
    pub bytes_saved: Counter,
}

/// 只在已持锁的分片里调用：命中已有键零分配。
fn bump_map(map: &mut HashMap<String, u64>, key: &str) {
    if key.is_empty() {
        return;
    }
    if let Some(v) = map.get_mut(key) {
        *v += 1;
        return;
    }
    if map.len() < MAX_TRACKED_KEYS_PER_SHARD {
        map.insert(key.to_string(), 1);
    }
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct MetricsSnapshot {
    pub requests: u64,
    pub errors: u64,
    pub avg_upstream_ms: u64,
    pub reloads: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub cache_hit: u64,
    pub cache_miss: u64,
    pub cache_hit_rate: f64,
    pub cache: CacheStats,
    pub waf_hits: u64,
    pub waf_blocks: u64,
    pub waf_skipped: u64,
    pub waf_hit_rate: f64,
    pub ws_upgrades: u64,
    pub tls_handshakes: u64,
    pub bytes_saved: u64,
    /// 背压拒掉的数量（资源不够，不是请求可疑）
    pub backpressure_rejects: u64,
    /// 规则限速拒掉的数量
    pub rate_limited: u64,
    /// 当前在途请求数——这个数是"现在"，不是累计
    pub in_flight: usize,
    pub status: Vec<(u16, u64)>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Sample {
    pub requests: u32,
    pub errors: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub cache_hit: u32,
    pub cache_miss: u32,
    pub waf_blocks: u32,
    pub upstream_ms: u64,
}

impl Sample {
    /// 合并两个桶：这些都是"桶内增量"，相加即可。
    /// upstream_ms 是累计耗时，合并后除以 requests 仍是正确的平均延迟。
    pub fn merge(&mut self, o: &Sample) {
        self.requests = self.requests.saturating_add(o.requests);
        self.errors = self.errors.saturating_add(o.errors);
        self.bytes_in = self.bytes_in.saturating_add(o.bytes_in);
        self.bytes_out = self.bytes_out.saturating_add(o.bytes_out);
        self.cache_hit = self.cache_hit.saturating_add(o.cache_hit);
        self.cache_miss = self.cache_miss.saturating_add(o.cache_miss);
        self.waf_blocks = self.waf_blocks.saturating_add(o.waf_blocks);
        self.upstream_ms = self.upstream_ms.saturating_add(o.upstream_ms);
    }
}

/// 每个 IP 的连接记账（连接池限流用）。
struct ConnStat {
    active: u32,
    window_start: Instant,
    window_count: u32,
}

pub struct AppState {
    /// 每请求热读的配置快照。用 ArcSwap 无锁读：8 核并发下 tokio RwLock 的读锁
    /// 也是在一条共享缓存行上做原子加减，每请求一次会把各核串到同一条线上。
    config: arc_swap::ArcSwap<Config>,
    /// 写配置时串行化（管理面提交 / 热重载 / 回溯），保证「读-改-写」不打架。
    config_write: tokio::sync::Mutex<()>,
    pub config_path: PathBuf,
    /// 配置版本号：每次成功写盘/重载自增，用于管理面乐观锁，防止旧页面覆盖新配置
    config_rev: AtomicU64,
    /// 启动时解析出的落盘路径；配置文件里改了目录，下次启动生效（错误页除外，按请求重算）
    pub paths: ResolvedPaths,
    overrides: RwLock<Overrides>,
    pub started_at: Instant,
    pub metrics: Metrics,
    history: Mutex<crate::history::History>,
    /// 分片统计（UA/IP/状态码/规则 + 排行榜聚合），每工作线程一片
    shards: Vec<Mutex<ShardStats>>,
    /// 统计总开关（metrics.enabled）。关掉时 record_hit 直接短路，省掉全部采集开销。
    stats_enabled: std::sync::atomic::AtomicBool,
    /// 关闭排空标记：置位后各监听 accept 循环停止接入，在途连接继续跑完
    draining: std::sync::atomic::AtomicBool,
    /// 管理面实际是否跑在 HTTPS 上。cookie 的 Secure 标志必须跟着"实际协议"走，
    /// 而不是跟着"地址是不是回环"猜——猜错的代价是用户永远登不进去。
    admin_https: std::sync::atomic::AtomicBool,
    /// 各监听器存活状态：spawn 时登记 true，serve 返回/出错时置 false。
    /// /api/health 靠它回答"我还完整吗"——只回一个 ok:true 等于把探针养瞎。
    listeners: std::sync::Mutex<std::collections::HashMap<&'static str, bool>>,
    /// 采样序列版本号：每采一个点 +1，WS 据此决定要不要重算历史
    pub sample_rev: AtomicU64,
    /// 统计版本号：每记一次请求 +1，没流量时 WS 不必反复算排行榜
    pub stats_rev: Counter,
    /// 进程 CPU 时间的上一次采样（算百分比用）
    sys_prev: Mutex<Option<(f64, std::time::Instant)>>,
    /// 动态项目的进程管理（启停 / 日志 / 自动拉起）
    pub apps: Arc<crate::apps::AppManager>,
    /// 单一二进制进程守护（Supervisor 式：用户 / 份数 / 环境变量 / 自启）
    pub daemons: Arc<crate::apps::DaemonManager>,
    /// L4 端口转发（TCP / UDP）
    pub forwards: Arc<crate::forward::ForwardManager>,
    last_sample: Mutex<LastSample>,
    pub cache: ResponseCache,
    pub backends: Arc<BackendRegistry>,
    pub auth: AuthState,
    pub conf_history: ConfigHistory,
    pub audit: AuditLog,
    pub bola: BolaTracker,
    conns: Mutex<HashMap<IpAddr, ConnStat>>,
    /// IP 黑白名单的编译结果（本地条目 + 远程订阅）
    pub ip_filter: crate::ipfilter::Runtime,
    /// 远程名单缓存；拉失败时沿用上一次成功的，别让订阅源故障变成"全放开"
    ip_remote: std::sync::RwLock<Arc<crate::ipfilter::RemoteList>>,
    /// 远程名单版本号：换了一份就 +1，编译结果据此重建
    ip_remote_gen: AtomicU64,
    /// TLS 证书降级的原因（证书坏了退回自签时非空）。
    /// 存在这里而不是只打日志：状态页要能直接看到"你现在用的是兜底证书"。
    tls_degraded: std::sync::RwLock<Option<String>>,
    /// 全局在途请求（总闸 + 单 IP 闸）。每个在途请求都压着缓冲区和上游连接，
    /// 没有上限时"越慢越占内存"，最后 OOM——这是背压要解决的核心问题。
    pub backpressure: Arc<crate::limits::InFlight>,
    /// 规则级在途：键是"规则名|IP"，按规则收窄作用域。
    /// 和全局那个分开，是因为两者上限的语义完全不同，混在一张表里没法解释。
    pub rule_inflight: Arc<crate::limits::InFlight>,
    /// 规则级 QPS 令牌桶
    pub rate_limiter: Arc<crate::limits::RateLimiter>,
}

#[derive(Default)]
struct LastSample {
    requests: u64,
    errors: u64,
    bytes_in: u64,
    bytes_out: u64,
    cache_hit: u64,
    cache_miss: u64,
    waf_blocks: u64,
    upstream_ms: u64,
}

/// 单 IP 连接的 RAII 守卫：连接关闭即归还名额。
pub struct ConnGuard {
    state: Arc<AppState>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut g = self.state.conns.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = g.get_mut(&self.ip) {
            s.active = s.active.saturating_sub(1);
            if s.active == 0 {
                g.remove(&self.ip);
            }
        }
    }
}

impl AppState {
    pub fn new(config: Config, config_path: PathBuf, overrides: Overrides) -> Self {
        // 启动时也要把 `[[apps]]` 展开成路由：否则动态项目要等第一次保存配置才生效，
        // 重启后又会消失一阵——这种"有时好有时不好"最难查。
        let mut config = config;
        config.expand_apps();
        // 所有落盘位置统一由 resolve_paths 算，绝不在各处拼 "conf-history" / ".audit.jsonl"
        let paths = config.resolve_paths(&config_path);
        // paths 会被移进结构体，缓存加载要先留一份目录
        let data_dir = paths.data_dir.clone();
        let (sample_ms, history_points) = (
            config.metrics.sample_interval_ms,
            config.metrics.history_points,
        );
        let stats_on = config.metrics.enabled;
        Self {
            conf_history: ConfigHistory::with_dir(paths.config_history.clone()),
            audit: AuditLog::with_file(paths.audit_file.clone()),
            config: arc_swap::ArcSwap::new(Arc::new(config)),
            config_write: tokio::sync::Mutex::new(()),
            config_rev: AtomicU64::new(1),
            config_path,
            paths,
            overrides: RwLock::new(overrides),
            started_at: Instant::now(),
            metrics: Metrics::default(),
            history: Mutex::new(crate::history::History::new(sample_ms, history_points)),
            shards: (0..STATS_SHARDS).map(|_| Mutex::new(ShardStats::default())).collect(),
            sample_rev: AtomicU64::new(0),
            stats_rev: Counter::default(),
            stats_enabled: std::sync::atomic::AtomicBool::new(stats_on),
            draining: std::sync::atomic::AtomicBool::new(false),
            admin_https: std::sync::atomic::AtomicBool::new(false),
            listeners: std::sync::Mutex::new(std::collections::HashMap::new()),
            sys_prev: Mutex::new(None),
            apps: Arc::new(crate::apps::AppManager::default()),
            daemons: Arc::new(crate::apps::DaemonManager::default()),
            forwards: Arc::new(crate::forward::ForwardManager::default()),
            last_sample: Mutex::new(LastSample::default()),
            cache: ResponseCache::default(),
            backends: Arc::new(BackendRegistry::default()),
            auth: AuthState::new(),
            bola: BolaTracker::default(),
            conns: Mutex::new(HashMap::new()),
            ip_filter: crate::ipfilter::Runtime::new(),
            // 启动先吃落盘缓存：订阅源一时拉不到，也不能让白名单模式直接全拒或全放
            ip_remote: std::sync::RwLock::new(Arc::new(crate::ipfilter::load_cache(&data_dir))),
            ip_remote_gen: AtomicU64::new(1),
            tls_degraded: std::sync::RwLock::new(None),
            backpressure: Arc::new(crate::limits::InFlight::new()),
            rule_inflight: Arc::new(crate::limits::InFlight::new()),
            rate_limiter: Arc::new(crate::limits::RateLimiter::new()),
        }
    }

    /// 配置校验的基准目录：证书这类相对路径以配置文件所在目录为准。
    pub fn base_dir(&self) -> &Path {
        self.config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }

    /// 错误页目录按**当前配置**重算，这样 WebUI 改完 error_pages.dir 立刻生效。
    pub fn error_pages_dir(&self, cfg: &Config) -> std::path::PathBuf {
        cfg.resolve_paths(&self.config_path).error_pages_dir
    }

    pub fn config_rev(&self) -> u64 {
        self.config_rev.load(Ordering::Relaxed)
    }

    pub async fn snapshot(&self) -> Config {
        self.config.load().as_ref().clone()
    }

    /// 请求共享不可变配置；热重载替换 Arc，已经在途的请求继续使用同一版本。
    pub async fn request_config(&self) -> Arc<Config> {
        self.config.load_full()
    }

    /// 同步取当前配置快照（无锁）。
    pub fn try_config(&self) -> Option<Arc<Config>> {
        Some(self.config.load_full())
    }

    pub async fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub async fn override_keys(&self) -> Vec<&'static str> {
        self.overrides.read().await.keys()
    }

    /// 管理面显式提交：校验 → 落盘（含快照）→ 解除行为类覆盖 → 换内存。
    pub async fn apply(&self, cfg: Config) -> anyhow::Result<()> {
        cfg.validate_ok_in(self.base_dir())?;
        let text = cfg.to_toml();
        let _wg = self.config_write.lock().await;
        let storage = self.config.load().storage.clone();
        self.conf_history.record(&text, "apply", &storage)?;
        cfg.save(&self.config_path)?;

        self.overrides.write().await.clear_behavior();

        let mut effective = cfg;
        self.overrides.read().await.apply(&mut effective);
        effective.expand_apps();
        effective.validate_ok_in(self.base_dir())?;
        self.stats_enabled
            .store(effective.metrics.enabled, std::sync::atomic::Ordering::Relaxed);
        self.config.store(Arc::new(effective));
        // 版本号必须**在这里**同步自增，不能等热重载。
        // 以前的实现只有 watcher 自增：保存后页面立刻 GET 拿到的是旧版本号，
        // 1 秒后 watcher 再 +1，用户下一次保存就被自己的热重载顶成 409——
        // 表现就是"必须刷新页面才能再存一次"。
        self.config_rev.fetch_add(1, Ordering::Relaxed);
        self.metrics.reloads.fetch_add(1, Ordering::Relaxed);
        self.audit.push(
            &storage,
            AuditEntry {
                ts_ms: crate::storage::now_ms(),
                kind: "config.apply".into(),
                detail: "配置已通过管理面提交".into(),
                identity: "admin".into(),
                path: String::new(),
                rule: String::new(),
            },
        );
        Ok(())
    }

    /// 从磁盘重新加载（CLI 改完文件 / 手工编辑后触发）。
    pub async fn reload_from_disk(&self) -> anyhow::Result<()> {
        let mut cfg = Config::load(&self.config_path)?;
        cfg.validate_ok_in(self.base_dir())?;
        let _wg = self.config_write.lock().await;
        self.overrides.read().await.apply(&mut cfg);
        cfg.expand_apps();
        self.stats_enabled
            .store(cfg.metrics.enabled, std::sync::atomic::Ordering::Relaxed);
        self.config.store(Arc::new(cfg));
        self.config_rev.fetch_add(1, Ordering::Relaxed);
        self.metrics.reloads.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// 回溯到某个快照：写回文件并立即生效（同时会再产生一条快照，保留操作痕迹）。
    pub async fn restore_snapshot(&self, id: &str) -> anyhow::Result<()> {
        let raw = self.conf_history.read(id)?;
        let body: String = raw
            .lines()
            .filter(|l| !l.starts_with("# optical snapshot"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut cfg: Config = toml::from_str(&body)?;
        cfg.validate_ok_in(self.base_dir())?;
        let _wg = self.config_write.lock().await;
        let storage = self.config.load().storage.clone();
        self.conf_history
            .record(&cfg.to_toml(), &format!("restore-{}", id[..13.min(id.len())].replace('-', "")), &storage)?;
        cfg.save(&self.config_path)?;
        self.overrides.read().await.apply(&mut cfg);
        // 和 apply()/reload_from_disk()/watcher 保持一致：快照里只有用户路由，
        // 不展开 `[[apps]]` 的话回溯后动态项目的合成路由会整批消失。
        cfg.expand_apps();
        self.stats_enabled
            .store(cfg.metrics.enabled, Ordering::Relaxed);
        self.config.store(Arc::new(cfg));
        self.config_rev.fetch_add(1, Ordering::Relaxed);
        self.metrics.reloads.fetch_add(1, Ordering::Relaxed);
        self.audit.push(
            &storage,
            AuditEntry {
                ts_ms: crate::storage::now_ms(),
                kind: "config.restore".into(),
                detail: format!("回溯到快照 {id}"),
                identity: "admin".into(),
                path: String::new(),
                rule: String::new(),
            },
        );
        Ok(())
    }

    pub fn snapshots(&self) -> Vec<SnapshotMeta> {
        self.conf_history.list_meta()
    }

    // ---------- 指标 ----------

    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        let requests = self.metrics.requests.load(Ordering::Relaxed);
        let errors = self.metrics.errors.load(Ordering::Relaxed);
        let total_ms = self.metrics.upstream_ms.load(Ordering::Relaxed);
        let hit = self.metrics.cache_hit.load(Ordering::Relaxed);
        let miss = self.metrics.cache_miss.load(Ordering::Relaxed);
        let waf_hits = self.metrics.waf_hits.load(Ordering::Relaxed);
        let status = {
            let mut acc: HashMap<u16, u64> = HashMap::new();
            for shard in &self.shards {
                let g = shard.lock().unwrap_or_else(|e| e.into_inner());
                for (k, c) in g.status.iter() {
                    *acc.entry(*k).or_insert(0) += *c;
                }
            }
            let mut v: Vec<(u16, u64)> = acc.into_iter().collect();
            v.sort_by_key(|(k, _)| *k);
            v
        };
        MetricsSnapshot {
            requests,
            errors,
            avg_upstream_ms: total_ms.checked_div(requests).unwrap_or(0),
            reloads: self.metrics.reloads.load(Ordering::Relaxed),
            bytes_in: self.metrics.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.metrics.bytes_out.load(Ordering::Relaxed),
            cache_hit: hit,
            cache_miss: miss,
            cache_hit_rate: if hit + miss == 0 {
                0.0
            } else {
                hit as f64 / (hit + miss) as f64 * 100.0
            },
            cache: self.cache.stats(),
            waf_hits,
            waf_blocks: self.metrics.waf_blocks.load(Ordering::Relaxed),
            waf_skipped: self.metrics.waf_skipped.load(Ordering::Relaxed),
            waf_hit_rate: if requests == 0 {
                0.0
            } else {
                waf_hits as f64 / requests as f64 * 100.0
            },
            ws_upgrades: self.metrics.ws_upgrades.load(Ordering::Relaxed),
            tls_handshakes: self.metrics.tls_handshakes.load(Ordering::Relaxed),
            bytes_saved: self.metrics.bytes_saved.load(Ordering::Relaxed),
            backpressure_rejects: self.metrics.backpressure_rejects.load(Ordering::Relaxed),
            rate_limited: self.metrics.rate_limited.load(Ordering::Relaxed),
            in_flight: self.backpressure.current(),
            status,
        }
    }

    fn top_shard_map(&self, n: usize, pick: impl Fn(&ShardStats) -> &HashMap<String, u64>) -> Vec<(String, u64)> {
        let mut acc: HashMap<String, u64> = HashMap::new();
        for shard in &self.shards {
            let g = shard.lock().unwrap_or_else(|e| e.into_inner());
            for (k, c) in pick(&g).iter() {
                *acc.entry(k.clone()).or_insert(0) += *c;
            }
        }
        let mut v: Vec<(String, u64)> = acc.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }

    pub fn top_ua(&self, n: usize) -> Vec<(String, u64)> {
        self.top_shard_map(n, |s| &s.ua)
    }
    pub fn top_ip(&self, n: usize) -> Vec<(String, u64)> {
        self.top_shard_map(n, |s| &s.ip)
    }
    pub fn top_rules(&self, n: usize) -> Vec<(String, u64)> {
        self.top_shard_map(n, |s| &s.rules)
    }

    pub fn record_upstream(&self, elapsed: Duration) {
        self.metrics
            .upstream_ms
            .fetch_add(elapsed.as_millis() as u64, Ordering::Relaxed);
    }

    /// 单请求的画像记录（UA / IP / 状态码）+ 排行榜聚合。
    /// 不知道路由/后端的调用点（体积闸门、WAF 早拦）传 ReqDims::default()，排行榜里显示为「—」。
    /// 带维度与耗时的记录：概览排行榜按它做按路由/后端的细分。
    pub fn record_hit(
        &self,
        ua: &str,
        ip: &str,
        status: u16,
        dims: crate::stats::ReqDims<'_>,
        upstream_us: u64,
    ) {
        // 统计总开关关掉时彻底不采集：这是"低配机器省开销"的唯一入口，
        // 放在最前面，连 ua/ip 的 hashmap 都不碰。
        if !self.stats_enabled.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let mut counters = crate::stats::Counters {
            requests: 1,
            errors: u32::from(status >= 400),
            upstream_us,
            ..Default::default()
        };
        counters.push_latency(upstream_us);
        let minute = now_ms() / 60_000;
        // 整个请求只取本线程分片这一把锁：画像 + 排行榜一起记完
        {
            let mut g = self.shards[shard_index()].lock().unwrap_or_else(|e| e.into_inner());
            bump_map(&mut g.ua, ua);
            bump_map(&mut g.ip, ip);
            *g.status.entry(status).or_insert(0) += 1;
            g.store.record_request(minute, dims, status, &counters, ua, ip);
        }
        self.stats_rev.fetch_add(1, Ordering::Relaxed);
    }

    /// 进程自身占用。CPU% 用两次采样的差值算，所以第一次调用只建立基线。
    pub fn sys_snapshot(&self) -> crate::sys::SysSample {
        let mut out = crate::sys::sample();
        let cpu = crate::sys::cpu_seconds();
        let now = std::time::Instant::now();
        let mut g = self.sys_prev.lock().unwrap_or_else(|e| e.into_inner());
        if let (Some(c), Some((prev_c, prev_t))) = (cpu, *g) {
            let dt = now.duration_since(prev_t).as_secs_f64();
            if dt > 0.2 {
                out.cpu_pct = (((c - prev_c) / dt) * 100.0).clamp(0.0, 6400.0);
            }
        }
        if let Some(c) = cpu {
            *g = Some((c, now));
        }
        out
    }

    /// 堆回收间隔。`heap_trim_secs = 0` 表示关闭，返回一个"很久以后"避免空转。
    pub fn trim_interval(&self) -> Duration {
        let secs = match self.try_config() {
            Some(c) => c.server.heap_trim_secs,
            None => crate::config::ServerConfig::default().heap_trim_secs,
        };
        if secs == 0 {
            Duration::from_secs(3600)
        } else {
            Duration::from_secs(secs.min(3600))
        }
    }

    /// 排行榜查询：维度 + 范围 + 筛选。粒度只是图表的展示方式，不影响这里。
    pub fn stats_query(
        &self,
        range_secs: u64,
        by: crate::stats::Dim,
        filters: &[crate::stats::Filter],
        limit: usize,
    ) -> crate::stats::Ranking {
        let parts: Vec<crate::stats::Ranking> = self
            .shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .store
                    .query(range_secs, by, filters, 0)
            })
            .collect();
        crate::stats::merge_rankings(parts, limit)
    }

    /// 数据面入口的 IP 判定。配置版本或远程名单版本变了会自动重编译。
    pub fn ip_check(&self, cfg: &Config, ip: IpAddr) -> crate::ipfilter::Decision {
        let remote = self
            .ip_remote
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let gen = self.ip_remote_gen.load(Ordering::Relaxed);
        self.ip_filter
            .check(&cfg.ip_filter, self.config_rev(), &remote, gen, ip)
    }

    /// 诊断用：这条 IP 命中了哪条规则（管理面「测一下」按钮）
    pub fn ip_explain(&self, cfg: &Config, ip: IpAddr) -> crate::ipfilter::Decision {
        let remote = self
            .ip_remote
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let gen = self.ip_remote_gen.load(Ordering::Relaxed);
        self.ip_filter
            .explain(&cfg.ip_filter, self.config_rev(), &remote, gen, ip)
    }

    pub fn ip_remote_snapshot(&self) -> Arc<crate::ipfilter::RemoteList> {
        self.ip_remote
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 重新拉取远程名单。单个源失败时沿用上一次成功的结果——
    /// 订阅源崩了不代表内网该全放开，白名单模式下尤其致命。
    pub async fn refresh_ip_remote(&self) -> anyhow::Result<Arc<crate::ipfilter::RemoteList>> {
        let cfg = self.request_config().await;
        let urls = cfg.ip_filter.remote.clone();
        if urls.is_empty() {
            let empty = Arc::new(crate::ipfilter::RemoteList::default());
            *self.ip_remote.write().unwrap_or_else(|e| e.into_inner()) = empty.clone();
            self.ip_remote_gen.fetch_add(1, Ordering::Relaxed);
            return Ok(empty);
        }
        // 远程订阅是封禁名单：动作固定 Deny，以前传 default_action（默认 Allow）
        // 把整份名单都变成了"放行"条目
        let fetched = crate::ipfilter::refresh_remote(&urls).await;
        let prev = self.ip_remote_snapshot();

        let mut merged = crate::ipfilter::RemoteList::default();
        for src in fetched.lists {
            if src.error.is_empty() {
                merged.lists.push(src);
                continue;
            }
            match prev.lists.iter().find(|p| p.url == src.url && p.error.is_empty()) {
                Some(old) => {
                    let mut kept = old.clone();
                    kept.error = src.error.clone();
                    merged.lists.push(kept);
                }
                None => merged.lists.push(src),
            }
        }

        crate::ipfilter::save_cache(&self.paths.data_dir, &merged);
        let shared = Arc::new(merged);
        *self.ip_remote.write().unwrap_or_else(|e| e.into_inner()) = shared.clone();
        self.ip_remote_gen.fetch_add(1, Ordering::Relaxed);
        Ok(shared)
    }

    /// 单条规则计数（体积闸门、帧策略这类不走 Finding 的路径用它）。
    pub fn record_rule_hit(&self, rule: &str) {
        if rule.is_empty() {
            return;
        }
        self.record_rule_hits(std::slice::from_ref(&rule.to_string()));
    }

    /// 一次请求可能同时命中多条自定义规则。逐条调用会反复抢同一把锁，
    /// 所以合并成一次：一次加锁、一次写统计表。
    pub fn record_rule_hits(&self, rules: &[String]) {
        let rules: Vec<String> = rules.iter().filter(|r| !r.is_empty()).cloned().collect();
        if rules.is_empty() {
            return;
        }
        {
            let mut g = self.shards[shard_index()].lock().unwrap_or_else(|e| e.into_inner());
            for r in &rules {
                *g.rules.entry(r.clone()).or_insert(0) += 1;
            }
            g.store.record_rules(now_ms() / 60_000, &rules);
        }
        self.stats_rev.fetch_add(1, Ordering::Relaxed);
    }

    /// 记录 WAF 命中：既按具体规则（sql-union-select）计数，也按族（family:sql）汇总，
    /// WebUI 的「规则命中率」和分族占比都吃这份数据。
    pub fn record_findings(&self, findings: &[crate::waf::Finding]) {
        if findings.is_empty() {
            return;
        }
        let mut names = Vec::with_capacity(findings.len() * 2);
        {
            let mut g = self.shards[shard_index()].lock().unwrap_or_else(|e| e.into_inner());
            for f in findings {
                *g.rules.entry(f.rule.to_string()).or_insert(0) += 1;
                *g.rules.entry(format!("family:{}", f.family)).or_insert(0) += 1;
                names.push(f.rule.to_string());
            }
            // 走 record_waf 而不是 record_rules：`rules` 那张表现在只装自定义规则，
            // WAF 的检测项混进去会让「自定义规则」这一栏彻底失真。
            g.store.record_waf(now_ms() / 60_000, &names);
        }
        self.stats_rev.fetch_add(1, Ordering::Relaxed);
    }

    /// 每秒采样：从累计计数算差值，推进环形缓冲。
    pub fn sample_once(&self) -> Sample {
        // 统计关闭：连采样都停——history 不再增长、不做 delta 计算、不碰锁。
        // 这才是"省资源"，而不是只在 webui 里把图藏起来。
        if !self.stats_enabled.load(Ordering::Relaxed) {
            return Sample::default();
        }
        let cur = (
            self.metrics.requests.load(Ordering::Relaxed),
            self.metrics.errors.load(Ordering::Relaxed),
            self.metrics.bytes_in.load(Ordering::Relaxed),
            self.metrics.bytes_out.load(Ordering::Relaxed),
            self.metrics.cache_hit.load(Ordering::Relaxed),
            self.metrics.cache_miss.load(Ordering::Relaxed),
            self.metrics.waf_blocks.load(Ordering::Relaxed),
            self.metrics.upstream_ms.load(Ordering::Relaxed),
        );
        let mut last = self.last_sample.lock().unwrap_or_else(|e| e.into_inner());
        let sample = Sample {
            requests: cur.0.saturating_sub(last.requests).min(u32::MAX as u64) as u32,
            errors: cur.1.saturating_sub(last.errors).min(u32::MAX as u64) as u32,
            bytes_in: cur.2.saturating_sub(last.bytes_in),
            bytes_out: cur.3.saturating_sub(last.bytes_out),
            cache_hit: cur.4.saturating_sub(last.cache_hit).min(u32::MAX as u64) as u32,
            cache_miss: cur.5.saturating_sub(last.cache_miss).min(u32::MAX as u64) as u32,
            waf_blocks: cur.6.saturating_sub(last.waf_blocks).min(u32::MAX as u64) as u32,
            upstream_ms: cur.7.saturating_sub(last.upstream_ms),
        };
        *last = LastSample {
            requests: cur.0,
            errors: cur.1,
            bytes_in: cur.2,
            bytes_out: cur.3,
            cache_hit: cur.4,
            cache_miss: cur.5,
            waf_blocks: cur.6,
            upstream_ms: cur.7,
        };
        drop(last);

        let mut h = self.history.lock().unwrap_or_else(|e| e.into_inner());
        h.record(now_ms(), sample.clone());
        drop(h);
        self.sample_rev.fetch_add(1, Ordering::Relaxed);
        sample
    }

    /// 采样设置：采集间隔 + 点数上限。读不到配置时用默认值，绝不 panic。
    /// 统计总开关是否开启（metrics.enabled）
    pub fn stats_enabled(&self) -> bool {
        self.stats_enabled.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn sampling(&self) -> (u64, usize) {
        match self.try_config() {
            Some(c) => (
                c.metrics.sample_interval_ms.clamp(MIN_SAMPLE_MS, MAX_SAMPLE_MS),
                c.metrics.history_points.clamp(32, 20_000),
            ),
            None => {
                let d = crate::config::MetricsConfig::default();
                (d.sample_interval_ms, d.history_points)
            }
        }
    }

    /// 长期留存天数（小时环）。
    pub fn history_days(&self) -> u32 {
        self.try_config()
            .map(|c| c.metrics.history_days.min(365))
            .unwrap_or(90)
    }

    /// 把当前配置套到历史序列上（间隔变了清空、点数变少了裁剪）。
    /// 采样循环和查询前都调一次，配置热重载后立刻生效。
    pub fn sync_history(&self) {
        let (interval, cap) = self.sampling();
        let days = self.history_days();
        let mut h = self.history.lock().unwrap_or_else(|e| e.into_inner());
        h.reconfigure(interval, cap);
        if h.coarse_days() != days {
            h.set_coarse_days(days);
        }
    }

    /// 按请求的粒度/范围取历史。粒度只是查询参数，不碰配置。
    pub fn history_query(&self, gran_ms: u64, range_secs: u64) -> crate::history::Bucketed {
        self.sync_history();
        let h = self.history.lock().unwrap_or_else(|e| e.into_inner());
        h.query(gran_ms, range_secs, now_ms())
    }

    /// 记录/读取 TLS 降级原因。
    pub fn set_tls_degraded(&self, reason: Option<String>) {
        *self.tls_degraded.write().unwrap_or_else(|e| e.into_inner()) = reason;
    }

    pub fn tls_degraded(&self) -> Option<String> {
        self.tls_degraded
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 清空统计桶（手动"清空统计数据"）。版本号跟着 +1，
    /// 否则 WebUI 会以为没变化，继续显示上一秒算出来的排行榜。
    pub fn clear_stats(&self) {
        for shard in &self.shards {
            shard
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .store
                .clear();
        }
        self.stats_rev.fetch_add(1, Ordering::Relaxed);
    }

    /// 清空历史曲线（细粒度环 + 小时环）。
    pub fn clear_history(&self) {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.sample_rev.fetch_add(1, Ordering::Relaxed);
    }

    /// 长期环里有几个点（每小时一个）。
    pub fn history_coarse_len(&self) -> usize {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .coarse_len()
    }

    /// 历史序列当前的分辨率与规模，供状态接口展示"已经降采样到多粗"。
    pub fn history_meta(&self) -> (u64, usize) {
        let h = self.history.lock().unwrap_or_else(|e| e.into_inner());
        (h.bucket_ms(), h.len())
    }

    // ---------- 连接池 ----------

    /// 单 IP 并发/新建速率双闸门。超限返回 None，调用方直接断连。
    pub fn try_acquire_conn(
        self: &Arc<Self>,
        ip: IpAddr,
        max_active: usize,
        max_per_sec: u32,
    ) -> Option<ConnGuard> {
        let mut g = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() > 8192 {
            let now = Instant::now();
            g.retain(|_, s| s.active > 0 || now.duration_since(s.window_start) < Duration::from_secs(2));
        }
        let stat = g.entry(ip).or_insert(ConnStat {
            active: 0,
            window_start: Instant::now(),
            window_count: 0,
        });
        if stat.window_start.elapsed() >= Duration::from_secs(1) {
            stat.window_start = Instant::now();
            stat.window_count = 0;
        }
        if max_active > 0 && stat.active as usize >= max_active {
            return None;
        }
        if max_per_sec > 0 && stat.window_count >= max_per_sec {
            return None;
        }
        stat.active += 1;
        stat.window_count += 1;
        Some(ConnGuard {
            state: self.clone(),
            ip,
        })
    }

    /// 进入关闭排空：各监听 accept 循环看到它就停止接入（不再接新连接）。
    /// 已建立的连接不受影响，继续跑完各自的请求——systemd restart 期间
    /// 在途请求返回 200 而不是 connection reset，全靠这一步。
    /// 登记/更新监听器状态。名字是固定短标识（gw / admin / https / quic …），
    /// 故意用 &'static str：这套名字会出现在 /api/health 的 JSON 里，是给运维看的契约。
    pub fn set_admin_https(&self, https: bool) {
        self.admin_https
            .store(https, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn admin_https(&self) -> bool {
        self.admin_https.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn set_listener(&self, name: &'static str, alive: bool) {
        let mut g = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(name, alive);
    }

    /// 当前各监听器状态快照（按名字排序，输出稳定便于比对）
    pub fn listeners_snapshot(&self) -> Vec<(&'static str, bool)> {
        let g = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<(&'static str, bool)> = g.iter().map(|(k, s)| (*k, *s)).collect();
        v.sort_by_key(|(k, _)| *k);
        v
    }

    /// 健康判定：任何一个登记过的监听器挂了都算不健康。
    /// 主网关/管理面的意外退出本来就直接结束进程，能走到这里的多半是
    /// TLS / QUIC / v6 这类"降级但还活着"的情况——探针必须能看见。
    pub fn healthy(&self) -> bool {
        let g = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        g.values().all(|alive| *alive)
    }

    pub fn begin_drain(&self) {
        self.draining
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn active_conns(&self) -> usize {
        let g = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        g.values().map(|s| s.active as usize).sum()
    }

    pub fn active_ips(&self) -> usize {
        self.conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

/// Unix 毫秒时间戳：采样点的时间轴用它，换档位/重启都不影响已存点的真实时间。
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 维护循环：定时清过期缓存、按水位清理、回收限速桶。
///
/// 为什么单独一个循环而不是塞进采样器：两者的周期差一个数量级
/// （采样 15 秒 / 维护 60 秒），塞在一起就得在两套节拍之间互相将就。
pub fn spawn_maintenance(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            // 配置可能随时被改：每轮都重新读，改完下一轮生效，不用重启
            let cfg = state.request_config().await;
            let m = cfg.maintenance.clone();
            if !m.enabled || m.interval_secs == 0 {
                // 关掉时低频空转，别退化成"每 60 秒醒一次什么都不干"
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
            tokio::time::sleep(Duration::from_secs(m.interval_secs.clamp(5, 86_400))).await;

            let cfg = state.request_config().await;
            let m = cfg.maintenance.clone();
            if !m.enabled {
                continue;
            }

            // 1) 过期条目：没人访问的键也得清
            let expired = state.cache.purge_expired();

            // 2) 水位：超过高水位就压回低水位。一次清空会把命中率打穿，
            //    压回 70% 才是正常做法——留一部分热的，丢掉冷的那头。
            let mut purged = 0usize;
            let stats = state.cache.stats();
            let high = percent_of(cfg.cache.max_bytes, m.cache_high_pct);
            if m.cache_auto_purge && cfg.cache.max_bytes > 0 && stats.bytes > high {
                let low = percent_of(cfg.cache.max_bytes, m.cache_low_pct);
                let low_n = percent_of(cfg.cache.max_entries, m.cache_low_pct).max(1);
                purged = state.cache.purge_to(low, low_n);
                if purged > 0 {
                    state.audit.push(
                        &cfg.storage,
                        crate::storage::AuditEntry {
                            ts_ms: crate::storage::now_ms(),
                            kind: "maintenance.cache".into(),
                            detail: format!(
                                "缓存占用 {} MB 超过水位 {}%，按 LRU 清掉 {} 条",
                                stats.bytes / 1024 / 1024,
                                m.cache_high_pct,
                                purged
                            ),
                            identity: String::new(),
                            path: "/maintenance".into(),
                            rule: "cache-watermark".into(),
                        },
                    );
                }
            }

            // 3) 限速桶：没流量的键不能永远躺着
            let gc = state.rate_limiter.gc();

            if expired + purged + gc > 0 {
                tracing::debug!(
                    expired,
                    purged,
                    rate_buckets = gc,
                    "维护：过期 {expired} 条、水位清理 {purged} 条、回收桶 {gc} 个"
                );
            }
        }
    });
}

fn percent_of(total: usize, pct: u8) -> usize {
    (total as u128 * pct.min(100) as u128 / 100) as usize
}

/// 动态项目的守护循环：回收僵尸、按策略拉起。
///
/// 2 秒一轮是有意的：进程退出到自动拉起之间的窗口足够小，
/// 又不会因为每 100ms 扫一遍进程表而白烧 CPU。
pub fn spawn_apps_supervisor(state: Arc<AppState>) {
    tokio::spawn(async move {
        // 启动时先按 autostart 拉一轮（动态项目 + 进程守护共用同一个 2 秒节拍：
        // 进程管理是同一件事的两种形态，没必要开两条巡检循环）
        let (apps, daemons, forwards, base) = {
            let cfg = state.request_config().await;
            (
                cfg.apps.clone(),
                cfg.daemons.clone(),
                cfg.forwards.clone(),
                state.base_dir().to_path_buf(),
            )
        };
        state.apps.supervise(&apps, &base).await;
        state.daemons.supervise(&daemons, &base).await;
        state.forwards.reconcile(&forwards).await;
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let (apps, daemons, forwards, base) = {
                let cfg = state.request_config().await;
                (
                    cfg.apps.clone(),
                    cfg.daemons.clone(),
                    cfg.forwards.clone(),
                    state.base_dir().to_path_buf(),
                )
            };
            state.apps.tick(&apps, &base).await;
            state.apps.reap_removed(&apps).await;
            state.daemons.tick(&daemons, &base).await;
            state.daemons.reap_removed(&daemons).await;
            state.forwards.reconcile(&forwards).await;
        }
    });
}

/// 按配置的采集间隔采样，供 WebUI 画折线图。
///
/// 不能直接 `sleep(interval)` 了事：配置随时可能被热重载改掉（比如把 15 秒调成 60 秒），
/// 死等一个旧周期会让"改完没反应"变成一次真实的 bug 报告。这里按 ≤1 秒醒来检查，
/// 间隔一变立刻重算并补点。
pub fn spawn_sampler(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut due = std::time::Instant::now();
        let mut active: u64 = 0;
        // 堆回收：高频轻扫，而不是低频大扫。
        // malloc_trim 只是遍历 arena 把空闲页还给内核，单次代价很小的；
        // 攒着几分钟不动，反而会让 RSS 一路顶在高水位上不回落。
        // 间隔由 `server.heap_trim_secs` 控制（默认 5 秒，0 = 关闭）。
        let mut next_trim = std::time::Instant::now();
        loop {
            state.sync_history();
            let (interval_ms, _) = state.sampling();
            if interval_ms != active {
                // 采集间隔变了：旧点的时间宽度不一样，sync_history 已经清空。
                // 立刻补一个点，否则图会空一整个周期——最粗的档位要空 10 分钟。
                active = interval_ms;
                state.sample_once();
                due = std::time::Instant::now() + Duration::from_millis(active);
                continue;
            }
            if std::time::Instant::now() >= next_trim {
                // sample() 在 Windows 还会枚举系统线程；日志未开启时不为日志采样。
                let before = tracing::enabled!(tracing::Level::DEBUG)
                    .then(|| crate::sys::sample().rss_bytes);
                crate::sys::trim_heap();
                if let Some(before) = before {
                    let after = crate::sys::sample().rss_bytes;
                    if after < before {
                        tracing::debug!(freed_kb = (before - after) / 1024, "堆回收：空闲页已归还");
                    }
                }
                next_trim = std::time::Instant::now() + state.trim_interval();
            }
            tokio::time::sleep(Duration::from_millis(interval_ms.min(1000))).await;
            if std::time::Instant::now() >= due {
                state.sample_once();
                due = std::time::Instant::now() + Duration::from_millis(active);
            }
        }
    });
}

/// mtime 轮询热重载。
pub fn spawn_watcher(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut last = mtime(&state.config_path);
        loop {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            let cur = mtime(&state.config_path);
            if cur.is_none() || cur == last {
                continue;
            }
            last = cur;
            match Config::load(&state.config_path) {
                Ok(cfg) => match cfg.validate_ok_in(state.base_dir()) {
                    Ok(()) => {
                        let mut cfg = cfg;
                        state.overrides.read().await.apply(&mut cfg);
                        // 必须在展开 `[[apps]]` **之后**再比较与入内存：
                        // 磁盘上只有用户路由，不展开的话每次保存 1 秒后都会被热重载，
                        // 把动态项目的合成路由整批冲掉（路由表回到 routes=0，全部走默认上游）。
                        cfg.expand_apps();
                        // 自己写盘也会触发 mtime 变化。如果读出来跟内存里一模一样，
                        // 就只是"回声"：**不能**动版本号，否则页面刚保存完、
                        // 下一次保存就会撞乐观锁，表现就是"必须刷新页面才能再存一次"。
                        let _wg = state.config_write.lock().await;
                        {
                            let cur = state.config.load();
                            if cur.to_toml() == cfg.to_toml() {
                                tracing::debug!("配置文件内容与内存一致，跳过重载与版本号自增");
                                continue;
                            }
                        }
                        let routes = cfg.routes.len();
                        let listen = cfg.server.listen.clone();
                        state.config.store(Arc::new(cfg));
                        state.config_rev.fetch_add(1, Ordering::Relaxed);
                        state.metrics.reloads.fetch_add(1, Ordering::Relaxed);
                        tracing::info!(routes, listen = %listen, "配置已热重载");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "配置文件校验失败，保持旧配置继续运行")
                    }
                },
                Err(e) => tracing::warn!(error = %e, "配置文件解析失败，保持旧配置继续运行"),
            }
        }
    });
}

fn mtime(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn state() -> Arc<AppState> {
        Arc::new(AppState::new(
            Config::default(),
            PathBuf::from("/tmp/optical-test.toml"),
            Overrides::default(),
        ))
    }

    #[test]
    fn health_reflects_listener_state() {
        let s = state();
        // 没登记任何监听器时：全部存活（空集合的 all 为真），健康
        assert!(s.healthy());

        s.set_listener("gw", true);
        s.set_listener("https", true);
        assert!(s.healthy());

        // 任何一条挂了都必须不健康——这正是"探针永远绿"要修的地方
        s.set_listener("https", false);
        assert!(!s.healthy());
        let snap = s.listeners_snapshot();
        assert_eq!(snap, vec![("gw", true), ("https", false)]);

        s.set_listener("https", true);
        assert!(s.healthy());
    }

    #[tokio::test]
    async fn requests_share_config_and_keep_their_revision_across_reload() {
        let dir = std::env::temp_dir().join(format!("optical-config-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("optical.toml");
        let s = AppState::new(Config::default(), path.clone(), Overrides::default());
        let before = s.request_config().await;
        assert!(Arc::ptr_eq(&before, &s.request_config().await));
        assert!(Arc::ptr_eq(&before, &s.try_config().unwrap()));

        let mut edited = s.snapshot().await;
        edited.server.server_header = "updated".into();
        assert_ne!(before.server.server_header, "updated");
        edited.save(&path).unwrap();
        s.reload_from_disk().await.unwrap();

        let after = s.request_config().await;
        assert!(!Arc::ptr_eq(&before, &after));
        assert_eq!(after.server.server_header, "updated");
        assert_ne!(before.server.server_header, "updated");
        assert!(Arc::ptr_eq(&after, &s.request_config().await));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn conn_limit_per_ip() {
        let s = state();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let a = s.try_acquire_conn(ip, 2, 100).unwrap();
        let b = s.try_acquire_conn(ip, 2, 100).unwrap();
        assert!(s.try_acquire_conn(ip, 2, 100).is_none());
        drop(a);
        drop(b);
        assert!(s.try_acquire_conn(ip, 2, 100).is_some());
    }

    #[test]
    fn burst_limit_per_second() {
        let s = state();
        let ip: IpAddr = "5.6.7.8".parse().unwrap();
        let mut guards = Vec::new();
        for _ in 0..3 {
            guards.push(s.try_acquire_conn(ip, 100, 3).unwrap());
        }
        assert!(s.try_acquire_conn(ip, 100, 3).is_none());
    }

    #[test]
    fn sampling_produces_deltas() {
        let s = state();
        s.metrics.requests.store(10, Ordering::Relaxed);
        s.metrics.bytes_out.store(2048, Ordering::Relaxed);
        let a = s.sample_once();
        assert_eq!(a.requests, 10);
        assert_eq!(a.bytes_out, 2048);
        s.metrics.requests.store(15, Ordering::Relaxed);
        let b = s.sample_once();
        assert_eq!(b.requests, 5);
        assert_eq!(b.bytes_out, 0);
    }

    #[test]
    fn sharded_stats_aggregate_across_threads() {
        let s = state();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = s.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..500u16 {
                    s.record_hit(
                        "curl/8",
                        "1.2.3.4",
                        if i % 2 == 0 { 200 } else { 404 },
                        crate::stats::ReqDims {
                            route: "r",
                            backend: "b",
                            host: "h",
                        },
                        10,
                    );
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(s.top_ua(1), vec![("curl/8".to_string(), 4000)]);
        assert_eq!(s.top_ip(1), vec![("1.2.3.4".to_string(), 4000)]);
        let snap = s.metrics_snapshot();
        let total: u64 = snap.status.iter().map(|(_, c)| *c).sum();
        assert_eq!(total, 4000, "状态码要跨分片汇总");
        // 排行榜跨分片合并：总数 / 行计数 / 延迟直方图都要回来
        let r = s.stats_query(3600, crate::stats::Dim::Host, &[], 10);
        assert_eq!(r.total, 4000);
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0].0, "h");
        assert_eq!(r.rows[0].1.requests, 4000);
    }

    #[test]
    fn top_n_sorted_desc() {
        let s = state();
        for _ in 0..3 {
            s.record_hit("curl/8", "1.1.1.1", 200, crate::stats::ReqDims::default(), 0);
        }
        s.record_hit("Mozilla/5.0", "2.2.2.2", 200, crate::stats::ReqDims::default(), 0);
        let top = s.top_ua(2);
        assert_eq!(top[0].0, "curl/8");
        assert_eq!(top[0].1, 3);
    }

    #[test]
    fn rule_hits_counted() {
        let s = state();
        let f = crate::waf::Finding {
            family: "sql",
            rule: "sql-union-select",
            severity: 4,
            detail: String::new(),
        };
        s.record_findings(&[f.clone(), f]);
        let top = s.top_rules(5);
        assert!(top.iter().any(|(k, c)| k == "sql-union-select" && *c == 2));
        assert!(top.iter().any(|(k, c)| k == "family:sql" && *c == 2));
    }

    #[tokio::test]
    async fn watcher_reload_keeps_synthetic_app_routes() {
        // 回归：watcher 读盘后漏了 expand_apps，保存 1 秒后热重载会把 `[[apps]]`
        // 展开出来的合成路由整批冲掉（多 hostname / 单 host 一样中招）。
        let dir = std::env::temp_dir().join(format!(
            "optical-state-apps-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("optical.toml");
        let mut c = Config::default();
        c.apps.push(crate::apps::AppConfig {
            name: "demo".into(),
            port: 18100,
            hosts: vec!["a.example.com".into(), "b.example.com".into()],
            command: "python3 app.py".into(),
            ..Default::default()
        });
        let st = Arc::new(AppState::new(c.clone(), path.clone(), Overrides::default()));
        st.apply(c).await.unwrap();

        // 模拟 watcher：从磁盘重新读 → 展开 → 与内存比较
        let mut loaded = Config::load(&path).unwrap();
        loaded.expand_apps();
        let mem = st.snapshot().await;
        assert_eq!(
            mem.to_toml(),
            loaded.to_toml(),
            "两边都展开后应判定为回声，不能触发重载"
        );
        let n = loaded
            .routes
            .iter()
            .filter(|r| r.name == "app:demo")
            .count();
        assert_eq!(n, 2, "两个 host 展开两条合成路由");
        assert!(loaded
            .routes
            .iter()
            .any(|r| r.name == "app:demo" && r.host == "b.example.com"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_rule_hits_are_counted_together() {
        // 一条请求命中多条自定义规则时，每条都要计数，空名字不能算成一条规则
        let s = state();
        s.record_rule_hits(&["a".to_string(), "b".to_string(), String::new()]);
        let top = s.top_rules(10);
        assert!(top.iter().any(|(k, c)| k == "a" && *c == 1), "{top:?}");
        assert!(top.iter().any(|(k, c)| k == "b" && *c == 1), "{top:?}");
        assert!(!top.iter().any(|(k, _)| k.is_empty()), "{top:?}");
    }
}
