//! 背压与限速：在"请求变成资源消耗"之前就把它拦住。
//!
//! 三件事共用一套骨架，但语义完全不同，别混：
//!
//! - **在途上限（背压）**：同时正在处理的请求数。这是防内存被打爆的那道闸——
//!   每个在途请求都压着一份请求头、缓冲区、上游连接，池子没有上限时，
//!   慢客户端 + 大响应就能把内存吃干。超限**立刻**回 503，不排队：
//!   排队只会把内存问题变成延迟问题，然后一起死。
//! - **令牌桶（QPS）**：单位时间的请求数。超限回 429，可以排队等下一个令牌。
//! - **键空间回收**：按客户端 IP 计数的表必须能自己瘦下来。不限速的网关
//!   在被打的时候，这张表本身就会变成新的内存漏洞——防 DoS 的组件不能
//!   自己成为 DoS 入口。

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 一次准入判定的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub allowed: bool,
    /// 建议客户端多久后重试（秒）。回给 `Retry-After`。
    pub retry_after: u64,
}

impl Verdict {
    const OK: Self = Self { allowed: true, retry_after: 0 };
    fn deny(secs: u64) -> Self {
        Self { allowed: false, retry_after: secs.max(1) }
    }
}

/// 按键计数的分片数。默认配置（全局 4096 / 单 IP 128）走的就是按键计数，
/// 原来单 IP 压测每请求要两次抢同一把全局锁 + 分配一个 String，8 核下直接串死。
const INFLIGHT_SHARDS: usize = 16;

struct KeyCounter {
    count: AtomicUsize,
}

/// 在途计数。总上限与"按键上限"可以同时用，也可以只用其中一个（0 = 不限）。
pub struct InFlight {
    /// 实例编号：区分线程本地"上一把键"缓存属于哪个 InFlight
    /// （backpressure 与 rule_inflight 共用同一个 TLS 槽）。
    id: u64,
    total: AtomicUsize,
    /// 按键计数。键是"规则名|客户端 IP"或纯 IP，取决于调用方。
    /// 分片 + Arc<AtomicUsize>：命中键零分配，归还时只做一次原子减，不抢锁。
    shards: Vec<Mutex<HashMap<String, Arc<KeyCounter>>>>,
}

impl Default for InFlight {
    fn default() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            total: AtomicUsize::new(0),
            shards: (0..INFLIGHT_SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
        }
    }
}

/// 线程本地热键缓存：单 IP 压测 / 同 IP 连续请求命中时，连分片锁和哈希都不碰。
/// 占用很小（每线程一条键），键切换时才会分配一次 String。
struct HotKey {
    owner: u64,
    key: String,
    counter: Arc<KeyCounter>,
}

thread_local! {
    static HOT_KEY: RefCell<Option<HotKey>> = const { RefCell::new(None) };
}

fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// 在途凭证。Drop 时自动归还——所有提前 return 的路径都不会漏减计数。
pub struct InFlightGuard {
    owner: Arc<InFlight>,
    key: Option<Arc<KeyCounter>>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.owner.total.fetch_sub(1, Ordering::Relaxed);
        if let Some(k) = self.key.take() {
            // 只减原子计数：不抢锁、不哈希、不分配。键归零后的表项由低概率的
            // 容量清理回收（见 acquire_counter），内存仍有上界。
            k.count.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl InFlight {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current(&self) -> usize {
        self.total.load(Ordering::Relaxed)
    }

    fn acquire_counter(&self, key: &str) -> Arc<KeyCounter> {
        if let Some(c) = HOT_KEY.with(|cell| {
            let g = cell.borrow();
            g.as_ref()
                .filter(|h| h.owner == self.id && h.key == key)
                .map(|h| h.counter.clone())
        }) {
            return c;
        }
        let idx = (fnv1a(key) as usize) & (INFLIGHT_SHARDS - 1);
        let mut g = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        let counter = match g.get(key) {
            Some(c) => c.clone(),
            None => {
                // 表长到阈值才清一次：删掉计数归零且没有线程本地缓存的键，
                // 避免「访问过的 IP 把防 DoS 的表自己撑爆」。
                if g.len() >= 2048 {
                    g.retain(|_, v| {
                        v.count.load(Ordering::Relaxed) > 0 || Arc::strong_count(v) > 1
                    });
                }
                let c = Arc::new(KeyCounter { count: AtomicUsize::new(0) });
                g.insert(key.to_string(), c.clone());
                c
            }
        };
        drop(g);
        HOT_KEY.with(|cell| {
            *cell.borrow_mut() = Some(HotKey {
                owner: self.id,
                key: key.to_string(),
                counter: counter.clone(),
            });
        });
        counter
    }

    /// 尝试进入。`max_total` / `max_per_key` 为 0 表示该项不限。
    pub fn try_enter(
        self: &Arc<Self>,
        key: Option<&str>,
        max_total: usize,
        max_per_key: usize,
    ) -> Option<InFlightGuard> {
        // 总闸：原子预占（超限立刻退回），避免 load-then-add 的并发超卖。
        if max_total > 0 {
            let prev = self.total.fetch_add(1, Ordering::Relaxed);
            if prev >= max_total {
                self.total.fetch_sub(1, Ordering::Relaxed);
                return None;
            }
        } else {
            self.total.fetch_add(1, Ordering::Relaxed);
        }
        // 单键上限在「总量上限 <= 单键上限」时被总闸蕴含（总量已封顶，
        // 任一键不可能先到单键线），没必要为它维护计数表——这也正好把
        // 「总量 / 单 IP 都放开到大数」的压测场景变成纯原子快路径。
        let track_key =
            max_per_key > 0 && key.is_some() && (max_total == 0 || max_per_key < max_total);
        if !track_key {
            return Some(InFlightGuard { owner: self.clone(), key: None });
        }
        let k = key.unwrap();
        let counter = self.acquire_counter(k);
        let prev = counter.count.fetch_add(1, Ordering::Relaxed);
        if prev >= max_per_key {
            counter.count.fetch_sub(1, Ordering::Relaxed);
            self.total.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(InFlightGuard {
            owner: self.clone(),
            key: Some(counter),
        })
    }

    #[cfg(test)]
    fn key_count(&self, key: &str) -> Option<usize> {
        let idx = (fnv1a(key) as usize) & (INFLIGHT_SHARDS - 1);
        let g = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        g.get(key).map(|c| c.count.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    fn evict_idle_for_test(&self) -> usize {
        // 先清掉线程本地缓存（它持有 Arc，会让 strong_count > 1）
        HOT_KEY.with(|cell| {
            let mut g = cell.borrow_mut();
            if g.as_ref().map(|h| h.owner == self.id).unwrap_or(false) {
                *g = None;
            }
        });
        let mut removed = 0;
        for sh in &self.shards {
            let mut g = sh.lock().unwrap_or_else(|e| e.into_inner());
            let before = g.len();
            g.retain(|_, v| v.count.load(Ordering::Relaxed) > 0);
            removed += before - g.len();
        }
        removed
    }
}

struct Bucket {
    tokens: f64,
    last: Instant,
    seen: Instant,
}

/// 令牌桶集合。键由调用方决定（"规则:app|1.2.3.4"、"全局:app"）。
///
/// 为什么不用滑动窗口：窗口要么整窗计数（边界处会放过两倍突发），
/// 要么存每个请求的时间戳（内存随 QPS 线性涨）。令牌桶两个问题都没有。
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
    /// 上次回收时间 + 上次的总量峰值，用来判断要不要提前回收
    gc: Mutex<GcState>,
}

struct GcState {
    last: Instant,
}

/// 超过这个数量的桶会触发一次主动回收（不等定时器）
const GC_SOFT_LIMIT: usize = 4096;
/// 空闲超过这么久的桶，回收掉
const GC_IDLE: Duration = Duration::from_secs(300);

impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            gc: Mutex::new(GcState { last: Instant::now() }),
        }
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.buckets.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// 取一个令牌。`qps` 为 0 视为不限制。
    pub fn allow(&self, key: &str, qps: u32, burst: u32) -> Verdict {
        if qps == 0 {
            return Verdict::OK;
        }
        let burst = burst.max(1) as f64;
        let now = Instant::now();
        let mut g = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if g.len() > GC_SOFT_LIMIT {
            g.retain(|_, b| now.duration_since(b.seen) < GC_IDLE);
        }

        let b = g.entry(key.to_string()).or_insert_with(|| Bucket {
            tokens: burst,
            last: now,
            seen: now,
        });

        let elapsed = now.duration_since(b.last).as_secs_f64();
        // 桶上限就是 burst，所以突发最多 burst 个，之后按 qps 匀速补充
        b.tokens = (b.tokens + elapsed * qps as f64).min(burst);
        b.last = now;
        b.seen = now;

        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            return Verdict::OK;
        }
        // 还差多少才能凑够一个令牌 → 建议的重试间隔
        let need = (1.0 - b.tokens) / qps as f64;
        Verdict::deny(need.ceil() as u64)
    }

    /// 定时回收：无流量时也不会让表一直占着。返回清掉的桶数。
    ///
    /// 30 秒内重复调用直接返回 0：调用方可能每轮都叫一次，
    /// 而遍历几千个桶本身也是成本。
    pub fn gc(&self) -> usize {
        let now = Instant::now();
        {
            let mut st = self.gc.lock().unwrap_or_else(|e| e.into_inner());
            if now.duration_since(st.last) < Duration::from_secs(30) {
                return 0;
            }
            st.last = now;
        }
        let mut g = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let before = g.len();
        g.retain(|_, b| now.duration_since(b.seen) < GC_IDLE);
        before - g.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_flight_rejects_over_limit_and_releases() {
        let bp: Arc<InFlight> = Arc::new(InFlight::new());
        let a = bp.try_enter(Some("1.1.1.1"), 0, 2).expect("第一个");
        let _b = bp.try_enter(Some("1.1.1.1"), 0, 2).expect("第二个");
        assert!(bp.try_enter(Some("1.1.1.1"), 0, 2).is_none(), "超过单键上限要拒");
        // 必须绑住：`is_some()` 会把 Option 消费掉，guard 立刻 drop，计数就回去了
        let _c = bp.try_enter(Some("2.2.2.2"), 0, 2).expect("别的键不受影响");
        assert_eq!(bp.current(), 3);
        drop(a);
        assert_eq!(bp.current(), 2);
        assert_eq!(bp.key_count("1.1.1.1"), Some(1));
    }

    #[test]
    fn in_flight_total_cap_is_global() {
        let bp: Arc<InFlight> = Arc::new(InFlight::new());
        let _a = bp.try_enter(Some("1.1.1.1"), 2, 0).unwrap();
        let _b = bp.try_enter(Some("2.2.2.2"), 2, 0).unwrap();
        assert!(bp.try_enter(Some("3.3.3.3"), 2, 0).is_none(), "总量满了谁也别进");
    }

    #[test]
    fn guard_key_is_removed_when_idle() {
        // 这条是防"防 DoS 的组件自己变成内存漏洞"：键必须能自己消失
        let bp: Arc<InFlight> = Arc::new(InFlight::new());
        let g = bp.try_enter(Some("9.9.9.9"), 0, 5).unwrap();
        assert_eq!(bp.key_count("9.9.9.9"), Some(1));
        drop(g);
        assert_eq!(bp.key_count("9.9.9.9"), Some(0), "归零后计数回到 0");
        // 清理后表项必须能收回：否则表会随访问过的 IP 无限增长
        assert_eq!(bp.evict_idle_for_test(), 1);
        assert_eq!(bp.key_count("9.9.9.9"), None, "归零的键要能被回收");
    }

    #[test]
    fn per_key_tracking_is_skipped_when_total_cap_implies_it() {
        // 总量 1000 / 单键 1000：单键约束被总闸蕴含，不该再维护键表
        let bp: Arc<InFlight> = Arc::new(InFlight::new());
        let _g = bp.try_enter(Some("7.7.7.7"), 1000, 1000).unwrap();
        assert_eq!(bp.key_count("7.7.7.7"), None, "不应为被总闸蕴含的单键限制建表");
        // 总量 1000 / 单键 10：必须真的按键限
        let bp2: Arc<InFlight> = Arc::new(InFlight::new());
        let mut held = Vec::new();
        for _ in 0..10 {
            held.push(bp2.try_enter(Some("8.8.8.8"), 1000, 10).unwrap());
        }
        assert!(bp2.try_enter(Some("8.8.8.8"), 1000, 10).is_none(), "单键到上限要拒");
        assert!(bp2.try_enter(Some("9.9.9.9"), 1000, 10).is_some(), "别的键不受影响");
    }

    #[test]
    fn concurrent_in_flight_never_exceeds_total_cap() {
        let bp: Arc<InFlight> = Arc::new(InFlight::new());
        let mut threads = Vec::new();
        for t in 0..8 {
            let bp = bp.clone();
            threads.push(std::thread::spawn(move || {
                let mut kept = Vec::new();
                for i in 0..2000 {
                    let key = format!("10.0.0.{}", (t * 13 + i) % 200);
                    if let Some(g) = bp.try_enter(Some(&key), 64, 0) {
                        kept.push(g);
                    }
                }
                kept
            }));
        }
        let kept: Vec<_> = threads.into_iter().flat_map(|t| t.join().unwrap()).collect();
        assert!(bp.current() <= 64, "在途数超卖: {}", bp.current());
        drop(kept);
        assert_eq!(bp.current(), 0);
    }

    #[test]
    fn token_bucket_allows_burst_then_throttles() {
        let rl = RateLimiter::new();
        // 桶初始满：burst 个立刻可用
        for _ in 0..5 {
            assert!(rl.allow("k", 10, 5).allowed);
        }
        let v = rl.allow("k", 10, 5);
        assert!(!v.allowed, "burst 用完就该限");
        assert!(v.retry_after >= 1, "必须给出重试间隔");
    }

    #[test]
    fn token_bucket_refills_over_time() {
        let rl = RateLimiter::new();
        for _ in 0..4 {
            assert!(rl.allow("k", 1000, 4).allowed);
        }
        assert!(!rl.allow("k", 1000, 4).allowed);
        // 1000 QPS 下 2ms 就能补出不止一个令牌
        std::thread::sleep(Duration::from_millis(6));
        assert!(rl.allow("k", 1000, 4).allowed, "令牌要随时间补回来");
    }

    #[test]
    fn keys_are_independent() {
        let rl = RateLimiter::new();
        for _ in 0..2 {
            assert!(rl.allow("a", 1, 2).allowed);
        }
        assert!(!rl.allow("a", 1, 2).allowed);
        assert!(rl.allow("b", 1, 2).allowed, "别的键有自己的桶");
    }

    #[test]
    fn gc_drops_idle_buckets() {
        let rl = RateLimiter::new();
        rl.allow("x", 5, 5);
        assert_eq!(rl.len(), 1);
        assert_eq!(rl.gc(), 0, "刚用过的不该被回收");
    }
}
