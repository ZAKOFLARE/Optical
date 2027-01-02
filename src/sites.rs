//! 静态站点：网关自己也能托管站点，而不是只能把请求转给别人。
//!
//! 定位很明确——"像 nginx 那样管项目"的最小闭环：
//! 绑定域名 → 指定根目录 → 直接吐文件，带 ETag / 304 / SPA 回退 / 缓存策略。
//! 动态请求还是交给 `routes` 转发，两者按 host 分流，互不抢占。
//!
//! 安全底线：路径百分号解码后再逐段校验，`..` 一律拒绝；
//! 落地前再 canonicalize 一次确认没跑出根目录（软链接打穿也算）。

use crate::compress::{encode, negotiate, should_compress, Enc};
use crate::proxy::ProxyBody;
use http::header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE, ETAG, LAST_MODIFIED};
use http::{Method, Response, StatusCode};
use futures_util::TryStreamExt;
use crate::body::{BodyExt, Full};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

/// 静态文件内容缓存（按 mtime+size 失效，LRU + 字节预算淘汰）。
/// 命中后零读盘（只剩一次同步 stat 校验 mtime/大小）：canonicalize×2 + read 这几个
/// spawn_blocking 在高并发下会把 tokio 的 blocking 池（默认 512）打满——同一台机器上
/// 转发是绿的、静态页却卡 2s，根因就在这里。只缓存 ≤1 MiB 的文件，大文件照旧读盘。
///
/// 键里带编码：同一文件可能同时有 identity 和 gzip/br 两个变体，分别缓存，
/// 避免「命中原始字节后每个请求再压一遍」的 CPU 热点。
const FILE_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
const FILE_CACHE_MAX_ENTRIES: usize = 4096;
const FILE_CACHE_MAX_FILE_BYTES: usize = 1024 * 1024; // 单文件 ≤1 MiB

#[derive(Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    path: PathBuf,
    /// `None` = 未压缩的原始字节；`Some(enc)` = 已按该编码压好的变体
    enc: Option<Enc>,
}

struct CachedBody {
    mtime: u128,
    len: u64,
    body: bytes::Bytes,
    /// 原始 ETag 基串（不含编码后缀）。编码变体的 ETag 由它派生。
    base_etag: String,
    /// 已经算好的响应 ETag（编码变体已带 `-gzip`/`-br` 后缀）：
    /// 命中时直接 clone HeaderValue，不再每请求重新格式化 httpdate/ETag。
    etag: http::HeaderValue,
    lm: Option<http::HeaderValue>,
    /// 最近一次命中的秒级时间戳（粗粒度，够 LRU 用；不再用一个全局原子计数器，
    /// 8 核下每个请求 fetch_add 同一缓存行本身就是争用源）。
    used: std::sync::atomic::AtomicU64,
}

#[derive(Default)]
struct FileCacheInner {
    map: HashMap<CacheKey, Arc<CachedBody>>,
    bytes: usize,
}

static FILE_CACHE: OnceLock<RwLock<FileCacheInner>> = OnceLock::new();

/// 每工作线程一条"上次命中"快照：热点文件完全绕过 RwLock 与 HashMap 查找。
/// 8 核压测时同一个 index.html 被所有核同时读，全局 RwLock 的读锁也在一条
/// 共享缓存行上原子加减；线程本地快照把这个也省掉。
struct HotFile {
    key: CacheKey,
    mtime: u128,
    len: u64,
    entry: Arc<CachedBody>,
}

thread_local! {
    static HOT_FILE: RefCell<Option<HotFile>> = const { RefCell::new(None) };
}

fn now_secs() -> u64 {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed().as_secs()
}

fn file_cache() -> &'static RwLock<FileCacheInner> {
    FILE_CACHE.get_or_init(|| RwLock::new(FileCacheInner::default()))
}

fn etag_value(base: &str, enc: Option<Enc>) -> http::HeaderValue {
    let s = match enc {
        Some(e) => format!("{}-{}\"", base.trim_end_matches('"'), e.as_str()),
        None => base.to_string(),
    };
    http::HeaderValue::from_str(&s).unwrap_or_else(|_| http::HeaderValue::from_static("\"0\""))
}

fn cache_get(key: &CacheKey, mtime: u128, len: u64) -> Option<Arc<CachedBody>> {
    // 线程本地快照：键/大小/mtime 都没变就直接返回
    if let Some(hit) = HOT_FILE.with(|cell| {
        let g = cell.borrow();
        g.as_ref()
            .filter(|h| h.mtime == mtime && h.len == len && h.key == *key)
            .map(|h| h.entry.clone())
    }) {
        return Some(hit);
    }
    let entry = {
        let g = file_cache().read().unwrap_or_else(|e| e.into_inner());
        let e = g
            .map
            .get(key)
            .filter(|c| c.mtime == mtime && c.len == len)
            .cloned()?;
        // 只在秒级变化时写一次；其余请求只读（共享态，不触发缓存行失效）
        let now = now_secs();
        if e.used.load(std::sync::atomic::Ordering::Relaxed) != now {
            e.used.store(now, std::sync::atomic::Ordering::Relaxed);
        }
        e
    };
    HOT_FILE.with(|cell| {
        *cell.borrow_mut() = Some(HotFile {
            key: key.clone(),
            mtime,
            len,
            entry: entry.clone(),
        });
    });
    Some(entry)
}

fn cache_put(
    key: CacheKey,
    mtime: u128,
    len: u64,
    body: bytes::Bytes,
    base_etag: &str,
    lm: Option<http::HeaderValue>,
    enc: Option<Enc>,
) {
    if body.is_empty() || body.len() > FILE_CACHE_MAX_FILE_BYTES {
        return;
    }
    let etag = etag_value(base_etag, enc);
    // 同键覆盖时把本线程的上一命中快照作废（同 mtime/len 的新内容不能读到旧快照）
    HOT_FILE.with(|cell| {
        let stale = cell
            .borrow()
            .as_ref()
            .map(|h| h.key == key)
            .unwrap_or(false);
        if stale {
            *cell.borrow_mut() = None;
        }
    });
    let mut g = file_cache().write().unwrap_or_else(|e| e.into_inner());
    if let Some(old) = g.map.remove(&key) {
        g.bytes = g.bytes.saturating_sub(old.body.len());
    }
    g.bytes += body.len();
    g.map.insert(
        key,
        Arc::new(CachedBody {
            mtime,
            len,
            body,
            base_etag: base_etag.to_string(),
            etag,
            lm,
            used: std::sync::atomic::AtomicU64::new(now_secs()),
        }),
    );
    // LRU + 字节预算：超限就挑"最久没被命中"的那个逐出，直到回到预算内。
    while (g.bytes > FILE_CACHE_MAX_BYTES || g.map.len() > FILE_CACHE_MAX_ENTRIES)
        && g.map.len() > 1
    {
        let victim = g
            .map
            .iter()
            .min_by_key(|(_, c)| c.used.load(std::sync::atomic::Ordering::Relaxed))
            .map(|(k, _)| k.clone());
        let Some(victim) = victim else { break };
        if let Some(e) = g.map.remove(&victim) {
            g.bytes = g.bytes.saturating_sub(e.body.len());
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteCompress {
    /// 跟随全局 `[compression]`
    Inherit,
    /// 不压缩（例如站点里已经是 .gz / .br 预压缩资源）
    Off,
    Gzip,
    Brotli,
    /// gzip + br，按 Accept-Encoding 协商（同权重优先 br）
    Both,
}

impl SiteCompress {
    pub fn as_str(self) -> &'static str {
        match self {
            SiteCompress::Inherit => "inherit",
            SiteCompress::Off => "off",
            SiteCompress::Gzip => "gzip",
            SiteCompress::Brotli => "br",
            SiteCompress::Both => "both",
        }
    }

    /// 套到全局配置上得到这个站点实际生效的压缩参数
    pub fn apply(self, global: &crate::config::CompressionConfig) -> crate::config::CompressionConfig {
        let mut c = global.clone();
        match self {
            SiteCompress::Inherit => {}
            SiteCompress::Off => c.enabled = false,
            SiteCompress::Gzip => {
                c.enabled = true;
                c.gzip = true;
                c.brotli = false;
            }
            SiteCompress::Brotli => {
                c.enabled = true;
                c.gzip = false;
                c.brotli = true;
            }
            SiteCompress::Both => {
                c.enabled = true;
                c.gzip = true;
                c.brotli = true;
            }
        }
        c
    }
}

// 老配置里是 `compress = true/false`，新配置写 `"both"` / `"off"` 这类字符串。
// 两种都要能读：升级不该让线上配置解析失败。
impl<'de> serde::Deserialize<'de> for SiteCompress {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{Error, Visitor};
        struct V;
        impl Visitor<'_> for V {
            type Value = SiteCompress;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("true/false 或 \"inherit\"/\"off\"/\"gzip\"/\"br\"/\"both\"")
            }
            fn visit_bool<E>(self, v: bool) -> Result<SiteCompress, E> {
                Ok(if v { SiteCompress::Both } else { SiteCompress::Off })
            }
            fn visit_str<E: Error>(self, v: &str) -> Result<SiteCompress, E> {
                match v.trim().to_ascii_lowercase().as_str() {
                    "" | "inherit" | "global" => Ok(SiteCompress::Inherit),
                    "off" | "none" | "false" | "no" => Ok(SiteCompress::Off),
                    "gzip" | "gz" => Ok(SiteCompress::Gzip),
                    "br" | "brotli" => Ok(SiteCompress::Brotli),
                    "both" | "all" | "true" | "yes" => Ok(SiteCompress::Both),
                    other => Err(E::unknown_variant(
                        other,
                        &["inherit", "off", "gzip", "br", "both"],
                    )),
                }
            }
        }
        d.deserialize_any(V)
    }
}

impl serde::Serialize for SiteCompress {
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        s.serialize_str(self.as_str())
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SiteConfig {
    /// 站点名，只用于展示；留空时按域名兜底
    pub name: String,
    pub enabled: bool,
    /// 绑定的域名；`*` 表示兜底。可以写多个，匹配时忽略端口与大小写
    pub hosts: Vec<String>,
    /// 站点根目录；相对路径按配置文件所在目录解析
    pub root: String,
    /// 目录默认文档，按顺序找
    pub index: Vec<String>,
    /// 单页应用：找不到的路径（无扩展名、且接受 HTML）回退到首页
    pub spa: bool,
    /// 浏览器缓存秒数；0 表示 no-cache
    pub cache_secs: u64,
    /// 边缘（CDN / 反向代理）缓存秒数：写进 `Cache-Control: s-maxage=`
    /// - `None`：不下发 s-maxage，由下游按自己的默认策略决定
    /// - `Some(0)`：明确告诉共享缓存"别存"
    /// - `Some(n)`：共享缓存可以存 n 秒，浏览器仍按 `cache_secs`
    pub edge_cache_secs: Option<u64>,
    /// 带指纹的静态资源：在 cache_secs 基础上加 immutable
    pub immutable: bool,
    /// 这个站点的压缩策略：`None` 跟随全局 `[compression]`。
    /// 具体编码可在 gzip / br / 两者之间选，预压缩过的站点直接 Off。
    pub compress: Option<SiteCompress>,
    /// 允许的请求方法白名单（大写，如 `["GET","HEAD","POST"]`）。
    /// 留空 = 只允许 GET/HEAD（与历史行为一致），**不是**全放行。
    /// 想跑 WebDAV 之类的自定义动词也写这里。
    pub allow_methods: Vec<String>,
    /// 站点级 Server 头覆盖；留空跟随 `server.server_header`
    pub server_header: Option<String>,
    /// 额外响应头
    pub headers: Vec<(String, String)>,
    /// 绕过 WAF：CDN 已经过滤过流量的站点关闭网关侧 WAF 评分，省 CPU。
    pub bypass_waf: bool,
}

impl Default for SiteConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            hosts: vec!["*".to_string()],
            root: String::new(),
            index: vec!["index.html".to_string()],
            spa: false,
            cache_secs: 0,
            edge_cache_secs: None,
            immutable: false,
            compress: None,
            allow_methods: Vec::new(),
            server_header: None,
            headers: Vec::new(),
            bypass_waf: false,
        }
    }
}

impl SiteConfig {
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            self.hosts.first().map(String::as_str).unwrap_or("unnamed")
        } else {
            &self.name
        }
    }

    /// 这个站点允许的请求方法。空配置 = GET/HEAD（保持历史行为），
    /// 配了 GET 就隐式带上 HEAD——不然 HEAD 检查会莫名其妙 405。
    pub fn allowed_methods(&self) -> Vec<Method> {
        let mut out: Vec<Method> = Vec::new();
        for raw in &self.allow_methods {
            let s = raw.trim();
            if s.is_empty() {
                continue;
            }
            if let Ok(m) = Method::from_bytes(s.to_ascii_uppercase().as_bytes()) {
                if !out.contains(&m) {
                    out.push(m);
                }
            }
        }
        if out.is_empty() {
            return vec![Method::GET, Method::HEAD];
        }
        if out.contains(&Method::GET) && !out.contains(&Method::HEAD) {
            out.push(Method::HEAD);
        }
        out
    }

    /// 热路径用：判断某个方法是否放行，不构造 Vec<Method>（每请求都调）。
    pub fn allows_method(&self, method: &Method) -> bool {
        let m = method.as_str();
        let mut any = false;
        for raw in &self.allow_methods {
            let s = raw.trim();
            if s.is_empty() {
                continue;
            }
            any = true;
            if s.eq_ignore_ascii_case(m)
                || (*method == Method::HEAD && s.eq_ignore_ascii_case("GET"))
            {
                return true;
            }
        }
        if !any {
            return *method == Method::GET || *method == Method::HEAD;
        }
        false
    }

    /// 405 响应里的 `Allow:` 值，顺序稳定便于测试与人工核对
    pub fn allow_header_value(&self) -> String {
        self.allowed_methods()
            .iter()
            .map(|m| m.as_str().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// 站点级 Server 头：配置了就用它，否则返回 None 交给全局
    pub fn server_header_value(&self) -> Option<&str> {
        self.server_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

fn strip_port(host: &str) -> &str {
    // [::1]:8080 这种要先处理方括号，否则 rfind(':') 会把 IPv6 地址剁碎
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
    }
    match host.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host,
    }
}

/// 命中哪个站点。精确域名优先于 `*`，避免兜底站点抢走真实域名的请求。
pub fn pick<'a>(sites: &'a [SiteConfig], host: &str) -> Option<&'a SiteConfig> {
    // 每请求都调用：不再给 host 和每个站点域名分配小写 String，直接大小写不敏感比较
    let h = strip_port(host);
    let mut wildcard = None;
    for s in sites.iter().filter(|s| s.enabled) {
        for p in &s.hosts {
            let p = strip_port(p);
            if p == "*" {
                wildcard = Some(s);
            } else if p.eq_ignore_ascii_case(h) {
                return Some(s);
            }
        }
    }
    wildcard
}

/// 百分号解码。只用于路径，遇到非 UTF-8 直接判非法（宁可 404 也不要乱猜）。
fn decode_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            let s = std::str::from_utf8(hex).ok()?;
            out.push(u8::from_str_radix(s, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// 把 URL 路径变成安全的相对路径；含 `..`、绝对段、NUL 的直接拒绝。
fn safe_rel(path: &str) -> Option<PathBuf> {
    let decoded = decode_path(path)?;
    if decoded.contains('\0') {
        return None;
    }
    let mut rel = PathBuf::new();
    for comp in Path::new(decoded.trim_start_matches('/')).components() {
        match comp {
            Component::Normal(seg) => rel.push(seg),
            Component::CurDir => {}
            // ParentDir / RootDir / Prefix 都是越界信号
            _ => return None,
        }
    }
    Some(rel)
}

fn mime_of(path: &Path) -> &'static str {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let eq = |s: &str| ext.eq_ignore_ascii_case(s);
    if eq("html") || eq("htm") {
        "text/html; charset=utf-8"
    } else if eq("css") {
        "text/css; charset=utf-8"
    } else if eq("js") || eq("mjs") {
        "text/javascript; charset=utf-8"
    } else if eq("json") {
        "application/json; charset=utf-8"
    } else if eq("svg") {
        "image/svg+xml"
    } else if eq("png") {
        "image/png"
    } else if eq("jpg") || eq("jpeg") {
        "image/jpeg"
    } else if eq("gif") {
        "image/gif"
    } else if eq("webp") {
        "image/webp"
    } else if eq("avif") {
        "image/avif"
    } else if eq("ico") {
        "image/x-icon"
    } else if eq("woff") {
        "font/woff"
    } else if eq("woff2") {
        "font/woff2"
    } else if eq("ttf") {
        "font/ttf"
    } else if eq("otf") {
        "font/otf"
    } else if eq("txt") || eq("md") {
        "text/plain; charset=utf-8"
    } else if eq("xml") {
        "application/xml; charset=utf-8"
    } else if eq("pdf") {
        "application/pdf"
    } else if eq("wasm") {
        "application/wasm"
    } else if eq("mp4") {
        "video/mp4"
    } else if eq("webm") {
        "video/webm"
    } else if eq("mp3") {
        "audio/mpeg"
    } else {
        "application/octet-stream"
    }
}

/// 已经是压缩产物 / 本身不可压的扩展名：不再二次压缩。
fn is_precompressed(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    const EXTS: &[&str] = &[
        "gz", "br", "zst", "zip", "7z", "xz", "bz2", "tgz", "rar", "jpg", "jpeg", "png", "webp",
        "avif", "mp4", "webm", "mp3", "woff2", "woff",
    ];
    EXTS.iter().any(|e| ext.eq_ignore_ascii_case(e))
}

/// 文件元信息 → (ETag, Last-Modified)
fn validators(meta: &std::fs::Metadata) -> (String, Option<http::HeaderValue>) {
    use std::time::UNIX_EPOCH;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    let etag = format!("\"{:x}-{:x}\"", mtime.as_nanos(), meta.len());
    let lm = httpdate(mtime.as_secs());
    (etag, lm.and_then(|s| HeaderValue::from_str(&s).ok()))
}

/// RFC 7231 IMF-fixdate（只算 UTC，不引 chrono）
fn httpdate(secs: u64) -> Option<String> {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // 1970-01-01 是周四，DAYS 从周四开始排
    let wd = DAYS[(days % 7) as usize];
    // 民用历法转换（Howard Hinnant 的 days_from_civil 反函数）
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mo <= 2 { y + 1 } else { y };
    Some(format!(
        "{wd}, {d:02} {} {year} {h:02}:{m:02}:{s:02} GMT",
        MONTHS[(mo - 1) as usize]
    ))
}

fn build(
    status: StatusCode,
    body: bytes::Bytes,
    mime: &str,
    etag: Option<HeaderValue>,
    lm: Option<HeaderValue>,
    site: &SiteConfig,
) -> Response<ProxyBody> {
    let len = body.len();
    let mut b = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, mime)
        .header("x-content-type-options", "nosniff");
    if let Some(e) = etag {
        b = b.header(ETAG, e);
    }
    if let Some(v) = lm {
        b = b.header(LAST_MODIFIED, v);
    }
    // Cache-Control 分两层：max-age 管浏览器，s-maxage 管中间的共享缓存（CDN/边缘）。
    // 站点在 EdgeOne 后面时，这两个数字往往是分开调的：页面让浏览器每次回源验证，
    // 但允许边缘扛住流量；反之也可以让浏览器长缓存、边缘短缓存。
    // 最常见的默认（cache_secs=0 且无边缘缓存）直接静态 HeaderValue，不再每请求 format
    let cc_static: Option<&'static str> = if site.cache_secs == 0 && site.edge_cache_secs.is_none() {
        Some("no-cache")
    } else {
        None
    };
    let cc = match (site.cache_secs, site.edge_cache_secs) {
        (0, None) => "no-cache".to_string(),
        // 只配了边缘缓存：浏览器每次验证，边缘可以存
        (0, Some(e)) => format!("public, max-age=0, s-maxage={e}"),
        (n, None) if site.immutable => format!("public, max-age={n}, immutable"),
        (n, None) => format!("public, max-age={n}"),
        (n, Some(0)) => {
            // 明确要求共享缓存不存：s-maxage=0 + no-store 语义最明确
            format!("public, max-age={n}, s-maxage=0, no-store")
        }
        (n, Some(e)) if site.immutable => {
            format!("public, max-age={n}, s-maxage={e}, immutable")
        }
        (n, Some(e)) => format!("public, max-age={n}, s-maxage={e}"),
    };
    b = match cc_static {
        Some(v) => b.header(CACHE_CONTROL, v),
        None => b.header(CACHE_CONTROL, cc),
    };
    for (k, v) in &site.headers {
        if let (Ok(n), Ok(val)) = (
            http::header::HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            b = b.header(n, val);
        }
    }
    let body = if status == StatusCode::NOT_MODIFIED {
        bytes::Bytes::new()
    } else {
        body
    };
    b.header(http::header::CONTENT_LENGTH, len.to_string())
        .body(
            Full::new(body)
                .boxed(),
        )
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(bytes::Bytes::new()).boxed())
                .expect("空响应不可能构造失败")
        })
}

/// 某个站点命中的文件；目录会往下找 index。
/// 返回 None 表示"没有这个文件"，交给上层决定 404 还是 SPA 回退。
fn resolve_file(
    root: &Path,
    rel: &Path,
    site: &SiteConfig,
) -> Option<(PathBuf, std::fs::Metadata)> {
    let full = root.join(rel);
    // 直接同步 stat：元数据命中页缓存只要 ~1µs，而 tokio::fs::metadata 每次都要
    // spawn_blocking 派发到阻塞线程池再唤醒回来（几十 µs + 线程暴涨到 512）。
    // 静态文件热路径上按请求一次，这个"省 worker 阻塞"的代价远大于收益。
    let meta = std::fs::metadata(&full).ok()?;
    if meta.is_dir() {
        for name in &site.index {
            let cand = full.join(name);
            if let Ok(m) = std::fs::metadata(&cand) {
                if m.is_file() {
                    return Some((cand, m));
                }
            }
        }
        return None;
    }
    if meta.is_file() {
        return Some((full, meta));
    }
    // 大小写在这里不做兼容：Linux 上"看起来有、其实没有"比 404 更难查
    None
}

/// 在某个站点里找文件。`None` = 没有这个文件（host 是否归属由 `pick` 决定）。
pub async fn serve_site(
    site: &SiteConfig,
    path: &str,
    method: &Method,
    base_dir: &Path,
    accept_encoding: Option<&str>,
    comp: &crate::config::CompressionConfig,
) -> Option<Response<ProxyBody>> {
    let root = crate::config::resolve_one(&site.root, base_dir);
    let rel = safe_rel(path)?;
    let found = resolve_file(&root, &rel, site);

    // 方法白名单只对"这个站点里真实存在的文件"生效。以前顺序反了：先判方法再找文件，
    // 同域名下 `/api/xxx` 的 POST/PUT/DELETE 还没轮到路由就被站点回了 405。
    // 路径不对应站点文件时返回 None，由代理层决定：有显式路由则转发，否则本地 404。
    if !site.allows_method(method) {
        if found.is_none() {
            return None;
        }
        return Some(
            Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(http::header::ALLOW, site.allow_header_value())
                .body(Full::new(bytes::Bytes::new()).boxed())
                .ok()?,
        );
    }

    let mut resolved = found;
    if resolved.is_none() && site.spa && !path.contains('.') {
        // SPA 路由：没有扩展名就当它是前端路由，回首页
        for name in &site.index {
            let cand = root.join(name);
            if let Ok(m) = std::fs::metadata(&cand) {
                if m.is_file() {
                    resolved = Some((cand, m));
                    break;
                }
            }
        }
    }

    let Some((file, meta)) = resolved else {
        return None;
    };

    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let len = meta.len();
    let mime = mime_of(&file);

    // 静态文件此前完全不走压缩：15KB 的 HTML 原样出网，在跨网/非标端口这种烂路上
    // 下载耗时会和响应体大小线性放大（实测 15KB≈2.3s，gzip 到 2KB≈0.25s）。
    // 这里和代理路径共用同一套 negotiate/should_compress，行为保持一致。
    // 站点级 `compress` 是给个别站点的例外：预压缩好的资源别二次压、
    // 只给某些客户端发 br、或者全站关压缩时单独给某个站点开。
    let effective = site
        .compress
        .unwrap_or(SiteCompress::Inherit)
        .apply(comp);

    // 先定「该不该压」，缓存键按编码区分：identity 与 gzip/br 各自独立存，
    // 命中后既不读盘也不重新压缩。
    // 已经是压缩产物（或本身不可压）的扩展名再压一遍只会更大，
    // 而且会让 Content-Encoding 与文件真实内容对不上
    let precompressed = is_precompressed(&file);
    let enc_eligible: Option<Enc> = if method != Method::HEAD && !precompressed {
        accept_encoding
            .and_then(|a| negotiate(a, &effective))
            .filter(|_| should_compress(&effective, 200, Some(mime), Some(len), false))
    } else {
        None
    };

    // 命中缓存（mtime 与大小都没变）就直接吐内存，跳过 canonicalize/read/compress。
    let key = CacheKey { path: file.clone(), enc: enc_eligible };
    // 超过缓存上限的大文件：不读进内存，直接开文件流。
    // 之前是 tokio::fs::read 整块进堆——一个 200MB 下载就是一个 200MB 峰值，
    // 并发几路就能把 RSS 顶上去，而且这些页归还给系统还很慢（glibc arena）。
    let streaming = method != Method::HEAD && len > FILE_CACHE_MAX_FILE_BYTES as u64;
    if streaming {
        let canon_root = tokio::fs::canonicalize(&root).await.ok();
        let canon = tokio::fs::canonicalize(&file).await.ok()?;
        if let Some(cr) = canon_root {
            if !canon.starts_with(&cr) {
                return None;
            }
        }
        let fh = tokio::fs::File::open(&canon).await.ok()?;
        let reader = tokio_util::io::ReaderStream::with_capacity(fh, 64 * 1024);
        let stream_body = crate::body::StreamBody::new(reader.map_ok(crate::body::Frame::data));
        let body: ProxyBody = BodyExt::map_err(
            stream_body,
            |e: std::io::Error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) },
        )
        .boxed();
        let (base_etag, lm) = validators(&meta);
        let mut resp = build(
            StatusCode::OK,
            bytes::Bytes::new(),
            mime,
            Some(etag_value(&base_etag, None)),
            lm,
            site,
        );
        // build 里按空 body 算的长度是 0，这里改回真实文件大小
        resp.headers_mut().insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&len.to_string()).ok()?,
        );
        *resp.body_mut() = body;
        // 可压缩类型但这次没压：也要给 Vary，否则共享缓存会把 identity 版
        // 发给支持 br 的客户端（P3-7）
        if should_compress(&effective, 200, Some(mime), Some(len), false) {
            resp.headers_mut().insert(
                http::header::VARY,
                HeaderValue::from_static("Accept-Encoding"),
            );
        }
        return Some(resp);
    }

    let (mut body, enc_used, etag_hdr, lm_hdr): (bytes::Bytes, Option<Enc>, HeaderValue, Option<HeaderValue>) =
        if let Some(hit) = cache_get(&key, mtime, len) {
            (hit.body.clone(), enc_eligible, hit.etag.clone(), hit.lm.clone())
        } else {
            // 未命中才做安全校验（软链接不得穿出根目录）并读盘。
            // 先试 identity 变体，避免只为补一个编码变体就重新读一遍盘。
            let identity_key = CacheKey { path: file.clone(), enc: None };
            let (raw, base_etag, lm_hdr): (bytes::Bytes, String, Option<HeaderValue>) =
                if let Some(hit) = cache_get(&identity_key, mtime, len) {
                    (hit.body.clone(), hit.base_etag.clone(), hit.lm.clone())
                } else {
                    // 小文件（≤1MiB，进内存缓存）同步校验+读盘：整段路径单次 poll 完成，
                    // 冷启动时第一个请求立刻把缓存填好。以前走 tokio::fs 会在 await 处
                    // 挂起，几万个请求同时 miss 挤爆 blocking 池，每个都读盘+压缩，
                    // 峰值内存和尾延迟直接翻几倍。
                    let canon_root = std::fs::canonicalize(&root).ok();
                    let canon = match std::fs::canonicalize(&file) {
                        Ok(c) => c,
                        Err(_) => return None,
                    };
                    if let Some(cr) = canon_root {
                        if !canon.starts_with(&cr) {
                            return None;
                        }
                    }
                    // validators 只在读盘时算一次，之后命中缓存直接复用
                    let (b, lm) = validators(&meta);
                    let raw = if method == Method::HEAD {
                        bytes::Bytes::new()
                    } else {
                        let raw = bytes::Bytes::from(std::fs::read(&canon).ok()?);
                        cache_put(
                            identity_key,
                            mtime,
                            len,
                            raw.clone(),
                            &b,
                            lm.clone(),
                            None,
                        );
                        raw
                    };
                    (raw, b, lm)
                };

            match enc_eligible {
                Some(enc) => match encode(enc, &raw, effective.level) {
                    // 压完反而更大（小文件常见）就直传，别为了"压过"而变大
                    Ok(z) if z.len() < raw.len() => {
                        let zb = bytes::Bytes::from(z);
                        if !zb.is_empty() {
                            cache_put(
                                key.clone(),
                                mtime,
                                len,
                                zb.clone(),
                                &base_etag,
                                lm_hdr.clone(),
                                Some(enc),
                            );
                        }
                        (zb, Some(enc), etag_value(&base_etag, Some(enc)), lm_hdr)
                    }
                    _ => (raw, None, etag_value(&base_etag, None), lm_hdr),
                },
                None => (raw, None, etag_value(&base_etag, None), lm_hdr),
            }
        };

    // HEAD 只回头部。命中缓存时上面会把整块字节带出来，这里必须清空——
    // 否则 HEAD 响应会带上实体（Content-Length 还会被下面改回文件大小，长度与实体对不上）。
    if method == Method::HEAD {
        body = bytes::Bytes::new();
    }

    // ETag 必须区分编码：key 按编码分开缓存，命中时 etag_hdr 已经是对应变体的标签
    let mut resp = build(StatusCode::OK, body, mime, Some(etag_hdr), lm_hdr, site);
    if let Some(enc) = enc_used {
        resp.headers_mut().insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static(enc.as_str()),
        );
        resp.headers_mut().insert(
            http::header::VARY,
            HeaderValue::from_static("Accept-Encoding"),
        );
    } else if should_compress(&effective, 200, Some(mime), Some(len), false) {
        // 这次没压（客户端没带 Accept-Encoding，或压了反而更大），
        // 但资源本身是可压缩类型：必须声明 Vary，否则中间缓存会把
        // 未压缩版本当成"所有人的版本"发出去。
        resp.headers_mut().insert(
            http::header::VARY,
            HeaderValue::from_static("Accept-Encoding"),
        );
    }
    if method == Method::HEAD {
        resp.headers_mut().insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&len.to_string()).ok()?,
        );
    }
    Some(resp)
}

/// 条件请求：If-None-Match / If-Modified-Since 命中就 304。
pub fn is_not_modified(req_etag: Option<&str>, resp: &Response<ProxyBody>) -> bool {
    let Some(tag) = req_etag else { return false };
    resp.headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|etag| etag == tag || tag.trim() == "*")
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(hosts: &[&str]) -> SiteConfig {
        SiteConfig {
            name: "t".into(),
            hosts: hosts.iter().map(|s| s.to_string()).collect(),
            root: "public".into(),
            ..Default::default()
        }
    }

    #[test]
    fn exact_host_beats_wildcard() {
        let exact = site(&["a.example.com"]);
        let wild = site(&["*"]);
        let sites = vec![wild.clone(), exact.clone()];
        assert_eq!(pick(&sites, "a.example.com").unwrap().hosts[0], "a.example.com");
        assert_eq!(pick(&sites, "b.example.com").unwrap().hosts[0], "*");
    }

    #[test]
    fn host_match_ignores_port_and_case() {
        let s = site(&["Example.COM"]);
        assert!(pick(&[s], "example.com:8080").is_some());
        assert!(pick(&[site(&["[::1]"])], "[::1]:443").is_some());
    }

    #[test]
    fn traversal_is_rejected() {
        for p in ["/../etc/passwd", "/a/../../b", "/%2e%2e/secret", "/a/%2E%2E/b"] {
            assert!(safe_rel(p).is_none(), "{p} 应该被拒绝");
        }
        assert!(safe_rel("/a/b.txt").is_some());
        assert_eq!(safe_rel("/a//b").unwrap(), PathBuf::from("a/b"));
    }

    #[test]
    fn decoded_path_is_used_not_raw() {
        // %20 要解码成空格，%2F 变成分隔符；只看原始串会漏掉编码过的越界
        assert_eq!(safe_rel("/a%20b").unwrap(), PathBuf::from("a b"));
        assert!(safe_rel("/%2f..%2fetc").is_none());
    }

    #[test]
    fn mime_by_extension() {
        assert!(mime_of(Path::new("a.html")).starts_with("text/html"));
        assert_eq!(mime_of(Path::new("x.unknown")), "application/octet-stream");
    }

    #[test]
    fn httpdate_formats_known_instant() {
        // 2024-01-01T00:00:00Z = 1704067200
        assert_eq!(
            httpdate(1_704_067_200).unwrap(),
            "Mon, 01 Jan 2024 00:00:00 GMT"
        );
    }

    #[tokio::test]
    async fn static_file_is_compressed_and_etag_varies_by_encoding() {
        use crate::body::BodyExt;
        let dir = std::env::temp_dir().join(format!("optical-site-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let body = "<div>hello</div>".repeat(400); // ~5.6KB，够过 min_bytes
        std::fs::write(dir.join("index.html"), &body).unwrap();

        let mut s = site(&["a.example.com"]);
        s.root = dir.to_string_lossy().to_string();
        let comp = crate::config::CompressionConfig::default();
        let m = http::Method::GET;

        // 带 gzip：要有 content-encoding / vary，且实际变小
        let plain = serve_site(&s, "/", &m, Path::new("."), None, &comp).await.unwrap();
        let gz = serve_site(&s, "/", &m, Path::new("."), Some("gzip"), &comp)
            .await
            .unwrap();
        assert_eq!(
            gz.headers().get(http::header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert_eq!(
            gz.headers().get(http::header::VARY).unwrap(),
            "Accept-Encoding"
        );
        let gz_len: usize = gz
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(gz_len < body.len(), "压缩后应更小：{gz_len} vs {}", body.len());

        // ETag 必须按编码区分，否则条件请求会 304 到错的表示
        let plain_etag = plain.headers().get(ETAG).unwrap().to_str().unwrap().to_string();
        let gz_etag = gz.headers().get(ETAG).unwrap().to_str().unwrap().to_string();
        assert_ne!(plain_etag, gz_etag);
        assert!(gz_etag.contains("-gzip\""), "ETag 应带编码后缀：{gz_etag}");
        assert!(is_not_modified(Some(&gz_etag), &gz));
        assert!(!is_not_modified(Some(&plain_etag), &gz));

        // 落盘验证 gzip 流可解回原文
        let collected = gz.into_body().collect().await.unwrap().to_bytes();
        let mut back = Vec::new();
        std::io::copy(
            &mut flate2::read::GzDecoder::new(&collected[..]),
            &mut back,
        )
        .unwrap();
        assert_eq!(String::from_utf8(back).unwrap(), body);

        // 站点级开关优先级高于全局
        let mut off = s.clone();
        off.compress = Some(SiteCompress::Off);
        let r = serve_site(&off, "/", &m, Path::new("."), Some("gzip"), &comp)
            .await
            .unwrap();
        assert!(r.headers().get(http::header::CONTENT_ENCODING).is_none());

        // 只给 gzip：客户端同时接受 br 也只能拿 gzip
        let mut gz_only = s.clone();
        gz_only.compress = Some(SiteCompress::Gzip);
        let r = serve_site(&gz_only, "/", &m, Path::new("."), Some("gzip, br"), &comp)
            .await
            .unwrap();
        assert_eq!(
            r.headers().get(http::header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );

        // 只给 br：客户端不认 br 时不压，认 br 时必须是 br
        let mut br_only = s.clone();
        br_only.compress = Some(SiteCompress::Brotli);
        let r = serve_site(&br_only, "/", &m, Path::new("."), Some("gzip"), &comp)
            .await
            .unwrap();
        assert!(r.headers().get(http::header::CONTENT_ENCODING).is_none());
        let r = serve_site(&br_only, "/", &m, Path::new("."), Some("gzip, br"), &comp)
            .await
            .unwrap();
        assert_eq!(
            r.headers().get(http::header::CONTENT_ENCODING).unwrap(),
            "br"
        );

        let mut global_off = comp.clone();
        global_off.enabled = false;
        let mut forced = s.clone();
        forced.compress = Some(SiteCompress::Both);
        let r = serve_site(&forced, "/", &m, Path::new("."), Some("gzip"), &global_off)
            .await
            .unwrap();
        assert_eq!(
            r.headers().get(http::header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_separates_identity_and_encoded_variants() {
        let p = PathBuf::from("C:/cache-test/variants.txt");
        let identity = CacheKey { path: p.clone(), enc: None };
        let gz = CacheKey { path: p.clone(), enc: Some(Enc::Gzip) };
        cache_put(identity.clone(), 1, 3, bytes::Bytes::from_static(b"raw"), "\"e1\"", None, None);
        cache_put(gz.clone(), 1, 3, bytes::Bytes::from_static(b"gz!"), "\"e1\"", None, Some(Enc::Gzip));

        assert_eq!(cache_get(&identity, 1, 3).unwrap().body, &b"raw"[..]);
        assert_eq!(cache_get(&gz, 1, 3).unwrap().body, &b"gz!"[..]);
        // mtime 或大小变了就不算命中
        assert!(cache_get(&identity, 2, 3).is_none());
        assert!(cache_get(&identity, 1, 99).is_none());
    }

    #[test]
    fn cache_refuses_empty_and_oversized_bodies() {
        // 空体绝不能进缓存：HEAD 走的就是空体，写进去会让后续 GET 命中 0 字节
        let empty = CacheKey { path: PathBuf::from("C:/cache-test/empty"), enc: None };
        cache_put(empty.clone(), 1, 0, bytes::Bytes::new(), "\"e\"", None, None);
        assert!(cache_get(&empty, 1, 0).is_none());

        let big = CacheKey { path: PathBuf::from("C:/cache-test/big"), enc: None };
        let oversized = bytes::Bytes::from(vec![7u8; FILE_CACHE_MAX_FILE_BYTES + 1]);
        cache_put(big.clone(), 1, 1, oversized, "\"e\"", None, None);
        assert!(cache_get(&big, 1, 1).is_none());
    }

    #[tokio::test]
    async fn head_never_carries_a_body_even_when_cached() {
        use crate::body::BodyExt;
        let dir = std::env::temp_dir().join(format!("optical-head-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let body = "x".repeat(2048);
        std::fs::write(dir.join("a.txt"), &body).unwrap();

        let mut s = site(&["a.example.com"]);
        s.root = dir.to_string_lossy().to_string();
        let comp = crate::config::CompressionConfig::default();

        // 先 GET 一次把内容灌进缓存
        let get = serve_site(&s, "/a.txt", &http::Method::GET, Path::new("."), None, &comp)
            .await
            .unwrap();
        assert_eq!(get.into_body().collect().await.unwrap().to_bytes().len(), body.len());

        // 再 HEAD：长度照旧是文件大小，但实体必须为空
        let head = serve_site(&s, "/a.txt", &http::Method::HEAD, Path::new("."), None, &comp)
            .await
            .unwrap();
        assert_eq!(
            head.headers().get(http::header::CONTENT_LENGTH).unwrap(),
            body.len().to_string().as_str()
        );
        let got = head.into_body().collect().await.unwrap().to_bytes();
        assert!(got.is_empty(), "HEAD 命中缓存后不应带实体，实际 {} 字节", got.len());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn cc_of(site: &SiteConfig) -> String {
        build(
            StatusCode::OK,
            bytes::Bytes::from_static(b"x"),
            "text/plain",
            None,
            None,
            site,
        )
        .headers()
        .get(CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
    }

    #[test]
    fn cache_control_splits_browser_and_edge_ttl() {
        let mut s = site(&["a.example.com"]);
        // 只有浏览器缓存：保持原来的语义
        s.cache_secs = 604800;
        assert_eq!(cc_of(&s), "public, max-age=604800");

        // 两层都配：max-age 管浏览器，s-maxage 管边缘
        s.edge_cache_secs = Some(3600);
        assert_eq!(cc_of(&s), "public, max-age=604800, s-maxage=3600");

        // 浏览器不缓存、边缘缓存：页面每次都回源验证，但边缘能扛
        s.cache_secs = 0;
        assert_eq!(cc_of(&s), "public, max-age=0, s-maxage=3600");

        // 明确让边缘别存
        s.cache_secs = 600;
        s.edge_cache_secs = Some(0);
        assert_eq!(cc_of(&s), "public, max-age=600, s-maxage=0, no-store");

        // 未配置边缘缓存且浏览器不缓存：仍是 no-cache
        s.cache_secs = 0;
        s.edge_cache_secs = None;
        assert_eq!(cc_of(&s), "no-cache");

        // immutable 只在浏览器长缓存时有意义
        s.cache_secs = 31536000;
        s.edge_cache_secs = Some(86400);
        s.immutable = true;
        assert_eq!(
            cc_of(&s),
            "public, max-age=31536000, s-maxage=86400, immutable"
        );
    }

    #[test]
    fn old_bool_compress_still_parses() {
        // 0.3.52~0.3.54 写的是 compress = true/false，升级后不能解析失败
        let old_true: SiteConfig = toml::from_str("compress = true").unwrap();
        assert_eq!(old_true.compress, Some(SiteCompress::Both));
        let old_false: SiteConfig = toml::from_str("compress = false").unwrap();
        assert_eq!(old_false.compress, Some(SiteCompress::Off));

        // 新写法按编码选
        let br: SiteConfig = toml::from_str("compress = \"br\"").unwrap();
        assert_eq!(br.compress, Some(SiteCompress::Brotli));
        let inherit: SiteConfig = toml::from_str("compress = \"inherit\"").unwrap();
        assert_eq!(inherit.compress, Some(SiteCompress::Inherit));

        let bad = toml::from_str::<SiteConfig>("compress = \"lzma\"");
        assert!(bad.is_err(), "未知编码要报错，不能静默当成不压缩");
    }

    #[test]
    fn compress_variants_map_onto_global_switches() {
        let g = crate::config::CompressionConfig::default();
        let gz = SiteCompress::Gzip.apply(&g);
        assert!(gz.enabled && gz.gzip && !gz.brotli);
        let br = SiteCompress::Brotli.apply(&g);
        assert!(br.enabled && !br.gzip && br.brotli);
        let off = SiteCompress::Off.apply(&g);
        assert!(!off.enabled);
        let inherit = SiteCompress::Inherit.apply(&g);
        assert_eq!(inherit.enabled, g.enabled);
    }

    #[test]
    fn allow_methods_defaults_to_get_head() {
        let s = site(&["a.example.com"]);
        assert_eq!(s.allowed_methods(), vec![Method::GET, Method::HEAD]);
        assert_eq!(s.allow_header_value(), "GET, HEAD");
    }

    #[test]
    fn allow_methods_implies_head_and_dedupes() {
        let mut s = site(&["a.example.com"]);
        // 大小写、重复、空串都要能收拾干净
        s.allow_methods = vec!["get".into(), "GET".into(), " ".into()];
        assert_eq!(s.allowed_methods(), vec![Method::GET, Method::HEAD]);
        assert_eq!(s.allow_header_value(), "GET, HEAD");

        // 自定义动词（WebDAV 之类）也要放行
        s.allow_methods = vec!["GET".into(), "PROPFIND".into()];
        let m = s.allowed_methods();
        assert!(m.contains(&Method::GET) && m.contains(&Method::HEAD));
        assert!(m.iter().any(|x| x.as_str() == "PROPFIND"));
    }

    #[tokio::test]
    async fn post_is_405_by_default_but_allowed_when_listed() {
        let dir = std::env::temp_dir().join(format!("optical-methods-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "hi").unwrap();
        let comp = crate::config::CompressionConfig::default();

        let mut s = site(&["a.example.com"]);
        s.root = dir.to_string_lossy().to_string();

        // 默认：只放 GET/HEAD，POST 直接 405 且 Allow 只列这两个
        let r = serve_site(&s, "/a.txt", &http::Method::POST, Path::new("."), None, &comp)
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            r.headers().get(http::header::ALLOW).unwrap(),
            "GET, HEAD"
        );

        // 显式放行 POST：POST 拿得到文件，GET 反而不在白名单里
        s.allow_methods = vec!["POST".into()];
        let r = serve_site(&s, "/a.txt", &http::Method::POST, Path::new("."), None, &comp)
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let r = serve_site(&s, "/a.txt", &http::Method::GET, Path::new("."), None, &comp)
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(r.headers().get(http::header::ALLOW).unwrap(), "POST");

        // 同域名下不属于站点的路径（如 /api/xxx）POST 不能回 405，要交回路由/上游
        s.allow_methods = vec!["GET".into()];
        assert!(
            serve_site(&s, "/api/login", &http::Method::POST, Path::new("."), None, &comp)
                .await
                .is_none(),
            "非站点文件的 POST 应返回 None 交给路由"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn site_server_header_only_when_configured() {
        let mut s = site(&["a.example.com"]);
        assert!(s.server_header_value().is_none());

        s.server_header = Some("   ".into());
        assert!(s.server_header_value().is_none(), "空白等于没配");

        s.server_header = Some(" nginx ".into());
        assert_eq!(s.server_header_value(), Some("nginx"));
    }

    #[tokio::test]
    async fn large_file_streams_instead_of_buffering() {
        use crate::body::BodyExt;
        let dir = std::env::temp_dir().join(format!("optical-stream-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // 2 MiB：超过缓存上限（1 MiB），必须走流式分支
        let size = 2 * 1024 * 1024 + 123;
        std::fs::write(dir.join("big.bin"), vec![7u8; size]).unwrap();

        let mut s = site(&["a.example.com"]);
        s.root = dir.to_string_lossy().to_string();
        let comp = crate::config::CompressionConfig::default();
        let r = serve_site(&s, "/big.bin", &http::Method::GET, Path::new("."), None, &comp)
            .await
            .unwrap();
        assert_eq!(
            r.headers().get(http::header::CONTENT_LENGTH).unwrap(),
            size.to_string().as_str(),
            "流式响应必须仍声明真实长度"
        );
        let body = r.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.len(), size);
        assert!(body.iter().all(|b| *b == 7));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn compressible_but_uncompressed_still_sets_vary() {
        let dir = std::env::temp_dir().join(format!("optical-vary-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.css"), "body{color:red}".repeat(80)).unwrap();
        let mut s = site(&["a.example.com"]);
        s.root = dir.to_string_lossy().to_string();
        let comp = crate::config::CompressionConfig::default();
        // 客户端不带 Accept-Encoding：不压，但仍要 Vary
        let r = serve_site(&s, "/a.css", &http::Method::GET, Path::new("."), None, &comp)
            .await
            .unwrap();
        assert!(r.headers().get(http::header::CONTENT_ENCODING).is_none());
        assert_eq!(
            r.headers().get(http::header::VARY).unwrap(),
            "Accept-Encoding",
            "可压缩类型即使本次没压也必须声明 Vary"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn precompressed_assets_are_not_recompressed() {
        let dir = std::env::temp_dir().join(format!("optical-pre-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.js.gz"), vec![0x1fu8, 0x8b, 8, 0, 0, 0]).unwrap();
        let mut s = site(&["a.example.com"]);
        s.root = dir.to_string_lossy().to_string();
        let comp = crate::config::CompressionConfig::default();
        let r = serve_site(&s, "/a.js.gz", &http::Method::GET, Path::new("."), Some("gzip, br"), &comp)
            .await
            .unwrap();
        assert!(
            r.headers().get(http::header::CONTENT_ENCODING).is_none(),
            ".gz 不该再压一层"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
