//! Cloudflare Turnstile（旋转门）人机验证。
//!
//! 设计要点：
//! - 按密钥组管理：一对 site_key/secret_key 最多只能绑 10 个 host，所以要支持多组
//!   （对齐 Cloudflare 的 Widget 列表：组名 + 密钥 + host）。
//! - 按 host 精确匹配（Turnstile 的 site key 绑定域名，天然不支持通配）。
//! - 独立于规则引擎、优先级更高：命中受保护 host 且未通过，直接给挑战页，
//!   根本走不到 rules/proxy——所以"全局配置里不新增规则"。
//! - 通过后发签名 cookie（HMAC(该组 secret, host+ts)），无状态、重启不丢。
//! - 验证必须服务端做：调 challenges.cloudflare.com/siteverify（跨域），secret 绝不下发。
//! - 绕过条件归属 host：某个 host 的例外不会泼到别的 host。

use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const COOKIE_NAME: &str = "optical_turnstile";

/// 一个密钥组：组名 + 一对密钥 + 归属该组的 host。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TurnstileGroup {
    /// 组名（给人看的，如 zakoflare.com）
    pub name: String,
    /// 站点密钥（公开，写进挑战页）
    pub site_key: String,
    /// 密钥（保密，只用于服务端 siteverify 和 cookie 签名）
    pub secret_key: String,
    /// 该组下的 host（精确匹配，不支持通配），每个 host 带自己的绕过条件
    pub hosts: Vec<ProtectedHost>,
}

impl Default for TurnstileGroup {
    fn default() -> Self {
        Self {
            name: String::new(),
            site_key: String::new(),
            secret_key: String::new(),
            hosts: Vec::new(),
        }
    }
}

/// 一个受保护的 host 及其专属的绕过条件。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtectedHost {
    pub host: String,
    /// 只对这个 host 生效的绕过条件（别的 host 不受影响）
    pub bypass: Vec<BypassRule>,
}

impl Default for ProtectedHost {
    fn default() -> Self {
        Self { host: String::new(), bypass: Vec::new() }
    }
}

/// 一条绕过条件。match_mode 决定多条之间是 AND 还是 OR。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BypassRule {
    pub note: String,
    pub match_mode: crate::rules::MatchMode,
    pub matches: Vec<crate::rules::MatchRule>,
}

impl Default for BypassRule {
    fn default() -> Self {
        Self {
            note: String::new(),
            match_mode: crate::rules::MatchMode::All,
            matches: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TurnstileConfig {
    pub enabled: bool,
    /// 多个密钥组（每个组一对密钥 + 一组 host）
    pub groups: Vec<TurnstileGroup>,
    /// 通过后 cookie 有效期（秒），默认 24 小时
    pub cookie_ttl_secs: u64,
}

impl Default for TurnstileConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            groups: Vec::new(),
            cookie_ttl_secs: 86_400,
        }
    }
}

/// host 归一化：去端口、转小写（`site:9100` 与 `site` 是同一个 host）。
/// 按原始 Host 精确匹配的话，客户端只要带上 `Host: site:9100` 就能绕过整个旋转门。
fn norm_host(host: &str) -> String {
    crate::route::normalize_host(host)
}

/// 找这个 host 所属的密钥组（跳过密钥不全的组）。
pub fn find_group<'a>(cfg: &'a TurnstileConfig, host: &str) -> Option<&'a TurnstileGroup> {
    if !cfg.enabled {
        return None;
    }
    let host = norm_host(host);
    cfg.groups.iter().find(|g| {
        !g.site_key.trim().is_empty()
            && !g.secret_key.trim().is_empty()
            && g.hosts.iter().any(|h| norm_host(&h.host) == host)
    })
}

/// 请求是否命中这个 host 自己的绕过条件（命中就跳过旋转门）。
pub fn bypassed(cfg: &TurnstileConfig, host: &str, f: &crate::rules::ReqFacts<'_>) -> bool {
    let host = norm_host(host);
    let Some(group) = find_group(cfg, &host) else {
        return false;
    };
    let Some(entry) = group
        .hosts
        .iter()
        .find(|h| norm_host(&h.host) == host)
    else {
        return false;
    };
    entry.bypass.iter().any(|b| {
        if b.matches.is_empty() {
            return false;
        }
        match b.match_mode {
            crate::rules::MatchMode::All => b.matches.iter().all(|m| crate::rules::one_match(m, f)),
            crate::rules::MatchMode::Any => b.matches.iter().any(|m| crate::rules::one_match(m, f)),
        }
    })
}

/// cookie 是否有效（签名 + 未过期），用所属组的 secret 校验。
/// `client_ip` 参与签名：cookie 被窃取后换机器/换网即失效。
pub fn cookie_valid(
    cfg: &TurnstileConfig,
    group: &TurnstileGroup,
    host: &str,
    client_ip: &str,
    raw: &str,
    now_ms: i64,
) -> bool {
    let (ts_s, sig) = match raw.split_once('.') {
        Some(v) => v,
        None => return false,
    };
    let ts: i64 = match ts_s.parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let ttl_ms = (cfg.cookie_ttl_secs as i64).saturating_mul(1000);
    if now_ms.saturating_sub(ts) > ttl_ms || now_ms < ts.saturating_sub(60_000) {
        return false;
    }
    ct_eq(sig.as_bytes(), sign(group, host, client_ip, ts).as_bytes())
}

/// 常量时间比较，避免逐字节短路比较带来的计时侧信道。
/// 长度不等直接返回 false（HMAC-SHA256 的 base64 定长，泄露长度无意义）。
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sign(group: &TurnstileGroup, host: &str, client_ip: &str, ts: i64) -> String {
    use base64::Engine as _;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = match Hmac::<Sha256>::new_from_slice(group.secret_key.as_bytes()) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(norm_host(host).as_bytes());
    mac.update(b":");
    // 绑定客户端 IP：换网/换机器后签名不再匹配，被窃取的 cookie 无法复用。
    mac.update(client_ip.as_bytes());
    mac.update(b":");
    mac.update(ts.to_string().as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

/// 生成通过后的 cookie 值（不含 Cookie 属性，调用方拼接）。
pub fn issue_cookie(group: &TurnstileGroup, host: &str, client_ip: &str, now_ms: i64) -> String {
    format!("{}.{}", now_ms, sign(group, host, client_ip, now_ms))
}

/// 挑战页。token 验证成功后回原地址。
pub fn challenge_page(group: &TurnstileGroup, host: &str, next: &str) -> String {
    let next_json = serde_json::to_string(next).unwrap_or_else(|_| "\"/\"".into());
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>正在验证</title>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<style>
 :root{{color-scheme:light}}
 *{{box-sizing:border-box}}
 body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
   background:#f4f6f9;color:#1b222e;font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif}}
 .box{{background:#fff;border:1px solid #e6e9ef;border-radius:14px;padding:28px 30px;text-align:center;width:min(420px,92vw)}}
 h1{{margin:0 0 6px;font-size:16px}}
 p{{margin:0 0 18px;font-size:12.5px;color:#6b7280}}
 #msg{{margin-top:14px;font-size:12.5px;color:#e34d59;min-height:18px}}
</style></head>
<body>
 <div class="box">
   <h1>正在验证</h1>
   <p>{host} 已启用 Cloudflare 人机验证</p>
   <div class="cf-turnstile" data-sitekey="{site}" data-callback="__ok"></div>
   <div id="msg"></div>
 </div>
<script>
function __ok(token){{
  fetch("/__turnstile__", {{method:"POST", headers:{{"content-type":"application/json"}}, body:JSON.stringify({{token: token, next: {next}}})}})
    .then(function(r){{ return r.json(); }})
    .then(function(j){{
      if (j && j.ok) {{ location.replace(j.next || {next}); }}
      else {{ document.getElementById("msg").textContent = "验证未通过，请重试"; }}
    }})
    .catch(function(){{
      // 到这里往往是"验证其实成功了、cookie 也下发了"，只是读响应或跳转被打断。
      // 说"网络错误"会让用户怀疑自己——改成"已完成，正在刷新"，并直接 reload：
      // cookie 在的话刷新就通了，不在也只是重新弹一次验证，不会更糟。
      document.getElementById("msg").textContent = "验证已完成，正在刷新…";
      setTimeout(function(){{ location.reload(); }}, 600);
    }});
}}
</script>
</body></html>"#,
        host = html_escape(host),
        site = html_escape(&group.site_key),
        next = next_json,
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// 服务端调 siteverify 验证 token（用所属组的 secret）。
pub async fn verify(group: &TurnstileGroup, token: &str, remote_ip: &str) -> bool {
    let body = format!(
        "secret={}&response={}&remoteip={}",
        urlenc(&group.secret_key),
        urlenc(token),
        urlenc(remote_ip)
    );
    match post_form("https://challenges.cloudflare.com/turnstile/v0/siteverify", &body).await {
        Ok(text) => {
            tracing::debug!(resp = %text, "turnstile siteverify 响应");
            text.contains("\"success\":true") || text.contains("\"success\": true")
        }
        Err(e) => {
            tracing::warn!(error = %e, "turnstile siteverify 失败");
            false
        }
    }
}

fn urlenc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// 复用的 siteverify 客户端。
///
/// 之前每次校验都新建一套 HttpsConnector + webpki 根证书库 + 连接池：
/// 一次重扫/人潮就能把 TLS 握手做成风暴，而根证书解析是纯 CPU 白活。
/// 客户端本身无状态（连接池内部管理），全局一份即可。
static SITEVERIFY_CLIENT: std::sync::OnceLock<
    hyper_util::client::legacy::Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        http_body_util::Full<bytes::Bytes>,
    >,
> = std::sync::OnceLock::new();

/// 同时在飞的校验上限。压住"扫描器拿假 token 灌进来"时的握手并发。
static SITEVERIFY_SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();

fn siteverify_client() -> &'static hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    http_body_util::Full<bytes::Bytes>,
> {
    SITEVERIFY_CLIENT.get_or_init(|| {
        use hyper_util::client::legacy::Client;
        use hyper_util::rt::TokioExecutor;
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        Client::builder(TokioExecutor::new()).build(https)
    })
}

async fn post_form(url: &str, body: &str) -> anyhow::Result<String> {
    use http_body_util::{BodyExt, Full};

    let sem = SITEVERIFY_SEM.get_or_init(|| tokio::sync::Semaphore::new(64));
    // 拿不到许可就直接放弃校验（调用方按"未通过"处理），
    // 排队几十秒再回挑战页对用户毫无意义
    let _permit = tokio::time::timeout(Duration::from_secs(3), sem.acquire())
        .await
        .map_err(|_| anyhow::anyhow!("siteverify 并发已满"))?
        .map_err(|_| anyhow::anyhow!("siteverify 信号量已关闭"))?;

    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Full::new(bytes::Bytes::from(body.to_string())))?;

    // Cloudflare siteverify 的 P99 远低于 1s；8s 只会让扫描器白占槽位
    let resp = tokio::time::timeout(Duration::from_millis(2500), siteverify_client().request(req))
        .await
        .map_err(|_| anyhow::anyhow!("siteverify 超时"))??;
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> TurnstileConfig {
        TurnstileConfig {
            enabled: true,
            groups: vec![TurnstileGroup {
                name: "zakoflare".into(),
                site_key: "site".into(),
                secret_key: "secret".into(),
                hosts: vec![ProtectedHost { host: "status.zakoflare.com".into(), bypass: Vec::new() }],
            }],
            cookie_ttl_secs: 3600,
        }
    }

    #[test]
    fn host_match_is_exact_and_case_insensitive() {
        let c = cfg();
        assert!(find_group(&c, "status.zakoflare.com").is_some());
        assert!(find_group(&c, "STATUS.zakoflare.com").is_some());
        // 不支持通配：别的 host（哪怕是子域）都不保护
        assert!(find_group(&c, "a.status.zakoflare.com").is_none());
        assert!(find_group(&c, "zakoflare.com").is_none());
    }

    #[test]
    fn group_is_selected_by_host() {
        let c = cfg();
        let g = find_group(&c, "status.zakoflare.com").unwrap();
        assert_eq!(g.name, "zakoflare");
        assert!(find_group(&c, "other.com").is_none());
    }

    #[test]
    fn cookie_sign_and_expiry() {
        let c = cfg();
        let g = find_group(&c, "status.zakoflare.com").unwrap();
        let now = 1_700_000_000_000i64;
        let ip = "203.0.113.7";
        let v = issue_cookie(g, "status.zakoflare.com", ip, now);
        assert!(cookie_valid(&c, g, "status.zakoflare.com", ip, &v, now + 1000));
        assert!(!cookie_valid(&c, g, "status.zakoflare.com", ip, &v, now + 3600_000 + 1));
        assert!(!cookie_valid(&c, g, "evil.com", ip, &v, now + 1000));
    }

    #[test]
    fn cookie_bound_to_client_ip() {
        let c = cfg();
        let g = find_group(&c, "status.zakoflare.com").unwrap();
        let now = 1_700_000_000_000i64;
        let v = issue_cookie(g, "status.zakoflare.com", "203.0.113.7", now);
        // 同一 cookie 换 IP 必须失效——被窃取后不能跨客户端复用
        assert!(!cookie_valid(&c, g, "status.zakoflare.com", "198.51.100.9", &v, now + 1000));
    }

    #[test]
    fn cookie_tampered_sig_rejected() {
        let c = cfg();
        let g = find_group(&c, "status.zakoflare.com").unwrap();
        let now = 1_700_000_000_000i64;
        let ip = "203.0.113.7";
        let v = issue_cookie(g, "status.zakoflare.com", ip, now);
        // 改签名末字节：常量时间比较仍必须判否
        let mut bytes = v.clone().into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(!cookie_valid(&c, g, "status.zakoflare.com", ip, &tampered, now + 1000));
        // 改中间的 host 段同理
        assert!(!cookie_valid(&c, g, "status.zakoflare.com", ip, "0.0", now + 1000));
    }

    #[test]
    fn ct_eq_basics() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }
}
