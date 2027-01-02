//! 管理面：认证 + REST API + 内嵌 WebUI。
//!
//! 与 CLI 完全同构：所有写操作最终都落到同一份 TOML（校验 → 快照 → 原子写盘 → 换内存），
//! 所以 WebUI 能改的东西 CLI 都能改，反之亦然。
//!
//! 认证：`[admin] enabled = true` 时，除登录/健康检查外的所有 `/api/*` 都要求会话 Cookie。
//! 首次启动若未设置口令，会生成随机口令并打印到控制台（不会静默无密码放行）。

use crate::config::{AdminConfig, Config};
use crate::state::AppState;
use crate::weblite::body::Bytes;
use crate::weblite::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use crate::weblite::extract::{Path as AxumPath, Query, Request, State};
use crate::weblite::http::{header, HeaderMap, HeaderValue, StatusCode};
use crate::weblite::middleware;
use crate::weblite::Next;
use crate::weblite::response::{Html, IntoResponse, Response};
use crate::weblite::routing::{delete, get, post, put};
use crate::weblite::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::net::TcpListener;

const INDEX_HTML: &str = include_str!("webui/index.html");
// PWA 资源全部内嵌进二进制：控制台本来就只有这一个单文件 HTML，
// 不该为了"安装到手机"再要求部署时额外放静态文件。
const PWA_MANIFEST: &str = include_str!("webui/manifest.webmanifest");
const PWA_SW: &str = include_str!("webui/sw.js");
const ICON_192: &[u8] = include_bytes!("webui/icon-192.png");
// 关于/更新菜单里的圆角 logo（源图已做成透明圆角 PNG）
const ABOUT_LOGO: &[u8] = include_bytes!("webui/logo-about.png");
const ICON_512: &[u8] = include_bytes!("webui/icon-512.png");
const ICON_MASKABLE_512: &[u8] = include_bytes!("webui/icon-maskable-512.png");
const APPLE_TOUCH_ICON: &[u8] = include_bytes!("webui/apple-touch-icon.png");
const COOKIE_NAME: &str = "optical_sid";

pub fn build_router(state: Arc<AppState>) -> Router {
    let public = Router::new()
        .route("/", get(index))
        .route("/favicon.ico", get(favicon))
        // PWA：manifest / Service Worker / 图标必须公开可达，
        // 浏览器在登录前就会抓它们来判断"能不能安装"。
        .route("/manifest.webmanifest", get(pwa_manifest))
        .route("/sw.js", get(pwa_sw))
        .route("/icon-192.png", get(icon_192))
        .route("/icon-512.png", get(icon_512))
        .route("/icon-maskable-512.png", get(icon_maskable_512))
        .route("/apple-touch-icon.png", get(apple_touch_icon))
        .route("/logo-about.png", get(about_logo))
        .route("/api/health", get(api_health))
        .route("/api/auth/me", get(api_me))
        .route("/api/auth/login", post(api_login))
        .route("/api/auth/logout", post(api_logout))
        // 外观与品牌图是公开的：登录页本身就要显示自定义图标，
        // 还没登录时拿不到它们等于白配。
        .route("/api/appearance", get(api_appearance))
        .route("/api/branding/{kind}", get(api_branding));

    let protected = Router::new()
        .route("/api/status", get(api_status))
        .route("/api/metrics", get(api_metrics))
        .route("/api/history", get(api_history))
        .route("/api/stats", get(api_stats))
        .route("/api/config", get(api_get_config).put(api_put_config))
        .route("/api/reload", post(api_reload))
        .route("/api/snapshots", get(api_snapshots))
        .route("/api/snapshots/{id}", delete(api_delete_snapshot))
        .route("/api/snapshots/{id}/restore", post(api_restore_snapshot))
        .route("/api/audit", get(api_audit).delete(api_clear_audit))
        .route("/api/cache/purge", post(api_cache_purge))
        .route("/api/maintenance", get(api_maintenance))
        .route("/api/maintenance/purge", post(api_maintenance_purge))
        .route("/api/totp/new", post(api_totp_new))
        .route("/api/totp/check", post(api_totp_check))
        .route("/api/totp/qr", get(api_totp_qr))
        .route("/api/error-pages/preview", get(api_error_preview))
        .route("/api/ws", get(api_ws))
        .route("/api/admin/password", post(api_set_password))
        .route("/api/system/update", post(api_system_update))
        .route("/api/backends", get(api_backends))
        .route("/api/apps", get(api_apps))
        .route("/api/apps/{name}/{action}", post(api_app_action))
        .route("/api/daemons", get(api_daemons))
        .route("/api/daemons/{name}/{action}", post(api_daemon_action))
        .route("/api/forwards", get(api_forwards))
        .route("/api/firewall", get(api_firewall))
        .route("/api/firewall/apply", post(api_firewall_apply))
        .route("/api/tls", get(api_tls_info))
        .route("/api/tls/selfsigned", post(api_tls_selfsigned))
        .route("/api/tls/upload", post(api_tls_upload))
        .route("/api/cert/issue", post(api_cert_issue))
        .route("/api/cert/renew", post(api_cert_renew))
        .route("/api/ipfilter", get(api_ipfilter))
        .route("/api/ipfilter/check", post(api_ipfilter_check))
        .route("/api/ipfilter/import", post(api_ipfilter_import))
        .route("/api/ipfilter/export", get(api_ipfilter_export))
        .route("/api/ipfilter/refresh", post(api_ipfilter_refresh))
        .route("/api/sessions", get(api_sessions))
        .route("/api/sessions/others", delete(api_sessions_revoke_others))
        .route("/api/sessions/{id}", delete(api_sessions_revoke))
        .route("/api/appearance", put(api_set_appearance))
        .route(
            "/api/appearance/upload",
            post(api_appearance_upload).layer(crate::weblite::extract::DefaultBodyLimit::max(
                // 图片按 base64 传，体积会是原始文件的 4/3，留足余量
                8 * 1024 * 1024,
            )),
        )
        .route("/api/appearance/asset/{kind}", delete(api_appearance_drop))
        .route(
            "/api/appearance/css",
            post(api_appearance_css_upload).delete(api_appearance_css_drop),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    public
        .merge(protected)
        .fallback(not_found)
        // CORS 必须在最外层：预检请求不带 Cookie，若先进 require_auth 会被 401，
        // 浏览器拿不到 Allow-* 头就直接判定跨域失败。
        .layer(crate::weblite::middleware::from_fn_with_state(state.clone(), cors_mw))
        .with_state(state)
}

pub async fn serve(state: Arc<AppState>, listener: TcpListener) -> anyhow::Result<()> {
    let app = build_router(state.clone());
    loop {
        if state.is_draining() {
            return Ok(());
        }
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "管理面 accept 失败");
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        tokio::spawn(async move {
            crate::h1::serve(stream, peer, move |req, peer| {
                let app = app.clone();
                async move { app.call(req, peer).await }
            })
            .await;
        });
    }
}

/// 管理面是否该走 TLS（banner 与启动逻辑共用一份判断，避免两处各猜一套）。
/// 从监听地址推出 Alt-Svc 的 h3 端口。地址非法就给 None（不发比发错好）。
fn admin_alt_svc(addr: &str) -> Option<http::HeaderValue> {
    let port = addr.rsplit(':').next()?.trim();
    if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    http::HeaderValue::from_str(&format!("h3=\":{port}\"; ma=3600")).ok()
}

pub fn admin_wants_tls(cfg: &crate::config::Config) -> bool {
    match cfg.admin.tls.as_str() {
        "on" => true,
        "off" => false,
        // auto = "对外就别裸奔"：只要管理面绑在非回环地址就上 HTTPS。
        // 曾经这里多一个 `&& !tls.enabled`，含义变成"网关自己开了 TLS 时管理面反而走明文"——
        // 完全反了，而且顺手把管理面 QUIC（依赖 TLS 材料）也一起废掉。
        // IPv6 监听同样算"对外"：只看 admin_listen 会让 v6 侧明文裸奔。
        _ => {
            !listen_is_loopback(&cfg.server.admin_listen)
                || (!cfg.server.admin_listen_v6.trim().is_empty()
                    && !listen_is_loopback(&cfg.server.admin_listen_v6))
        }
    }
}

/// 管理面的 HTTPS 版本。
///
/// 没有走 `crate::weblite::serve`：它要一个 `Listener`，而 TLS 包装层不是。
/// 这里自己 accept + rustls 握手 + 自研 h1/h2 连接服务（按 ALPN 选择），
/// 唯一要手工补的是 `ConnectInfo`——登录限速与审计都靠它拿真实来源 IP，
/// 漏了就会把所有人记成"未知来源"。
pub async fn serve_tls(
    state: Arc<AppState>,
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
) -> anyhow::Result<()> {
    let app = build_router(state.clone());
    let alt_svc = {
        // Alt-Svc 只在"确实起了 UDP 监听"时才发：发了却没人听，浏览器会白等
        let cfg = state.request_config().await;
        if cfg.admin.quic {
            let addr = if cfg.admin.quic_listen.trim().is_empty() {
                cfg.server.admin_listen.clone()
            } else {
                cfg.admin.quic_listen.clone()
            };
            admin_alt_svc(&addr)
        } else {
            None
        }
    };
    loop {
        if state.is_draining() {
            return Ok(());
        }
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "管理面 TLS accept 失败");
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let app = app.clone();
        let alt_svc_inner = alt_svc.clone();
        tokio::spawn(async move {
            let tls = match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                acceptor.accept(stream),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(%peer, error = %e, "管理面 TLS 握手失败");
                    return;
                }
                Err(_) => return,
            };
            let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            let alt = alt_svc_inner.clone();
            if is_h2 {
                let app = app.clone();
                crate::h2srv::serve(tls, peer, move |req, _p| {
                    let app = app.clone();
                    let alt = alt.clone();
                    async move {
                        let mut resp = app.call(req, peer).await;
                        if let Some(v) = alt {
                            resp.headers_mut().insert(
                                http::header::HeaderName::from_static("alt-svc"),
                                v,
                            );
                        }
                        resp
                    }
                })
                .await;
            } else {
                let app = app.clone();
                crate::h1::serve(tls, peer, move |req, _p| {
                    let app = app.clone();
                    let alt = alt.clone();
                    async move {
                        let mut resp = app.call(req, peer).await;
                        if let Some(v) = alt {
                            resp.headers_mut().insert(
                                http::header::HeaderName::from_static("alt-svc"),
                                v,
                            );
                        }
                        resp
                    }
                })
                .await;
            }
        });
    }
}

// ---------- CORS ----------

/// 取 origin 里的主机名（忽略协议与端口）。
/// 手写而不引 url crate：这里只需要"两个 origin 是不是同一台主机"这一个判断。
fn origin_host(origin: &str) -> Option<String> {
    let rest = origin.split_once("://").map(|(_, r)| r).unwrap_or(origin);
    let host = rest.split('/').next()?;
    // IPv6 字面量形如 [::1]:9100
    let host = if host.starts_with('[') {
        host.split(']').next()?.trim_start_matches('[').to_string()
    } else {
        host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host).to_string()
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

/// 把 authority（`host[:port]`，IPv6 带方括号）拆成 (小写 host, 端口)。
fn split_authority(raw: &str) -> Option<(String, Option<u16>)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with('[') {
        let end = raw.find(']')?;
        let host = raw[1..end].to_ascii_lowercase();
        let rest = &raw[end + 1..];
        let port = rest
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        return (!host.is_empty()).then_some((host, port));
    }
    match raw.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            let host = h.to_ascii_lowercase();
            (!host.is_empty()).then(|| (host, p.parse::<u16>().ok()))
        }
        _ => Some((raw.to_ascii_lowercase(), None)),
    }
}

/// 解析 Origin 成 (host, 生效端口)；缺省端口按 scheme 补 80/443。
fn origin_host_port(origin: &str) -> Option<(String, u16)> {
    let (scheme, rest) = match origin.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("http".to_string(), origin),
    };
    let auth = rest.split('/').next()?;
    let (host, port) = split_authority(auth)?;
    let port = port.unwrap_or(match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    });
    Some((host, port))
}

/// 判断某个 Origin 是否允许访问管理面。
///
/// 规则（任一命中即放行）：
/// 1. `cors_origins` 里有 `*`
/// 2. `cors_origins` 里精确列了这个 origin
/// 3. 同源：主机与**端口**都一致（Host 头缺端口时按默认 80/443 判）。
///    以前只比主机、忽略端口，"同主机任意端口"全放行——等于任何本地端口上的
///    网页（或被攻破的同域服务）都能带着 Cookie 读管理面。跨端口场景
///    （站点 :443 调控制台 :9100）必须显式写进 `cors_origins`。
fn cors_allowed(list: &[String], origin: &str, req_host: Option<&str>) -> bool {
    if list.iter().any(|v| v.trim() == "*") {
        return true;
    }
    let o = origin.trim().trim_end_matches('/');
    if list.iter().any(|v| v.trim().trim_end_matches('/') == o) {
        return true;
    }
    let (Some((oh, op)), Some((rh, rp))) = (
        origin_host_port(o),
        req_host.and_then(split_authority),
    ) else {
        return false;
    };
    if oh != rh {
        return false;
    }
    match rp {
        Some(p) => p == op,
        None => op == 80 || op == 443,
    }
}

async fn cors_mw(
    State(st): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let cfg = st.snapshot().await;
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let allowed = match (&origin, cfg.admin.cors_origins.as_slice()) {
        (Some(o), list) => cors_allowed(list, o, host.as_deref()),
        (None, _) => false,
    };

    let preflight = req.method() == http::Method::OPTIONS
        && req.headers().contains_key("access-control-request-method");

    if preflight {
        // 预检直接答，不进业务逻辑：它本来就没有 Cookie、也不需要鉴权
        let mut resp = StatusCode::NO_CONTENT.into_response();
        if allowed {
            let o = origin.clone().unwrap_or_default();
            add_cors_headers(resp.headers_mut(), &o);
            resp.headers_mut().insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
            );
            // 回显请求要用的头，省得每加一个自定义头就得改一遍服务端
            if let Some(want) = req
                .headers()
                .get("access-control-request-headers")
                .and_then(|v| v.to_str().ok())
            {
                if let Ok(v) = HeaderValue::from_str(want) {
                    resp.headers_mut()
                        .insert(header::ACCESS_CONTROL_ALLOW_HEADERS, v);
                }
            }
            resp.headers_mut().insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("600"),
            );
        }
        return resp;
    }

    let mut resp = next.run(req).await;
    if allowed {
        if let Some(o) = origin {
            add_cors_headers(resp.headers_mut(), &o);
        }
    }
    resp
}

fn add_cors_headers(h: &mut HeaderMap, origin: &str) {
    if let Ok(v) = HeaderValue::from_str(origin) {
        // 回显具体 Origin 而不是 "*"：带 credentials 的响应不允许 "*"
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
    h.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    // 同一 URL 对不同 Origin 返回不同头，缓存必须按 Origin 分桶
    h.append(header::VARY, HeaderValue::from_static("Origin"));
}

// ---------- 认证 ----------

async fn require_auth(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let cfg = st.snapshot().await;
    if !cfg.admin.enabled {
        return next.run(req).await;
    }
    let token = cookie_value(req.headers(), COOKIE_NAME).unwrap_or_default();
    if st.auth.check(&token) {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "未登录或会话已过期", "code": "unauthorized" })),
        )
            .into_response()
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    let prefix = format!("{name}=");
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix(&prefix) {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// 监听地址是否只绑在回环上。`:8080`（空主机）/ `0.0.0.0:8080` / `[::]:8080`
/// 都算对外暴露；只有 `127.0.0.1` / `[::1]` / `localhost` 算回环。
pub fn listen_is_loopback(listen: &str) -> bool {
    let s = listen.trim();
    // 裸 IPv6（`::1`、`::`、`240b::1`）要先按 IP 解析：直接 rsplit_once(':') 会把
    // `::1` 切成 `::` + `1`，误判成"非回环"，进而把 v6 回环监听也当成对外裸奔。
    let host = if let Some(rest) = s.strip_prefix('[') {
        // [::1]:8080 / [::1]
        rest.split(']').next().unwrap_or("")
    } else if s.parse::<std::net::IpAddr>().is_ok() {
        s
    } else {
        // 127.0.0.1:8080 / localhost:8080 / :8080 / 无端口
        match s.rsplit_once(':') {
            Some((h, _)) => h,
            None => s,
        }
    };
    let host = host.trim();
    if host.is_empty() {
        // ":8080" 等价于 0.0.0.0:8080
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    totp: String,
}

async fn api_me(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Json<Value> {
    let cfg = st.snapshot().await;
    let token = cookie_value(&headers, COOKIE_NAME).unwrap_or_default();
    let authed = if cfg.admin.enabled { st.auth.check(&token) } else { true };
    Json(json!({
        "ok": true,
        "authenticated": authed,
        "admin_enabled": cfg.admin.enabled,
        "totp_enabled": cfg.admin.totp_enabled,
        "username": cfg.admin.username,
        "sessions": st.auth.active_sessions(),
    }))
}

async fn api_login(
    State(st): State<Arc<AppState>>,
    crate::weblite::extract::ConnectInfo(peer): crate::weblite::extract::ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    let cfg = st.snapshot().await;
    if !cfg.admin.enabled {
        return Json(json!({ "ok": true, "note": "admin.enabled = false，未启用认证" })).into_response();
    }
    // 和数据面用同一套 client_ip 规则：trusted_proxies / trust_xff 决定要不要看转发头，
    // 且从 XFF 右往左找第一个非可信地址。以前这里直接取 XFF 最左边（甚至不判断可信），
    // 既会把 CDN 节点 IP 当客户端，也让人能伪造 XFF 绕过登录限速。
    let ip = crate::proxy::client_ip(
        &headers,
        peer.ip(),
        &cfg.server.trusted_proxies,
        cfg.server.trust_xff,
    )
    .to_string();
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // Argon2 是几十到上百毫秒的同步 CPU 计算，直接在 async handler 里跑会把
    // tokio worker 卡住；放到 blocking 线程池，错口令风暴也打不瘫网关。
    let st_login = st.clone();
    let admin_cfg = cfg.admin.clone();
    let l_user = req.username.clone();
    let l_pass = req.password.clone();
    let l_totp = req.totp.clone();
    let l_ip = ip.clone();
    let l_ua = ua.to_string();
    let login_res = match tokio::task::spawn_blocking(move || {
        st_login
            .auth
            .login(&admin_cfg, &l_user, &l_pass, &l_totp, &l_ip, &l_ua)
    })
    .await
    {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "code": "internal", "error": "登录校验内部错误" })),
            )
                .into_response()
        }
    };
    match login_res {
        Ok(token) => {
            let ttl = cfg.admin.session_ttl_secs;
            // Secure 标志：TLS 已启用 → 必加；管理面绑在非回环地址且没开 TLS → 也加
            // （否则会话 cookie 走明文可被嗅探），并打 warn 提示这种组合本身就不该出现。
            // 回环 + 明文是本地调试的常规姿势，这种组合不加 Secure——浏览器不会在
            // http://127.0.0.1 上回传 Secure cookie，硬加会把本机登录直接弄坏。
            // 关键：跟"管理面实际跑的是什么协议"走，别拿监听地址猜。
            // 曾经的做法是"非回环就强加 Secure"，结果明文 http 上浏览器根本不回传
            // 这个 cookie，登录直接死循环。现在 auto 模式会自动签自签证书上 HTTPS，
            // 只有在显式 admin.tls = "off" 且非回环这种"用户坚持裸奔"的情况下才不加。
            let secure = st.admin_https();
            if !secure {
                let admin_public = !listen_is_loopback(&cfg.server.admin_listen);
                if admin_public {
                    tracing::warn!(
                        listen = %cfg.server.admin_listen,
                        "管理面在明文 HTTP 上且绑在非回环地址：会话 cookie 可被嗅探。\
                         设 admin.tls = \"on\"（或 auto）即自动签自签证书上 HTTPS"
                    );
                }
            }
            let cookie = format!(
                "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}{}",
                if secure { "; Secure" } else { "" }
            );
            let mut resp = Json(json!({ "ok": true, "expires_in": ttl })).into_response();
            if let Ok(v) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(header::SET_COOKIE, v);
            }
            resp
        }
        Err(e) => {
            let status = match e {
                crate::auth::AuthError::TooManyAttempts { .. } => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::UNAUTHORIZED,
            };
            (
                status,
                Json(json!({ "ok": false, "code": e.code(), "error": e.message() })),
            )
                .into_response()
        }
    }
}

async fn api_logout(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie_value(&headers, COOKIE_NAME) {
        st.auth.logout(&token);
    }
    let mut resp = Json(json!({ "ok": true })).into_response();
    if let Ok(v) = HeaderValue::from_str(&format!("{COOKIE_NAME}=; Path=/; HttpOnly; Max-Age=0")) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

async fn api_totp_new(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    let secret = crate::auth::random_totp_secret();
    let alg = cfg.admin.totp_algorithm;
    Json(json!({
        "ok": true,
        "secret": secret,
        "algorithm": alg.otpauth_name(),
        "uri": crate::auth::otpauth_uri(&secret, &cfg.admin.username, alg),
    }))
}

#[derive(Deserialize)]
struct TotpCheck {
    secret: String,
    #[serde(default)]
    algorithm: String,
    code: String,
}

/// 保存 2FA 之前先校验一次验证码。
///
/// 为什么必须有这一步：算法是配置项，验证码是 App 算的。两者不一致时配置照样能存进去，
/// 但人再也登不进来——之前就是这样，扫码时 App 只认 SHA1、配置却写着 sha256，
/// 保存成功、登录永远"验证码错误"。这里当场把不一致挡在保存之前。
async fn api_totp_check(
    State(st): State<Arc<AppState>>,
    Json(req): Json<TotpCheck>,
) -> Json<Value> {
    let cfg = st.snapshot().await;
    let alg = match req.algorithm.trim().to_ascii_lowercase().as_str() {
        "sha256" => crate::config::TotpAlgorithm::Sha256,
        "sha512" => crate::config::TotpAlgorithm::Sha512,
        "sha1" | "" => crate::config::TotpAlgorithm::Sha1,
        _ => cfg.admin.totp_algorithm,
    };
    if req.secret.trim().is_empty() {
        return Json(json!({ "ok": false, "error": "先点「生成密钥」拿到 Base32 密钥" }));
    }
    if crate::auth::totp_verify_alg(req.secret.trim(), &req.code, alg) {
        Json(json!({ "ok": true, "algorithm": alg.otpauth_name() }))
    } else {
        Json(json!({
            "ok": false,
            "error": "验证码对不上。确认 App 里的算法与这里一致：Google Authenticator 只支持 SHA1；SHA256/SHA512 需要 1Password / Aegis / FreeOTP 这类支持 algorithm 参数的 App。"
        }))
    }
}

#[derive(Deserialize)]
struct PreviewQuery {
    status: Option<u16>,
    message: Option<String>,
}

/// 错误页预览：直接吐渲染结果，方便在面板里改完立刻看效果，不用去伪造一次 502。
async fn api_error_preview(
    State(st): State<Arc<AppState>>,
    crate::weblite::extract::Query(q): crate::weblite::extract::Query<PreviewQuery>,
) -> Response {
    let cfg = st.snapshot().await;
    let status = StatusCode::from_u16(q.status.unwrap_or(502)).unwrap_or(StatusCode::BAD_GATEWAY);
    let msg = q
        .message
        .unwrap_or_else(|| format!("{}（预览）", crate::errors::reason_phrase(status)));
    let paths = cfg.resolve_paths(&st.config_path);
    let (body, ct) = crate::errors::render(&cfg, &paths, status, &msg);
    let mut resp = crate::weblite::response::text_response(StatusCode::OK, &ct, body.into_bytes());
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Deserialize)]
struct PasswordReq {
    password: String,
}

/// 改口令：明文只在这一次请求里出现，落盘的是 argon2 哈希。
/// 当前可执行文件的 SHA-256，进程内只算一次（17MB 左右，约几十毫秒）。
fn exe_sha256() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .and_then(|p| crate::update::sha256_file(&p))
            .unwrap_or_default()
    })
}

#[derive(Deserialize)]
struct SystemUpdateReq {
    #[serde(default)]
    url: String,
}

/// 在线更新：下载 release zip → 解压校验 → 原子替换当前二进制 → 异步重启实例。
/// 不在 handler 里重启：先把结果回给前端，随后由脱离会话的 `<exe> restart` 助手接管。
async fn api_system_update(
    State(st): State<Arc<AppState>>,
    Json(req): Json<SystemUpdateReq>,
) -> Result<Json<Value>, ApiError> {
    static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let url = req.url.trim().to_string();
    if url.is_empty() {
        return Err(ApiError::bad(anyhow::anyhow!("请填写 release zip 的下载链接")));
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(ApiError::bad(anyhow::anyhow!(
            "只支持 http:// 或 https:// 链接（不接受本地路径）"
        )));
    }
    if url.len() > 2048 {
        return Err(ApiError::bad(anyhow::anyhow!("链接过长（上限 2048 字符）")));
    }
    if BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "已有更新正在进行，请等当前任务结束".into(),
        ));
    }

    let work = async {
        let exe = std::env::current_exe().map_err(|e| anyhow::anyhow!("取不到当前可执行文件路径: {e}"))?;
        let zip = crate::update::temp_zip_path("webui");
        if let Err(e) = crate::update::download_zip(&url, &zip).await {
            let _ = std::fs::remove_file(&zip);
            return Err(e);
        }
        let exe_task = exe.clone();
        let zip_task = zip.clone();
        let out = tokio::task::spawn_blocking(move || -> anyhow::Result<UpdateOutcome> {
            let old_sha = crate::update::sha256_file(&exe_task).unwrap_or_default();
            let staged = crate::update::stage_from_zip(&zip_task, &exe_task)?;
            let new_sha = crate::update::sha256_file(&staged.new_bin).unwrap_or_default();
            let backup = crate::update::swap_binary(&exe_task, &staged.new_bin)?;
            Ok(UpdateOutcome {
                staged,
                backup,
                old_sha,
                new_sha,
                exe: exe_task,
            })
        })
        .await
        .map_err(|e| anyhow::anyhow!("更新任务异常：{e}"))?;
        let _ = std::fs::remove_file(&zip);
        out
    };
    match work.await {
        Ok(o) => {
            let cfg = st.snapshot().await;
            let old_ver = env!("CARGO_PKG_VERSION");
            let short = |h: &str| if h.len() > 12 { format!("{}…", &h[..12]) } else { h.to_string() };
            st.audit.push(
                &cfg.storage,
                crate::storage::AuditEntry {
                    ts_ms: crate::storage::now_ms(),
                    kind: "system.update".into(),
                    detail: format!(
                        "在线更新 v{old_ver} → v{}（{}，{} B，sha256 {} → {}）",
                        o.staged.version,
                        o.staged.zip_entry,
                        o.staged.bytes,
                        short(&o.old_sha),
                        short(&o.new_sha)
                    ),
                    identity: "admin".into(),
                    path: "/api/system/update".into(),
                    rule: "update".into(),
                },
            );
            // 留出时间把响应写回浏览器，再让重启助手接管：
            // systemd 托管走 systemctl restart；否则写停止文件等旧进程退出后拉起新进程。
            let cfg_path = st.config_path.clone();
            let exe = o.exe.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(700)).await;
                if let Err(e) = crate::update::spawn_restart_helper(&exe, &cfg_path) {
                    tracing::error!(error = %e, "更新完成但拉起重启助手失败，请手动重启实例");
                    BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
                }
            });
            Ok(Json(json!({
                "ok": true,
                "from_version": old_ver,
                "to_version": o.staged.version,
                "entry": o.staged.zip_entry,
                "bytes": o.staged.bytes,
                "sha256_old": o.old_sha,
                "sha256_new": o.new_sha,
                "backup": o.backup.display().to_string(),
                "restarting": true,
            })))
        }
        Err(e) => {
            BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
            Err(ApiError::bad(e))
        }
    }
}

struct UpdateOutcome {
    staged: crate::update::Staged,
    backup: std::path::PathBuf,
    old_sha: String,
    new_sha: String,
    exe: std::path::PathBuf,
}

async fn api_set_password(
    State(st): State<Arc<AppState>>,
    Json(req): Json<PasswordReq>,
) -> Result<Json<Value>, ApiError> {
    if req.password.chars().count() < 8 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "口令至少 8 位".into()));
    }
    let hash = crate::auth::hash_password(&req.password)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut cfg = st.snapshot().await;
    cfg.admin.password_hash = hash;
    st.apply(cfg).await.map_err(ApiError::bad)?;
    Ok(Json(json!({ "ok": true, "changed": true })))
}

// ---------- 静态 ----------

async fn index(State(st): State<Arc<AppState>>) -> Response {
    // 档一 / 档三：关掉 WebUI 只关静态页，REST 与 WS 照常。
    // 给一行提示而不是 404——404 会被当成"服务没起"，提示才能说明是主动关的。
    if !st.snapshot().await.delivery.webui {
        return (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            "WebUI 已关闭（delivery.webui = false）。请改用 CLI 或 WebSocket 接入。",
        )
            .into_response();
    }
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            // 不缓存：否则改完 UI 用户还在看旧页面，以为改动没生效
            (header::CACHE_CONTROL, "no-store"),
        ],
        Html(INDEX_HTML),
    )
        .into_response()
}

async fn favicon() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn pwa_manifest() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "application/manifest+json; charset=utf-8"),
            // 清单要跟着二进制走：升级后浏览器才能发现新的图标/名称
            (header::CACHE_CONTROL, "no-cache"),
        ],
        PWA_MANIFEST,
    )
}

async fn pwa_sw() -> Response {
    let mut resp = PWA_SW.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    // SW 脚本本身绝不长缓存，否则新版界面永远等不到更新
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(
        crate::weblite::http::header::HeaderName::from_static("service-worker-allowed"),
        HeaderValue::from_static("/"),
    );
    resp
}

fn png_response(bytes: &'static [u8]) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        bytes,
    )
}

async fn icon_192() -> impl IntoResponse {
    png_response(ICON_192)
}

async fn icon_512() -> impl IntoResponse {
    png_response(ICON_512)
}

async fn icon_maskable_512() -> impl IntoResponse {
    png_response(ICON_MASKABLE_512)
}

async fn apple_touch_icon() -> impl IntoResponse {
    png_response(APPLE_TOUCH_ICON)
}

async fn about_logo() -> impl IntoResponse {
    png_response(ABOUT_LOGO)
}

async fn not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "ok": false, "error": "not found" })),
    )
}

// ---------- 读 ----------

/// 健康检查：如实汇报每个监听器的存活状态。
/// 之前无条件 ok:true，等于把探针养成了摆设——TLS/QUIC 监听挂了照样绿。
/// 这是公开路由（不给探针配凭据），所以只回存活信号，不回版本号/构建信息，
/// 避免把"跑的是哪个版本"白送给扫描器。
async fn api_health(State(st): State<Arc<AppState>>) -> impl crate::weblite::response::IntoResponse {
    let listeners = st.listeners_snapshot();
    let healthy = st.healthy();
    let map: std::collections::BTreeMap<&str, bool> = listeners.into_iter().collect();
    let body = json!({
        "ok": healthy,
        "service": "optical",
        "draining": st.is_draining(),
        "listeners": map,
    });
    let code = if healthy {
        crate::weblite::http::StatusCode::OK
    } else {
        crate::weblite::http::StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(body))
}

async fn api_status(State(st): State<Arc<AppState>>) -> Json<Value> {
    Json(status_payload(&st).await)
}

/// 管理面状态载荷：REST 与 WebSocket 共用，避免两边字段漂移。
async fn status_payload(st: &Arc<AppState>) -> Value {
    let cfg = st.snapshot().await;
    json!({
        "ok": true,
        "name": "optical",
        "version": env!("CARGO_PKG_VERSION"),
        // 当前运行中二进制的 SHA-256（关于菜单展示；懒计算，只在第一次取状态时读一遍 exe）
        "sha256": exe_sha256(),
        "uptime_secs": st.uptime_secs().await,
        "listen": cfg.server.listen,
        "admin_listen": cfg.server.admin_listen,
        "default_upstream": cfg.server.default_upstream,
        "default_upstream_enabled": cfg.server.default_upstream_enabled,
        "request_timeout_ms": cfg.server.request_timeout_ms,
        "log_level": cfg.server.log_level,
        // 只数用户自己写的路由：`[[apps]]` 展开出来的合成路由属于"应用"那一栏，
        // 混进路由计数会让人以为配置文件里凭空多了一条。
        "routes": cfg.routes.iter().filter(|r| !r.synthetic).count(),
        "backends": cfg.backends.len(),
        "backend_groups": cfg.backend_groups.len(),
        "lb": cfg.server.lb,
        "header_rules": cfg.header_rules.len(),
        "ip_filter": {
            "enabled": cfg.ip_filter.enabled,
            "default_action": cfg.ip_filter.default_action,
            // 本地条目 + 远程订阅展开后的规则条数，运维一眼能看出"到底装进去多少"
            "entries": cfg.ip_filter.entries.len(),
            "remote": cfg.ip_filter.remote.len(),
            "remote_rules": st.ip_remote_snapshot().lists.iter().map(|l| l.cidrs.len()).sum::<usize>(),
            "blocks": st.metrics.ip_blocks.load(std::sync::atomic::Ordering::Relaxed),
        },
        "waf": {
            "enabled": cfg.waf.enabled,
            "mode": cfg.waf.mode,
            "score_threshold": cfg.waf.score_threshold,
            "inspect_max_bytes": cfg.server.max_inspect_bytes,
        },
        "tls": {
            "enabled": cfg.tls.enabled,
            "listen": cfg.tls.listen,
            "min_version": cfg.tls.min_version,
        },
        "admin": {
            "enabled": cfg.admin.enabled,
            "username": cfg.admin.username,
            "totp_enabled": cfg.admin.totp_enabled,
            "sessions": st.auth.active_sessions(),
        },
        "cache": { "enabled": cfg.cache.enabled, "ttl_secs": cfg.cache.ttl_secs },
        "backpressure": {
            "enabled": cfg.backpressure.enabled,
            "max_in_flight": cfg.backpressure.max_in_flight,
            "max_in_flight_per_ip": cfg.backpressure.max_in_flight_per_ip,
        },
        "metrics": st.metrics_snapshot(),
        "conns": { "active": st.active_conns(), "ips": st.active_ips() },
        "extensions": cfg.extensions,
        "overrides": st.override_keys().await,
        "config_path": st.config_path.display().to_string(),
        // 实际解析出来的落盘位置：证明"非固化路径"不是嘴上说说
        "paths": {
            "data_dir": st.paths.data_dir.display().to_string(),
            "config_history_dir": st.conf_history.dir().display().to_string(),
            "audit_file": st.paths.audit_file.display().to_string(),
            "tls_dir": st.paths.tls_dir.display().to_string(),
            "error_pages_dir": st.error_pages_dir(&cfg).display().to_string(),
        },
        "error_pages": {
            "enabled": cfg.error_pages.enabled,
            "dir": cfg.error_pages.dir,
            "content_type": cfg.error_pages.content_type,
            "inline": cfg.error_pages.bodies.len(),
        },
        "sys": st.sys_snapshot(),
        "sample_interval_ms": cfg.metrics.sample_interval_ms,
        "history_points": cfg.metrics.history_points,
        "stored_bucket_ms": st.history_meta().0,
        "ws_clients": st.metrics.ws_clients.load(std::sync::atomic::Ordering::Relaxed),
        "config_rev": st.config_rev(),
        "listen_v6": cfg.server.listen_v6,
        "admin_listen_v6": cfg.server.admin_listen_v6,
        "tls_listen_v6": cfg.tls.listen_v6,
    })
}

/// WebSocket 实时通道：每秒推一份与 REST 同构的快照，前端不用再轮询。
/// 鉴权由 require_auth 中间件在升级前完成（Cookie 无效直接 401，不会进入升级）。
async fn api_ws(
    ws: WebSocketUpgrade,
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let cfg = st.snapshot().await;
    // 档一：WS 也关。直接拒绝升级，别让客户端以为连上了一个永远不会推数据的洞。
    if !cfg.delivery.websocket {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "WebSocket 推送已关闭（delivery.websocket = false）",
        )
            .into_response();
    }
    // CSWSH：WebSocket 握手不受同源策略保护，必须自己校验 Origin。
    // 浏览器跨站页面发起的握手会带 Origin；不在允许列表里就拒绝升级。
    // 没有 Origin 的（curl/CLI 等非浏览器客户端）仍要过 Cookie 鉴权，不受这条限制。
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
        if !cors_allowed(&cfg.admin.cors_origins, origin, host) {
            return (StatusCode::FORBIDDEN, "WebSocket Origin 不被允许").into_response();
        }
    }
    // 令牌在升级请求的 Cookie 里，握完手就拿不到了，先留住。
    // 会话列表要用它标出"当前这条"，否则每条都得靠猜。
    let token = cookie_value(&headers, COOKIE_NAME).unwrap_or_default();
    ws.on_upgrade(move |socket| ws_loop(socket, st, token))
}

#[derive(Deserialize)]
struct WsFilter {
    field: String,
    op: String,
    value: String,
}

/// 客户端在 WS 上告诉服务端"我现在在看什么"。
/// 有了它，历史曲线和排行榜就不用再开一条 HTTP 轮询——WS 本来就通着。
#[derive(Deserialize)]
struct WsView {
    #[serde(default)]
    gran: u64,
    #[serde(default)]
    range: u64,
    #[serde(default)]
    by: String,
    #[serde(default)]
    limit: usize,
    #[serde(default)]
    filters: Vec<WsFilter>,
    /// 底部三张小排行卡要看的维度（最多 3 个）
    #[serde(default)]
    cards: Vec<String>,
}

impl WsView {
    fn stats_query(&self) -> StatsQuery {
        StatsQuery {
            by: crate::stats::Dim::parse(&self.by).unwrap_or(crate::stats::Dim::Route),
            // 和 history_json 用同一个上限：前端能选 30 天，后端就不能只给 7 天
            range_secs: self.range.clamp(60, crate::admin::MAX_RANGE_SECS),
            // 0 = 全部（和不截断语义一致）：这里绝不能 clamp 到 ≥1
            limit: self.limit.min(crate::stats::MAX_RANK_ROWS),
            filters: self
                .filters
                .iter()
                .filter_map(|f| {
                    Some(crate::stats::Filter {
                        field: crate::stats::Dim::parse(&f.field)?,
                        op: crate::stats::Op::parse(&f.op)?,
                        value: f.value.clone(),
                    })
                })
                .collect(),
        }
    }
}

/// WebSocket 上的写操作。
///
/// 为什么要有这条通道：浏览器到网关只维持一条长连接就够，
/// 不用为"点一下保存"再开一轮 TCP+TLS；也让"操作中"和"推送"共享同一份顺序——
/// 写完成的那一刻，下一帧推送里就是新状态，不会出现"界面说存好了、数据还是旧的"。
///
/// 但它**不是**第二套实现：每个动作都调用与 HTTP 处理函数相同的内部函数。
/// WS 查询通道：把只读接口也搬到长连接上。
///
/// 之前只有历史/统计/应用状态走推送，防火墙、证书、快照、审计仍然是每次翻页
/// 发一轮 HTTP —— 同一条连接明明已经在，还要为读一次数据再握手，纯属多余。
/// 这里直接复用各自的处理器，保证 WS 和 HTTP 拿到的是**同一份**结构。
async fn run_ws_query(st: &Arc<AppState>, action: &str, token: &str) -> (bool, Value, String) {
    let v = match action {
        "status" => api_status(State(st.clone())).await.0,
        "metrics" => api_metrics(State(st.clone())).await.0,
        "config" => api_get_config(State(st.clone())).await.0,
        "backends" => api_backends(State(st.clone())).await.0,
        "apps" => api_apps(State(st.clone())).await.0,
        "daemons" => api_daemons(State(st.clone())).await.0,
        "forwards" => api_forwards(State(st.clone())).await.0,
        "firewall" => api_firewall(State(st.clone())).await.0,
        "tls" => api_tls_info(State(st.clone())).await.0,
        "ipfilter" => api_ipfilter(State(st.clone())).await.0,
        "sessions" => {
            let cfg = st.snapshot().await;
            json!({
                "ok": true,
                "single_session": cfg.admin.single_session,
                "ttl_secs": cfg.admin.session_ttl_secs,
                "sessions": st.auth.list(&token),
            })
        }
        "snapshots" => api_snapshots(State(st.clone())).await.0,
        "audit" => api_audit(State(st.clone()), HeaderMap::new()).await.0,
        other => return (false, Value::Null, format!("未知查询: {other}")),
    };
    (true, v, String::new())
}

async fn run_ws_command(st: &Arc<AppState>, action: &str, payload: &Value) -> (bool, Value, String) {
    let out: Result<Value, ApiError> = match action {
        "config.save" => {
            let cfg = payload.get("config").cloned().unwrap_or(Value::Null);
            if cfg.is_null() {
                Err(ApiError::bad(anyhow::anyhow!("config.save 缺少 config")))
            } else {
                let rev = payload.get("rev").and_then(|v| v.as_u64());
                match serde_json::to_string(&cfg) {
                    Ok(text) => apply_config_text(st, rev, "application/json", text).await,
                    Err(e) => Err(ApiError::bad(anyhow::anyhow!("配置序列化失败: {e}"))),
                }
            }
        }
        "config.reload" => st
            .reload_from_disk()
            .await
            .map(|_| json!({ "ok": true, "reloaded": true, "rev": st.config_rev() }))
            .map_err(ApiError::bad),
        "cache.purge" => {
            st.cache.purge();
            Ok(json!({ "ok": true, "purged": true }))
        }
        "firewall.apply" => {
            let cfg = st.snapshot().await;
            match tokio::task::spawn_blocking(move || crate::firewall::apply(&cfg)).await {
                Ok(r) => Ok(json!({
                    "ok": r.ok, "backend": r.backend, "ports": r.ports,
                    "udp_ports": r.udp_ports,
                    "steps": r.steps, "error": r.error,
                })),
                Err(e) => Err(ApiError::bad(anyhow::anyhow!("执行失败: {e}"))),
            }
        }
        "app.start" | "app.stop" | "app.restart" => {
            let name = payload.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let cfg = st.snapshot().await;
            match cfg.apps.iter().find(|a| a.name == name).cloned() {
                None => Err(ApiError::not_found(format!("没有这个应用: {name}"))),
                Some(app) => {
                    let base = st.base_dir().to_path_buf();
                    match action {
                        "app.stop" => match st.apps.stop(&app.name).await {
                            Ok(v) => Ok(json!({ "ok": true, "stopped": v })),
                            Err(e) => Err(ApiError::bad(e)),
                        },
                        "app.restart" => {
                            let _ = st.apps.stop(&app.name).await;
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                            st.apps
                                .start(&app, &base)
                                .await
                                .map(|pid| json!({ "ok": true, "pid": pid }))
                                .map_err(ApiError::bad)
                        }
                        _ => st
                            .apps
                            .start(&app, &base)
                            .await
                            .map(|pid| json!({ "ok": true, "pid": pid }))
                            .map_err(ApiError::bad),
                    }
                }
            }
        }
        "daemon.start" | "daemon.stop" | "daemon.restart" => {
            let name = payload.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let cfg = st.snapshot().await;
            match cfg.daemons.iter().find(|d| d.name == name).cloned() {
                None => Err(ApiError::not_found(format!("没有这个守护进程: {name}"))),
                Some(d) => {
                    let base = st.base_dir().to_path_buf();
                    match action {
                        "daemon.stop" => match st.daemons.stop(&d.name).await {
                            Ok(v) => Ok(json!({ "ok": true, "stopped": v })),
                            Err(e) => Err(ApiError::bad(e)),
                        },
                        "daemon.restart" => st
                            .daemons
                            .restart(&d, &base)
                            .await
                            .map(|pid| json!({ "ok": true, "pid": pid }))
                            .map_err(ApiError::bad),
                        _ => st
                            .daemons
                            .start(&d, &base)
                            .await
                            .map(|pid| json!({ "ok": true, "pid": pid }))
                            .map_err(ApiError::bad),
                    }
                }
            }
        }
        other => Err(ApiError::bad(anyhow::anyhow!("不认识的命令: {other}"))),
    };

    match out {
        Ok(v) => (true, v, String::new()),
        Err(e) => (false, Value::Null, e.1),
    }
}

async fn ws_loop(mut socket: WebSocket, st: Arc<AppState>, token: String) {
    st.metrics
        .ws_clients
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    struct Guard(Arc<AppState>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0
                .metrics
                .ws_clients
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let _guard = Guard(st.clone());

    // 客户端声明的视角。None = 还没发过，只推 KPI 那部分，不猜它想看什么。
    let mut view: Option<WsView> = None;
    // 上次推送时的数据版本号：没变就不重算、不重发
    let mut sent_sample_rev = u64::MAX;
    let mut sent_stats_rev = u64::MAX;
    // 卡片（3 个维度的 stats_query）单独限频：初始设为很久以前，首帧立即算一次
    let mut sent_cards_sig = String::new();
    let mut last_cards_at =
        std::time::Instant::now() - std::time::Duration::from_secs(60);
    // 配置也走这条通道：别的会话改了规则/路由，这边不用刷新页面就能看到
    let mut sent_config_rev = u64::MAX;
    // 应用状态也走这条通道：之前前端每 4 秒单独 GET /api/apps，
    // 数据面明明已经有一条常连接，却还要多开一轮 TCP —— 没有任何理由。
    // 每秒读一次是为了及时发现进程退出；内容没变就不附到包里，免得日志没动静也重发。
    let mut sent_apps_fp = u64::MAX;
    let mut sent_daemons_fp = u64::MAX;
    let mut sent_forwards_fp = u64::MAX;

    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    Some(Ok(Message::Text(txt))) => {
                        // 入站有两类：`cmd`（写操作，要回执）和 `view`（换视角，只改推送内容）。
                        // 先试 cmd：它有 id，解析失败绝不能影响视角通道。
                        #[derive(Deserialize)]
                        struct CmdEnvelope {
                            #[serde(rename = "type")]
                            kind: String,
                            #[serde(default)]
                            id: String,
                            #[serde(default)]
                            action: String,
                            #[serde(default)]
                            payload: Value,
                        }
                        if let Ok(cmd) = serde_json::from_str::<CmdEnvelope>(&txt) {
                            // 只读查询：和命令共用信封与回执格式，前端一个封装就够
                            if cmd.kind == "query" {
                                let (ok, data, error) = run_ws_query(&st, &cmd.action, &token).await;
                                let reply = json!({
                                    "type": "reply",
                                    "id": cmd.id,
                                    "ok": ok,
                                    "data": data,
                                    "error": error,
                                });
                                if socket
                                    .send(Message::Text(reply.to_string().into()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                continue;
                            }
                            if cmd.kind == "cmd" {
                                let (ok, data, error) =
                                    run_ws_command(&st, &cmd.action, &cmd.payload).await;
                                let reply = json!({
                                    "type": "reply",
                                    "id": cmd.id,
                                    "ok": ok,
                                    "data": data,
                                    "error": error,
                                });
                                if socket
                                    .send(Message::Text(reply.to_string().into()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                continue;
                            }
                        }

                        // 另一种入站消息：改视角。解析失败就当没收到，绝不因此断开连接。
                        #[derive(Deserialize)]
                        struct Envelope {
                            #[serde(rename = "type")]
                            kind: String,
                            #[serde(flatten)]
                            rest: WsView,
                        }
                        if let Ok(env) = serde_json::from_str::<Envelope>(&txt) {
                            if env.kind == "view" {
                                view = Some(env.rest);
                                // 换视角立刻回一帧，别让人等下一个 tick
                                sent_sample_rev = u64::MAX;
                                sent_stats_rev = u64::MAX;
                                continue;
                            }
                        }
                        continue;
                    }
                    _ => continue,
                }
            }
        }
        let cfg = st.snapshot().await;
        let mut payload = status_payload(&st).await;
        payload["type"] = json!("snapshot");
        payload["top"] = json!({
            "ua": st.top_ua(cfg.metrics.top_n.max(1)),
            "ip": st.top_ip(cfg.metrics.top_n.max(1)),
            "rules": st.top_rules(cfg.metrics.top_n.max(1)),
        });
        payload["backend_list"] = json!(st.backends.snapshot(&cfg));

        {
            use std::hash::{Hash, Hasher};
            let apps = st.apps.status(&cfg.apps).await;
            let mut h = std::collections::hash_map::DefaultHasher::new();
            for a in &apps {
                a.name.hash(&mut h);
                a.running.hash(&mut h);
                a.pid.hash(&mut h);
                // 日志长度 + 最新一行就够判断"有没有新输出"：
                // 逐行比较全文没必要，长度不变时内容也只会被 trim 覆盖，那不叫新消息。
                a.logs.len().hash(&mut h);
                a.logs.last().hash(&mut h);
                a.last_exit.hash(&mut h);
            }
            let fp = h.finish();
            if fp != sent_apps_fp {
                payload["apps"] = json!(apps);
                sent_apps_fp = fp;
            }
        }
        {
            // 守护进程状态同理：每秒读一次，内容没变就不塞进推送包
            use std::hash::{Hash, Hasher};
            let daemons = st.daemons.status(&cfg.daemons).await;
            let mut h = std::collections::hash_map::DefaultHasher::new();
            for d in &daemons {
                d.name.hash(&mut h);
                d.running.hash(&mut h);
                d.pids.hash(&mut h);
                d.logs.len().hash(&mut h);
                d.logs.last().hash(&mut h);
                d.last_exit.hash(&mut h);
                d.restarts.hash(&mut h);
            }
            let fp = h.finish();
            if fp != sent_daemons_fp {
                payload["daemons"] = json!(daemons);
                sent_daemons_fp = fp;
            }
        }
        {
            // L4 端口转发状态：运行态/错误/流量计数变了才推
            use std::hash::{Hash, Hasher};
            let forwards = st.forwards.status(&cfg.forwards).await;
            let mut h = std::collections::hash_map::DefaultHasher::new();
            for f in &forwards {
                f.name.hash(&mut h);
                f.running.hash(&mut h);
                f.error.hash(&mut h);
                f.tcp_active.hash(&mut h);
                f.tcp_conns.hash(&mut h);
                f.udp_sessions.hash(&mut h);
                f.udp_packets.hash(&mut h);
                f.bytes_up.hash(&mut h);
                f.bytes_down.hash(&mut h);
            }
            let fp = h.finish();
            if fp != sent_forwards_fp {
                payload["forwards"] = json!(forwards);
                sent_forwards_fp = fp;
            }
        }
        payload["backend_groups"] = json!(st.backends.groups(&cfg));

        let cfg_rev = st.config_rev();
        if cfg_rev != sent_config_rev {
            payload["rev"] = json!(cfg_rev);
            payload["config"] = json!(cfg);
            sent_config_rev = cfg_rev;
        }

        // 历史/排行榜按客户端视角算，并且只在数据真的变了才带上
        if let Some(v) = &view {
            let sr = st.sample_rev.load(std::sync::atomic::Ordering::Relaxed);
            if sr != sent_sample_rev {
                payload["history"] = history_json(&st, v.gran, v.range);
                sent_sample_rev = sr;
            }
            let tr = st.stats_rev.load(std::sync::atomic::Ordering::Relaxed);
            if tr != sent_stats_rev {
                payload["stats"] = stats_json(&st, &v.stats_query());
                sent_stats_rev = tr;
            }
            // 卡片（最多 3 个维度）不再跟着每个请求的 stats_rev 走——那等于每秒做 3 次
            // 全表遍历，是实打实的性能杀手。改成：视角变化立即算，否则最多 5 秒一次。
            if !v.cards.is_empty() {
                let sig = v.cards.join(",");
                let now = std::time::Instant::now();
                let due =
                    now.duration_since(last_cards_at) >= std::time::Duration::from_secs(5);
                if sig != sent_cards_sig || due {
                    let base = v.stats_query();
                    // 卡片用**同一套**范围与筛选：否则表格筛了 2xx、卡片还是全量，
                    // 一眼看上去就是两套数（之前正是这样）。
                    let mut cards = Vec::new();
                    for name in v.cards.iter().take(3) {
                        let dim = crate::stats::Dim::parse(name).unwrap_or(crate::stats::Dim::Ip);
                        let q = StatsQuery {
                            by: dim,
                            range_secs: base.range_secs,
                            limit: 5,
                            filters: base.filters.clone(),
                        };
                        cards.push(stats_json(&st, &q));
                    }
                    payload["cards"] = json!(cards);
                    sent_cards_sig = sig;
                    last_cards_at = now;
                }
            }
        }
        if socket
            .send(Message::Text(payload.to_string().into()))
            .await
            .is_err()
        {
            break;
        }
    }
}

#[derive(Deserialize)]
struct QrQuery {
    secret: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    alg: String,
}

/// TOTP 二维码：服务端直接渲染 SVG，避免引入前端 QR 库或 CDN。
async fn api_totp_qr(
    State(st): State<Arc<AppState>>,
    Query(q): Query<QrQuery>,
) -> Response {
    if q.secret.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "missing secret").into_response();
    }
    let cfg = st.snapshot().await;
    let alg = match q.alg.trim().to_ascii_lowercase().as_str() {
        "sha256" => crate::config::TotpAlgorithm::Sha256,
        "sha512" => crate::config::TotpAlgorithm::Sha512,
        "sha1" => crate::config::TotpAlgorithm::Sha1,
        _ => cfg.admin.totp_algorithm,
    };
    let user = if q.user.trim().is_empty() {
        cfg.admin.username.as_str()
    } else {
        q.user.trim()
    };
    let uri = crate::auth::otpauth_uri(q.secret.trim(), user, alg);
    match qrcode::QrCode::new(uri.as_bytes()) {
        Ok(code) => {
            let svg = code
                .render::<qrcode::render::svg::Color>()
                .min_dimensions(200, 200)
                .dark_color(qrcode::render::svg::Color("#1b222e"))
                .light_color(qrcode::render::svg::Color("#ffffff"))
                .build();
            let mut resp = crate::weblite::response::text_response(
                StatusCode::OK,
                "image/svg+xml",
                svg.into_bytes(),
            );
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("生成二维码失败: {e}"),
        )
            .into_response(),
    }
}

async fn api_metrics(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    let n = cfg.metrics.top_n.max(1);
    Json(json!({
        "ok": true,
        "metrics": st.metrics_snapshot(),
        "top": {
            "ua": st.top_ua(n),
            "ip": st.top_ip(n),
            "rules": st.top_rules(n),
        },
        "backends": st.backends.snapshot(&cfg),
        "backend_groups": st.backends.groups(&cfg),
        "uptime_secs": st.uptime_secs().await,
    }))
}

/// 排行榜查询参数：`?by=route&range=3600&limit=10&f=status:2xx&f=backend:eq:b1`
///
/// `f` 可以重复出现，格式 `字段:运算:值`（运算可省，默认 eq）。
/// 范围和图表共享同一个 `range`，所以切时间范围时排行榜跟着变——
/// 但粒度（gran）只影响图表分桶，不影响这里。
async fn api_stats(
    State(st): State<Arc<AppState>>,
    Query(q): Query<Vec<(String, String)>>,
) -> Json<Value> {
    let mut by = crate::stats::Dim::Route;
    let mut range_secs: u64 = 3_600;
    let mut limit: usize = 10;
    let mut filters: Vec<crate::stats::Filter> = Vec::new();

    for (k, v) in q.iter() {
        match k.as_str() {
            "by" => {
                if let Some(d) = crate::stats::Dim::parse(v) {
                    by = d;
                }
            }
            "range" => range_secs = v.parse().unwrap_or(3_600).clamp(60, 7 * 86_400),
            // 0 = 全部；其余按行数，给个防呆上限
            "limit" => limit = v.parse::<usize>().unwrap_or(10).min(crate::stats::MAX_RANK_ROWS),
            "f" => {
                // 值里可能自带冒号（UA 全文），所以只切前两段
                let mut parts = v.splitn(3, ':');
                let field = parts.next().unwrap_or("");
                let second = parts.next().unwrap_or("");
                let third = parts.next();
                let (op, val) = match third {
                    Some(val) => (second, val),
                    None => ("eq", second),
                };
                if let (Some(field), Some(op)) =
                    (crate::stats::Dim::parse(field), crate::stats::Op::parse(op))
                {
                    if !val.is_empty() {
                        filters.push(crate::stats::Filter {
                            field,
                            op,
                            value: val.to_string(),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    Json(stats_json(
        &st,
        &StatsQuery {
            by,
            range_secs,
            limit,
            filters,
        },
    ))
}

#[derive(Deserialize)]
struct HistoryQuery {
    /// 桶宽度（秒），默认 60
    gran: Option<u64>,
    /// 回看范围（秒），默认 3600
    range: Option<u64>,
}

/// 历史曲线的 JSON 形状：HTTP `/api/history` 与 WS 推送共用一份，
/// 免得两条路径慢慢长歪（前端也只写一份解析）。
/// 查询范围上限：90 天。超过这个就没数据了，夹住比返回一段空曲线诚实。
pub const MAX_RANGE_SECS: u64 = 90 * 86_400;

fn history_json(st: &AppState, gran_secs: u64, range_secs: u64) -> Value {
    if !st.stats_enabled() {
        return json!({ "ok": true, "disabled": true, "points": [] });
    }
    let (sample_ms, points_cap) = st.sampling();
    let gran = gran_secs.clamp((sample_ms / 1000).max(1), 86_400);
    let range = range_secs.clamp(60, MAX_RANGE_SECS);
    let b = st.history_query(gran * 1000, range);
    let (stored_bucket_ms, stored_points) = st.history_meta();
    json!({
        "gran_secs": gran,
        "range_secs": range,
        "bucket_ms": b.bucket_ms,
        "exact": b.exact,
        "sample_interval_ms": sample_ms,
        "history_points": points_cap,
        // 服务端真实存着的分辨率：前端据此说明"更早的数据已经降采样"
        "stored_bucket_ms": stored_bucket_ms,
        "stored_points": stored_points,
        // 长期环：只有请求的桶 ≥ 1 小时才会用到，前端据此说明"更早已按小时聚合"
        "coarse_bucket_ms": crate::history::COARSE_BUCKET_MS,
        "coarse_points": st.history_coarse_len(),
        "history_days": st.history_days(),
        "points": b.points,
    })
}

/// 一次排行榜查询的全部输入
#[derive(Clone)]
struct StatsQuery {
    by: crate::stats::Dim,
    range_secs: u64,
    limit: usize,
    filters: Vec<crate::stats::Filter>,
}

impl Default for StatsQuery {
    fn default() -> Self {
        Self {
            by: crate::stats::Dim::Route,
            range_secs: 3_600,
            limit: 10,
            filters: Vec::new(),
        }
    }
}

/// 排行榜的 JSON 形状，同上。
fn stats_json(st: &AppState, q: &StatsQuery) -> Value {
    if !st.stats_enabled() {
        return json!({
            "ok": true, "disabled": true,
            "by": q.by.as_str(), "range_secs": q.range_secs,
            "rows": [], "total": 0, "returned": 0, "trimmed": false,
            "latency": { "p50_ms": 0.0, "p90_ms": 0.0, "p99_ms": 0.0, "p999_ms": 0.0 },
            "filter_fields": q.by.filter_fields(), "dropped_filters": [],
        });
    }
    let r = st.stats_query(q.range_secs, q.by, &q.filters, q.limit);
    // total 是整窗真实请求数，不是「返回行之和」：截断后按前者算占比才对得上。
    let total = r.total;
    let items: Vec<Value> = r
        .rows
        .iter()
        .map(|(k, c)| {
            json!({
                "key": k,
                "requests": c.requests,
                "errors": c.errors,
                // 微秒 → 毫秒，保留 1 位小数：echo 上游 0.3ms 也能看出来
                "avg_ms": (c.avg_us() as f64 / 100.0).round() / 10.0,
                // 分位只统计真正回源的请求（缓存命中/本地拒绝的 0 不计入），
                // 0 表示这组还没有可计算的分位（如纯缓存流量）
                "p50_ms": pct_ms(c.percentile_us(0.5)),
                "p99_ms": pct_ms(c.percentile_us(0.99)),
                "p999_ms": pct_ms(c.percentile_us(0.999)),
                "pct": if total == 0 { 0.0 } else {
                    (c.requests as f64 * 1000.0 / total as f64).round() / 10.0
                },
            })
        })
        .collect();
    json!({
        "ok": true,
        "by": q.by.as_str(),
        "range_secs": q.range_secs,
        // 0 表示不截断（查看全部）
        "limit": q.limit,
        "returned": items.len(),
        "total": total,
        // 采集时桶容量到顶、有长尾键被挤掉：说明「全部」也只是全部**留存**的值
        "trimmed": r.trimmed,
        // 整窗所有请求的延迟分位（ms），前端"延迟分析"块直接读这里
        "latency": {
            "p50_ms": pct_ms(r.latency_p50_us),
            "p90_ms": pct_ms(r.latency_p90_us),
            "p99_ms": pct_ms(r.latency_p99_us),
            "p999_ms": pct_ms(r.latency_p999_us),
        },
        "rows": items,
        "filter_fields": q.by.filter_fields(),
        // 当前维度用不上的筛选条件（比如 IP 表按路由筛），前端要如实提示而不是装作生效
        "dropped_filters": r.dropped,
    })
}

fn pct_ms(us: u64) -> f64 {
    (us as f64 / 100.0).round() / 10.0
}

/// 历史曲线：`?gran=60&range=3600` 是查询参数，不落到配置里。
/// 换粒度/范围只是换个视角看同一份数据，谁也不覆盖谁，自然不会有会话冲突。
async fn api_history(
    State(st): State<Arc<AppState>>,
    Query(q): Query<HistoryQuery>,
) -> Json<Value> {
    let h = history_json(&st, q.gran.unwrap_or(60), q.range.unwrap_or(3_600));
    let mut out = h;
    if let Some(o) = out.as_object_mut() {
        o.insert("ok".into(), json!(true));
    }
    Json(out)
}

/// 动态项目列表：配置 + 运行状态（pid / 退出码 / 最近日志）
async fn api_apps(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    let list = st.apps.status(&cfg.apps).await;
    Json(json!({ "ok": true, "apps": list }))
}

/// 启停：`/api/apps/{name}/start|stop|restart`。
/// 名字来自路径，必须和配置里的名字完全一致，不做模糊匹配。
async fn api_app_action(
    State(st): State<Arc<AppState>>,
    AxumPath((name, action)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let cfg = st.snapshot().await;
    let app = cfg
        .apps
        .iter()
        .find(|a| a.name == name)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("没有这个应用: {name}")))?;
    let base = st.base_dir().to_path_buf();

    let result: anyhow::Result<u32> = match action.as_str() {
        "start" => st.apps.start(&app, &base).await,
        "stop" => {
            let stopped = st.apps.stop(&app.name).await.map_err(ApiError::bad)?;
            return Ok(Json(json!({ "ok": true, "stopped": stopped })));
        }
        // 停→等→起 只有一份实现（AppManager::restart）：这里再写一遍，
        // 将来改了等待时长或优雅停止的语义，两条路就会各走各的。
        "restart" => st.apps.restart(&app, &base).await,
        other => return Err(ApiError::bad(anyhow::anyhow!("不认识的动作: {other}"))),
    };

    match result {
        Ok(pid) => Ok(Json(json!({ "ok": true, "pid": pid }))),
        Err(e) => Err(ApiError::bad(e)),
    }
}

/// 进程守护列表：配置 + 运行状态（存活份数 / pid 列表 / 退出码 / 最近日志）
async fn api_daemons(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    let list = st.daemons.status(&cfg.daemons).await;
    Json(json!({ "ok": true, "daemons": list }))
}

/// 启停：`/api/daemons/{name}/start|stop|restart`（与 api_app_action 同构）
async fn api_daemon_action(
    State(st): State<Arc<AppState>>,
    AxumPath((name, action)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let cfg = st.snapshot().await;
    let d = cfg
        .daemons
        .iter()
        .find(|d| d.name == name)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("没有这个守护进程: {name}")))?;
    let base = st.base_dir().to_path_buf();

    let result: anyhow::Result<u32> = match action.as_str() {
        "start" => st.daemons.start(&d, &base).await,
        "stop" => {
            let stopped = st.daemons.stop(&d.name).await.map_err(ApiError::bad)?;
            return Ok(Json(json!({ "ok": true, "stopped": stopped })));
        }
        "restart" => st.daemons.restart(&d, &base).await,
        other => return Err(ApiError::bad(anyhow::anyhow!("不认识的动作: {other}"))),
    };

    match result {
        Ok(pid) => Ok(Json(json!({ "ok": true, "pid": pid }))),
        Err(e) => Err(ApiError::bad(e)),
    }
}

/// L4 端口转发列表：配置 + 运行状态（监听是否成功 / 连接数 / 上下行字节 / 错误）
async fn api_forwards(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    let list = st.forwards.status(&cfg.forwards).await;
    Json(json!({ "ok": true, "forwards": list }))
}

/// 防火墙视图：期望端口 + 实际状态 + 当前配置。
/// 端口放行刻意和 rules 分开：那套是"请求进来之后怎么处理"，
/// 这套是"包能不能进内核栈"，混一起改错一条就能把自己关在门外。
async fn api_firewall(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    let report = tokio::task::spawn_blocking(move || crate::firewall::status(&cfg))
        .await
        .unwrap_or_else(|e| crate::firewall::Report {
            ok: false,
            backend: "none".into(),
            ports: Vec::new(),
            udp_ports: Vec::new(),
            steps: Vec::new(),
            error: format!("状态查询失败: {e}"),
        });
    let cfg = st.snapshot().await;
    Json(json!({
        "ok": true,
        "enabled": cfg.firewall.enabled,
        "backend": report.backend,
        "configured_backend": cfg.firewall.backend,
        "auto_sync": cfg.firewall.auto_sync,
        "extra_ports": cfg.firewall.extra_ports,
        "ports": report.ports,
        "udp_ports": report.udp_ports,
        "detail": report.steps,
        "error": report.error,
    }))
}

/// 手动应用一次端口放行。命令是阻塞的，丢进 blocking 线程池，别堵住事件循环。
async fn api_firewall_apply(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    let report = tokio::task::spawn_blocking(move || crate::firewall::apply(&cfg))
        .await
        .unwrap_or_else(|e| crate::firewall::Report {
            ok: false,
            backend: "none".into(),
            ports: Vec::new(),
            udp_ports: Vec::new(),
            steps: Vec::new(),
            error: format!("执行失败: {e}"),
        });
    Json(json!({
        "ok": report.ok,
        "backend": report.backend,
        "ports": report.ports,
        "udp_ports": report.udp_ports,
        "steps": report.steps,
        "error": report.error,
    }))
}

/// TLS 现状：证书来源、协议版本、SAN、到期时间。
/// 自签证书会顺手写一份 sidecar JSON（`.cert-meta.json`），这里读它；
/// 外部托管的证书不去猜元数据，只报文件路径与修改时间。
async fn api_tls_info(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    let base = st.base_dir().to_path_buf();
    let mut v = crate::tls::describe(&cfg.tls, &st.paths.tls_dir, &base);
    // 降级原因单独挂上去：证书卡片要能直接说"配置的那张废了，现在用的是兜底自签"，
    // 否则用户只会在浏览器里看到一个证书警告，或者更糟——只看到 502。
    if let Some(o) = v.as_object_mut() {
        o.insert("degraded".into(), json!(st.tls_degraded()));
        o.insert("degrade_mode".into(), json!(cfg.tls.degrade));
        // 实际生效的密钥交换组（按优先级）。放这里是因为"我开了后量子吗"
        // 光看配置文件不算数——配置写错一个字母会被校验拦住，但顺序对不对、
        // 有没有经典组兜底，只有列出来才看得见。
        let groups: Vec<String> = crate::tls::kx_groups(&cfg.tls)
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect();
        o.insert("key_exchange".into(), json!(groups));
        o.insert("quic".into(), json!(cfg.tls.quic));
    }
    Json(v)
}

// ---------------- 证书签发 / 续期（省掉一个运维面板） ----------------

#[derive(Deserialize)]
struct CertIssueReq {
    /// self-signed | acme | path | url
    mode: String,
    /// 域名或 IP；acme 必须是域名
    #[serde(default)]
    domain: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    cert_url: String,
    #[serde(default)]
    key_url: String,
    #[serde(default)]
    cert: String,
    #[serde(default)]
    key: String,
}

/// 用 certbot 的 webroot 模式申请：网关自己就能应答 /.well-known/acme-challenge，
/// 不需要停服务、不需要额外开 80 端口的临时进程。
async fn issue_acme(st: &Arc<AppState>, domain: &str, email: &str) -> anyhow::Result<(String, String)> {
    if domain.parse::<std::net::IpAddr>().is_ok() {
        anyhow::bail!("ACME 不支持纯 IP，请改用自签或上传证书");
    }
    let webroot = st.paths.data_dir.join("acme-webroot");
    std::fs::create_dir_all(webroot.join(".well-known/acme-challenge"))?;

    let mail = if email.trim().is_empty() { "admin@example.com" } else { email.trim() };
    let out = tokio::process::Command::new("certbot")
        .args([
            "certonly",
            "--webroot",
            "-w",
            &webroot.display().to_string(),
            "--non-interactive",
            "--agree-tos",
            "--no-eff-email",
            "-m",
            mail,
            "-d",
            domain,
        ])
        .output()
        .await
        .map_err(|e| anyhow::anyhow!("执行 certbot 失败（是否已安装？）: {e}"))?;
    if !out.status.success() {
        let tail: String = String::from_utf8_lossy(&out.stderr)
            .lines()
            .rev()
            .take(8)
            .collect::<Vec<_>>()
            .join("\n");
        anyhow::bail!("certbot 申请失败：\n{tail}");
    }
    let live = format!("/etc/letsencrypt/live/{domain}");
    Ok((format!("{live}/fullchain.pem"), format!("{live}/privkey.pem")))
}

async fn api_cert_issue(
    State(st): State<Arc<AppState>>,
    Json(req): Json<CertIssueReq>,
) -> Result<Json<Value>, ApiError> {
    let mut cfg = st.snapshot().await;
    let base = st.base_dir().to_path_buf();
    let tls_dir = st.paths.tls_dir.clone();
    let domain = req.domain.trim().to_string();

    match req.mode.as_str() {
        "acme" => {
            if domain.is_empty() {
                return Err(ApiError::bad(anyhow::anyhow!("acme 模式必须填域名")));
            }
            let (cert, key) = issue_acme(&st, &domain, &req.email).await.map_err(ApiError::bad)?;
            cfg.tls.cert = cert.clone();
            cfg.tls.key = key.clone();
            if !cfg.tls.san.iter().any(|s| s == &domain) {
                cfg.tls.san.push(domain.clone());
            }
        }
        "self-signed" => {
            // 清空 cert/key 让网关自己签；域名/IP 都进 SAN
            cfg.tls.cert = String::new();
            cfg.tls.key = String::new();
            let name = if domain.is_empty() {
                None
            } else {
                Some(domain.clone())
            };
            if let Some(n) = name {
                if !cfg.tls.san.iter().any(|s| s == &n) {
                    cfg.tls.san.push(n);
                }
            }
            // 删掉旧的自签文件，强制下次启动按新 SAN 重签
            let _ = std::fs::remove_file(tls_dir.join("dev-cert.pem"));
            let _ = std::fs::remove_file(tls_dir.join("dev-key.pem"));
            let _ = std::fs::remove_file(tls_dir.join("dev-cert.json"));
        }
        "path" => {
            for (p, what) in [(&req.cert, "证书"), (&req.key, "私钥")] {
                if p.trim().is_empty() {
                    return Err(ApiError::bad(anyhow::anyhow!("{what}路径不能为空")));
                }
                let full = crate::config::resolve_one(p, &base);
                if !full.exists() {
                    return Err(ApiError::bad(anyhow::anyhow!("{what}不存在: {}", full.display())));
                }
            }
            cfg.tls.cert = req.cert.clone();
            cfg.tls.key = req.key.clone();
        }
        "url" => {
            if req.cert_url.trim().is_empty() || req.key_url.trim().is_empty() {
                return Err(ApiError::bad(anyhow::anyhow!("下载模式需要 certificate / key 两个地址")));
            }
            std::fs::create_dir_all(&tls_dir).ok();
            let cert_dst = tls_dir.join("downloaded-fullchain.pem");
            let key_dst = tls_dir.join("downloaded-privkey.pem");
            for (url, dst) in [(&req.cert_url, &cert_dst), (&req.key_url, &key_dst)] {
                let out = tokio::process::Command::new("curl")
                    .args(["-fsSL", "-m", "30", "-o"])
                    .arg(dst)
                    .arg(url)
                    .output()
                    .await
                    .map_err(|e| ApiError::bad(anyhow::anyhow!("执行 curl 失败: {e}")))?;
                if !out.status.success() {
                    return Err(ApiError::bad(anyhow::anyhow!("下载失败: {url}")));
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&key_dst, std::fs::Permissions::from_mode(0o600));
            }
            cfg.tls.cert = cert_dst.display().to_string();
            cfg.tls.key = key_dst.display().to_string();
        }
        other => {
            return Err(ApiError::bad(anyhow::anyhow!(
                "未知模式: {other}（self-signed / acme / path / url）"
            )))
        }
    }

    st.apply(cfg).await.map_err(ApiError::bad)?;
    Ok(Json(json!({
        "ok": true,
        "mode": req.mode,
        // 证书热载在 TCP 侧生效；QUIC 端点是启动时固定的，得重启
        "restart_for_quic": st.request_config().await.tls.quic,
    })))
}

#[derive(Deserialize, Default)]
struct CertRenewReq {
    /// acme 域名；留空则对所有已存在的 LE 证书 renew
    #[serde(default)]
    domain: String,
}

async fn api_cert_renew(
    State(_st): State<Arc<AppState>>,
    Json(req): Json<CertRenewReq>,
) -> Result<Json<Value>, ApiError> {
    let mut cmd = tokio::process::Command::new("certbot");
    cmd.arg("renew");
    if !req.domain.trim().is_empty() {
        cmd.args(["--cert-name", req.domain.trim()]);
    }
    let out = cmd
        .output()
        .await
        .map_err(|e| ApiError::bad(anyhow::anyhow!("执行 certbot 失败（是否已安装？）: {e}")))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    Ok(Json(json!({
        "ok": out.status.success(),
        "stdout": stdout,
        "stderr": stderr,
    })))
}

#[derive(Deserialize)]
struct SelfSignedReq {
    /// 要签进证书的域名/IP；空则用配置里的 san
    #[serde(default)]
    san: Vec<String>,
}

/// 用当前域名重签自签证书。写盘后需要重启（或下一次进程启动）才生效，
/// 这一点在返回值里如实写明，不假装能热替换。
async fn api_tls_selfsigned(
    State(st): State<Arc<AppState>>,
    Json(req): Json<SelfSignedReq>,
) -> Json<Value> {
    let cfg = st.snapshot().await;
    let mut names = req.san;
    if names.is_empty() {
        names = cfg.tls.san.clone();
    }
    match crate::tls::reset_self_signed(&cfg.tls, &st.paths.tls_dir, &names) {
        Ok(v) => Json(json!({
            "ok": true,
            "names": v,
            "note": "证书已重写；重启进程或下一次热重载后生效",
        })),
        Err(e) => Json(json!({ "ok": false, "error": format!("{e:#}") })),
    }
}

#[derive(Deserialize)]
struct UploadCertReq {
    /// 证书链 PEM（叶子在前）
    cert: String,
    /// 私钥 PEM
    key: String,
}

/// 上传已签发的证书。
///
/// 这个接口刻意只做"挂上去"：**不申请、不续期、不生成私钥**。
/// 申请和轮换是 ACME 客户端或服务器运维面板的职责，网关是 TLS 终止点，
/// 拿到的就该是一对现成的 fullchain + privkey。把它放在这里只解决一件事：
/// 换证书不必 SSH 上去改文件。
///
/// 落盘前用 rustls 真正装一遍——能装成功才算可用，否则等重启后浏览器报
/// ERR_SSL_* 再回头猜，成本高得多。
async fn api_tls_upload(State(st): State<Arc<AppState>>, Json(req): Json<UploadCertReq>) -> Json<Value> {
    if req.cert.trim().is_empty() || req.key.trim().is_empty() {
        return Json(json!({ "ok": false, "error": "证书和私钥都要填：缺一个就装不起来" }));
    }

    let facts = match crate::tls::check_pair(&req.cert, &req.key) {
        Ok(f) => f,
        Err(e) => return Json(json!({ "ok": false, "error": format!("{e:#}") })),
    };

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if facts.not_after <= now {
        return Json(json!({
            "ok": false,
            "error": format!(
                "这张证书已于 {} 过期，装上去浏览器会直接拒绝连接；请先让 ACME 客户端续期",
                fmt_ts(facts.not_after)
            ),
        }));
    }

    let mut warnings: Vec<String> = Vec::new();
    if facts.not_before > now {
        warnings.push(format!(
            "证书要到 {} 才生效，现在挂上去握手会失败",
            fmt_ts(facts.not_before)
        ));
    }
    if !facts.names.is_empty() && !cfg_lists_host(&facts.names, &st).await {
        // 只是提醒，不拦：可能正要配新域名
        warnings.push(format!(
            "证书覆盖 {}，和当前站点/应用里配置的域名对不上，确认一下是不是传错了",
            facts.names.join(", ")
        ));
    }

    let mut cfg = st.snapshot().await;
    let storage = cfg.storage.clone();
    let base = st.base_dir().to_path_buf();
    let external = !cfg.tls.cert.is_empty() && !cfg.tls.key.is_empty();

    // 已经指向外部证书：就地更新那两个文件（运维已经把 ACME 产物放在固定位置）。
    // 还是自签模式：写一对 uploaded-*.pem，并把配置指过去，语义上从此不再是自签。
    let (cert_path, key_path, adopt) = if external {
        (
            crate::config::resolve_one(&cfg.tls.cert, &base),
            crate::config::resolve_one(&cfg.tls.key, &base),
            false,
        )
    } else {
        (
            st.paths.tls_dir.join("uploaded-cert.pem"),
            st.paths.tls_dir.join("uploaded-key.pem"),
            true,
        )
    };

    let backups = match crate::tls::write_material(&cert_path, &key_path, &req.cert, &req.key) {
        Ok(b) => b,
        Err(e) => return Json(json!({ "ok": false, "error": format!("{e:#}") })),
    };

    let mut config_changed = false;
    if adopt {
        cfg.tls.cert = cert_path.display().to_string();
        cfg.tls.key = key_path.display().to_string();
        if let Err(e) = st.apply(cfg).await {
            return Json(json!({
                "ok": false,
                "error": format!("证书已写入 {}，但把配置指过去时失败: {e:#}", cert_path.display()),
            }));
        }
        config_changed = true;
    }

    st.audit.push(
        &storage,
        crate::storage::AuditEntry {
            ts_ms: crate::storage::now_ms(),
            kind: "tls.upload".into(),
            detail: format!(
                "上传证书 {}（{}，到期 {}）",
                cert_path.display(),
                facts.names.join(","),
                fmt_ts(facts.not_after)
            ),
            identity: "admin".into(),
            path: cert_path.display().to_string(),
            rule: String::new(),
        },
    );

    Json(json!({
        "ok": true,
        "cert_path": cert_path.display().to_string(),
        "key_path": key_path.display().to_string(),
        "names": facts.names,
        "issuer": facts.issuer,
        "not_before": facts.not_before,
        "not_after": facts.not_after,
        "fingerprint": facts.fingerprint,
        "chain_len": facts.chain_len,
        "backups": backups.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "config_changed": config_changed,
        "restart_required": true,
        "warnings": warnings,
        "note": "证书已落盘；TLS 监听在进程启动时装载，重启后生效",
    }))
}

/// 证书域名和当前配置里的站点/应用域名有没有交集。只用于提示，不用来拦截。
async fn cfg_lists_host(names: &[String], st: &Arc<AppState>) -> bool {
    let cfg = st.snapshot().await;
    let hosts = |list: &[String]| list.iter().map(|h| h.to_lowercase()).collect::<Vec<_>>();
    let mut configured: Vec<String> = Vec::new();
    for s in &cfg.sites {
        configured.extend(hosts(&s.hosts));
    }
    for a in &cfg.apps {
        configured.extend(hosts(&a.hosts));
    }
    for r in &cfg.routes {
        if !r.host.is_empty() {
            configured.push(r.host.to_lowercase());
        }
    }
    if configured.is_empty() {
        return true;
    }
    names.iter().any(|n| {
        let n = n.to_lowercase();
        configured.iter().any(|c| {
            if c == "*" || n == "*" {
                return true;
            }
            if let Some(tail) = n.strip_prefix("*.") {
                // 通配证书：只要配置里有同后缀的子域就算覆盖到
                return c.ends_with(tail);
            }
            if let Some(tail) = c.strip_prefix("*.") {
                return n.ends_with(tail);
            }
            &n == c
        })
    })
}

fn fmt_ts(secs: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(secs)
        .map(|t| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02} UTC",
                t.year(),
                u8::from(t.month()),
                t.day(),
                t.hour(),
                t.minute()
            )
        })
        .unwrap_or_else(|_| secs.to_string())
}

/// IP 黑白名单现状：本地条目、远程订阅状态、拦截计数。
async fn api_ipfilter(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    let remote = st.ip_remote_snapshot();
    let entries: Vec<Value> = cfg
        .ip_filter
        .entries
        .iter()
        .map(|e| {
            json!({
                "action": e.action,
                "cidr": e.cidr,
                "note": e.note,
                "enabled": e.enabled,
                // 写错的 CIDR 不静默忽略：页面上要能红出来，否则规则看着生效其实没装进去
                "valid": crate::ipfilter::parse_cidr(&e.cidr).is_some(),
            })
        })
        .collect();
    Json(json!({
        "ok": true,
        "enabled": cfg.ip_filter.enabled,
        "default_action": cfg.ip_filter.default_action,
        "status_code": cfg.ip_filter.status_code,
        "remote": cfg.ip_filter.remote,
        "remote_refresh_secs": cfg.ip_filter.remote_refresh_secs,
        "entries": entries,
        "remote_lists": remote.lists,
        "blocks": st.metrics.ip_blocks.load(std::sync::atomic::Ordering::Relaxed),
        "rev": st.config_rev(),
    }))
}

#[derive(Deserialize)]
struct IpCheckReq {
    ip: String,
}

/// 「这条 IP 会被怎么处理」——配规则最容易犯的错是顺序，光看列表看不出来，
/// 这里直接给判定结果和命中的那一条。
async fn api_ipfilter_check(
    State(st): State<Arc<AppState>>,
    Json(req): Json<IpCheckReq>,
) -> Json<Value> {
    let cfg = st.snapshot().await;
    let ip: std::net::IpAddr = match req.ip.trim().parse() {
        Ok(v) => v,
        Err(_) => return Json(json!({ "ok": false, "error": format!("不是合法 IP: {}", req.ip) })),
    };
    let d = st.ip_explain(&cfg, ip);
    Json(json!({
        "ok": true,
        "ip": ip.to_string(),
        "action": d.action,
        "rule": d.rule,
        "from": d.from,
        "matched": d.rule.is_some(),
        "enabled": cfg.ip_filter.enabled,
    }))
}

#[derive(Deserialize)]
struct IpImportReq {
    text: String,
    /// merge = 追加（同 CIDR 覆盖动作），replace = 整份替换
    #[serde(default)]
    mode: String,
}

/// 导入名单：每行 `allow|deny CIDR [# 备注]`，也接受只有 CIDR（默认 deny）。
/// 与导出格式对称，导出再导入能原样还原。
async fn api_ipfilter_import(
    State(st): State<Arc<AppState>>,
    Json(req): Json<IpImportReq>,
) -> Json<Value> {
    let mut cfg = st.snapshot().await;
    let mut parsed: Vec<crate::ipfilter::IpEntry> = Vec::new();
    let mut bad: Vec<String> = Vec::new();

    for raw in req.text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (head, note) = match line.find('#') {
            Some(i) => (line[..i].trim(), line[i + 1..].trim().to_string()),
            None => (line, String::new()),
        };
        let mut it = head.split_whitespace();
        let first = it.next().unwrap_or("");
        let (action, cidr) = match first.to_ascii_lowercase().as_str() {
            "allow" | "deny" => (
                if first.eq_ignore_ascii_case("allow") {
                    crate::ipfilter::IpAction::Allow
                } else {
                    crate::ipfilter::IpAction::Deny
                },
                it.next().unwrap_or("").to_string(),
            ),
            _ => (crate::ipfilter::IpAction::Deny, first.to_string()),
        };
        if cidr.is_empty() {
            bad.push(raw.to_string());
            continue;
        }
        if crate::ipfilter::parse_cidr(&cidr).is_none() {
            bad.push(raw.to_string());
            continue;
        }
        parsed.push(crate::ipfilter::IpEntry {
            action,
            cidr,
            note,
            enabled: true,
        });
    }

    if parsed.is_empty() {
        return Json(json!({
            "ok": false,
            "error": "没有解析出任何有效条目",
            "bad": bad,
        }));
    }

    if req.mode == "merge" {
        for e in parsed {
            match cfg
                .ip_filter
                .entries
                .iter_mut()
                .find(|x| x.cidr == e.cidr)
            {
                // 同 CIDR 以新导入的动作为准，备注保留旧的（如果有）
                Some(old) => {
                    old.action = e.action;
                    old.enabled = true;
                    if !e.note.is_empty() {
                        old.note = e.note;
                    }
                }
                None => cfg.ip_filter.entries.push(e),
            }
        }
    } else {
        cfg.ip_filter.entries = parsed;
    }

    let added = cfg.ip_filter.entries.len();
    match st.apply(cfg).await {
        Ok(_) => Json(json!({
            "ok": true,
            "entries": added,
            "bad": bad,
            "rev": st.config_rev(),
        })),
        Err(e) => Json(json!({ "ok": false, "error": format!("保存配置失败: {e:#}") })),
    }
}

/// 导出：与导入格式一致，纯文本，方便贴进工单或交给别的机器。
async fn api_ipfilter_export(State(st): State<Arc<AppState>>) -> Response {
    let cfg = st.snapshot().await;
    let mut out = String::new();
    out.push_str("# Optical IP 名单导出\n");
    out.push_str(&format!(
        "# default_action = {}, status_code = {}\n",
        match cfg.ip_filter.default_action {
            crate::ipfilter::IpAction::Allow => "allow",
            crate::ipfilter::IpAction::Deny => "deny",
        },
        cfg.ip_filter.status_code
    ));
    for e in &cfg.ip_filter.entries {
        let act = match e.action {
            crate::ipfilter::IpAction::Allow => "allow",
            crate::ipfilter::IpAction::Deny => "deny",
        };
        let note = if e.note.trim().is_empty() {
            String::new()
        } else {
            format!("  # {}", e.note.trim())
        };
        let off = if e.enabled { "" } else { "  # disabled" };
        out.push_str(&format!("{act} {}{note}{off}\n", e.cidr));
    }
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"optical-ipfilter.txt\"",
            ),
        ],
        out,
    )
        .into_response()
}

/// 立刻重拉远程名单（不必等下一个周期）
async fn api_ipfilter_refresh(State(st): State<Arc<AppState>>) -> Json<Value> {
    match st.refresh_ip_remote().await {
        Ok(list) => Json(json!({
            "ok": true,
            "sources": list.lists,
            "rules": list.lists.iter().map(|l| l.cidrs.len()).sum::<usize>(),
        })),
        Err(e) => Json(json!({ "ok": false, "error": format!("{e:#}") })),
    }
}

/// 在线设备列表。`current` 标出请求者自己那条，前端据此不给"踢自己"按钮。
async fn api_sessions(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Json<Value> {
    let cfg = st.snapshot().await;
    let token = cookie_value(&headers, COOKIE_NAME).unwrap_or_default();
    let list = st.auth.list(&token);
    Json(json!({
        "ok": true,
        "single_session": cfg.admin.single_session,
        "ttl_secs": cfg.admin.session_ttl_secs,
        "sessions": list,
    }))
}

async fn api_sessions_revoke(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Json<Value> {
    let removed = st.auth.revoke(&id);
    Json(json!({ "ok": true, "removed": removed }))
}

async fn api_sessions_revoke_others(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Json<Value> {
    let token = cookie_value(&headers, COOKIE_NAME).unwrap_or_default();
    let n = st.auth.revoke_others(&token);
    Json(json!({ "ok": true, "removed": n }))
}

/// 外观现状。公开可读：登录页要用里面的图标和主题色。
async fn api_appearance(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    Json(crate::appearance::payload(&cfg.appearance, &st.paths.data_dir))
}

/// 品牌图 / 自定义 CSS。`?v=` 只是给浏览器做缓存键，路径里不参与查找。
///
/// 个性化资源默认走 gzip（`appearance.gzip` 可关）：SVG / CSS 这类文本资源
/// 未压缩时动辄几十 KB，远端打开控制台时白等；png/jpg 本身已是压缩格式，
/// 交给 `compress::is_compressible` 判掉，不做"越压越大"的无用功。
async fn api_branding(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(kind): AxumPath<String>,
) -> Response {
    let cfg = st.snapshot().await;
    let (bytes, mime) = if kind == "css" {
        match crate::appearance::read_css(&st.paths.data_dir) {
            Some(b) => (b, "text/css; charset=utf-8".to_string()),
            None => return (StatusCode::NOT_FOUND, "not found").into_response(),
        }
    } else {
        match crate::appearance::read_asset(&st.paths.data_dir, &kind) {
            Some(v) => v,
            None => return (StatusCode::NOT_FOUND, "not found").into_response(),
        }
    };

    let mut body = bytes;
    let mut compressed = false;
    if cfg.appearance.gzip && crate::compress::is_compressible(&mime) && body.len() >= 256 {
        let accept = headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        // 只协商 gzip：临时配置关掉 brotli，免得这边答应 br 却只标 gzip
        let cc = crate::config::CompressionConfig {
            enabled: true,
            gzip: true,
            brotli: false,
            ..Default::default()
        };
        if matches!(
            crate::compress::negotiate(accept, &cc),
            Some(crate::compress::Enc::Gzip)
        ) {
            if let Ok(z) = crate::compress::encode(crate::compress::Enc::Gzip, &body, 6) {
                if z.len() < body.len() {
                    body = z;
                    compressed = true;
                }
            }
        }
    }

    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&mime).unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    // 地址带 mtime 版本号，内容变了地址就变，可以放心长期缓存
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    if compressed {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    if kind != "css" {
        // SVG 能带脚本。这里只当图片用，但直接打开这个地址也是一条路，
        // 加个 sandbox 把脚本和同源权限一起掐掉。
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox; default-src 'none'; style-src 'unsafe-inline'"),
        );
    }
    (h, body).into_response()
}

#[derive(Deserialize)]
struct AppearanceReq {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    accent: Option<String>,
    #[serde(default)]
    chart_style: Option<String>,
    #[serde(default)]
    panel_alpha: Option<u8>,
    #[serde(default)]
    mask_alpha: Option<u8>,
    /// 外链资源地址。None = 不动；Some("") = 清除；Some(url) = 设置。
    #[serde(default)]
    bg_url: Option<String>,
    #[serde(default)]
    loading_url: Option<String>,
    #[serde(default)]
    login_url: Option<String>,
    #[serde(default)]
    rail_url: Option<String>,
    /// 个性化资源 gzip 开关（None = 不动）
    #[serde(default)]
    gzip: Option<bool>,
}

async fn api_set_appearance(
    State(st): State<Arc<AppState>>,
    Json(req): Json<AppearanceReq>,
) -> Json<Value> {
    let mut cfg = st.snapshot().await;
    if let Some(v) = req.enabled {
        cfg.appearance.enabled = v;
    }
    if let Some(v) = req.accent {
        cfg.appearance.accent = v;
    }
    if let Some(v) = req.chart_style {
        cfg.appearance.chart_style = v;
    }
    if let Some(v) = req.panel_alpha {
        cfg.appearance.panel_alpha = v;
    }
    if let Some(v) = req.mask_alpha {
        cfg.appearance.mask_alpha = v.min(100);
    }
    if let Some(v) = req.bg_url {
        cfg.appearance.bg_url = v;
    }
    if let Some(v) = req.loading_url {
        cfg.appearance.loading_url = v;
    }
    if let Some(v) = req.login_url {
        cfg.appearance.login_url = v;
    }
    if let Some(v) = req.rail_url {
        cfg.appearance.rail_url = v;
    }
    if let Some(v) = req.gzip {
        cfg.appearance.gzip = v;
    }
    cfg.appearance.normalize();
    let accent = cfg.appearance.accent.clone();
    match st.apply(cfg).await {
        Ok(_) => Json(json!({ "ok": true, "accent": accent, "rev": st.config_rev() })),
        Err(e) => Json(json!({ "ok": false, "error": format!("保存配置失败: {e:#}") })),
    }
}

#[derive(Deserialize)]
struct UploadAssetReq {
    kind: String,
    /// data URL（`data:image/png;base64,...`）。用 base64 而不是 multipart：
    /// 这里只传一张图，多解析一层协议不划算。
    data: String,
}

async fn api_appearance_upload(
    State(st): State<Arc<AppState>>,
    Json(req): Json<UploadAssetReq>,
) -> Json<Value> {
    use base64::Engine;
    let raw = req.data.trim();
    let (mime, b64) = match raw.split_once(',') {
        Some((head, body)) if head.starts_with("data:") => {
            let mime = head
                .trim_start_matches("data:")
                .split(';')
                .next()
                .unwrap_or("")
                .to_string();
            (mime, body)
        }
        _ => return Json(json!({ "ok": false, "error": "不是合法的图片数据" })),
    };
    let bytes = match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
        Ok(b) => b,
        Err(e) => return Json(json!({ "ok": false, "error": format!("解码失败: {e}") })),
    };
    match crate::appearance::save_asset(&st.paths.data_dir, &req.kind, &mime, &bytes) {
        Ok(a) => {
            let cfg = st.snapshot().await;
            st.audit.push(
                &cfg.storage,
                crate::storage::AuditEntry {
                    ts_ms: crate::storage::now_ms(),
                    kind: "appearance.upload".into(),
                    detail: format!("替换外观图片 {}（{} KB）", a.kind, a.bytes / 1024),
                    identity: String::new(),
                    path: "/api/appearance/upload".into(),
                    rule: "appearance".into(),
                },
            );
            Json(json!({ "ok": true, "asset": a }))
        }
        Err(e) => Json(json!({ "ok": false, "error": format!("{e:#}") })),
    }
}

/// 删掉自定义图，回落到内置。配置里的开关不动——用户可能只是想换一张。
async fn api_appearance_drop(
    State(st): State<Arc<AppState>>,
    AxumPath(kind): AxumPath<String>,
) -> Json<Value> {
    if !crate::appearance::KINDS.contains(&kind.as_str()) {
        return Json(json!({ "ok": false, "error": format!("不认识的图片类型: {kind}") }));
    }
    let removed = crate::appearance::delete_asset(&st.paths.data_dir, &kind);
    Json(json!({ "ok": true, "removed": removed }))
}

/// 上传/保存自定义 CSS。支持两种请求体：
/// - `{ "css": "...." }`：编辑框直接提交的文本；
/// - `{ "data": "data:text/css;base64,...." }`：文件选择器读出来的 data URL。
#[derive(Deserialize)]
struct CssUploadReq {
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    css: Option<String>,
}

async fn api_appearance_css_upload(
    State(st): State<Arc<AppState>>,
    Json(req): Json<CssUploadReq>,
) -> Json<Value> {
    use base64::Engine;
    let text = if let Some(css) = req.css {
        css
    } else if let Some(data) = req.data {
        let raw = data.trim();
        let b64 = match raw.split_once(',') {
            Some((head, body)) if head.starts_with("data:") => {
                let mime = head
                    .trim_start_matches("data:")
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !mime.is_empty() && mime != "text/css" && mime != "text/plain" && !mime.contains("css") {
                    return Json(json!({ "ok": false, "error": format!("不是 CSS 文件（{mime}）") }));
                }
                body
            }
            _ => raw,
        };
        match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            Ok(b) => match String::from_utf8(b) {
                Ok(t) => t,
                Err(_) => return Json(json!({ "ok": false, "error": "CSS 文件不是合法 UTF-8 文本" })),
            },
            Err(e) => return Json(json!({ "ok": false, "error": format!("解码失败: {e}") })),
        }
    } else {
        return Json(json!({ "ok": false, "error": "缺少 css 内容" }));
    };

    match crate::appearance::save_css(&st.paths.data_dir, &text) {
        Ok(a) => {
            let cfg = st.snapshot().await;
            st.audit.push(
                &cfg.storage,
                crate::storage::AuditEntry {
                    ts_ms: crate::storage::now_ms(),
                    kind: "appearance.css".into(),
                    detail: format!("更新自定义 CSS（{} KB）", a.bytes / 1024),
                    identity: String::new(),
                    path: "/api/appearance/css".into(),
                    rule: "appearance".into(),
                },
            );
            Json(json!({ "ok": true, "css": a }))
        }
        Err(e) => Json(json!({ "ok": false, "error": format!("{e:#}") })),
    }
}

async fn api_appearance_css_drop(State(st): State<Arc<AppState>>) -> Json<Value> {
    let removed = crate::appearance::delete_css(&st.paths.data_dir);
    Json(json!({ "ok": true, "removed": removed }))
}

async fn api_backends(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    Json(json!({
        "ok": true,
        "backends": st.backends.snapshot(&cfg),
        "groups": st.backends.groups(&cfg),
        "config": cfg.backends,
        "group_config": cfg.backend_groups,
        "default_lb": cfg.server.lb,
    }))
}

async fn api_get_config(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    Json(json!({
        "ok": true,
        "path": st.config_path.display().to_string(),
        "rev": st.config_rev(),
        "toml": cfg.to_toml(),
        "config": cfg,
    }))
}

async fn api_snapshots(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    Json(json!({
        "ok": true,
        "dir": st.conf_history.dir().display().to_string(),
        "storage": cfg.storage,
        "snapshots": st.snapshots(),
    }))
}

async fn api_audit(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Json<Value> {
    let limit = headers
        .get("x-limit")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(200);
    Json(json!({ "ok": true, "entries": st.audit.recent(limit.min(1000)) }))
}

// ---------- 写 ----------

async fn api_reload(State(st): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    st.reload_from_disk().await.map_err(ApiError::bad)?;
    Ok(Json(json!({ "ok": true, "reloaded": true })))
}

async fn api_put_config(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let rev = headers
        .get("x-optical-config-rev")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let text = String::from_utf8(body.to_vec())
        .map_err(|e| ApiError::bad(anyhow::anyhow!("请求体不是合法 UTF-8: {e}")))?;
    let value = apply_config_text(&st, rev, &ctype, text).await?;
    Ok(Json(value))
}

/// 保存配置的唯一实现：HTTP PUT 和 WebSocket 命令都走这里。
/// 乐观锁、落盘、快照、防火墙联动只写一份，避免两条通道行为分叉。
async fn apply_config_text(
    st: &Arc<AppState>,
    rev: Option<u64>,
    ctype: &str,
    text: String,
) -> Result<Value, ApiError> {
    // 乐观锁：客户端带上读取时的版本号；版本不一致说明别的会话已经改过，拒绝覆盖。
    if let Some(base) = rev {
        let current = st.config_rev();
        if base != current {
            return Err(ApiError::conflict(format!(
                "配置已被其他会话修改（你的版本 {base}，当前 {current}）。请刷新页面后重试，避免覆盖别人的改动。"
            )));
        }
    }

    let mut cfg: Config = if ctype.contains("json") {
        serde_json::from_str(&text).map_err(|e| ApiError::bad(anyhow::anyhow!("JSON 解析失败: {e}")))?
    } else if ctype.contains("toml") || ctype.contains("text/plain") {
        toml::from_str(&text).map_err(|e| ApiError::bad(anyhow::anyhow!("TOML 解析失败: {e}")))?
    } else {
        match serde_json::from_str::<Config>(&text) {
            Ok(c) => c,
            Err(_) => toml::from_str(&text)
                .map_err(|e| ApiError::bad(anyhow::anyhow!("无法识别请求体（TOML 错误: {e}）")))?,
        }
    };
    // 裸 IPv6 监听（没写端口/没加方括号）在这里补全成 [addr]:port，
    // 落盘后是规范形式；非法字符串保持原样，交给 st.apply 的校验报错。
    cfg.normalize_v6_listens();

    let before = st.snapshot().await;
    let restart_required =
        before.server.listen != cfg.server.listen || before.server.admin_listen != cfg.server.admin_listen;
    let tls_restart = before.tls.enabled != cfg.tls.enabled || before.tls.listen != cfg.tls.listen;
    // 管理面自身跑 HTTP 还是 HTTPS 在启动时选定（监听器类型不同），运行期改 admin.tls
    // 只能落盘、不能把正在跑的 TLS 监听原地换成明文；必须明确告诉前端“重启才生效”，
    // 否则用户在配置页把 admin.tls 改成 off 后看起来毫无反应（“SSL 关不掉”）。
    let admin_tls_restart = before.admin.tls != cfg.admin.tls;

    let fw_auto = cfg.firewall.enabled && cfg.firewall.auto_sync;
    let fw_cfg = cfg.clone();
    st.apply(cfg).await.map_err(ApiError::bad)?;

    // 改了规则/监听地址 → 端口集合可能变了，顺手把系统防火墙同步一次。
    // 放在 apply 之后：配置都没生效就放行端口，等于给一个不存在的服务开口子。
    let mut firewall = serde_json::Value::Null;
    if fw_auto {
        if let Ok(report) =
            tokio::task::spawn_blocking(move || crate::firewall::apply(&fw_cfg)).await
        {
            if !report.ok {
                tracing::warn!(backend = %report.backend, error = %report.error, "防火墙同步失败");
            }
            firewall = json!({
                "ok": report.ok,
                "backend": report.backend,
                "ports": report.ports,
                "udp_ports": report.udp_ports,
                "error": report.error,
            });
        }
    }

    Ok(json!({
        "ok": true,
        "applied": true,
        "rev": st.config_rev(),
        "restart_required": restart_required,
        "tls_restart_required": tls_restart,
        "admin_tls_restart_required": admin_tls_restart,
        "firewall": firewall,
    }))
}

async fn api_restore_snapshot(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    st.restore_snapshot(&id).await.map_err(ApiError::bad)?;
    Ok(Json(json!({ "ok": true, "restored": id })))
}

async fn api_delete_snapshot(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    st.conf_history.delete(&id).map_err(ApiError::bad)?;
    Ok(Json(json!({ "ok": true, "deleted": id })))
}

async fn api_clear_audit(State(st): State<Arc<AppState>>) -> Json<Value> {
    st.audit.clear();
    Json(json!({ "ok": true }))
}

async fn api_cache_purge(State(st): State<Arc<AppState>>) -> Json<Value> {
    st.cache.purge();
    Json(json!({ "ok": true, "purged": true }))
}

/// 维护现状：缓存占用与水位、限速桶、在途请求。
///
/// 这些数字放在一起是有原因的——"内存涨了"这类问题的第一诊断顺序就是：
/// 在途请求是不是堆着、缓存是不是顶满、限速桶是不是漏了。
async fn api_maintenance(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.snapshot().await;
    let cache = st.cache.stats();
    let high = percent_of(cfg.cache.max_bytes, cfg.maintenance.cache_high_pct);
    Json(json!({
        "ok": true,
        "cache": {
            "stats": cache,
            "max_bytes": cfg.cache.max_bytes,
            "max_entries": cfg.cache.max_entries,
            "high_water_bytes": high,
            "high_pct": cfg.maintenance.cache_high_pct,
            "low_pct": cfg.maintenance.cache_low_pct,
            "auto_purge": cfg.maintenance.cache_auto_purge,
        },
        "rate_buckets": st.rate_limiter.len(),
        "in_flight": st.backpressure.current(),
        "rule_in_flight": st.rule_inflight.current(),
        "backpressure_rejects": st.metrics.backpressure_rejects.load(std::sync::atomic::Ordering::Relaxed),
        "rate_limited": st.metrics.rate_limited.load(std::sync::atomic::Ordering::Relaxed),
        "config": cfg.maintenance,
    }))
}

#[derive(Deserialize)]
struct PurgeReq {
    #[serde(default)]
    cache: bool,
    #[serde(default)]
    stats: bool,
    #[serde(default)]
    history: bool,
}

/// 手动清空。三个开关分开是因为它们的代价完全不同：
/// 清缓存只影响命中率，清统计会让排行榜归零，清历史会让曲线断掉。
/// 合成一个"全部清理"按钮，等于逼人为了清缓存而丢掉历史。
async fn api_maintenance_purge(
    State(st): State<Arc<AppState>>,
    Json(req): Json<PurgeReq>,
) -> Json<Value> {
    if !req.cache && !req.stats && !req.history {
        return Json(json!({ "ok": false, "error": "没有选择要清理的内容" }));
    }
    let cfg = st.snapshot().await;
    let mut detail = Vec::new();
    if req.cache {
        let before = st.cache.stats();
        st.cache.purge();
        detail.push(format!("缓存 {} 条 / {} KB", before.entries, before.bytes / 1024));
    }
    if req.stats {
        st.clear_stats();
        detail.push("排行榜统计".to_string());
    }
    if req.history {
        st.clear_history();
        detail.push("历史曲线".to_string());
    }
    st.audit.push(
        &cfg.storage,
        crate::storage::AuditEntry {
            ts_ms: crate::storage::now_ms(),
            kind: "maintenance.purge".into(),
            detail: format!("手动清理：{}", detail.join("，")),
            identity: String::new(),
            path: "/api/maintenance/purge".into(),
            rule: "maintenance".into(),
        },
    );
    Json(json!({ "ok": true, "cleared": detail }))
}

fn percent_of(total: usize, pct: u8) -> usize {
    (total as u128 * pct.min(100) as u128 / 100) as usize
}

// ---------- 错误 ----------

pub struct ApiError(StatusCode, String);

impl ApiError {
    fn bad(e: anyhow::Error) -> Self {
        ApiError(StatusCode::BAD_REQUEST, e.to_string())
    }
    #[allow(dead_code)]
    fn not_found(msg: String) -> Self {
        ApiError(StatusCode::NOT_FOUND, msg)
    }

    fn conflict(msg: String) -> Self {
        ApiError(StatusCode::CONFLICT, msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "ok": false, "error": self.1 }))).into_response()
    }
}

/// 首次启动没配口令时，生成一个随机口令（调用方负责打印并落盘）。
pub fn ensure_admin_password(cfg: &mut AdminConfig) -> Option<String> {
    if !cfg.enabled || !cfg.password_hash.is_empty() {
        return None;
    }
    let pw = crate::auth::random_password(16);
    match crate::auth::hash_password(&pw) {
        Ok(h) => {
            cfg.password_hash = h;
            Some(pw)
        }
        Err(e) => {
            tracing::error!(error = %e, "生成管理面口令失败");
            None
        }
    }
}

#[cfg(test)]
mod cors_tests {
    use super::*;

    #[test]
    fn same_origin_is_allowed_but_other_ports_are_not() {
        // 同源（同主机同端口）放行
        assert!(cors_allowed(&[], "https://example.com:9100", Some("example.com:9100")));
        assert!(cors_allowed(&[], "https://example.com", Some("example.com:443")));
        assert!(cors_allowed(&[], "https://example.com", Some("example.com")));
        assert!(cors_allowed(&[], "http://example.com", Some("example.com")));
        // 同主机不同端口不再自动放行——必须显式写进 cors_origins
        assert!(!cors_allowed(&[], "https://example.com", Some("example.com:9100")));
        assert!(!cors_allowed(&[], "https://example.com:8443", Some("example.com")));
        assert!(!cors_allowed(&[], "http://example.com", Some("example.com:9100")));
        assert!(!cors_allowed(&[], "https://example.com:8443", Some("example.com:9100")));
        // 显式列入后可跨端口
        let list = vec!["https://example.com".to_string()];
        assert!(cors_allowed(&list, "https://example.com", Some("example.com:9100")));
    }

    #[test]
    fn foreign_host_is_denied_by_default() {
        assert!(!cors_allowed(&[], "https://evil.com", Some("example.com:9100")));
        assert!(!cors_allowed(&[], "https://sub.example.com", Some("example.com:9100")));
    }

    #[test]
    fn explicit_list_and_wildcard() {
        let list = vec!["https://dash.zakoflare.com".to_string()];
        assert!(cors_allowed(&list, "https://dash.zakoflare.com", Some("other.host:9100")));
        // 后缀伪装不能过：字符串比较必须是完整 origin
        assert!(!cors_allowed(&list, "https://dash.zakoflare.com.evil.com", Some("x")));

        let star = vec!["*".to_string()];
        assert!(cors_allowed(&star, "https://anything.example", Some("x")));
    }

    #[test]
    fn ipv6_and_ports_are_parsed() {
        assert_eq!(origin_host("https://[::1]:9100").as_deref(), Some("::1"));
        assert_eq!(origin_host("https://a.b:443/x").as_deref(), Some("a.b"));
        assert_eq!(origin_host("a.b").as_deref(), Some("a.b"));
        assert_eq!(origin_host_port("https://[::1]:9100"), Some(("::1".to_string(), 9100)));
        assert_eq!(origin_host_port("https://a.b/x"), Some(("a.b".to_string(), 443)));
        assert_eq!(split_authority("[::1]:9100"), Some(("::1".to_string(), Some(9100))));
        assert_eq!(split_authority("a.b"), Some(("a.b".to_string(), None)));
    }
}
