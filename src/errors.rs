//! 自定义错误页。
//!
//! 三级回退，顺序固定：
//! 1. `<error_pages_dir>/<status>.html` —— 运维放的文件，改完立刻生效（按 mtime 缓存）
//! 2. `[error_pages.bodies]` 里的内联模板（TOML 键要加引号，如 `"502" = "..."`）
//! 3. 内置模板
//!
//! 目录由 `config.resolve_paths()` 统一解析：默认 `<data_dir>/error-pages`，
//! 可以通过 `[paths] error_pages_dir` 或 `[error_pages] dir` 改到任何位置，
//! 容器里挂卷不需要改代码。
//!
//! 模板占位：`{{status}}` `{{reason}}` `{{message}}` `{{footer}}`
//!（内置模板额外提供 `{{mascot}}`，自定义模板也能用）。
//! `message` 会被 HTML 转义——错误信息里可能带用户输入的路径，不能直接拼进 HTML。

use crate::config::{Config, ResolvedPaths};
use http::StatusCode;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

const BUILTIN_SHELL: &str = include_str!("webui/error-page.html");
const BUILTIN_MASCOT: &[u8] = include_bytes!("webui/error-mascot.webp");

/// 内置默认错误页的逐状态文案（模板外观来自 `webui/error-page.html`，
/// 状态码没列出来的走兜底文案：标题直接用标准 reason phrase）。
struct BuiltinPage {
    title: &'static str,
    desc: &'static str,
    tips: &'static [&'static str],
    cdn: Option<&'static str>,
}

fn builtin_page(status: StatusCode) -> BuiltinPage {
    match status.as_u16() {
        400 => BuiltinPage {
            title: "请求错误",
            desc: "服务器无法理解这次请求的格式，请求未能被处理。",
            tips: &[
                "检查 URL 是否包含非法字符或多余参数",
                "清除浏览器缓存后重新访问",
                "确认请求方式符合接口要求",
            ],
            cdn: None,
        },
        403 => BuiltinPage {
            title: "禁止访问",
            desc: "当前访问被安全策略拒绝，你没有权限查看此资源。",
            tips: &[
                "确认是否访问了需要授权的地址",
                "检查 IP 是否被访问限制拦截",
                "稍后重试，或联系管理员申请访问权限",
            ],
            cdn: None,
        },
        404 => BuiltinPage {
            title: "页面不存在",
            desc: "这个页面不存在，或者已经被挪走了。",
            tips: &[
                "检查链接是否拼写正确",
                "返回首页重新查找",
                "查看运行状态页确认服务是否正常",
            ],
            cdn: None,
        },
        405 => BuiltinPage {
            title: "方法不允许",
            desc: "该路径不支持当前使用的请求方法。",
            tips: &[
                "确认请求方式是否为 GET / POST",
                "检查客户端或代理是否改写了请求方法",
                "查阅对应接口的调用说明",
            ],
            cdn: None,
        },
        414 => BuiltinPage {
            title: "请求 URI 过长",
            desc: "请求地址超出网关允许的长度上限。",
            tips: &[
                "缩短 URL 中的查询参数",
                "把过长的参数改为 POST 请求体提交",
                "检查是否有循环重定向导致参数不断累加",
            ],
            cdn: None,
        },
        416 => BuiltinPage {
            title: "请求范围无效",
            desc: "请求的文件范围超出资源实际大小，通常出现在断点续传或分段下载时。",
            tips: &[
                "重新发起下载，让客户端获取新的文件范围",
                "关闭当前下载并重新开始",
                "清除该文件的下载缓存与临时分片",
            ],
            cdn: None,
        },
        500 => BuiltinPage {
            title: "服务器内部错误",
            desc: "上游服务出现异常，暂时无法完成这次请求。",
            tips: &[
                "稍后刷新重试",
                "查看运行状态页了解是否有已知故障",
                "若持续出现，请通过反馈邮箱联系我们",
            ],
            cdn: None,
        },
        501 => BuiltinPage {
            title: "功能未实现",
            desc: "服务器暂不支持完成该请求所需的功能。",
            tips: &[
                "确认客户端使用的协议与接口是否受支持",
                "检查是否误用了未开放的路径或方法",
                "查阅文档获取受支持的调用方式",
            ],
            cdn: None,
        },
        502 => BuiltinPage {
            title: "网关错误",
            desc: "网关从上游收到了无效响应，常见于临时链路波动或源站暂时离线。",
            tips: &[
                "稍后重试，这类故障多数是短暂的",
                "查看运行状态页确认服务状态",
                "若下载缓慢，可关闭并重新下载以命中 CDN 缓存",
            ],
            cdn: Some("如果下载速度过慢，可以关闭当前下载并重新开始，以命中 CDN 缓存、获得更稳定的速度。"),
        },
        503 => BuiltinPage {
            title: "服务暂不可用",
            desc: "服务正在维护或负载过高，暂时无法响应。",
            tips: &[
                "稍后刷新重试",
                "查看运行状态页了解维护公告",
                "避免短时间内高频重试",
            ],
            cdn: None,
        },
        504 => BuiltinPage {
            title: "网关超时",
            desc: "上游响应超时，请求未能在时限内完成。",
            tips: &[
                "稍后重试",
                "若下载缓慢，可关闭并重新下载以命中 CDN 缓存",
                "查看运行状态页确认上游服务是否正常",
            ],
            cdn: Some("如果下载速度过慢，可以关闭当前下载并重新开始，以命中 CDN 缓存、获得更稳定的速度。"),
        },
        _ => BuiltinPage {
            title: reason_phrase(status),
            desc: "请求未能完成，请稍后重试。",
            tips: &[
                "稍后重试",
                "返回首页重新查找",
                "查看运行状态页确认服务是否正常",
            ],
            cdn: None,
        },
    }
}

/// 吉祥物图内联成 data URI：默认错误页要能在任意路径/任意域名下独立渲染，
/// 不能依赖站点目录里恰好有 `assets/`。只构造一次。
fn mascot_data_uri() -> &'static str {
    static URI: OnceLock<String> = OnceLock::new();
    URI.get_or_init(|| {
        use base64::Engine as _;
        let mut s = String::with_capacity(32 + BUILTIN_MASCOT.len() * 4 / 3);
        s.push_str("data:image/webp;base64,");
        base64::engine::general_purpose::STANDARD.encode_string(BUILTIN_MASCOT, &mut s);
        s
    })
}

fn builtin_template(status: StatusCode) -> String {
    let page = builtin_page(status);
    let mut tips = String::with_capacity(page.tips.len() * 48);
    for t in page.tips {
        tips.push_str("<li>");
        tips.push_str(t);
        tips.push_str("</li>");
    }
    let cdn = match page.cdn {
        Some(c) => format!("<p class=\"e-cdn\">{c}</p>"),
        None => String::new(),
    };
    BUILTIN_SHELL
        .replace("{{heading}}", page.title)
        .replace("{{desc}}", page.desc)
        .replace("{{tips}}", &tips)
        .replace("{{cdn_block}}", &cdn)
        .replace("{{mascot}}", mascot_data_uri())
}

/// 文件缓存：路径 → (mtime, 内容)。错误页是低频路径，但被刷的时候不能每次都打盘。
type Cache = Mutex<HashMap<PathBuf, (Option<SystemTime>, String)>>;

fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn read_cached(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta.modified().ok();
    let mut c = cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some((cached_mtime, text)) = c.get(path) {
        if *cached_mtime == mtime {
            return Some(text.clone());
        }
    }
    let text = std::fs::read_to_string(path).ok()?;
    c.insert(path.to_path_buf(), (mtime, text.clone()));
    Some(text)
}

pub fn reason_phrase(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        418 => "I'm a Teapot",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

/// 渲染一个自定义错误页。返回 (body, content_type)。
pub fn render(
    cfg: &Config,
    paths: &ResolvedPaths,
    status: StatusCode,
    message: &str,
) -> (String, String) {
    if !cfg.error_pages.enabled {
        return (
            format!("{message}\n"),
            "text/plain; charset=utf-8".to_string(),
        );
    }

    let code = status.as_u16().to_string();
    let template = read_cached(&paths.error_pages_dir.join(format!("{code}.html")))
        .or_else(|| cfg.error_pages.bodies.get(&code).cloned())
        .unwrap_or_else(|| builtin_template(status));

    let body = template
        .replace("{{status}}", &code)
        .replace("{{reason}}", reason_phrase(status))
        .replace("{{message}}", &escape_html(message))
        .replace("{{footer}}", &escape_html(&cfg.error_pages.footer))
        .replace("{{mascot}}", mascot_data_uri());

    let ct = if cfg.error_pages.content_type.trim().is_empty() {
        "text/html; charset=utf-8".to_string()
    } else {
        cfg.error_pages.content_type.clone()
    };
    (body, ct)
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_paths(dir: PathBuf) -> ResolvedPaths {
        ResolvedPaths {
            data_dir: dir.clone(),
            config_history: dir.join("conf-history"),
            audit_file: dir.join("audit.jsonl"),
            tls_dir: dir.join("tls"),
            error_pages_dir: dir.join("error-pages"),
        }
    }

    #[test]
    fn builtin_used_when_nothing_configured() {
        let dir = std::env::temp_dir().join(format!("optical-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = Config::default();
        let (body, ct) = render(&cfg, &tmp_paths(dir), StatusCode::BAD_GATEWAY, "上游挂了");
        assert!(ct.starts_with("text/html"));
        assert!(body.contains("502"));
        assert!(body.contains("网关错误"));
        assert!(body.contains("上游挂了"));
        assert!(body.contains("本站使用 Optical 作为网关服务器"));
        assert!(body.contains("data:image/webp;base64,"));
        assert!(!body.contains("{{"), "内置模板不应残留占位符");
    }

    #[test]
    fn builtin_has_distinct_text_per_status_and_fallback() {
        let dir = std::env::temp_dir().join(format!("optical-err-status-{}", std::process::id()));
        let paths = tmp_paths(dir);
        let cfg = Config::default();
        let (b404, _) = render(&cfg, &paths, StatusCode::NOT_FOUND, "");
        assert!(b404.contains("页面不存在"));
        assert!(b404.contains(">404<"));
        assert!(!b404.contains("网关错误"));
        // 命中模板里没有的状态码也不能空着
        let (b429, _) = render(&cfg, &paths, StatusCode::TOO_MANY_REQUESTS, "");
        assert!(b429.contains("429"));
        assert!(b429.contains("Too Many Requests"));
        assert!(b429.contains("<!doctype html>"));
    }

    #[test]
    fn file_beats_inline_and_message_is_escaped() {
        let dir = std::env::temp_dir().join(format!("optical-err-file-{}", std::process::id()));
        let paths = tmp_paths(dir.clone());
        std::fs::create_dir_all(&paths.error_pages_dir).unwrap();
        std::fs::write(paths.error_pages_dir.join("502.html"), "<p>{{status}}|{{message}}</p>").unwrap();

        let mut cfg = Config::default();
        cfg.error_pages.bodies.insert("502".into(), "inline".into());
        let (body, _) = render(&cfg, &paths, StatusCode::BAD_GATEWAY, "<script>x</script>");
        assert!(body.contains("502"));
        assert!(!body.contains("<script>"), "message 必须被转义: {body}");
        assert!(body.contains("&lt;script&gt;"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_falls_back_to_plain_text() {
        let dir = std::env::temp_dir().join(format!("optical-err-off-{}", std::process::id()));
        let mut cfg = Config::default();
        cfg.error_pages.enabled = false;
        let (body, ct) = render(&cfg, &tmp_paths(dir), StatusCode::FORBIDDEN, "denied");
        assert_eq!(body, "denied\n");
        assert!(ct.starts_with("text/plain"));
    }
}
