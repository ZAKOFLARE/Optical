//! clap help 的英文替换表。
//!
//! 只翻"用户会读"的部分：about / long_about / 参数 help / 子命令名说明。
//! 表是按 `子命令路径 + 参数 id` 索引的，找不到就保留中文——宁可半中半英，
//! 也比 panic 或者整段空白强。

use clap::Command;

/// 顶层与各子命令的一句话说明
const ABOUT: &[(&str, &str)] = &[
    ("", "Optical — cross-platform gateway (proxy / routing / WAF / TLS, CLI + WebUI)"),
    ("run", "Start the gateway (default when no subcommand is given)"),
    ("config", "Show / init / validate the configuration file"),
    ("route", "Manage the route table"),
    ("status", "Show the status of a running instance"),
    ("stop", "Stop the running instance gracefully (stop accepting, drain, reap managed apps)"),
    ("start", "Start the instance in the background"),
    ("restart", "Restart the instance (stop + start). Alias: reboot"),
    ("logs", "Show instance logs (also the default when an instance is already running)"),
    ("setup", "First-run setup: WebUI domain and where the certificate comes from"),
    ("upstream-echo", "Run a demo echo upstream (to verify forwarding)"),
    ("passwd", "Generate / write the admin password hash (argon2)"),
    ("install", "Install this binary into PATH"),
    ("update", "Update the binary from a release zip: download → verify → replace → restart"),
    ("totp", "Manage admin two-factor auth (offline escape hatch)"),
];

/// 参数 help：键是 (子命令, 参数 id)
const ARG_HELP: &[(&str, &str, &str)] = &[
    ("", "config", "Path to the config file (default ./optical.toml, env OPTICAL_CONFIG)"),
    ("", "lang", "Output language: zh | en (default follows the system, env OPTICAL_LANG)"),
    ("stop", "timeout", "How long to wait for exit before giving up (seconds)"),
    ("stop", "force", "Force-kill (SIGKILL / taskkill /F) after the timeout"),
    ("restart", "timeout", "How long to wait for exit before giving up (seconds)"),
    ("restart", "force", "Force-kill (SIGKILL / taskkill /F) after the timeout"),
    ("start", "run_args", "Arguments forwarded to `optical run` as-is"),
    ("start", "wait", "How long to wait for the health check to pass (seconds)"),
    ("start", "if_not_running", "Return successfully if it is already running"),
    ("logs", "lines", "Number of trailing lines to show"),
    ("logs", "follow", "Keep following (like tail -f); Ctrl+C to stop"),
    ("logs", "json", "Print machine-readable summary only"),
    ("status", "admin", "Admin address (defaults to the config value)"),
    ("status", "json", "Print raw JSON"),
    ("setup", "domain", "Domain or IP the WebUI will be served on"),
    ("setup", "cert_source", "Certificate source: acme | self-signed | url | path"),
    ("setup", "cert_url", "Certificate chain URL (cert-source=url)"),
    ("setup", "key_url", "Private key URL (cert-source=url)"),
    ("setup", "cert", "Certificate file path (cert-source=path)"),
    ("setup", "key", "Private key file path (cert-source=path)"),
    ("setup", "email", "ACME contact email"),
    ("setup", "no_webui_ssl", "Disable HTTPS for the WebUI (admin.tls = off)"),
    ("setup", "yes", "Accept defaults without prompting (scripts / CI)"),
    ("install", "dir", "Install directory (~/.local/bin; on Windows %LOCALAPPDATA%\\Programs\\Optical)"),
    ("install", "no_path", "Only copy the binary, don't touch PATH"),
    ("install", "force", "Overwrite the existing file"),
    ("update", "url", "Release zip URL (http/https) or a local zip path"),
    ("update", "bin", "Executable to replace (default: the running instance binary, else this program)"),
    ("update", "no_restart", "Only replace the file, do not restart the instance"),
];

fn apply_one(cmd: &mut Command, path: &str) {
    if let Some((_, en)) = ABOUT.iter().find(|(p, _)| *p == path) {
        *cmd = cmd.clone().about(*en);
    }
    // 必须用 mut_arg 原地改：`args()` 是追加，会把同名参数再加一遍，
    // clap 的 debug 断言会直接 panic（"Argument names must be unique"）。
    // mut_arg 要 'static 的 id，clap 的 Id 只从 &'static str 构造——
    // 这里泄漏几十个小字符串换取"不用为一个 help 表引入生命周期体操"，值得。
    for (sub, id, en) in ARG_HELP {
        if *sub != path {
            continue;
        }
        if !cmd.get_arguments().any(|a| a.get_id().as_str() == *id) {
            continue;
        }
        let leaked: &'static str = Box::leak(id.to_string().into_boxed_str());
        *cmd = cmd.clone().mut_arg(leaked, |a| a.help(*en));
    }
}

fn apply_recursive(cmd: &mut Command, path: &str) {
    apply_one(cmd, path);
    let names: Vec<String> = cmd.get_subcommands().map(|c| c.get_name().to_string()).collect();
    for name in names {
        let child_path = if path.is_empty() { name.clone() } else { format!("{path} {name}") };
        // 只处理顶层子命令；更深的层级（config show 等）沿用中文，成本收益不划算
        if !child_path.contains(' ') {
            let mut child = cmd.find_subcommand(&name).cloned();
            if let Some(c) = child.as_mut() {
                apply_recursive(c, &child_path);
                *cmd = cmd.clone().mut_subcommand(name, |_| c.clone());
            }
        }
    }
}

pub fn apply_en(cmd: &mut Command) {
    apply_recursive(cmd, "");
}
