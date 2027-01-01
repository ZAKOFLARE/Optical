//! Optical —— 跨平台网关。
//!
//! 能力面：
//! - 转发 / 路由 / 后端池（权重 + 主动探活）/ 响应缓存
//! - WAF：DoS、XML、JWT、SQL、SSRF、BOLA、路径穿越、缓存欺骗、参数污染、帧限制
//! - 传输：HTTP/1.1、HTTP/2（gRPC 透传）、WebSocket 隧道、TLS 1.2/1.3
//! - 运维：CLI + WebUI（中英双语、明暗主题）、管理面认证（口令 + TOTP）、配置回溯、审计
//!
//! 明确未交付：QUIC/HTTP3（需要完整 h3 协议栈，见 README「未实现」一节）。

// Linux 上使用 mimalloc：musl 的 malloc 在多线程下是全局锁，热点 profile 里
// malloc/free/__lock 占约 20% CPU。mimalloc 线程本地分片，压测吞吐明显更高。
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL_ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod admin;
mod appearance;
mod apps;
mod body;
mod client;
mod h1;
mod h2srv;
mod weblite;
mod forward;
mod auth;
mod backends;
mod cache;
mod cli;
mod commands;
mod compress;
mod config;
mod echo;
mod errors;
mod history;
mod i18n;
mod i18n_help;
mod ipfilter;
mod limits;
mod proxy;
mod quic;
mod turnstile;
mod route;
mod rules;
mod sites;
mod firewall;
mod stats;
mod state;
mod storage;
mod sys;
mod tls;
mod update;
mod waf;

use clap::{CommandFactory, FromArgMatches, Parser};
use cli::{Cli, Command};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 语言要在解析之前定下来：clap 的 help/about 是构建 Command 时写死的
    let argv: Vec<String> = std::env::args().collect();
    i18n::set(i18n::pre_scan_lang(&argv));

    // 英文环境下把 clap 的 help 也换掉：只翻运行期消息、help 还是中文的话，
    // 外国同事连 `--help` 都读不懂，等于没做国际化。
    let args = if i18n::is_en() {
        let mut cmd = Cli::command();
        i18n_help::apply_en(&mut cmd);
        match Cli::from_arg_matches(&cmd.get_matches()) {
            Ok(a) => a,
            Err(e) => e.exit(),
        }
    } else {
        Cli::parse()
    };

    // 无子命令时的默认行为不是"无脑启动"：一台机器上正常情况下只有一个实例，
    // 已经有进程在跑还去 bind 端口，用户只会看到 "Address in use" 这种
    // 既不是错误也没有信息量的失败。这里先看有没有活着的实例：
    // 有 → 当 `optical logs` 用（顺带给出状态），没有才启动。
    let cmd = match args.command {
        Some(c) => c,
        None => {
            if commands::detect_running(&args.config).is_some() {
                Command::Logs(crate::cli::LogsArgs { lines: 40, follow: false, json: false })
            } else {
                Command::Run(Default::default())
            }
        }
    };

    match cmd {
        Command::Run(run) => commands::run_gateway(args.config, run).await,
        Command::Config { cmd } => commands::config_cmd(args.config, cmd).await,
        Command::Route { cmd } => commands::route_cmd(args.config, cmd).await,
        Command::Status(st) => commands::status_cmd(args.config, st).await,
        Command::Logs(l) => commands::logs_cmd(args.config, l).await,
        Command::Setup(s) => commands::setup_cmd(args.config, s).await,
        Command::Restore(r) => commands::restore_cmd(args.config, r).await,
        Command::Stop(s) => commands::stop_cmd(args.config, s).await,
        Command::Start(s) => commands::start_cmd(args.config, s).await,
        Command::Restart(s) => commands::restart_cmd(args.config, s).await,
        Command::Passwd(p) => commands::passwd_cmd(args.config, p).await,
        Command::Install(i) => commands::install_cmd(args.config, i).await,
        Command::Update(u) => commands::update_cmd(args.config, u).await,
        Command::Totp { cmd } => commands::totp_cmd(args.config, cmd).await,
        Command::UpstreamEcho(e) => {
            commands::init_logging("info");
            echo::serve(&e.listen).await
        }
    }
}
