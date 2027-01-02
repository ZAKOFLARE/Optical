//! 命令行定义。所有运行参数都能覆盖配置文件里的默认值。

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "optical",
    version,
    about = "Optical —— 跨平台网关（转发 / 路由 / WAF / TLS，CLI + WebUI）",
    after_help = "示例:\n  optical run --listen 0.0.0.0:8080 --upstream http://127.0.0.1:8081\n  optical route add --name api --prefix /api --upstream http://127.0.0.1:8082\n  optical status\n  optical stop                 # 优雅关闭（排空在途请求 + 收掉托管应用）\n  optical restart --timeout 60 # 重启，最多等 60 秒退出\n  optical start --wait 20      # 后台启动并等健康检查"
)]
pub struct Cli {
    /// 配置文件路径（默认 ./optical.toml，也可用环境变量 OPTICAL_CONFIG）
    #[arg(short = 'c', long, global = true, env = "OPTICAL_CONFIG", value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// 输出语言：zh | en（默认跟随系统；也可用环境变量 OPTICAL_LANG）
    #[arg(long, global = true, value_name = "zh|en")]
    pub lang: Option<String>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// 启动网关（无子命令时默认执行）
    Run(RunArgs),
    /// 查看/初始化/校验配置文件
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// 管理路由表
    Route {
        #[command(subcommand)]
        cmd: RouteCmd,
    },
    /// 查询运行中实例的状态
    Status(StatusArgs),
    /// 停止正在运行的实例（优雅关闭：先停止接入，再等在途请求跑完，最后收掉托管应用）
    Stop(StopArgs),
    /// 后台启动实例（不占用当前终端）
    Start(StartArgs),
    /// 重启实例 = stop + start（别名 reboot）
    #[command(alias = "reboot")]
    Restart(StopArgs),
    /// 查看实例日志（无子命令且实例在跑时，默认就是这个）
    Logs(LogsArgs),
    /// 首次配置向导：WebUI 是否绑域名、证书从哪来（申请/自签/下载/引用路径）
    Setup(SetupArgs),
    /// 还原到初始状态（配置 / 快照 / 证书 / 日志），带确认与自动备份
    Restore(RestoreArgs),
    /// 启动一个演示用回显上游（验证转发是否通）
    UpstreamEcho(EchoArgs),
    /// 生成/写入管理面口令（argon2 哈希）
    Passwd(PasswdArgs),
    /// 把当前可执行文件装进 PATH，之后任何目录都能直接敲 optical
    Install(InstallArgs),
    /// 从 release zip 更新二进制：下载 → 校验 → 替换 → 重启实例
    Update(UpdateArgs),
    /// 管理工作面二次验证（离线应急：忘密钥/算法不对时关掉 2FA）
    Totp {
        #[command(subcommand)]
        cmd: TotpCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum TotpCmd {
    /// 关闭二次验证并清掉密钥（不需要登录，直接改配置文件）
    Off,
    /// 显示当前 2FA 状态与算法（不打印密钥）
    Status,
}

#[derive(Args, Debug, Default)]
pub struct UpdateArgs {
    /// release zip 的下载地址（http/https）；也支持本地 zip 路径
    pub url: String,

    /// 要替换的可执行文件（默认：运行中实例的二进制；没有实例时用当前程序）
    #[arg(long, value_name = "PATH")]
    pub bin: Option<PathBuf>,

    /// 只替换文件，不重启实例
    #[arg(long)]
    pub no_restart: bool,
}

#[derive(Args, Debug, Default)]
pub struct InstallArgs {
    /// 安装目录；默认 ~/.local/bin，Windows 为 %LOCALAPPDATA%\Programs\Optical
    #[arg(long, value_name = "DIR")]
    pub dir: Option<PathBuf>,

    /// 只复制文件，不碰 PATH
    #[arg(long)]
    pub no_path: bool,

    /// 目标已存在时覆盖
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug, Default)]
pub struct RunArgs {
    /// 网关监听地址，覆盖 server.listen
    #[arg(short = 'l', long, value_name = "IP:PORT")]
    pub listen: Option<String>,

    /// 管理面 HTTPS 策略：auto | on | off（覆盖 admin.tls）。
    /// 证书出问题时用 `--admin-tls off` 先登进去再说，不用改文件
    #[arg(long, value_name = "auto|on|off")]
    pub admin_tls: Option<String>,

    /// WebUI / REST 监听地址，覆盖 server.admin_listen
    #[arg(long, value_name = "IP:PORT")]
    pub admin_listen: Option<String>,

    /// 默认上游，覆盖 server.default_upstream
    #[arg(short = 'u', long, value_name = "URL")]
    pub upstream: Option<String>,

    /// 请求超时（毫秒），覆盖 server.request_timeout_ms
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,

    /// 日志级别，覆盖 server.log_level
    #[arg(long, value_name = "LEVEL")]
    pub log_level: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// 打印生效配置（TOML）
    Show,
    /// 打印配置文件绝对路径
    Path,
    /// 生成示例配置
    Init {
        /// 已存在时覆盖
        #[arg(long)]
        force: bool,
    },
    /// 校验配置文件
    Validate,
    /// 修改 server 下的单项配置，例如 `config set listen 0.0.0.0:9090`
    Set {
        /// listen | admin-listen | default-upstream | default-upstream-enabled | timeout-ms | log-level
        key: String,
        value: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum RouteCmd {
    /// 列出路由表
    List,
    /// 新增路由（追加到末尾，匹配顺序即显示顺序）
    Add(RouteAddArgs),
    /// 删除路由
    Remove {
        /// 路由名
        name: String,
    },
}

#[derive(Args, Debug)]
pub struct RouteAddArgs {
    /// 路由名（唯一）
    #[arg(long)]
    pub name: String,

    /// 主机匹配：* / *.example.com / 精确域名
    #[arg(long, default_value = "*")]
    pub host: String,

    /// 路径前缀，必须 '/' 开头
    #[arg(long, default_value = "/")]
    pub prefix: String,

    /// 上游地址（与 --backend 二选一）
    #[arg(long, default_value = "")]
    pub upstream: String,

    /// 引用已配置的后端名（与 --backend-group / --upstream 三选一）
    #[arg(long)]
    pub backend: Option<String>,

    /// 引用后端分组名（组内按策略负载均衡）
    #[arg(long)]
    pub backend_group: Option<String>,

    /// 转发时剥离 path_prefix
    #[arg(long)]
    pub strip_prefix: bool,
}

#[derive(Args, Debug, Default)]
pub struct RestoreArgs {
    /// 只重置配置文件（证书、日志、审计都保留）
    #[arg(long)]
    pub config_only: bool,

    /// 连同证书一起删（下次启动重新自签/重新申请）
    #[arg(long)]
    pub with_certs: bool,

    /// 连配置快照与审计日志一起清（真正的"回到刚装好"）
    #[arg(long)]
    pub all: bool,

    /// 不做任何确认，直接执行（脚本用；危险）
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug, Default)]
pub struct LogsArgs {
    /// 显示最后多少行
    #[arg(short = 'n', long, default_value_t = 40, value_name = "N")]
    pub lines: usize,

    /// 持续跟随（等价 tail -f，Ctrl+C 退出）
    #[arg(short = 'f', long)]
    pub follow: bool,

    /// 只输出行数统计等机器可读信息
    #[arg(long)]
    pub json: bool,
}

/// 证书来源
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertSource {
    /// 用 ACME（certbot）向 Let's Encrypt 申请；需要域名 + 公网 80 可达
    Acme,
    /// 自签：域名证书给域名签，IP 证书把 IP 写进 SAN
    SelfSigned,
    /// 从外部 URL 下载 cert/key
    Url,
    /// 引用本机已有文件路径
    Path,
}

#[derive(Args, Debug, Default)]
pub struct SetupArgs {
    /// WebUI 绑定的域名或 IP（留空则只监听地址，不改证书）
    #[arg(long, value_name = "HOST")]
    pub domain: Option<String>,

    /// 证书来源：acme | self-signed | url | path（不给则交互询问）
    #[arg(long, value_name = "KIND")]
    pub cert_source: Option<String>,

    /// cert-source=url 时的证书链地址
    #[arg(long, value_name = "URL")]
    pub cert_url: Option<String>,

    /// cert-source=url 时的私钥地址
    #[arg(long, value_name = "URL")]
    pub key_url: Option<String>,

    /// cert-source=path 时的证书路径
    #[arg(long, value_name = "PATH")]
    pub cert: Option<String>,

    /// cert-source=path 时的私钥路径
    #[arg(long, value_name = "PATH")]
    pub key: Option<String>,

    /// ACME 申请用的邮箱（到期提醒）
    #[arg(long, value_name = "MAIL")]
    pub email: Option<String>,

    /// 关掉 WebUI 的 HTTPS（admin.tls = off），排查"证书相关问题"时用
    #[arg(long)]
    pub no_webui_ssl: bool,

    /// 全部采用默认值，不交互（脚本/CI 用）
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug, Default)]
pub struct StopArgs {
    /// 等多久还没退出就放弃（秒）
    #[arg(long, default_value_t = 30, value_name = "SECS")]
    pub timeout: u64,

    /// 超时后强杀（SIGKILL / taskkill /F），不给排空时间
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug, Default)]
pub struct StartArgs {
    /// 启动参数：等价于 `optical run` 的那些覆盖项，原样透传给子进程
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub run_args: Vec<String>,

    /// 启动后等健康检查通过的最长时间（秒）
    #[arg(long, default_value_t = 15, value_name = "SECS")]
    pub wait: u64,

    /// 已在运行时不报错，直接返回
    #[arg(long)]
    pub if_not_running: bool,
}

#[derive(Args, Debug, Default)]
pub struct StatusArgs {
    /// 直接指定管理面地址（默认从配置文件读取）
    #[arg(long, value_name = "IP:PORT")]
    pub admin: Option<String>,

    /// 输出原始 JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct PasswdArgs {
    /// 明文口令（至少 8 位）；只用于本次计算，不落盘
    pub password: String,

    /// 只打印哈希、不写配置文件（默认会写入并触发热重载）
    #[arg(long)]
    pub print: bool,

    /// 兼容旧参数：以前要写入必须带 --write，现在默认就写入
    #[arg(long, hide = true)]
    pub write: bool,
}

#[derive(Args, Debug)]
pub struct EchoArgs {
    /// 回显服务监听地址
    #[arg(short = 'l', long, default_value = "127.0.0.1:8081")]
    pub listen: String,
}
