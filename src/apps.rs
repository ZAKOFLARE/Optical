//! 动态项目管理：把 Go / PHP / Java / Python / .NET / Node 这类常驻进程纳进来。
//!
//! 和静态站点的区别不是"能不能托管"，而是**谁在跑**：
//! 静态站点是网关自己读文件，动态项目是网关替你拉起一个子进程、
//! 把它的 127.0.0.1:port 映射到域名上，并且负责启停、CORS、日志尾巴。
//!
//! 刻意的取舍：
//! - 不做依赖安装/构建（那是 CI 的事），只负责"跑起来、跑挂了拉起来、能停"；
//! - 不监听端口探测来猜成功，用 `health_path` 主动探一次（可选）；
//! - 日志只留最近 N 行，落盘交给 journald（进程 stdout 直接进 journal）。

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::process::Stdio;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CorsConfig {
    pub enabled: bool,
    /// 允许的来源：`*`、精确 origin，或 `https://*.example.com` 这种通配
    pub origins: Vec<String>,
    pub methods: Vec<String>,
    /// 允许的请求头；留空则回显预检里的 Access-Control-Request-Headers
    pub headers: Vec<String>,
    pub expose: Vec<String>,
    pub credentials: bool,
    pub max_age: u64,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            origins: vec!["*".to_string()],
            methods: vec![
                "GET".into(),
                "POST".into(),
                "PUT".into(),
                "PATCH".into(),
                "DELETE".into(),
                "HEAD".into(),
                "OPTIONS".into(),
            ],
            headers: Vec::new(),
            expose: Vec::new(),
            credentials: false,
            max_age: 600,
        }
    }
}

impl CorsConfig {
    /// 这个来源放不放行。`*` 通配 + credentials 是非法组合（浏览器会直接拒），
    /// 所以开了 credentials 就只认精确/前缀匹配。
    pub fn allows(&self, origin: &str) -> Option<String> {
        if !self.enabled || origin.is_empty() {
            return None;
        }
        if !self.credentials && self.origins.iter().any(|o| o == "*") {
            return Some("*".to_string());
        }
        for pat in &self.origins {
            // 裸 `*` 只在"不要求 credentials"那档处理过；走到这里说明开了 credentials，
            // 而 `*` + credentials 是浏览器明确禁止的组合，不能靠它放行。
            if pat == "*" {
                continue;
            }
            if pat == origin {
                return Some(origin.to_string());
            }
            if let Some(rest) = pat.strip_prefix("*.") {
                // *.example.com 只匹配子域，不匹配裸域。
                // 必须卡在 '.' 边界上：只判 ends_with 的话 notexample.com、
                // evil-example.com 都能过（后缀恰好是 example.com）。
                if let Some(auth) = origin.split("://").nth(1) {
                    let host = auth.split('/').next().unwrap_or(auth);
                    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
                    let rest = rest.to_ascii_lowercase();
                    if host.len() > rest.len() + 1
                        && host.ends_with(&rest)
                        && host.as_bytes()[host.len() - rest.len() - 1] == b'.'
                    {
                        return Some(origin.to_string());
                    }
                }
            }
            if let Some(prefix) = pat.strip_suffix('*') {
                if origin.starts_with(prefix) {
                    return Some(origin.to_string());
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub name: String,
    /// 参与映射；关掉等于把域名从路由表里摘掉
    pub enabled: bool,
    /// 网关启动时自动拉起
    pub autostart: bool,
    /// 跑挂了自动拉起
    pub restart: bool,
    /// go / php / java / python / dotnet / node / custom —— 只用于展示与默认命令推断
    pub kind: String,
    /// 工作目录（相对路径按配置文件所在目录解析）
    pub cwd: String,
    /// 启动命令；留空时按 kind + entry 推断
    pub command: String,
    /// 入口文件/脚本（推断默认命令时用）
    pub entry: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    /// 应用在 127.0.0.1 上的端口
    pub port: u16,
    pub hosts: Vec<String>,
    pub path_prefix: String,
    pub strip_prefix: bool,
    /// 探测路径；空 = 不探
    pub health_path: String,
    pub cors: CorsConfig,
    /// 绕过 WAF：前面挂了其他云厂商 CDN（已做人机/攻击过滤）时，
    /// 网关再做 WAF 评分既收益低又白烧 CPU。true = 这个项目不跑 WAF。
    pub bypass_waf: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            autostart: false,
            restart: true,
            kind: "custom".into(),
            cwd: String::new(),
            command: String::new(),
            entry: String::new(),
            args: Vec::new(),
            env: Vec::new(),
            port: 0,
            hosts: vec!["*".into()],
            path_prefix: "/".into(),
            strip_prefix: false,
            health_path: String::new(),
            cors: CorsConfig::default(),
            bypass_waf: false,
        }
    }
}

impl AppConfig {
    /// 最终要执行的命令行。显式 command 优先；否则按 kind 推断一个"能跑起来"的默认值。
    /// 推断只覆盖最常见的入口，复杂参数一律写 command，避免猜错比不猜更糟。
    pub fn command_line(&self) -> String {
        let mut line = if !self.command.trim().is_empty() {
            self.command.trim().to_string()
        } else {
            let entry = self.entry.trim();
            match self.kind.trim().to_ascii_lowercase().as_str() {
                "python" | "py" => format!("python3 {entry}"),
                "node" | "nodejs" => format!("node {entry}"),
                "php" => format!("php -S 127.0.0.1:{} -t {}", self.port, if entry.is_empty() { "." } else { entry }),
                "java" => format!("java -jar {entry}"),
                "dotnet" | "net" => format!("dotnet {entry}"),
                "go" => {
                    if entry.is_empty() {
                        "./app".to_string()
                    } else {
                        format!("./{entry}")
                    }
                }
                // Rust：没写入口就当 Cargo 项目跑 release；写了 entry 就按二进制路径执行
                // （和 go 一致：./app 或 ./target/release/app）。
                "rust" | "rs" => {
                    if entry.is_empty() {
                        "cargo run --release".to_string()
                    } else {
                        format!("./{entry}")
                    }
                }
                _ => entry.to_string(),
            }
        };
        if !self.args.is_empty() {
            line.push(' ');
            line.push_str(
                &self
                    .args
                    .iter()
                    .map(|a| shell_quote(a))
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
        line
    }

    /// 应用映射到网关上的上游
    pub fn upstream(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

/// 命中哪个动态项目。精确域名优先于 `*`，路径前缀长的优先于短的。
pub fn pick<'a>(apps: &'a [AppConfig], host: &str, path: &str) -> Option<&'a AppConfig> {
    // 每请求热路径：host 不再小写化分配，直接大小写不敏感比较
    let h = host.split(':').next().unwrap_or(host);
    let mut best: Option<&AppConfig> = None;
    for app in apps.iter().filter(|a| a.enabled) {
        let prefix = if app.path_prefix.trim().is_empty() {
            "/"
        } else {
            app.path_prefix.as_str()
        };
        if !path.starts_with(prefix) {
            continue;
        }
        let host_hit = app
            .hosts
            .iter()
            .any(|p| p == "*" || p.split(':').next().unwrap_or(p).eq_ignore_ascii_case(h));
        if !host_hit {
            continue;
        }
        let better = match best {
            None => true,
            Some(b) => {
                let bp = if b.path_prefix.trim().is_empty() { "/" } else { b.path_prefix.as_str() };
                // 精确域名 > 通配；同类型再比前缀长度
                let exact_new = !app.hosts.iter().any(|x| x == "*");
                let exact_old = !b.hosts.iter().any(|x| x == "*");
                (exact_new && !exact_old) || (exact_new == exact_old && prefix.len() > bp.len())
            }
        };
        if better {
            best = Some(app);
        }
    }
    best
}

/// 应用当前是否在跑（用于把"没启动"和"启动失败"区分开）
pub async fn is_running(manager: &AppManager, name: &str) -> bool {
    let mut g = manager.inner.lock().await;
    match g.get_mut(name) {
        Some(rt) => match rt.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        },
        None => false,
    }
}

fn shell_quote(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_alphanumeric() || "-_./:=@".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AppStatus {
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub autostart: bool,
    pub restart: bool,
    pub port: u16,
    pub hosts: Vec<String>,
    pub path_prefix: String,
    pub cors: bool,
    pub command: String,
    pub running: bool,
    pub pid: u32,
    pub started_at: i64,
    /// 最近一次退出码（没退出过就是 None）
    pub last_exit: Option<i32>,
    pub restarts: u64,
    pub logs: Vec<String>,
}

struct Runtime {
    child: Option<tokio::process::Child>,
    pid: u32,
    started_at: i64,
    last_exit: Option<i32>,
    restarts: u64,
    want_running: bool,
    /// 用户主动停过：autostart 不再自动拉起它，直到有人再点一次启动。
    /// 没有这个标记，autostart 应用会"点了停止两秒后又活了"。
    stopped_by_user: bool,
    /// 最近一次自动拉起的时间，用来做退避（防止崩溃循环打满 CPU）
    last_spawn: Option<std::time::Instant>,
    /// 窗口内自动拉起次数；到上限就进入 pause_until
    quick_restarts: u32,
    /// 崩溃循环退避截止时间：在此之前 tick 不再自动拉起
    pause_until: Option<std::time::Instant>,
    logs: VecDeque<String>,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            child: None,
            pid: 0,
            started_at: 0,
            last_exit: None,
            restarts: 0,
            want_running: false,
            stopped_by_user: false,
            last_spawn: None,
            quick_restarts: 0,
            pause_until: None,
            logs: VecDeque::new(),
        }
    }
}

const LOG_LINES: usize = 200;
/// 崩溃循环保护：同一个应用 10 秒内最多自动拉起 3 次
const RESTART_WINDOW_SECS: u64 = 10;
const RESTART_MAX_IN_WINDOW: u64 = 3;

pub struct AppManager {
    inner: Mutex<HashMap<String, Runtime>>,
}

impl Default for AppManager {
    fn default() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }
}

fn now_ms() -> i64 {
    crate::state::now_ms()
}

impl AppManager {
    /// 启动一个应用。已经在跑就直接返回原 pid（幂等，按钮点两下不会起两个进程）。
    pub async fn start(self: &Arc<Self>, app: &AppConfig, base_dir: &std::path::Path) -> anyhow::Result<u32> {
        self.start_with(app, base_dir, true).await
    }

    /// `manual=true` 是用户显式启动（清掉退避状态）；tick 自动拉起传 false，
    /// 否则每次自动重启都把退避计数清零，崩溃循环保护永远触发不了。
    async fn start_with(
        self: &Arc<Self>,
        app: &AppConfig,
        base_dir: &std::path::Path,
        manual: bool,
    ) -> anyhow::Result<u32> {
        let mut g = self.inner.lock().await;
        let rt = g.entry(app.name.clone()).or_default();
        if let Some(child) = rt.child.as_mut() {
            if let Ok(None) = child.try_wait() {
                return Ok(rt.pid);
            }
        }

        let cmd_line = app.command_line();
        if cmd_line.trim().is_empty() {
            anyhow::bail!("{} 没有可执行的命令（command 与 entry 都为空）", app.name);
        }
        let cwd = crate::config::resolve_one(&app.cwd, base_dir);
        if !cwd.as_os_str().is_empty() && !cwd.exists() {
            anyhow::bail!("{} 的工作目录不存在: {}", app.name, cwd.display());
        }

        let mut cmd = if cfg!(windows) {
            let mut c = tokio::process::Command::new("cmd");
            c.arg("/C").arg(&cmd_line);
            c
        } else {
            let mut c = tokio::process::Command::new("sh");
            c.arg("-c").arg(&cmd_line);
            c
        };
        if !cwd.as_os_str().is_empty() {
            cmd.current_dir(&cwd);
        }
        for (k, v) in &app.env {
            cmd.env(k, v);
        }
        // 应用自己也要能拿到端口，省得配置里写两遍
        cmd.env("PORT", app.port.to_string());
        #[cfg(unix)]
        {
            // 独立进程组：停止时按组发信号，sh -c 包着的子命令不会变孤儿
            // （与 DaemonManager::spawn_one 对齐；少了这一句，stop 只杀 sh，
            // 真正在跑的 node/python/java 会 PPID=1 逃逸并继续占端口）
            cmd.process_group(0);
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.kill_on_drop(false);

        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow::anyhow!("{} 启动失败: {e}", app.name))?;
        let pid = child.id().unwrap_or(0);

        // stdout / stderr 各自一条读循环，写进同一个环形缓冲
        let logs = Arc::new(Mutex::new(()));
        drop(logs);
        self.pipe(&app.name, child.stdout.take(), "out");
        self.pipe(&app.name, child.stderr.take(), "err");

        rt.child = Some(child);
        rt.pid = pid;
        rt.started_at = now_ms();
        rt.want_running = true;
        rt.stopped_by_user = false;
        rt.last_spawn = Some(std::time::Instant::now());
        if manual {
            rt.quick_restarts = 0;
            rt.pause_until = None;
        }
        rt.logs
            .push_back(format!("[{}] $ {cmd_line}", short_time(now_ms())));
        trim_logs(&mut rt.logs);
        drop(g);

        tracing::info!(app = %app.name, pid, cmd = %cmd_line, "应用已启动");
        Ok(pid)
    }

    fn pipe(
        self: &Arc<Self>,
        name: &str,
        stream: Option<impl tokio::io::AsyncRead + Unpin + Send + 'static>,
        tag: &'static str,
    ) {
        let Some(stream) = stream else { return };
        let me = self.clone();
        let name = name.to_string();
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let mut lines = tokio::io::BufReader::new(stream).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let level = classify_log_level(tag, &line);
                let mut g = me.inner.lock().await;
                if let Some(rt) = g.get_mut(&name) {
                    rt.logs
                        .push_back(format!("[{}] {level} {line}", short_time(now_ms())));
                    trim_logs(&mut rt.logs);
                }
            }
        });
    }

    /// 停止：按进程组发信号（先 SIGTERM、再 SIGKILL），连同 `sh -c` 拉起的业务进程一起收掉。
    pub async fn stop(&self, name: &str) -> anyhow::Result<bool> {
        let child = {
            let mut g = self.inner.lock().await;
            let Some(rt) = g.get_mut(name) else {
                return Ok(false);
            };
            rt.want_running = false;
            rt.stopped_by_user = true;
            let Some(child) = rt.child.take() else {
                return Ok(false);
            };
            rt.pid = 0;
            rt.logs
                .push_back(format!("[{}] 已停止", short_time(now_ms())));
            trim_logs(&mut rt.logs);
            child
        };
        // 等进程退出期间不持锁：否则一次 stop 会把 status/tick 一起卡 5 秒
        reap_group(child).await;
        Ok(true)
    }

    /// 配置里把应用停用（enabled=false）时收掉进程，但**不**记成用户手动停止：
    /// 这样重新启用后 autostart 还能按配置把它拉起来。
    async fn stop_for_disable(&self, name: &str) {
        let child = {
            let mut g = self.inner.lock().await;
            let Some(rt) = g.get_mut(name) else {
                return;
            };
            rt.want_running = false;
            let Some(child) = rt.child.take() else {
                return;
            };
            rt.pid = 0;
            rt.logs
                .push_back(format!("[{}] 已停用，停止进程", short_time(now_ms())));
            trim_logs(&mut rt.logs);
            child
        };
        reap_group(child).await;
    }

    /// 网关退出前把所有托管应用一起收掉（issue #9 之一）。
    /// `kill_on_drop(false)` 意味着网关一走子进程就成了孤儿并继续占着自己那个端口，
    /// 下次 `systemctl restart` 新进程 bind 同一个端口直接失败——这才是"重启后起不来"
    /// 的真正原因。所以退出链上必须显式 reap，不能指望进程树自己收尾。
    ///
    /// 收尾必须**先全部发信号、再并发等**：串行"杀一个等 5 秒"在有多个应用时
    /// 最坏 N×5 秒，而 docker stop 默认只给 10 秒宽限——第二个应用还没轮到主进程
    /// 就被 SIGKILL，子进程反而全成孤儿，等于把这层修复抵消掉。
    pub async fn shutdown_all(&self) -> usize {
        // 阶段一：持锁只做"摘句柄 + 标记状态"，不做任何等待。
        let mut pending: Vec<(String, tokio::process::Child)> = Vec::new();
        {
            let mut g = self.inner.lock().await;
            for (name, rt) in g.iter_mut() {
                let Some(child) = rt.child.take() else {
                    continue;
                };
                rt.pid = 0;
                rt.want_running = false;
                rt.stopped_by_user = true;
                rt.logs.push_back(format!(
                    "[{}] 网关退出，已随主进程停止",
                    short_time(now_ms())
                ));
                trim_logs(&mut rt.logs);
                pending.push((name.clone(), child));
            }
        }
        let n = pending.len();
        if n == 0 {
            return 0;
        }

        // 阶段二：不持锁并发收尾（按进程组，SIGTERM→5 秒→SIGKILL）。
        // 总耗时取决于最慢的那个而不是总和；必须连组一起收，
        // 否则 sh 退了但业务进程还占着端口，下次启动照样 bind 失败。
        let results = futures_util::future::join_all(pending.into_iter().map(|(name, child)| async move {
            let reaped = reap_group(child).await;
            (name, reaped)
        }))
        .await;
        for (name, reaped) in results {
            if reaped {
                tracing::info!(app = %name, "网关退出，已停止托管应用");
            } else {
                // 连 SIGKILL 都收不掉（D 状态/被杀不掉的内核阻塞），只能记下来
                tracing::error!(app = %name, "托管应用强杀后仍未退出，可能残留占端口");
            }
        }
        n
    }

    pub async fn restart(self: &Arc<Self>, app: &AppConfig, base_dir: &std::path::Path) -> anyhow::Result<u32> {
        self.stop(&app.name).await.ok();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        self.start(app, base_dir).await
    }

    pub async fn status(&self, apps: &[AppConfig]) -> Vec<AppStatus> {
        let mut g = self.inner.lock().await;
        let mut out: Vec<AppStatus> = Vec::new();
        for app in apps {
            let rt = g.entry(app.name.clone()).or_default();
            // 顺手回收已经退出的子进程，别让僵尸挂着
            let mut running = false;
            if let Some(child) = rt.child.as_mut() {
                match child.try_wait() {
                    Ok(None) => running = true,
                    Ok(Some(st)) => {
                        rt.last_exit = st.code();
                        rt.child = None;
                        rt.pid = 0;
                        rt.logs.push_back(format!(
                            "[{}] 退出 code={:?}",
                            short_time(now_ms()),
                            st.code()
                        ));
                        trim_logs(&mut rt.logs);
                    }
                    Err(_) => {}
                }
            }
            out.push(AppStatus {
                name: app.name.clone(),
                kind: app.kind.clone(),
                enabled: app.enabled,
                autostart: app.autostart,
                restart: app.restart,
                port: app.port,
                hosts: app.hosts.clone(),
                path_prefix: app.path_prefix.clone(),
                cors: app.cors.enabled,
                command: app.command_line(),
                running,
                pid: rt.pid,
                started_at: rt.started_at,
                last_exit: rt.last_exit,
                restarts: rt.restarts,
                logs: rt.logs.iter().cloned().collect(),
            });
        }
        out
    }

    /// 自动拉起：启动时 autostart、以及 restart=true 的崩溃拉起都走这里。
    pub async fn supervise(self: &Arc<Self>, apps: &[AppConfig], base_dir: &std::path::Path) {
        for app in apps {
            if !app.enabled || !app.autostart {
                continue;
            }
            let running = {
                let g = self.inner.lock().await;
                g.get(&app.name).map(|r| r.child.is_some()).unwrap_or(false)
            };
            if !running {
                let _ = self.start(app, base_dir).await;
            }
        }
    }

    /// 每个 supervisor tick 调一次：回收已退出的子进程，并按策略重启。
    pub async fn tick(self: &Arc<Self>, apps: &[AppConfig], base_dir: &std::path::Path) {
        let mut to_restart: Vec<String> = Vec::new();
        let mut to_stop: Vec<String> = Vec::new();
        {
            let mut g = self.inner.lock().await;
            for app in apps {
                let Some(rt) = g.get_mut(&app.name) else {
                    continue;
                };
                // 配置里停用的应用：把还在跑的进程收掉，而不是继续跑着占端口；
                // 同时清掉 want_running，避免它崩溃后被后面的 restart 分支再拉起来。
                if !app.enabled {
                    if rt.child.is_some() {
                        to_stop.push(app.name.clone());
                    }
                    rt.want_running = false;
                    continue;
                }
                let Some(child) = rt.child.as_mut() else {
                    // 没在跑有两种成因，处理方式不同：
                    //   1) 崩了 → 只有 restart=true 才拉；
                    //   2) 配置热加载后新增的 autostart 应用（want_running 还没被置位）
                    //      → 也要拉，否则"改了配置却纹丝不动"，只能靠人点一次启动。
                    let crashed = rt.want_running && app.enabled && app.restart;
                    let never_started = app.enabled
                        && app.autostart
                        && !rt.want_running
                        && !rt.stopped_by_user
                        // 启动失败时别每 2 秒重试一次，给 5 秒退避
                        && rt
                            .last_spawn
                            .map(|t| t.elapsed().as_secs() >= 5)
                            .unwrap_or(true);
                    // 崩溃循环退避窗口内不拉
                    let paused = rt
                        .pause_until
                        .map(|t| std::time::Instant::now() < t)
                        .unwrap_or(false);
                    if !paused && (crashed || never_started) {
                        to_restart.push(app.name.clone());
                    }
                    continue;
                };
                match child.try_wait() {
                    Ok(Some(st)) => {
                        rt.last_exit = st.code();
                        rt.child = None;
                        rt.pid = 0;
                        rt.logs.push_back(format!(
                            "[{}] 进程退出 code={:?}",
                            short_time(now_ms()),
                            st.code()
                        ));
                        trim_logs(&mut rt.logs);
                        if rt.want_running && app.enabled && app.restart {
                            // 退避：窗口内反复崩溃就真的暂停 5 秒再拉。
                            // 以前只打了一条"暂停自动拉起一轮"的日志，下一行照样
                            // to_restart.push，等于一句话都没兑现（空操作）。
                            let now = std::time::Instant::now();
                            let too_fast = rt
                                .last_spawn
                                .map(|t| t.elapsed().as_secs() < RESTART_WINDOW_SECS)
                                .unwrap_or(false);
                            rt.quick_restarts = if too_fast {
                                rt.quick_restarts.saturating_add(1)
                            } else {
                                1
                            };
                            if rt.quick_restarts >= RESTART_MAX_IN_WINDOW as u32 {
                                rt.pause_until = Some(now + std::time::Duration::from_secs(5));
                                rt.quick_restarts = 0;
                                rt.logs.push_back(format!(
                                    "[{}] 短时间反复退出，暂停自动拉起 5 秒",
                                    short_time(now_ms())
                                ));
                                trim_logs(&mut rt.logs);
                            } else {
                                to_restart.push(app.name.clone());
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {}
                }
            }
        }
        for name in to_stop {
            self.stop_for_disable(&name).await;
        }
        for name in to_restart {
            if let Some(app) = apps.iter().find(|a| a.name == name) {
                {
                    let mut g = self.inner.lock().await;
                    if let Some(rt) = g.get_mut(&name) {
                        rt.restarts += 1;
                    }
                }
                let _ = self.start_with(app, base_dir, false).await;
            }
        }
    }

    /// 配置里删掉的应用，把进程也一起收掉
    pub async fn reap_removed(&self, apps: &[AppConfig]) {
        let names: Vec<String> = {
            let g = self.inner.lock().await;
            g.keys().cloned().collect()
        };
        for n in names {
            if !apps.iter().any(|a| a.name == n) {
                self.stop(&n).await.ok();
            }
        }
    }
}

// ===================== 单一二进制进程守护（Supervisor 式） =====================
//
// 和上面的"动态项目"共用一套思路（拉起 → 回收 → 按策略重启 → 保留日志尾巴），
// 但刻意不碰端口映射 / 域名 / CORS：这里只回答一个问题——"把这条命令按指定用户、
// 指定份数跑稳"。适合不太复杂的单二进制程序：机器人、定时抓取、内部小服务。
//
// 和 Supervisor 对齐的几件事：
// - `user`：以哪个系统用户身份跑（留空 = 当前用户；非 root 切不了别人）；
// - `numprocs`：同时跑几份，每份通过环境变量 `PROCESS_NUM`（0 起）区分；
// - `env`：KEY=VALUE 列表，原样注入子进程；
// - `autorestart` / `autostart`：异常退出要不要拉、网关启动时要不要自启。

/// 单个守护最多允许的进程份数：再多就该上编排器了，不该由网关背
pub const MAX_DAEMON_PROCS: u32 = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonConfig {
    pub name: String,
    /// 启动用户；留空 = 当前进程用户。Unix 生效，Windows 忽略
    pub user: String,
    /// 运行目录（相对路径按配置文件所在目录解析）；留空 = 配置文件所在目录
    pub cwd: String,
    /// 启动命令（整条交给系统 shell 执行：sh -c / cmd /C）
    pub command: String,
    /// 同时运行的份数，1..=64；多份时每份拿到 PROCESS_NUM=0..n-1
    pub numprocs: u32,
    /// 环境变量（KEY, VALUE）
    pub env: Vec<(String, String)>,
    /// 程序异常退出后是否自动重启
    pub restart: bool,
    /// 网关启动后是否自动启动
    pub autostart: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            user: String::new(),
            cwd: String::new(),
            command: String::new(),
            numprocs: 1,
            env: Vec::new(),
            restart: true,
            autostart: true,
        }
    }
}

impl DaemonConfig {
    /// 实际生效的份数：0/乱填按 1，超上限截断。校验层已经拦过，
    /// 这里兜底保证手改配置也起不出 1000 个进程。
    pub fn procs(&self) -> usize {
        self.numprocs.clamp(1, MAX_DAEMON_PROCS) as usize
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DaemonStatus {
    pub name: String,
    pub user: String,
    pub cwd: String,
    pub command: String,
    pub numprocs: u32,
    pub autostart: bool,
    pub restart: bool,
    pub running: bool,
    pub running_count: u32,
    /// 第一个存活实例的 pid（没有则为 0）
    pub pid: u32,
    pub pids: Vec<u32>,
    pub started_at: i64,
    pub last_exit: Option<i32>,
    pub restarts: u64,
    pub logs: Vec<String>,
}

/// 用户解析结果。非 Unix 上用户切换不可用，统一返回 None（忽略该字段）。
#[cfg(unix)]
#[derive(Debug, Clone)]
struct UserIdent {
    name: String,
    uid: u32,
    gid: u32,
    home: Option<String>,
}

#[cfg(not(unix))]
#[derive(Debug, Clone)]
struct UserIdent;

#[cfg(unix)]
fn validate_user(user: &str) -> anyhow::Result<Option<UserIdent>> {
    use std::ffi::{CStr, CString};
    let name = user.trim();
    if name.is_empty() {
        return Ok(None);
    }
    let c = CString::new(name).map_err(|_| anyhow::anyhow!("启动用户不合法（包含 NUL）: {name}"))?;
    let mut buf = vec![0u8; 4096];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwnam_r(
            c.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut res,
        )
    };
    if rc != 0 || res.is_null() {
        anyhow::bail!("启动用户不存在: {name}");
    }
    let home = unsafe { CStr::from_ptr(pwd.pw_dir) }
        .to_string_lossy()
        .into_owned();
    Ok(Some(UserIdent {
        name: name.to_string(),
        uid: pwd.pw_uid,
        gid: pwd.pw_gid,
        home: if home.is_empty() { None } else { Some(home) },
    }))
}

#[cfg(not(unix))]
fn validate_user(_user: &str) -> anyhow::Result<Option<UserIdent>> {
    Ok(None)
}

/// 终止一个子进程（Unix 上按进程组发信号），返回是否确认收干净。
///
/// 为什么按组：命令是交给 `sh -c` 执行的，`cd x && ./bin` 这种复合命令里
/// 直接子进程是 sh，只杀 sh 会把真正的业务进程留成孤儿、继续占着端口。
/// 每份进程在 spawn 时都进了自己的进程组（pgid = 子进程 pid），
/// 这里先 SIGTERM 给 5 秒体面退出，再 SIGKILL 兜底。
///
/// 判据必须看**整个进程组是否消失**而不是 `child.wait()`：sh 可能先退出，
/// 组里的业务进程还活着（甚至忽略 SIGTERM），此时直接返回就把它留成了 PPID=1
/// 的孤儿——这正是"停用/删除动态项目后进程还在跑"的根因。
async fn reap_group(mut child: tokio::process::Child) -> bool {
    #[cfg(unix)]
    let pid = child.id().unwrap_or(0);
    #[cfg(not(unix))]
    let pid = 0u32;
    let _ = pid;

    #[cfg(unix)]
    if pid > 0 {
        unsafe {
            libc::kill(-(pid as i32), libc::SIGTERM);
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            // 先收掉直接子进程（僵尸留在组里会让 kill(-pgid, 0) 一直命中）
            let _ = child.try_wait();
            if !group_alive(pid) {
                let _ = child.try_wait();
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
        let kill_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let _ = child.try_wait();
            if !group_alive(pid) {
                let _ = child.try_wait();
                return true;
            }
            if tokio::time::Instant::now() >= kill_deadline {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    // 非 Unix 或拿不到 pid：退回只杀直接子进程
    let _ = child.start_kill();
    let exited = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
        .await
        .is_ok();
    if exited {
        return true;
    }
    let _ = child.start_kill();
    tokio::time::timeout(std::time::Duration::from_secs(2), child.wait())
        .await
        .is_ok()
}

/// 进程组里是否还有进程。`kill(-pgid, 0)` 返回 0 表示有；EPERM 也说明存在（只是无权限）。
#[cfg(unix)]
fn group_alive(pid: u32) -> bool {
    let rc = unsafe { libc::kill(-(pid as i32), 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

struct DaemonRuntime {
    /// 按槽位存：`insts.len()` 通常等于配置里的 numprocs，退出后槽位置 None 等补位
    insts: Vec<Option<tokio::process::Child>>,
    started_at: i64,
    last_exit: Option<i32>,
    restarts: u64,
    want_running: bool,
    stopped_by_user: bool,
    last_spawn: Option<std::time::Instant>,
    quick_restarts: u32,
    pause_until: Option<std::time::Instant>,
    logs: VecDeque<String>,
}

impl Default for DaemonRuntime {
    fn default() -> Self {
        Self {
            insts: Vec::new(),
            started_at: 0,
            last_exit: None,
            restarts: 0,
            want_running: false,
            stopped_by_user: false,
            last_spawn: None,
            quick_restarts: 0,
            pause_until: None,
            logs: VecDeque::new(),
        }
    }
}

pub struct DaemonManager {
    inner: Mutex<HashMap<String, DaemonRuntime>>,
}

impl Default for DaemonManager {
    fn default() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }
}

impl DaemonManager {
    fn spawn_one(
        self: &Arc<Self>,
        d: &DaemonConfig,
        cwd: &std::path::Path,
        ident: Option<&UserIdent>,
        idx: u32,
        n: usize,
    ) -> anyhow::Result<tokio::process::Child> {
        let cmd_line = d.command.trim();
        let mut cmd = if cfg!(windows) {
            let mut c = tokio::process::Command::new("cmd");
            c.arg("/C").arg(cmd_line);
            c
        } else {
            let mut c = tokio::process::Command::new("sh");
            c.arg("-c").arg(cmd_line);
            c
        };
        if !cwd.as_os_str().is_empty() {
            cmd.current_dir(cwd);
        }
        for (k, v) in &d.env {
            cmd.env(k, v);
        }
        // 多份进程靠这两个变量区分：应用自己按 PROCESS_NUM 选端口/分片
        cmd.env("PROCESS_NUM", idx.to_string());
        cmd.env("PROCESS_COUNT", n.to_string());
        #[cfg(unix)]
        {
            if let Some(u) = ident {
                cmd.env("USER", &u.name);
                cmd.env("LOGNAME", &u.name);
                if let Some(home) = &u.home {
                    cmd.env("HOME", home);
                }
                let euid = unsafe { libc::geteuid() };
                if u.uid != euid {
                    if euid != 0 {
                        anyhow::bail!("启动用户 {} 需要 root 权限（当前 euid={euid}）", u.name);
                    }
                    let name_c = std::ffi::CString::new(u.name.as_str())
                        .map_err(|_| anyhow::anyhow!("启动用户不合法: {}", u.name))?;
                    let uid = u.uid;
                    let gid = u.gid;
                    // 只靠 CommandExt::uid/gid 只会改 uid/gid，附属组还是 root 的
                    // （initgroups 没跑）：子进程照样留在 root/wheel 组里，降权不完整。
                    // 在同一个 pre_exec 里先 initgroups 再 setgid/setuid，顺序和失败都可见。
                    unsafe {
                        cmd.pre_exec(move || {
                            if libc::initgroups(name_c.as_ptr(), gid as libc::gid_t) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            if libc::setgid(gid as libc::gid_t) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            if libc::setuid(uid as libc::uid_t) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            Ok(())
                        });
                    }
                }
            }
            // 独立进程组：停止时按组发信号，sh -c 包着的子命令不会变孤儿
            cmd.process_group(0);
        }
        #[cfg(not(unix))]
        let _ = ident;
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.kill_on_drop(false);
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow::anyhow!("{} 启动失败: {e}", d.name))?;
        let (otag, etag) = if n > 1 {
            (format!("out#{idx}"), format!("err#{idx}"))
        } else {
            ("out".to_string(), "err".to_string())
        };
        self.pipe(&d.name, child.stdout.take(), otag);
        self.pipe(&d.name, child.stderr.take(), etag);
        Ok(child)
    }

    fn pipe(
        self: &Arc<Self>,
        name: &str,
        stream: Option<impl tokio::io::AsyncRead + Unpin + Send + 'static>,
        tag: String,
    ) {
        let Some(stream) = stream else { return };
        let me = self.clone();
        let name = name.to_string();
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let mut lines = tokio::io::BufReader::new(stream).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                // 守护标签形如 out / err / out#0 / err#0：级别按内容判定，番号后缀保留
                let (base, suffix) = match tag.split_once('#') {
                    Some((b, s)) => (b, format!("#{s}")),
                    None => (tag.as_str(), String::new()),
                };
                let level = classify_log_level(base, &line);
                let shown = format!("{level}{suffix}");
                let mut g = me.inner.lock().await;
                if let Some(rt) = g.get_mut(&name) {
                    rt.logs
                        .push_back(format!("[{}] {shown} {line}", short_time(now_ms())));
                    trim_logs(&mut rt.logs);
                }
            }
        });
    }

    /// 启动（或补齐）一个守护的全部进程。已经活着的槽位不重复拉起。
    pub async fn start(
        self: &Arc<Self>,
        d: &DaemonConfig,
        base_dir: &std::path::Path,
    ) -> anyhow::Result<u32> {
        // 校验全放在锁外：起了一半才发现目录/用户不对，会留下没人认领的半套进程
        let cmd_line = d.command.trim().to_string();
        if cmd_line.is_empty() {
            anyhow::bail!("{} 没有启动命令", d.name);
        }
        let cwd = crate::config::resolve_one(&d.cwd, base_dir);
        if !cwd.as_os_str().is_empty() && !cwd.exists() {
            anyhow::bail!("{} 的运行目录不存在: {}", d.name, cwd.display());
        }
        let ident = validate_user(&d.user)?;
        let n = d.procs();

        let mut g = self.inner.lock().await;
        let rt = g.entry(d.name.clone()).or_default();
        let mut stale: Vec<tokio::process::Child> = Vec::new();
        if rt.insts.len() > n {
            stale.extend(rt.insts.drain(n..).flatten());
        }
        rt.insts.resize_with(n, || None);
        rt.pause_until = None;
        rt.quick_restarts = 0;
        let mut first_pid = 0;
        for i in 0..n {
            if let Some(child) = rt.insts[i].as_mut() {
                if let Ok(None) = child.try_wait() {
                    if first_pid == 0 {
                        first_pid = child.id().unwrap_or(0);
                    }
                    continue;
                }
                rt.insts[i] = None;
            }
            match self.spawn_one(d, &cwd, ident.as_ref(), i as u32, n) {
                Ok(child) => {
                    if first_pid == 0 {
                        first_pid = child.id().unwrap_or(0);
                    }
                    rt.insts[i] = Some(child);
                }
                Err(e) => {
                    rt.want_running = true;
                    rt.started_at = now_ms();
                    rt.logs
                        .push_back(format!("[{}] 拉起失败: {e}", short_time(now_ms())));
                    trim_logs(&mut rt.logs);
                    drop(g);
                    futures_util::future::join_all(stale.into_iter().map(reap_group)).await;
                    return Err(e);
                }
            }
        }
        rt.want_running = true;
        rt.stopped_by_user = false;
        rt.started_at = now_ms();
        rt.last_spawn = Some(std::time::Instant::now());
        rt.logs.push_back(format!(
            "[{}] $ {}{}",
            short_time(now_ms()),
            cmd_line,
            if n > 1 { format!(" ×{n}") } else { String::new() }
        ));
        trim_logs(&mut rt.logs);
        drop(g);
        futures_util::future::join_all(stale.into_iter().map(reap_group)).await;
        tracing::info!(daemon = %d.name, procs = n, pid = first_pid, cmd = %cmd_line, "守护进程已启动");
        Ok(first_pid)
    }

    pub async fn stop(&self, name: &str) -> anyhow::Result<bool> {
        let kids: Vec<tokio::process::Child> = {
            let mut g = self.inner.lock().await;
            let Some(rt) = g.get_mut(name) else {
                return Ok(false);
            };
            rt.want_running = false;
            rt.stopped_by_user = true;
            rt.pause_until = None;
            let had = rt.insts.iter().any(|x| x.is_some());
            let kids: Vec<_> = rt.insts.drain(..).flatten().collect();
            rt.logs
                .push_back(format!("[{}] 已停止", short_time(now_ms())));
            trim_logs(&mut rt.logs);
            if !had {
                return Ok(false);
            }
            kids
        };
        futures_util::future::join_all(kids.into_iter().map(reap_group)).await;
        Ok(true)
    }

    pub async fn restart(
        self: &Arc<Self>,
        d: &DaemonConfig,
        base_dir: &std::path::Path,
    ) -> anyhow::Result<u32> {
        self.stop(&d.name).await.ok();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        self.start(d, base_dir).await
    }

    pub async fn status(&self, ds: &[DaemonConfig]) -> Vec<DaemonStatus> {
        let mut g = self.inner.lock().await;
        let mut out = Vec::new();
        for d in ds {
            let n = d.procs();
            let rt = g.entry(d.name.clone()).or_default();
            let mut pids: Vec<u32> = Vec::new();
            for idx in 0..rt.insts.len() {
                let Some(child) = rt.insts[idx].as_mut() else {
                    continue;
                };
                match child.try_wait() {
                    Ok(None) => {
                        if let Some(p) = child.id() {
                            pids.push(p);
                        }
                    }
                    Ok(Some(st)) => {
                        rt.last_exit = st.code();
                        rt.insts[idx] = None;
                        rt.logs.push_back(format!(
                            "[{}] {}{}进程退出 code={:?}",
                            short_time(now_ms()),
                            if n > 1 { format!("#{idx} ") } else { String::new() },
                            "",
                            st.code()
                        ));
                        trim_logs(&mut rt.logs);
                    }
                    Err(_) => {}
                }
            }
            let running_count = pids.len() as u32;
            out.push(DaemonStatus {
                name: d.name.clone(),
                user: d.user.clone(),
                cwd: d.cwd.clone(),
                command: d.command.clone(),
                numprocs: n as u32,
                autostart: d.autostart,
                restart: d.restart,
                running: running_count > 0,
                running_count,
                pid: pids.first().copied().unwrap_or(0),
                pids,
                started_at: rt.started_at,
                last_exit: rt.last_exit,
                restarts: rt.restarts,
                logs: rt.logs.iter().cloned().collect(),
            });
        }
        out
    }

    /// 启动时按 autostart 拉一轮（和 AppManager::supervise 同一个角色）
    pub async fn supervise(self: &Arc<Self>, ds: &[DaemonConfig], base_dir: &std::path::Path) {
        for d in ds {
            if !d.autostart {
                continue;
            }
            let need = {
                let g = self.inner.lock().await;
                match g.get(&d.name) {
                    Some(rt) => {
                        !rt.want_running
                            && !rt.stopped_by_user
                            && rt.insts.iter().all(|x| x.is_none())
                    }
                    None => true,
                }
            };
            if need {
                if let Err(e) = self.start(d, base_dir).await {
                    tracing::warn!(daemon = %d.name, error = %e, "守护进程自启失败");
                }
            }
        }
    }

    /// 每 2 秒一次：回收退出的实例，按份数补齐/收缩，崩溃按策略补位。
    pub async fn tick(self: &Arc<Self>, ds: &[DaemonConfig], base_dir: &std::path::Path) {
        let mut kill: Vec<tokio::process::Child> = Vec::new();
        let mut respawn: Vec<(String, usize)> = Vec::new();
        {
            let mut g = self.inner.lock().await;
            for d in ds {
                let n = d.procs();
                // 用 entry 而不是 get_mut：配置热加载新加的守护还没有运行时条目，
                // 直接跳过的话 autostart 永远不会生效——只能靠人进页面点一次启动
                // （status 被调用时才顺手建条目，等于自启取决于有没有人打开页面）。
                let rt = g.entry(d.name.clone()).or_default();
                // 配置把份数改小了：多出来的槽位摘掉，锁外统一终止
                if rt.insts.len() > n {
                    kill.extend(rt.insts.drain(n..).flatten());
                }
                rt.insts.resize_with(n, || None);
                let now = std::time::Instant::now();
                let paused = rt.pause_until.map(|t| now < t).unwrap_or(false);
                for idx in 0..n {
                    if let Some(child) = rt.insts[idx].as_mut() {
                        match child.try_wait() {
                            Ok(Some(st)) => {
                                rt.last_exit = st.code();
                                rt.insts[idx] = None;
                                rt.logs.push_back(format!(
                                    "[{}] {}{}进程退出 code={:?}",
                                    short_time(now_ms()),
                                    if n > 1 { format!("#{idx} ") } else { String::new() },
                                    "",
                                    st.code()
                                ));
                                trim_logs(&mut rt.logs);
                            }
                            Ok(None) => continue,
                            Err(_) => continue,
                        }
                    }
                    // 走到这里说明槽位空着（刚退出或从未拉起）
                    if !(rt.want_running && d.restart) || paused {
                        continue;
                    }
                    let too_fast = rt
                        .last_spawn
                        .map(|t| t.elapsed().as_secs() < RESTART_WINDOW_SECS)
                        .unwrap_or(false);
                    if too_fast && rt.quick_restarts >= RESTART_MAX_IN_WINDOW as u32 {
                        rt.pause_until = Some(now + std::time::Duration::from_secs(5));
                        rt.quick_restarts = 0;
                        rt.logs.push_back(format!(
                            "[{}] 短时间反复退出，暂停自动拉起 5 秒",
                            short_time(now_ms())
                        ));
                        trim_logs(&mut rt.logs);
                        break;
                    }
                    respawn.push((d.name.clone(), idx));
                }
                // 配置热加载后新加的 autostart 守护：还没人点过启动，也要拉起来
                if !rt.want_running
                    && d.autostart
                    && !rt.stopped_by_user
                    && rt.insts.iter().all(|x| x.is_none())
                    && !d.command.trim().is_empty()
                    && rt
                        .last_spawn
                        .map(|t| t.elapsed().as_secs() >= 5)
                        .unwrap_or(true)
                {
                    respawn.push((d.name.clone(), usize::MAX));
                }
            }
        }
        futures_util::future::join_all(kill.into_iter().map(reap_group)).await;

        // 同一守护整组拉起（idx == usize::MAX 表示走 start），其余按槽位补位
        let mut whole: Vec<String> = Vec::new();
        for (name, idx) in &respawn {
            if *idx == usize::MAX && !whole.contains(name) {
                whole.push(name.clone());
            }
        }
        for name in whole {
            if let Some(d) = ds.iter().find(|x| x.name == name) {
                if let Err(e) = self.start(d, base_dir).await {
                    tracing::warn!(daemon = %d.name, error = %e, "守护进程自动拉起失败");
                    let mut g = self.inner.lock().await;
                    if let Some(rt) = g.get_mut(&name) {
                        rt.logs.push_back(format!(
                            "[{}] 自动拉起失败: {e}",
                            short_time(now_ms())
                        ));
                        trim_logs(&mut rt.logs);
                    }
                }
            }
        }

        for (name, idx) in &respawn {
            let idx = *idx;
            if idx == usize::MAX {
                continue;
            }
            let Some(d) = ds.iter().find(|x| &x.name == name) else {
                continue;
            };
            // 拉起前再确认一次：等待期间可能被用户点了停止
            {
                let g = self.inner.lock().await;
                match g.get(name) {
                    Some(rt) => {
                        if !rt.want_running || rt.insts.len() <= idx || rt.insts[idx].is_some() {
                            continue;
                        }
                    }
                    None => continue,
                }
            }
            let cwd = crate::config::resolve_one(&d.cwd, base_dir);
            let ident = match validate_user(&d.user) {
                Ok(v) => v,
                Err(e) => {
                    let mut g = self.inner.lock().await;
                    if let Some(rt) = g.get_mut(name) {
                        rt.logs.push_back(format!(
                            "[{}] 自动拉起失败: {e}",
                            short_time(now_ms())
                        ));
                        trim_logs(&mut rt.logs);
                    }
                    continue;
                }
            };
            let n = d.procs();
            let child = self.spawn_one(d, &cwd, ident.as_ref(), idx as u32, n);
            let mut g = self.inner.lock().await;
            let Some(rt) = g.get_mut(name) else {
                drop(g);
                if let Ok(c) = child {
                    reap_group(c).await;
                }
                continue;
            };
            match child {
                Ok(c) => {
                    if !rt.want_running {
                        // 等待期间用户点了停止：不能塞回去，否则就是"点了停止又活了"
                        drop(g);
                        reap_group(c).await;
                        continue;
                    }
                    if rt.insts.len() < n {
                        rt.insts.resize_with(n, || None);
                    }
                    rt.insts[idx] = Some(c);
                    rt.restarts += 1;
                    let fast = rt
                        .last_spawn
                        .map(|t| t.elapsed().as_secs() < RESTART_WINDOW_SECS)
                        .unwrap_or(false);
                    rt.quick_restarts = if fast { rt.quick_restarts + 1 } else { 1 };
                    rt.last_spawn = Some(std::time::Instant::now());
                    if rt.started_at == 0 {
                        rt.started_at = now_ms();
                    }
                }
                Err(e) => {
                    rt.logs.push_back(format!(
                        "[{}] 自动拉起失败: {e}",
                        short_time(now_ms())
                    ));
                    trim_logs(&mut rt.logs);
                }
            }
        }
    }

    /// 配置里删掉的守护，把它的进程也一起收掉
    pub async fn reap_removed(&self, ds: &[DaemonConfig]) {
        let names: Vec<String> = {
            let g = self.inner.lock().await;
            g.keys().cloned().collect()
        };
        for n in names {
            if !ds.iter().any(|d| d.name == n) {
                let _ = self.stop(&n).await;
            }
        }
    }

    /// 网关退出前把全部守护进程收掉（与 AppManager::shutdown_all 对齐）
    pub async fn shutdown_all(&self) -> usize {
        let mut pending: Vec<tokio::process::Child> = Vec::new();
        {
            let mut g = self.inner.lock().await;
            for rt in g.values_mut() {
                rt.want_running = false;
                rt.stopped_by_user = true;
                rt.pause_until = None;
                let had = rt.insts.iter().any(|x| x.is_some());
                pending.extend(rt.insts.drain(..).flatten());
                if had {
                    rt.logs.push_back(format!(
                        "[{}] 网关退出，已随主进程停止",
                        short_time(now_ms())
                    ));
                    trim_logs(&mut rt.logs);
                }
            }
        }
        let n = pending.len();
        if n == 0 {
            return 0;
        }
        futures_util::future::join_all(pending.into_iter().map(reap_group)).await;
        n
    }
}

fn trim_logs(q: &mut VecDeque<String>) {
    while q.len() > LOG_LINES {
        q.pop_front();
    }
}

/// 推断一行日志的级别标签：`err` / `warn` / `dbg` / `out`。
///
/// 之前直接拿"这行是从哪个流读到的"当类型（stdout=out、stderr=err），
/// 但大量运行时把**正常日志**写在 stderr（Go `log` 默认、Python logging 默认、
/// 多数 Java 框架），结果界面上几乎每一行都被标成 `err`——这就是用户反馈的
/// "日志类型默认返回 err"。现在按内容识别显式级别，识别不出来一律 `out`；
/// 流的来源只作为兜底参考，不再直接当成错误。
fn classify_log_level(stream: &str, line: &str) -> &'static str {
    let lower = line.to_ascii_lowercase();
    // 按空白/标点切词（保留下划线），避免 "error_rate" 之类标识符误伤，
    // 同时保留 "ERROR:"、"level=error" 这种前缀/键值写法
    let word = |w: &str| {
        lower
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|p| p == w)
    };
    if word("fatal")
        || word("panic")
        || word("critical")
        || word("error")
        || word("exception")
        || word("failed")
        || word("failure")
        || lower.contains("traceback (most recent call last)")
        || lower.contains("segmentation fault")
        || lower.contains("permission denied")
        || lower.contains("connection refused")
        || lower.contains("no such file")
    {
        return "err";
    }
    if word("warn") || word("warning") {
        return "warn";
    }
    if word("debug") || word("trace") || word("dbg") {
        return "dbg";
    }
    // 没识别出级别：stdout/stderr 都是普通输出，默认 out 而不是 err
    let _ = stream;
    "out"
}

fn short_time(ms: i64) -> String {
    let secs = (ms / 1000) % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_level_is_inferred_from_content_not_stream() {
        // 普通输出（哪怕来自 stderr，Go log / Python logging 默认都写 stderr）不能算 err
        assert_eq!(classify_log_level("err", "2026/12/20 listening on :8080"), "out");
        assert_eq!(classify_log_level("out", "INFO: Uvicorn running on http://127.0.0.1:8000"), "out");
        // 显式级别按内容识别
        assert_eq!(classify_log_level("out", "ERROR: database connection failed"), "err");
        assert_eq!(classify_log_level("err", "panic: runtime error"), "err");
        assert_eq!(classify_log_level("out", "WARN slow request 1200ms"), "warn");
        assert_eq!(classify_log_level("out", "DEBUG cache miss key=x"), "dbg");
        assert_eq!(
            classify_log_level("err", "Traceback (most recent call last):"),
            "err"
        );
        // 避免把普通单词里的子串当级别
        assert_eq!(classify_log_level("out", "error_rate=0.01 report"), "out");
    }

    #[test]
    fn command_line_prefers_explicit_and_quotes_args() {
        let mut a = AppConfig {
            command: "uvicorn app:app".into(),
            ..Default::default()
        };
        a.args = vec!["--host 0.0.0.0".into()];
        assert_eq!(a.command_line(), "uvicorn app:app '--host 0.0.0.0'");
    }

    #[test]
    fn command_line_infers_per_runtime() {
        let mut a = AppConfig {
            kind: "python".into(),
            entry: "main.py".into(),
            ..Default::default()
        };
        assert_eq!(a.command_line(), "python3 main.py");
        a.kind = "php".into();
        a.port = 9000;
        a.entry = "public".into();
        assert_eq!(a.command_line(), "php -S 127.0.0.1:9000 -t public");
        a.kind = "node".into();
        a.entry = "server.js".into();
        assert_eq!(a.command_line(), "node server.js");
        // Rust：空入口跑 cargo，写了入口按二进制路径
        a.kind = "rust".into();
        a.entry = "".into();
        assert_eq!(a.command_line(), "cargo run --release");
        a.entry = "target/release/bot".into();
        assert_eq!(a.command_line(), "./target/release/bot");
    }

    #[tokio::test]
    async fn crash_loop_enters_backoff_pause() {
        // 崩溃循环保护必须真的暂停：以前只打日志不拦截，tick 照样每轮拉起
        let mgr = Arc::new(AppManager::default());
        let app = AppConfig {
            name: "crashy".into(),
            enabled: true,
            autostart: false,
            restart: true,
            command: "exit 1".into(),
            ..Default::default()
        };
        let base = std::env::temp_dir();
        mgr.start(&app, &base).await.unwrap();
        let mut saw_pause = false;
        for _ in 0..8 {
            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            mgr.tick(std::slice::from_ref(&app), &base).await;
            let g = mgr.inner.lock().await;
            if g.get("crashy").and_then(|rt| rt.pause_until).is_some() {
                saw_pause = true;
                break;
            }
        }
        assert!(saw_pause, "崩溃循环应进入退避暂停，而不是每 tick 都拉起");
        let _ = mgr.stop("crashy").await;
    }

    #[test]
    fn cors_wildcard_and_credentials_never_mix() {
        let mut c = CorsConfig {
            enabled: true,
            credentials: true,
            ..Default::default()
        };
        // 开了 credentials，`*` 不能回显成 *（浏览器会拒）
        assert_eq!(c.allows("https://a.example.com"), None);
        c.origins = vec!["https://a.example.com".into()];
        assert_eq!(
            c.allows("https://a.example.com"),
            Some("https://a.example.com".to_string())
        );

        let open = CorsConfig {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(open.allows("https://b.example.com"), Some("*".to_string()));
    }

    #[test]
    fn cors_subdomain_pattern_does_not_match_bare_domain() {
        let c = CorsConfig {
            enabled: true,
            origins: vec!["*.example.com".into()],
            ..Default::default()
        };
        assert_eq!(
            c.allows("https://api.example.com"),
            Some("https://api.example.com".to_string())
        );
        assert_eq!(c.allows("https://example.com"), None);
        // 后缀伪装必须被 '.' 边界挡住
        assert_eq!(c.allows("https://notexample.com"), None);
        assert_eq!(c.allows("https://evil-example.com"), None);
        assert_eq!(c.allows("https://a.b.example.com:8443"), Some("https://a.b.example.com:8443".to_string()));
    }

    #[test]
    fn upstream_is_loopback_port() {
        let a = AppConfig {
            port: 8081,
            ..Default::default()
        };
        assert_eq!(a.upstream(), "http://127.0.0.1:8081");
    }

    #[test]
    fn daemon_defaults_and_procs_clamp() {
        let d: DaemonConfig = serde_json::from_str(r#"{"name":"bot","command":"/opt/bot"}"#).unwrap();
        assert_eq!(d.procs(), 1);
        assert!(d.restart && d.autostart);
        assert!(d.user.is_empty() && d.cwd.is_empty() && d.env.is_empty());
        // 手改配置写 0 或 999 也不能真起 0 个 / 999 个进程
        assert_eq!(DaemonConfig { numprocs: 0, ..Default::default() }.procs(), 1);
        assert_eq!(
            DaemonConfig { numprocs: 999, ..Default::default() }.procs(),
            MAX_DAEMON_PROCS as usize
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn app_stop_kills_whole_process_group() {
        let base = std::env::temp_dir();
        let app = AppConfig {
            name: "optical-test-app-pg".into(),
            // `sleep 30; true` 让 sh 不会 exec 优化掉自己：sh 是父、sleep 是孙进程。
            // 只杀 sh 时 sleep 会变成 PPID=1 的孤儿继续活着（用户反馈的那个 bug）。
            command: "sleep 30; true".into(),
            autostart: false,
            ..Default::default()
        };
        let m = Arc::new(AppManager::default());
        let pid = m.start(&app, &base).await.expect("app should start");
        assert!(pid > 0);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(m.stop(&app.name).await.unwrap());
        assert!(
            !group_alive(pid),
            "stop 后整个进程组都应消失（含 sh 拉起的孙进程）"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn disabled_app_is_stopped_and_not_restarted() {
        let base = std::env::temp_dir();
        let mut app = AppConfig {
            name: "optical-test-app-disable".into(),
            command: "sleep 30; true".into(),
            autostart: false,
            restart: true,
            ..Default::default()
        };
        let m = Arc::new(AppManager::default());
        let pid = m.start(&app, &base).await.expect("app should start");
        app.enabled = false;
        m.tick(&[app.clone()], &base).await;
        let st = m.status(&[app.clone()]).await;
        assert!(!st[0].running, "停用后进程应被收掉");
        assert!(!group_alive(pid), "停用后进程组不应残留");
        // 再 tick 一轮也不该被 restart 分支拉起来
        m.tick(&[app.clone()], &base).await;
        let st = m.status(&[app.clone()]).await;
        assert!(!st[0].running, "停用的应用不应被自动拉起");
    }

    #[tokio::test]
    async fn daemon_starts_numprocs_instances_and_stops() {
        let base = std::env::temp_dir();
        let d = DaemonConfig {
            name: "optical-test-daemon".into(),
            command: if cfg!(windows) {
                "ping -n 30 127.0.0.1 >nul".into()
            } else {
                "sleep 30".into()
            },
            numprocs: 2,
            autostart: false,
            ..Default::default()
        };
        let m = Arc::new(DaemonManager::default());
        let pid = m.start(&d, &base).await.expect("daemon should start");
        assert!(pid > 0);
        let st = m.status(&[d.clone()]).await;
        assert_eq!(st[0].running_count, 2, "should run exactly numprocs instances");
        assert!(st[0].running);
        assert!(m.stop(&d.name).await.unwrap());
        let st = m.status(&[d.clone()]).await;
        assert!(!st[0].running);
        assert_eq!(st[0].running_count, 0);
    }
}
