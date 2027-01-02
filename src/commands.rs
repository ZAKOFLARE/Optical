//! 子命令实现。
//!
//! 约定：CLI 的写操作 = 改同一份 TOML + 尽力通知运行中的实例立即重载
//! （通知失败也无所谓，进程内的 mtime 轮询 1s 内一定会捡到）。
//!
//! 管理面开了认证之后，CLI 用进程启动时写下的本地令牌（0600）访问 API，
//! 不是靠"回环免登录"这种口子。

use crate::cli::{ConfigCmd, RouteCmd, StatusArgs};
use crate::config::{Config, Overrides};
use crate::state::{spawn_sampler, spawn_watcher, AppState};
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use crate::body::BodyExt;
use http::Request;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub fn init_logging(level: &str) {
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| level.to_string());
    let env_filter = tracing_subscriber::EnvFilter::try_new(&filter)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();
}

// ---------- 启动网关 ----------

pub async fn run_gateway(config_opt: Option<PathBuf>, args: crate::cli::RunArgs) -> Result<()> {
    let path = crate::config::resolve_path(config_opt);
    let (mut cfg, created) = Config::load_or_init(&path)?;

    // 首次启动没配口令 → 生成随机口令，只存哈希，明文打印一次
    let generated_pw = crate::admin::ensure_admin_password(&mut cfg.admin);
    if generated_pw.is_some() {
        cfg.save(&path).ok();
    }

    let overrides = Overrides {
        listen: args.listen,
        admin_listen: args.admin_listen,
        upstream: args.upstream,
        timeout_ms: args.timeout_ms,
        log_level: args.log_level,
        admin_tls: args.admin_tls,
    };
    overrides.apply(&mut cfg);
    cfg.validate_ok_in(base_dir_of(&path))?;
    init_logging(&cfg.server.log_level);
    print_banner();

    if created {
        tracing::info!(path = %path.display(), "未找到配置文件，已生成示例配置");
    }
    if !overrides.is_empty() {
        tracing::info!("启动参数覆盖已生效（仅本次运行，不会写回文件）");
    }

    let abs_path = absolutize(&path);
    let state = Arc::new(AppState::new(cfg.clone(), abs_path.clone(), overrides));

    // 先按配置把"应该存在"的非致命监听器登记为 false，启动成功后再置 true。
    // 只登记成功项会留下盲区：证书路径写错、443 或 UDP 端口被占，导致 HTTPS/QUIC
    // 根本没起来时，这些键压根不存在，而 healthy() 对缺失键是放行的——探针照样绿。
    // 也就是 issue #7 的假阳性在"启动失败"这条路径上依然成立，必须在绑定前占位。
    if cfg.tls.enabled {
        state.set_listener("https", false);
        if !cfg.tls.listen_v6.trim().is_empty() {
            state.set_listener("https6", false);
        }
        if cfg.tls.quic {
            state.set_listener("quic", false);
        }
    }
    spawn_watcher(state.clone());
    spawn_sampler(state.clone());
    crate::state::spawn_apps_supervisor(state.clone());
    crate::state::spawn_maintenance(state.clone());

    // 后端健康检查：每秒扫一遍，各后端按自己的间隔执行
    {
        let st = state.clone();
        crate::backends::spawn_health_checks(state.backends.clone(), move || st.try_config());
    }

    // pid 文件：CLI 的 stop/start/restart 靠它认人。放在 data_dir 而不是配置目录，
    // 是因为 data_dir 本来就是"运行时产物"的家，且已被 .gitignore 覆盖。
    let pid_path = state.paths.data_dir.join("optical.pid");

    // CLI 本地会话：启动签发 → 落盘 0600 → 退出删除
    let token_path = abs_path.with_extension("token");
    let cli_token = format!("cli-{}", crate::auth::random_password(32));
    state
        .auth
        .add_session(&cli_token, cfg.admin.session_ttl_secs.max(3600) * 24);

    // 数据面 worker 数：默认每核一个，SO_REUSEPORT 把连接分给各核独立 accept，
    // Windows / 不支持 reuse_port 时 bind_many 自动退回单监听。
    let workers = data_workers(&cfg);
    let gw_listeners = bind_many(&cfg.server.listen, "网关", workers).await?;
    let admin_listener = bind(&cfg.server.admin_listen, "管理面").await?;

    // 必需监听真正绑上之后再落 pid / token：以前在 bind 之前写，端口冲突或证书
    // 炸掉的新进程会先覆盖运行中实例的 pid 文件，退出时又把它删掉——CLI 从此
    // 拿着一个死 pid 说"实例没在跑"，stop 永远不生效。落盘失败不影响服务。
    if let Some(dir) = pid_path.parent() {
        std::fs::create_dir_all(dir).ok();
    }
    if let Err(e) = std::fs::write(&pid_path, std::process::id().to_string()) {
        tracing::warn!(error = %e, path = %pid_path.display(), "pid 文件写入失败");
    }
    write_token(&token_path, &cli_token);

    // 可选 IPv6：留空即关闭，不猜系统有没有 v6
    let gw_v6 = if cfg.server.listen_v6.trim().is_empty() {
        None
    } else {
        Some(bind_many(&cfg.server.listen_v6, "网关 IPv6", workers).await?)
    };
    let admin_v6 = if cfg.server.admin_listen_v6.trim().is_empty() {
        None
    } else {
        Some(bind(&cfg.server.admin_listen_v6, "管理面 IPv6").await?)
    };

    let tls_setup = if cfg.tls.enabled {
        match bind_many(&cfg.tls.listen, "HTTPS", workers).await {
            Ok(l) => {
                match crate::tls::build_acceptor(&cfg.tls, &state.paths.tls_dir, state.base_dir(), &cfg.tls_hosts()) {
                    Ok(m) => {
                        // 证书降级不是"小事一桩"：443 能服务但证件是兜底的，
                        // 得让状态页和管理面都能看见原因
                        if let Some(why) = m.degraded.clone() {
                            state.set_tls_degraded(Some(why.clone()));
                            let storage = cfg.storage.clone();
                            state.audit.push(
                                &storage,
                                crate::storage::AuditEntry {
                                    ts_ms: crate::storage::now_ms(),
                                    kind: "tls.degraded".into(),
                                    detail: format!("配置证书不可用，已退回自签：{why}"),
                                    identity: String::new(),
                                    path: "/tls".into(),
                                    rule: "tls-degrade".into(),
                                },
                            );
                        }
                        let l6 = if cfg.tls.listen_v6.trim().is_empty() {
                            None
                        } else {
                            match bind_many(&cfg.tls.listen_v6, "HTTPS IPv6", workers).await {
                                Ok(x) => Some(x),
                                Err(e) => {
                                    tracing::error!(error = %e, "HTTPS IPv6 监听失败");
                                    None
                                }
                            }
                        };
                        Some((l, l6, m))
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "TLS 初始化失败，HTTPS 端口不启动");
                        None
                    }
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "HTTPS 监听失败");
                None
            }
        }
    } else {
        None
    };

    banner(
        &cfg,
        &abs_path,
        generated_pw.as_deref(),
        tls_setup.as_ref().map(|(_, _, m)| m),
    );

    if let Some((listener, listener_v6, material)) = tls_setup {
        // 证书热载：续签交给 ACME 客户端，我们只负责"文件变了就重新装载"。
        // 两个监听器共用同一个 HotAcceptor，换一次两边都生效。
        // 先让 QUIC 拿走它需要的那份材料，再 move 进 HotAcceptor
        let quic_certs = material.certs.clone();
        let quic_key = material.key.clone();
        let hot = std::sync::Arc::new(crate::tls::HotAcceptor::new(
            &cfg.tls,
            &state.paths.tls_dir,
            state.base_dir(),
            &cfg.tls_hosts(),
            material,
        ));
        crate::tls::spawn_hot_reload(state.clone(), hot.clone());

        // ---- QUIC / HTTP3（UDP）----
        // 放在 TCP 起来之后：证书材料来自同一份 TlsMaterial，
        // 端口默认就跟 listen 同号（只是换成 UDP），
        // 所以 `listen = 0.0.0.0:443` 自然就是 UDP:443。
        if cfg.tls.quic {
            let quic_addr = if cfg.tls.quic_listen.trim().is_empty() {
                cfg.tls.listen.clone()
            } else {
                cfg.tls.quic_listen.clone()
            };
            match crate::quic::server_config(
                quic_certs.clone(),
                (*quic_key).clone_key(),
                crate::tls::provider_for(&cfg.tls),
            ) {
                Ok(sc) => match tokio::net::UdpSocket::bind(&quic_addr).await {
                    Ok(sock) => {
                        tracing::info!(addr = %quic_addr, "QUIC 监听已启动（HTTP/3，强制 TLS1.3）");
                        state.set_listener("quic", true);
                        let st = state.clone();
                        tokio::spawn(async move {
                            if let Err(e) = crate::quic::serve(st.clone(), sock, sc).await {
                                tracing::error!(error = %e, "QUIC 监听退出");
                            }
                            // 监听没了就得让探针知道，而不是让 /api/health 继续绿着
                            st.set_listener("quic", false);
                        });
                    }
                    Err(e) => {
                        state.set_listener("quic", false);
                        tracing::error!(addr = %quic_addr, error = %e, "QUIC 端口绑定失败（UDP）")
                    }
                },
                Err(e) => tracing::error!(error = %e, "QUIC 配置构建失败，HTTP/3 不启动"),
            }
        }

        state.set_listener("https", true);
        let st = state.clone();
        let h = hot.clone();
        let tls_listeners = listener;
        tokio::spawn(async move {
            if let Err(e) = crate::tls::serve_multi(st.clone(), tls_listeners, h).await {
                tracing::error!(error = %e, "HTTPS 监听退出");
            }
            st.set_listener("https", false);
        });
        if let Some(l6) = listener_v6 {
            state.set_listener("https6", true);
            let st = state.clone();
            let h = hot;
            tokio::spawn(async move {
                if let Err(e) = crate::tls::serve_multi(st.clone(), l6, h).await {
                    tracing::error!(error = %e, "HTTPS IPv6 监听退出");
                }
                st.set_listener("https6", false);
            });
        }
    }

    if let Some(l6) = gw_v6 {
        state.set_listener("gw6", true);
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::proxy::serve_multi(st.clone(), l6, "http").await {
                tracing::error!(error = %e, "网关 IPv6 监听退出");
            }
            st.set_listener("gw6", false);
        });
    }

    // IP 名单的远程订阅：启动先拉一次（不阻塞监听），之后按配置的间隔周期刷新。
    // 拉失败不清空——state 里会沿用上一次成功的结果。
    if !cfg.ip_filter.remote.is_empty() {
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                match st.refresh_ip_remote().await {
                    Ok(list) => {
                        let ok: usize = list.lists.iter().filter(|l| l.error.is_empty()).map(|l| l.cidrs.len()).sum();
                        let bad: Vec<&str> = list.lists.iter().filter(|l| !l.error.is_empty()).map(|l| l.url.as_str()).collect();
                        if bad.is_empty() {
                            tracing::info!(rules = ok, "IP 名单已更新");
                        } else {
                            tracing::warn!(rules = ok, failed = ?bad, "部分 IP 名单拉取失败，沿用上次结果");
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "IP 名单刷新失败"),
                }
                let secs = st
                    .snapshot()
                    .await
                    .ip_filter
                    .remote_refresh_secs
                    .max(60);
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            }
        });
    }

    if !cfg.extensions.filters.is_empty() {
        tracing::warn!(
            filters = ?cfg.extensions.filters,
            "extensions.filters 需要自研插件实现；当前由 WAF 引擎承担过滤，这些名称已跳过"
        );
    }

    // ---- 管理面协议决策 ----
    // auto：非回环 + 没开 tls.enabled → 自己签一张自签证书挂 HTTPS。
    // 这是"宝塔式"兜底：既不用明文裸奔，也不会因为 Secure cookie 把登录焊死。
    let admin_public = !crate::admin::listen_is_loopback(&cfg.server.admin_listen)
        || (!cfg.server.admin_listen_v6.trim().is_empty()
            && !crate::admin::listen_is_loopback(&cfg.server.admin_listen_v6));
    // banner 与这里必须用同一份判断，否则打印的地址和实际协议会对不上
    let want_admin_tls = crate::admin::admin_wants_tls(&cfg);
    let mut admin_material: Option<crate::tls::TlsMaterial> = None;
    let admin_tls_acceptor = if want_admin_tls {
        match crate::tls::build_acceptor(&cfg.tls, &state.paths.tls_dir, state.base_dir(), &cfg.tls_hosts()) {
            Ok(m) => {
                if m.self_signed {
                    tracing::warn!(
                        listen = %cfg.server.admin_listen,
                        cert = %m.cert_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
                        "管理面未启用 tls.enabled，已自动签发自签证书改用 HTTPS（浏览器会提示不受信任，                         点「继续访问」即可；想彻底消警告就把 admin.tls 指向受信证书或开启 tls.enabled）"
                    );
                }
                admin_material = Some(m.clone());
                Some(m.acceptor)
            }
            Err(e) => {
                tracing::error!(error = %e, "管理面 TLS 初始化失败，退回明文 HTTP");
                None
            }
        }
    } else {
        None
    };
    state.set_admin_https(admin_tls_acceptor.is_some());

    if cfg.admin.enabled && admin_public && admin_tls_acceptor.is_none() {
        tracing::warn!(
            listen = %cfg.server.admin_listen,
            "管理面在明文 HTTP 上对外监听（admin.tls = off）：会话 cookie 不加密、可被嗅探"
        );
    }

    // 管理面 IPv6：必须放在 TLS 决策之后，和主管理面走同一套协议。
    // 原先固定用明文 serve，admin.tls=on/auto 时 v6 侧仍是 HTTP（cookie 还带 Secure，
    // 浏览器不会回传，等于登录直接坏掉）。
    if let Some(l6) = admin_v6 {
        state.set_listener("admin6", true);
        let st = state.clone();
        let acc = admin_tls_acceptor.clone();
        tokio::spawn(async move {
            let r = match acc {
                Some(a) => crate::admin::serve_tls(st.clone(), l6, a).await,
                None => crate::admin::serve(st.clone(), l6).await,
            };
            if let Err(e) = r {
                tracing::error!(error = %e, "管理面 IPv6 监听退出");
            }
            st.set_listener("admin6", false);
        });
    }

    // 主网关与管理面是"命根子"：它们退出直接结束进程，所以这里登记为 true 之后
    // 不会有机会置 false——/api/health 里它们恒为 true，除非进程已经不在了。
    state.set_listener("gw", true);
    state.set_listener("admin", true);

    // 管理面 QUIC：和网关同一条 h3 链路，只是把请求喂进管理面 Router。
    // 只有"已经用 TLS"才有意义——h3 的握手就是 TLS1.3。
    if cfg.admin.quic && admin_material.is_some() {
        let m = admin_material.as_ref().unwrap();
        let addr = if cfg.admin.quic_listen.trim().is_empty() {
            cfg.server.admin_listen.clone()
        } else {
            cfg.admin.quic_listen.clone()
        };
        match crate::quic::server_config(
            m.certs.clone(),
            m.key.as_ref().clone_key(),
            crate::tls::provider_for(&cfg.tls),
        ) {
            Ok(sc) => match tokio::net::UdpSocket::bind(&addr).await {
                Ok(sock) => {
                    state.set_listener("admin_quic", true);
                    let st = state.clone();
                    let router = crate::admin::build_router(state.clone());
                    tracing::info!(addr = %addr, "管理面 QUIC 监听已启动（HTTP/3）");
                    tokio::spawn(async move {
                        if let Err(e) = crate::quic::serve_admin(st.clone(), sock, sc, router).await
                        {
                            tracing::error!(error = %e, "管理面 QUIC 监听退出");
                        }
                        st.set_listener("admin_quic", false);
                    });
                }
                Err(e) => {
                    state.set_listener("admin_quic", false);
                    tracing::error!(addr = %addr, error = %e, "管理面 QUIC 端口绑定失败（UDP）");
                }
            },
            Err(e) => {
                state.set_listener("admin_quic", false);
                tracing::error!(error = %e, "管理面 QUIC 配置构建失败");
            }
        }
    }

    let admin_state = state.clone();
    let admin_fut = async move {
        match admin_tls_acceptor {
            Some(acc) => crate::admin::serve_tls(admin_state, admin_listener, acc).await,
            None => crate::admin::serve(admin_state, admin_listener).await,
        }
    };

    tokio::select! {
        // 主网关 / 管理面监听意外退出仍是**致命**的：它们挂了服务就等于没了，
        // 硬撑着跑只会让探针误判健康（故障策略见 /api/health）。
        r = crate::proxy::serve_multi(state.clone(), gw_listeners, "http") => r?,
        r = admin_fut => r?,
        _ = shutdown_signal() => {
            tracing::info!("收到退出信号（SIGINT/SIGTERM）");
            // 退出链三步，顺序不能换：
            // 1) 置排空标记 → 各监听 accept 循环停止接入（新连接不再进来）
            // 2) 等在途连接跑完（最多 10s）→ 慢请求拿到 200 而不是 connection reset
            // 3) 收掉托管子进程 → 不占端口，下次启动才能 bind 成功
            tracing::info!("收到退出信号，开始优雅关闭");
            state.begin_drain();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let n = state.active_conns();
                if n == 0 {
                    tracing::info!("在途连接已排空");
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    tracing::warn!(conns = n, "排空超时（10s），仍有连接未收尾，放弃等待");
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let apps = state.apps.shutdown_all().await;
            if apps > 0 {
                tracing::info!(apps, "托管应用已随网关停止");
            }
            let daemons = state.daemons.shutdown_all().await;
            if daemons > 0 {
                tracing::info!(daemons, "守护进程已随网关停止");
            }
            state.forwards.shutdown_all().await;
        }
        // 文件式停止请求：`optical stop` 落一个文件，这里轮询到就走同一条排空链。
        // 为什么不用信号：Windows 上 SIGTERM 根本不存在，terminate 是硬杀，
        // 硬杀就等于丢在途请求 + 留孤儿进程——正是 P0-5/P1-1 要修的东西。
        _ = wait_stop_request(&state.paths.data_dir) => {
            tracing::info!("收到停止请求（optical stop），开始优雅关闭");
            state.begin_drain();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let n = state.active_conns();
                if n == 0 {
                    tracing::info!("在途连接已排空");
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    tracing::warn!(conns = n, "排空超时（10s），仍有连接未收尾");
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let apps = state.apps.shutdown_all().await;
            if apps > 0 {
                tracing::info!(apps, "托管应用已随网关停止");
            }
            let daemons = state.daemons.shutdown_all().await;
            if daemons > 0 {
                tracing::info!(daemons, "守护进程已随网关停止");
            }
            state.forwards.shutdown_all().await;
        }
    }
    // 只清理自己写的 pid：若 pid 文件里已经是别的进程（后来者），不能替它删
    let mine = match read_pid(&pid_path) {
        Some(p) => p == std::process::id(),
        None => true,
    };
    if mine {
        let _ = std::fs::remove_file(&pid_path);
        let _ = std::fs::remove_file(&token_path);
    }
    Ok(())
}

/// 0600 写令牌文件：只有本机同用户可以读。
fn write_token(path: &Path, token: &str) {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(path) {
        let _ = writeln!(f, "{token}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

fn load_token(config_path: &Path) -> Option<String> {
    let p = absolutize(config_path).with_extension("token");
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 数据面 worker 数：配置显式指定优先，否则按可用并行度（Linux 上同时受
/// CPU 亲和性与 cgroup 配额约束）。上限 64 防手滑。
fn data_workers(cfg: &Config) -> usize {
    if cfg.server.worker_threads > 0 {
        return cfg.server.worker_threads.min(256);
    }
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 64);
    // 容器 / systemd CPUQuota：亲和性看到 8 核但配额只有 2 核时，
    // 起 8 个 worker 只会多出 8 条 epoll 线程互相抢 2 核配额。
    // /sys/fs/cgroup/cpu.max 的 quota/period 就是实际可用核数上限。
    match cgroup_cpu_quota() {
        Some(q) => cpus.min(q).max(1),
        None => cpus,
    }
}

/// 读取 cgroup v2 `cpu.max` 的配额（向上取整到整核）。读不到 / 无配额返回 None。
fn cgroup_cpu_quota() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/sys/fs/cgroup/cpu.max").ok()?;
        let mut it = raw.split_whitespace();
        let quota = it.next()?;
        let period = it.next()?;
        if quota != "max" {
            let q: u64 = quota.parse().ok()?;
            let p: u64 = period.parse().ok()?;
            if q > 0 && p > 0 {
                let cores = (q + p - 1) / p;
                return Some(cores.clamp(1, 256) as usize);
            }
        }
    }
    None
}

/// 建一个监听 socket。`reuse_port` 在支持的平台打开 SO_REUSEPORT，
/// 允许同一地址绑多个监听器（内核按四元组哈希把新连接分给其中一个）。
fn make_listener(
    sa: &std::net::SocketAddr,
    label: &str,
    addr: &str,
    reuse_port: bool,
) -> Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if sa.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if sa.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    // 统一走 socket2，IPv4 / IPv6 都设 SO_REUSEADDR：重启后能立刻复用 TIME_WAIT 端口
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        if reuse_port {
            sock.set_reuse_port(true)?;
        }
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    sock.set_nonblocking(true)?;
    sock.bind(&(*sa).into())
        .with_context(|| format!("{label}监听失败（{addr}），端口可能已被占用"))?;
    sock.listen(1024)
        .with_context(|| format!("{label}开始监听失败（{addr}）"))?;
    let std_listener: std::net::TcpListener = sock.into();
    tokio::net::TcpListener::from_std(std_listener)
        .with_context(|| format!("{label}注册到事件循环失败（{addr}）"))
}

async fn bind(addr: &str, label: &str) -> Result<tokio::net::TcpListener> {
    let sa: std::net::SocketAddr = addr
        .parse()
        .with_context(|| format!("{label}监听地址非法（{addr}），需要 IP:PORT"))?;
    make_listener(&sa, label, addr, false)
}

/// 绑 `n` 个共享同一地址的监听器（SO_REUSEPORT）。平台不支持/内核拒绝时
/// 退回单个普通监听器（功能不受影响，只是退回多线程运行时模型）。
async fn bind_many(addr: &str, label: &str, n: usize) -> Result<Vec<tokio::net::TcpListener>> {
    let sa: std::net::SocketAddr = addr
        .parse()
        .with_context(|| format!("{label}监听地址非法（{addr}），需要 IP:PORT"))?;
    let n = n.max(1);
    if n > 1 {
        #[cfg(unix)]
        {
            let mut out = Vec::with_capacity(n);
            let mut failed = None;
            for _ in 0..n {
                match make_listener(&sa, label, addr, true) {
                    Ok(l) => out.push(l),
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            if failed.is_none() {
                return Ok(out);
            }
            // 任一失败：全部释放后走普通单监听
            drop(out);
            if let Some(e) = failed {
                tracing::warn!(error = %e, addr = %addr, "SO_REUSEPORT 绑定失败，退回单监听");
            }
        }
    }
    Ok(vec![make_listener(&sa, label, addr, false)?])
}

/// 从 TLS 材料里装出 QUIC 配置。单独抽出来是为了把"证书能装"和"端口能绑"
/// 分成两条清晰的错误路径——两者失败都该在日志里说清楚，而不是笼统报一句启动失败。
fn quic_material(m: &crate::tls::TlsMaterial, cfg_tls: &crate::config::TlsConfig) -> Result<quinn::ServerConfig> {
    crate::quic::server_config(
        m.certs.clone(),
        m.key.as_ref().clone_key(),
        crate::tls::provider_for(&cfg_tls),
    )
}

fn banner(cfg: &Config, path: &Path, generated_pw: Option<&str>, tls: Option<&crate::tls::TlsMaterial>) {
    println!();
    println!("  OPTICAL  v{}", env!("CARGO_PKG_VERSION"));
    println!("  ----------------------------------------------------------------");
    println!("  gateway   http://{}", cfg.server.listen);
    if let Some(m) = tls {
        println!(
            "  https     https://{}  [{}]{}",
            cfg.tls.listen,
            m.versions,
            if m.self_signed { "  自签证书" } else { "" }
        );
        if let Some(p) = &m.cert_path {
            println!("  cert      {}", p.display());
        }
    }
    if !cfg.server.listen_v6.trim().is_empty() {
        println!("  gateway6  http://{}", cfg.server.listen_v6);
    }
    // 管理面协议如实打印：用自签证书时明确提示浏览器会拦，
    // 否则用户看到 https 却打不开，第一反应是"网关坏了"
    let admin_https = crate::admin::admin_wants_tls(cfg);
    if admin_https {
        let self_signed = cfg.tls.cert.trim().is_empty() || !cfg.tls.enabled;
        println!(
            "  webui     https://{}{}",
            cfg.server.admin_listen,
            if self_signed { "  [自签证书，浏览器需点「继续访问」]" } else { "" }
        );
    } else {
        println!("  webui     http://{}", cfg.server.admin_listen);
    }
    // 绑了所有网卡就提醒一句：控制台对外可达，别让人裸奔在公网上
    let wildcard = cfg.server.admin_listen.starts_with("0.0.0.0")
        || cfg.server.admin_listen.starts_with("[::]")
        || cfg.server.admin_listen.starts_with("::");
    if wildcard {
        if cfg.admin.enabled {
            println!("  提醒      管理面监听所有网卡（公网可达），已启用认证；防火墙建议只放行可信来源");
        } else {
            println!("  警告      管理面监听所有网卡且未启用认证，任何人都能打开控制台！");
        }
    }
    if !cfg.server.admin_listen_v6.trim().is_empty() {
        println!(
            "  webui6    {}://{}",
            if admin_https { "https" } else { "http" },
            cfg.server.admin_listen_v6
        );
    }
    if !cfg.tls.listen_v6.trim().is_empty() {
        println!("  https6    https://{}", cfg.tls.listen_v6);
    }
    if cfg.tls.quic {
        let addr = if cfg.tls.quic_listen.trim().is_empty() {
            cfg.tls.listen.trim()
        } else {
            cfg.tls.quic_listen.trim()
        };
        println!("  quic      udp/{addr}  [HTTP/3, TLS1.3]");
    }
    println!(
        "  upstream  {}",
        if cfg.server.default_upstream_enabled {
            cfg.server.default_upstream.as_str()
        } else {
            "（默认上游已禁用）"
        }
    );
    println!(
        "  routes    {}    backends {}    groups {}",
        cfg.routes.len(),
        cfg.backends.len(),
        cfg.backend_groups.len()
    );
    println!(
        "  lb        {}",
        cfg.server.lb.label()
    );
    println!(
        "  waf       {}  mode={:?}  threshold={}  header_rules {}",
        if cfg.waf.enabled { "on " } else { "off" },
        cfg.waf.mode,
        cfg.waf.score_threshold,
        cfg.header_rules.len()
    );
    println!("  config    {}", path.display());
    println!("  data      {}", cfg.resolve_paths(path).data_dir.display());
    // 不在 PATH 里就别让人每次敲 ./target/release/optical
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if !dir_in_path(dir) {
                println!("  tip       把 optical 装成全局命令（一次性）：optical install");
            }
        }
    }
    println!("  ----------------------------------------------------------------");
    if cfg.admin.enabled {
        match generated_pw {
            Some(pw) => {
                println!("  管理面首次启动，已生成登录口令（配置里只存哈希）：");
                println!("    用户名  {}", cfg.admin.username);
                println!("    口令    {pw}");
                println!("  登录后请在 WebUI「安全」里改掉。");
            }
            None => println!("  管理面认证：用户名 {}", cfg.admin.username),
        }
        if cfg.admin.totp_enabled {
            println!("  二次验证：已开启（TOTP）");
        }
    } else {
        println!("  管理面认证：已关闭（admin.enabled = false）");
    }
    println!();
}

/// 轮询 `<data_dir>/optical.stop`。发现就删掉它并返回，触发优雅关闭。
/// 250ms 一次纯属"人感觉不到延迟"和"别空转 CPU"的折中。
async fn wait_stop_request(data_dir: &std::path::Path) {
    let path = data_dir.join("optical.stop");
    loop {
        if path.exists() {
            let _ = std::fs::remove_file(&path);
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

async fn shutdown_signal() {
    // SIGTERM 必须收：systemd 的 stop/restart、docker stop 发的都是它。
    // 只监听 ctrl_c 的话，这些场景永远等到超时才 SIGKILL——等于拔电源，
    // 在途请求全断、子进程全成孤儿。
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => tracing::info!("收到 SIGINT（ctrl_c）"),
                    _ = sigterm.recv() => tracing::info!("收到 SIGTERM"),
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "SIGTERM 监听注册失败，退回只监听 ctrl_c");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// 配置校验/证书解析的基准目录：配置文件所在目录（没有目录时用当前目录）。
pub(crate) fn base_dir_of(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn absolutize(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    }
}

// ---------- config ----------

/// 安装目录：Unix 用 ~/.local/bin（不需要 root），Windows 用 %LOCALAPPDATA%\Programs\Optical。
fn default_install_dir() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("USERPROFILE").map(|p| format!("{p}\\AppData\\Local")))
            .unwrap_or_else(|_| ".".to_string());
        PathBuf::from(base).join("Programs").join("Optical")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".local").join("bin")
    }
}

fn trim_sep(s: &str) -> String {
    s.trim_end_matches(['/', '\\']).to_lowercase()
}

fn dir_in_path(dir: &Path) -> bool {
    let want = trim_sep(&dir.to_string_lossy());
    std::env::var("PATH")
        .unwrap_or_default()
        .split(if cfg!(windows) { ';' } else { ':' })
        .any(|p| trim_sep(p) == want)
}

/// 把安装目录写进 PATH。
/// Unix 写进 shell rc（幂等）；Windows 只改"用户变量"，不碰系统 PATH，也不重排已有条目。
fn add_to_path(dir: &Path) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    let disp = dir.display().to_string();

    if cfg!(windows) {
        notes.push(win_user_path_note(&disp));
        return Ok(notes);
    }

    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let line = format!("export PATH=\"{disp}:$PATH\"  # added by optical install");
    let mut touched = Vec::new();
    let mut already = false;
    for rc in [".bashrc", ".zshrc", ".profile"] {
        let path = PathBuf::from(&home).join(rc);
        if !path.exists() {
            continue;
        }
        let body = std::fs::read_to_string(&path).unwrap_or_default();
        if body.contains("added by optical install") && body.contains(&disp) {
            already = true;
            continue;
        }
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&path) {
            let _ = writeln!(f, "\n{line}");
            touched.push(rc.to_string());
        }
    }
    if !touched.is_empty() {
        notes.push(format!(
            "已把 {disp} 加进 {}（重开终端或 source 一下生效）",
            touched.join(" / ")
        ));
    } else if already {
        notes.push(format!("{disp} 已在 shell 配置里，没有重复写入"));
    } else {
        // 一个 rc 都没有（精简发行版、或 root 从没建过 .bashrc）：别再只打印一句
        // "手动加"就收手——install 的意义就是省掉手动那步。建一个最小的 .profile，
        // 登录 shell 会读它，PATH 才算真装上。
        let path = PathBuf::from(&home).join(".profile");
        use std::io::Write;
        match std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            Ok(mut f) => {
                let _ = writeln!(f, "\n{line}");
                notes.push(format!(
                    "没有任何 shell 配置，已创建 {} 并写入 PATH（重新登录后生效）",
                    path.display()
                ));
            }
            Err(e) => notes.push(format!(
                "创建 {} 失败（{e}）；请手动加：{line}",
                path.display()
            )),
        }
    }
    Ok(notes)
}

/// Windows 上改用户 PATH。用 PowerShell 的 [Environment] API 而不是 setx：
/// setx 会在 1024 字符处截断 PATH，那是能把整台机器搞坏的操作。
#[cfg(windows)]
fn win_user_path_note(disp: &str) -> String {
    let escaped = disp.replace('\'', "''");
    let script = format!(
        "$p=[Environment]::GetEnvironmentVariable('Path','User'); \
         if ($null -eq $p) {{ $p='' }}; \
         if ($p -notlike '*{d}*') {{ \
           [Environment]::SetEnvironmentVariable('Path', (($p.TrimEnd(';') + ';{d}').TrimStart(';')), 'User'); \
           Write-Output 'added' }} else {{ Write-Output 'exists' }}",
        d = escaped
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output();
    match out {
        Ok(o) if String::from_utf8_lossy(&o.stdout).contains("added") => {
            format!("已把 {disp} 写入用户 PATH（新开终端生效）")
        }
        Ok(o) if String::from_utf8_lossy(&o.stdout).contains("exists") => {
            format!("{disp} 已在用户 PATH 里")
        }
        Ok(o) => format!(
            "没能自动改 PATH（{}）；手动加：设置 → 系统 → 环境变量 → 用户变量 Path → 新建 {disp}",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => format!(
            "没能自动改 PATH（{e}）；手动加：设置 → 系统 → 环境变量 → 用户变量 Path → 新建 {disp}"
        ),
    }
}

#[cfg(not(windows))]
fn win_user_path_note(disp: &str) -> String {
    disp.to_string()
}

pub async fn totp_cmd(config_opt: Option<PathBuf>, cmd: crate::cli::TotpCmd) -> Result<()> {
    let path = crate::config::resolve_path(config_opt);
    let mut cfg = Config::load(&path)?;
    use crate::cli::TotpCmd;
    match cmd {
        TotpCmd::Status => {
            println!("  config      {}", path.display());
            println!("  enabled     {}", cfg.admin.totp_enabled);
            println!("  algorithm   {}", cfg.admin.totp_algorithm.otpauth_name());
            println!(
                "  secret      {}",
                if cfg.admin.totp_secret.is_empty() {
                    "（未设置）".to_string()
                } else {
                    format!("已设置（{} 位 Base32，不在终端回显）", cfg.admin.totp_secret.len())
                }
            );
        }
        TotpCmd::Off => {
            let was = cfg.admin.totp_enabled;
            cfg.admin.totp_enabled = false;
            cfg.admin.totp_secret = String::new();
            cfg.validate_ok_in(path.parent().unwrap_or(Path::new(".")))?;
            cfg.save(&path)?;
            println!(
                "  已关闭 2FA{}，密钥已清除。运行中的实例会在 1 秒内热重载生效。",
                if was { "" } else { "（本来就是关的）" }
            );
            println!("  重新配置：WebUI「安全」→ 生成密钥 → 用 App 扫 → 填验证码点「验证」→ 保存");
        }
    }
    Ok(())
}

pub async fn install_cmd(config_opt: Option<PathBuf>, args: crate::cli::InstallArgs) -> Result<()> {
    let exe = std::env::current_exe().context("拿不到当前可执行文件路径")?;
    let dir = args.dir.clone().unwrap_or_else(default_install_dir);
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("创建安装目录失败: {}", dir.display()))?;

    let name = exe
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from(if cfg!(windows) {
            "optical.exe"
        } else {
            "optical"
        }));
    let target = dir.join(&name);

    if target == exe {
        println!("  {} 就是当前位置，无需复制", target.display());
    } else {
        if target.exists() && !args.force {
            anyhow::bail!(
                "{} 已存在。要覆盖请加 --force（或先删掉它）",
                target.display()
            );
        }
        // 先复制到临时名再 rename：正在运行的旧二进制在 Windows 上不能被覆盖，
        // 但可以被改名——这样"覆盖安装"不会因为进程占用而失败。
        let tmp = dir.join(format!("{}.new", name.to_string_lossy()));
        std::fs::copy(&exe, &tmp).with_context(|| format!("复制到 {} 失败", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
        }
        if target.exists() {
            let old = dir.join(format!("{}.old", name.to_string_lossy()));
            let _ = std::fs::remove_file(&old);
            let _ = std::fs::rename(&target, &old);
        }
        std::fs::rename(&tmp, &target)
            .with_context(|| format!("安装到 {} 失败", target.display()))?;
        println!("  已安装  {}", target.display());
    }

    // 记下这个安装对应的配置：装到 ~/.local/bin 后副本旁边没有 optical.toml，
    // 不写指针的话，在别的目录一敲 `optical passwd` 就会落到 cwd 的同名影子文件
    // （改了密码真实实例不知道，登录一直 401；stop 也认错 pid 文件）。
    let cfg_abs = absolutize(&crate::config::resolve_path(config_opt));
    let pointer = dir.join(crate::config::INSTALL_CONF_POINTER);
    if cfg_abs.is_file() {
        std::fs::write(&pointer, format!("{}\n", cfg_abs.display()))
            .with_context(|| format!("写入配置指针失败: {}", pointer.display()))?;
        println!("  配置指针  {} → {}", pointer.display(), cfg_abs.display());
    } else {
        println!(
            "  提示：{} 还没生成配置，暂未写配置指针（先跑一次 optical setup/run 再 install）",
            cfg_abs.display()
        );
    }

    if args.no_path {
        println!("  按 --no-path 要求，未改动 PATH");
    } else if dir_in_path(&dir) {
        println!("  目录已在 PATH 中，直接敲 `optical` 即可");
    } else {
        for n in add_to_path(&dir)? {
            println!("  {n}");
        }
    }

    println!("\n  验证：新开一个终端 → optical --version / optical config path");
    Ok(())
}

pub async fn config_cmd(config_opt: Option<PathBuf>, cmd: ConfigCmd) -> Result<()> {
    let path = crate::config::resolve_path(config_opt);

    match cmd {
        ConfigCmd::Show => {
            let (cfg, _) = Config::load_or_init(&path)?;
            cfg.validate_ok_in(base_dir_of(&path))?;
            print!("{}", cfg.to_toml());
        }
        ConfigCmd::Path => println!("{}", absolutize(&path).display()),
        ConfigCmd::Init { force } => {
            if path.exists() && !force {
                bail!("{} 已存在，如需覆盖请加 --force", path.display());
            }
            let cfg = crate::config::demo_config();
            cfg.save(&path)?;
            println!(
                "已写入干净配置（无示例路由/后端/分组）: {}",
                absolutize(&path).display()
            );
        }
        ConfigCmd::Validate => {
            let cfg = Config::load(&path)
                .with_context(|| format!("找不到或无法解析 {}", path.display()))?;
            let errs = cfg.validate_in(base_dir_of(&path));
            if errs.is_empty() {
                println!(
                    "OK  {} 项路由 / {} 个后端 / {} 条头规则，监听 {}，默认上游 {}",
                    cfg.routes.len(),
                    cfg.backends.len(),
                    cfg.header_rules.len(),
                    cfg.server.listen,
                    if cfg.server.default_upstream_enabled {
                        cfg.server.default_upstream.as_str()
                    } else {
                        "已禁用"
                    }
                );
            } else {
                for e in &errs {
                    eprintln!("ERROR {e}");
                }
                bail!("配置校验失败（{} 处错误）", errs.len());
            }
        }
        ConfigCmd::Set { key, value } => {
            let mut cfg = Config::load(&path)?;
            match key.replace('_', "-").as_str() {
                "listen" => cfg.server.listen = value,
                "admin-listen" => cfg.server.admin_listen = value,
                "default-upstream" => cfg.server.default_upstream = value,
                "default-upstream-enabled" => {
                    cfg.server.default_upstream_enabled = match value.as_str() {
                        "true" | "1" | "on" | "yes" => true,
                        "false" | "0" | "off" | "no" => false,
                        other => bail!("default-upstream-enabled 只支持 true / false，收到 {other}"),
                    }
                }
                "timeout-ms" => {
                    cfg.server.request_timeout_ms = value
                        .parse()
                        .with_context(|| format!("timeout-ms 需要整数: {value}"))?
                }
                "log-level" => cfg.server.log_level = value,
                "waf-mode" => {
                    cfg.waf.mode = match value.as_str() {
                        "block" => crate::config::WafMode::Block,
                        "monitor" => crate::config::WafMode::Monitor,
                        other => bail!("waf-mode 只支持 block / monitor，收到 {other}"),
                    }
                }
                other => bail!(
                    "未知配置键: {other}（可用: listen / admin-listen / default-upstream / default-upstream-enabled / timeout-ms / log-level / waf-mode）"
                ),
            }
            cfg.validate_ok_in(base_dir_of(&path))?;
            cfg.save(&path)?;
            println!("已更新 {} → {}", key, absolutize(&path).display());
            notify_reload(&path, &cfg.server.admin_listen).await;
        }
    }
    Ok(())
}

// ---------- passwd ----------

pub async fn passwd_cmd(config_opt: Option<PathBuf>, args: crate::cli::PasswdArgs) -> Result<()> {
    if args.password.chars().count() < 8 {
        bail!("口令至少 8 位");
    }
    let hash = crate::auth::hash_password(&args.password)?;
    // 默认就写入配置——`passwd` 的直觉就是"改密码"，只打印哈希才该是显式特例。
    // 以前默认只打印、要写入还得记得加 --write，正是"passwd 改了不生效"的来源。
    if args.print {
        println!("{hash}");
        return Ok(());
    }
    let _ = args.write; // 兼容旧的 --write，现在默认即写入
    let path = crate::config::resolve_path(config_opt);
    let mut cfg = Config::load(&path)
        .with_context(|| format!("找不到配置文件 {}，先跑一次 `optical run` 或 `config init`", path.display()))?;
    cfg.admin.password_hash = hash;
    cfg.validate_ok_in(base_dir_of(&path))?;
    cfg.save(&path)?;
    println!("已写入 admin.password_hash → {}（下次启动/热重载生效）", absolutize(&path).display());
    notify_reload(&path, &cfg.server.admin_listen).await;
    Ok(())
}

// ---------- route ----------

pub async fn route_cmd(config_opt: Option<PathBuf>, cmd: RouteCmd) -> Result<()> {
    let path = crate::config::resolve_path(config_opt);

    match cmd {
        RouteCmd::List => {
            let (cfg, _) = Config::load_or_init(&path)?;
            if cfg.routes.is_empty() {
                println!("（无路由，所有请求走默认上游 {}）", cfg.server.default_upstream);
                return Ok(());
            }
            println!("{:<14} {:<18} {:<12} {:<30} FLAGS", "NAME", "HOST", "PREFIX", "UPSTREAM/BACKEND");
            for r in &cfg.routes {
                let mut flags: Vec<String> = Vec::new();
                if r.strip_prefix {
                    flags.push("strip".into());
                }
                if !r.rewrite_host {
                    flags.push("keep-host".into());
                }
                if r.cache == Some(false) {
                    flags.push("no-cache".into());
                }
                if let Some(t) = r.timeout_ms {
                    flags.push(format!("timeout={t}ms"));
                }
                let target = if !r.backend_group.is_empty() {
                    format!("group:{}", r.backend_group)
                } else if r.backend.is_empty() {
                    r.upstream.clone()
                } else {
                    format!("@{}", r.backend)
                };
                println!(
                    "{:<14} {:<18} {:<12} {:<30} {}",
                    r.name,
                    r.host,
                    r.path_prefix,
                    target,
                    flags.join(",")
                );
            }
            println!(
                "\n默认上游（文件值）: {}   —— 运行中实例的生效值用 `optical status` 看",
                cfg.server.default_upstream
            );
        }
        RouteCmd::Add(a) => {
            let mut cfg = Config::load(&path)?;
            if cfg.routes.iter().any(|r| r.name == a.name) {
                bail!("路由名已存在: {}", a.name);
            }
            let mut r = crate::config::RouteConfig::new(&a.name, &a.host, &a.prefix, &a.upstream);
            r.strip_prefix = a.strip_prefix;
            if let Some(b) = &a.backend {
                if cfg.find_backend(b).is_none() {
                    bail!("backend 不存在: {b}（先用配置或 WebUI 添加后端）");
                }
                r.backend = b.clone();
                r.upstream.clear();
            }
            if let Some(g) = &a.backend_group {
                let declared = cfg.find_group(g).is_some();
                let implicit = cfg.backends.iter().any(|b| &b.group == g);
                if !declared && !implicit {
                    bail!("backend_group 不存在: {g}（先给后端填 group，或声明 [[backend_groups]]）");
                }
                r.backend_group = g.clone();
                r.backend.clear();
                r.upstream.clear();
            }
            cfg.routes.push(r);
            cfg.validate_ok_in(base_dir_of(&path))?;
            cfg.save(&path)?;
            let target = if let Some(g) = &a.backend_group {
                format!("group:{g}")
            } else if let Some(b) = &a.backend {
                format!("@{b}")
            } else {
                a.upstream.clone()
            };
            println!("已新增路由 {} → {}（匹配顺序: #{}）", a.name, target, cfg.routes.len());
            notify_reload(&path, &cfg.server.admin_listen).await;
        }
        RouteCmd::Remove { name } => {
            let mut cfg = Config::load(&path)?;
            let before = cfg.routes.len();
            cfg.routes.retain(|r| r.name != name);
            if cfg.routes.len() == before {
                bail!("没有这个路由: {name}");
            }
            cfg.save(&path)?;
            println!("已删除路由 {name}");
            notify_reload(&path, &cfg.server.admin_listen).await;
        }
    }
    Ok(())
}

// ---------- status ----------

// ---------------- 进程管控：stop / start / restart ----------------

/// data_dir 下的运行期文件。和网关侧写的是同一套路径，改一处即可。
fn runtime_paths(config_path: &Path) -> (PathBuf, PathBuf) {
    let cfg = Config::load(config_path).unwrap_or_default();
    let paths = cfg.resolve_paths(config_path);
    (paths.data_dir.join("optical.pid"), paths.data_dir.join("optical.stop"))
}

fn read_pid(pid_path: &Path) -> Option<u32> {
    std::fs::read_to_string(pid_path)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
}

/// 进程是否还活着。
/// 不引 libc / sysinfo：一条外部命令足够，而且"平台差异"这里本来就只有一行。
fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output();
        match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()),
            Err(_) => false,
        }
    }
}

/// 去掉 `.` / 折叠 `..` 的词法清理（文件不存在、canonicalize 不了时也能比较）。
#[cfg_attr(not(unix), allow(dead_code))]
fn clean_path(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// 两个路径是否指向同一个文件（允许相对路径与符号链接）。
#[cfg_attr(not(unix), allow(dead_code))]
fn same_file_path(a: &Path, b: &Path) -> bool {
    if a == b || clean_path(a) == clean_path(b) {
        return true;
    }
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// 命令行是否是针对 `cfg_abs` 这份配置的 `optical run`。
/// 只精确比对配置路径：多实例各用各的 config，不会把别人的进程当成自己。
#[cfg_attr(not(unix), allow(dead_code))]
fn cmdline_matches_instance(argv: &[String], cwd: Option<&Path>, cfg_abs: &Path) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !base.starts_with("optical") {
        return false;
    }
    let mut saw_run = false;
    let mut got_cfg: Option<PathBuf> = None;
    let mut i = 1;
    while i < argv.len() {
        let a = &argv[i];
        if a == "run" {
            saw_run = true;
        }
        if a == "--config" || a == "-c" {
            if let Some(v) = argv.get(i + 1) {
                got_cfg = Some(PathBuf::from(v));
                i += 2;
                continue;
            }
        } else if let Some(v) = a.strip_prefix("--config=") {
            got_cfg = Some(PathBuf::from(v));
        }
        i += 1;
    }
    if !saw_run {
        return false;
    }
    match got_cfg {
        Some(p) => {
            let abs = if p.is_absolute() {
                p
            } else if let Some(c) = cwd {
                c.join(p)
            } else {
                return false;
            };
            same_file_path(&abs, cfg_abs)
        }
        // 没带 --config：run 自己按 exe 同目录 / cwd 找；只认最直白的 cwd 情况
        None => match cwd {
            Some(c) => same_file_path(&c.join("optical.toml"), cfg_abs),
            None => false,
        },
    }
}

#[cfg(unix)]
fn pid_is_optical(pid: u32) -> bool {
    let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    if raw.is_empty() {
        return false;
    }
    raw.split(|b| *b == 0)
        .filter(|x| !x.is_empty())
        .map(|x| String::from_utf8_lossy(x))
        .any(|s| s.to_ascii_lowercase().contains("optical"))
}

/// 找这份配置对应实例的 pid：
/// 1. pid 文件里那个活着、且进程名像 optical；
/// 2. 否则扫 /proc 按命令行里的 `--config`（或 cwd）精确匹配同一份配置。
///    第 2 步专治"pid 文件被短命进程覆盖/删除后 stop 直接说没实例"。
#[cfg(unix)]
fn find_instance_pid(config_path: &Path) -> Option<u32> {
    let cfg_abs = absolutize(config_path);
    let (pid_path, _) = runtime_paths(config_path);
    if let Some(pid) = read_pid(&pid_path) {
        if pid_alive(pid) && pid_is_optical(pid) {
            return Some(pid);
        }
    }
    let rd = std::fs::read_dir("/proc").ok()?;
    let mut found: Vec<u32> = Vec::new();
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let argv: Vec<String> = raw
            .split(|b| *b == 0)
            .filter(|x| !x.is_empty())
            .map(|x| String::from_utf8_lossy(x).into_owned())
            .collect();
        let cwd = std::fs::read_link(format!("/proc/{pid}/cwd")).ok();
        if cmdline_matches_instance(&argv, cwd.as_deref(), &cfg_abs) {
            found.push(pid);
        }
    }
    found.sort_unstable();
    found.first().copied()
}

#[cfg(not(unix))]
fn find_instance_pid(config_path: &Path) -> Option<u32> {
    let (pid_path, _) = runtime_paths(config_path);
    let pid = read_pid(&pid_path)?;
    pid_alive(pid).then_some(pid)
}

/// 进程是否由 systemd 的某个 `.service` 托管（读 /proc/<pid>/cgroup）。
/// 托管时 stop/restart 必须走 `systemctl`：直接写停止文件的话，`Restart=always`
/// 两秒后就会把进程再拉起来，用户看到的就是"stop 不生效"。
#[cfg(unix)]
fn systemd_unit_of(pid: u32) -> Option<String> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in raw.lines() {
        let path = line.rsplit_once(':').map(|(_, p)| p).unwrap_or("");
        if let Some(unit) = path.rsplit('/').find(|seg| seg.ends_with(".service")) {
            let out = std::process::Command::new("systemctl")
                .args(["show", "--property=LoadState", "--value", unit])
                .output()
                .ok()?;
            if String::from_utf8_lossy(&out.stdout).trim() == "loaded" {
                return Some(unit.to_string());
            }
            return None;
        }
    }
    None
}

/// 从 systemd unit 文件里找 ExecStart 使用 `config_path` 的 `.service`。
/// 用于 start：unit 存在但当前停着时，让 CLI 走 `systemctl start`，
/// 而不是在 unit 外再 spawn 一个进程，让 systemd 状态和真实进程对不上。
#[cfg(unix)]
fn systemd_unit_for_config(config_path: &Path) -> Option<String> {
    let cfg_abs = absolutize(config_path);
    for dir in [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ] {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("service") {
                continue;
            }
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let mut working: Option<PathBuf> = None;
            let mut exec_lines: Vec<&str> = Vec::new();
            for line in text.lines() {
                let line = line.trim();
                if let Some(wd) = line.strip_prefix("WorkingDirectory=") {
                    working = Some(PathBuf::from(wd.trim().trim_matches('"')));
                } else if let Some(es) = line.strip_prefix("ExecStart=") {
                    exec_lines.push(es);
                }
            }
            let mut hit = false;
            for es in exec_lines {
                let toks: Vec<&str> = es
                    .split_whitespace()
                    .map(|s| s.trim_matches('"'))
                    .collect();
                let mut i = 0;
                while i < toks.len() {
                    let cand = if toks[i] == "--config" || toks[i] == "-c" {
                        let v = toks.get(i + 1).copied();
                        i += 2;
                        v
                    } else if let Some(v) = toks[i].strip_prefix("--config=") {
                        i += 1;
                        Some(v)
                    } else {
                        i += 1;
                        None
                    };
                    if let Some(c) = cand {
                        let c = PathBuf::from(c);
                        let abs = if c.is_absolute() {
                            c
                        } else if let Some(wd) = &working {
                            wd.join(c)
                        } else {
                            c
                        };
                        if same_file_path(&abs, &cfg_abs) {
                            hit = true;
                        }
                    }
                }
            }
            if hit {
                let out = std::process::Command::new("systemctl")
                    .args(["show", "--property=LoadState", "--value", name])
                    .output()
                    .ok();
                if let Some(o) = out {
                    if String::from_utf8_lossy(&o.stdout).trim() == "loaded" {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    None
}

/// 等管理面健康检查通过（systemctl start/restart 之后用）。
#[cfg_attr(not(unix), allow(dead_code))]
async fn wait_health(path: &Path, admin: &str, timeout_secs: u64) -> Result<()> {
    let started = std::time::Instant::now();
    loop {
        if health_ok(path, admin).await {
            println!(
                "{}",
                crate::i18n::tf(
                    &format!("健康检查通过（{:.1}s）", started.elapsed().as_secs_f64()),
                    &format!("health check passed ({:.1}s)", started.elapsed().as_secs_f64()),
                )
            );
            return Ok(());
        }
        if started.elapsed().as_secs() >= timeout_secs {
            bail!(
                "{}",
                crate::i18n::tf(
                    &format!("{timeout_secs}s 内健康检查未通过"),
                    &format!("health check did not pass within {timeout_secs}s"),
                )
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

/// 强杀：只在 `--force` 或优雅停止超时后使用
fn kill_hard(pid: u32) {
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status();
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .stdout(std::process::Stdio::null())
            .status();
    }
}

/// systemd 托管的停止：必须走 `systemctl stop`，否则 `Restart=always`
/// 会在两秒后把进程重新拉起来，用户在 CLI 看来就是"stop 不生效"。
#[cfg(unix)]
async fn stop_via_systemd(unit: &str, pid: u32, timeout: u64, force: bool) -> Result<()> {
    println!(
        "{}",
        crate::i18n::tf(
            &format!("实例由 systemd 托管（{unit}），改用 systemctl stop…"),
            &format!("instance is managed by systemd ({unit}); using systemctl stop…"),
        )
    );
    let started = std::time::Instant::now();
    let st = std::process::Command::new("systemctl")
        .args(["stop", unit])
        .status()
        .with_context(|| format!("调用 systemctl stop {unit} 失败"))?;
    if !st.success() {
        bail!(
            "{}",
            crate::i18n::tf(
                &format!("systemctl stop {unit} 失败（退出码 {:?}）；请检查 systemctl status {unit}", st.code()),
                &format!("systemctl stop {unit} failed (exit {:?}); check systemctl status {unit}", st.code()),
            )
        );
    }
    loop {
        if !pid_alive(pid) {
            println!(
                "{}",
                crate::i18n::tf(
                    &format!("已停止（耗时 {:.1}s）", started.elapsed().as_secs_f64()),
                    &format!("stopped in {:.1}s", started.elapsed().as_secs_f64()),
                )
            );
            return Ok(());
        }
        if started.elapsed().as_secs() >= timeout {
            if force {
                let _ = std::process::Command::new("systemctl")
                    .args(["kill", "-s", "SIGKILL", "--kill-who=all", unit])
                    .status();
                println!(
                    "{}",
                    crate::i18n::tr("已强制停止（systemctl kill）", "force-stopped (systemctl kill)")
                );
                return Ok(());
            }
            bail!(
                "{}",
                crate::i18n::tf(
                    &format!("{}s 内未退出（在途请求可能还在排空）。确认要硬杀就加 --force", timeout),
                    &format!("still running after {timeout}s (draining in-flight requests?). Add --force to kill it"),
                )
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

pub async fn stop_cmd(config_opt: Option<PathBuf>, args: crate::cli::StopArgs) -> Result<()> {
    let path = crate::config::resolve_path(config_opt);
    let (pid_path, stop_path) = runtime_paths(&path);

    let Some(pid) = find_instance_pid(&path) else {
        // 清了残留的停止文件，避免下次启动被"上一次的停止请求"当头一棒
        let _ = std::fs::remove_file(&stop_path);
        // pid 文件若指向一个已经死掉的 pid，也顺手清掉，别留着误导下一次排查
        if let Some(p) = read_pid(&pid_path) {
            if !pid_alive(p) {
                let _ = std::fs::remove_file(&pid_path);
            }
        }
        println!("{}", crate::i18n::tf(&format!("没有发现运行中的实例（{} 不存在或 pid 已失效）", pid_path.display()), &format!("no running instance ({} missing or stale)", pid_path.display())));
        return Ok(());
    };

    #[cfg(unix)]
    if let Some(unit) = systemd_unit_of(pid) {
        stop_via_systemd(&unit, pid, args.timeout, args.force).await?;
        let _ = std::fs::remove_file(&pid_path);
        let _ = std::fs::remove_file(&stop_path);
        return Ok(());
    }

    println!("{}", crate::i18n::tf(&format!("正在停止 optical（pid {pid}，优雅关闭，最多等 {}s）…", args.timeout), &format!("stopping optical (pid {pid}, graceful, waiting up to {}s)…", args.timeout)));
    // 先落停止请求文件；网关的 250ms 轮询会捡到它并走排空链
    std::fs::write(&stop_path, b"stop").with_context(|| {
        format!("写不了停止请求文件 {}（权限或目录不存在）", stop_path.display())
    })?;

    let started = std::time::Instant::now();
    loop {
        if !pid_alive(pid) {
            let _ = std::fs::remove_file(&pid_path);
            let _ = std::fs::remove_file(&stop_path);
            println!("{}", crate::i18n::tf(&format!("已停止（耗时 {:.1}s）", started.elapsed().as_secs_f64()), &format!("stopped in {:.1}s", started.elapsed().as_secs_f64())));
            return Ok(());
        }
        if started.elapsed().as_secs() >= args.timeout {
            if args.force {
                println!("{}", crate::i18n::tf(&format!("{}s 内未退出，强制结束 pid {pid}", args.timeout), &format!("still running after {}s; force-killing pid {pid}", args.timeout)));
                kill_hard(pid);
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                let _ = std::fs::remove_file(&pid_path);
                let _ = std::fs::remove_file(&stop_path);
                if pid_alive(pid) {
                    bail!("{}", crate::i18n::tf(&format!("强杀后进程仍未退出，请手动检查 pid {pid}"), &format!("process {pid} survived SIGKILL/taskkill; check it manually")));
                }
                println!("{}", crate::i18n::tr("已强制停止", "force-stopped"));
                return Ok(());
            }
            bail!(
                "{}s 内未退出（在途请求可能还在排空）。确认要硬杀就加 --force",
                args.timeout
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

pub async fn start_cmd(config_opt: Option<PathBuf>, args: crate::cli::StartArgs) -> Result<()> {
    let path = crate::config::resolve_path(config_opt);
    let (pid_path, _) = runtime_paths(&path);

    if let Some(pid) = find_instance_pid(&path) {
        if args.if_not_running {
            println!("{}", crate::i18n::tf(&format!("已在运行（pid {pid}），按 --if-not-running 直接返回"), &format!("already running (pid {pid}); returning due to --if-not-running")));
            return Ok(());
        }
        bail!("{}", crate::i18n::tf(&format!("已在运行（pid {pid}）。要重启用 `optical restart`"), &format!("already running (pid {pid}). Use `optical restart`")));
    }
    let _ = std::fs::remove_file(&pid_path);

    // systemd 单元已经存在但当前没跑：走 systemctl start，让进程回到 systemd 管理下；
    // 直接在 unit 外 spawn 会让 unit 状态仍是 inactive，之后 systemctl start 会抢端口。
    #[cfg(unix)]
    if let Some(unit) = systemd_unit_for_config(&path) {
        println!(
            "{}",
            crate::i18n::tf(
                &format!("实例由 systemd 托管（{unit}），改用 systemctl start…"),
                &format!("instance is managed by systemd ({unit}); using systemctl start…"),
            )
        );
        let st = std::process::Command::new("systemctl")
            .args(["start", &unit])
            .status()
            .with_context(|| format!("调用 systemctl start {unit} 失败"))?;
        if !st.success() {
            bail!(
                "{}",
                crate::i18n::tf(
                    &format!("systemctl start {unit} 失败（退出码 {:?}）；请检查 journalctl -u {unit}", st.code()),
                    &format!("systemctl start {unit} failed (exit {:?}); check journalctl -u {unit}", st.code()),
                )
            );
        }
        if args.wait > 0 {
            let admin = Config::load(&path)
                .map(|c| c.server.admin_listen)
                .unwrap_or_else(|_| crate::config::DEFAULT_ADMIN_LISTEN.to_string());
            wait_health(&path, &admin, args.wait).await?;
        }
        return Ok(());
    }

    let exe = std::env::current_exe().context("取不到当前可执行文件路径")?;
    let (pid, log_path) = spawn_gateway(&path, &exe, &args.run_args)?;
    println!("{}", crate::i18n::tf(&format!("已启动（pid {pid}），日志 {}", log_path.display()), &format!("started (pid {pid}), log {}", log_path.display())));

    // 等健康检查：光 spawn 成功不算数，端口可能被别人占着、证书可能炸了
    if args.wait > 0 {
        wait_started_healthy(&path, pid, &log_path, args.wait).await?;
    }
    Ok(())
}

/// 用指定可执行文件后台拉起网关（不查 systemd、不等健康），返回 (pid, 日志路径)。
/// start_cmd 与 update_cmd 共用：更新后要用"新二进制所在的路径"启动，而不是 CLI 自己。
fn spawn_gateway(path: &Path, exe: &Path, extra_args: &[String]) -> Result<(u32, PathBuf)> {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("run").arg("--config").arg(path);
    cmd.args(extra_args);
    // 脱离当前终端：输出进日志文件，stdin 断开，父子进程不共享信号
    let log_path = absolutize(&path.with_extension("out.log"));
    if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
        if let Ok(f2) = f.try_clone() {
            cmd.stdout(std::process::Stdio::from(f));
            cmd.stderr(std::process::Stdio::from(f2));
        }
    }
    cmd.stdin(std::process::Stdio::null());

    #[cfg(unix)]
    {
        // setsid：新会话，Ctrl+C 不会连带打死它（等价 nohup 的核心效果）
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }

    let child = cmd
        .spawn()
        .with_context(|| format!("启动失败：{}", exe.display()))?;
    Ok((child.id(), log_path))
}

/// 等刚拉起的进程通过健康检查；期间进程死掉就把日志尾巴带出来。
async fn wait_started_healthy(path: &Path, pid: u32, log_path: &Path, wait_secs: u64) -> Result<()> {
    let admin = Config::load(path)
        .map(|c| c.server.admin_listen)
        .unwrap_or_else(|_| crate::config::DEFAULT_ADMIN_LISTEN.to_string());
    let started = std::time::Instant::now();
    loop {
        // 先确认自己拉起来的那个进程还在：端口上有人应答 ≠ 是我们的进程。
        // 之前旧实例占着同一端口时，健康检查会被旧进程"代答"，部署脚本
        // 于是以为成功了，实际新进程早就 bind 失败退出。
        if !pid_alive(pid) {
            let tail = std::fs::read_to_string(log_path)
                .unwrap_or_default()
                .lines()
                .rev()
                .take(8)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            bail!(
                "{}",
                crate::i18n::tf(
                    &format!("进程启动后立即退出，日志尾部：\n{tail}"),
                    &format!("the process exited right after start; log tail://n{tail}"),
                )
            );
        }
        if health_ok(path, &admin).await {
            println!(
                "{}",
                crate::i18n::tf(
                    &format!("健康检查通过（{:.1}s）", started.elapsed().as_secs_f64()),
                    &format!("health check passed ({:.1}s)", started.elapsed().as_secs_f64()),
                )
            );
            return Ok(());
        }
        if started.elapsed().as_secs() >= wait_secs {
            bail!(
                "启动后 {}s 内健康检查未通过，请看 {}",
                wait_secs,
                log_path.display()
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

// ---------------- 自助更新（optical update） ----------------

/// 更新目标：显式 --bin > 运行中实例的真实 exe（Unix /proc/pid/exe）> 当前程序。
fn resolve_update_target(explicit: Option<&Path>, running_pid: Option<u32>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        let abs = absolutize(p);
        if !abs.is_file() {
            bail!("--bin 指向的文件不存在: {}", abs.display());
        }
        return Ok(abs);
    }
    #[cfg(unix)]
    if let Some(pid) = running_pid {
        if let Ok(link) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            let text = link.to_string_lossy();
            let real = text.strip_suffix(" (deleted)").unwrap_or(&text);
            if !real.is_empty() {
                return Ok(PathBuf::from(real));
            }
        }
    }
    let _ = running_pid;
    std::env::current_exe().context("取不到当前可执行文件路径")
}

/// 若当前命令行来自 `optical install` 的 PATH 副本（旁边有指向同一份配置的
/// optical.conf），把新二进制也同步过去——否则 `optical update` 更新了实例，
/// 下次敲 `optical ...` 还是那个旧副本。
fn sync_installed_copy(target: &Path, cfg_path: &Path, self_exe: Option<&Path>) {
    let Some(cur) = self_exe.map(Path::to_path_buf) else { return };
    if same_file_path(&cur, target) {
        return;
    }
    let Some(dir) = cur.parent() else { return };
    let pointer = dir.join(crate::config::INSTALL_CONF_POINTER);
    let Ok(txt) = std::fs::read_to_string(&pointer) else { return };
    let ptr_cfg = PathBuf::from(txt.trim());
    if !same_file_path(&ptr_cfg, &absolutize(cfg_path)) {
        return;
    }
    let tmp = crate::update::sibling_path(&cur, "new");
    if std::fs::copy(target, &tmp).is_err() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
    }
    if crate::update::swap_binary(&cur, &tmp).is_ok() {
        println!(
            "{}",
            crate::i18n::tf(
                &format!("已同步命令行副本：{}", cur.display()),
                &format!("also updated the CLI copy at {}", cur.display()),
            )
        );
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

pub async fn update_cmd(config_opt: Option<PathBuf>, args: crate::cli::UpdateArgs) -> Result<()> {
    let path = crate::config::resolve_path(config_opt);
    let running = find_instance_pid(&path);
    // 必须在换二进制之前取：Unix 上正在运行的 exe 被改名后 /proc/self/exe 会跟着改名，
    // 换完再取 current_exe() 就指向 .old 了。
    let self_exe = std::env::current_exe().ok();
    let target = resolve_update_target(args.bin.as_deref(), running)?;
    let cur_ver = env!("CARGO_PKG_VERSION");
    println!(
        "{}",
        crate::i18n::tf(
            &format!("目标二进制：{}（当前版本 v{cur_ver}）", target.display()),
            &format!("target binary: {} (current v{cur_ver})", target.display()),
        )
    );
    if let Some(pid) = running {
        println!(
            "{}",
            crate::i18n::tf(
                &format!("检测到运行中的实例（pid {pid}）"),
                &format!("running instance detected (pid {pid})"),
            )
        );
    }

    // 压缩包：本地路径优先，否则走 http/https 下载
    let src = args.url.trim().to_string();
    if src.is_empty() {
        bail!("需要给出 release zip 的下载链接（或本地 zip 路径）");
    }
    let mut temp_zip: Option<PathBuf> = None;
    let zip_path: PathBuf = if Path::new(&src).is_file() {
        absolutize(Path::new(&src))
    } else {
        let dest = crate::update::temp_zip_path("cli");
        println!(
            "{}",
            crate::i18n::tf(
                &format!("正在下载 {src} …"),
                &format!("downloading {src} …"),
            )
        );
        match crate::update::download_zip(&src, &dest).await {
            Ok(n) => {
                println!(
                    "{}",
                    crate::i18n::tf(
                        &format!("下载完成（{:.2} MB）", n as f64 / 1048576.0),
                        &format!("downloaded ({:.2} MB)", n as f64 / 1048576.0),
                    )
                );
                temp_zip = Some(dest.clone());
                dest
            }
            Err(e) => {
                let _ = std::fs::remove_file(&dest);
                return Err(e);
            }
        }
    };

    // 解压 + 校验 + 替换放到阻塞线程：sha256 / 解压是大二进制上的同步计算
    let target_c = target.clone();
    let zip_c = zip_path.clone();
    let staged = tokio::task::spawn_blocking(move || -> Result<UpdateOutcome> {
        let old_sha = crate::update::sha256_file(&target_c).unwrap_or_default();
        let st = crate::update::stage_from_zip(&zip_c, &target_c)?;
        let new_sha = crate::update::sha256_file(&st.new_bin).unwrap_or_default();
        let backup = crate::update::swap_binary(&target_c, &st.new_bin)?;
        Ok(UpdateOutcome {
            staged: st,
            backup,
            old_sha,
            new_sha,
        })
    })
    .await
    .map_err(|e| anyhow::anyhow!("更新任务异常：{e}"))?;
    if let Some(z) = &temp_zip {
        let _ = std::fs::remove_file(z);
    }
    let outcome = match staged {
        Ok(o) => o,
        Err(e) => return Err(e),
    };
    let short = |h: &str| -> String {
        if h.len() > 12 {
            format!("{}…", &h[..12])
        } else {
            h.to_string()
        }
    };
    println!(
        "{}",
        crate::i18n::tf(
            &format!(
                "已替换二进制：v{cur_ver} → v{}（{}，{:.2} MB）",
                outcome.staged.version,
                outcome.staged.zip_entry,
                outcome.staged.bytes as f64 / 1048576.0
            ),
            &format!(
                "binary replaced: v{cur_ver} → v{} ({}, {:.2} MB)",
                outcome.staged.version,
                outcome.staged.zip_entry,
                outcome.staged.bytes as f64 / 1048576.0
            ),
        )
    );
    println!(
        "{}",
        crate::i18n::tf(
            &format!(
                "  SHA-256  {} → {}
  旧文件备份 {}",
                short(&outcome.old_sha),
                short(&outcome.new_sha),
                outcome.backup.display()
            ),
            &format!(
                "  SHA-256  {} → {}
  backup {}",
                short(&outcome.old_sha),
                short(&outcome.new_sha),
                outcome.backup.display()
            ),
        )
    );
    if outcome.staged.version == cur_ver {
        println!(
            "{}",
            crate::i18n::tr(
                "目标版本与当前版本相同（重装/覆盖）",
                "target version equals the current one (reinstall/overwrite)",
            )
        );
    }

    sync_installed_copy(&target, &path, self_exe.as_deref());

    let Some(pid) = running else {
        println!(
            "{}",
            crate::i18n::tr(
                "当前没有运行中的实例，下次启动即生效",
                "no running instance; the new binary takes effect on next start",
            )
        );
        return Ok(());
    };
    if args.no_restart {
        println!(
            "{}",
            crate::i18n::tr(
                "按 --no-restart 未重启实例；旧进程仍在跑旧版本，执行 `optical restart` 生效",
                "not restarting (--no-restart); run `optical restart` to switch to the new binary",
            )
        );
        return Ok(());
    }

    #[cfg(not(unix))]
    let _ = pid;
    #[cfg(unix)]
    if let Some(unit) = systemd_unit_of(pid) {
        println!(
            "{}",
            crate::i18n::tf(
                &format!("实例由 systemd 托管（{unit}），改用 systemctl restart…"),
                &format!("instance is managed by systemd ({unit}); using systemctl restart…"),
            )
        );
        let st = std::process::Command::new("systemctl")
            .args(["restart", &unit])
            .status()
            .with_context(|| format!("调用 systemctl restart {unit} 失败"))?;
        if !st.success() {
            bail!(
                "{}",
                crate::i18n::tf(
                    &format!("systemctl restart {unit} 失败（退出码 {:?}）；请检查 journalctl -u {unit}", st.code()),
                    &format!("systemctl restart {unit} failed (exit {:?}); check journalctl -u {unit}", st.code()),
                )
            );
        }
        let admin = Config::load(&path)
            .map(|c| c.server.admin_listen)
            .unwrap_or_else(|_| crate::config::DEFAULT_ADMIN_LISTEN.to_string());
        wait_health(&path, &admin, 20).await?;
        println!(
            "{}",
            crate::i18n::tf(
                &format!("更新完成：v{cur_ver} → v{}", outcome.staged.version),
                &format!("update complete: v{cur_ver} → v{}", outcome.staged.version),
            )
        );
        return Ok(());
    }

    println!(
        "{}",
        crate::i18n::tr(
            "正在重启实例（停止旧进程 → 用新二进制拉起 → 等健康检查）…",
            "restarting the instance (stop old → start new binary → wait for health)…",
        )
    );
    stop_cmd(
        Some(path.clone()),
        crate::cli::StopArgs {
            timeout: 30,
            force: false,
        },
    )
    .await?;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (new_pid, log_path) = spawn_gateway(&path, &target, &[])?;
    println!(
        "{}",
        crate::i18n::tf(
            &format!("已启动新版本（pid {new_pid}），日志 {}", log_path.display()),
            &format!("started new version (pid {new_pid}), log {}", log_path.display()),
        )
    );
    wait_started_healthy(&path, new_pid, &log_path, 15).await?;
    println!(
        "{}",
        crate::i18n::tf(
            &format!("更新完成：v{cur_ver} → v{}", outcome.staged.version),
            &format!("update complete: v{cur_ver} → v{}", outcome.staged.version),
        )
    );
    Ok(())
}

struct UpdateOutcome {
    staged: crate::update::Staged,
    backup: PathBuf,
    old_sha: String,
    new_sha: String,
}

pub async fn restart_cmd(config_opt: Option<PathBuf>, args: crate::cli::StopArgs) -> Result<()> {
    let path = crate::config::resolve_path(config_opt);

    // systemd 托管：走 `systemctl restart`。之前用"写 stop 文件 + start 新进程"，
    // systemd 的 Restart=always 会在中间把旧进程重新拉起来，两个进程抢端口，
    // 结果 pid 文件被失败的一方覆盖成死 pid，之后 `optical stop` 直接说没实例。
    #[cfg(unix)]
    if let Some(pid) = find_instance_pid(&path) {
        if let Some(unit) = systemd_unit_of(pid) {
            println!(
                "{}",
                crate::i18n::tf(
                    &format!("实例由 systemd 托管（{unit}），改用 systemctl restart…"),
                    &format!("instance is managed by systemd ({unit}); using systemctl restart…"),
                )
            );
            let st = std::process::Command::new("systemctl")
                .args(["restart", &unit])
                .status()
                .with_context(|| format!("调用 systemctl restart {unit} 失败"))?;
            if !st.success() {
                bail!(
                    "{}",
                    crate::i18n::tf(
                        &format!("systemctl restart {unit} 失败（退出码 {:?}）；请检查 journalctl -u {unit}", st.code()),
                        &format!("systemctl restart {unit} failed (exit {:?}); check journalctl -u {unit}", st.code()),
                    )
                );
            }
            let admin = Config::load(&path)
                .map(|c| c.server.admin_listen)
                .unwrap_or_else(|_| crate::config::DEFAULT_ADMIN_LISTEN.to_string());
            wait_health(&path, &admin, 15).await?;
            return Ok(());
        }
    }

    stop_cmd(Some(path.clone()), args).await?;
    // 端口刚释放，给内核一点时间收回 TIME_WAIT/SO_REUSEADDR 之外的残留
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    start_cmd(
        Some(path),
        crate::cli::StartArgs {
            run_args: Vec::new(),
            wait: 15,
            if_not_running: false,
        },
    )
    .await
}

/// 找到正在运行的实例就返回其 pid。
/// 判定顺序：pid 文件 → 进程活着。刻意不去扫进程表猜"哪个 optical 是我们的"，
/// 一台机器多实例本来就该用不同 config（不同 data_dir）。
pub fn detect_running(config_opt: &Option<PathBuf>) -> Option<u32> {
    let path = crate::config::resolve_path(config_opt.clone());
    find_instance_pid(&path)
}

/// 日志候选位置。真实部署里日志出处五花八门：
/// - `optical start` 写的 `<配置名>.out.log`
/// - 手动 `> optical.log`（运维习惯）
/// - systemd 接管时根本没有文件（走 journal）
/// 按"存在且有内容"挑最新的一个，挑不到就如实说找不到。
fn log_candidates(config_path: &Path) -> Vec<PathBuf> {
    let cfg = Config::load(config_path).unwrap_or_default();
    let data_dir = cfg.resolve_paths(config_path).data_dir;
    let mut v = vec![
        config_path.with_extension("out.log"),
        config_path.with_extension("log"),
        data_dir.join("optical.log"),
        data_dir.join("optical.out.log"),
    ];
    // 配置目录下的 *.log 也带上：很多人就是 `./optical run > run.log`
    if let Some(dir) = config_path.parent() {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) == Some("log") {
                    v.push(p);
                }
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

fn pick_log(config_path: &Path) -> Option<PathBuf> {
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for p in log_candidates(config_path) {
        let Ok(meta) = std::fs::metadata(&p) else { continue };
        if meta.len() == 0 {
            continue;
        }
        let t = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        if best.as_ref().map(|(bt, _)| t > *bt).unwrap_or(true) {
            best = Some((t, p));
        }
    }
    best.map(|(_, p)| p)
}

pub async fn logs_cmd(config_opt: Option<PathBuf>, args: crate::cli::LogsArgs) -> Result<()> {
    let path = crate::config::resolve_path(config_opt);
    let running = detect_running(&Some(path.clone()));

    // 先把"这个实例是谁、活的吗"讲清楚，再给日志——只甩一段文本用户没法判断上下文
    match running {
        Some(pid) => println!("{}", crate::i18n::tf(
            &format!("实例运行中（pid {pid}）"),
            &format!("running (pid {pid})"),
        )),
        None => println!("{}", crate::i18n::tr(
            "没有检测到运行中的实例，下面是最近一次运行的日志",
            "no running instance detected; showing the last run's log",
        )),
    }

    let Some(log_path) = pick_log(&path) else {
        println!("{}", crate::i18n::tr(
            "找不到日志文件。若由 systemd 托管，请用 journalctl -u optical -f",
            "no log file found. If managed by systemd, use: journalctl -u optical -f",
        ));
        return Ok(());
    };
    println!("{}", crate::i18n::tf(
        &format!("日志（{}）", log_path.display()),
        &format!("log ({})", log_path.display()),
    ));

    if args.json {
        let meta = std::fs::metadata(&log_path).ok();
        println!(
            "{}",
            serde_json::json!({
                "path": log_path.display().to_string(),
                "bytes": meta.as_ref().map(|m| m.len()).unwrap_or(0),
                "pid": running,
            })
        );
        return Ok(());
    }

    let body = std::fs::read(&log_path).unwrap_or_default();
    let text = String::from_utf8_lossy(&body);
    let lines: Vec<&str> = text.lines().collect();
    let from = lines.len().saturating_sub(args.lines.max(1));
    for l in &lines[from..] {
        println!("{l}");
    }

    if args.follow {
        // 只追新增：先记下长度，之后按增量读，避免把整份日志再来一遍
        use std::io::{Read, Seek, SeekFrom};
        let mut offset = body.len() as u64;
        let mut fh = std::fs::File::open(&log_path).context("打开日志失败")?;
        fh.seek(SeekFrom::Start(offset)).ok();
        let mut buf = Vec::new();
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    println!();
                    println!("{}", crate::i18n::tr("已退出跟随", "stopped following"));
                    return Ok(());
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {
                    let len = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(offset);
                    if len < offset {
                        // 被截断/轮转：从头开始追
                        offset = 0;
                        let _ = fh.seek(SeekFrom::Start(0));
                    }
                    if len > offset {
                        buf.clear();
                        fh.read_to_end(&mut buf).ok();
                        offset = len;
                        print!("{}", String::from_utf8_lossy(&buf));
                        use std::io::Write;
                        let _ = std::io::stdout().flush();
                    }
                }
            }
        }
    }
    Ok(())
}

/// 探针：管理面可能已经是 HTTPS（admin.tls=auto），两种都试，自签直接放行。
async fn health_ok(path: &Path, admin: &str) -> bool {
    for scheme in ["http", "https"] {
        let url = format!("{scheme}://{}/api/health", connect_addr(admin));
        let mut cmd = tokio::process::Command::new("curl");
        cmd.args(["-sf", "-m", "3"]);
        if scheme == "https" {
            cmd.arg("-k");
        }
        cmd.arg(&url);
        if let Ok(st) = cmd.status().await {
            if st.success() {
                return true;
            }
        }
        // 没有 curl 的平台：退回内置 HTTP 客户端（只管 http，https 自签拿不到）
        if scheme == "http" && http_get(path, admin, "/api/health").await.is_ok() {
            return true;
        }
    }
    false
}

// ---------------- 首次配置向导（setup）----------------

/// 问一句，回车走默认值。非交互环境（管道/CI）直接返回 None，调用方走默认。
fn ask(prompt_zh: &str, prompt_en: &str, default: Option<&str>) -> Option<String> {
    use std::io::Write;
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return None;
    }
    let hint = match default {
        Some(d) if !d.is_empty() => format!(" [{d}]"),
        _ => String::new(),
    };
    print!("{}{hint}: ", crate::i18n::tr(prompt_zh, prompt_en));
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return None;
    }
    let line = line.trim().to_string();
    if line.is_empty() {
        default.map(str::to_string)
    } else {
        Some(line)
    }
}

fn ask_choice(prompt_zh: &str, prompt_en: &str, choices: &[(&str, &str)], default: &str) -> String {
    let menu: Vec<String> = choices
        .iter()
        .enumerate()
        .map(|(i, (k, zh_en))| format!("  {}. {}", i + 1, zh_en))
        .collect();
    println!("{}", crate::i18n::tr(prompt_zh, prompt_en));
    for m in &menu {
        println!("{m}");
    }
    let d = choices
        .iter()
        .position(|(k, _)| *k == default)
        .map(|i| (i + 1).to_string())
        .unwrap_or_else(|| default.to_string());
    let ans = ask("选择", "choice", Some(&d)).unwrap_or(d);
    // 既接受序号也接受名字，脚本里两种写法都自然
    if let Ok(n) = ans.parse::<usize>() {
        if n >= 1 && n <= choices.len() {
            return choices[n - 1].0.to_string();
        }
    }
    let lower = ans.to_ascii_lowercase();
    for (k, _) in choices {
        if *k == lower {
            return k.to_string();
        }
    }
    default.to_string()
}

/// 判断是不是 IP 字面量（决定"IP 证书"还是"域名证书"路径）
fn is_ip_literal(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

fn certbot_available() -> bool {
    std::process::Command::new("certbot")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// 用 certbot 走 standalone 申请域名证书。
/// 为什么是 standalone：向导跑在网关启动之前，80 端口还是空的；
/// webroot 需要有个已在跑的静态站点，第一次配置时并不存在。
async fn acme_issue(domain: &str, email: Option<&str>, out_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    if is_ip_literal(domain) {
        bail!(crate::i18n::tr(
            "ACME 不支持为纯 IP 签发（Let's Encrypt 的 IP 证书还没对公众开放 certbot 入口）。请改选自签或引用已有证书。",
            "ACME cannot issue for a bare IP here. Choose self-signed or point to an existing certificate."
        ));
    }
    if !certbot_available() {
        bail!(crate::i18n::tr(
            "没找到 certbot。装一个（apt install certbot）后重试，或改选自签/引用路径。",
            "certbot not found. Install it (apt install certbot) or choose self-signed / existing path."
        ));
    }
    let mail = email.unwrap_or("admin@example.com");
    println!("{}", crate::i18n::tf(
        &format!("正在用 certbot 申请 {domain} 的证书（HTTP-01，需要公网 80 可达）…"),
        &format!("requesting a certificate for {domain} via certbot (HTTP-01; port 80 must be reachable)…"),
    ));
    let out = tokio::process::Command::new("certbot")
        .args([
            "certonly",
            "--standalone",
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
        .context("执行 certbot 失败")?;
    if !out.status.success() {
        let tail: String = String::from_utf8_lossy(&out.stderr)
            .lines()
            .rev()
            .take(6)
            .collect::<Vec<_>>()
            .join("\n");
        bail!(
            "{}",
            crate::i18n::tf(
                &format!("certbot 申请失败：\n{tail}"),
                &format!("certbot failed:/n{tail}"),
            )
        );
    }
    // certbot 的输出目录是约定的；直接引用它（续期由 certbot timer 负责，
    // 网关只读并在文件变化时热载）
    let live = PathBuf::from(format!("/etc/letsencrypt/live/{domain}"));
    let cert = live.join("fullchain.pem");
    let key = live.join("privkey.pem");
    if !cert.exists() || !key.exists() {
        bail!(
            "{}",
            crate::i18n::tr(
                "certbot 报告成功但找不到 fullchain.pem/privkey.pem，请检查 /etc/letsencrypt/live",
                "certbot reported success but fullchain.pem/privkey.pem are missing under /etc/letsencrypt/live"
            )
        );
    }
    // 顺手落一份副本到 tls_dir：容器/迁移时带走目录就能继续用
    std::fs::create_dir_all(out_dir).ok();
    Ok((cert, key))
}

async fn download_to(url: &str, dst: &Path) -> Result<()> {
    println!("{}", crate::i18n::tf(
        &format!("下载 {url} → {}", dst.display()),
        &format!("downloading {url} → {}", dst.display()),
    ));
    let out = tokio::process::Command::new("curl")
        .args(["-fsSL", "-m", "30", "-o"])
        .arg(dst)
        .arg(url)
        .output()
        .await
        .context("执行 curl 失败（需要系统里有 curl）")?;
    if !out.status.success() {
        bail!(
            "{}",
            crate::i18n::tf(
                &format!("下载失败：{url}（curl 退出码 {:?}）", out.status.code()),
                &format!("download failed: {url} (curl exit {:?})", out.status.code()),
            )
        );
    }
    Ok(())
}

pub async fn setup_cmd(config_opt: Option<PathBuf>, args: crate::cli::SetupArgs) -> Result<()> {
    use crate::cli::CertSource;

    let path = crate::config::resolve_path(config_opt);
    let abs = absolutize(&path);
    let mut cfg = if path.exists() {
        Config::load(&path).unwrap_or_default()
    } else {
        crate::config::demo_config()
    };
    let tls_dir = cfg.resolve_paths(&abs).tls_dir.clone();

    println!("{}", crate::i18n::tr(
        "Optical 配置向导 —— 只处理「WebUI 怎么被访问」这一件事，其余保持原样",
        "Optical setup — only configures how the WebUI is reached; everything else is left as-is",
    ));
    println!("{}", crate::i18n::tr(
        "提示：NAT 服务器（公网 IP 不在本机网卡上）和纯 IPv6 服务器上，下面这些基于域名/公网可达性的方案可能不可用。",
        "Note: on NAT'd hosts (public IP not on a local interface) and IPv6-only hosts, domain/public-reachability based options may not work.",
    ));

    // 1) WebUI 是否走 HTTPS
    let no_ssl = args.no_webui_ssl
        || (!args.yes
            && matches!(
                ask_choice(
                    "WebUI 是否启用 HTTPS？",
                    "Enable HTTPS for the WebUI?",
                    &[("on", "是（推荐） / yes (recommended)"), ("off", "否（仅明文，排查用） / no (plaintext, for troubleshooting)")],
                    "on",
                )
                .as_str(),
                "off"
            ));
    if no_ssl {
        cfg.admin.tls = "off".into();
        cfg.save(&abs)?;
        println!("{}", crate::i18n::tf(
            &format!("已关闭 WebUI 的 HTTPS（admin.tls = off）→ {}（重启实例后生效）", abs.display()),
            &format!("WebUI HTTPS disabled (admin.tls = off); restart the instance to apply → {}", abs.display()),
        ));
        println!("{}", crate::i18n::tr(
            "注意：明文下会话 cookie 不加 Secure，公网暴露时可被嗅探。",
            "Warning: over plaintext the session cookie is not Secure and can be sniffed on a public network.",
        ));
        return Ok(());
    }
    cfg.admin.tls = "auto".into();

    // 2) 绑哪个名字（域名或 IP）；留空 = 只自签，证书里带本机 IP
    let domain = match args.domain.clone() {
        Some(d) => Some(d),
        None if args.yes => None,
        None => ask(
            "WebUI 用哪个域名或 IP 访问？（留空 = 自签，证书自动包含本机 IP）",
            "Which domain or IP will the WebUI be served on? (empty = self-signed with local IPs)",
            None,
        ),
    };
    let domain = domain.map(|d| d.trim().to_string()).filter(|d| !d.is_empty());

    // 3) 证书来源
    let source_raw = match args.cert_source.clone() {
        Some(s) => s,
        None if args.yes => "self-signed".to_string(),
        None => {
            let is_ip = domain.as_deref().map(is_ip_literal).unwrap_or(true);
            ask_choice(
                "证书从哪来？",
                "Where should the certificate come from?",
                &[
                    (
                        "acme",
                        "向 Let's Encrypt 申请（需要域名 + 公网 80） / request from Let's Encrypt (needs domain + public 80)",
                    ),
                    ("self-signed", "自签（域名/IP 都行，浏览器会提示） / self-signed (browser warning)"),
                    ("url", "从外部地址下载 / download from URL"),
                    ("path", "引用本机已有文件 / use existing files on this host"),
                ],
                if is_ip { "self-signed" } else { "acme" },
            )
        }
    };
    let source = match source_raw.to_ascii_lowercase().as_str() {
        "acme" | "letsencrypt" | "le" => CertSource::Acme,
        "self-signed" | "selfsigned" | "self" => CertSource::SelfSigned,
        "url" | "download" => CertSource::Url,
        "path" | "file" => CertSource::Path,
        other => bail!(
            "{}",
            crate::i18n::tf(
                &format!("不认识的证书来源：{other}（支持 acme / self-signed / url / path）"),
                &format!("unknown cert source: {other} (acme / self-signed / url / path)"),
            )
        ),
    };

    // 4) 按来源落地
    match source {
        CertSource::Acme => {
            let d = domain.clone().ok_or_else(|| {
                anyhow::anyhow!(crate::i18n::tr(
                    "ACME 申请必须给域名（--domain）",
                    "ACME requires a domain (--domain)"
                ))
            })?;
            let email = match args.email.clone() {
                Some(e) => Some(e),
                None if args.yes => None,
                None => ask(
                    "ACME 联系邮箱（到期提醒，可留空）",
                    "ACME contact email (expiry notices; can be empty)",
                    None,
                ),
            };
            let (cert, key) = acme_issue(&d, email.as_deref(), &tls_dir).await?;
            cfg.tls.cert = cert.display().to_string();
            cfg.tls.key = key.display().to_string();
            // 域名写进 SAN：自签降级时也能签对名字
            if !cfg.tls.san.iter().any(|s| s == &d) {
                cfg.tls.san.push(d.clone());
            }
            println!("{}", crate::i18n::tf(
                &format!("已引用 Let's Encrypt 证书：{}", cert.display()),
                &format!("using Let's Encrypt certificate: {}", cert.display()),
            ));
            println!("{}", crate::i18n::tr(
                "续期由 certbot 定时任务负责；网关会在文件变化时热载（QUIC 需重启）。",
                "Renewal is handled by the certbot timer; the gateway hot-reloads on file change (QUIC needs a restart).",
            ));
        }
        CertSource::SelfSigned => {
            // 自签不用写 cert/key —— 留空即由网关自己生成，SAN 由 tls.san + 本机 IP 组成
            cfg.tls.cert = String::new();
            cfg.tls.key = String::new();
            if let Some(d) = &domain {
                if is_ip_literal(d) {
                    // IP 证书：IP 必须在 SAN 里，否则用 IP 访问会报"名称不匹配"
                    if !cfg.tls.san.iter().any(|s| s == d) {
                        cfg.tls.san.push(d.clone());
                    }
                } else if !cfg.tls.san.iter().any(|s| s == d) {
                    cfg.tls.san.push(d.clone());
                }
            }
            println!("{}", crate::i18n::tr(
                "已选择自签：启动时生成 <tls_dir>/dev-cert.pem，浏览器会提示不受信任（点「继续访问」即可）",
                "self-signed selected: dev-cert.pem is generated at startup; browsers will warn (click through it)",
            ));
            if let Some(d) = &domain {
                println!("{}", crate::i18n::tf(
                    &format!("证书将包含：{d}"),
                    &format!("certificate will cover: {d}"),
                ));
            }
        }
        CertSource::Url => {
            let cert_url = match args.cert_url.clone() {
                Some(u) => u,
                None => ask(
                    "证书链（fullchain.pem）下载地址",
                    "URL of the certificate chain (fullchain.pem)",
                    None,
                )
                .ok_or_else(|| anyhow::anyhow!("需要 --cert-url"))?,
            };
            let key_url = match args.key_url.clone() {
                Some(u) => u,
                None => ask("私钥（privkey.pem）下载地址", "URL of the private key (privkey.pem)", None)
                    .ok_or_else(|| anyhow::anyhow!("需要 --key-url"))?,
            };
            std::fs::create_dir_all(&tls_dir).ok();
            let cert_dst = tls_dir.join("downloaded-fullchain.pem");
            let key_dst = tls_dir.join("downloaded-privkey.pem");
            download_to(&cert_url, &cert_dst).await?;
            download_to(&key_url, &key_dst).await?;
            // 落盘权限收紧：私钥不该被同机其他用户读到
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&key_dst, std::fs::Permissions::from_mode(0o600));
            }
            cfg.tls.cert = cert_dst.display().to_string();
            cfg.tls.key = key_dst.display().to_string();
        }
        CertSource::Path => {
            let cert = match args.cert.clone() {
                Some(c) => c,
                None => ask("证书文件路径（PEM）", "certificate file path (PEM)", None)
                    .ok_or_else(|| anyhow::anyhow!("需要 --cert"))?,
            };
            let key = match args.key.clone() {
                Some(k) => k,
                None => ask("私钥文件路径（PEM）", "private key path (PEM)", None)
                    .ok_or_else(|| anyhow::anyhow!("需要 --key"))?,
            };
            // 立刻校验：路径写错现在就说，别等启动时才 502
            for (p, what) in [(&cert, "cert"), (&key, "key")] {
                if !std::path::Path::new(p).exists() {
                    bail!(
                        "{}",
                        crate::i18n::tf(
                            &format!("{what} 不存在：{p}"),
                            &format!("{what} does not exist: {p}"),
                        )
                    );
                }
            }
            cfg.tls.cert = cert;
            cfg.tls.key = key;
        }
    }

    // 4.5) 端口：默认 9100 意味着还要多开一个公网端口，
    //      而 443/8443 往往已经在安全组里放行了——顺手问一句能省掉一堆"打不开"。
    let cur_port = port_of(&cfg.server.admin_listen);
    if !args.yes {
        let pick = ask_choice(
            "WebUI 端口要不要改成 443 或 8443？（9100 需要额外放行）",
            "Change the WebUI port to 443 or 8443? (9100 needs an extra firewall rule)",
            &[
                ("keep", "保持 9100 / keep 9100"),
                ("443", "改到 443 / use 443"),
                ("8443", "改到 8443 / use 8443"),
            ],
            "keep",
        );
        if pick == "443" || pick == "8443" {
            // 443 常被网关自己的 HTTPS 占着：撞了就是启动失败，必须当场讲清楚
            let gw_port = port_of(&cfg.tls.listen);
            if pick == gw_port && cfg.tls.enabled {
                println!("{}", crate::i18n::tf(
                    &format!("注意：网关 HTTPS 已占用 {gw_port}，管理面改用 {pick} 会冲突；已自动退到 8443"),
                    &format!("note: gateway HTTPS already uses {gw_port}; falling back to 8443"),
                ));
                set_admin_port(&mut cfg, "8443");
            } else {
                set_admin_port(&mut cfg, &pick);
            }
            println!("{}", crate::i18n::tf(
                &format!("WebUI 端口：{cur_port} → {}", port_of(&cfg.server.admin_listen)),
                &format!("WebUI port: {cur_port} → {}", port_of(&cfg.server.admin_listen)),
            ));
        }
    }

    // 5) 落盘 + 结果摘要
    cfg.save(&abs)?;
    println!();
    println!("{}", crate::i18n::tf(
        &format!("已写入 {}（admin.tls = auto）", abs.display()),
        &format!("written to {} (admin.tls = auto)", abs.display()),
    ));
    if let Some(d) = &domain {
        println!("{}", crate::i18n::tf(
            &format!("WebUI 地址：https://{d}:{}", port_of(&cfg.server.admin_listen)),
            &format!("WebUI: https://{d}:{}", port_of(&cfg.server.admin_listen)),
        ));
    }
    println!("{}", crate::i18n::tr(
        "下一步：optical start（后台启动并等健康检查通过）",
        "next: optical start (starts in background and waits for health)",
    ));
    Ok(())
}

/// 只换端口保留监听地址：`0.0.0.0:9100` → `0.0.0.0:443`
fn set_admin_port(cfg: &mut Config, port: &str) {
    let host = cfg
        .server
        .admin_listen
        .rsplit_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| "0.0.0.0".to_string());
    cfg.server.admin_listen = format!("{host}:{port}");
}

fn port_of(listen: &str) -> String {
    listen.rsplit(':').next().unwrap_or("19100").to_string()
}

// ---------------- 还原到初始状态 ----------------

pub async fn restore_cmd(config_opt: Option<PathBuf>, args: crate::cli::RestoreArgs) -> Result<()> {
    let path = crate::config::resolve_path(config_opt);
    let abs = absolutize(&path);

    if let Some(pid) = detect_running(&Some(path.clone())) {
        bail!(
            "{}",
            crate::i18n::tf(
                &format!("实例正在运行（pid {pid}），先 `optical stop` 再还原，避免它把配置又写回去"),
                &format!("instance is running (pid {pid}); run `optical stop` first so it can't write the config back"),
            )
        );
    }

    let cfg = Config::load(&abs).unwrap_or_default();
    let paths = cfg.resolve_paths(&abs);
    let scope_all = args.all;
    let with_certs = args.with_certs || scope_all;
    let with_history = scope_all;

    println!("{}", crate::i18n::tr(
        "将要还原的内容：",
        "the following will be reset:",
    ));
    println!("  {} {}", crate::i18n::tr("配置", "config"), abs.display());
    if with_certs {
        println!("  {} {}", crate::i18n::tr("证书目录", "tls dir"), paths.tls_dir.display());
    }
    if with_history {
        println!("  {} {}", crate::i18n::tr("配置快照", "snapshots"), paths.config_history.display());
        println!("  {} {}", crate::i18n::tr("审计日志", "audit log"), paths.audit_file.display());
        println!("  {} {}", crate::i18n::tr("ACME 验证目录", "acme webroot"), paths.data_dir.join("acme-webroot").display());
    }
    if args.config_only {
        println!("{}", crate::i18n::tr(
            "（--config-only：只动配置文件，证书/日志/审计保留）",
            "(--config-only: only the config file is touched; certs/logs/audit are kept)",
        ));
    }

    if !args.yes {
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            bail!(
                "{}",
                crate::i18n::tr(
                    "非交互环境必须加 --yes 才会执行（这是破坏性操作）",
                    "refusing to run in a non-interactive shell without --yes (destructive)",
                )
            );
        }
        let ans = ask(
            "确认继续？输入 yes 执行，其它任意键取消",
            "continue? type yes to proceed, anything else cancels",
            Some("no"),
        )
        .unwrap_or_else(|| "no".into());
        if ans.trim() != "yes" {
            println!("{}", crate::i18n::tr("已取消，什么都没改", "cancelled; nothing changed"));
            return Ok(());
        }
    }

    // 先备份再动手：还原是破坏性操作，"后悔药"必须自动给，而不是让用户自己想起备份
    if abs.exists() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let bak = PathBuf::from(format!("{}.bak.{ts}", abs.display()));
        std::fs::copy(&abs, &bak).with_context(|| format!("备份配置失败: {}", bak.display()))?;
        println!("{}", crate::i18n::tf(
            &format!("已备份原配置 → {}", bak.display()),
            &format!("backed up the old config → {}", bak.display()),
        ));
    }

    // 干净的初始配置：不保留任何示例路由/站点/应用
    crate::config::demo_config().save(&abs)?;
    println!("{}", crate::i18n::tf(
        &format!("配置已重置 → {}", abs.display()),
        &format!("config reset → {}", abs.display()),
    ));

    let mut removed = 0usize;
    if with_certs {
        removed += remove_dir_all_count(&paths.tls_dir);
    }
    if with_history {
        removed += remove_dir_all_count(&paths.config_history);
        removed += remove_file_count(&paths.audit_file);
        removed += remove_dir_all_count(&paths.data_dir.join("acme-webroot"));
        // 运行期产物：pid/stop/本地令牌
        removed += remove_file_count(&paths.data_dir.join("optical.pid"));
        removed += remove_file_count(&paths.data_dir.join("optical.stop"));
        removed += remove_file_count(&abs.with_extension("token"));
    }
    println!("{}", crate::i18n::tf(
        &format!("已清理 {removed} 项"),
        &format!("removed {removed} item(s)"),
    ));
    println!("{}", crate::i18n::tr(
        "下次启动会生成新的管理口令并打印到控制台。",
        "the next start will generate a new admin password and print it on the console.",
    ));
    Ok(())
}

fn remove_dir_all_count(p: &Path) -> usize {
    if !p.exists() {
        return 0;
    }
    match std::fs::remove_dir_all(p) {
        Ok(_) => 1,
        Err(e) => {
            tracing::warn!(path = %p.display(), error = %e, "删除目录失败");
            0
        }
    }
}

fn remove_file_count(p: &Path) -> usize {
    if !p.exists() {
        return 0;
    }
    match std::fs::remove_file(p) {
        Ok(_) => 1,
        Err(e) => {
            tracing::warn!(path = %p.display(), error = %e, "删除文件失败");
            0
        }
    }
}

pub async fn status_cmd(config_opt: Option<PathBuf>, args: StatusArgs) -> Result<()> {


    let path = crate::config::resolve_path(config_opt);
    let admin = match args.admin {
        Some(a) => a,
        None => Config::load(&path)
            .map(|c| c.server.admin_listen)
            .unwrap_or_else(|_| crate::config::DEFAULT_ADMIN_LISTEN.to_string()),
    };

    let (body, scheme) = match api_fetch(&path, &admin, "/api/status").await {
        Ok(v) => v,
        Err(e) => bail!(
            "连不上管理面 {}://{}（实例可能没启动）: {e}",
            "http/https",
            connect_addr(&admin)
        ),
    };

    if args.json {
        println!("{body}");
        return Ok(());
    }

    let v: serde_json::Value = serde_json::from_str(&body).context("返回内容不是合法 JSON")?;
    let g = |k: &str| v.get(k).cloned().unwrap_or(serde_json::Value::Null);
    let num = |o: &serde_json::Value, k: &str| o.get(k).and_then(|x| x.as_u64()).unwrap_or(0);

    println!("optical {} @ {scheme}://{admin}", g("version"));
    println!("  {:<9} {}", crate::i18n::tr("状态", "state"), if g("ok").as_bool().unwrap_or(false) { crate::i18n::tr("运行中", "running") } else { crate::i18n::tr("异常", "degraded") });
    println!("  {:<9} http://{}", crate::i18n::tr("网关", "gateway"), g("listen").as_str().unwrap_or("-"));
    if let Some(tls) = v.get("tls") {
        if tls.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false) {
            println!(
                "  HTTPS     https://{}  [{}]",
                tls.get("listen").and_then(|x| x.as_str()).unwrap_or("-"),
                tls.get("min_version").and_then(|x| x.as_str()).unwrap_or("-")
            );
        }
    }
    let up_shown = if g("default_upstream_enabled").as_bool() == Some(false) {
        crate::i18n::tr("已禁用", "disabled").to_string()
    } else {
        g("default_upstream").as_str().unwrap_or("-").to_string()
    };
    println!("  {:<9} {}", crate::i18n::tr("默认上游", "upstream"), up_shown);
    println!("  {:<9} {}/{}", crate::i18n::tr("路由/后端", "routes/backends"), g("routes"), g("backends"));
    if let Some(w) = v.get("waf") {
        println!(
            "  WAF       {} mode={} threshold={}",
            if w.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false) { "on" } else { "off" },
            w.get("mode").and_then(|x| x.as_str()).unwrap_or("-"),
            w.get("score_threshold").and_then(|x| x.as_u64()).unwrap_or(0)
        );
    }
    println!("  运行时长  {}s", g("uptime_secs"));
    if let Some(m) = v.get("metrics") {
        println!(
            "  流量      入 {} / 出 {}",
            human_bytes(num(m, "bytes_in")),
            human_bytes(num(m, "bytes_out"))
        );
        println!(
            "  请求      {} 总 / {} 错误 / 平均上游 {}ms",
            num(m, "requests"),
            num(m, "errors"),
            num(m, "avg_upstream_ms")
        );
        let hit_rate = m.get("cache_hit_rate").and_then(|x| x.as_f64()).unwrap_or(0.0);
        println!(
            "  缓存      命中率 {:.1}%（命中 {} / 未命中 {}）",
            hit_rate,
            num(m, "cache_hit"),
            num(m, "cache_miss")
        );
        let waf_rate = m.get("waf_hit_rate").and_then(|x| x.as_f64()).unwrap_or(0.0);
        println!(
            "  规则命中  {:.2}% / 拦截 {} 次 / 跳过检查 {} 次",
            waf_rate,
            num(m, "waf_blocks"),
            num(m, "waf_skipped")
        );
        println!(
            "  连接      WS 升级 {} / TLS 握手 {} / 重载 {}",
            num(m, "ws_upgrades"),
            num(m, "tls_handshakes"),
            num(m, "reloads")
        );
    }
    if let Some(c) = v.get("conns") {
        println!("  在线连接  {} 条 / {} 个 IP", num(c, "active"), num(c, "ips"));
    }
    println!("  配置      {}", g("config_path").as_str().unwrap_or("-"));
    Ok(())
}

fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// 尽力通知运行中的实例重载；失败静默（mtime 轮询会兜住）。
/// 把"监听地址"换成"可连接地址"：`0.0.0.0` / `[::]` / `::` 是绑所有网卡的通配地址，
/// **不能当连接目标**。本地 CLI 要连同一台机器上的实例，得换成回环地址——
/// 否则 passwd 写完配置后热重载连不上，实例还用旧口令，看起来就是"改了不生效"。
/// status / route / config 的热重载通知都走这条路。
fn connect_addr(admin: &str) -> String {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    match admin.parse::<SocketAddr>() {
        Ok(mut addr) => {
            if addr.ip().is_unspecified() {
                addr.set_ip(match addr.ip() {
                    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                });
            }
            addr.to_string()
        }
        Err(_) => admin.to_string(),
    }
}

async fn notify_reload(config_path: &Path, admin: &str) {
    let uri = format!("http://{}/api/reload", connect_addr(admin));
    let mut builder = Request::post(uri);
    if let Some(token) = load_token(config_path) {
        builder = builder.header("cookie", format!("optical_sid={token}"));
    }
    if let Ok(req) = builder.body(crate::body::empty_body()) {
        let _ = tokio::time::timeout(Duration::from_millis(800), http_request(req)).await;
    }
}

async fn http_get(config_path: &Path, addr: &str, path: &str) -> Result<String> {
    let mut builder = Request::builder()
        .uri(format!("http://{}{path}", connect_addr(addr)))
        .header("accept", "application/json");
    if let Some(token) = load_token(config_path) {
        builder = builder.header("cookie", format!("optical_sid={token}"));
    }
    let req = builder.body(crate::body::empty_body())?;
    let body = tokio::time::timeout(Duration::from_millis(1500), http_request(req))
        .await
        .context("请求超时")??;
    Ok(String::from_utf8_lossy(&body).to_string())
}

/// 带 scheme 兜底的取数：管理面可能是明文，也可能因为 `admin.tls = auto` 变成
/// HTTPS 自签。CLI 不该逼用户记住这件事——两种都试，谁通用谁。
///
/// 为什么走 curl 而不是内置客户端：管理面 `tls = auto` 时是自签证书，
/// 内置客户端只校验系统根证书，`-k` 的「自签也接受」语义还得单独实现。
async fn api_fetch(config_path: &Path, addr: &str, path: &str) -> Result<(String, &'static str)> {
    let host = connect_addr(addr);
    let token = load_token(config_path);
    for (scheme, insecure) in [("http", false), ("https", true)] {
        let mut cmd = tokio::process::Command::new("curl");
        cmd.args(["-sf", "-m", "3"]);
        if insecure {
            cmd.arg("-k");
        }
        cmd.args(["-H", "accept: application/json"]);
        if let Some(t) = &token {
            cmd.args(["-H", &format!("cookie: optical_sid={t}")]);
        }
        cmd.arg(format!("{scheme}://{host}{path}"));
        cmd.stdout(std::process::Stdio::piped());
        match cmd.output().await {
            Ok(o) if o.status.success() => {
                return Ok((String::from_utf8_lossy(&o.stdout).to_string(), scheme));
            }
            _ => continue,
        }
    }
    // 没有 curl 的环境退回内置客户端（只支持明文）
    let body = http_get(config_path, addr, path).await?;
    Ok((body, "http"))
}

async fn http_request(req: Request<crate::body::Body>) -> Result<Bytes> {
    let resp = crate::client::fetch(req).await?;
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_bytes();
    Ok(body)
}



/// 启动横幅：Speed 字体的 "Optical" ASCII 艺术字。
/// 用 pyfiglet(font="speed") 生成后硬编码——为一个启动横幅引入 figlet 依赖不值当。
/// 仅 stdout 是终端时着色；重定向到文件就不塞 ANSI 转义码，日志保持干净。
fn print_banner() {
    const BANNER: &str = r#"_______        __________             ______
__  __ \_________  /___(_)___________ ___  /
_  / / /__  __ \  __/_  /_  ___/  __ `/_  /
/ /_/ /__  /_/ / /_ _  / / /__ / /_/ /_  /
\____/ _  .___/\__/ /_/  \___/ \__,_/ /_/
       /_/
"#;
    if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        println!("\x1b[36m{}\x1b[0m", BANNER);
        println!("\x1b[36moptical {} · ZAKOFLARE\x1b[0m", env!("CARGO_PKG_VERSION"));
    } else {
        println!("{}", BANNER);
        println!("optical {} · ZAKOFLARE", env!("CARGO_PKG_VERSION"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_paths_follow_config_location() {
        let dir = std::env::temp_dir().join(format!("optical-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("optical.toml");
        std::fs::write(&cfg_path, "[server]\nlisten = \"127.0.0.1:1\"\n").unwrap();

        let (pid, stop) = runtime_paths(&cfg_path);
        // pid 与停止请求必须在同一个 data_dir 里，否则 stop 找不到实例
        assert_eq!(pid.parent(), stop.parent());
        assert_eq!(pid.file_name().unwrap(), "optical.pid");
        assert_eq!(stop.file_name().unwrap(), "optical.stop");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ip_literal_detection_drives_cert_path() {
        // 这条判断决定走"IP 证书"还是"域名证书"：判错会让 ACME 去打一个 IP，
        // 或者让自签漏掉 IP SAN（浏览器就会报名称不匹配）
        assert!(is_ip_literal("8.217.150.133"));
        assert!(is_ip_literal("127.0.0.1"));
        assert!(is_ip_literal("::1"));
        assert!(!is_ip_literal("optical-dash.zakoflare.com"));
        assert!(!is_ip_literal(""));
        assert!(!is_ip_literal("8.217.150"));
    }

    #[test]
    fn port_of_handles_v4_v6_and_bare() {
        assert_eq!(port_of("0.0.0.0:9100"), "9100");
        assert_eq!(port_of("[::1]:19100"), "19100");
        assert_eq!(port_of("127.0.0.1:19100"), "19100");
    }

    #[test]
    fn cmdline_matches_only_the_same_config_instance() {
        let argv = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // 用临时目录拼出平台相关的绝对路径：Windows 上 /opt/... 不是绝对路径
        let dir = std::env::temp_dir().join(format!("optical-cmdline-{}", std::process::id()));
        let cfg = dir.join("optical.toml");
        let cfg_s = cfg.to_string_lossy().to_string();
        let shadow_s = dir.join("shadow.toml").to_string_lossy().to_string();

        // 标准 systemd ExecStart
        assert!(cmdline_matches_instance(
            &argv(&["/opt/Optical/optical", "run", "--config", &cfg_s]),
            None,
            &cfg
        ));
        // --config= 与相对路径（按进程 cwd 解析）
        assert!(cmdline_matches_instance(
            &argv(&["optical", "run", "--config=./optical.toml"]),
            Some(&dir),
            &cfg
        ));
        // 影子配置（别的目录里的同名 toml）不能认成本实例
        assert!(!cmdline_matches_instance(
            &argv(&["/opt/Optical/optical", "run", "--config", &shadow_s]),
            None,
            &cfg
        ));
        // 不是 run 子命令（passwd / stop 之类）不能认
        assert!(!cmdline_matches_instance(
            &argv(&["optical", "passwd", "x", "--config", &cfg_s]),
            None,
            &cfg
        ));
        // 别的程序即使带同样参数也不能认
        assert!(!cmdline_matches_instance(
            &argv(&["/usr/bin/python3", "run", "--config", &cfg_s]),
            None,
            &cfg
        ));
        // 无 --config 时按 cwd 下的 optical.toml 匹配
        assert!(cmdline_matches_instance(
            &argv(&["/root/.local/bin/optical", "run"]),
            Some(&dir),
            &cfg
        ));
        assert!(!cmdline_matches_instance(
            &argv(&["/root/.local/bin/optical", "run"]),
            Some(Path::new("/root")),
            &cfg
        ));
    }

    #[test]
    fn read_pid_ignores_garbage() {
        let dir = std::env::temp_dir().join(format!("optical-pid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("optical.pid");

        std::fs::write(&p, " 12345\n").unwrap();
        assert_eq!(read_pid(&p), Some(12345), "行尾空白要能容忍");

        std::fs::write(&p, "not-a-pid").unwrap();
        assert_eq!(read_pid(&p), None, "垃圾内容不能被当成 pid");

        std::fs::remove_file(&p).unwrap();
        assert_eq!(read_pid(&p), None, "文件不存在就返回 None");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
