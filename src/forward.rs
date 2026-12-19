//! L4 端口转发（TCP / UDP 反向代理）。
//!
//! 和 HTTP 网关是两条完全平行的链路：监听 socket 直接 accept / recvfrom → 连目标 →
//! 双向搬字节。**不解析 HTTP**，所以不经过 WAF / 自定义规则 / 缓存 / 站点，
//! 适合数据库、Redis、SSH、游戏服、DNS 这类非 HTTP 服务。
//!
//! 生命周期：
//! - 守护循环每 2 秒拿当前配置调一次 `reconcile`：新增的启动、配置变了的重启、
//!   删掉或禁用的 abort 掉；
//! - 监听绑定失败不会让任务退出，而是记下错误 3 秒后重试——端口被占/暂时没有权限
//!   在面板上能看到原因，而不是"保存了却什么也没发生"；
//! - 每个转发独立统计连接数 / 活跃数 / 上下行字节，给 UI 看状态。

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

/// UDP 会话空闲多久回收（秒）。不做回收的话每个来过的客户端都会永久占一个端口。
const UDP_IDLE_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ForwardConfig {
    pub name: String,
    pub enabled: bool,
    /// `tcp` / `udp` / `both`（也接受 tcp+udp / tcp/udp / all）
    pub protocol: String,
    /// 监听地址 `IP:端口`，如 `0.0.0.0:3306`
    pub listen: String,
    /// 目标地址 `host:端口`，如 `127.0.0.1:3306` 或 `db.internal:5432`
    pub target: String,
}

impl Default for ForwardConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            protocol: "tcp".into(),
            listen: String::new(),
            target: String::new(),
        }
    }
}

impl ForwardConfig {
    /// 这个转发要起哪几种监听：(tcp, udp)
    pub fn protos(&self) -> (bool, bool) {
        match self.protocol.trim().to_ascii_lowercase().as_str() {
            "udp" => (false, true),
            "both" | "tcp+udp" | "tcp/udp" | "tcp,udp" | "all" => (true, true),
            _ => (true, false),
        }
    }

    /// 配置指纹：变了就重建监听（绑定新地址、切新目标）
    pub fn fingerprint(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.protocol.trim().to_ascii_lowercase(),
            self.listen.trim(),
            self.target.trim(),
            self.enabled
        )
    }
}

#[derive(Default)]
pub struct ForwardStats {
    running: AtomicBool,
    tcp_active: AtomicU64,
    tcp_conns: AtomicU64,
    udp_sessions: AtomicU64,
    udp_packets: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    error: std::sync::Mutex<String>,
}

fn set_error(st: &ForwardStats, msg: &str) {
    let mut g = st.error.lock().unwrap_or_else(|e| e.into_inner());
    if msg.is_empty() {
        g.clear();
    } else {
        *g = msg.to_string();
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ForwardStatus {
    pub name: String,
    pub enabled: bool,
    pub protocol: String,
    pub listen: String,
    pub target: String,
    /// 当前配置要求的协议
    pub tcp: bool,
    pub udp: bool,
    /// 至少有一个监听已经在跑
    pub running: bool,
    pub tcp_active: u64,
    pub tcp_conns: u64,
    pub udp_sessions: u64,
    pub udp_packets: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub error: String,
}

struct Running {
    fp: String,
    handle: tokio::task::JoinHandle<()>,
    stats: Arc<ForwardStats>,
}

pub struct ForwardManager {
    inner: Mutex<HashMap<String, Running>>,
}

impl Default for ForwardManager {
    fn default() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }
}

impl ForwardManager {
    /// 把运行中的转发对齐到配置：多的停、变的重启、少的补上。
    pub async fn reconcile(self: &Arc<Self>, cfgs: &[ForwardConfig]) {
        let mut g = self.inner.lock().await;
        let desired: HashMap<&str, &ForwardConfig> = cfgs
            .iter()
            .filter(|c| c.enabled && !c.listen.trim().is_empty() && !c.target.trim().is_empty())
            .map(|c| (c.name.as_str(), c))
            .collect();

        g.retain(|name, rt| {
            let keep = desired
                .get(name.as_str())
                .map(|c| c.fingerprint() == rt.fp)
                .unwrap_or(false);
            if !keep {
                rt.handle.abort();
                tracing::info!(forward = %name, "端口转发已停止（配置删除/禁用/变更）");
            }
            keep
        });

        for c in desired.values() {
            if g.contains_key(&c.name) {
                continue;
            }
            let stats = Arc::new(ForwardStats::default());
            let cfg = (*c).clone();
            let st = stats.clone();
            let handle = tokio::spawn(async move {
                run_forward(cfg, st).await;
            });
            g.insert(
                c.name.clone(),
                Running {
                    fp: c.fingerprint(),
                    handle,
                    stats,
                },
            );
        }
    }

    pub async fn status(&self, cfgs: &[ForwardConfig]) -> Vec<ForwardStatus> {
        let g = self.inner.lock().await;
        cfgs.iter()
            .map(|c| {
                let rt = g.get(&c.name);
                let st = rt.map(|r| r.stats.as_ref());
                let (tcp, udp) = c.protos();
                let load = |v: Option<&AtomicU64>| v.map(|x| x.load(Ordering::Relaxed)).unwrap_or(0);
                ForwardStatus {
                    name: c.name.clone(),
                    enabled: c.enabled,
                    protocol: c.protocol.clone(),
                    listen: c.listen.clone(),
                    target: c.target.clone(),
                    tcp,
                    udp,
                    running: c.enabled && st.map(|s| s.running.load(Ordering::Relaxed)).unwrap_or(false),
                    tcp_active: load(st.map(|s| &s.tcp_active)),
                    tcp_conns: load(st.map(|s| &s.tcp_conns)),
                    udp_sessions: load(st.map(|s| &s.udp_sessions)),
                    udp_packets: load(st.map(|s| &s.udp_packets)),
                    bytes_up: load(st.map(|s| &s.bytes_up)),
                    bytes_down: load(st.map(|s| &s.bytes_down)),
                    error: st
                        .map(|s| s.error.lock().unwrap_or_else(|e| e.into_inner()).clone())
                        .unwrap_or_default(),
                }
            })
            .collect()
    }

    /// 网关退出时停掉全部转发（abort 后监听 socket 随任务一起释放）。
    pub async fn shutdown_all(&self) {
        let mut g = self.inner.lock().await;
        for (name, rt) in g.drain() {
            rt.handle.abort();
            tracing::info!(forward = %name, "端口转发已随网关停止");
        }
    }
}

async fn run_forward(cfg: ForwardConfig, stats: Arc<ForwardStats>) {
    let (tcp, udp) = cfg.protos();
    let tcp_fut = async {
        if tcp {
            serve_tcp(&cfg, &stats).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    let udp_fut = async {
        if udp {
            serve_udp(&cfg, &stats).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::join!(tcp_fut, udp_fut);
}

async fn serve_tcp(cfg: &ForwardConfig, stats: &Arc<ForwardStats>) {
    loop {
        match TcpListener::bind(cfg.listen.trim()).await {
            Ok(listener) => {
                set_error(stats, "");
                stats.running.store(true, Ordering::Relaxed);
                tracing::info!(
                    forward = %cfg.name,
                    listen = %cfg.listen.trim(),
                    target = %cfg.target.trim(),
                    "TCP 端口转发已启动"
                );
                loop {
                    match listener.accept().await {
                        Ok((client, peer)) => {
                            let st = stats.clone();
                            let target = cfg.target.trim().to_string();
                            let name = cfg.name.clone();
                            tokio::spawn(async move {
                                handle_tcp(client, peer, &target, &name, st).await;
                            });
                        }
                        Err(e) => {
                            tracing::warn!(forward = %cfg.name, error = %e, "TCP accept 失败");
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
            }
            Err(e) => {
                stats.running.store(false, Ordering::Relaxed);
                set_error(stats, &format!("监听 {} 失败: {e}", cfg.listen.trim()));
                tracing::warn!(
                    forward = %cfg.name,
                    listen = %cfg.listen.trim(),
                    error = %e,
                    "TCP 端口转发绑定失败，3 秒后重试"
                );
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
}

async fn handle_tcp(
    mut client: TcpStream,
    peer: std::net::SocketAddr,
    target: &str,
    name: &str,
    st: Arc<ForwardStats>,
) {
    let _ = client.set_nodelay(true);
    let mut addrs = match tokio::net::lookup_host(target).await {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!(forward = %name, target, error = %e, "TCP 转发解析目标失败");
            return;
        }
    };
    let Some(upstream) = addrs.next() else {
        tracing::debug!(forward = %name, target, "TCP 转发目标没有可用地址");
        return;
    };
    let mut server = match TcpStream::connect(upstream).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(forward = %name, target, client = %peer, error = %e, "TCP 转发连接目标失败");
            return;
        }
    };
    let _ = server.set_nodelay(true);
    st.tcp_conns.fetch_add(1, Ordering::Relaxed);
    st.tcp_active.fetch_add(1, Ordering::Relaxed);
    if let Ok((up, down)) = copy_bidirectional(&mut client, &mut server).await {
        st.bytes_up.fetch_add(up, Ordering::Relaxed);
        st.bytes_down.fetch_add(down, Ordering::Relaxed);
    }
    st.tcp_active.fetch_sub(1, Ordering::Relaxed);
}

struct UdpSession {
    upstream: Arc<UdpSocket>,
    last_ms: AtomicU64,
    reader: tokio::task::JoinHandle<()>,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        // 会话过期/被回收时把读循环一起收掉，否则 socket 和任务都还挂着
        self.reader.abort();
    }
}

async fn serve_udp(cfg: &ForwardConfig, stats: &Arc<ForwardStats>) {
    loop {
        match UdpSocket::bind(cfg.listen.trim()).await {
            Ok(sock) => {
                set_error(stats, "");
                stats.running.store(true, Ordering::Relaxed);
                let sock = Arc::new(sock);
                tracing::info!(
                    forward = %cfg.name,
                    listen = %cfg.listen.trim(),
                    target = %cfg.target.trim(),
                    "UDP 端口转发已启动"
                );
                let sessions: Mutex<HashMap<std::net::SocketAddr, UdpSession>> =
                    Mutex::new(HashMap::new());
                let mut buf = vec![0u8; 65536];
                let mut gc = tokio::time::interval(Duration::from_secs(10));
                gc.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        r = sock.recv_from(&mut buf) => {
                            let (n, client) = match r {
                                Ok(v) => v,
                                Err(e) => {
                                    tracing::warn!(forward = %cfg.name, error = %e, "UDP recv 失败");
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                    continue;
                                }
                            };
                            let mut map = sessions.lock().await;
                            if !map.contains_key(&client) {
                                match open_udp_session(&sock, client, cfg, stats).await {
                                    Some(s) => {
                                        map.insert(client, s);
                                        stats.udp_sessions.store(map.len() as u64, Ordering::Relaxed);
                                    }
                                    None => continue,
                                }
                            }
                            if let Some(sess) = map.get(&client) {
                                sess.last_ms.store(crate::state::now_ms() as u64, Ordering::Relaxed);
                                match sess.upstream.send(&buf[..n]).await {
                                    Ok(_) => {
                                        stats.udp_packets.fetch_add(1, Ordering::Relaxed);
                                        stats.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                                    }
                                    Err(e) => {
                                        tracing::debug!(forward = %cfg.name, error = %e, "UDP 转发发送失败");
                                    }
                                }
                            }
                        }
                        _ = gc.tick() => {
                            let mut map = sessions.lock().await;
                            let now = crate::state::now_ms() as u64;
                            let before = map.len();
                            map.retain(|_, s| now.saturating_sub(s.last_ms.load(Ordering::Relaxed)) < UDP_IDLE_SECS * 1000);
                            if map.len() != before {
                                stats.udp_sessions.store(map.len() as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                stats.running.store(false, Ordering::Relaxed);
                set_error(stats, &format!("监听 {} 失败: {e}", cfg.listen.trim()));
                tracing::warn!(
                    forward = %cfg.name,
                    listen = %cfg.listen.trim(),
                    error = %e,
                    "UDP 端口转发绑定失败，3 秒后重试"
                );
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
}

async fn open_udp_session(
    listen_sock: &Arc<UdpSocket>,
    client: std::net::SocketAddr,
    cfg: &ForwardConfig,
    stats: &Arc<ForwardStats>,
) -> Option<UdpSession> {
    let mut addrs = match tokio::net::lookup_host(cfg.target.trim()).await {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!(forward = %cfg.name, target = %cfg.target.trim(), error = %e, "UDP 转发解析目标失败");
            return None;
        }
    };
    let target = addrs.next()?;
    let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let up = UdpSocket::bind(bind).await.ok()?;
    // connect 到固定目标：既能用 send/recv 简化收发，也天然只接收目标回包
    up.connect(target).await.ok()?;
    let upstream = Arc::new(up);
    let up_reader = upstream.clone();
    let st = stats.clone();
    let sock = listen_sock.clone();
    let name = cfg.name.clone();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match up_reader.recv(&mut buf).await {
                Ok(n) => {
                    if sock.send_to(&buf[..n], client).await.is_ok() {
                        st.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
                Err(e) => {
                    tracing::debug!(forward = %name, error = %e, "UDP 回程读取结束");
                    break;
                }
            }
        }
    });
    let _ = client;
    Some(UdpSession {
        upstream,
        last_ms: AtomicU64::new(crate::state::now_ms() as u64),
        reader,
    })
}

/// 测试用：当前已过期的会话数（避免引入额外观察接口）
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_parsing_and_fingerprint() {
        let mut f = ForwardConfig::default();
        assert_eq!(f.protos(), (true, false), "默认 tcp");
        f.protocol = "udp".into();
        assert_eq!(f.protos(), (false, true));
        f.protocol = "both".into();
        assert_eq!(f.protos(), (true, true));
        f.protocol = "tcp+udp".into();
        assert_eq!(f.protos(), (true, true));
        f.protocol = " something ".into();
        assert_eq!(f.protos(), (true, false), "未知协议回落 tcp");

        f.protocol = "tcp".into();
        f.listen = "0.0.0.0:9000".into();
        f.target = "127.0.0.1:90".into();
        let a = f.fingerprint();
        f.target = "127.0.0.1:91".into();
        assert_ne!(a, f.fingerprint(), "目标变了指纹要变");
    }

    #[tokio::test]
    async fn tcp_forward_moves_bytes_and_reports_status() {
        // 起一个 echo 上游
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo.accept().await else { break };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut b = [0u8; 64];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 {
                            break;
                        }
                        let _ = s.write_all(&b[..n]).await;
                    }
                });
            }
        });
        // 找一个空闲端口当转发监听口
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fwd_addr = probe.local_addr().unwrap();
        drop(probe);

        let cfg = ForwardConfig {
            name: "t-echo".into(),
            protocol: "tcp".into(),
            listen: fwd_addr.to_string(),
            target: echo_addr.to_string(),
            ..Default::default()
        };
        let mgr = Arc::new(ForwardManager::default());
        mgr.reconcile(&[cfg.clone()]).await;

        // 等监听起来（最多 2 秒）
        let mut ok = false;
        for _ in 0..40 {
            if mgr.status(&[cfg.clone()]).await[0].running {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ok, "转发应在 2 秒内进入 running");

        let mut c = TcpStream::connect(fwd_addr).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        c.write_all(b"hello-l4").await.unwrap();
        let mut buf = [0u8; 8];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-l4");
        drop(c);
        tokio::time::sleep(Duration::from_millis(100)).await;

        let st = &mgr.status(&[cfg.clone()]).await[0];
        assert_eq!(st.tcp_conns, 1);
        assert!(st.bytes_up >= 8 && st.bytes_down >= 8, "{st:?}");
        assert!(st.error.is_empty());

        // 删除配置 → 运行任务被停掉
        mgr.reconcile(&[]).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(TcpStream::connect(fwd_addr).await.is_err(), "停止后端口应不再可连");
    }

    #[tokio::test]
    async fn udp_forward_echoes_datagram() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 1024];
            while let Ok((n, peer)) = echo.recv_from(&mut b).await {
                let _ = echo.send_to(&b[..n], peer).await;
            }
        });
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fwd_addr = probe.local_addr().unwrap();
        drop(probe);

        let cfg = ForwardConfig {
            name: "t-udp".into(),
            protocol: "udp".into(),
            listen: fwd_addr.to_string(),
            target: echo_addr.to_string(),
            ..Default::default()
        };
        let mgr = Arc::new(ForwardManager::default());
        mgr.reconcile(&[cfg.clone()]).await;
        for _ in 0..40 {
            if mgr.status(&[cfg.clone()]).await[0].running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.send_to(b"ping-udp", fwd_addr).await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), c.recv(&mut buf))
            .await
            .expect("UDP 回包超时")
            .unwrap();
        assert_eq!(&buf[..n], b"ping-udp");
        let st = &mgr.status(&[cfg]).await[0];
        assert!(st.udp_packets >= 1 && st.udp_sessions == 1, "{st:?}");
        mgr.shutdown_all().await;
    }
}
