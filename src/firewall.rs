//! 系统防火墙联动：把网关真正监听的端口放行出去。
//!
//! 为什么单独一块、不塞进 rules：规则是"请求进来之后怎么处理"，
//! 端口放行是"包还没进内核栈就先决定能不能进"。两件事的生命周期、
//! 出错后果、排查路径完全不同——混在一个列表里，改 URL 规则时误删一条
//! INPUT 规则就能把自己锁在门外。
//!
//! 实现原则：
//! - **只做 ACCEPT，不做 DROP**。加放行不会切断已有连接，最坏情况是"没生效"，
//!   而不是"SSH 断了"。管理面端口被锁在外面这种事不能靠自觉。
//! - 幂等：每次重建自己的链/表，反复点"应用"结果一致。
//! - 后端按可用性自动挑：ufw（Debian 常见）→ nft → iptables。

use crate::config::Config;
use serde::Serialize;
use std::process::Command;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct FirewallConfig {
    pub enabled: bool,
    /// `auto` / `nft` / `iptables` / `ufw` / `none`
    pub backend: String,
    /// 额外要放行的 TCP 端口（管理面、内部调试口等）
    pub extra_ports: Vec<u16>,
    /// 配置保存后自动重放（端口随监听地址一起变）
    pub auto_sync: bool,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            backend: "auto".to_string(),
            extra_ports: Vec::new(),
            auto_sync: true,
        }
    }
}

/// 放行协议。防火墙规则必须按 tcp/udp 分开写，不能只写 tcp。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub ok: bool,
    /// 实际使用的后端
    pub backend: String,
    /// 期望放行的 TCP 端口（去重排序后的最终结果）
    pub ports: Vec<u16>,
    /// 期望放行的 UDP 端口（QUIC / HTTP/3 用；未开 quic 时为空）
    pub udp_ports: Vec<u16>,
    /// 每条命令的执行结果摘要，出错时给运维看
    pub steps: Vec<String>,
    pub error: String,
}

fn has_cmd(name: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {name} >/dev/null 2>&1"))
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// 自动挑后端：ufw 装了且启用优先（它自己维护 INPUT 链），否则 nft，再否则 iptables
pub fn detect() -> String {
    if has_cmd("ufw") {
        let active = Command::new("ufw")
            .arg("status")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("Status: active"))
            .unwrap_or(false);
        if active {
            return "ufw".to_string();
        }
    }
    if has_cmd("nft") {
        return "nft".to_string();
    }
    if has_cmd("iptables") {
        return "iptables".to_string();
    }
    "none".to_string()
}

/// 从监听地址里抠端口。`0.0.0.0:8080`、`[::]:443`、`127.0.0.1:9000` 都要认。
pub fn port_of(listen: &str) -> Option<u16> {
    let s = listen.trim();
    if s.is_empty() {
        return None;
    }
    let tail = s.rsplit_once(':')?.1;
    tail.parse::<u16>().ok()
}

/// 网关实际会监听的端口集合（带协议）= 网关 + HTTPS + 管理面 + 用户额外指定（TCP），
/// QUIC 启用时再追加 UDP —— HTTP/3 只跑 UDP，漏了它浏览器升级 h3 后直接超时回退。
pub fn desired_ports(cfg: &Config) -> Vec<(u16, Proto)> {
    fn add(v: &mut Vec<(u16, Proto)>, listen: &str, proto: Proto) {
        if let Some(p) = port_of(listen) {
            v.push((p, proto));
        }
    }

    let mut v: Vec<(u16, Proto)> = Vec::new();
    add(&mut v, &cfg.server.listen, Proto::Tcp);
    add(&mut v, &cfg.server.admin_listen, Proto::Tcp);
    if cfg.tls.enabled {
        add(&mut v, &cfg.tls.listen, Proto::Tcp);
    }
    add(&mut v, &cfg.server.listen_v6, Proto::Tcp);
    add(&mut v, &cfg.server.admin_listen_v6, Proto::Tcp);
    add(&mut v, &cfg.tls.listen_v6, Proto::Tcp);
    // extra_ports 维持 TCP 语义不变：老配置写的就是"额外放行 TCP 端口"
    for p in cfg.firewall.extra_ports.iter().copied().filter(|p| *p > 0) {
        v.push((p, Proto::Tcp));
    }
    // QUIC / HTTP/3 只走 UDP（并且只能在 TLS 之上）
    if cfg.tls.enabled && cfg.tls.quic {
        add(&mut v, &cfg.tls.quic_listen, Proto::Udp);
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// 按协议拆分成两个端口列表，供各后端分别拼规则。
fn split_ports(all: &[(u16, Proto)]) -> (Vec<u16>, Vec<u16>) {
    let tcp = all.iter().filter(|(_, p)| *p == Proto::Tcp).map(|(p, _)| *p).collect();
    let udp = all.iter().filter(|(_, p)| *p == Proto::Udp).map(|(p, _)| *p).collect();
    (tcp, udp)
}

fn run(script: &str) -> (bool, String) {
    match Command::new("sh").arg("-c").arg(script).output() {
        Ok(o) => {
            let mut msg = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            if !err.is_empty() {
                if !msg.is_empty() {
                    msg.push_str(" | ");
                }
                msg.push_str(&err);
            }
            (o.status.success(), msg)
        }
        Err(e) => (false, e.to_string()),
    }
}

/// 同步到系统防火墙。**阻塞**调用 —— 由调用方丢进 spawn_blocking。
pub fn apply(cfg: &Config) -> Report {
    let all = desired_ports(cfg);
    let (tcp_ports, udp_ports) = split_ports(&all);
    let mut steps = Vec::new();
    let mut backend = cfg.firewall.backend.trim().to_ascii_lowercase();
    if backend.is_empty() || backend == "auto" {
        backend = detect();
    }

    if !cfg.firewall.enabled {
        return Report {
            ok: false,
            backend,
            ports: tcp_ports,
            udp_ports,
            steps,
            error: "防火墙联动未启用（[firewall] enabled = false）".to_string(),
        };
    }
    if all.is_empty() {
        return Report {
            ok: false,
            backend,
            ports: tcp_ports,
            udp_ports,
            steps,
            error: "没有可放行的端口".to_string(),
        };
    }

    let join = |v: &[u16]| v.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
    let tcp_list = join(&tcp_ports);
    let udp_list = join(&udp_ports);

    let (ok, err) = match backend.as_str() {
        "ufw" => {
            let mut ok = true;
            let mut err = String::new();
            for (p, proto) in &all {
                let cmd = format!("ufw allow {p}/{}", proto.as_str());
                let (o, m) = run(&cmd);
                steps.push(format!("{cmd} → {}", if o { "ok" } else { &m }));
                ok &= o;
                if !o {
                    err = m;
                }
            }
            (ok, err)
        }
        "nft" => {
            // 专用表 + 专用链：不碰系统已有的规则集，卸载时 `nft delete table inet optical` 即可。
            // TCP / UDP 必须各起一条规则——`tcp dport` 匹配不到 UDP 包，
            // 漏了 udp 这条，开 HTTP/3 后浏览器升 h3 会一直超时再回退。
            let mut script = String::from(
                "nft list table inet optical >/dev/null 2>&1 || nft add table inet optical\n\
                 nft 'add chain inet optical input { type filter hook input priority -10 ; }' 2>/dev/null || true\n\
                 nft flush chain inet optical input\n",
            );
            if !tcp_list.is_empty() {
                script.push_str(&format!(
                    "nft add rule inet optical input tcp dport {{ {tcp_list} }} accept\n"
                ));
            }
            if !udp_list.is_empty() {
                script.push_str(&format!(
                    "nft add rule inet optical input udp dport {{ {udp_list} }} accept\n"
                ));
            }
            script.push_str("nft add rule inet optical input ct state established,related accept");
            let (o, m) = run(&script);
            steps.push(format!("nft 表 inet optical 重建 → {}", if o { "ok" } else { &m }));
            (o, m)
        }
        "iptables" => {
            let mut script = String::from(
                "iptables -n OPTICAL_IN >/dev/null 2>&1 || iptables -N OPTICAL_IN\n\
                 iptables -F OPTICAL_IN\n",
            );
            for (p, proto) in &all {
                script.push_str(&format!(
                    "iptables -A OPTICAL_IN -p {} --dport {p} -j ACCEPT\n",
                    proto.as_str()
                ));
            }
            // 已经挂在 INPUT 上就别重复挂，否则规则越积越多
            script.push_str(
                "iptables -C INPUT -j OPTICAL_IN >/dev/null 2>&1 || iptables -I INPUT 1 -j OPTICAL_IN\n",
            );
            let (o, m) = run(&script);
            steps.push(format!("iptables 链 OPTICAL_IN 重建 → {}", if o { "ok" } else { &m }));
            (o, m)
        }
        "none" | "off" => (
            false,
            "后端为 none：没有可用的防火墙工具（nft / iptables / ufw 都没找到）".to_string(),
        ),
        other => (false, format!("未知的防火墙后端: {other}")),
    };

    Report {
        ok,
        backend,
        ports: tcp_ports,
        udp_ports,
        steps,
        error: if ok { String::new() } else { err },
    }
}

/// 当前的放行状态（只读，不改任何东西）
pub fn status(cfg: &Config) -> Report {
    let all = desired_ports(cfg);
    let (tcp_ports, udp_ports) = split_ports(&all);
    let mut backend = cfg.firewall.backend.trim().to_ascii_lowercase();
    if backend.is_empty() || backend == "auto" {
        backend = detect();
    }
    let mut steps = Vec::new();
    let detail = match backend.as_str() {
        "ufw" => run("ufw status numbered 2>&1 | head -40").1,
        "nft" => run("nft list chain inet optical input 2>&1 | head -40").1,
        "iptables" => run("iptables -S OPTICAL_IN 2>&1 | head -40").1,
        _ => String::new(),
    };
    if !detail.is_empty() {
        steps.push(detail);
    }
    Report {
        ok: true,
        backend,
        ports: tcp_ports,
        udp_ports,
        steps,
        error: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_parsed_from_various_listen_forms() {
        assert_eq!(port_of("0.0.0.0:8080"), Some(8080));
        assert_eq!(port_of("[::]:443"), Some(443));
        assert_eq!(port_of("127.0.0.1:9000"), Some(9000));
        assert_eq!(port_of("garbage"), None);
    }

    #[test]
    fn desired_ports_cover_gateway_tls_admin_and_extras() {
        let mut c = Config::default();
        c.server.listen = "0.0.0.0:18080".into();
        c.server.admin_listen = "127.0.0.1:19100".into();
        c.tls.enabled = true;
        c.tls.listen = "0.0.0.0:18443".into();
        c.firewall.extra_ports = vec![18080, 2222];
        let p = desired_ports(&c);
        assert_eq!(
            p,
            vec![
                (2222, Proto::Tcp),
                (18080, Proto::Tcp),
                (18443, Proto::Tcp),
                (19100, Proto::Tcp),
            ]
        );
    }

    #[test]
    fn quic_adds_udp_port_for_same_listen() {
        let mut c = Config::default();
        c.server.listen = "0.0.0.0:18080".into();
        c.tls.enabled = true;
        c.tls.listen = "0.0.0.0:18443".into();
        c.tls.quic = true;
        c.tls.quic_listen = "0.0.0.0:18443".into();
        let all = desired_ports(&c);
        // 同一端口两种协议都要有：TLS 走 TCP，HTTP/3 走 UDP
        assert!(all.contains(&(18443, Proto::Tcp)));
        assert!(all.contains(&(18443, Proto::Udp)));
        let (tcp, udp) = split_ports(&all);
        assert!(tcp.contains(&18443));
        assert_eq!(udp, vec![18443]);
    }

    #[test]
    fn quic_without_tls_adds_no_udp() {
        // QUIC 只能跑在 TLS 之上，没开 TLS 就不该冒 UDP 规则
        let mut c = Config::default();
        c.tls.enabled = false;
        c.tls.quic = true;
        c.tls.quic_listen = "0.0.0.0:18443".into();
        let (_, udp) = split_ports(&desired_ports(&c));
        assert!(udp.is_empty());
    }

    #[test]
    fn disabled_firewall_reports_without_touching_system() {
        let mut c = Config::default();
        c.server.listen = "0.0.0.0:1234".into();
        c.firewall.enabled = false;
        let r = apply(&c);
        assert!(!r.ok);
        assert!(r.error.contains("未启用"));
    }
}
