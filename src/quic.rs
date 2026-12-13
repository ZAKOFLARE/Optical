//! HTTP/3 over QUIC（UDP）。
//!
//! 定位：**和 TCP 上的 HTTPS 是同一台网关的另一条腿**，不是第二套服务。
//! 请求进来后走的是同一个 `proxy::handle`，WAF / 规则 / 缓存 / 站点 / 上游转发
//! 一行都不重写——否则两条协议迟早出现"HTTP/2 拦得住、h3 拦不住"这种鬼故事。
//!
//! 几个刻意的取舍：
//! - QUIC 强制 TLS1.3，不接受 `tls.min_version = 1.2`。TCP 那条继续谈 1.2/1.3，
//!   UDP 这条只谈 1.3，两者互不影响。
//! - 证书和 TCP 用同一对（`TlsMaterial` 里带过来的原始材料）。签两套证书等于
//!   让客户端在协议切换时看到"换了个站点"。
//! - 证书热载只在 TCP 侧生效；QUIC 的端点配置在启动时就固定了，换证书要重启。
//!   这不是偷懒：quinn 的 ServerConfig 是 Arc 共享的，热替换得重建整个 endpoint。
//! - WebSocket 的 `Upgrade` 在 h3 里属于 extended CONNECT，这里不实现，
//!   升级请求会被明确拒掉，而不是挂在那里等超时。

use crate::proxy::{self, Clients, ProxyBody};
use crate::state::AppState;
use anyhow::{Context, Result};
use bytes::{Buf, Bytes};
use http::{Response, StatusCode};
use http_body_util::BodyExt;
// http_body 没有作为直接依赖：从 hyper 的再导出拿，版本天然一致
use hyper::body::{Body as HttpBody, Frame};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// 请求体通道深度：够覆盖一个 MTU 突发，又不至于把大上传全塞进内存。
const BODY_CHANNEL: usize = 8;

/// HTTP/3 的 ALPN 标识。少了这个，QUIC 握手会因为"没有共同协议"直接失败。
const ALPN_H3: &[u8] = b"h3";

/// 用同一对证书装出 QUIC 的服务端配置。
pub fn server_config(
    certs: Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    key: tokio_rustls::rustls::pki_types::PrivateKeyDer<'static>,
    provider: Arc<tokio_rustls::rustls::crypto::CryptoProvider>,
) -> Result<quinn::ServerConfig> {
    use tokio_rustls::rustls;

    // 只允许 TLS1.3：QUIC 的握手消息是 TLS1.3 的，配 1.2 会被 quinn 拒绝
    const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    // provider 与 TCP 侧同一份：密钥交换组必须一致，
    // 否则同一个域名在两条腿上谈出不同的组，排查时能把人逼疯
    let mut rcfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13_ONLY)
        .context("QUIC 协议版本配置失败")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("QUIC 装载证书失败")?;
    rcfg.alpn_protocols = vec![ALPN_H3.to_vec()];
    // 0-RTT 数据在应用层是有重放风险的；静态站点无所谓，但这条链路也跑代理，
    // 统一关掉，宁可多一个 RTT 也不给重放留口子。
    rcfg.max_early_data_size = 0;

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rcfg)
        .context("QUIC 加密配置构建失败")?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));

    let mut transport = quinn::TransportConfig::default();
    // 空闲超时别用默认的几十秒：手持设备切网时连接会静默挂着，白白占内存
    transport.max_idle_timeout(Some(
        std::time::Duration::from_secs(30)
            .try_into()
            .map_err(|e| anyhow::anyhow!("idle timeout 非法: {e}"))?,
    ));
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    // 并发流上限：单连接内 h3 的请求并发就靠它兜
    transport.max_concurrent_bidi_streams(256u32.into());
    server.transport = Arc::new(transport);

    Ok(server)
}


/// 把 UDP 收发缓冲顶到 4 MiB。Linux 上受 net.core.rmem_max 限制，
/// 被截断时内核会悄悄给一个较小值——所以这里只 warn，不把它当启动失败。
fn tune_udp_buffers(sock: &std::net::UdpSocket) {
    const WANT: usize = 4 * 1024 * 1024;
    use socket2::SockRef;
    let sref = SockRef::from(sock);
    if let Err(e) = sref.set_recv_buffer_size(WANT) {
        tracing::warn!(error = %e, "QUIC 接收缓冲设置失败（继续用系统默认）");
    }
    if let Err(e) = sref.set_send_buffer_size(WANT) {
        tracing::warn!(error = %e, "QUIC 发送缓冲设置失败（继续用系统默认）");
    }
}

/// QUIC 监听循环。UDP socket 由调用方绑好再传进来（便于统一报错文案）。
/// HTTP/3 处理器：拿到已适配好的请求 + 对端地址，返回内部响应。
///
/// 网关与管理面共用同一个 accept/多路复用循环，只有"请求怎么处理"和
/// "要不要做 WS 拦截"不同。抽成闭包是为了避免把 rs 复制两份——两份迟早走偏。
pub type Handler = Arc<
    dyn Fn(http::Request<H3Body>, std::net::SocketAddr, Arc<AppState>) -> BoxFuture<Response<ProxyBody>>
        + Send
        + Sync,
>;

type BoxFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;

/// 数据面入口：所有 h3 请求交给 proxy::handle，和 TCP 侧完全同一条链路。
pub async fn serve(
    state: Arc<AppState>,
    socket: UdpSocket,
    server_cfg: quinn::ServerConfig,
) -> Result<()> {
    let cfg = state.request_config().await;
    let clients = Clients::new(
        cfg.server.upstream_keepalive_secs,
        cfg.server.upstream_pool_idle_secs,
        cfg.server.upstream_pool_max_idle,
    );
    let handler: Handler = Arc::new(move |req, peer, st| {
        let clients = clients.clone();
        Box::pin(async move { crate::proxy::handle(req, st, clients, peer, "https").await })
    });
    serve_with(state, socket, server_cfg, handler).await
}

/// 管理面入口：h3 请求进和管理面 TCP 完全相同的 axum Router。
/// 登录、会话、限速、审计全都复用，不因为是 UDP 就少一层校验。
pub async fn serve_admin(
    state: Arc<AppState>,
    socket: UdpSocket,
    server_cfg: quinn::ServerConfig,
    router: axum::Router,
) -> Result<()> {
    let handler: Handler = Arc::new(move |req, peer, _st| {
        let router = router.clone();
        Box::pin(async move {
            use tower::ServiceExt;
            // ConnectInfo 必须补：登录限速与审计靠它拿真实来源，漏了会全记成"未知来源"
            let mut req = req;
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(peer));
            match router.oneshot(req).await {
                Ok(resp) => {
                    // 管理面响应都是 JSON/小页面：整体收下来再包 Full，
                    // 规避 axum Body 不满足 Sync 导致 boxed() 不可用的问题，
                    // 也省掉一层流式适配的复杂度。
                    let (parts, body) = resp.into_parts();
                    let bytes = match http_body_util::BodyExt::collect(body).await {
                        Ok(c) => c.to_bytes(),
                        Err(e) => Bytes::from(format!("读取响应体失败: {e}")),
                    };
                    let mut out = Response::new(
                        http_body_util::Full::new(bytes)
                            .map_err(|never| match never {})
                            .boxed(),
                    );
                    *out.status_mut() = parts.status;
                    *out.headers_mut() = parts.headers;
                    out
                }
                Err(e) => {
                    let msg = format!("{e}");
                    Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .body(
                            http_body_util::Full::new(Bytes::from(msg))
                                .map_err(|never| match never {})
                                .boxed(),
                        )
                        .unwrap_or_else(|_| {
                            Response::new(
                                http_body_util::Full::new(Bytes::new())
                                    .map_err(|never| match never {})
                                    .boxed(),
                            )
                        })
                }
            }
        })
    });
    serve_with(state, socket, server_cfg, handler).await
}

/// 通用 HTTP/3 监听循环。
pub async fn serve_with(
    state: Arc<AppState>,
    socket: UdpSocket,
    server_cfg: quinn::ServerConfig,
    handler: Handler,
) -> Result<()> {
    // 收发缓冲调到 4 MiB：quinn 默认值在高 BDP 路径（跨境/移动网）上是瓶颈，
    // 而且它自己会 warn 出来。失败只告警不致命——容器里 sysctl 限死了也照样能跑。
    let std_sock = socket.into_std().context("UDP socket 转 std 失败")?;
    tune_udp_buffers(&std_sock);
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        std_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .context("QUIC endpoint 创建失败")?;

    let _ = &state;
    loop {
        // 关闭排空中停止接入新 QUIC 连接；已建立的多路复用连接继续跑完
        if state.is_draining() {
            tracing::info!("QUIC 监听进入关闭排空，停止接入");
            endpoint.close(0u32.into(), b"server shutting down");
            return Ok(());
        }
        let Some(incoming) = endpoint.accept().await else {
            return Ok(());
        };
        let handler = handler.clone();
        let state = state.clone();
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    let peer = conn.remote_address();
                    // 和 TCP 侧同一套连接闸：QUIC 更容易被单 IP 开一堆连接刷内存，
                    // 少这道闸等于给 UDP 开个后门
                    let (max_active, max_per_sec) = state.config_for_limits();
                    let Some(guard) = state.try_acquire_conn(peer.ip(), max_active, max_per_sec)
                    else {
                        tracing::warn!(%peer, "QUIC 连接数超限");
                        conn.close(0u32.into(), b"too many connections");
                        return;
                    };
                    let _guard = guard;
                    let conn = h3_quinn::Connection::new(conn);
                    let mut h3 = match h3::server::Connection::<_, Bytes>::new(conn).await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::debug!(%peer, error = %e, "h3 连接建立失败");
                            return;
                        }
                    };
                    loop {
                        match h3.accept().await {
                            Ok(Some(resolver)) => {
                                let handler = handler.clone();
                                let st = state.clone();
                                tokio::spawn(async move {
                                    // h3 0.0.9 把"读请求头"拆成了单独一步：
                                    // 不在这里 await 就不会占用连接级的 accept 循环
                                    match resolver.resolve_request().await {
                                        Ok((req, stream)) => {
                                            if let Err(e) =
                                                serve_one(req, stream, handler, peer, st).await
                                            {
                                                tracing::debug!(%peer, error = %e, "h3 请求处理失败");
                                            }
                                        }
                                        Err(e) => {
                                            tracing::debug!(%peer, error = %e, "h3 请求头解析失败")
                                        }
                                    }
                                });
                            }
                            Ok(None) => break,
                            Err(e) => {
                                tracing::debug!(%peer, error = %e, "h3 accept 结束");
                                break;
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "QUIC 握手失败");
                }
            }
        });
    }
}

/// 单个 h3 请求：读体 → 交给 handler → 写回响应。
async fn serve_one<S>(
    req: http::Request<()>,
    stream: h3::server::RequestStream<S, Bytes>,
    handler: Handler,
    peer: std::net::SocketAddr,
    state: Arc<AppState>,
) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    <S as h3::quic::BidiStream<Bytes>>::RecvStream: Send + 'static,
    <S as h3::quic::BidiStream<Bytes>>::SendStream: Send + 'static,
{
    let (mut send, recv) = stream.split();

    // 请求体：分成收/发两半，收的一半交给后台任务推进 mpsc，
    // 这样下游拿到的仍然是一个普通 Body，不需要知道 QUIC 的存在。
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(BODY_CHANNEL);
    let mut recv = recv;
    tokio::spawn(async move {
        loop {
            match recv.recv_data().await {
                Ok(Some(mut chunk)) => {
                    let n = chunk.remaining();
                    let bytes = chunk.copy_to_bytes(n);
                    if tx.send(Ok(bytes)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx
                        .send(Err(std::io::Error::other(format!("{e}"))))
                        .await;
                    break;
                }
            }
        }
    });

    let (parts, _) = req.into_parts();
    let body = H3Body { rx };
    let req = http::Request::from_parts(parts, body);

    let resp = handler(req, peer, state).await;

    // WebSocket 的 Upgrade 在 h3 里属于 extended CONNECT，网关侧不实现；
    // 明确拒绝比挂着等超时好（管理面不会走到这里）
    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let only = Response::builder()
            .status(StatusCode::NOT_IMPLEMENTED)
            .header("content-type", "text/plain; charset=utf-8")
            .body(text_body("HTTP/3 暂不支持 WebSocket 升级，请走 HTTP/1.1 或 HTTP/2"))
            .unwrap();
        return send_response(&mut send, only).await;
    }

    send_response(&mut send, resp).await
}

/// 把内部响应写回 h3 流。
async fn send_response<S>(
    send: &mut h3::server::RequestStream<S, Bytes>,
    resp: Response<ProxyBody>,
) -> Result<()>
where
    S: h3::quic::SendStream<Bytes>,
{
    let (parts, mut body) = resp.into_parts();
    let mut builder = Response::builder().status(parts.status);
    if let Some(h) = builder.headers_mut() {
        for (k, v) in parts.headers.iter() {
            // h3 明确禁止这些逐跳头（RFC 9114 §4.1），带了会被对端判为协议错误
            if matches!(
                k.as_str(),
                "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
            ) {
                continue;
            }
            h.append(k, v.clone());
        }
    }
    let head = builder.body(()).context("响应头构造失败")?;
    send.send_response(head)
        .await
        .context("h3 发送响应头失败")?;

    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| anyhow::anyhow!("读取响应体失败: {e}"))?;
        if let Ok(data) = frame.into_data() {
            if !data.is_empty() {
                send.send_data(data).await.context("h3 发送响应体失败")?;
            }
        }
    }
    send.finish().await.context("h3 结束流失败")?;
    Ok(())
}

/// 把 mpsc 包成 http_body::Body
struct H3Body {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl HttpBody for H3Body {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        match this.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(Ok(b))) => {
                std::task::Poll::Ready(Some(Ok(Frame::data(b))))
            }
            std::task::Poll::Ready(Some(Err(e))) => {
                std::task::Poll::Ready(Some(Err(Box::new(e) as Self::Error)))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// 临时响应体：几行纯文本，不值得开一条 ProxyBody 流水线
fn text_body(s: &str) -> ProxyBody {
    http_body_util::Full::new(Bytes::from(s.to_string()))
        .map_err(|never| match never {})
        .boxed()
}
