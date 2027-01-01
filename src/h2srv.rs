//! 自研 HTTP/2 服务端：直接用 `h2` crate 的 `server::handshake`，不经过 hyper。
//! 支持请求/响应流式透传与 trailers（gRPC 依赖）。

use crate::body::{Body, BoxError, BodyExt, Frame, HttpBody};
use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use std::future::Future;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};

fn h2_req_body(recv: h2::RecvStream) -> Body {
    struct St {
        r: h2::RecvStream,
        data_done: bool,
        trailers_done: bool,
    }
    let init = St { r: recv, data_done: false, trailers_done: false };
    let st = futures_util::stream::unfold(init, |mut st| async move {
        if !st.data_done {
            match st.r.data().await {
                Some(Ok(chunk)) => {
                    let n = chunk.len();
                    if let Err(e) = st.r.flow_control().release_capacity(n) {
                        st.data_done = true;
                        return Some((Err(Box::new(e) as BoxError), st));
                    }
                    return Some((Ok(Frame::data(chunk)), st));
                }
                Some(Err(e)) => {
                    st.data_done = true;
                    return Some((Err(Box::new(e) as BoxError), st));
                }
                None => st.data_done = true,
            }
        }
        if !st.trailers_done {
            st.trailers_done = true;
            match st.r.trailers().await {
                Ok(Some(t)) if !t.is_empty() => return Some((Ok(Frame::trailers(t)), st)),
                Ok(_) => {}
                Err(e) => return Some((Err(Box::new(e) as BoxError), st)),
            }
        }
        None
    });
    crate::body::frame_stream(st).boxed()
}

/// 等流控窗口再发：不 reserve 的话 h2 会把数据无上限缓进内存，
/// 一个几十 MB 的静态文件就会把 RAM 顶平。
async fn h2_send_data(send: &mut h2::SendStream<Bytes>, mut data: Bytes) -> bool {
    while !data.is_empty() {
        let cap = send.capacity();
        if cap == 0 {
            send.reserve_capacity(data.len().min(64 * 1024));
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => continue,
                _ => return false,
            }
        }
        let take = data.len().min(send.capacity());
        if take == 0 {
            continue;
        }
        let chunk = data.split_to(take);
        if send.send_data(chunk, false).is_err() {
            return false;
        }
    }
    true
}

async fn send_h2_response(
    resp: Response<Body>,
    mut respond: h2::server::SendResponse<Bytes>,
    head_only: bool,
) {
    let (parts, mut body) = resp.into_parts();
    let status = parts.status;
    let mut head = http::Response::builder().status(status);
    if let Some(h) = head.headers_mut() {
        for (k, v) in parts.headers.iter() {
            if matches!(
                k.as_str(),
                "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
            ) {
                continue;
            }
            h.append(k.clone(), v.clone());
        }
    }
    let head = match head.body(()) {
        Ok(h) => h,
        Err(_) => return,
    };
    let no_body = head_only
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status.is_informational();
    if no_body {
        let _ = respond.send_response(head, true);
        return;
    }
    // 定长小 body 一次发完（减少一次空 DATA + 尾帧的调度）
    let exact = body.size_hint().exact();
    if let Some(n) = exact {
        if n == 0 {
            let _ = respond.send_response(head, true);
            return;
        }
        if n <= 64 * 1024 {
            if let Ok(c) = body.collect().await {
                let bytes = c.to_bytes();
                let end = bytes.is_empty();
                if let Ok(mut send) = respond.send_response(head, end) {
                    if !end {
                        let _ = send.send_data(bytes, true);
                    }
                }
                return;
            }
            return;
        }
    }
    let mut send = match respond.send_response(head, false) {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut ended = false;
    loop {
        match body.frame().await {
            None => break,
            Some(Ok(f)) => match f.into_data() {
                Ok(d) => {
                    if !d.is_empty() && !h2_send_data(&mut send, d).await {
                        return;
                    }
                }
                Err(f) => {
                    if let Ok(t) = f.into_trailers() {
                        let _ = send.send_trailers(t);
                        ended = true;
                        break;
                    }
                }
            },
            Some(Err(_)) => {
                send.send_reset(h2::Reason::INTERNAL_ERROR);
                return;
            }
        }
    }
    if !ended {
        let _ = send.send_data(Bytes::new(), true);
    }
}

/// HTTP/2 连接服务循环。
pub async fn serve<Io, F, Fut>(io: Io, peer: SocketAddr, handler: F)
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Body>, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<Body>> + Send + 'static,
{
    let mut conn = match h2::server::handshake(io).await {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(%peer, error = %e, "HTTP/2 握手失败");
            return;
        }
    };
    loop {
        match conn.accept().await {
            Some(Ok((req, respond))) => {
                let handler = handler.clone();
                tokio::spawn(async move {
                    let (parts, recv) = req.into_parts();
                    let head_only = parts.method == http::Method::HEAD;
                    let body = h2_req_body(recv);
                    let r = handler(Request::from_parts(parts, body), peer).await;
                    send_h2_response(r, respond, head_only).await;
                });
            }
            Some(Err(e)) => {
                tracing::debug!(%peer, error = %e, "HTTP/2 连接结束");
                break;
            }
            None => break,
        }
    }
}

// 让 bytes::Buf 的导入在部分 feature 组合下不报 unused
#[allow(dead_code)]
fn _buf_used(b: &Bytes) -> usize {
    b.remaining()
}
