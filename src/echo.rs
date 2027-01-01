//! 演示用回显上游。
//!
//! 网关 Demo 需要一个能立刻回话的后端，否则每次验证都得现搭 nginx/python。
//! `optical upstream-echo --listen 127.0.0.1:8081` 就能让 smoke 测试跑通。

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode};
use serde_json::{json, Value};
use tokio::net::TcpListener;

pub async fn serve(listen: &str) -> anyhow::Result<()> {
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| anyhow::anyhow!("回显上游监听失败（{listen}）: {e}"))?;

    tracing::info!("回显上游已启动: http://{listen}");
    println!("  echo upstream  http://{listen}   (GET /health 用于探活)");
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "回显上游 accept 失败");
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        tokio::spawn(async move {
            if crate::proxy::looks_like_h2c(&stream).await {
                crate::h2srv::serve(stream, peer, |req, _p| async move { handle(req).await }).await;
            } else {
                crate::h1::serve(stream, peer, |req, _p| async move { handle(req).await }).await;
            }
        });
    }
}

async fn handle(req: Request<crate::body::Body>) -> Response<crate::body::Body> {
    let path = req.uri().path().to_string();
    if path == "/health" && req.method() == http::Method::GET {
        return bytes_response(
            StatusCode::OK,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"ok"),
        );
    }
    // 升级测试端点：回 101 之后把收到的字节原样吐回，用来验证 WS 隧道
    if path == "/ws" && req.method() == http::Method::GET {
        return ws_upgrade(req);
    }
    echo(req).await
}

fn ws_upgrade(mut req: Request<crate::body::Body>) -> Response<crate::body::Body> {
    let key = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if key.is_empty() {
        return bytes_response(
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"missing sec-websocket-key"),
        );
    }
    let accept = ws_accept(&key);
    let Some(handle) = req.extensions_mut().remove::<crate::h1::UpgradeHandle>() else {
        return bytes_response(
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"upgrade not supported"),
        );
    };

    tokio::spawn(async move {
        let Ok(upgraded) = handle.wait().await else {
            return;
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut io = upgraded.io;
        if !upgraded.leftover.is_empty() && io.write_all(&upgraded.leftover).await.is_err() {
            return;
        }
        // 原样回吐字节：验证网关的双向隧道真的通了
        let mut buf = [0u8; 4096];
        loop {
            match io.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if io.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut resp = Response::new(crate::body::empty_body());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = resp.headers_mut();
    h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    if let Ok(v) = HeaderValue::from_str(&accept) {
        h.insert("sec-websocket-accept", v);
    }
    resp
}

/// RFC 6455 的 Sec-WebSocket-Accept：base64(sha1(key + GUID))
fn ws_accept(key: &str) -> String {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, hasher.finalize())
}

fn bytes_response(
    status: StatusCode,
    ctype: &'static str,
    body: Bytes,
) -> Response<crate::body::Body> {
    let mut r = Response::new(crate::body::full_body(body));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    r
}

async fn echo(req: Request<crate::body::Body>) -> Response<crate::body::Body> {
    let (parts, body) = req.into_parts();
    let bytes: Bytes = crate::body::collect_limited(body, 2 * 1024 * 1024)
        .await
        .unwrap_or_default();

    let headers: serde_json::Map<String, Value> = parts
        .headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                Value::String(String::from_utf8_lossy(v.as_bytes()).to_string()),
            )
        })
        .collect();

    let text = String::from_utf8_lossy(&bytes).to_string();
    let payload = json!({
        "service": "optical-echo",
        "method": parts.method.as_str(),
        "path": parts.uri.path(),
        "query": parts.uri.query(),
        "headers": headers,
        "body_len": bytes.len(),
        "body": text.chars().take(512).collect::<String>(),
    });
    let data = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    bytes_response(StatusCode::OK, "application/json", Bytes::from(data))
}
