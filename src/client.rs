//! 自研上游 HTTP 客户端：HTTP/1.1 keep-alive 连接池 + `h2` crate 的 HTTP/2 上游，
//! 以及给管理面/更新/名单拉取用的 http/https 单次请求（rustls 客户端）。
//! 不依赖 hyper / hyper-util / hyper-rustls。

use crate::body::{Body, BodyExt, BoxError, Frame, HttpBody};
use bytes::{Buf, Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// 客户端错误：只要 Display 给日志/错误页看。
#[derive(Debug)]
pub struct ClientError(pub String);

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        ClientError(e.to_string())
    }
}

impl From<String> for ClientError {
    fn from(s: String) -> Self {
        ClientError(s)
    }
}

impl From<&str> for ClientError {
    fn from(s: &str) -> Self {
        ClientError(s.to_string())
    }
}

type IoBox = Box<dyn crate::h1::AsyncReadWrite>;

struct ConnBuf {
    io: IoBox,
    buf: BytesMut,
}

impl ConnBuf {
    fn new(io: IoBox, buf: BytesMut) -> Self {
        Self { io, buf }
    }

    async fn read_more(&mut self) -> io::Result<usize> {
        if self.buf.capacity() - self.buf.len() < 1024 {
            self.buf.reserve(4096);
        }
        let n = self.io.read_buf(&mut self.buf).await?;
        Ok(n)
    }

    async fn read_line(&mut self, max: usize) -> io::Result<Option<Bytes>> {
        loop {
            if let Some(pos) = find_crlf(&self.buf) {
                let line = self.buf.split_to(pos).freeze();
                self.buf.advance(2);
                return Ok(Some(line));
            }
            if self.buf.len() > max {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "响应行过长"));
            }
            if self.read_more().await? == 0 {
                return Ok(None);
            }
        }
    }

    /// 读响应头；跳过 1xx（100/102/103）中间响应。
    async fn read_response_head(&mut self) -> Result<(StatusCode, Version, HeaderMap), ClientError> {
        loop {
            let pos = loop {
                if let Some(p) = find_crlf2(&self.buf) {
                    break p;
                }
                if self.buf.len() > 64 * 1024 {
                    return Err(ClientError("上游响应头过大".into()));
                }
                match self.read_more().await {
                    Ok(0) => return Err(ClientError("上游提前关闭连接".into())),
                    Ok(_) => {}
                    Err(e) => return Err(ClientError(format!("读上游响应失败: {e}"))),
                }
            };
            let head = self.buf.split_to(pos);
            self.buf.advance(4);
            let text = std::str::from_utf8(&head)
                .map_err(|_| ClientError("上游响应头不是 UTF-8".into()))?;
            let mut lines = text.split("\r\n");
            let first = lines.next().ok_or_else(|| ClientError("上游响应为空".into()))?;
            let mut it = first.split_whitespace();
            let ver = it.next().unwrap_or("HTTP/1.1");
            let version = match ver {
                "HTTP/1.1" => Version::HTTP_11,
                "HTTP/1.0" => Version::HTTP_10,
                "HTTP/2" | "HTTP/2.0" => Version::HTTP_2,
                _ => Version::HTTP_11,
            };
            let code = it
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| ClientError("上游状态行非法".into()))?;
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut headers = HeaderMap::with_capacity(16);
            for line in lines {
                if line.is_empty() {
                    continue;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if let (Ok(kn), Ok(hv)) = (
                        HeaderName::from_bytes(k.trim().as_bytes()),
                        HeaderValue::from_str(v.trim()),
                    ) {
                        headers.append(kn, hv);
                    }
                }
            }
            if code < 200 && code != 101 {
                // 100 Continue / 103 Early Hints：继续读真正的响应
                continue;
            }
            return Ok((status, version, headers));
        }
    }
}

fn find_crlf(b: &[u8]) -> Option<usize> {
    b.windows(2).position(|w| w == b"\r\n")
}

fn find_crlf2(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n")
}

fn header_has_close(h: &HeaderMap) -> bool {
    h.get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")))
}

// ---------------------------------------------------------------------------
// 连接池
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    host: String,
    port: u16,
    connect_ms: u64,
}

struct Idle {
    io: IoBox,
    last: Instant,
}

struct H1Pool {
    idle: Mutex<Vec<Idle>>,
    idle_timeout: Duration,
    max_idle: usize,
}

impl H1Pool {
    fn new(idle_timeout: Duration, max_idle: usize) -> Self {
        Self { idle: Mutex::new(Vec::new()), idle_timeout, max_idle }
    }

    fn pop(&self) -> Option<IoBox> {
        let mut g = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(e) = g.pop() {
            if e.last.elapsed() <= self.idle_timeout {
                return Some(e.io);
            }
        }
        None
    }

    fn push(&self, io: IoBox) {
        let mut g = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() >= self.max_idle {
            return;
        }
        g.push(Idle { io, last: Instant::now() });
    }
}

struct PoolSet {
    idle_timeout: Duration,
    max_idle: usize,
    pools: Mutex<HashMap<PoolKey, Arc<H1Pool>>>,
    h2_pools: Mutex<HashMap<PoolKey, h2::client::SendRequest<Bytes>>>,
}

/// 与旧 hyper Client 同形：构造一次、每请求 clone 一个句柄。
#[derive(Clone)]
pub struct Clients {
    set: Arc<PoolSet>,
}

impl Clients {
    pub fn new(_keepalive_secs: u64, pool_idle_secs: u64, pool_max_idle: usize) -> Self {
        Self {
            set: Arc::new(PoolSet {
                idle_timeout: Duration::from_secs(pool_idle_secs.max(1)),
                max_idle: pool_max_idle.max(1),
                pools: Mutex::new(HashMap::new()),
                h2_pools: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn pick(&self, http2_only: bool, connect_ms: Option<u64>) -> HttpClient {
        HttpClient {
            set: self.set.clone(),
            connect_ms: connect_ms.map(|v| v.clamp(50, 60_000)).unwrap_or(5_000),
            http2_only,
        }
    }

}

impl PoolSet {
    fn pool_for(&self, key: PoolKey) -> Arc<H1Pool> {
        let mut g = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        g.entry(key)
            .or_insert_with(|| Arc::new(H1Pool::new(self.idle_timeout, self.max_idle)))
            .clone()
    }

    fn h2_get(&self, key: &PoolKey) -> Option<h2::client::SendRequest<Bytes>> {
        self.h2_pools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
    }

    fn h2_put(&self, key: PoolKey, sr: h2::client::SendRequest<Bytes>) {
        let mut g = self.h2_pools.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() >= 256 {
            g.clear();
        }
        g.insert(key, sr);
    }

    fn h2_drop(&self, key: &PoolKey) {
        self.h2_pools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
}

/// 等流控窗口再发（与 h2srv 同一套约束），避免大请求体无上限缓冲。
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

#[derive(Clone)]
pub struct HttpClient {
    set: Arc<PoolSet>,
    connect_ms: u64,
    http2_only: bool,
}

impl HttpClient {
    pub async fn request(&self, req: Request<Body>) -> Result<Response<Body>, ClientError> {
        let scheme = req.uri().scheme_str().unwrap_or("http").to_string();
        if scheme == "https" {
            return Err(ClientError("上游 HTTPS 暂不支持（只支持 http / h2c）".into()));
        }
        if scheme != "http" {
            return Err(ClientError(format!("不支持的上游协议: {scheme}")));
        }
        let host = req
            .uri()
            .host()
            .ok_or_else(|| ClientError("上游地址缺少 host".into()))?
            .trim_matches(['[', ']'])
            .to_string();
        let port = req.uri().port_u16().unwrap_or(80);
        if self.http2_only {
            self.request_h2(req, host, port).await
        } else {
            self.request_h1(req, host, port).await
        }
    }

    async fn dial(&self, host: &str, port: u16) -> Result<TcpStream, ClientError> {
        let timeout = Duration::from_millis(self.connect_ms);
        let fut = TcpStream::connect((host, port));
        let stream = match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(ClientError(format!("连接上游失败: {e}"))),
            Err(_) => return Err(ClientError("连接上游超时".into())),
        };
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    async fn request_h1(
        &self,
        req: Request<Body>,
        host: String,
        port: u16,
    ) -> Result<Response<Body>, ClientError> {
        let (mut parts, mut body) = req.into_parts();
        let uri = parts.uri.clone();
        let authority = uri
            .authority()
            .map(|a| a.as_str().to_string())
            .unwrap_or_else(|| format!("{host}:{port}"));
        let hint = body.size_hint();
        let has_cl = parts.headers.contains_key(header::CONTENT_LENGTH);
        let exact = hint.exact();
        let chunked_req = !has_cl && exact.is_none();
        let empty_body = exact == Some(0);
        if !parts.headers.contains_key(header::HOST) {
            if let Ok(v) = HeaderValue::from_str(&authority) {
                parts.headers.insert(header::HOST, v);
            }
        }
        let head = encode_request_head(&parts, chunked_req, hint.exact());

        let pool = self.set.pool_for(PoolKey { host: host.clone(), port, connect_ms: self.connect_ms });
        // 池里取连接：空 body（绝大多数 GET）失败可安全换新连接重试一次；带 body 不重试
        let mut attempt = 0u8;
        loop {
            let mut io = match pool.pop() {
                Some(io) => io,
                None => Box::new(self.dial(&host, port).await?) as IoBox,
            };
            let write_res = write_request(&mut io, &head, &mut body, chunked_req).await;
            if let Err(e) = write_res {
                if attempt == 0 && empty_body {
                    attempt += 1;
                    continue;
                }
                return Err(e);
            }
            let mut conn = ConnBuf::new(io, BytesMut::with_capacity(4096));
            let (status, version, headers) = match conn.read_response_head().await {
                Ok(v) => v,
                Err(e) => {
                    if attempt == 0 && empty_body {
                        attempt += 1;
                        continue;
                    }
                    return Err(e);
                }
            };
            let keep_alive = match version {
                Version::HTTP_10 => {
                    headers
                        .get_all(header::CONNECTION)
                        .iter()
                        .filter_map(|v| v.to_str().ok())
                        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("keep-alive")))
                        && !header_has_close(&headers)
                }
                _ => !header_has_close(&headers),
            };
            let no_body = parts.method == Method::HEAD
                || status == StatusCode::NO_CONTENT
                || status == StatusCode::NOT_MODIFIED
                || status.is_informational();
            let te_chunked = headers
                .get_all(header::TRANSFER_ENCODING)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")));
            let cl = headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());
            let kind = if no_body {
                RespKind::None
            } else if te_chunked {
                RespKind::Chunked
            } else if let Some(n) = cl {
                RespKind::Length(n)
            } else {
                RespKind::Eof
            };
            let reusable = keep_alive && !matches!(kind, RespKind::Eof);
            if matches!(kind, RespKind::None) {
                if reusable && conn.buf.is_empty() {
                    pool.push(conn.io);
                }
                let mut r = Response::new(crate::body::empty_body());
                *r.status_mut() = status;
                *r.version_mut() = version;
                *r.headers_mut() = headers;
                return Ok(r);
            }
            let leftover = conn.buf;
            let conn_io = conn.io;
            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(8);
            let pool2 = if reusable { Some(pool.clone()) } else { None };
            tokio::spawn(async move {
                let mut cb = ConnBuf::new(conn_io, leftover);
                let ok = stream_response_body(&mut cb, kind, &tx).await;
                if ok && pool2.is_some() && cb.buf.is_empty() {
                    if let Some(p) = pool2 {
                        p.push(cb.io);
                    }
                }
            });
            let body = channel_body(rx);
            let mut r = Response::new(body);
            *r.status_mut() = status;
            *r.version_mut() = version;
            *r.headers_mut() = headers;
            return Ok(r);
        }
    }

    async fn request_h2(
        &self,
        req: Request<Body>,
        host: String,
        port: u16,
    ) -> Result<Response<Body>, ClientError> {
        let (mut parts, mut body) = req.into_parts();
        // HTTP/2 禁用逐跳头
        for k in ["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade"] {
            parts.headers.remove(k);
        }
        parts.version = Version::HTTP_2;
        parts.headers.remove(header::HOST);
        let hint = body.size_hint();
        let end_empty = hint.exact() == Some(0);

        let key = PoolKey { host: host.clone(), port, connect_ms: self.connect_ms };
        let mut attempt = 0u8;
        let (mut send, resp_fut) = loop {
            let cached = self.set.h2_get(&key);
            let sr = match cached {
                Some(sr) => sr,
                None => {
                    let tcp = self.dial(&host, port).await?;
                    let (send_req, conn) = h2::client::handshake(tcp)
                        .await
                        .map_err(|e| ClientError(format!("h2 握手失败: {e}")))?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    self.set.h2_put(key.clone(), send_req.clone());
                    send_req
                }
            };
            let mut ready = match sr.ready().await {
                Ok(s) => s,
                Err(e) => {
                    self.set.h2_drop(&key);
                    if attempt == 0 {
                        attempt += 1;
                        continue;
                    }
                    return Err(ClientError(format!("h2 连接不可用: {e}")));
                }
            };
            // 每次尝试都要一份独立请求头（send_request 会消费掉它）
            let mut head_req = Request::new(());
            *head_req.method_mut() = parts.method.clone();
            *head_req.uri_mut() = parts.uri.clone();
            *head_req.version_mut() = Version::HTTP_2;
            *head_req.headers_mut() = parts.headers.clone();
            match ready.send_request(head_req, end_empty) {
                Ok((resp_fut, send)) => break (send, resp_fut),
                Err(e) => {
                    self.set.h2_drop(&key);
                    if attempt == 0 {
                        attempt += 1;
                        continue;
                    }
                    return Err(ClientError(format!("h2 上游请求失败: {e}")));
                }
            }
        };
        if !end_empty {
            tokio::spawn(async move {
                loop {
                    match body.frame().await {
                        None => {
                            let _ = send.send_data(Bytes::new(), true);
                            break;
                        }
                        Some(Ok(f)) => match f.into_data() {
                            Ok(d) => {
                                if !d.is_empty() && !h2_send_data(&mut send, d).await {
                                    break;
                                }
                            }
                            Err(f) => {
                                if let Ok(t) = f.into_trailers() {
                                    let _ = send.send_trailers(t);
                                    break;
                                }
                            }
                        },
                        Some(Err(_)) => {
                            send.send_reset(h2::Reason::CANCEL);
                            break;
                        }
                    }
                }
            });
        }
        let resp = resp_fut
            .await
            .map_err(|e| ClientError(format!("h2 上游响应失败: {e}")))?;
        let status = resp.status();
        let mut headers = HeaderMap::new();
        for (k, v) in resp.headers().iter() {
            headers.append(k.clone(), v.clone());
        }
        let (_, recv) = resp.into_parts();
        let body = h2_resp_body(recv);
        let mut r = Response::new(body);
        *r.status_mut() = status;
        *r.version_mut() = Version::HTTP_2;
        *r.headers_mut() = headers;
        Ok(r)
    }
}

fn encode_request_head(
    parts: &http::request::Parts,
    chunked: bool,
    exact: Option<u64>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    let target = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    out.extend_from_slice(parts.method.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    let mut has_cl = false;
    for (k, v) in parts.headers.iter() {
        let kn = k.as_str();
        if matches!(
            kn,
            "connection" | "transfer-encoding" | "keep-alive" | "proxy-connection" | "upgrade"
        ) {
            continue;
        }
        if kn == "content-length" {
            has_cl = true;
        }
        out.extend_from_slice(kn.as_bytes());
        out.extend_from_slice(b": ");
        for chunk in v.as_bytes().split(|b| *b == b'\r' || *b == b'\n') {
            if !chunk.is_empty() {
                out.extend_from_slice(chunk);
            }
        }
        out.extend_from_slice(b"\r\n");
    }
    if chunked {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    } else if !has_cl {
        if let Some(n) = exact {
            if n > 0 {
                out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes());
            }
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

async fn write_request(
    io: &mut IoBox,
    head: &[u8],
    body: &mut Body,
    chunked: bool,
) -> Result<(), ClientError> {
    io.write_all(head)
        .await
        .map_err(|e| ClientError(format!("写上游请求失败: {e}")))?;
    if chunked {
        loop {
            match body.frame().await {
                None => break,
                Some(Ok(f)) => match f.into_data() {
                    Ok(d) => {
                        if d.is_empty() {
                            continue;
                        }
                        let mut hdr = format!("{:x}\r\n", d.len()).into_bytes();
                        hdr.extend_from_slice(&d);
                        hdr.extend_from_slice(b"\r\n");
                        io.write_all(&hdr)
                            .await
                            .map_err(|e| ClientError(format!("写上游请求体失败: {e}")))?;
                    }
                    Err(f) => {
                        if let Ok(t) = f.into_trailers() {
                            let mut out = Vec::new();
                            out.extend_from_slice(b"0\r\n");
                            for (k, v) in t.iter() {
                                out.extend_from_slice(k.as_str().as_bytes());
                                out.extend_from_slice(b": ");
                                out.extend_from_slice(v.as_bytes());
                                out.extend_from_slice(b"\r\n");
                            }
                            out.extend_from_slice(b"\r\n");
                            io.write_all(&out)
                                .await
                                .map_err(|e| ClientError(format!("写上游 trailers 失败: {e}")))?;
                            io.flush().await.ok();
                            return Ok(());
                        }
                    }
                },
                Some(Err(e)) => {
                    return Err(ClientError(format!("读请求体失败: {e}")));
                }
            }
        }
        io.write_all(b"0\r\n\r\n")
            .await
            .map_err(|e| ClientError(format!("写上游结束块失败: {e}")))?;
    } else {
        loop {
            match body.frame().await {
                None => break,
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        if !d.is_empty() {
                            io.write_all(&d)
                                .await
                                .map_err(|e| ClientError(format!("写上游请求体失败: {e}")))?;
                        }
                    }
                }
                Some(Err(e)) => {
                    return Err(ClientError(format!("读请求体失败: {e}")));
                }
            }
        }
    }
    io.flush().await.ok();
    Ok(())
}

#[derive(Debug)]
enum RespKind {
    None,
    Chunked,
    Length(u64),
    Eof,
}

async fn stream_response_body(
    cb: &mut ConnBuf,
    kind: RespKind,
    tx: &mpsc::Sender<Result<Frame<Bytes>, BoxError>>,
) -> bool {
    match kind {
        RespKind::None => return true,
        RespKind::Length(mut rem) => {
            while rem > 0 {
                if !cb.buf.is_empty() {
                    let take = (cb.buf.len() as u64).min(rem) as usize;
                    let d = cb.buf.split_to(take).freeze();
                    rem -= take as u64;
                    if tx.send(Ok(Frame::data(d))).await.is_err() {
                        return false;
                    }
                    continue;
                }
                match cb.read_more().await {
                    Ok(0) => {
                        let _ = tx
                            .send(Err(Box::new(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "上游响应体提前结束",
                            )) as BoxError))
                            .await;
                        return false;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        let _ = tx
                            .send(Err(Box::new(e) as BoxError))
                            .await;
                        return false;
                    }
                }
            }
            true
        }
        RespKind::Chunked => {
            loop {
                let line = match read_line_from(cb, 1024).await {
                    Ok(Some(l)) => l,
                    Ok(None) => {
                        let _ = tx
                            .send(Err(Box::new(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "上游 chunked 提前结束",
                            )) as BoxError))
                            .await;
                        return false;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(Box::new(e) as BoxError)).await;
                        return false;
                    }
                };
                let ls = String::from_utf8_lossy(&line);
                let szs = ls.split(';').next().unwrap_or("").trim();
                let size = match u64::from_str_radix(szs, 16) {
                    Ok(n) => n,
                    Err(_) => {
                        let _ = tx
                            .send(Err(Box::new(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "上游 chunked 长度非法",
                            )) as BoxError))
                            .await;
                        return false;
                    }
                };
                if size == 0 {
                    // 读 trailer 行，直到空行
                    let mut trailers = HeaderMap::new();
                    loop {
                        match read_line_from(cb, 8192).await {
                            Ok(Some(l)) if l.is_empty() => break,
                            Ok(Some(l)) => {
                                if let Some((k, v)) = String::from_utf8_lossy(&l).split_once(':') {
                                    if let (Ok(kn), Ok(hv)) = (
                                        HeaderName::from_bytes(k.trim().as_bytes()),
                                        HeaderValue::from_str(v.trim()),
                                    ) {
                                        trailers.append(kn, hv);
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                    if !trailers.is_empty() {
                        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                    }
                    return true;
                }
                let mut left = size;
                while left > 0 {
                    if cb.buf.is_empty() {
                        match cb.read_more().await {
                            Ok(0) => {
                                let _ = tx
                                    .send(Err(Box::new(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "上游 chunked 数据不完整",
                                    )) as BoxError))
                                    .await;
                                return false;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                let _ = tx.send(Err(Box::new(e) as BoxError)).await;
                                return false;
                            }
                        }
                    }
                    let take = (cb.buf.len() as u64).min(left) as usize;
                    let d = cb.buf.split_to(take).freeze();
                    left -= take as u64;
                    if tx.send(Ok(Frame::data(d))).await.is_err() {
                        return false;
                    }
                }
                // 吃掉 chunk 结尾 CRLF
                match read_line_from(cb, 8).await {
                    Ok(Some(l)) if l.is_empty() => {}
                    _ => return false,
                }
            }
        }
        RespKind::Eof => loop {
            if !cb.buf.is_empty() {
                let d = std::mem::take(&mut cb.buf).freeze();
                if tx.send(Ok(Frame::data(d))).await.is_err() {
                    return false;
                }
            }
            match cb.read_more().await {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e) => {
                    let _ = tx.send(Err(Box::new(e) as BoxError)).await;
                    return false;
                }
            }
        },
    }
}

async fn read_line_from(cb: &mut ConnBuf, max: usize) -> io::Result<Option<Bytes>> {
    cb.read_line(max).await
}

fn channel_body(rx: mpsc::Receiver<Result<Frame<Bytes>, BoxError>>) -> Body {
    let st = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    crate::body::frame_stream(st).boxed()
}

fn h2_resp_body(recv: h2::RecvStream) -> Body {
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

// ---------------------------------------------------------------------------
// 通用 http/https 单次请求（更新下载 / 名单拉取 / Turnstile 校验 / CLI 通知）
// ---------------------------------------------------------------------------

fn tls_client_config() -> Result<Arc<tokio_rustls::rustls::ClientConfig>, ClientError> {
    use std::sync::OnceLock;
    static CFG: OnceLock<Arc<tokio_rustls::rustls::ClientConfig>> = OnceLock::new();
    if let Some(c) = CFG.get() {
        return Ok(c.clone());
    }
    crate::tls::install_crypto_provider();
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let arc = Arc::new(cfg);
    let _ = CFG.set(arc.clone());
    Ok(arc)
}

async fn tls_connect(
    host: &str,
    _port: u16,
    tcp: TcpStream,
    connect_ms: u64,
) -> Result<IoBox, ClientError> {
    use tokio_rustls::rustls::pki_types::ServerName;
    let cfg = tls_client_config()?;
    let sni = ServerName::try_from(host.to_string())
        .map_err(|_| ClientError(format!("TLS SNI 非法: {host}")))?;
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let tls = match tokio::time::timeout(
        Duration::from_millis(connect_ms),
        connector.connect(sni, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(ClientError(format!("TLS 握手失败: {e}"))),
        Err(_) => return Err(ClientError("TLS 握手超时".into())),
    };
    Ok(Box::new(tls) as IoBox)
}

/// 发起一次 http/https 请求（HTTP/1.1，不跟随重定向，由调用方处理）。
/// 返回的响应体是流式的，可用于边下边写盘。
pub async fn fetch(req: Request<Body>) -> Result<Response<Body>, ClientError> {
    let uri = req.uri().clone();
    let scheme = uri.scheme_str().unwrap_or("http").to_string();
    let host = uri
        .host()
        .ok_or_else(|| ClientError("URL 缺少 host".into()))?
        .to_string();
    let host_connect = host.trim_matches(['[', ']']).to_string();
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let connect_ms = 10_000u64;
    let tcp = match tokio::time::timeout(
        Duration::from_millis(connect_ms),
        TcpStream::connect((host_connect.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(ClientError(format!("连接失败: {e}"))),
        Err(_) => return Err(ClientError("连接超时".into())),
    };
    let _ = tcp.set_nodelay(true);
    let io: IoBox = match scheme.as_str() {
        "https" => tls_connect(&host_connect, port, tcp, connect_ms).await?,
        "http" => Box::new(tcp) as IoBox,
        other => return Err(ClientError(format!("不支持的协议: {other}"))),
    };
    exchange_once(io, req).await
}

async fn exchange_once(
    mut io: IoBox,
    req: Request<Body>,
) -> Result<Response<Body>, ClientError> {
    let (mut parts, mut body) = req.into_parts();
    let uri = parts.uri.clone();
    let authority = uri
        .authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_default();
    if !parts.headers.contains_key(header::HOST) {
        if let Ok(v) = HeaderValue::from_str(&authority) {
            parts.headers.insert(header::HOST, v);
        }
    }
    let hint = body.size_hint();
    let has_cl = parts.headers.contains_key(header::CONTENT_LENGTH);
    let exact = hint.exact();
    let chunked = !has_cl && exact.is_none();
    let head = encode_request_head(&parts, chunked, exact);
    write_request(&mut io, &head, &mut body, chunked).await?;
    let mut conn = ConnBuf::new(io, BytesMut::with_capacity(4096));
    let (status, version, headers) = conn.read_response_head().await?;
    let no_body = parts.method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status.is_informational();
    let te_chunked = headers
        .get_all(header::TRANSFER_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")));
    let cl = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let kind = if no_body {
        RespKind::Length(0)
    } else if te_chunked {
        RespKind::Chunked
    } else if let Some(n) = cl {
        RespKind::Length(n)
    } else {
        RespKind::Eof
    };
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(8);
    tokio::spawn(async move {
        let mut cb = conn;
        let _ = stream_response_body(&mut cb, kind, &tx).await;
    });
    let body = channel_body(rx);
    let mut r = Response::new(body);
    *r.status_mut() = status;
    *r.version_mut() = version;
    *r.headers_mut() = headers;
    Ok(r)
}

// 让 `Bytes::remaining` 相关导入不报未使用（Buf 在 stream_response_body 里通过 advance 使用）
#[allow(dead_code)]
fn _unused_hint(_b: &Bytes) -> usize {
    _b.remaining()
}

// Pin/Context/Poll 供未来 body 适配保留（避免告警）
#[allow(dead_code)]
fn _pin_marker(_: Pin<&mut ()>, _: &mut Context<'_>) -> Poll<()> {
    Poll::Pending
}
