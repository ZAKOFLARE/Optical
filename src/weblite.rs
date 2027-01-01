//! 极简内部 Web 框架：只实现管理面用到的 axum 子集（Router / 提取器 / 响应 / 中间件 / WebSocket）。
//! 不依赖 hyper / axum / tower；底层由自研 h1 / h2 服务端驱动。

use crate::body::Body;
use crate::h1::UpgradeHandle;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::request::Parts;
use http::{Method, Request as HttpRequest, Response as HttpResponse, StatusCode};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// 模块路径兼容 axum::*
// ---------------------------------------------------------------------------

pub mod http {
    pub use ::http::*;
}

pub mod body {
    pub use bytes::Bytes;
    pub type Body = crate::body::Body;
    pub async fn to_bytes(
        body: Body,
        limit: usize,
    ) -> Result<Bytes, crate::body::BoxError> {
        crate::body::collect_limited(body, limit).await
    }
}

pub type Request = HttpRequest<Body>;
pub type Response = HttpResponse<Body>;
pub type BoxFuture = Pin<Box<dyn Future<Output = Response> + Send>>;

// ---------------------------------------------------------------------------
// 响应
// ---------------------------------------------------------------------------

pub mod response {
    use super::*;

    pub type Response = super::Response;

    pub trait IntoResponse {
        fn into_response(self) -> Response;
    }

    impl IntoResponse for Response {
        fn into_response(self) -> Response {
            self
        }
    }

    impl IntoResponse for StatusCode {
        fn into_response(self) -> Response {
            let mut r = Response::new(crate::body::empty_body());
            *r.status_mut() = self;
            r
        }
    }

    impl IntoResponse for &'static str {
        fn into_response(self) -> Response {
            text_response(StatusCode::OK, "text/plain; charset=utf-8", self.as_bytes().to_vec())
        }
    }

    impl IntoResponse for String {
        fn into_response(self) -> Response {
            text_response(StatusCode::OK, "text/plain; charset=utf-8", self.into_bytes())
        }
    }

    impl IntoResponse for Vec<u8> {
        fn into_response(self) -> Response {
            text_response(StatusCode::OK, "application/octet-stream", self)
        }
    }

    impl IntoResponse for Bytes {
        fn into_response(self) -> Response {
            text_response(StatusCode::OK, "application/octet-stream", self.to_vec())
        }
    }

    impl IntoResponse for &'static [u8] {
        fn into_response(self) -> Response {
            text_response(StatusCode::OK, "application/octet-stream", self.to_vec())
        }
    }

    impl<T: IntoResponse> IntoResponse for (StatusCode, T) {
        fn into_response(self) -> Response {
            let mut r = self.1.into_response();
            *r.status_mut() = self.0;
            r
        }
    }

    impl IntoResponse for (HeaderMap, Vec<u8>) {
        fn into_response(self) -> Response {
            let mut r = Response::new(crate::body::full_body(self.1));
            *r.headers_mut() = self.0;
            r
        }
    }

    impl IntoResponse for (HeaderMap, Bytes) {
        fn into_response(self) -> Response {
            let mut r = Response::new(crate::body::full_body(self.1));
            *r.headers_mut() = self.0;
            r
        }
    }

    impl<const N: usize, T: IntoResponse> IntoResponse for ([(http::HeaderName, &'static str); N], T) {
        fn into_response(self) -> Response {
            let mut r = self.1.into_response();
            for (k, v) in self.0 {
                if let Ok(hv) = HeaderValue::from_str(v) {
                    r.headers_mut().insert(k, hv);
                }
            }
            r
        }
    }

    impl<T: IntoResponse, E: IntoResponse> IntoResponse for Result<T, E> {
        fn into_response(self) -> Response {
            match self {
                Ok(v) => v.into_response(),
                Err(e) => e.into_response(),
            }
        }
    }

    pub fn text_response(status: StatusCode, ctype: &str, body: Vec<u8>) -> Response {
        let mut r = Response::new(crate::body::full_body(Bytes::from(body)));
        *r.status_mut() = status;
        if let Ok(v) = HeaderValue::from_str(ctype) {
            r.headers_mut().insert(header::CONTENT_TYPE, v);
        }
        r
    }

    pub struct Html<T>(pub T);

    impl<T: Into<Bytes>> IntoResponse for Html<T> {
        fn into_response(self) -> Response {
            let mut r = Response::new(crate::body::full_body(self.0.into()));
            r.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            r
        }
    }
}

pub use response::IntoResponse;

pub struct Json<T>(pub T);

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(b) => {
                let mut r = Response::new(crate::body::full_body(Bytes::from(b)));
                r.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                r
            }
            Err(e) => err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("JSON 序列化失败: {e}"),
            ),
        }
    }
}

fn err_response(status: StatusCode, msg: impl Into<String>) -> Response {
    let body = serde_json::json!({ "ok": false, "error": msg.into() }).to_string();
    response::text_response(status, "application/json", body.into_bytes())
}

// ---------------------------------------------------------------------------
// 提取器
// ---------------------------------------------------------------------------

pub struct Ctx {
    pub parts: Option<Parts>,
    pub body: Option<Body>,
    pub peer: std::net::SocketAddr,
    pub params: Vec<(String, String)>,
    pub body_limit: usize,
}

impl Ctx {
    fn parts(&self) -> &Parts {
        self.parts.as_ref().expect("request parts already taken")
    }
}

pub trait Extractor: Sized {
    fn extract<'a>(
        cx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, Response>> + Send + 'a>>;
}

#[derive(Clone)]
pub struct State<T>(pub T);

impl<T: Clone + Send + Sync + 'static> Extractor for State<T> {
    fn extract<'a>(
        cx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, Response>> + Send + 'a>> {
        let v = cx
            .parts()
            .extensions
            .get::<StateVal>()
            .and_then(|s| s.0.downcast_ref::<T>())
            .cloned();
        Box::pin(async move {
            match v {
                Some(v) => Ok(State(v)),
                None => Err(err_response(StatusCode::INTERNAL_SERVER_ERROR, "state 未注入")),
            }
        })
    }
}

#[derive(Clone)]
pub struct StateVal(pub Arc<dyn Any + Send + Sync>);

#[derive(Clone, Copy)]
pub struct ConnectInfo<T>(pub T);

impl<T: Clone + Send + Sync + 'static> Extractor for ConnectInfo<T> {
    fn extract<'a>(
        cx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, Response>> + Send + 'a>> {
        let v = cx.parts().extensions.get::<ConnectInfo<T>>().map(|c| c.0.clone());
        Box::pin(async move {
            match v {
                Some(v) => Ok(ConnectInfo(v)),
                None => Err(err_response(StatusCode::INTERNAL_SERVER_ERROR, "缺少连接信息")),
            }
        })
    }
}

impl Extractor for HeaderMap {
    fn extract<'a>(
        cx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, Response>> + Send + 'a>> {
        let h = cx.parts().headers.clone();
        Box::pin(async move { Ok(h) })
    }
}

impl Extractor for Request {
    fn extract<'a>(
        cx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, Response>> + Send + 'a>> {
        let parts = cx.parts.take();
        let body = cx.body.take().unwrap_or_else(crate::body::empty_body);
        Box::pin(async move {
            match parts {
                Some(p) => Ok(Request::from_parts(p, body)),
                None => Err(err_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "request 已被消费",
                )),
            }
        })
    }
}

impl Extractor for Bytes {
    fn extract<'a>(
        cx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, Response>> + Send + 'a>> {
        let body = cx.body.take();
        let limit = cx.body_limit;
        Box::pin(async move {
            let Some(b) = body else {
                return Ok(Bytes::new());
            };
            match crate::body::collect_limited(b, limit).await {
                Ok(v) => Ok(v),
                Err(e) => Err(err_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("请求体读取失败或超限: {e}"),
                )),
            }
        })
    }
}

pub struct JsonBody<T>(pub T);

impl<T: DeserializeOwned> Extractor for Json<T> {
    fn extract<'a>(
        cx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, Response>> + Send + 'a>> {
        let body = cx.body.take();
        let limit = cx.body_limit;
        Box::pin(async move {
            let Some(b) = body else {
                return Err(err_response(StatusCode::BAD_REQUEST, "缺少请求体"));
            };
            let bytes = match crate::body::collect_limited(b, limit).await {
                Ok(v) => v,
                Err(e) => {
                    return Err(err_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!("请求体读取失败或超限: {e}"),
                    ))
                }
            };
            match serde_json::from_slice::<T>(&bytes) {
                Ok(v) => Ok(Json(v)),
                Err(e) => Err(err_response(StatusCode::BAD_REQUEST, format!("JSON 解析失败: {e}"))),
            }
        })
    }
}

pub struct Query<T>(pub T);

impl<T: DeserializeOwned> Extractor for Query<T> {
    fn extract<'a>(
        cx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, Response>> + Send + 'a>> {
        let q = cx.parts().uri.query().unwrap_or("").to_string();
        Box::pin(async move {
            match serde_urlencoded::from_str::<T>(&q) {
                Ok(v) => Ok(Query(v)),
                Err(e) => Err(err_response(StatusCode::BAD_REQUEST, format!("查询参数非法: {e}"))),
            }
        })
    }
}

pub trait FromPathParams: Sized {
    fn from_path_params(p: &[(String, String)]) -> Result<Self, ()>;
}

impl FromPathParams for String {
    fn from_path_params(p: &[(String, String)]) -> Result<Self, ()> {
        p.first().map(|(_, v)| v.clone()).ok_or(())
    }
}

impl FromPathParams for (String, String) {
    fn from_path_params(p: &[(String, String)]) -> Result<Self, ()> {
        if p.len() < 2 {
            return Err(());
        }
        Ok((p[0].1.clone(), p[1].1.clone()))
    }
}

pub struct Path<T>(pub T);

impl<T: FromPathParams + Send + 'static> Extractor for Path<T> {
    fn extract<'a>(
        cx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, Response>> + Send + 'a>> {
        let r = T::from_path_params(&cx.params);
        Box::pin(async move {
            match r {
                Ok(v) => Ok(Path(v)),
                Err(()) => Err(err_response(StatusCode::BAD_REQUEST, "路径参数缺失")),
            }
        })
    }
}

#[derive(Clone, Copy)]
pub struct DefaultBodyLimit;

pub struct BodyLimit(pub usize);

impl DefaultBodyLimit {
    pub fn max(n: usize) -> BodyLimit {
        BodyLimit(n)
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = (b[i + 1] as char).to_digit(16);
            let lo = (b[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// WebSocket（RFC 6455 服务端最小实现）
// ---------------------------------------------------------------------------

pub mod extract {
    pub use super::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
    pub mod ws {
        use super::super::*;

        #[derive(Debug, Clone)]
        pub struct Utf8Bytes(String);

        impl Utf8Bytes {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl std::ops::Deref for Utf8Bytes {
            type Target = str;
            fn deref(&self) -> &str {
                &self.0
            }
        }

        impl From<String> for Utf8Bytes {
            fn from(s: String) -> Self {
                Self(s)
            }
        }

        impl From<&str> for Utf8Bytes {
            fn from(s: &str) -> Self {
                Self(s.to_string())
            }
        }

        #[derive(Debug, Clone)]
        pub struct CloseFrame {
            pub code: u16,
            pub reason: Utf8Bytes,
        }

        #[derive(Debug, Clone)]
        pub enum Message {
            Text(Utf8Bytes),
            Binary(Bytes),
            Ping(Bytes),
            Pong(Bytes),
            Close(Option<CloseFrame>),
        }

        #[derive(Debug)]
        pub struct WsError(pub String);

        impl std::fmt::Display for WsError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl std::error::Error for WsError {}

        pub struct WebSocket {
            io: Box<dyn crate::h1::AsyncReadWrite>,
            buf: bytes::BytesMut,
            frag: Option<(u8, Vec<u8>)>,
            closed: bool,
        }

        impl WebSocket {
            pub fn new(io: Box<dyn crate::h1::AsyncReadWrite>, leftover: Bytes) -> Self {
                let mut buf = bytes::BytesMut::with_capacity(4096);
                buf.extend_from_slice(&leftover);
                Self { io, buf, frag: None, closed: false }
            }

            async fn read_more(&mut self) -> std::io::Result<usize> {
                use tokio::io::AsyncReadExt;
                if self.buf.capacity() - self.buf.len() < 1024 {
                    self.buf.reserve(4096);
                }
                self.io.read_buf(&mut self.buf).await
            }

            async fn need(&mut self, n: usize) -> Result<(), WsError> {
                while self.buf.len() < n {
                    match self.read_more().await {
                        Ok(0) => return Err(WsError("连接已关闭".into())),
                        Ok(_) => {}
                        Err(e) => return Err(WsError(format!("读取失败: {e}"))),
                    }
                }
                Ok(())
            }

            pub async fn send(&mut self, msg: Message) -> Result<(), WsError> {
                use tokio::io::AsyncWriteExt;
                let (op, payload): (u8, Vec<u8>) = match msg {
                    Message::Text(t) => (1, t.0.into_bytes()),
                    Message::Binary(b) => (2, b.to_vec()),
                    Message::Close(c) => {
                        let mut p = Vec::new();
                        if let Some(cf) = c {
                            p.extend_from_slice(&cf.code.to_be_bytes());
                            p.extend_from_slice(cf.reason.0.as_bytes());
                        }
                        (8, p)
                    }
                    Message::Ping(b) => (9, b.to_vec()),
                    Message::Pong(b) => (10, b.to_vec()),
                };
                let mut out = Vec::with_capacity(payload.len() + 10);
                out.push(0x80 | op);
                if payload.len() < 126 {
                    out.push(payload.len() as u8);
                } else if payload.len() <= u16::MAX as usize {
                    out.push(126);
                    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                } else {
                    out.push(127);
                    out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
                }
                out.extend_from_slice(&payload);
                self.io
                    .write_all(&out)
                    .await
                    .map_err(|e| WsError(format!("写失败: {e}")))?;
                self.io.flush().await.ok();
                if op == 8 {
                    self.closed = true;
                }
                Ok(())
            }

            pub async fn recv(&mut self) -> Option<Result<Message, WsError>> {
                if self.closed {
                    return None;
                }
                loop {
                    match self.read_frame().await {
                        Ok(Some(msg)) => return Some(Ok(msg)),
                        Ok(None) => return None,
                        Err(e) => return Some(Err(e)),
                    }
                }
            }

            async fn read_frame(&mut self) -> Result<Option<Message>, WsError> {
                loop {
                self.need(2).await?;
                let b0 = self.buf[0];
                let b1 = self.buf[1];
                let fin = b0 & 0x80 != 0;
                let op = b0 & 0x0f;
                let masked = b1 & 0x80 != 0;
                let len7 = (b1 & 0x7f) as usize;
                let mut pos = 2usize;
                let len = if len7 < 126 {
                    len7 as u64
                } else if len7 == 126 {
                    self.need(pos + 2).await?;
                    let n = u16::from_be_bytes([self.buf[pos], self.buf[pos + 1]]) as u64;
                    pos += 2;
                    n
                } else {
                    self.need(pos + 8).await?;
                    let mut a = [0u8; 8];
                    a.copy_from_slice(&self.buf[pos..pos + 8]);
                    pos += 8;
                    u64::from_be_bytes(a)
                };
                let mask = if masked {
                    self.need(pos + 4).await?;
                    let m = [
                        self.buf[pos],
                        self.buf[pos + 1],
                        self.buf[pos + 2],
                        self.buf[pos + 3],
                    ];
                    pos += 4;
                    Some(m)
                } else {
                    None
                };
                if len > 16 * 1024 * 1024 {
                    return Err(WsError("帧过大".into()));
                }
                let len_usize = len as usize;
                self.need(pos + len_usize).await?;
                // split_to 已经把整帧（头 + 载荷）从缓冲里摘走了，剩下的就是下一帧
                let mut payload = self.buf.split_to(pos + len_usize).to_vec();
                let mut data = payload.split_off(pos);
                if let Some(m) = mask {
                    for (i, x) in data.iter_mut().enumerate() {
                        *x ^= m[i % 4];
                    }
                }
                match op {
                    0x9 => {
                        // Ping → 自动回 Pong，然后继续等业务帧
                        let _ = self.send(Message::Pong(Bytes::from(data))).await;
                        return Ok(Some(Message::Ping(Bytes::new())));
                    }
                    0xA => return Ok(Some(Message::Pong(Bytes::from(data)))),
                    0x8 => {
                        let close = if data.len() >= 2 {
                            let code = u16::from_be_bytes([data[0], data[1]]);
                            let reason = String::from_utf8_lossy(&data[2..]).to_string();
                            Some(CloseFrame { code, reason: reason.into() })
                        } else {
                            None
                        };
                        let _ = self.send(Message::Close(close.clone())).await;
                        return Ok(Some(Message::Close(close)));
                    }
                    0x1 | 0x2 => {
                        if !fin {
                            self.frag = Some((op, data));
                            continue;
                        }
                        return Ok(Some(match op {
                            0x1 => Message::Text(
                                String::from_utf8(data)
                                    .map_err(|_| WsError("文本帧不是 UTF-8".into()))?
                                    .into(),
                            ),
                            _ => Message::Binary(Bytes::from(data)),
                        }));
                    }
                    0x0 => {
                        let Some((fop, mut acc)) = self.frag.take() else {
                            return Err(WsError("意外的续帧".into()));
                        };
                        acc.extend_from_slice(&data);
                        if fin {
                            return Ok(Some(match fop {
                                0x1 => Message::Text(
                                    String::from_utf8(acc)
                                        .map_err(|_| WsError("文本帧不是 UTF-8".into()))?
                                        .into(),
                                ),
                                _ => Message::Binary(Bytes::from(acc)),
                            }));
                        }
                        self.frag = Some((fop, acc));
                        continue;
                    }
                    _ => return Err(WsError("未知 WebSocket opcode".into())),
                }
                }
            }
        }

        pub struct WebSocketUpgrade {
            handle: Option<UpgradeHandle>,
            accept: String,
        }

        impl Extractor for WebSocketUpgrade {
            fn extract<'a>(
                cx: &'a mut Ctx,
            ) -> Pin<Box<dyn Future<Output = Result<Self, Response>> + Send + 'a>> {
                let parts = cx.parts();
                let key = parts
                    .headers
                    .get("sec-websocket-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let up = parts
                    .headers
                    .get(header::UPGRADE)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.eq_ignore_ascii_case("websocket"))
                    .unwrap_or(false);
                let handle = parts.extensions.get::<UpgradeHandle>().cloned();
                let bad = if key.is_empty() || !up {
                    Some("缺少 WebSocket 握手头")
                } else if handle.is_none() {
                    Some("当前连接不支持升级")
                } else {
                    None
                };
                let accept = ws_accept(&key);
                Box::pin(async move {
                    if let Some(m) = bad {
                        return Err(err_response(StatusCode::BAD_REQUEST, m));
                    }
                    Ok(WebSocketUpgrade { handle, accept })
                })
            }
        }

        impl WebSocketUpgrade {
            pub fn on_upgrade<F, Fut>(self, callback: F) -> Response
            where
                F: FnOnce(WebSocket) -> Fut + Send + 'static,
                Fut: Future<Output = ()> + Send + 'static,
            {
                if let Some(handle) = self.handle {
                    tokio::spawn(async move {
                        if let Ok(up) = handle.wait().await {
                            let ws = WebSocket::new(up.io, up.leftover);
                            callback(ws).await;
                        }
                    });
                }
                let mut r = Response::new(crate::body::empty_body());
                *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                r.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
                r.headers_mut().insert(header::UPGRADE, HeaderValue::from_static("websocket"));
                if let Ok(v) = HeaderValue::from_str(&self.accept) {
                    r.headers_mut().insert("sec-websocket-accept", v);
                }
                r
            }
        }

        fn ws_accept(key: &str) -> String {
            use sha1::{Digest, Sha1};
            let mut h = Sha1::new();
            h.update(key.as_bytes());
            h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, h.finalize())
        }
    }
}


// ---------------------------------------------------------------------------
// 处理器 / 方法路由 / Router
// ---------------------------------------------------------------------------

pub trait Handler<Args>: Clone + Send + Sync + 'static {
    fn call(&self, cx: Ctx) -> BoxFuture;
}

macro_rules! impl_handler {
    ($($T:ident => $v:ident),+) => {
        impl<F, Fut, R, $($T),+> Handler<($($T,)+)> for F
        where
            F: Fn($($T),+) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output = R> + Send + 'static,
            R: IntoResponse + 'static,
            $($T: Extractor + Send + 'static),+
        {
            fn call(&self, mut cx: Ctx) -> BoxFuture {
                let this = self.clone();
                Box::pin(async move {
                    $(
                        let $v = match $T::extract(&mut cx).await {
                            Ok(v) => v,
                            Err(resp) => return resp,
                        };
                    )+
                    let r = this($($v),+).await;
                    r.into_response()
                })
            }
        }
    };
}

impl<F, Fut, R> Handler<()> for F
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    fn call(&self, _cx: Ctx) -> BoxFuture {
        let this = self.clone();
        Box::pin(async move { this().await.into_response() })
    }
}

impl_handler!(A => a);
impl_handler!(A => a, B => b);
impl_handler!(A => a, B => b, C => c);
impl_handler!(A => a, B => b, C => c, D => d);
impl_handler!(A => a, B => b, C => c, D => d, E => e);
impl_handler!(A => a, B => b, C => c, D => d, E => e, F2 => f);

pub type BoxedHandler = Arc<dyn Fn(Ctx) -> BoxFuture + Send + Sync>;

fn box_handler<H, T>(handler: H) -> BoxedHandler
where
    H: Handler<T> + 'static,
    T: 'static,
{
    Arc::new(move |cx| handler.call(cx))
}

pub struct MethodRouter {
    methods: Vec<(Method, BoxedHandler)>,
    body_limit: Option<usize>,
}

impl MethodRouter {
    fn new(method: Method, handler: BoxedHandler) -> Self {
        Self { methods: vec![(method, handler)], body_limit: None }
    }

    pub fn layer(mut self, lim: BodyLimit) -> Self {
        self.body_limit = Some(lim.0);
        self
    }

    fn add<H, T>(mut self, method: Method, handler: H) -> Self
    where
        H: Handler<T> + 'static,
        T: 'static,
    {
        self.methods.push((method, box_handler(handler)));
        self
    }
}

pub mod routing {
    use super::*;
    pub fn get<H, T>(handler: H) -> MethodRouter
    where
        H: Handler<T> + 'static,
        T: 'static,
    {
        MethodRouter::new(Method::GET, box_handler(handler))
    }
    pub fn post<H, T>(handler: H) -> MethodRouter
    where
        H: Handler<T> + 'static,
        T: 'static,
    {
        MethodRouter::new(Method::POST, box_handler(handler))
    }
    pub fn put<H, T>(handler: H) -> MethodRouter
    where
        H: Handler<T> + 'static,
        T: 'static,
    {
        MethodRouter::new(Method::PUT, box_handler(handler))
    }
    pub fn delete<H, T>(handler: H) -> MethodRouter
    where
        H: Handler<T> + 'static,
        T: 'static,
    {
        MethodRouter::new(Method::DELETE, box_handler(handler))
    }
}

impl MethodRouter {
    pub fn put<H, T>(self, handler: H) -> Self
    where
        H: Handler<T> + 'static,
        T: 'static,
    {
        self.add(Method::PUT, handler)
    }
    pub fn delete<H, T>(self, handler: H) -> Self
    where
        H: Handler<T> + 'static,
        T: 'static,
    {
        self.add(Method::DELETE, handler)
    }
    pub fn post<H, T>(self, handler: H) -> Self
    where
        H: Handler<T> + 'static,
        T: 'static,
    {
        self.add(Method::POST, handler)
    }
    pub fn get<H, T>(self, handler: H) -> Self
    where
        H: Handler<T> + 'static,
        T: 'static,
    {
        self.add(Method::GET, handler)
    }
}

#[derive(Clone)]
pub struct Next {
    handler: BoxedHandler,
    peer: std::net::SocketAddr,
    params: Vec<(String, String)>,
    body_limit: usize,
}

impl Next {
    pub async fn run(self, req: Request) -> Response {
        let (parts, body) = req.into_parts();
        let cx = Ctx {
            parts: Some(parts),
            body: Some(body),
            peer: self.peer,
            params: self.params,
            body_limit: self.body_limit,
        };
        (self.handler)(cx).await
    }
}

pub mod middleware {
    use super::*;

    pub struct Middleware {
        func: Arc<dyn Fn(Request, Next) -> BoxFuture + Send + Sync>,
    }

    impl Middleware {
        pub fn wrap(
            &self,
            inner: BoxedHandler,
            peer: std::net::SocketAddr,
            _params: Vec<(String, String)>,
            _body_limit: usize,
        ) -> BoxedHandler {
            let func = self.func.clone();
            Arc::new(move |mut cx: Ctx| {
                let next = Next {
                    handler: inner.clone(),
                    peer: cx.peer,
                    params: std::mem::take(&mut cx.params),
                    body_limit: cx.body_limit,
                };
                let parts = match cx.parts.take() {
                    Some(p) => p,
                    None => {
                        return Box::pin(async {
                            err_response(StatusCode::INTERNAL_SERVER_ERROR, "middleware 缺少请求")
                        })
                    }
                };
                let body = cx.body.take().unwrap_or_else(crate::body::empty_body);
                let req = Request::from_parts(parts, body);
                let _ = peer;
                func(req, next)
            })
        }
    }

    pub fn from_fn_with_state<S, F, Fut>(state: S, f: F) -> Middleware
    where
        S: Clone + Send + Sync + 'static,
        F: Fn(State<S>, Request, Next) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        let f = Arc::new(f);
        Middleware {
            func: Arc::new(move |req, next| {
                let f = f.clone();
                let st = state.clone();
                Box::pin(async move { f(State(st), req, next).await })
            }),
        }
    }
}

#[derive(Clone)]
struct Route {
    segs: Vec<Seg>,
    methods: Vec<(Method, BoxedHandler, Option<usize>)>,
    mws: Vec<Arc<middleware::Middleware>>,
}

#[derive(Clone)]
enum Seg {
    Lit(String),
    Param,
}

fn parse_pattern(path: &str) -> Vec<Seg> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with('{') && s.ends_with('}') && s.len() > 2 {
                Seg::Param
            } else {
                Seg::Lit(s.to_string())
            }
        })
        .collect()
}

fn split_path(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

impl Route {
    fn match_path(&self, path: &str) -> Option<Vec<(String, String)>> {
        let segs = split_path(path);
        if segs.len() != self.segs.len() {
            return None;
        }
        let mut params = Vec::new();
        for (i, pat) in self.segs.iter().enumerate() {
            match pat {
                Seg::Lit(s) => {
                    if s != segs[i] {
                        return None;
                    }
                }
                Seg::Param => {
                    // 参数名不重要（Path 按顺序取值）；但需要保留位置
                    params.push((i.to_string(), percent_decode(segs[i])));
                }
            }
        }
        Some(params)
    }
}

#[derive(Clone)]
pub struct Router {
    routes: Vec<Route>,
    fallback: Option<BoxedHandler>,
    layers: Vec<Arc<middleware::Middleware>>,
    state: Option<Arc<dyn Any + Send + Sync>>,
}

impl Router {
    pub fn new() -> Self {
        Self { routes: Vec::new(), fallback: None, layers: Vec::new(), state: None }
    }

    pub fn route(mut self, path: &str, mr: MethodRouter) -> Self {
        let segs = parse_pattern(path);
        let mut methods = Vec::new();
        for (m, h) in mr.methods {
            methods.push((m, h, mr.body_limit));
        }
        self.routes.push(Route { segs, methods, mws: Vec::new() });
        self
    }

    pub fn merge(mut self, other: Router) -> Self {
        self.routes.extend(other.routes);
        if other.fallback.is_some() {
            self.fallback = other.fallback;
        }
        if self.state.is_none() {
            self.state = other.state;
        }
        self
    }

    pub fn fallback<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T> + 'static,
        T: 'static,
    {
        self.fallback = Some(box_handler(handler));
        self
    }

    pub fn route_layer(self, mw: middleware::Middleware) -> Self {
        let mw = Arc::new(mw);
        let mut routes = self.routes;
        for r in routes.iter_mut() {
            r.mws.push(mw.clone());
        }
        Self { routes, ..self }
    }

    pub fn layer(self, mw: middleware::Middleware) -> Self {
        let mut layers = self.layers;
        layers.push(Arc::new(mw));
        Self { layers, ..self }
    }

    pub fn with_state<S: Clone + Send + Sync + 'static>(mut self, state: S) -> Self {
        self.state = Some(Arc::new(state));
        self
    }

    /// 处理一个请求（peer 用于 ConnectInfo）。管理面 TCP/TLS/QUIC 共用。
    pub async fn call(&self, mut req: Request, peer: std::net::SocketAddr) -> Response {
        if let Some(st) = &self.state {
            req.extensions_mut().insert(StateVal(st.clone()));
        }
        req.extensions_mut().insert(ConnectInfo(peer));
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let (mut parts, body) = req.into_parts();
        let mut matched: Option<usize> = None;
        let mut params = Vec::new();
        for (i, r) in self.routes.iter().enumerate() {
            if let Some(p) = r.match_path(&path) {
                matched = Some(i);
                params = p;
                break;
            }
        }
        if let Some(idx) = matched {
            let route = &self.routes[idx];
            let hit = route.methods.iter().find(|(m, _, _)| *m == method);
            match hit {
                Some((_, handler, limit)) => {
                    let body_limit = limit.unwrap_or(16 * 1024 * 1024);
                    let mut core = handler.clone();
                    for mw in route.mws.iter().rev() {
                        core = mw.wrap(core.clone(), peer, params.clone(), body_limit);
                    }
                    for mw in self.layers.iter().rev() {
                        core = mw.wrap(core.clone(), peer, params.clone(), body_limit);
                    }
                    let cx = Ctx {
                        parts: Some(parts),
                        body: Some(body),
                        peer,
                        params,
                        body_limit,
                    };
                    return core(cx).await;
                }
                None => {
                    let allow = route
                        .methods
                        .iter()
                        .map(|(m, _, _)| m.as_str().to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    let mut r = Response::new(crate::body::empty_body());
                    *r.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
                    if let Ok(v) = HeaderValue::from_str(&allow) {
                        r.headers_mut().insert(header::ALLOW, v);
                    }
                    return r;
                }
            }
        }
        if let Some(fb) = self.fallback.clone() {
            let mut core = fb;
            for mw in self.layers.iter().rev() {
                core = mw.wrap(core.clone(), peer, Vec::new(), 16 * 1024 * 1024);
            }
            let cx = Ctx {
                parts: Some(parts),
                body: Some(body),
                peer,
                params: Vec::new(),
                body_limit: 16 * 1024 * 1024,
            };
            return core(cx).await;
        }
        // 未命中且无 fallback：404 JSON
        let _ = (parts, body);
        err_response(StatusCode::NOT_FOUND, "not found")
    }
}

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}
