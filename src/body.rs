//! 自研 body 层：替代 http-body-util / hyper 的 body 组合子。
//!
//! 只保留网关真正需要的能力：Full / Empty / 流式（含 Trailers）/ BoxBody / Limited，
//! 以及 `frame` / `collect` / `map_err` / `boxed` 四个组合方法。
//! 没有 hyper 的 `Incoming`、没有大而全的适配器，stream 直接透传。

use bytes::{Buf, Bytes, BytesMut};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub use http_body::{Body as HttpBody, Frame, SizeHint};
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// 统一请求/响应 body：`BoxBody<Bytes, BoxError>`。
pub type Body = BoxBody<Bytes, BoxError>;

/// 固定内容、已知长度的 body。
pub struct Full<D> {
    data: Option<D>,
}

impl<D> Full<D> {
    pub fn new(data: D) -> Self {
        Self { data: Some(data) }
    }
}

impl<D: Buf + Unpin> HttpBody for Full<D> {
    type Data = D;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match this.data.take() {
            Some(d) if d.has_remaining() => Poll::Ready(Some(Ok(Frame::data(d)))),
            _ => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.data.as_ref().map(|d| !d.has_remaining()).unwrap_or(true)
    }

    fn size_hint(&self) -> SizeHint {
        match &self.data {
            Some(d) => SizeHint::with_exact(d.remaining() as u64),
            None => SizeHint::with_exact(0),
        }
    }
}

/// 空 body（无数据、无错误）。
pub struct Empty<D> {
    _marker: std::marker::PhantomData<fn() -> D>,
}

impl<D> Default for Empty<D> {
    fn default() -> Self {
        Self { _marker: std::marker::PhantomData }
    }
}

impl<D> Empty<D> {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<D: Buf> HttpBody for Empty<D> {
    type Data = D;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(0)
    }
}

/// 类型擦除 body。不需要 `Sync`（流式 body 里有 mpsc / 文件句柄，强加 Sync 没意义）。
pub struct BoxBody<D, E> {
    inner: Pin<Box<dyn HttpBody<Data = D, Error = E> + Send>>,
}

impl<D, E> BoxBody<D, E> {
    pub fn new<B>(body: B) -> Self
    where
        B: HttpBody<Data = D, Error = E> + Send + 'static,
    {
        Self { inner: Box::pin(body) }
    }
}

impl<D, E> HttpBody for BoxBody<D, E>
where
    D: Buf,
{
    type Data = D;
    type Error = E;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.inner.as_mut().poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// 错误映射适配器。
pub struct MapErr<B, F> {
    inner: B,
    f: F,
}

impl<B, F, E> HttpBody for MapErr<B, F>
where
    B: HttpBody + Unpin,
    F: FnMut(B::Error) -> E + Unpin,
{
    type Data = B::Data;
    type Error = E;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => Poll::Ready(Some(Ok(f))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err((this.f)(e)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// 把 `Stream<Item = Result<Frame<D>, E>>` 包成 Body。
pub struct StreamBody<S> {
    stream: Pin<Box<S>>,
}

impl<S> StreamBody<S> {
    pub fn new(stream: S) -> Self {
        Self { stream: Box::pin(stream) }
    }
}

impl<S, D, E> HttpBody for StreamBody<S>
where
    S: futures_util::Stream<Item = Result<Frame<D>, E>>,
    D: Buf,
{
    type Data = D;
    type Error = E;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.stream.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(f))) => Poll::Ready(Some(Ok(f))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// 从 `futures_util::Stream` 里取数据的适配（把 async stream 帧流变成 Body）。
/// 注意：`S` 产出的是已经包好的 `Frame<Bytes>`。
pub fn frame_stream<S, E>(stream: S) -> StreamBody<S>
where
    S: futures_util::Stream<Item = Result<Frame<Bytes>, E>>,
{
    StreamBody::new(stream)
}

/// 体积上限适配：超过就返回错误（不把剩余数据读完）。
pub struct Limited<B> {
    inner: B,
    remaining: usize,
}

#[derive(Debug)]
pub struct LengthLimitError;

impl std::fmt::Display for LengthLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("body length limit exceeded")
    }
}

impl std::error::Error for LengthLimitError {}

impl<B> Limited<B> {
    pub fn new(body: B, limit: usize) -> Self {
        Self { inner: body, remaining: limit }
    }
}

impl<B> HttpBody for Limited<B>
where
    B: HttpBody + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = B::Data;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(d) = frame.data_ref() {
                    let n = d.remaining();
                    if n > this.remaining {
                        this.remaining = 0;
                        return Poll::Ready(Some(Err(Box::new(LengthLimitError))));
                    }
                    this.remaining -= n;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e.into()))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let mut h = self.inner.size_hint();
        let lim = self.remaining as u64;
        if let Some(u) = h.upper() {
            h.set_upper(u.min(lim));
        } else {
            h.set_upper(lim);
        }
        if h.lower() > lim {
            h.set_lower(lim);
        }
        h
    }
}

/// `frame()` 返回的 future。
pub struct FrameFuture<'a, B: ?Sized> {
    body: &'a mut B,
}

impl<B> Future for FrameFuture<'_, B>
where
    B: HttpBody + Unpin + ?Sized,
{
    type Output = Option<Result<Frame<B::Data>, B::Error>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut *self.body).poll_frame(cx)
    }
}

/// 收集后的结果。
pub struct Collected<D> {
    data: BytesMut,
    _marker: std::marker::PhantomData<fn() -> D>,
}

impl<D: Buf> Collected<D> {
    pub fn to_bytes(self) -> Bytes {
        self.data.freeze()
    }
}

pub struct CollectFuture<B> {
    body: B,
    data: BytesMut,
    done: bool,
}

impl<B> Future for CollectFuture<B>
where
    B: HttpBody + Unpin,
    B::Data: Buf,
{
    type Output = Result<Collected<B::Data>, B::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.done {
            return Poll::Ready(Ok(Collected {
                data: std::mem::take(&mut self.data),
                _marker: std::marker::PhantomData,
            }));
        }
        loop {
            match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(mut d) = frame.into_data().ok() {
                        let n = d.remaining();
                        self.data.reserve(n);
                        while d.has_remaining() {
                            let chunk = d.chunk();
                            self.data.extend_from_slice(chunk);
                            let len = chunk.len();
                            d.advance(len);
                        }
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    self.done = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(None) => {
                    self.done = true;
                    return Poll::Ready(Ok(Collected {
                        data: std::mem::take(&mut self.data),
                        _marker: std::marker::PhantomData,
                    }));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// 组合子 trait：与 http-body-util::BodyExt 同名同形，调用点无需改。
pub trait BodyExt: HttpBody {
    fn frame(&mut self) -> FrameFuture<'_, Self>
    where
        Self: Unpin + Sized,
    {
        FrameFuture { body: self }
    }

    fn collect(self) -> CollectFuture<Self>
    where
        Self: Sized + Unpin,
    {
        CollectFuture { body: self, data: BytesMut::new(), done: false }
    }

    fn map_err<F>(self, f: F) -> MapErr<Self, F>
    where
        Self: Sized,
    {
        MapErr { inner: self, f }
    }

    fn boxed(self) -> BoxBody<Self::Data, Self::Error>
    where
        Self: Sized + Send + 'static,
    {
        BoxBody::new(self)
    }
}

impl<T: HttpBody + ?Sized> BodyExt for T {}

/// 把任意 Body 收成 Bytes（带上限）。管理面 / 回显上游用。
pub async fn collect_limited<B>(body: B, limit: usize) -> Result<Bytes, BoxError>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    let c = Limited::new(body, limit).collect().await?;
    Ok(c.to_bytes())
}

pub fn empty_body() -> Body {
    Full::new(Bytes::new()).boxed()
}

pub fn full_body(data: impl Into<Bytes>) -> Body {
    Full::new(data.into()).boxed()
}
