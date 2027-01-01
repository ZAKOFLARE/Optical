//! 自研 HTTP/1.x 服务端（tokio AsyncRead/AsyncWrite 直读直写，不经过 hyper）。
//!
//! 支持：keep-alive、Content-Length / chunked 请求体流、Expect: 100-continue、
//! 固定/流式（chunked）响应、HEAD/204/304、101 升级交接（WebSocket）。
//! 每连接不再预吃 hyper 的 8KB 读缓冲 + 8KB 写缓冲。

use crate::body::{Body, BoxError, BodyExt, Frame, HttpBody};
use bytes::{Buf, Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::request::Parts;
use http::{Method, Request, Response, StatusCode, Uri, Version};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{oneshot, Mutex};

/// 升级后的双向流（WebSocket / 任意 101 协议）。
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

pub struct Upgraded {
    pub io: Box<dyn AsyncReadWrite>,
    pub leftover: Bytes,
}

/// 101 升级交接句柄：放进 request extensions，handler 拿它 spawn 任务等底层流。
#[derive(Clone)]
pub struct UpgradeHandle {
    rx: Arc<StdMutex<Option<oneshot::Receiver<Upgraded>>>>,
}

impl UpgradeHandle {
    pub fn new(rx: oneshot::Receiver<Upgraded>) -> Self {
        Self { rx: Arc::new(StdMutex::new(Some(rx))) }
    }

    pub async fn wait(self) -> Result<Upgraded, ()> {
        let rx = self
            .rx
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .ok_or(())?;
        rx.await.map_err(|_| ())
    }
}

type IoBox = Box<dyn AsyncReadWrite>;
type ReadEnd = ReadHalf<IoBox>;
type WriteEnd = WriteHalf<IoBox>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyMode {
    None,
    Length(u64),
    Chunked,
}

struct H1Reader {
    rd: ReadEnd,
    buf: BytesMut,
    eof: bool,
}

impl H1Reader {
    fn new(rd: ReadEnd) -> Self {
        // 起始缓冲压到 4KB（hyper 每连接读+写各 8KB）；真正大的请求头按需增长
        Self { rd, buf: BytesMut::with_capacity(4096), eof: false }
    }

    async fn read_more(&mut self) -> io::Result<usize> {
        if self.buf.capacity() - self.buf.len() < 1024 {
            self.buf.reserve(4096);
        }
        let n = self.rd.read_buf(&mut self.buf).await?;
        if n == 0 {
            self.eof = true;
        }
        Ok(n)
    }

    /// 读完整请求头（不含结尾 \r\n\r\n）。None = 干净 EOF。
    async fn read_head(&mut self, max: usize) -> Result<Option<BytesMut>, ParseErr> {
        loop {
            if let Some(pos) = find_crlf2(&self.buf) {
                let mut head = self.buf.split_to(pos);
                self.buf.advance(4);
                if head.capacity() > 64 * 1024 {
                    head = BytesMut::from(&head[..]);
                }
                return Ok(Some(head));
            }
            if self.buf.len() > max {
                return Err(ParseErr::TooLarge);
            }
            if self.eof {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(ParseErr::Incomplete)
                };
            }
            match self.read_more().await {
                Ok(0) => continue,
                Ok(_) => {}
                Err(_) => return Err(ParseErr::Io),
            }
        }
    }

    fn take_buf(&mut self, max: usize) -> Option<Bytes> {
        if self.buf.is_empty() {
            return None;
        }
        let n = self.buf.len().min(max);
        Some(self.buf.split_to(n).freeze())
    }

    async fn read_chunk(&mut self, max: usize) -> io::Result<Option<Bytes>> {
        loop {
            if let Some(b) = self.take_buf(max) {
                return Ok(Some(b));
            }
            if self.eof {
                return Ok(None);
            }
            if self.read_more().await? == 0 {
                return Ok(None);
            }
        }
    }

    async fn read_line(&mut self, max: usize) -> io::Result<Option<Bytes>> {
        loop {
            if let Some(pos) = find_crlf(&self.buf) {
                let line = self.buf.split_to(pos).freeze();
                self.buf.advance(2);
                return Ok(Some(line));
            }
            if self.buf.len() > max {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            if self.eof {
                return Ok(None);
            }
            if self.read_more().await? == 0 {
                return Ok(None);
            }
        }
    }
}

enum ParseErr {
    Io,
    TooLarge,
    Incomplete,
    Bad,
}

fn find_crlf2(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(b: &[u8]) -> Option<usize> {
    b.windows(2).position(|w| w == b"\r\n")
}

struct ReqMeta {
    method_is_head: bool,
    version: Version,
    keep_alive: bool,
    upgrade: bool,
}

fn header_has_token(h: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    h.get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

fn parse_head(head: &[u8]) -> Result<(Parts, ReqMeta, BodyMode, bool), ParseErr> {
    let text = std::str::from_utf8(head).map_err(|_| ParseErr::Bad)?;
    let mut lines = text.split("\r\n");
    let first = lines.next().ok_or(ParseErr::Bad)?;
    let mut it = first.split(' ');
    let m = it.next().ok_or(ParseErr::Bad)?;
    let target = it.next().ok_or(ParseErr::Bad)?;
    let ver = it.next().ok_or(ParseErr::Bad)?;
    if it.next().is_some() || m.is_empty() || target.is_empty() {
        return Err(ParseErr::Bad);
    }
    let method = Method::from_bytes(m.as_bytes()).map_err(|_| ParseErr::Bad)?;
    let version = match ver {
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/1.0" => Version::HTTP_10,
        _ => return Err(ParseErr::Bad),
    };
    let uri: Uri = target.parse().map_err(|_| ParseErr::Bad)?;

    let mut headers = HeaderMap::with_capacity(16);
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut conn_upgrade = false;
    let mut te_chunked = false;
    let mut te_other = false;
    let mut expect_continue = false;
    let mut content_length: Option<u64> = None;
    let mut cl_conflict = false;
    let mut hdr_count = 0usize;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        hdr_count += 1;
        if hdr_count > 128 {
            return Err(ParseErr::Bad);
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ParseErr::Bad);
        }
        let (k, v) = line.split_once(':').ok_or(ParseErr::Bad)?;
        if k.is_empty() {
            return Err(ParseErr::Bad);
        }
        let kn = HeaderName::from_bytes(k.as_bytes()).map_err(|_| ParseErr::Bad)?;
        let v = v.trim();
        let hv = HeaderValue::from_str(v).map_err(|_| ParseErr::Bad)?;
        match kn.as_str() {
            "connection" => {
                for t in v.split(',') {
                    let t = t.trim();
                    if t.eq_ignore_ascii_case("close") {
                        conn_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        conn_keep_alive = true;
                    } else if t.eq_ignore_ascii_case("upgrade") {
                        conn_upgrade = true;
                    }
                }
            }
            "transfer-encoding" => {
                for t in v.split(',') {
                    let t = t.trim();
                    if t.eq_ignore_ascii_case("chunked") {
                        te_chunked = true;
                    } else if !t.is_empty() && !t.eq_ignore_ascii_case("identity") {
                        te_other = true;
                    }
                }
            }
            "content-length" => {
                if let Ok(n) = v.parse::<u64>() {
                    match content_length {
                        Some(prev) if prev != n => cl_conflict = true,
                        _ => content_length = Some(n),
                    }
                } else {
                    return Err(ParseErr::Bad);
                }
            }
            "expect" if v.eq_ignore_ascii_case("100-continue") => expect_continue = true,
            _ => {}
        }
        headers.append(kn, hv);
    }
    if cl_conflict || te_other || (te_chunked && content_length.is_some()) {
        // TE 与 CL 同时出现是典型请求走私载体，直接 400，别猜哪个算数
        return Err(ParseErr::Bad);
    }
    let body_mode = if te_chunked {
        BodyMode::Chunked
    } else {
        match content_length {
            Some(n) if n > 0 => BodyMode::Length(n),
            _ => BodyMode::None,
        }
    };
    let keep_alive = match version {
        Version::HTTP_11 => !conn_close,
        Version::HTTP_10 => conn_keep_alive && !conn_close,
        _ => false,
    };
    let upgrade = conn_upgrade && headers.contains_key(header::UPGRADE);

    let mut req = http::Request::builder()
        .method(method)
        .uri(uri)
        .version(version)
        .body(())
        .map_err(|_| ParseErr::Bad)?;
    *req.headers_mut() = headers;
    let (parts, _) = req.into_parts();
    let meta = ReqMeta {
        method_is_head: parts.method == Method::HEAD,
        version: parts.version,
        keep_alive,
        upgrade,
    };
    Ok((parts, meta, body_mode, expect_continue))
}

enum BodySt {
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers,
    Done,
}

struct BodyState {
    shared: Arc<Mutex<Option<H1Reader>>>,
    st: BodySt,
    done: Arc<AtomicBool>,
}

fn err_box(msg: impl Into<String>) -> BoxError {
    Box::new(io::Error::new(io::ErrorKind::InvalidData, msg.into()))
}

fn make_req_body(
    shared: Arc<Mutex<Option<H1Reader>>>,
    mode: BodyMode,
    done: Arc<AtomicBool>,
) -> Body {
    let init = BodyState {
        shared,
        st: match mode {
            BodyMode::Length(n) => BodySt::Length(n),
            BodyMode::Chunked => BodySt::ChunkSize,
            BodyMode::None => BodySt::Done,
        },
        done,
    };
    let st = futures_util::stream::unfold(init, |mut s| async move {
        loop {
            match s.st {
                BodySt::Done => {
                    s.done.store(true, Ordering::Relaxed);
                    return None;
                }
                BodySt::Length(rem) => {
                    if rem == 0 {
                        s.st = BodySt::Done;
                        continue;
                    }
                    let take = rem.min(16 * 1024) as usize;
                    let res = {
                        let mut g = s.shared.lock().await;
                        match g.as_mut() {
                            Some(r) => r.read_chunk(take).await,
                            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone")),
                        }
                    };
                    match res {
                        Ok(Some(b)) => {
                            let n = b.len() as u64;
                            s.st = BodySt::Length(rem - n);
                            return Some((Ok(Frame::data(b)), s));
                        }
                        Ok(None) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box("请求体提前结束")), s));
                        }
                        Err(e) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box(e.to_string())), s));
                        }
                    }
                }
                BodySt::ChunkSize => {
                    let res = {
                        let mut g = s.shared.lock().await;
                        match g.as_mut() {
                            Some(r) => r.read_line(1024).await,
                            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone")),
                        }
                    };
                    match res {
                        Ok(Some(line)) => {
                            let ls = String::from_utf8_lossy(&line);
                            let szs = ls.split(';').next().unwrap_or("").trim();
                            match u64::from_str_radix(szs, 16) {
                                Ok(0) => s.st = BodySt::Trailers,
                                Ok(n) => s.st = BodySt::ChunkData(n),
                                Err(_) => {
                                    s.st = BodySt::Done;
                                    return Some((Err(err_box("chunked 长度非法")), s));
                                }
                            }
                        }
                        Ok(None) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box("chunked 请求体提前结束")), s));
                        }
                        Err(e) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box(e.to_string())), s));
                        }
                    }
                }
                BodySt::ChunkData(rem) => {
                    if rem == 0 {
                        s.st = BodySt::ChunkEnd;
                        continue;
                    }
                    let take = rem.min(16 * 1024) as usize;
                    let res = {
                        let mut g = s.shared.lock().await;
                        match g.as_mut() {
                            Some(r) => r.read_chunk(take).await,
                            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone")),
                        }
                    };
                    match res {
                        Ok(Some(b)) => {
                            let n = b.len() as u64;
                            s.st = BodySt::ChunkData(rem - n);
                            return Some((Ok(Frame::data(b)), s));
                        }
                        Ok(None) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box("chunked 数据不完整")), s));
                        }
                        Err(e) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box(e.to_string())), s));
                        }
                    }
                }
                BodySt::ChunkEnd => {
                    let res = {
                        let mut g = s.shared.lock().await;
                        match g.as_mut() {
                            Some(r) => r.read_line(2).await,
                            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone")),
                        }
                    };
                    match res {
                        Ok(Some(l)) if l.is_empty() => s.st = BodySt::ChunkSize,
                        Ok(Some(_)) | Ok(None) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box("chunked 结尾 CRLF 缺失")), s));
                        }
                        Err(e) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box(e.to_string())), s));
                        }
                    }
                }
                BodySt::Trailers => {
                    let res = {
                        let mut g = s.shared.lock().await;
                        match g.as_mut() {
                            Some(r) => r.read_line(8 * 1024).await,
                            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone")),
                        }
                    };
                    match res {
                        Ok(Some(l)) if l.is_empty() => s.st = BodySt::Done,
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box("chunked trailer 不完整")), s));
                        }
                    }
                }
            }
        }
    });
    crate::body::frame_stream(st).boxed()
}

fn cached_date() -> String {
    thread_local! {
        static CACHE: std::cell::RefCell<(u64, String)> =
            const { std::cell::RefCell::new((0, String::new())) };
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if c.0 != now {
            c.0 = now;
            c.1 = httpdate_fmt(SystemTime::now());
        }
        c.1.clone()
    })
}

fn httpdate_fmt(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    // 自实现 IMF-fixdate，避免额外依赖
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let wd = DAYS[(days.rem_euclid(7)) as usize];
    // civil from days (Howard Hinnant)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{wd}, {d:02} {} {y:04} {h:02}:{mi:02}:{s:02} GMT",
        MONS[(m - 1) as usize]
    )
}

fn no_body_status(st: u16) -> bool {
    st == 204 || st == 304 || (100..200).contains(&st)
}

fn resp_has_close(h: &HeaderMap) -> bool {
    header_has_token(h, header::CONNECTION, "close")
}

fn write_head_bytes(
    out: &mut Vec<u8>,
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    keep: bool,
    chunked: bool,
    upgrade: bool,
) {
    out.clear();
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(status.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(status.canonical_reason().unwrap_or("Unknown").as_bytes());
    out.extend_from_slice(b"\r\n");
    let mut has_date = false;
    for (k, v) in headers.iter() {
        let kn = k.as_str();
        if matches!(
            kn,
            "connection" | "transfer-encoding" | "keep-alive" | "proxy-connection" | "upgrade"
        ) && !upgrade
        {
            continue;
        }
        if upgrade && matches!(kn, "transfer-encoding" | "content-length") {
            continue;
        }
        if kn == "date" {
            has_date = true;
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
    if !has_date {
        out.extend_from_slice(b"Date: ");
        out.extend_from_slice(cached_date().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if upgrade {
        // 101 保留 handler 给的 Connection/Upgrade；缺失时补默认
        if !headers.contains_key(header::CONNECTION) {
            out.extend_from_slice(b"Connection: Upgrade\r\n");
        }
        if !headers.contains_key(header::UPGRADE) {
            out.extend_from_slice(b"Upgrade: websocket\r\n");
        }
    } else {
        if chunked {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
        if keep {
            if version == Version::HTTP_10 {
                out.extend_from_slice(b"Connection: keep-alive\r\n");
            }
        } else {
            out.extend_from_slice(b"Connection: close\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
}

async fn simple_error(wr: &mut WriteEnd, status: u16, reason: &str) {
    let s = format!(
        "HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    let _ = wr.write_all(s.as_bytes()).await;
    let _ = wr.flush().await;
}

/// 写响应；返回是否保持连接。
async fn write_response(
    wr: &mut WriteEnd,
    version: Version,
    req_keep_alive: bool,
    method_is_head: bool,
    resp: Response<Body>,
    scratch: &mut Vec<u8>,
) -> io::Result<bool> {
    let (parts, mut body) = resp.into_parts();
    let status = parts.status;
    let st = status.as_u16();
    if st == 101 {
        write_head_bytes(scratch, version, status, &parts.headers, false, false, true);
        wr.write_all(scratch).await?;
        wr.flush().await?;
        return Ok(false);
    }
    let no_body = no_body_status(st) || method_is_head;
    let close_by_resp = resp_has_close(&parts.headers);
    let mut keep = req_keep_alive && !close_by_resp;
    let mut headers = parts.headers;
    headers.remove(header::CONNECTION);
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::UPGRADE);

    let mut chunked = false;
    let exact = body.size_hint().exact();
    if no_body {
        if matches!(st, 100..=199) || st == 204 {
            headers.remove(header::CONTENT_LENGTH);
        }
        // HEAD：把 GET 会带的 Content-Length 如实报出来，body 本身不发
        if method_is_head && !headers.contains_key(header::CONTENT_LENGTH) {
            if let Some(n) = exact {
                if let Ok(v) = HeaderValue::from_str(&n.to_string()) {
                    headers.insert(header::CONTENT_LENGTH, v);
                }
            }
        }
        write_head_bytes(scratch, version, status, &headers, keep, false, false);
        wr.write_all(scratch).await?;
        wr.flush().await?;
        // HEAD 丢弃 body（不能把 body 写出去）
        drop(body);
        return Ok(keep);
    }

    // 小而定长的 body：收齐后与响应头一次 write 合并发出
    if let Some(n) = exact {
        if headers.get(header::CONTENT_LENGTH).is_none() {
            if let Ok(v) = HeaderValue::from_str(&n.to_string()) {
                headers.insert(header::CONTENT_LENGTH, v);
            }
        }
        if n <= 64 * 1024 {
            let c = match body.collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => return Ok(false),
            };
            write_head_bytes(scratch, version, status, &headers, keep, false, false);
            scratch.extend_from_slice(&c);
            wr.write_all(scratch).await?;
            wr.flush().await?;
            return Ok(keep);
        }
    }

    if headers.get(header::CONTENT_LENGTH).is_none() {
        if version == Version::HTTP_11 {
            chunked = true;
        } else {
            keep = false;
        }
    }
    write_head_bytes(scratch, version, status, &headers, keep, chunked, false);
    wr.write_all(scratch).await?;

    let mut ended = false;
    loop {
        match body.frame().await {
            None => break,
            Some(Ok(f)) => {
                match f.into_data() {
                    Ok(d) => {
                        if d.is_empty() {
                            continue;
                        }
                        if chunked {
                            scratch.clear();
                            scratch.extend_from_slice(format!("{:x}\r\n", d.len()).as_bytes());
                            if d.len() <= 32 * 1024 {
                                scratch.extend_from_slice(&d);
                                scratch.extend_from_slice(b"\r\n");
                                wr.write_all(scratch).await?;
                            } else {
                                wr.write_all(scratch).await?;
                                wr.write_all(&d).await?;
                                wr.write_all(b"\r\n").await?;
                            }
                        } else {
                            wr.write_all(&d).await?;
                        }
                    }
                    Err(f) => {
                        if let Ok(t) = f.into_trailers() {
                            if chunked {
                                scratch.clear();
                                scratch.extend_from_slice(b"0\r\n");
                                for (k, v) in t.iter() {
                                    scratch.extend_from_slice(k.as_str().as_bytes());
                                    scratch.extend_from_slice(b": ");
                                    scratch.extend_from_slice(v.as_bytes());
                                    scratch.extend_from_slice(b"\r\n");
                                }
                                scratch.extend_from_slice(b"\r\n");
                                wr.write_all(scratch).await?;
                                ended = true;
                                break;
                            }
                        }
                    }
                }
            }
            Some(Err(_)) => {
                // body 中途失败：长度/分块都可能不完整，关闭连接最诚实
                return Ok(false);
            }
        }
    }
    if chunked && !ended {
        wr.write_all(b"0\r\n\r\n").await?;
    }
    wr.flush().await?;
    Ok(keep)
}

const MAX_HEAD: usize = 64 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(60);

/// HTTP/1.x 连接主循环。泛型只在这一层擦除一次（每连接一个 Box）。
pub async fn serve<Io, F, Fut>(io: Io, peer: SocketAddr, handler: F)
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Body>, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<Body>> + Send + 'static,
{
    let io: IoBox = Box::new(io);
    let (rd, mut wr) = tokio::io::split(io);
    let mut reader_opt: Option<H1Reader> = Some(H1Reader::new(rd));
    let mut scratch: Vec<u8> = Vec::with_capacity(4096);

    loop {
        let head_res = {
            let r = match reader_opt.as_mut() {
                Some(r) => r,
                None => break,
            };
            match tokio::time::timeout(HEAD_TIMEOUT, r.read_head(MAX_HEAD)).await {
                Ok(v) => v,
                Err(_) => break,
            }
        };
        let head = match head_res {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err(ParseErr::TooLarge) => {
                simple_error(&mut wr, 431, "Request Header Fields Too Large").await;
                break;
            }
            Err(ParseErr::Incomplete) | Err(ParseErr::Io) => break,
            Err(ParseErr::Bad) => {
                simple_error(&mut wr, 400, "Bad Request").await;
                break;
            }
        };
        let (mut parts, meta, body_mode, expect_continue) = match parse_head(&head) {
            Ok(v) => v,
            Err(_) => {
                simple_error(&mut wr, 400, "Bad Request").await;
                break;
            }
        };

        let mut upgrade_tx: Option<oneshot::Sender<Upgraded>> = None;
        if meta.upgrade {
            let (tx, rx) = oneshot::channel();
            parts.extensions.insert(UpgradeHandle::new(rx));
            upgrade_tx = Some(tx);
        }

        if expect_continue
            && body_mode != BodyMode::None
            && (wr.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err()
                || wr.flush().await.is_err())
        {
            break;
        }

        let mut body_shared: Option<Arc<Mutex<Option<H1Reader>>>> = None;
        let mut body_done: Option<Arc<AtomicBool>> = None;
        let body: Body = match body_mode {
            BodyMode::None => crate::body::empty_body(),
            _ => {
                let r = match reader_opt.take() {
                    Some(r) => r,
                    None => break,
                };
                let slot = Arc::new(Mutex::new(Some(r)));
                let done = Arc::new(AtomicBool::new(false));
                let b = make_req_body(slot.clone(), body_mode, done.clone());
                body_shared = Some(slot);
                body_done = Some(done);
                b
            }
        };
        let req = Request::from_parts(parts, body);
        let resp = handler(req, peer).await;

        // 收回读端；body 没读完/没读的请求不能复用连接
        let mut body_consumed = true;
        if let Some(slot) = &body_shared {
            let mut g = slot.lock().await;
            if let Some(r) = g.take() {
                reader_opt = Some(r);
            } else {
                body_consumed = false;
            }
            if !body_done
                .as_ref()
                .map(|d| d.load(Ordering::Relaxed))
                .unwrap_or(false)
            {
                body_consumed = false;
            }
        }

        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let r = resp;
            write_head_bytes(
                &mut scratch,
                meta.version,
                r.status(),
                r.headers(),
                false,
                false,
                true,
            );
            // 保留 handler 写的 Connection/Upgrade：write_head_bytes 在 upgrade 模式已原样输出
            if wr.write_all(&scratch).await.is_err() || wr.flush().await.is_err() {
                return;
            }
            if let (Some(tx), Some(reader)) = (upgrade_tx.take(), reader_opt.take()) {
                let H1Reader { rd, buf, .. } = reader;
                let leftover = buf.freeze();
                let io = rd.unsplit(wr);
                let _ = tx.send(Upgraded { io, leftover });
            }
            return;
        }

        let keep = meta.keep_alive && body_consumed;
        match write_response(&mut wr, meta.version, keep, meta.method_is_head, resp, &mut scratch).await {
            Ok(true) => continue,
            Ok(false) => break,
            Err(_) => break,
        }
    }
}
