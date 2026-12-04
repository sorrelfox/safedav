//! HTTP(S) front end: connection limits, timeouts, authentication gate,
//! request size limits and security headers around the WebDAV handler.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dav_server::body::Body;
use dav_server::davpath::DavPath;
use dav_server::{DavConfig, DavHandler};
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body::Frame;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use pin_project_lite::pin_project;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use crate::auth::{AuthOutcome, Authenticator, log_safe};
use crate::config::Config;

pub struct State {
    pub dav: DavHandler,
    pub auth: Arc<Authenticator>,
    pub realm: String,
    pub trusted_proxies: Vec<IpAddr>,
    pub tls: bool,
    pub access_log: bool,
    pub max_upload: Option<u64>,
    pub max_xml_body: u64,
    pub max_connections: usize,
    pub max_per_ip: usize,
    pub handshake_timeout: Duration,
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
    conns: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl State {
    pub fn new(cfg: &Config, dav: DavHandler, auth: Arc<Authenticator>) -> State {
        let l = &cfg.limits;
        State {
            dav,
            auth,
            realm: cfg.server.realm.clone(),
            trusted_proxies: cfg.server.trusted_proxies.clone(),
            tls: cfg.tls_enabled(),
            access_log: cfg.server.access_log,
            max_upload: (l.max_upload_bytes > 0).then_some(l.max_upload_bytes),
            max_xml_body: l.max_xml_body_bytes,
            max_connections: l.max_connections,
            max_per_ip: l.max_connections_per_ip,
            handshake_timeout: Duration::from_secs(l.tls_handshake_timeout_secs),
            header_timeout: Duration::from_secs(l.header_read_timeout_secs),
            idle_timeout: Duration::from_secs(l.idle_timeout_secs),
            conns: Arc::new(Semaphore::new(l.max_connections)),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

// ---------------------------------------------------------------------------
// Connection-level protection
// ---------------------------------------------------------------------------

pin_project! {
    /// Closes the connection when no byte has moved in either direction for
    /// `dur` (slowloris, stalled uploads, clients that stop reading).
    pub struct IdleTimeout<S> {
        #[pin]
        inner: S,
        sleep: Pin<Box<tokio::time::Sleep>>,
        dur: Duration,
    }
}

impl<S> IdleTimeout<S> {
    pub fn new(inner: S, dur: Duration) -> Self {
        IdleTimeout {
            inner,
            sleep: Box::pin(tokio::time::sleep(dur)),
            dur,
        }
    }
}

fn idle_poll<T>(
    res: Poll<io::Result<T>>,
    mut sleep: Pin<&mut tokio::time::Sleep>,
    dur: Duration,
    cx: &mut Context<'_>,
) -> Poll<io::Result<T>> {
    match res {
        Poll::Ready(r) => {
            sleep.as_mut().reset(tokio::time::Instant::now() + dur);
            Poll::Ready(r)
        }
        Poll::Pending => match sleep.poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection idle timeout",
            ))),
            Poll::Pending => Poll::Pending,
        },
    }
}

impl<S: AsyncRead> AsyncRead for IdleTimeout<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.project();
        let r = this.inner.poll_read(cx, buf);
        idle_poll(r, this.sleep.as_mut(), *this.dur, cx)
    }
}

impl<S: AsyncWrite> AsyncWrite for IdleTimeout<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        let r = this.inner.poll_write(cx, buf);
        idle_poll(r, this.sleep.as_mut(), *this.dur, cx)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.project();
        let r = this.inner.poll_flush(cx);
        idle_poll(r, this.sleep.as_mut(), *this.dur, cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

/// Holds one slot of the per-IP connection counter.
struct IpSlot {
    map: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl IpSlot {
    fn acquire(map: &Arc<Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr, max: usize) -> Option<IpSlot> {
        let mut m = map.lock().unwrap();
        let n = m.entry(ip).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(IpSlot {
            map: map.clone(),
            ip,
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut m = self.map.lock().unwrap();
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Request body limit
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum BodyError {
    TooLarge,
    Http(hyper::Error),
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyError::TooLarge => f.write_str("request body too large"),
            BodyError::Http(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for BodyError {}

pin_project! {
    pub struct LimitedBody {
        #[pin]
        inner: Incoming,
        remaining: Option<u64>,
        exceeded: Arc<AtomicBool>,
    }
}

impl http_body::Body for LimitedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let this = self.project();
        match this.inner.poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(data), Some(rem)) = (frame.data_ref(), this.remaining.as_mut()) {
                    let n = data.len() as u64;
                    if n > *rem {
                        this.exceeded.store(true, Ordering::Relaxed);
                        return Poll::Ready(Some(Err(BodyError::TooLarge)));
                    }
                    *rem -= n;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(BodyError::Http(e)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

// ---------------------------------------------------------------------------
// Request handling
// ---------------------------------------------------------------------------

/// Determine the client address. X-Forwarded-For is only honoured when the
/// TCP peer is a configured trusted proxy; the right-most untrusted entry wins
/// (entries further left are client-controlled and can be forged).
pub fn client_ip(headers: &http::HeaderMap, peer: IpAddr, trusted: &[IpAddr]) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted.contains(&peer) {
        return peer;
    }
    let mut chain: Vec<IpAddr> = Vec::new();
    for v in headers.get_all("x-forwarded-for") {
        let Ok(s) = v.to_str() else { return peer };
        for part in s.split(',') {
            match part.trim().parse::<IpAddr>() {
                Ok(ip) => chain.push(ip.to_canonical()),
                Err(_) => return peer,
            }
        }
    }
    chain
        .into_iter()
        .rev()
        .find(|ip| !trusted.contains(ip))
        .unwrap_or(peer)
}

fn simple(status: StatusCode, text: &'static str) -> Response<Body> {
    let mut r = Response::new(Body::from(text));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

fn content_length(req: &Request<Incoming>) -> Option<u64> {
    req.headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
}

const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("x-content-type-options", "nosniff"),
    // Uploaded HTML/SVG can never run scripts in a browser on this origin.
    (
        "content-security-policy",
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; sandbox",
    ),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-resource-policy", "same-origin"),
    ("x-robots-tag", "noindex, nofollow"),
];

fn harden(resp: &mut Response<Body>, tls: bool) {
    let h = resp.headers_mut();
    for (k, v) in SECURITY_HEADERS {
        h.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    if tls {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
}

async fn handle(req: Request<Incoming>, st: Arc<State>, peer: SocketAddr) -> Response<Body> {
    let started = Instant::now();
    let ip = client_ip(req.headers(), peer.ip(), &st.trusted_proxies);
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    let outcome = st
        .auth
        .authenticate(
            ip,
            req.headers()
                .get(header::AUTHORIZATION)
                .map(HeaderValue::as_bytes),
        )
        .await;

    let mut user = None;
    let mut resp = match outcome {
        AuthOutcome::Banned(left) => {
            let mut r = simple(StatusCode::TOO_MANY_REQUESTS, "Too many failed logins\n");
            r.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from(left.as_secs().max(1)),
            );
            r.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            r
        }
        AuthOutcome::Missing | AuthOutcome::Failed => {
            let mut r = simple(StatusCode::UNAUTHORIZED, "Authentication required\n");
            // realm is validated at startup (printable ASCII, no quotes).
            let challenge = format!("Basic realm=\"{}\", charset=\"UTF-8\"", st.realm);
            if let Ok(v) = HeaderValue::from_str(&challenge) {
                r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
            }
            r
        }
        AuthOutcome::Ok(name) => {
            user = Some(name.clone());
            dispatch(req, &st, name).await
        }
    };
    harden(&mut resp, st.tls);

    if st.access_log {
        tracing::info!(
            client = %ip,
            user = %user.as_deref().map(|u| log_safe(u, 64)).unwrap_or_else(|| "-".into()),
            method = %log_safe(method.as_str(), 16),
            path = %log_safe(&path, 256),
            status = resp.status().as_u16(),
            ms = started.elapsed().as_millis() as u64,
            "request"
        );
    }
    resp
}

async fn dispatch(req: Request<Incoming>, st: &State, user: String) -> Response<Body> {
    // DELETE on a collection is recursive; on the root it would wipe the whole
    // share in one request before failing on the root itself. Refuse it outright.
    if req.method() == Method::DELETE
        // DavPath::new normalizes ("/./", "//", "/a/..", "%2e" all mean "/").
        && DavPath::new(req.uri().path()).is_ok_and(|p| p.as_rel_ospath().as_os_str().is_empty())
    {
        return simple(
            StatusCode::FORBIDDEN,
            "The root collection cannot be deleted\n",
        );
    }
    let is_put = req.method() == Method::PUT;
    let limit = if is_put {
        st.max_upload
    } else {
        Some(st.max_xml_body)
    };
    if let (Some(limit), Some(len)) = (limit, content_length(&req))
        && len > limit
    {
        return simple(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large\n");
    }
    let exceeded = Arc::new(AtomicBool::new(false));
    let (parts, body) = req.into_parts();
    let req = Request::from_parts(
        parts,
        LimitedBody {
            inner: body,
            remaining: limit,
            exceeded: exceeded.clone(),
        },
    );
    let resp = st
        .dav
        .handle_with(DavConfig::new().principal(user), req)
        .await;
    // A body that ran over the limit mid-stream (no or false Content-Length).
    if exceeded.load(Ordering::Relaxed) {
        let mut r = simple(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large\n");
        r.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        return r;
    }
    resp
}

// ---------------------------------------------------------------------------
// Accept loops
// ---------------------------------------------------------------------------

async fn serve_conn<S>(io: S, st: Arc<State>, peer: SocketAddr, mut shutdown: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = IdleTimeout::new(io, st.idle_timeout);
    let svc_state = st.clone();
    let svc = service_fn(move |req| {
        let st = svc_state.clone();
        async move { Ok::<_, Infallible>(handle(req, st, peer).await) }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(st.header_timeout)
        .max_buf_size(64 * 1024)
        .max_headers(64)
        .keep_alive(true);
    let conn = builder.serve_connection(TokioIo::new(io), svc);
    tokio::pin!(conn);
    tokio::select! {
        r = conn.as_mut() => {
            if let Err(e) = r {
                tracing::debug!(client = %peer, "connection ended: {e}");
            }
        }
        _ = shutdown.changed() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

async fn accept_loop(
    listener: TcpListener,
    st: Arc<State>,
    tls: Option<TlsAcceptor>,
    shutdown: watch::Receiver<bool>,
) {
    let mut stop = shutdown.clone();
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    // EMFILE and friends: back off instead of spinning.
                    tracing::warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = stop.changed() => return,
        };
        let peer_ip = peer.ip().to_canonical();
        let behind_proxy = st.trusted_proxies.contains(&peer_ip);

        // Banned clients are dropped before TLS or HTTP parsing even starts.
        if !behind_proxy && st.auth.ip_banned(peer_ip).is_some() {
            continue;
        }
        let permit: OwnedSemaphorePermit = match st.conns.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tracing::warn!(client = %peer_ip, "connection refused: max_connections reached");
                continue;
            }
        };
        let slot = if behind_proxy {
            None
        } else {
            match IpSlot::acquire(&st.per_ip, crate::auth::client_key(peer_ip), st.max_per_ip) {
                Some(s) => Some(s),
                None => {
                    tracing::warn!(client = %peer_ip, "connection refused: max_connections_per_ip reached");
                    continue;
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let st = st.clone();
        let tls = tls.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _slot = slot;
            match tls {
                Some(acceptor) => {
                    match tokio::time::timeout(st.handshake_timeout, acceptor.accept(stream)).await
                    {
                        Ok(Ok(tls_stream)) => serve_conn(tls_stream, st, peer, shutdown).await,
                        Ok(Err(e)) => {
                            tracing::debug!(client = %peer_ip, "TLS handshake failed: {e}")
                        }
                        Err(_) => tracing::debug!(client = %peer_ip, "TLS handshake timed out"),
                    }
                }
                None => serve_conn(stream, st, peer, shutdown).await,
            }
        });
    }
}

pub async fn run(
    listeners: Vec<TcpListener>,
    st: Arc<State>,
    tls: Option<TlsAcceptor>,
    shutdown_signal: impl Future<Output = ()>,
) {
    let (tx, rx) = watch::channel(false);
    let mut tasks = Vec::new();
    for l in listeners {
        tasks.push(tokio::spawn(accept_loop(
            l,
            st.clone(),
            tls.clone(),
            rx.clone(),
        )));
    }

    // Periodic cleanup of brute-force bookkeeping.
    let auth = st.auth.clone();
    let cleaner = tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(60));
        loop {
            t.tick().await;
            auth.cleanup();
        }
    });

    shutdown_signal.await;
    tracing::info!("shutting down");
    let _ = tx.send(true);
    for t in tasks {
        let _ = t.await;
    }
    cleaner.abort();
    // Wait (bounded) for in-flight connections to finish.
    let all = u32::try_from(st.max_connections).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(Duration::from_secs(15), st.conns.acquire_many(all)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_spellings_normalize_to_root() {
        for p in ["/", "//", "/./", "/a/..", "/%2e", "/%2E/", "/a/%2e%2e/"] {
            let d = DavPath::new(p).unwrap();
            assert!(d.as_rel_ospath().as_os_str().is_empty(), "{p}");
        }
        assert!(
            !DavPath::new("/a")
                .unwrap()
                .as_rel_ospath()
                .as_os_str()
                .is_empty()
        );
    }

    #[test]
    fn forwarded_for_only_from_trusted_proxy() {
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let mut h = http::HeaderMap::new();
        h.insert("x-forwarded-for", "6.6.6.6, 203.0.113.7".parse().unwrap());
        // Not from a trusted proxy: header ignored.
        assert_eq!(
            client_ip(&h, "198.51.100.1".parse().unwrap(), &[proxy]),
            "198.51.100.1".parse::<IpAddr>().unwrap()
        );
        // From the proxy: right-most entry (added by the proxy) wins, the forged left one is ignored.
        assert_eq!(
            client_ip(&h, proxy, &[proxy]),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
        // Garbage header: fall back to the peer.
        h.insert("x-forwarded-for", "nonsense".parse().unwrap());
        assert_eq!(client_ip(&h, proxy, &[proxy]), proxy);
    }
}
