// Copyright 2026 ggrt Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Prometheus exposition: text format 0.0.4 renderer and a minimal HTTP
//! listener. Daemons supply a handler that returns the metric families for
//! one scrape; identity labels (instance/job) are the scraper's job.

use std::convert::Infallible;
use std::fmt::Write;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use tracing::{info, warn};

pub const CONTENT_TYPE_TEXT: &str = "text/plain; version=0.0.4";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricType {
    Counter,
    Gauge,
}

impl MetricType {
    pub fn as_str(self) -> &'static str {
        match self {
            MetricType::Counter => "counter",
            MetricType::Gauge => "gauge",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub labels: Vec<(String, String)>,
    pub value: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MetricFamily {
    pub name: String,
    pub metric_type: MetricType,
    pub samples: Vec<Sample>,
}

/// Render text exposition format 0.0.4: a `# TYPE` line per family, then one
/// line per sample. Families with no samples are skipped.
pub fn render(families: &[MetricFamily]) -> String {
    let mut out = String::new();
    for family in families {
        if family.samples.is_empty() {
            continue;
        }
        let _ = writeln!(
            out,
            "# TYPE {} {}",
            family.name,
            family.metric_type.as_str()
        );
        for sample in &family.samples {
            out.push_str(&family.name);
            if !sample.labels.is_empty() {
                out.push('{');
                for (index, (key, value)) in sample.labels.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    let _ = write!(out, "{}=\"{}\"", key, escape_label_value(value));
                }
                out.push('}');
            }
            let _ = writeln!(out, " {}", sample.value);
        }
    }
    out
}

fn escape_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Limits on scrape connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Most connections served at once; more are closed on accept.
    pub max_connections: usize,
    /// Time a client has to send a request's headers, counted from accept
    /// or from the end of the previous response.
    pub header_timeout: Duration,
    /// Age at which a connection is closed once its current request, if
    /// any, is answered.
    pub max_age: Duration,
}

/// Time a connection past its max age gets to finish its request.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Pause before accepting again after a failed accept.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// Accept loop serving scrapes until the task is aborted. GET /metrics runs
/// the handler: Some -> 200 with the rendered body, None -> 503. Any other
/// request -> 404. Closes idle connections and caps open ones. Failed
/// accepts are logged and retried.
pub async fn serve<F, Fut>(listener: TcpListener, handler: F, limits: ConnectionLimits)
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Option<Vec<MetricFamily>>> + Send + 'static,
{
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let mut failing = false;
    let mut full = false;
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => {
                if failing {
                    failing = false;
                    info!("accepting Prometheus scrapes again");
                }
                stream
            }
            Err(e) => {
                if !failing {
                    failing = true;
                    warn!(error = %e, "failed to accept Prometheus scrape; retrying");
                }
                sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            if !full {
                full = true;
                warn!(
                    max = limits.max_connections,
                    "too many Prometheus scrape connections; closing new ones"
                );
            }
            continue;
        };
        full = false;
        let handler = handler.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let service = service_fn(move |request: Request<Incoming>| {
                let handler = handler.clone();
                async move { Ok::<_, Infallible>(handle_request(&request, handler).await) }
            });
            let mut conn = pin!(http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_timeout)
                .serve_connection(TokioIo::new(stream), service));
            if timeout(limits.max_age, conn.as_mut()).await.is_ok() {
                return;
            }
            conn.as_mut().graceful_shutdown();
            let _ = timeout(SHUTDOWN_GRACE, conn).await;
        });
    }
}

async fn handle_request<F, Fut>(request: &Request<Incoming>, handler: F) -> Response<Full<Bytes>>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Option<Vec<MetricFamily>>>,
{
    if request.method() != Method::GET || request.uri().path() != "/metrics" {
        let mut response = Response::new(Full::new(Bytes::new()));
        *response.status_mut() = StatusCode::NOT_FOUND;
        return response;
    }
    match handler().await {
        Some(families) => {
            let mut response = Response::new(Full::new(Bytes::from(render(&families))));
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE_TEXT));
            response
        }
        None => {
            let mut response = Response::new(Full::new(Bytes::new()));
            *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::task::JoinHandle;
    use tokio::time::Instant;

    use super::*;

    fn family(
        name: &str,
        metric_type: MetricType,
        samples: Vec<(Vec<(&str, &str)>, f64)>,
    ) -> MetricFamily {
        MetricFamily {
            name: name.to_string(),
            metric_type,
            samples: samples
                .into_iter()
                .map(|(labels, value)| Sample {
                    labels: labels
                        .into_iter()
                        .map(|(key, val)| (key.to_string(), val.to_string()))
                        .collect(),
                    value,
                })
                .collect(),
        }
    }

    #[test]
    fn test_render() {
        let families = [
            family("bgpgg_peers", MetricType::Gauge, vec![(vec![], 2.0)]),
            family(
                "bgpgg_messages_received_total",
                MetricType::Counter,
                vec![
                    (vec![("peer", "10.0.0.1"), ("type", "open")], 1.0),
                    (vec![("peer", "10.0.0.1"), ("type", "update")], 42.0),
                ],
            ),
            family(
                "bgpgg_process_memory_bytes",
                MetricType::Gauge,
                vec![(vec![], 1.5)],
            ),
        ];
        assert_eq!(
            render(&families),
            "# TYPE bgpgg_peers gauge\n\
             bgpgg_peers 2\n\
             # TYPE bgpgg_messages_received_total counter\n\
             bgpgg_messages_received_total{peer=\"10.0.0.1\",type=\"open\"} 1\n\
             bgpgg_messages_received_total{peer=\"10.0.0.1\",type=\"update\"} 42\n\
             # TYPE bgpgg_process_memory_bytes gauge\n\
             bgpgg_process_memory_bytes 1.5\n"
        );
    }

    #[test]
    fn test_render_empty_family_skipped() {
        let families = [
            family("bgpgg_empty", MetricType::Gauge, vec![]),
            family("bgpgg_peers", MetricType::Gauge, vec![(vec![], 0.0)]),
        ];
        assert_eq!(
            render(&families),
            "# TYPE bgpgg_peers gauge\nbgpgg_peers 0\n"
        );
        assert_eq!(render(&[]), "");
    }

    #[test]
    fn test_render_label_escaping() {
        let families = [family(
            "probe",
            MetricType::Gauge,
            vec![(vec![("name", "a\\b\"c\nd")], 1.0)],
        )];
        assert_eq!(
            render(&families),
            "# TYPE probe gauge\nprobe{name=\"a\\\\b\\\"c\\nd\"} 1\n"
        );
    }

    async fn scrape(addr: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn test_serve() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(serve(
            listener,
            || async {
                Some(vec![family(
                    "bgpgg_peers",
                    MetricType::Gauge,
                    vec![(vec![], 1.0)],
                )])
            },
            test_limits(),
        ));

        let response = scrape(addr, "/metrics").await;
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(
            response.contains("content-type: text/plain; version=0.0.4\r\n"),
            "{response}"
        );
        assert!(
            response.ends_with("# TYPE bgpgg_peers gauge\nbgpgg_peers 1\n"),
            "{response}"
        );

        let response = scrape(addr, "/other").await;
        assert!(
            response.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{response}"
        );

        task.abort();
    }

    fn test_limits() -> ConnectionLimits {
        ConnectionLimits {
            max_connections: 2,
            header_timeout: Duration::from_millis(300),
            max_age: Duration::from_secs(60),
        }
    }

    async fn spawn_server(limits: ConnectionLimits) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(serve(listener, || async { Some(vec![]) }, limits));
        (addr, task)
    }

    /// Whether the server closes `stream` (EOF or reset) within `limit`.
    async fn closed_within(stream: &mut TcpStream, limit: Duration) -> bool {
        let mut buf = [0u8; 1024];
        let read = async {
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => continue,
                }
            }
        };
        timeout(limit, read).await.is_ok()
    }

    // A client that connects and sends nothing is disconnected once the
    // header timeout passes, so idle connections can't pile up.
    #[tokio::test]
    async fn test_serve_closes_idle_connection() {
        let (addr, task) = spawn_server(test_limits()).await;

        let mut idle = TcpStream::connect(addr).await.unwrap();
        assert!(!closed_within(&mut idle, Duration::from_millis(100)).await);
        assert!(closed_within(&mut idle, Duration::from_secs(10)).await);

        // A partial request is not enough to keep the connection either.
        let mut partial = TcpStream::connect(addr).await.unwrap();
        partial
            .write_all(b"GET /metrics HTTP/1.1\r\n")
            .await
            .unwrap();
        assert!(closed_within(&mut partial, Duration::from_secs(10)).await);

        task.abort();
    }

    const KEEP_ALIVE_REQUEST: &[u8] = b"GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n";

    // Connections beyond the limit are closed on accept; scrapes work again
    // once the idle ones time out.
    #[tokio::test]
    async fn test_serve_caps_connections() {
        let mut limits = test_limits();
        limits.header_timeout = Duration::from_secs(3);
        let (addr, task) = spawn_server(limits).await;

        // One scrape each, so the server has accepted them all.
        let mut held = Vec::new();
        let mut buf = [0u8; 4096];
        for _ in 0..limits.max_connections {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(KEEP_ALIVE_REQUEST).await.unwrap();
            let n = stream.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"HTTP/1.1 200 OK\r\n"));
            held.push(stream);
        }
        let mut over = TcpStream::connect(addr).await.unwrap();
        assert!(closed_within(&mut over, Duration::from_secs(2)).await);
        for stream in &mut held {
            assert!(!closed_within(stream, Duration::from_millis(10)).await);
        }

        for stream in &mut held {
            assert!(closed_within(stream, Duration::from_secs(10)).await);
        }
        let response = scrape(addr, "/metrics").await;
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");

        task.abort();
    }

    // A keep-alive connection is closed after the request in flight once it
    // reaches its maximum age, however often the client sends requests.
    #[tokio::test]
    async fn test_serve_closes_old_keep_alive_connection() {
        let mut limits = test_limits();
        limits.max_age = Duration::from_secs(1);
        let (addr, task) = spawn_server(limits).await;

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let started = Instant::now();
        let mut responses = 0;
        let mut buf = [0u8; 4096];
        loop {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "connection still open"
            );
            if stream.write_all(KEEP_ALIVE_REQUEST).await.is_err() {
                break;
            }
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let response = String::from_utf8_lossy(&buf[..n]);
                    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
                    responses += 1;
                }
            }
        }
        assert!(started.elapsed() >= limits.max_age);
        assert!(responses >= 3, "{responses} responses");

        task.abort();
    }

    #[tokio::test]
    async fn test_serve_handler_unavailable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(serve(listener, || async { None }, test_limits()));

        let response = scrape(addr, "/metrics").await;
        assert!(
            response.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
            "{response}"
        );

        task.abort();
    }
}
