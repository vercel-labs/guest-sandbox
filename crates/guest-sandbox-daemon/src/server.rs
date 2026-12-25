//! Bounded HTTP/1.1 daemon listener(s) (owner-only UDS and/or loopback TCP)
//! and owned shutdown quiescence loop.

use crate::{
    expiry::schedule_recovered_snapshot_expiries, lifecycle::write_owner, router, DaemonState,
};
use axum::Router;
use guest_sandbox_core::runtime::local_socket::{LocalListener, LocalStream};
use std::{
    future::Future,
    io,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{watch, Semaphore},
};

const DAEMON_LISTENER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent accepted connections on the daemon HTTP management listener(s)
/// before applying accept-side backpressure.
const DAEMON_MAX_CONCURRENT_CONNECTIONS: usize = 256;
/// Maximum duration allowed for an accepted daemon connection to deliver HTTP/1.x
/// request headers before the connection is dropped.
const DAEMON_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound daemon HTTP/1.1 listener set (owner-only UDS, loopback TCP, or both).
pub(crate) struct DaemonListeners {
    uds: Option<LocalListener>,
    tcp: Option<TcpListener>,
}

impl DaemonListeners {
    pub(crate) fn new(
        uds: Option<LocalListener>,
        tcp: Option<TcpListener>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            uds.is_some() || tcp.is_some(),
            "daemon requires at least one UDS or loopback TCP listener"
        );
        Ok(Self { uds, tcp })
    }

    async fn accept(&self) -> io::Result<AcceptedStream> {
        match (&self.uds, &self.tcp) {
            (Some(uds), Some(tcp)) => {
                tokio::select! {
                    accepted = uds.accept() => accepted.map(AcceptedStream::Uds),
                    accepted = tcp.accept() => accepted.map(|(stream, _addr)| {
                        let _ = stream.set_nodelay(true);
                        AcceptedStream::Tcp(stream)
                    }),
                }
            }
            (Some(uds), None) => uds.accept().await.map(AcceptedStream::Uds),
            (None, Some(tcp)) => tcp.accept().await.map(|(stream, _addr)| {
                let _ = stream.set_nodelay(true);
                AcceptedStream::Tcp(stream)
            }),
            (None, None) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no active daemon listeners",
            )),
        }
    }
}

impl From<TcpListener> for DaemonListeners {
    fn from(tcp: TcpListener) -> Self {
        Self {
            uds: None,
            tcp: Some(tcp),
        }
    }
}

impl From<LocalListener> for DaemonListeners {
    fn from(uds: LocalListener) -> Self {
        Self {
            uds: Some(uds),
            tcp: None,
        }
    }
}

enum AcceptedStream {
    Uds(LocalStream),
    Tcp(TcpStream),
}

impl AsyncRead for AcceptedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Uds(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for AcceptedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Uds(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Uds(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Uds(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub(crate) async fn serve_bounded_http(
    listeners: impl Into<DaemonListeners>,
    app: Router,
    shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_bounded_http_with_limits(
        listeners,
        app,
        shutdown_rx,
        DAEMON_MAX_CONCURRENT_CONNECTIONS,
        DAEMON_HEADER_READ_TIMEOUT,
    )
    .await
}

pub(crate) async fn serve_bounded_http_with_limits(
    listeners: impl Into<DaemonListeners>,
    app: Router,
    shutdown_rx: watch::Receiver<bool>,
    max_connections: usize,
    header_read_timeout: Duration,
) -> anyhow::Result<()> {
    use hyper::server::conn::http1::Builder as Http1Builder;
    use hyper_util::{
        rt::{TokioIo, TokioTimer},
        service::TowerToHyperService,
    };

    let listeners = listeners.into();
    let conn_limiter = Arc::new(Semaphore::new(max_connections));
    let mut active_tasks = tokio::task::JoinSet::new();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        // Reap finished connection tasks so the JoinSet never grows unbounded.
        while active_tasks.try_join_next().is_some() {}

        let permit = tokio::select! {
            () = shutdown_requested(shutdown_rx.clone()) => break,
            permit = Arc::clone(&conn_limiter).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };

        let stream = tokio::select! {
            () = shutdown_requested(shutdown_rx.clone()) => break,
            accepted = listeners.accept() => match accepted {
                Ok(stream) => stream,
                Err(error) => {
                    tracing::warn!(%error, "daemon listener accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };

        let svc = TowerToHyperService::new(app.clone());
        let conn_shutdown = shutdown_rx.clone();
        active_tasks.spawn(async move {
            let _permit = permit;
            // Serve HTTP/1.1 directly (with TokioTimer + header_read_timeout) rather than
            // hyper-util's auto-detector so an incomplete HTTP/2 preface (`PRI * HTTP/2.0`)
            // cannot bypass the header read deadline and pin connection slots indefinitely.
            let io = TokioIo::new(stream);
            let mut builder = Http1Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(header_read_timeout);
            let conn = builder.serve_connection(io, svc).with_upgrades();
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                () = shutdown_requested(conn_shutdown) => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(DAEMON_LISTENER_DRAIN_TIMEOUT, conn.as_mut()).await;
                }
            }
        });
    }

    while active_tasks.join_next().await.is_some() {}
    Ok(())
}

pub(crate) async fn serve_owned<F>(
    listeners: impl Into<DaemonListeners>,
    state: DaemonState,
    token: String,
    instance: Option<PathBuf>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    guest_sandbox_oci::reset_inflight_oci_pull_cancellation();
    schedule_recovered_snapshot_expiries(&state).await;
    let (tx, rx) = watch::channel(false);
    let server = serve_bounded_http(listeners, router(state.clone(), token), rx);
    tokio::pin!(server);
    tokio::pin!(shutdown);
    let shutdown_token = state.shutdown_token.clone();
    let completed = tokio::select! {
        result = &mut server => Some(result),
        () = &mut shutdown => None,
        () = shutdown_token.cancelled() => None,
    };

    state.close_mutation_admission();
    state.shutdown_token.cancel();
    guest_sandbox_oci::cancel_inflight_oci_pulls();
    let _ = tx.send(true);
    let _guard = state.quiesce_mutations().await;

    // Do not exit and drop the only handles when cleanup fails. Admission is
    // closed; retry cleanup of these same owned resources until it succeeds.
    loop {
        match state.shutdown_sandboxes_after_quiescence().await {
            Ok(_) => break,
            Err(error) => {
                tracing::error!(
                    %error,
                    "shutdown cleanup failed; owner remains alive for cleanup retry"
                );
                if let Some(instance) = instance.as_deref() {
                    if let Err(owner_error) = write_owner(instance, "cleanup-failed", None, None) {
                        tracing::error!(error = %owner_error, "could not record cleanup failure");
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }

    if let Some(result) = completed {
        result?;
    } else if let Ok(result) =
        tokio::time::timeout(DAEMON_LISTENER_DRAIN_TIMEOUT, &mut server).await
    {
        result?;
    } else {
        tracing::warn!("listener drain timed out after owned resources stopped");
    }
    Ok(())
}

async fn shutdown_requested(mut shutdown: watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
}
