//! Bounded HTTP/1.1 daemon listener and owned shutdown quiescence loop.

use crate::{
    expiry::schedule_recovered_snapshot_expiries, lifecycle::write_owner, router, DaemonState,
};
use axum::Router;
use std::{future::Future, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{watch, Semaphore},
};

const DAEMON_LISTENER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent accepted TCP connections on the daemon HTTP management listener
/// before applying accept-side backpressure.
const DAEMON_MAX_CONCURRENT_CONNECTIONS: usize = 256;
/// Maximum duration allowed for an accepted daemon connection to deliver HTTP/1.x
/// request headers before the connection is dropped.
const DAEMON_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) async fn serve_bounded_http(
    listener: TcpListener,
    app: Router,
    shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_bounded_http_with_limits(
        listener,
        app,
        shutdown_rx,
        DAEMON_MAX_CONCURRENT_CONNECTIONS,
        DAEMON_HEADER_READ_TIMEOUT,
    )
    .await
}

pub(crate) async fn serve_bounded_http_with_limits(
    listener: TcpListener,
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
            accepted = listener.accept() => match accepted {
                Ok((stream, _addr)) => stream,
                Err(error) => {
                    tracing::warn!(%error, "daemon listener accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };

        let _ = stream.set_nodelay(true);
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
    listener: TcpListener,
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
    let server = serve_bounded_http(listener, router(state.clone(), token), rx);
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
                    if let Err(owner_error) = write_owner(instance, "cleanup-failed", None) {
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
