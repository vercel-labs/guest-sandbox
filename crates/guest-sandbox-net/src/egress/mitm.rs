//! Stage B TLS MITM proxy loop, local `.internal` service relay,
//! hybrid `GrantStore` bridge, and pure-SCB `ScbProxy::serve_intercepted_tls` path.

use crate::egress::classify::{extract_uri_scheme, Classification};
use crate::egress::connections::DialContext;
use crate::egress::passthrough::{
    boxed_stream, detect_request_body_mode, detect_response_body_mode, header_first_ci,
    is_upgrade_header_pair, parse_response_head, serialize_response_head, strip_hop_by_hop_vec,
    strip_hop_by_hop_vec_protected, version_str, wait_cancelled, BodyMode, HeadReadError,
    PrefixedStream, SplitStream, WireReader,
};
use crate::egress::plan::{normalize_host_name, plan_request, Plan};
use crate::egress::service_conns::{ServiceContext, ServiceKey};
use crate::egress::service_tls::authenticate_service;
use crate::egress::{
    EgressProxy, MAX_MITM_REQUEST_HEADER_BYTES, MAX_UPSTREAM_RESPONSE_HEADER_BYTES,
};
use crate::error::{NetError, NetResult};
use crate::policy::{valid_token, ForwardTarget, HeaderOp, HostRule, RequestFacts};
use guest_sandbox_scb::proxy::BoxedAsyncStream;
use guest_sandbox_scb::{evaluate_request, EvalOutcome, ProxyRequest, RequestHeader, ScbError};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio_rustls::LazyConfigAcceptor;

/// Executes a `Step::InterceptTls` flow: either pure-SCB `ScbProxy::serve_intercepted_tls`
/// or the dedicated bounded HTTP/1.1 wire MITM proxy loop for `NetworkPolicy` and `.internal`
/// services.
pub async fn intercept_tls<S>(
    proxy: &EgressProxy,
    guest: S,
    classification: Classification,
    plan: &Plan,
) -> NetResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if plan.scb_intercept {
        return run_scb_intercept(proxy, guest, classification, plan).await;
    }

    let authority = proxy.authority().ok_or_else(|| {
        NetError::Backend("egress: interception requires a certificate authority".to_string())
    })?;

    let svc_key = if let Some(svc) = &plan.service {
        if proxy.services().is_none() || proxy.service_conns().is_none() {
            return Err(NetError::Backend(
                "egress: local service interception requires service registry".to_string(),
            ));
        }
        Some(ServiceKey {
            host: svc.host.clone(),
            loopback_port: svc.loopback_port,
            generation: svc.generation,
        })
    } else {
        None
    };

    let Some((mut rev_cancel_rx, _rev_reg)) =
        proxy.connections().add_cancel_for_revision(plan.revision)
    else {
        return Ok(());
    };

    let (mut svc_cancel_rx, _svc_reg) = if let Some(ref key) = svc_key {
        let svc_store = proxy.services().expect("checked above");
        let svc_conns = proxy.service_conns().expect("checked above");
        let Some((rx, reg)) = svc_conns.add_cancel_if_active(key.clone(), || {
            svc_store.matches(&key.host, key.loopback_port, key.generation)
        }) else {
            return Ok(());
        };
        (Some(rx), Some(reg))
    } else {
        (None, None)
    };

    let mut dial_ctx = proxy.connections().dial_context(plan.revision);
    let Some(tls_stream) = accept_mitm_tls(
        authority,
        guest,
        classification.prefix,
        plan,
        proxy.timeouts().handshake_timeout,
        &mut dial_ctx,
        &mut rev_cancel_rx,
        &mut svc_cancel_rx,
    )
    .await?
    else {
        return Ok(());
    };

    serve_mitm_loop(
        proxy,
        tls_stream,
        plan,
        svc_key.as_ref(),
        &mut dial_ctx,
        &mut rev_cancel_rx,
        &mut svc_cancel_rx,
    )
    .await
}

async fn run_scb_intercept<S>(
    proxy: &EgressProxy,
    guest: S,
    classification: Classification,
    plan: &Plan,
) -> NetResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let scb_proxy = proxy.scb_proxy().ok_or_else(|| {
        NetError::Backend("egress: SCB interception requested without ScbProxy".to_string())
    })?;
    let prefixed = PrefixedStream::new(classification.prefix, guest);
    let mut dial_ctx = proxy.connections().dial_context(plan.revision);
    let Some((mut cancel_rx, _reg)) = proxy.connections().add_cancel_for_revision(plan.revision)
    else {
        return Ok(());
    };
    tokio::select! {
        biased;
        () = dial_ctx.cancelled() => Ok(()),
        () = wait_cancelled(&mut cancel_rx) => Ok(()),
        res = scb_proxy.serve_intercepted_tls(prefixed, Some(&plan.host), Some(plan.port)) => {
            res.map_err(|err| NetError::Backend(format!("egress: scb tls intercept: {err}")))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_mitm_tls<S>(
    authority: &Arc<crate::egress::ca::EgressAuthority>,
    guest: S,
    prefix: Vec<u8>,
    plan: &Plan,
    handshake_timeout: Duration,
    dial_ctx: &mut DialContext,
    rev_cancel_rx: &mut watch::Receiver<bool>,
    svc_cancel_rx: &mut Option<watch::Receiver<bool>>,
) -> NetResult<Option<tokio_rustls::server::TlsStream<PrefixedStream<S>>>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let prefixed = PrefixedStream::new(prefix, guest);
    let acceptor_fut = tokio::time::timeout(
        handshake_timeout,
        LazyConfigAcceptor::new(rustls::server::Acceptor::default(), prefixed),
    );
    let start = tokio::select! {
        biased;
        () = dial_ctx.cancelled() => return Ok(None),
        () = wait_cancelled(rev_cancel_rx) => return Ok(None),
        () = wait_optional_cancelled(svc_cancel_rx) => return Ok(None),
        res = acceptor_fut => {
            res.map_err(|_| NetError::Backend("egress: guest TLS handshake failed".to_string()))?
                .map_err(|_| NetError::Backend("egress: guest TLS handshake failed".to_string()))?
        }
    };

    let sni_ok = start
        .client_hello()
        .server_name()
        .is_some_and(|sni| normalize_host_name(sni) == plan.host);
    if !sni_ok {
        return Err(NetError::Backend(
            "egress: guest TLS handshake failed".to_string(),
        ));
    }

    let server_cfg = authority.server_config_for_host_async(&plan.host).await?;
    let hs_fut = tokio::time::timeout(handshake_timeout, start.into_stream(server_cfg));
    let tls_stream = tokio::select! {
        biased;
        () = dial_ctx.cancelled() => return Ok(None),
        () = wait_cancelled(rev_cancel_rx) => return Ok(None),
        () = wait_optional_cancelled(svc_cancel_rx) => return Ok(None),
        res = hs_fut => {
            res.map_err(|_| NetError::Backend("egress: guest TLS handshake failed".to_string()))?
                .map_err(|_| NetError::Backend("egress: guest TLS handshake failed".to_string()))?
        }
    };

    Ok(Some(tls_stream))
}

enum RelayStep {
    Completed { keep_alive: bool },
    Upgraded(WireReader<tokio::io::ReadHalf<BoxedAsyncStream>>),
}

enum RelayOutcome {
    Cancelled,
    Step(RelayStep),
    ErrBeforeHeaders(NetError),
    ErrAfterHeaders(NetError),
}

enum RequestPolicyVerdict {
    Proceed {
        req: Box<ParsedMitmRequest>,
        out_target: String,
        out_headers: Vec<(String, String)>,
        upstream_target: UpstreamTarget,
        upgrade: bool,
        bound_grant_revisions: Vec<(String, u64)>,
        scb_expiry_deadline: Option<tokio::time::Instant>,
    },
    RejectedOk,
    RejectedErr(NetError),
}

enum ReadHeadOutcome {
    Ready(Vec<u8>),
    Closed,
    Cancelled,
}

async fn serve_mitm_loop<S>(
    proxy: &EgressProxy,
    tls_stream: tokio_rustls::server::TlsStream<PrefixedStream<S>>,
    plan: &Plan,
    svc_key: Option<&ServiceKey>,
    dial_ctx: &mut DialContext,
    rev_cancel_rx: &mut watch::Receiver<bool>,
    svc_cancel_rx: &mut Option<watch::Receiver<bool>>,
) -> NetResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (hybrid_conn_id, mut hybrid_cancel_rx, _hybrid_guard) =
        if let Some(hybrid) = proxy.hybrid_conns() {
            let (id, rx, guard) = hybrid.register();
            (Some(id), Some(rx), Some(guard))
        } else {
            (None, None, None)
        };

    let (guest_rd, mut guest_wr) = tokio::io::split(tls_stream);
    let mut guest_reader = WireReader::new(guest_rd);

    loop {
        let raw_head = match read_mitm_request_head(
            &mut guest_reader,
            &mut guest_wr,
            proxy.timeouts().request_read_timeout,
            dial_ctx,
            rev_cancel_rx,
            svc_cancel_rx,
            &mut hybrid_cancel_rx,
        )
        .await?
        {
            ReadHeadOutcome::Ready(bytes) => bytes,
            ReadHeadOutcome::Closed | ReadHeadOutcome::Cancelled => return Ok(()),
        };

        let turn = serve_mitm_one_request(
            proxy,
            &raw_head,
            plan,
            svc_key,
            hybrid_conn_id,
            &mut guest_reader,
            &mut guest_wr,
            dial_ctx,
            rev_cancel_rx,
            svc_cancel_rx,
            &mut hybrid_cancel_rx,
        )
        .await?;
        match turn {
            MitmTurn::KeepAlive => {}
            MitmTurn::Close => {
                let _ = guest_wr.shutdown().await;
                return Ok(());
            }
            MitmTurn::Cancelled => return Ok(()),
            MitmTurn::Upgrade {
                up_reader,
                up_wr,
                scb_expiry_deadline,
            } => {
                let guest_joined = SplitStream {
                    rd: guest_reader.into_prefixed(),
                    wr: guest_wr,
                };
                let up_joined = SplitStream {
                    rd: up_reader.into_prefixed(),
                    wr: up_wr,
                };
                copy_bidirectional_mitm_upgrade(
                    guest_joined,
                    up_joined,
                    dial_ctx,
                    rev_cancel_rx,
                    svc_cancel_rx,
                    &mut hybrid_cancel_rx,
                    scb_expiry_deadline,
                )
                .await;
                return Ok(());
            }
        }
    }
}

enum MitmTurn {
    KeepAlive,
    Close,
    Cancelled,
    Upgrade {
        up_reader: WireReader<tokio::io::ReadHalf<BoxedAsyncStream>>,
        up_wr: tokio::io::WriteHalf<BoxedAsyncStream>,
        scb_expiry_deadline: Option<tokio::time::Instant>,
    },
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn serve_mitm_one_request<S>(
    proxy: &EgressProxy,
    raw_head: &[u8],
    plan: &Plan,
    svc_key: Option<&ServiceKey>,
    hybrid_conn_id: Option<u64>,
    guest_reader: &mut WireReader<
        tokio::io::ReadHalf<tokio_rustls::server::TlsStream<PrefixedStream<S>>>,
    >,
    guest_wr: &mut tokio::io::WriteHalf<tokio_rustls::server::TlsStream<PrefixedStream<S>>>,
    dial_ctx: &mut DialContext,
    rev_cancel_rx: &mut watch::Receiver<bool>,
    svc_cancel_rx: &mut Option<watch::Receiver<bool>>,
    hybrid_cancel_rx: &mut Option<watch::Receiver<bool>>,
) -> NetResult<MitmTurn>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (
        req,
        out_target,
        out_headers,
        upstream_target,
        upgrade,
        bound_grant_revisions,
        scb_expiry_deadline,
    ) = match evaluate_mitm_request(proxy, raw_head, plan, hybrid_conn_id, guest_wr).await {
        RequestPolicyVerdict::Proceed {
            req,
            out_target,
            out_headers,
            upstream_target,
            upgrade,
            bound_grant_revisions,
            scb_expiry_deadline,
        } => (
            req,
            out_target,
            out_headers,
            upstream_target,
            upgrade,
            bound_grant_revisions,
            scb_expiry_deadline,
        ),
        RequestPolicyVerdict::RejectedOk => return Ok(MitmTurn::Close),
        RequestPolicyVerdict::RejectedErr(err) => return Err(err),
    };

    let Some((upstream_stream, _up_rev_reg, _up_svc_reg)) = dial_and_validate_mitm_upstream(
        proxy,
        plan,
        svc_key,
        &upstream_target,
        &bound_grant_revisions,
        scb_expiry_deadline,
        guest_wr,
        dial_ctx,
        rev_cancel_rx,
        svc_cancel_rx,
        hybrid_cancel_rx,
    )
    .await?
    else {
        return Ok(MitmTurn::Close);
    };

    let req_head_bytes =
        serialize_request_head(&req.method, &out_target, req.version, &out_headers);
    let (up_rd, mut up_wr) = tokio::io::split(upstream_stream);

    if let Err(err) = write_all_cancellable(
        &mut up_wr,
        &req_head_bytes,
        dial_ctx,
        rev_cancel_rx,
        svc_cancel_rx,
        hybrid_cancel_rx,
    )
    .await
    {
        if !proxy.stale_plan(plan) {
            let _ = write_rejection(guest_wr, StatusCode::BAD_GATEWAY).await;
        }
        return Err(err);
    }

    let relay_step = match relay_mitm_exchange(
        &req,
        upgrade,
        plan,
        proxy.timeouts().upstream_header_timeout,
        guest_reader,
        guest_wr,
        up_rd,
        &mut up_wr,
        dial_ctx,
        rev_cancel_rx,
        svc_cancel_rx,
        hybrid_cancel_rx,
        scb_expiry_deadline,
    )
    .await
    {
        RelayOutcome::Cancelled => return Ok(MitmTurn::Cancelled),
        RelayOutcome::ErrBeforeHeaders(err) => {
            if !proxy.stale_plan(plan) {
                let _ = write_rejection(guest_wr, StatusCode::BAD_GATEWAY).await;
            }
            return Err(err);
        }
        RelayOutcome::ErrAfterHeaders(err) => return Err(err),
        RelayOutcome::Step(step) => step,
    };

    match relay_step {
        RelayStep::Completed { keep_alive: true } => Ok(MitmTurn::KeepAlive),
        RelayStep::Completed { keep_alive: false } => Ok(MitmTurn::Close),
        RelayStep::Upgraded(up_reader) => Ok(MitmTurn::Upgrade {
            up_reader,
            up_wr,
            scb_expiry_deadline,
        }),
    }
}

async fn read_mitm_request_head<R, W>(
    guest_reader: &mut WireReader<R>,
    guest_wr: &mut W,
    request_read_timeout: Duration,
    dial_ctx: &mut DialContext,
    rev_cancel_rx: &mut watch::Receiver<bool>,
    svc_cancel_rx: &mut Option<watch::Receiver<bool>>,
    hybrid_cancel_rx: &mut Option<watch::Receiver<bool>>,
) -> NetResult<ReadHeadOutcome>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    tokio::select! {
        biased;
        () = dial_ctx.cancelled() => Ok(ReadHeadOutcome::Cancelled),
        () = wait_cancelled(rev_cancel_rx) => Ok(ReadHeadOutcome::Cancelled),
        () = wait_optional_cancelled(svc_cancel_rx) => Ok(ReadHeadOutcome::Cancelled),
        () = wait_optional_cancelled(hybrid_cancel_rx) => Ok(ReadHeadOutcome::Cancelled),
        res = guest_reader.read_head_bounded(MAX_MITM_REQUEST_HEADER_BYTES, Some(request_read_timeout)) => {
            match res {
                Ok(bytes) => Ok(ReadHeadOutcome::Ready(bytes)),
                Err(HeadReadError::Eof) => {
                    let _ = guest_wr.shutdown().await;
                    Ok(ReadHeadOutcome::Closed)
                }
                Err(HeadReadError::TooLarge) => {
                    let _ = write_rejection(guest_wr, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE).await;
                    Ok(ReadHeadOutcome::Closed)
                }
                Err(HeadReadError::Timeout | HeadReadError::Io) => {
                    let _ = guest_wr.shutdown().await;
                    Err(NetError::Backend("egress: guest request read failed".to_string()))
                }
            }
        }
    }
}

async fn evaluate_mitm_request<W: AsyncWrite + Unpin>(
    proxy: &EgressProxy,
    raw_head: &[u8],
    plan: &Plan,
    hybrid_conn_id: Option<u64>,
    guest_wr: &mut W,
) -> RequestPolicyVerdict {
    let Ok(mut req) = parse_mitm_request(raw_head) else {
        let _ = write_rejection(guest_wr, StatusCode::BAD_REQUEST).await;
        return RequestPolicyVerdict::RejectedErr(NetError::Backend(
            "egress: guest request read failed".to_string(),
        ));
    };

    let (request_plan, upstream_target, host_override) =
        match check_mitm_policy_and_target(proxy, &req, plan, guest_wr).await {
            Ok(tuple) => tuple,
            Err(verdict) => return verdict,
        };

    let is_service = plan.service.is_some();
    let mut scb_protected_headers: Vec<String> = Vec::new();
    let mut bound_grant_revisions: Vec<(String, u64)> = Vec::new();
    let mut scb_expiry_deadline: Option<tokio::time::Instant> = None;
    if !is_service && proxy.has_scb_state() {
        if let Some(scb_proxy) = proxy.scb_proxy() {
            match apply_hybrid_scb(
                proxy,
                scb_proxy,
                &mut req,
                plan,
                request_plan.forward.is_some(),
                hybrid_conn_id,
                guest_wr,
            )
            .await
            {
                Err(verdict) => return verdict,
                Ok((protected, grant_revisions, expiry_deadline)) => {
                    scb_protected_headers = protected;
                    bound_grant_revisions = grant_revisions;
                    scb_expiry_deadline = expiry_deadline;
                }
            }
        }
    }

    let out_target = rewrite_forward_target(&req.raw_target, request_plan.forward.as_ref());
    let upgrade = is_upgrade_header_pair(&req.headers);
    let out_host_header = host_override
        .as_deref()
        .unwrap_or(&upstream_target.host_header);
    let out_headers = build_outbound_headers(
        &req.headers,
        &request_plan.transform,
        out_host_header,
        upgrade,
        req.body_mode == BodyMode::Chunked,
        &scb_protected_headers,
    );

    RequestPolicyVerdict::Proceed {
        req: Box::new(req),
        out_target,
        out_headers,
        upstream_target,
        upgrade,
        bound_grant_revisions,
        scb_expiry_deadline,
    }
}

async fn check_mitm_policy_and_target<W: AsyncWrite + Unpin>(
    proxy: &EgressProxy,
    req: &ParsedMitmRequest,
    plan: &Plan,
    guest_wr: &mut W,
) -> Result<
    (
        crate::egress::plan::RequestPlan,
        UpstreamTarget,
        Option<String>,
    ),
    RequestPolicyVerdict,
> {
    if proxy.stale_plan(plan) {
        let _ = write_rejection(guest_wr, StatusCode::BAD_GATEWAY).await;
        return Err(RequestPolicyVerdict::RejectedOk);
    }

    if req.method.eq_ignore_ascii_case("CONNECT") {
        let _ = write_rejection(guest_wr, StatusCode::FORBIDDEN).await;
        return Err(RequestPolicyVerdict::RejectedErr(NetError::InvalidInput(
            "egress: CONNECT method is not permitted".to_string(),
        )));
    }

    if verify_request_host(
        &req.host_headers,
        req.uri_authority.as_deref(),
        &plan.host,
        plan.port,
    )
    .is_err()
    {
        let _ = write_rejection(guest_wr, StatusCode::FORBIDDEN).await;
        return Err(RequestPolicyVerdict::RejectedErr(NetError::InvalidInput(
            "egress: request host does not match the approved host".to_string(),
        )));
    }

    if has_path_scope(&plan.rule) && !unambiguous_request_path(&req.raw_target) {
        let _ = write_rejection(guest_wr, StatusCode::FORBIDDEN).await;
        return Err(RequestPolicyVerdict::RejectedErr(NetError::InvalidInput(
            "egress: request path is ambiguous".to_string(),
        )));
    }

    let (raw_path, raw_query) = split_target_path_query(&req.raw_target);
    let Ok(query) = parse_query_go_style(raw_query) else {
        let _ = write_rejection(guest_wr, StatusCode::BAD_REQUEST).await;
        return Err(RequestPolicyVerdict::RejectedErr(NetError::InvalidInput(
            "egress: request query string is malformed".to_string(),
        )));
    };
    if !unambiguous_scoped_query(&plan.rule, &query) {
        let _ = write_rejection(guest_wr, StatusCode::BAD_REQUEST).await;
        return Err(RequestPolicyVerdict::RejectedErr(NetError::InvalidInput(
            "egress: request query string is malformed".to_string(),
        )));
    }

    let decoded_path = percent_decode_path(raw_path);
    let header_map = build_header_map(&req.headers);
    let facts = RequestFacts {
        method: &req.method,
        path: &decoded_path,
        query,
        headers: &header_map,
    };
    let request_plan = plan_request(&plan.rule, &facts);

    let is_service = plan.service.is_some();
    if is_service {
        if request_plan.rule_index.is_none() {
            let _ = write_rejection(guest_wr, StatusCode::FORBIDDEN).await;
            return Err(RequestPolicyVerdict::RejectedErr(NetError::InvalidInput(
                "egress: local service request did not match any policy rule".to_string(),
            )));
        }
        if request_plan.forward.is_some() {
            let _ = write_rejection(guest_wr, StatusCode::FORBIDDEN).await;
            return Err(RequestPolicyVerdict::RejectedErr(NetError::InvalidInput(
                "egress: local service forward_url is refused".to_string(),
            )));
        }
        if !proxy.service_matches(plan) {
            let _ = write_rejection(guest_wr, StatusCode::BAD_GATEWAY).await;
            return Err(RequestPolicyVerdict::RejectedErr(NetError::Backend(
                "egress: upstream dial failed".to_string(),
            )));
        }
    }

    let upstream_target = match resolve_upstream(plan, request_plan.forward.as_ref()) {
        Ok(u) => u,
        Err(err) => {
            let _ = write_rejection(guest_wr, StatusCode::BAD_GATEWAY).await;
            return Err(RequestPolicyVerdict::RejectedErr(err));
        }
    };
    let approved_host = if is_service {
        plan.host.as_str()
    } else {
        upstream_target.hostname.as_str()
    };
    let host_override = match validate_header_ops(&request_plan.transform, approved_host) {
        Ok(over) => over,
        Err(err) => {
            let _ = write_rejection(guest_wr, StatusCode::BAD_GATEWAY).await;
            return Err(RequestPolicyVerdict::RejectedErr(err));
        }
    };

    Ok((request_plan, upstream_target, host_override))
}

#[allow(clippy::type_complexity)]
async fn apply_hybrid_scb<W: AsyncWrite + Unpin>(
    proxy: &EgressProxy,
    scb_proxy: &guest_sandbox_scb::ScbProxy,
    req: &mut ParsedMitmRequest,
    plan: &Plan,
    has_forward_url: bool,
    hybrid_conn_id: Option<u64>,
    guest_wr: &mut W,
) -> Result<
    (
        Vec<String>,
        Vec<(String, u64)>,
        Option<tokio::time::Instant>,
    ),
    RequestPolicyVerdict,
> {
    let scb_req = to_scb_proxy_request(req, plan);
    match evaluate_request(scb_proxy.store(), &scb_req) {
        Err(scb_err) => {
            let _ = write_scb_error_response(guest_wr, scb_proxy, &scb_err).await;
            Err(RequestPolicyVerdict::RejectedOk)
        }
        Ok(EvalOutcome::Passthrough) => Ok((Vec::new(), Vec::new(), None)),
        Ok(EvalOutcome::Forward(rewrite)) => {
            if has_forward_url {
                let conflict = ScbError::new(
                    guest_sandbox_scb::ErrorCode::PlaceholderMisbound,
                    "SCB credential grant cannot combine with forward_url",
                );
                let _ = write_scb_error_response(guest_wr, scb_proxy, &conflict).await;
                return Err(RequestPolicyVerdict::RejectedOk);
            }
            if let (Some(hybrid), Some(conn_id)) = (proxy.hybrid_conns(), hybrid_conn_id) {
                hybrid.bind_grants(conn_id, &rewrite.bound_grant_ids);
            }
            let bound_revisions = rewrite.bound_grant_revisions().to_vec();
            let expiry_deadline =
                match check_hybrid_scb_grants_valid(scb_proxy.store(), &bound_revisions) {
                    Ok(deadline) => deadline,
                    Err(scb_err) => {
                        let _ = write_scb_error_response(guest_wr, scb_proxy, &scb_err).await;
                        return Err(RequestPolicyVerdict::RejectedOk);
                    }
                };
            let protected: Vec<String> = rewrite
                .headers
                .iter()
                .map(|h| h.name.to_ascii_lowercase())
                .filter(|n| scb_proxy.store().is_inspected_header(n))
                .collect();
            req.raw_target = rewrite.target;
            let mut new_headers: Vec<(String, String)> = req
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
                .cloned()
                .collect();
            for h in rewrite.headers {
                new_headers.push((h.name, h.value));
            }
            req.headers = new_headers;
            Ok((protected, bound_revisions, expiry_deadline))
        }
    }
}

async fn wait_optional_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(dl) => tokio::time::sleep_until(dl).await,
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
async fn dial_and_validate_mitm_upstream<W: AsyncWrite + Unpin>(
    proxy: &EgressProxy,
    plan: &Plan,
    svc_key: Option<&ServiceKey>,
    upstream_target: &UpstreamTarget,
    bound_grant_revisions: &[(String, u64)],
    scb_expiry_deadline: Option<tokio::time::Instant>,
    guest_wr: &mut W,
    dial_ctx: &mut DialContext,
    rev_cancel_rx: &mut watch::Receiver<bool>,
    svc_cancel_rx: &mut Option<watch::Receiver<bool>>,
    hybrid_cancel_rx: &mut Option<watch::Receiver<bool>>,
) -> NetResult<
    Option<(
        BoxedAsyncStream,
        crate::egress::connections::ConnRegistration,
        Option<crate::egress::service_conns::ServiceConnRegistration>,
    )>,
> {
    let bundle = tokio::select! {
        biased;
        () = wait_optional_deadline(scb_expiry_deadline) => {
            if let Some(scb_proxy) = proxy.scb_proxy() {
                let expired = ScbError::new(
                    guest_sandbox_scb::ErrorCode::GrantExpired,
                    "grant expired before upstream send",
                );
                let _ = write_scb_error_response(guest_wr, scb_proxy, &expired).await;
            }
            return Ok(None);
        }
        dial_res = dial_mitm_upstream(
            proxy,
            plan,
            svc_key,
            upstream_target,
            dial_ctx,
            rev_cancel_rx,
            svc_cancel_rx,
            hybrid_cancel_rx,
        ) => match dial_res {
            Ok(bundle) => bundle,
            Err(err) => {
                if !proxy.stale_plan(plan) {
                    let _ = write_rejection(guest_wr, StatusCode::BAD_GATEWAY).await;
                }
                return Err(err);
            }
        }
    };

    if !bound_grant_revisions.is_empty() {
        if let Some(scb_proxy) = proxy.scb_proxy() {
            if let Err(scb_err) =
                check_hybrid_scb_grants_valid(scb_proxy.store(), bound_grant_revisions)
            {
                let _ = write_scb_error_response(guest_wr, scb_proxy, &scb_err).await;
                return Ok(None);
            }
        }
    }
    Ok(Some(bundle))
}

fn check_hybrid_scb_grants_valid(
    store: &guest_sandbox_scb::GrantStore,
    bound_grant_revisions: &[(String, u64)],
) -> Result<Option<tokio::time::Instant>, ScbError> {
    if bound_grant_revisions.is_empty() {
        return Ok(None);
    }
    store
        .validate_bound_revisions_now(bound_grant_revisions)
        .map(|rem| rem.map(|d| tokio::time::Instant::now() + d))
}

#[allow(clippy::too_many_arguments)]
async fn relay_mitm_exchange<GR, GW>(
    req: &ParsedMitmRequest,
    upgrade: bool,
    plan: &Plan,
    upstream_header_timeout: Duration,
    guest_reader: &mut WireReader<GR>,
    guest_wr: &mut GW,
    up_rd: tokio::io::ReadHalf<BoxedAsyncStream>,
    up_wr: &mut tokio::io::WriteHalf<BoxedAsyncStream>,
    dial_ctx: &mut DialContext,
    rev_cancel_rx: &mut watch::Receiver<bool>,
    svc_cancel_rx: &mut Option<watch::Receiver<bool>>,
    hybrid_cancel_rx: &mut Option<watch::Receiver<bool>>,
    scb_expiry_deadline: Option<tokio::time::Instant>,
) -> RelayOutcome
where
    GR: AsyncRead + Unpin,
    GW: AsyncWrite + Unpin,
{
    let mut up_reader = WireReader::new(up_rd);
    let is_service = plan.service.is_some();
    let req_body_mode = req.body_mode;
    let headers_sent = AtomicBool::new(false);

    let req_body_fut = async {
        match req_body_mode {
            BodyMode::ContentLength(len) => {
                Box::pin(guest_reader.stream_exact_to(up_wr, len, false)).await?;
                up_wr.flush().await
            }
            BodyMode::Chunked => {
                Box::pin(guest_reader.stream_chunked_to(up_wr, false)).await?;
                up_wr.flush().await
            }
            BodyMode::None | BodyMode::UntilEof => Ok(()),
        }
    };

    let resp_relay_fut = relay_mitm_response(
        &req.method,
        &req.headers,
        req.keep_alive,
        upgrade,
        is_service,
        upstream_header_timeout,
        &headers_sent,
        &mut up_reader,
        guest_wr,
    );

    tokio::pin!(req_body_fut);
    tokio::pin!(resp_relay_fut);

    let mut req_body_done = false;
    loop {
        tokio::select! {
            biased;
            () = dial_ctx.cancelled() => return RelayOutcome::Cancelled,
            () = wait_cancelled(rev_cancel_rx) => return RelayOutcome::Cancelled,
            () = wait_optional_cancelled(svc_cancel_rx) => return RelayOutcome::Cancelled,
            () = wait_optional_cancelled(hybrid_cancel_rx) => return RelayOutcome::Cancelled,
            () = wait_optional_deadline(scb_expiry_deadline) => return RelayOutcome::Cancelled,
            res = &mut req_body_fut, if !req_body_done => {
                if let Ok(()) = res {
                    req_body_done = true;
                } else {
                    let err = NetError::Backend(
                        "egress: upstream request write failed".to_string(),
                    );
                    return if headers_sent.load(Ordering::Acquire) {
                        RelayOutcome::ErrAfterHeaders(err)
                    } else {
                        RelayOutcome::ErrBeforeHeaders(err)
                    };
                }
            }
            res = &mut resp_relay_fut => {
                match res {
                    Ok(RelayStep::Completed { keep_alive }) => {
                        return RelayOutcome::Step(RelayStep::Completed {
                            keep_alive: keep_alive && req_body_done,
                        });
                    }
                    Ok(step @ RelayStep::Upgraded(_)) => return RelayOutcome::Step(step),
                    Err(err) => {
                        return if headers_sent.load(Ordering::Acquire) {
                            RelayOutcome::ErrAfterHeaders(err)
                        } else {
                            RelayOutcome::ErrBeforeHeaders(err)
                        };
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_mitm_response<W>(
    req_method: &str,
    req_headers: &[(String, String)],
    guest_keep_alive: bool,
    upgrade: bool,
    is_service: bool,
    upstream_header_timeout: Duration,
    headers_sent: &AtomicBool,
    up_reader: &mut WireReader<tokio::io::ReadHalf<BoxedAsyncStream>>,
    guest_wr: &mut W,
) -> NetResult<RelayStep>
where
    W: AsyncWrite + Unpin,
{
    let header_timeout = if is_service {
        None
    } else {
        Some(upstream_header_timeout)
    };
    let mut remaining_hdr = MAX_UPSTREAM_RESPONSE_HEADER_BYTES;
    let (raw_resp_head, parsed_resp) = loop {
        let raw_head = up_reader
            .read_head_bounded(remaining_hdr, header_timeout)
            .await
            .map_err(|_| NetError::Backend("egress: upstream response parse failed".to_string()))?;
        remaining_hdr = remaining_hdr.saturating_sub(raw_head.len());
        let parsed = parse_response_head(&raw_head).ok_or_else(|| {
            NetError::Backend("egress: upstream response parse failed".to_string())
        })?;

        if (100..200).contains(&parsed.status) && parsed.status != 101 {
            guest_wr.write_all(&raw_head).await.map_err(|_| {
                NetError::Backend("egress: guest response write failed".to_string())
            })?;
            guest_wr.flush().await.map_err(|_| {
                NetError::Backend("egress: guest response write failed".to_string())
            })?;
            continue;
        }
        break (raw_head, parsed);
    };

    if parsed_resp.status == 101 {
        let req_upgrade = header_first_ci(req_headers, "upgrade").unwrap_or("");
        let resp_upgrade = header_first_ci(&parsed_resp.headers, "upgrade").unwrap_or("");
        if !upgrade || req_upgrade.is_empty() || !req_upgrade.eq_ignore_ascii_case(resp_upgrade) {
            return Err(NetError::Backend(
                "egress: upstream upgrade does not match the request".to_string(),
            ));
        }
        headers_sent.store(true, Ordering::Release);
        guest_wr
            .write_all(&raw_resp_head)
            .await
            .map_err(|_| NetError::Backend("egress: guest response write failed".to_string()))?;
        guest_wr
            .flush()
            .await
            .map_err(|_| NetError::Backend("egress: guest response write failed".to_string()))?;
        let dummy_reader = std::mem::replace(
            up_reader,
            WireReader::new(tokio::io::split(boxed_stream(tokio::io::empty())).0),
        );
        return Ok(RelayStep::Upgraded(dummy_reader));
    }

    let resp_body_mode =
        detect_response_body_mode(req_method, parsed_resp.status, &parsed_resp.headers).map_err(
            |()| NetError::Backend("egress: malformed upstream response framing".to_string()),
        )?;
    let close_guest = !guest_keep_alive || matches!(resp_body_mode, BodyMode::UntilEof);

    let mut resp_headers = parsed_resp.headers;
    strip_hop_by_hop_vec(&mut resp_headers, false);
    resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("connection"));
    if resp_body_mode == BodyMode::Chunked {
        resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
        resp_headers.push(("Transfer-Encoding".to_string(), "chunked".to_string()));
    }
    if close_guest {
        resp_headers.push(("Connection".to_string(), "close".to_string()));
    }

    let head_bytes = serialize_response_head(
        parsed_resp.version,
        parsed_resp.status,
        &parsed_resp.reason,
        &resp_headers,
    );
    headers_sent.store(true, Ordering::Release);
    guest_wr
        .write_all(&head_bytes)
        .await
        .map_err(|_| NetError::Backend("egress: guest response write failed".to_string()))?;
    if is_service {
        guest_wr
            .flush()
            .await
            .map_err(|_| NetError::Backend("egress: guest response write failed".to_string()))?;
    }

    let body_res = match resp_body_mode {
        BodyMode::None => Ok(()),
        BodyMode::ContentLength(len) => {
            Box::pin(up_reader.stream_exact_to(guest_wr, len, is_service)).await
        }
        BodyMode::Chunked => Box::pin(up_reader.stream_chunked_to(guest_wr, is_service)).await,
        BodyMode::UntilEof => Box::pin(up_reader.stream_until_eof_to(guest_wr, is_service)).await,
    };
    body_res.map_err(|_| NetError::Backend("egress: guest response write failed".to_string()))?;
    guest_wr
        .flush()
        .await
        .map_err(|_| NetError::Backend("egress: guest response write failed".to_string()))?;

    Ok(RelayStep::Completed {
        keep_alive: !close_guest,
    })
}

#[allow(clippy::too_many_arguments)]
async fn dial_mitm_upstream(
    proxy: &EgressProxy,
    plan: &Plan,
    svc_key: Option<&ServiceKey>,
    target: &UpstreamTarget,
    dial_ctx: &mut DialContext,
    rev_cancel_rx: &mut watch::Receiver<bool>,
    svc_cancel_rx: &mut Option<watch::Receiver<bool>>,
    hybrid_cancel_rx: &mut Option<watch::Receiver<bool>>,
) -> NetResult<(
    BoxedAsyncStream,
    crate::egress::connections::ConnRegistration,
    Option<crate::egress::service_conns::ServiceConnRegistration>,
)> {
    if let (Some(svc), Some(key)) = (&plan.service, svc_key) {
        let svc_store = proxy
            .services()
            .ok_or_else(|| NetError::Backend("egress: missing service store".to_string()))?;
        let svc_conns = proxy.service_conns().ok_or_else(|| {
            NetError::Backend("egress: missing service connection tracker".to_string())
        })?;

        if proxy.stale_plan(plan)
            || !svc_store.matches(&key.host, key.loopback_port, key.generation)
        {
            return Err(NetError::Backend(
                "egress: upstream dial failed".to_string(),
            ));
        }

        let mut svc_ctx: ServiceContext = svc_conns.context(key.clone(), || {
            svc_store.matches(&key.host, key.loopback_port, key.generation)
        });

        let tcp = proxy
            .dial_service_tcp(svc.loopback_port, dial_ctx, &mut svc_ctx)
            .await?;

        if dial_ctx.is_cancelled() || svc_ctx.is_cancelled() {
            return Err(NetError::Backend(
                "egress: upstream dial failed".to_string(),
            ));
        }

        let stream: BoxedAsyncStream = if svc.protocol == "tls-http" {
            let tls_fut = tokio::time::timeout(
                proxy.timeouts().dial_timeout,
                authenticate_service(tcp, &svc.server_certificate),
            );
            let tls = tokio::select! {
                biased;
                () = dial_ctx.cancelled() => return Err(NetError::Backend("egress: upstream dial failed".to_string())),
                () = svc_ctx.cancelled() => return Err(NetError::Backend("egress: upstream dial failed".to_string())),
                () = wait_optional_cancelled(hybrid_cancel_rx) => return Err(NetError::Backend("egress: upstream dial failed".to_string())),
                res = tls_fut => {
                    res.map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))?
                        .map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))?
                }
            };
            boxed_stream(tls)
        } else {
            tcp
        };

        let Some((_up_rev_rx, up_rev_reg)) =
            proxy.connections().add_cancel_for_revision(plan.revision)
        else {
            return Err(NetError::Backend(
                "egress: upstream dial failed".to_string(),
            ));
        };
        let Some((_up_svc_rx, up_svc_reg)) = svc_conns.add_cancel_if_active(key.clone(), || {
            svc_store.matches(&key.host, key.loopback_port, key.generation)
        }) else {
            return Err(NetError::Backend(
                "egress: upstream dial failed".to_string(),
            ));
        };
        let _ = (rev_cancel_rx, svc_cancel_rx);
        return Ok((stream, up_rev_reg, Some(up_svc_reg)));
    }

    let dial_fut = proxy.dial_tls(plan.revision, &target.hostname, target.port, dial_ctx);
    let stream = tokio::select! {
        biased;
        () = wait_optional_cancelled(hybrid_cancel_rx) => {
            return Err(NetError::Backend("egress: upstream dial cancelled by SCB revocation".to_string()));
        }
        res = dial_fut => res?,
    };
    let Some((_up_rev_rx, up_rev_reg)) = proxy.connections().add_cancel_for_revision(plan.revision)
    else {
        return Err(NetError::Backend(
            "egress: upstream dial failed".to_string(),
        ));
    };
    Ok((stream, up_rev_reg, None))
}

async fn copy_bidirectional_mitm_upgrade<A, B>(
    mut a: A,
    mut b: B,
    dial_ctx: &mut DialContext,
    rev_cancel_rx: &mut watch::Receiver<bool>,
    svc_cancel_rx: &mut Option<watch::Receiver<bool>>,
    hybrid_cancel_rx: &mut Option<watch::Receiver<bool>>,
    scb_expiry_deadline: Option<tokio::time::Instant>,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        biased;
        () = dial_ctx.cancelled() => {}
        () = wait_cancelled(rev_cancel_rx) => {}
        () = wait_optional_cancelled(svc_cancel_rx) => {}
        () = wait_optional_cancelled(hybrid_cancel_rx) => {}
        () = wait_optional_deadline(scb_expiry_deadline) => {}
        _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {
            let _ = a.shutdown().await;
            let _ = b.shutdown().await;
        }
    }
}

async fn wait_optional_cancelled(rx: &mut Option<watch::Receiver<bool>>) {
    match rx {
        Some(inner) => wait_cancelled(inner).await,
        None => std::future::pending().await,
    }
}

async fn write_all_cancellable<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    dial_ctx: &mut DialContext,
    rev_cancel_rx: &mut watch::Receiver<bool>,
    svc_cancel_rx: &mut Option<watch::Receiver<bool>>,
    hybrid_cancel_rx: &mut Option<watch::Receiver<bool>>,
) -> NetResult<()> {
    let write_fut = async {
        writer.write_all(bytes).await?;
        writer.flush().await
    };
    tokio::select! {
        biased;
        () = dial_ctx.cancelled() => Err(NetError::Backend("egress: upstream request write failed".to_string())),
        () = wait_cancelled(rev_cancel_rx) => Err(NetError::Backend("egress: upstream request write failed".to_string())),
        () = wait_optional_cancelled(svc_cancel_rx) => Err(NetError::Backend("egress: upstream request write failed".to_string())),
        () = wait_optional_cancelled(hybrid_cancel_rx) => Err(NetError::Backend("egress: upstream request write failed".to_string())),
        res = write_fut => res.map_err(|_| NetError::Backend("egress: upstream request write failed".to_string())),
    }
}

async fn write_rejection<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: StatusCode,
) -> std::io::Result<()> {
    let reason = status.canonical_reason().unwrap_or("");
    let msg = format!(
        "HTTP/1.1 {} {}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 0\r\n\r\n",
        status.as_u16(),
        reason
    );
    writer.write_all(msg.as_bytes()).await?;
    writer.flush().await?;
    writer.shutdown().await
}

pub(crate) async fn write_scb_error_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    scb_proxy: &guest_sandbox_scb::ScbProxy,
    err: &ScbError,
) -> std::io::Result<()> {
    let mut body_obj = err.to_body();
    body_obj.message = scb_proxy.store().redact_secrets(&body_obj.message);
    let payload = serde_json::to_vec(&body_obj).unwrap_or_else(|_| {
        br#"{"error_code":"scb_upstream_failed","message":"internal error"}"#.to_vec()
    });
    let status = err.code.http_status();
    let reason = status.canonical_reason().unwrap_or("");
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nX-Scb-Error: {}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        status.as_u16(),
        reason,
        err.code.as_str(),
        payload.len()
    );
    writer.write_all(head.as_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    writer.shutdown().await
}

struct ParsedMitmRequest {
    method: String,
    raw_target: String,
    version: Version,
    headers: Vec<(String, String)>,
    host_headers: Vec<String>,
    uri_authority: Option<String>,
    keep_alive: bool,
    body_mode: BodyMode,
}

fn parse_mitm_request(raw: &[u8]) -> Result<ParsedMitmRequest, ()> {
    let text = std::str::from_utf8(raw).map_err(|_| ())?;
    let trimmed = text.strip_suffix("\r\n\r\n").ok_or(())?;
    let mut lines = trimmed.split("\r\n");
    let request_line = lines.next().ok_or(())?;
    if request_line.contains('\n') || request_line.contains('\r') || request_line.contains('\0') {
        return Err(());
    }
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(())?;
    let raw_target = parts.next().ok_or(())?;
    let version_str = parts.next().ok_or(())?;
    if parts.next().is_some() {
        return Err(());
    }
    if !valid_token(method) || raw_target.is_empty() {
        return Err(());
    }
    if raw_target
        .bytes()
        .any(|b| b.is_ascii_control() || b == b' ' || b == b'#')
    {
        return Err(());
    }
    let version = match version_str {
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/1.0" => Version::HTTP_10,
        _ => return Err(()),
    };

    let mut headers = Vec::new();
    let mut host_headers = Vec::new();
    for line in lines {
        if line.is_empty() || line.contains('\n') || line.contains('\r') || line.contains('\0') {
            return Err(());
        }
        let (name, raw_val) = line.split_once(':').ok_or(())?;
        if !valid_token(name) {
            return Err(());
        }
        if raw_val.bytes().any(is_forbidden_header_ctl) {
            return Err(());
        }
        let val = raw_val.trim().to_owned();
        if name.eq_ignore_ascii_case("host") {
            host_headers.push(val.clone());
        }
        headers.push((name.to_owned(), val));
    }

    if has_absolute_scheme(raw_target) && extract_uri_authority(raw_target).is_none() {
        return Err(());
    }
    let uri_authority = extract_uri_authority(raw_target).map(str::to_owned);
    let body_mode = detect_request_body_mode(&headers)?;

    let has_close = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("connection")
            && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))
    });
    let has_keep_alive = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("connection")
            && v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("keep-alive"))
    });
    let keep_alive = match version {
        Version::HTTP_11 => !has_close,
        Version::HTTP_10 => has_keep_alive && !has_close,
        _ => false,
    };

    Ok(ParsedMitmRequest {
        method: method.to_owned(),
        raw_target: raw_target.to_owned(),
        version,
        headers,
        host_headers,
        uri_authority,
        keep_alive,
        body_mode,
    })
}

fn has_absolute_scheme(target: &str) -> bool {
    target.len() >= 8 && target[..8].eq_ignore_ascii_case("https://")
        || target.len() >= 7 && target[..7].eq_ignore_ascii_case("http://")
}

fn extract_uri_authority(target: &str) -> Option<&str> {
    let rest = if target.len() >= 8 && target[..8].eq_ignore_ascii_case("https://") {
        &target[8..]
    } else if target.len() >= 7 && target[..7].eq_ignore_ascii_case("http://") {
        &target[7..]
    } else {
        return None;
    };
    let authority = match rest.find(['/', '?']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority.is_empty() || authority.contains('@') {
        None
    } else {
        Some(authority)
    }
}

pub(crate) fn extract_origin_target(raw_target: &str) -> String {
    let rest_opt = if raw_target.len() >= 8 && raw_target[..8].eq_ignore_ascii_case("https://") {
        Some(&raw_target[8..])
    } else if raw_target.len() >= 7 && raw_target[..7].eq_ignore_ascii_case("http://") {
        Some(&raw_target[7..])
    } else {
        None
    };
    if let Some(rest) = rest_opt {
        return match rest.find(['/', '?']) {
            Some(idx) => {
                let tail = &rest[idx..];
                if tail.starts_with('?') {
                    format!("/{tail}")
                } else {
                    tail.to_owned()
                }
            }
            None => "/".to_string(),
        };
    }
    if raw_target.is_empty() {
        "/".to_string()
    } else {
        raw_target.to_owned()
    }
}

fn split_target_path_query(raw_target: &str) -> (&str, &str) {
    let rest_opt = if raw_target.len() >= 8 && raw_target[..8].eq_ignore_ascii_case("https://") {
        Some(&raw_target[8..])
    } else if raw_target.len() >= 7 && raw_target[..7].eq_ignore_ascii_case("http://") {
        Some(&raw_target[7..])
    } else {
        None
    };
    let origin = if let Some(rest) = rest_opt {
        match rest.find(['/', '?']) {
            Some(idx) => &rest[idx..],
            None => "/",
        }
    } else {
        raw_target
    };
    match origin.split_once('?') {
        Some((p, q)) => (p, q),
        None => (origin, ""),
    }
}

/// Reports whether `byte` is a forbidden ASCII control character in an HTTP field value
/// per RFC 9110 §5.5 (allows HTAB `0x09`; rejects `0x00..=0x08`, `0x0a..=0x1f`, and `0x7f`).
const fn is_forbidden_header_ctl(byte: u8) -> bool {
    matches!(byte, 0x00..=0x08 | 0x0a..=0x1f | 0x7f)
}

/// Parses an HTTP authority (`host` or `host:port` / `[ipv6]:port`) per RFC 9110 §7.2,
/// rejecting empty or out-of-range ports (such as `host:` or `host:99999`).
fn parse_authority_host_port(authority: &str) -> Option<(String, Option<u16>)> {
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if host.is_empty() {
            return None;
        }
        if after.is_empty() {
            return Some((host.to_owned(), None));
        }
        let port_str = after.strip_prefix(':')?;
        let port = parse_valid_port(port_str)?;
        return Some((host.to_owned(), Some(port)));
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return None;
        }
        let port = parse_valid_port(port_str)?;
        return Some((host.to_owned(), Some(port)));
    }
    Some((authority.to_owned(), None))
}

fn parse_valid_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

fn verify_request_host(
    host_headers: &[String],
    uri_authority: Option<&str>,
    approved: &str,
    approved_port: u16,
) -> Result<(), ()> {
    if host_headers.len() != 1 {
        return Err(());
    }
    let Some((extracted, host_port)) = parse_authority_host_port(&host_headers[0]) else {
        return Err(());
    };
    if normalize_host_name(&extracted) != approved {
        return Err(());
    }
    if let Some(port) = host_port {
        if port != approved_port {
            return Err(());
        }
    }
    if let Some(auth) = uri_authority {
        let Some((auth_host, auth_port)) = parse_authority_host_port(auth) else {
            return Err(());
        };
        if normalize_host_name(&auth_host) != approved {
            return Err(());
        }
        if let Some(port) = auth_port {
            if port != approved_port {
                return Err(());
            }
        }
        if let (Some(hp), Some(ap)) = (host_port, auth_port) {
            if hp != ap {
                return Err(());
            }
        }
    }
    Ok(())
}

/// Reports whether any request rule inside `rule` limits path scope.
#[must_use]
pub fn has_path_scope(rule: &HostRule) -> bool {
    rule.rules
        .iter()
        .any(|r| r.match_.as_ref().is_some_and(|m| m.path.is_some()))
}

/// Rejects dot segments, backslashes, NUL bytes, and escaped path delimiters when path scope is
/// active.
#[must_use]
pub fn unambiguous_request_path(raw_target: &str) -> bool {
    let (raw_path, _) = split_target_path_query(raw_target);
    if !raw_path.starts_with('/') {
        return false;
    }
    let escaped_lower = raw_path.to_ascii_lowercase();
    for seq in ["%2f", "%5c", "%2e", "%25", "%00"] {
        if escaped_lower.contains(seq) {
            return false;
        }
    }
    let decoded = percent_decode_path(raw_path);
    if !decoded.starts_with('/') || decoded.bytes().any(|b| b == b'\\' || b == 0) {
        return false;
    }
    for seg in decoded.split('/') {
        if seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

/// Rejects duplicate keys for any query parameter constrained in `match.query_string`.
#[must_use]
pub fn unambiguous_scoped_query(rule: &HostRule, query: &BTreeMap<String, Vec<String>>) -> bool {
    for req_rule in &rule.rules {
        let Some(cond) = &req_rule.match_ else {
            continue;
        };
        for term in &cond.query_string {
            if query.get(&term.key).is_some_and(|vals| vals.len() > 1) {
                return false;
            }
        }
    }
    true
}

fn parse_query_go_style(raw_query: &str) -> Result<BTreeMap<String, Vec<String>>, ()> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if raw_query.is_empty() {
        return Ok(map);
    }
    if raw_query.contains(';') {
        return Err(());
    }
    for part in raw_query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = part.split_once('=').unwrap_or((part, ""));
        let key = percent_decode_query(raw_k)?;
        let val = percent_decode_query(raw_v)?;
        map.entry(key).or_default().push(val);
    }
    Ok(map)
}

fn percent_decode_query(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let hi = hex_val(bytes[i + 1]).ok_or(())?;
                let lo = hex_val(bytes[i + 2]).ok_or(())?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn percent_decode_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn build_header_map(headers: &[(String, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            map.append(name, val);
        }
    }
    map
}

#[derive(Clone, Debug)]
pub(crate) struct UpstreamTarget {
    pub hostname: String,
    pub port: u16,
    pub host_header: String,
}

fn resolve_upstream(plan: &Plan, forward: Option<&ForwardTarget>) -> NetResult<UpstreamTarget> {
    if let Some(svc) = &plan.service {
        if forward.is_some() {
            return Err(NetError::InvalidInput(
                "egress: local service forward_url is refused".to_string(),
            ));
        }
        return Ok(UpstreamTarget {
            hostname: "127.0.0.1".to_string(),
            port: svc.loopback_port,
            host_header: plan.host.clone(),
        });
    }
    match forward {
        None => Ok(UpstreamTarget {
            hostname: plan.host.clone(),
            port: plan.port,
            host_header: plan.host.clone(),
        }),
        Some(fwd) => Ok(UpstreamTarget {
            hostname: fwd.hostname.clone(),
            port: fwd.port,
            host_header: fwd.host_header.clone(),
        }),
    }
}

/// Validates every header transform before dialing and returns the sole approved `Host` override.
pub fn validate_header_ops(transforms: &[HeaderOp], approved: &str) -> NetResult<Option<String>> {
    let normalized = normalize_host_name(approved);
    let mut override_host = None;
    for op in transforms {
        if let Some(val) = &op.value {
            if val.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                return Err(NetError::InvalidInput(
                    "egress: transform value carries a control character".to_string(),
                ));
            }
        }
        if !op.name.eq_ignore_ascii_case("host") {
            continue;
        }
        let Some(val) = op.value.as_deref().filter(|v| !v.is_empty()) else {
            continue;
        };
        if normalize_host_name(val) != normalized {
            return Err(NetError::InvalidInput(
                "egress: transform host does not match the approved host".to_string(),
            ));
        }
        override_host = Some(normalized.clone());
    }
    Ok(override_host)
}

fn to_scb_proxy_request(req: &ParsedMitmRequest, plan: &Plan) -> ProxyRequest {
    let headers = req
        .headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
        .map(|(k, v)| RequestHeader {
            name: k.clone(),
            value: v.clone(),
        })
        .collect();
    ProxyRequest {
        is_tls: true,
        sni: Some(plan.host.clone()),
        pinned_host: Some(plan.host.clone()),
        uri_scheme: extract_uri_scheme(&req.raw_target).map(str::to_owned),
        uri_authority: req.uri_authority.clone(),
        host_headers: req.host_headers.clone(),
        connected_port: plan.port,
        method: req.method.clone(),
        raw_target: extract_origin_target(&req.raw_target),
        headers,
    }
}

fn rewrite_forward_target(raw_target: &str, forward: Option<&ForwardTarget>) -> String {
    let origin = extract_origin_target(raw_target);
    let Some(fwd) = forward else {
        return origin;
    };
    let (cur_path, cur_query) = match origin.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (origin.as_str(), None),
    };
    let final_path = if !fwd.raw_path.is_empty() && fwd.raw_path != "/" {
        fwd.raw_path.as_str()
    } else {
        cur_path
    };
    let final_query = if fwd.raw_query.is_empty() {
        cur_query
    } else {
        Some(fwd.raw_query.as_str())
    };
    match final_query {
        Some(q) if !q.is_empty() => format!("{final_path}?{q}"),
        _ => final_path.to_owned(),
    }
}

fn build_outbound_headers(
    in_headers: &[(String, String)],
    transforms: &[HeaderOp],
    host_header: &str,
    upgrade: bool,
    chunked: bool,
    scb_protected_lower: &[String],
) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = in_headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("proxy-connection")
        })
        .cloned()
        .collect();

    strip_hop_by_hop_vec_protected(&mut headers, upgrade, scb_protected_lower);

    for op in transforms {
        if op.name.eq_ignore_ascii_case("host") {
            continue;
        }
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&op.name));
        if let Some(val) = op.value.as_deref().filter(|v| !v.is_empty()) {
            headers.push((op.name.clone(), val.to_owned()));
        }
    }

    if chunked {
        headers.push(("Transfer-Encoding".to_string(), "chunked".to_string()));
    }

    if !upgrade {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("connection"));
        headers.push(("Connection".to_string(), "close".to_string()));
    }

    let mut result = Vec::with_capacity(headers.len() + 1);
    result.push(("Host".to_string(), host_header.to_owned()));
    result.extend(headers);
    result
}

fn serialize_request_head(
    method: &str,
    target: &str,
    version: Version,
    headers: &[(String, String)],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.push(b' ');
    out.extend_from_slice(version_str(version).as_bytes());
    out.extend_from_slice(b"\r\n");
    for (k, v) in headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::ca::EgressAuthority;
    use crate::egress::classify::classify;
    use crate::egress::connections::ConnectionRegistry;
    use crate::egress::plan::plan_flow;
    use crate::egress::service_conns::ScbHybridConnections;
    use crate::policy::{HeaderOp, HostRule, PolicyMode, PolicySnapshot, PolicyStore, RequestRule};
    use guest_sandbox_scb::{GrantStore, ScbProxy};
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn make_test_upstream_tls(host: &str) -> (Arc<rustls::ServerConfig>, rustls::RootCertStore) {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let leaf_params = CertificateParams::new(vec![host.to_string()]).unwrap();
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();

        #[allow(deprecated)]
        let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), ca_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();

        (Arc::new(srv_cfg), roots)
    }

    async fn spawn_test_upstream_server() -> (
        std::net::SocketAddr,
        rustls::RootCertStore,
        tokio::task::JoinHandle<()>,
    ) {
        let (up_srv_cfg, up_roots) = make_test_upstream_tls("api.github.com");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(up_srv_cfg);
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut buf = vec![0u8; 8192];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    if head.contains("/hints") {
                        let _ = tls
                            .write_all(
                                b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                            )
                            .await;
                    } else if head.contains("/expect") {
                        let _ = tls.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                        let mut body_buf = [0u8; 7];
                        if tls.read_exact(&mut body_buf).await.is_ok() {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                                body_buf.len(),
                                String::from_utf8_lossy(&body_buf)
                            );
                            let _ = tls.write_all(resp.as_bytes()).await;
                        }
                    } else if head.contains("/malformed") {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nEcho Bearer super-secret-token\r\n\r\n")
                            .await;
                    } else if head.contains("/truncated") {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
                            .await;
                        let _ = tls.flush().await;
                        return;
                    } else if head.contains("/chunked-cl") {
                        let _ = tls
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 99\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
                            )
                            .await;
                    } else if head.contains("/ws-upgrade") {
                        let _ = tls
                            .write_all(
                                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                            )
                            .await;
                        let _ = tls.flush().await;
                        let mut scratch = [0u8; 64];
                        let _ = tls.read(&mut scratch).await;
                    }
                    let _ = tls.flush().await;
                });
            }
        });
        (up_addr, up_roots, server_task)
    }

    fn make_test_mitm_proxy(
        up_addr: std::net::SocketAddr,
        up_roots: rustls::RootCertStore,
    ) -> (
        Arc<EgressAuthority>,
        Arc<PolicyStore>,
        EgressProxy,
        TlsConnector,
    ) {
        let authority = Arc::new(EgressAuthority::generate().unwrap());
        let policies = Arc::new(PolicyStore::new());
        policies
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                expires_at_unix_ms: u64::MAX / 2,
                rules: vec![HostRule {
                    host: "api.github.com".to_string(),
                    rules: vec![RequestRule::new(
                        None,
                        vec![HeaderOp {
                            name: "Authorization".to_string(),
                            value: Some("Bearer super-secret-token".to_string()),
                        }],
                        None,
                    )],
                }],
                ..PolicySnapshot::default()
            })
            .unwrap();
        let connections = Arc::new(ConnectionRegistry::new());
        let mut proxy = EgressProxy::with_roots(
            Arc::clone(&policies),
            Some(Arc::clone(&authority)),
            connections,
            up_roots,
        )
        .unwrap();
        proxy.use_dialer(Arc::new(move |_ctx, _host, _port| {
            Box::pin(async move {
                let tcp = tokio::net::TcpStream::connect(up_addr)
                    .await
                    .map_err(|e| NetError::Backend(e.to_string()))?;
                Ok(boxed_stream(tcp))
            })
        }));

        let guest_roots = authority.root_cert_store().unwrap();
        #[allow(deprecated)]
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(guest_roots)
        .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));
        (authority, policies, proxy, connector)
    }

    #[tokio::test]
    async fn mitm_early_hints_expect_continue_and_431() {
        use std::fmt::Write as _;
        let (up_addr, up_roots, server_task) = spawn_test_upstream_server().await;
        let (_authority, policies, proxy, connector) = make_test_mitm_proxy(up_addr, up_roots);

        let (client, mut proxy_side) = tokio::io::duplex(128 * 1024);
        let proxy_clone = proxy.clone();
        let snap = policies.current();
        let proxy_task = tokio::spawn(async move {
            let class = classify(&mut proxy_side).await.unwrap();
            let plan = plan_flow(&snap, class.class, &class.host, None, 443);
            proxy_clone.execute(proxy_side, class, &plan).await
        });

        let mut tls = connector
            .connect(ServerName::try_from("api.github.com").unwrap(), client)
            .await
            .unwrap();

        tls.write_all(b"GET /hints HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        let mut reader = WireReader::new(tls);
        let h1 = reader.read_head_bounded(8192, None).await.unwrap();
        assert!(String::from_utf8_lossy(&h1).starts_with("HTTP/1.1 103 Early Hints"));
        let h2 = reader.read_head_bounded(8192, None).await.unwrap();
        assert!(String::from_utf8_lossy(&h2).starts_with("HTTP/1.1 200 OK"));
        let mut body2 = Vec::new();
        reader.stream_exact_to(&mut body2, 2, false).await.unwrap();
        assert_eq!(&body2, b"ok");

        let mut tls = reader.into_prefixed();
        tls.write_all(b"POST /expect HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 7\r\nExpect: 100-continue\r\n\r\n")
            .await
            .unwrap();
        let mut reader = WireReader::new(tls);
        let c100 = reader.read_head_bounded(8192, None).await.unwrap();
        assert!(String::from_utf8_lossy(&c100).starts_with("HTTP/1.1 100 Continue"));
        let mut tls = reader.into_prefixed();
        tls.write_all(b"payload").await.unwrap();
        let mut reader = WireReader::new(tls);
        let r200 = reader.read_head_bounded(8192, None).await.unwrap();
        assert!(String::from_utf8_lossy(&r200).starts_with("HTTP/1.1 200 OK"));
        let mut body_p = Vec::new();
        reader.stream_exact_to(&mut body_p, 7, false).await.unwrap();
        assert_eq!(&body_p, b"payload");

        let mut tls = reader.into_prefixed();
        let mut big = String::from("GET /big HTTP/1.1\r\nHost: api.github.com\r\n");
        let pad = "a".repeat(60);
        for i in 0..1400 {
            let _ = write!(big, "X-Pad-{i:04}: {pad}\r\n");
        }
        big.push_str("\r\n");
        let _ = tls.write_all(big.as_bytes()).await;
        let mut reader = WireReader::new(tls);
        let r431 = reader.read_head_bounded(8192, None).await.unwrap();
        assert!(String::from_utf8_lossy(&r431).starts_with("HTTP/1.1 431"));
        drop(reader);
        proxy_task.await.unwrap().unwrap();
        server_task.abort();
    }

    #[tokio::test]
    async fn mitm_malformed_upstream_returns_502_without_secret_leak() {
        let (up_addr, up_roots, server_task) = spawn_test_upstream_server().await;
        let (_authority, policies, proxy, connector) = make_test_mitm_proxy(up_addr, up_roots);

        let (client2, mut proxy_side2) = tokio::io::duplex(64 * 1024);
        let snap2 = policies.current();
        let proxy_task2 = tokio::spawn(async move {
            let class = classify(&mut proxy_side2).await.unwrap();
            let plan = plan_flow(&snap2, class.class, &class.host, None, 443);
            proxy.execute(proxy_side2, class, &plan).await
        });
        let mut tls2 = connector
            .connect(ServerName::try_from("api.github.com").unwrap(), client2)
            .await
            .unwrap();
        tls2.write_all(b"GET /malformed HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        let mut reader2 = WireReader::new(tls2);
        let r502 = reader2.read_head_bounded(8192, None).await.unwrap();
        assert!(String::from_utf8_lossy(&r502).starts_with("HTTP/1.1 502"));
        let err = proxy_task2.await.unwrap().unwrap_err();
        assert!(!err.to_string().contains("super-secret-token"));
        assert!(err.to_string().contains("upstream response parse"));

        server_task.abort();
        let _ = (
            GrantStore::new(),
            ScbHybridConnections::new(),
            Arc::<ScbProxy>::strong_count,
            AtomicBool::new(false),
            CertificateDer::from(vec![]),
        );
    }

    #[tokio::test]
    async fn mitm_rejects_connect_and_mismatched_uri_authority() {
        let (up_addr, up_roots, server_task) = spawn_test_upstream_server().await;
        let (_authority, policies, proxy, connector) = make_test_mitm_proxy(up_addr, up_roots);

        for raw_req in [
            b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n".as_slice(),
            b"GET https://evil.example/steal HTTP/1.1\r\nHost: api.github.com\r\n\r\n".as_slice(),
        ] {
            let (client, mut proxy_side) = tokio::io::duplex(32 * 1024);
            let proxy_clone = proxy.clone();
            let snap = policies.current();
            let proxy_task = tokio::spawn(async move {
                let class = classify(&mut proxy_side).await.unwrap();
                let plan = plan_flow(&snap, class.class, &class.host, None, 443);
                proxy_clone.execute(proxy_side, class, &plan).await
            });
            let mut tls = connector
                .connect(ServerName::try_from("api.github.com").unwrap(), client)
                .await
                .unwrap();
            tls.write_all(raw_req).await.unwrap();
            let mut reader = WireReader::new(tls);
            let head = reader.read_head_bounded(8192, None).await.unwrap();
            assert!(
                String::from_utf8_lossy(&head).starts_with("HTTP/1.1 403"),
                "expected 403, got {}",
                String::from_utf8_lossy(&head)
            );
            assert!(proxy_task.await.unwrap().is_err());
        }
        server_task.abort();
    }

    #[tokio::test]
    async fn mitm_does_not_inject_502_after_partial_200_body() {
        let (up_addr, up_roots, server_task) = spawn_test_upstream_server().await;
        let (_authority, policies, proxy, connector) = make_test_mitm_proxy(up_addr, up_roots);

        let (client, mut proxy_side) = tokio::io::duplex(32 * 1024);
        let snap = policies.current();
        let proxy_task = tokio::spawn(async move {
            let class = classify(&mut proxy_side).await.unwrap();
            let plan = plan_flow(&snap, class.class, &class.host, None, 443);
            proxy.execute(proxy_side, class, &plan).await
        });
        let mut tls = connector
            .connect(ServerName::try_from("api.github.com").unwrap(), client)
            .await
            .unwrap();
        tls.write_all(b"GET /truncated HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        let mut reader = WireReader::new(tls);
        let head = reader.read_head_bounded(8192, None).await.unwrap();
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200 OK"));
        let mut rest = Vec::new();
        let _ = reader.into_prefixed().read_to_end(&mut rest).await;
        let rest_str = String::from_utf8_lossy(&rest);
        assert!(rest_str.contains("partial"));
        assert!(!rest_str.contains("502 Bad Gateway"));
        assert!(proxy_task.await.unwrap().is_err());
        server_task.abort();
    }

    #[tokio::test]
    async fn mitm_chunked_response_strips_content_length() {
        let (up_addr, up_roots, server_task) = spawn_test_upstream_server().await;
        let (_authority, policies, proxy, connector) = make_test_mitm_proxy(up_addr, up_roots);

        let (client, mut proxy_side) = tokio::io::duplex(32 * 1024);
        let snap = policies.current();
        let proxy_task = tokio::spawn(async move {
            let class = classify(&mut proxy_side).await.unwrap();
            let plan = plan_flow(&snap, class.class, &class.host, None, 443);
            proxy.execute(proxy_side, class, &plan).await
        });
        let mut tls = connector
            .connect(ServerName::try_from("api.github.com").unwrap(), client)
            .await
            .unwrap();
        tls.write_all(
            b"GET /chunked-cl HTTP/1.1\r\nHost: api.github.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut reader = WireReader::new(tls);
        let head = reader.read_head_bounded(8192, None).await.unwrap();
        let head_str = String::from_utf8_lossy(&head);
        assert!(head_str.starts_with("HTTP/1.1 200 OK"));
        assert!(head_str
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"));
        assert!(!head_str.to_ascii_lowercase().contains("content-length:"));
        let mut body = Vec::new();
        reader.stream_chunked_to(&mut body, false).await.unwrap();
        assert_eq!(&body, b"2\r\nhi\r\n0\r\n\r\n");
        proxy_task.await.unwrap().unwrap();
        server_task.abort();
    }

    #[tokio::test]
    async fn mitm_upgrade_cancels_on_hybrid_grant_revocation() {
        let (up_addr, up_roots, server_task) = spawn_test_upstream_server().await;
        let (_authority, policies, mut proxy, connector) = make_test_mitm_proxy(up_addr, up_roots);
        let grants = GrantStore::new();
        grants
            .set_grants_json(&[serde_json::json!({
                "spec_version": "0.1",
                "grant_id": "g-ws",
                "expires_at": null,
                "mode": "inject",
                "profile": {
                    "spec_version": "0.1",
                    "id": "gh",
                    "credentials": [{
                        "id": "tok",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }],
                    "endpoints": [{ "host": "api.github.com", "port": 443 }]
                },
                "bindings": {
                    "tok": { "secret": { "kind": "inline", "value": "real-ws-secret" } }
                }
            })])
            .unwrap();
        let scb_ca = Arc::new(guest_sandbox_scb::CertAuthority::generate().unwrap());
        let scb_dialer = Arc::new(
            crate::egress::NetUpstreamDialer::with_native_roots(
                Arc::clone(&policies),
                Arc::new(ConnectionRegistry::new()),
            )
            .unwrap(),
        );
        let scb = Arc::new(ScbProxy::new(grants.clone(), scb_ca, scb_dialer));
        let hybrid = Arc::new(ScbHybridConnections::new());
        proxy.use_scb(
            Arc::clone(&scb),
            Arc::clone(&hybrid),
            Arc::new(AtomicBool::new(true)),
        );

        let (client, mut proxy_side) = tokio::io::duplex(32 * 1024);
        let snap = policies.current();
        let proxy_task = tokio::spawn(async move {
            let class = classify(&mut proxy_side).await.unwrap();
            let plan = plan_flow(&snap, class.class, &class.host, None, 443);
            proxy.execute(proxy_side, class, &plan).await
        });
        let mut tls = connector
            .connect(ServerName::try_from("api.github.com").unwrap(), client)
            .await
            .unwrap();
        tls.write_all(
            b"GET /ws-upgrade HTTP/1.1\r\nHost: api.github.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await
        .unwrap();
        let mut reader = WireReader::new(tls);
        let head = reader.read_head_bounded(8192, None).await.unwrap();
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));

        let diff = grants.set_grants(Vec::new()).unwrap();
        let _ = hybrid.retire(&diff.retire_grant_ids);
        tokio::time::timeout(Duration::from_secs(2), proxy_task)
            .await
            .expect("101 upgrade must cancel promptly on grant revocation")
            .unwrap()
            .unwrap();
        server_task.abort();
    }

    #[test]
    fn egress_timeouts_getter_and_setter() {
        let authority = Arc::new(EgressAuthority::generate().unwrap());
        let policies = Arc::new(PolicyStore::new());
        let connections = Arc::new(ConnectionRegistry::new());
        let mut proxy = EgressProxy::new(policies, Some(authority), connections).unwrap();
        assert_eq!(proxy.timeouts(), crate::egress::EgressTimeouts::default());
        let custom = crate::egress::EgressTimeouts {
            dial_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(3),
            handshake_timeout: Duration::from_secs(4),
            upstream_header_timeout: Duration::from_secs(5),
            request_read_timeout: Duration::from_secs(6),
        };
        proxy.use_timeouts(custom);
        assert_eq!(proxy.timeouts(), custom);
    }

    #[test]
    fn mitm_rejects_fragment_and_protects_scb_headers_from_connection_stripping() {
        assert!(
            parse_mitm_request(b"GET /path#frag HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
                .is_err()
        );

        let in_headers = vec![
            ("Host".to_string(), "api.example.com".to_string()),
            (
                "Connection".to_string(),
                "X-Api-Key, Authorization, X-Custom-Hop".to_string(),
            ),
            ("Authorization".to_string(), "Bearer tok".to_string()),
            ("X-Api-Key".to_string(), "k".to_string()),
            ("X-Custom-Hop".to_string(), "drop-me".to_string()),
        ];
        let protected = vec!["authorization".to_string(), "x-api-key".to_string()];
        let out = build_outbound_headers(
            &in_headers,
            &[],
            "api.example.com",
            false,
            false,
            &protected,
        );
        assert!(out
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization")));
        assert!(out.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-api-key")));
        assert!(!out
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-custom-hop")));
    }

    #[tokio::test]
    async fn mitm_hybrid_scb_aborts_before_sending_secret_when_grant_expires_during_dial() {
        let (up_addr, up_roots, server_task) = spawn_test_upstream_server().await;
        let (_authority, policies, mut proxy, connector) = make_test_mitm_proxy(up_addr, up_roots);

        let dial_started = Arc::new(AtomicBool::new(false));
        let dial_started_clone = Arc::clone(&dial_started);
        let dial_completed = Arc::new(AtomicBool::new(false));
        let dial_completed_clone = Arc::clone(&dial_completed);
        proxy.use_dialer(Arc::new(move |_net, _addr, _timeout| {
            let started = Arc::clone(&dial_started_clone);
            let done = Arc::clone(&dial_completed_clone);
            Box::pin(async move {
                started.store(true, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(10)).await;
                done.store(true, std::sync::atomic::Ordering::SeqCst);
                let (client, _server) = tokio::io::duplex(4096);
                Ok(Box::new(client) as BoxedAsyncStream)
            })
        }));

        let grants = GrantStore::new();
        let scb_ca = Arc::new(guest_sandbox_scb::CertAuthority::generate().unwrap());
        let scb_dialer = Arc::new(
            crate::egress::NetUpstreamDialer::with_native_roots(
                Arc::clone(&policies),
                Arc::new(ConnectionRegistry::new()),
            )
            .unwrap(),
        );
        let scb = Arc::new(ScbProxy::new(grants.clone(), scb_ca, scb_dialer));
        let hybrid = Arc::new(ScbHybridConnections::new());
        proxy.use_scb(scb, hybrid, Arc::new(AtomicBool::new(true)));

        let (client, mut proxy_side) = tokio::io::duplex(32 * 1024);
        let snap = policies.current();
        let proxy_task = tokio::spawn(async move {
            let class = classify(&mut proxy_side).await.unwrap();
            let plan = plan_flow(&snap, class.class, &class.host, None, 443);
            proxy.execute(proxy_side, class, &plan).await
        });
        let mut tls = connector
            .connect(ServerName::try_from("api.github.com").unwrap(), client)
            .await
            .unwrap();

        // Install the short-lived grant *after* CA generation, native root loading, and
        // TLS handshake so slow CI runners never expire the grant before `evaluate_request`.
        let expires_at = (time::OffsetDateTime::now_utc() + time::Duration::milliseconds(200))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        grants
            .set_grants_json(&[serde_json::json!({
                "spec_version": "0.1",
                "grant_id": "g-exp-hybrid",
                "expires_at": expires_at,
                "mode": "inject",
                "profile": {
                    "spec_version": "0.1",
                    "id": "gh",
                    "credentials": [{
                        "id": "tok",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }],
                    "endpoints": [{ "host": "api.github.com", "port": 443 }]
                },
                "bindings": {
                    "tok": { "secret": { "kind": "inline", "value": "must-not-leak-hybrid" } }
                }
            })])
            .unwrap();

        tls.write_all(b"GET /v1/data HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        let mut reader = WireReader::new(tls);
        let head =
            tokio::time::timeout(Duration::from_secs(2), reader.read_head_bounded(8192, None))
                .await
                .expect("hybrid MITM must reject promptly on grant expiry during dial")
                .unwrap();
        let head_str = String::from_utf8_lossy(&head);
        assert!(head_str.starts_with("HTTP/1.1 403"), "got: {head_str}");
        assert!(head_str.contains("scb_grant_expired"), "got: {head_str}");
        assert!(!head_str.contains("must-not-leak-hybrid"));
        assert!(
            dial_started.load(std::sync::atomic::Ordering::SeqCst),
            "custom dialer should have been entered before grant expiry"
        );
        assert!(
            !dial_completed.load(std::sync::atomic::Ordering::SeqCst),
            "delayed dial should have been aborted on grant expiry"
        );
        let _ = proxy_task.await;
        server_task.abort();
    }

    #[tokio::test]
    async fn mitm_hybrid_scb_rejects_stale_authorization_after_concurrent_narrowing() {
        let (up_addr, up_roots, server_task) = spawn_test_upstream_server().await;
        let (_authority, policies, mut proxy, connector) = make_test_mitm_proxy(up_addr, up_roots);

        let grants = GrantStore::new();
        grants
            .set_grants_json(&[serde_json::json!({
                "spec_version": "0.1",
                "grant_id": "g-narrow-hybrid",
                "expires_at": null,
                "mode": "inject",
                "profile": {
                    "spec_version": "0.1",
                    "id": "gh",
                    "credentials": [{
                        "id": "tok",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }],
                    "endpoints": [{
                        "host": "api.github.com",
                        "port": 443,
                        "rules": [{ "action": "allow", "methods": ["GET", "POST"], "paths": ["/v1/**"] }]
                    }]
                },
                "bindings": {
                    "tok": { "secret": { "kind": "inline", "value": "must-not-send-after-narrow" } }
                }
            })])
            .unwrap();

        // Simulate narrowing `g-narrow-hybrid` during upstream dial without retiring
        // the connection (mirroring the race where narrowing finishes before bind_grants).
        let grants_in_dialer = grants.clone();
        proxy.use_dialer(Arc::new(move |_net, _addr, _timeout| {
            let store = grants_in_dialer.clone();
            Box::pin(async move {
                let _ = store.set_grants_json(&[serde_json::json!({
                    "spec_version": "0.1",
                    "grant_id": "g-narrow-hybrid",
                    "expires_at": null,
                    "mode": "inject",
                    "profile": {
                        "spec_version": "0.1",
                        "id": "gh",
                        "credentials": [{
                            "id": "tok",
                            "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                        }],
                        "endpoints": [{
                            "host": "api.github.com",
                            "port": 443,
                            "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/v1/read/**"] }]
                        }]
                    },
                    "bindings": {
                        "tok": { "secret": { "kind": "inline", "value": "must-not-send-after-narrow" } }
                    }
                })]);
                let stream = tokio::net::TcpStream::connect(up_addr)
                    .await
                    .map_err(|e| NetError::Backend(e.to_string()))?;
                Ok(Box::new(stream) as BoxedAsyncStream)
            })
        }));

        let scb_ca = Arc::new(guest_sandbox_scb::CertAuthority::generate().unwrap());
        let scb_dialer = Arc::new(
            crate::egress::NetUpstreamDialer::with_native_roots(
                Arc::clone(&policies),
                Arc::new(ConnectionRegistry::new()),
            )
            .unwrap(),
        );
        let scb = Arc::new(ScbProxy::new(grants, scb_ca, scb_dialer));
        let hybrid = Arc::new(ScbHybridConnections::new());
        proxy.use_scb(scb, hybrid, Arc::new(AtomicBool::new(true)));

        let (client, mut proxy_side) = tokio::io::duplex(32 * 1024);
        let snap = policies.current();
        let proxy_task = tokio::spawn(async move {
            let class = classify(&mut proxy_side).await.unwrap();
            let plan = plan_flow(&snap, class.class, &class.host, None, 443);
            proxy.execute(proxy_side, class, &plan).await
        });
        let mut tls = connector
            .connect(ServerName::try_from("api.github.com").unwrap(), client)
            .await
            .unwrap();
        tls.write_all(b"POST /v1/write HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        let mut reader = WireReader::new(tls);
        let head =
            tokio::time::timeout(Duration::from_secs(2), reader.read_head_bounded(8192, None))
                .await
                .expect("hybrid MITM must reject narrowed grant at send boundary")
                .unwrap();
        let head_str = String::from_utf8_lossy(&head);
        assert!(head_str.starts_with("HTTP/1.1 403"), "got: {head_str}");
        assert!(head_str.contains("scb_grant_revoked"), "got: {head_str}");
        assert!(!head_str.contains("must-not-send-after-narrow"));
        let _ = proxy_task.await;
        server_task.abort();
    }

    #[test]
    fn parse_mitm_request_rejects_forbidden_header_ctl_bytes_and_allows_htab() {
        // Forbidden ASCII CTL bytes (0x01, 0x0b, 0x1f, 0x7f) must be rejected.
        for ctl in [0x01u8, 0x08, 0x0b, 0x0c, 0x1f, 0x7f] {
            let mut raw = b"GET / HTTP/1.1\r\nHost: api.example.com\r\nX-Test: a".to_vec();
            raw.push(ctl);
            raw.extend_from_slice(b"b\r\n\r\n");
            assert!(
                parse_mitm_request(&raw).is_err(),
                "CTL byte {ctl:#04x} in header value must be rejected"
            );
        }

        // HTAB (0x09) is permitted per RFC 9110 §5.5.
        let valid_htab = b"GET / HTTP/1.1\r\nHost: api.example.com\r\nX-Test: a\tb\r\n\r\n";
        let parsed = parse_mitm_request(valid_htab).expect("HTAB in header value must be allowed");
        assert!(parsed
            .headers
            .iter()
            .any(|(k, v)| k == "X-Test" && v == "a\tb"));
    }

    #[test]
    fn verify_request_host_checks_port_agreement_and_rejects_invalid_ports() {
        // Valid: matching host with no port or matching explicit port.
        assert!(verify_request_host(
            &["api.example.com".to_string()],
            None,
            "api.example.com",
            443
        )
        .is_ok());
        assert!(verify_request_host(
            &["api.example.com:443".to_string()],
            None,
            "api.example.com",
            443
        )
        .is_ok());
        assert!(verify_request_host(
            &["api.example.com:8443".to_string()],
            Some("api.example.com:8443"),
            "api.example.com",
            8443
        )
        .is_ok());

        // Rejected: empty port, out-of-range port, port 0, non-numeric port, mismatched port.
        for bad_host in [
            "api.example.com:",
            "api.example.com:99999",
            "api.example.com:0",
            "api.example.com:abc",
            "api.example.com:8443",
        ] {
            assert!(
                verify_request_host(&[bad_host.to_string()], None, "api.example.com", 443).is_err(),
                "Host '{bad_host}' must be rejected for approved port 443"
            );
        }

        // Rejected: URI authority port disagrees with approved port or is invalid.
        for bad_auth in [
            "api.example.com:",
            "api.example.com:99999",
            "api.example.com:8443",
        ] {
            assert!(
                verify_request_host(
                    &["api.example.com".to_string()],
                    Some(bad_auth),
                    "api.example.com",
                    443
                )
                .is_err(),
                "URI authority '{bad_auth}' must be rejected for approved port 443"
            );
        }
    }
}
